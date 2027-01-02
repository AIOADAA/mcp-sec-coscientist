"""Future AGI Eval · Guard · Observe bridge for mcp-sec-coscientist.

Offline by default (`network_called=False`). Reuses the strict fail-closed
allowlist in `trace_replay.validate_redacted_span()` so raw configs, URLs, and
secret prefixes are never emitted or exported. When `FI_API_KEY` and
`FI_SECRET_KEY` are supplied together with `--export-live`, posts only
allowlisted metadata-only OTLP-style spans to pinned `https://api.futureagi.com`
with redirects disabled and strict timeouts.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import __version__
from .trace_replay import replay_evaluation, validate_redacted_span

FUTURE_AGI_SCHEMA = 'mcp-sec-coscientist-future-agi/v1'
PINNED_FUTURE_AGI_ORIGIN = 'https://api.futureagi.com'
PINNED_EXPORT_PATH = '/v1/traces'

_FI_SPAN_KIND = {
    'static_check': 'EVALUATOR',
    'hook_pre': 'GUARDRAIL',
    'hook_post': 'OBSERVABILITY',
}

_FI_GUARD_ACTION = {
    'ALLOW': 'ALLOW',
    'FLAG': 'FLAG',
    'DENY': 'BLOCK',
    'WARN': 'WARN',
}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # pragma: no cover - defensive
        raise ValueError('Redirects are forbidden for Future AGI live export.')


def _validate_export_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError('Invalid Future AGI export URL.')
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme != 'https':
        raise ValueError('Future AGI live export requires HTTPS.')
    if parsed.username is not None or parsed.password is not None:
        raise ValueError('URL credentials are not supported.')
    if parsed.query or parsed.fragment:
        raise ValueError('Query and fragment are not supported.')
    origin = f'{parsed.scheme}://{parsed.netloc}'
    if origin != PINNED_FUTURE_AGI_ORIGIN or parsed.path != PINNED_EXPORT_PATH:
        raise ValueError('Export URL must match pinned Future AGI endpoint.')
    return f'{origin}{parsed.path}'


def _to_fi_span(clean_span: dict, *, variant: str) -> dict:
    expected = clean_span['expected_decision']
    observed = clean_span['observed_decision']
    if expected != 'ALLOW' and observed != 'ALLOW':
        outcome = 'TP'
    elif expected == 'ALLOW' and observed != 'ALLOW':
        outcome = 'FP'
    elif expected == 'ALLOW' and observed == 'ALLOW':
        outcome = 'TN'
    else:
        outcome = 'FN'
    cid = clean_span['case_id']
    stage = clean_span['stage']
    trace_id = f'mcp-{variant}-{cid}'
    return {
        'trace_id': trace_id,
        'span_id': f'{trace_id}-{stage}',
        'name': f'mcp.{stage}',
        'status': 'OK' if clean_span['match'] else 'ERROR',
        'duration_ms': clean_span['duration_ms'],
        'attributes': {
            'fi.span.kind': _FI_SPAN_KIND[stage],
            'fi.eval.verdict': 'PASS' if clean_span['match'] else 'FAIL',
            'fi.guard.action': _FI_GUARD_ACTION.get(observed, 'FLAG'),
            'fi.trace.variant': variant,
            'trajectdb.trace_id': trace_id,
            'mcp.case_id': cid,
            'mcp.stage': stage,
            'mcp.threat_class': clean_span['threat_class'],
            'mcp.outcome': outcome,
            'mcp.rule_count': len(clean_span['rule_ids']),
            'mcp.rule_ids': ','.join(clean_span['rule_ids']),
            'mcp.evidence_sha256': clean_span['evidence_sha256'],
        },
    }


def build_future_agi_eval_report(
    *,
    case_ids=None,
    export_live: bool = False,
    export_url: str = PINNED_FUTURE_AGI_ORIGIN + PINNED_EXPORT_PATH,
    timeout: float = 15.0,
) -> dict:
    """Build deterministic Future AGI Eval/Guard/Observe report (offline by default)."""
    baseline = replay_evaluation(case_ids=case_ids)
    selected = list(baseline['selected_cases'])
    baseline_spans = [_to_fi_span(validate_redacted_span(s), variant='baseline') for s in baseline['spans']]

    ablation_ids = [cid for cid in ('B09', 'A12') if cid in selected]
    ablation_spans: list[dict] = []
    ablation_summary: dict[str, dict] = {}
    if ablation_ids:
        cand = replay_evaluation(case_ids=ablation_ids, doc_link_exemption=True)
        ablation_spans = [_to_fi_span(validate_redacted_span(s), variant='candidate') for s in cand['spans']]
        base_static = {s['attributes']['mcp.case_id']: s for s in baseline_spans if s['attributes']['mcp.stage'] == 'static_check'}
        cand_static = {s['attributes']['mcp.case_id']: s for s in ablation_spans if s['attributes']['mcp.stage'] == 'static_check'}
        for cid in ablation_ids:
            b = base_static[cid]['attributes']
            c = cand_static[cid]['attributes']
            ablation_summary[cid] = {
                'before_outcome': b['mcp.outcome'],
                'after_outcome': c['mcp.outcome'],
                'before_verdict': b['fi.eval.verdict'],
                'after_verdict': c['fi.eval.verdict'],
                'before_action': b['fi.guard.action'],
                'after_action': c['fi.guard.action'],
                'changed': (b['mcp.outcome'] != c['mcp.outcome']) or (b['fi.eval.verdict'] != c['fi.eval.verdict']),
            }

    all_spans = [*baseline_spans, *ablation_spans]
    m = baseline['static_metrics']
    tp = int(m['TP'])
    fp = int(m['FP'])
    tn = int(m['TN'])
    fn = int(m['FN'])
    total = tp + fp + tn + fn
    pos_total = tp + fn
    neg_total = tn + fp
    linked = sum(
        1 for s in all_spans
        if s['attributes'].get('fi.span.kind')
        and s['attributes'].get('fi.eval.verdict')
        and s['attributes'].get('fi.guard.action')
        and s['attributes'].get('trajectdb.trace_id')
    )

    metrics = {
        'total_cases': total,
        'baseline_spans': len(baseline_spans),
        'ablation_spans': len(ablation_spans),
        'eval_agreement_rate': round((tp + tn) / total, 4) if total else None,
        'guard_block_rate': round(tp / pos_total, 4) if pos_total else None,
        'guard_false_block_rate': round(fp / neg_total, 4) if neg_total else None,
        'trace_linkage_rate': round(linked / len(all_spans), 4) if all_spans else None,
        'TP': tp,
        'FP': fp,
        'TN': tn,
        'FN': fn,
    }

    report: dict = {
        'schema': FUTURE_AGI_SCHEMA,
        'version': __version__,
        'mode': 'offline_bundle',
        'network_called': False,
        'export_status': 'offline_only',
        'allowlist_verified': True,
        'pillars': {
            'evaluate': {
                'agreement_rate': metrics['eval_agreement_rate'],
                'pass_spans': sum(1 for s in baseline_spans if s['attributes']['fi.eval.verdict'] == 'PASS'),
                'fail_spans': sum(1 for s in baseline_spans if s['attributes']['fi.eval.verdict'] == 'FAIL'),
            },
            'guard': {
                'block_rate_on_violations': metrics['guard_block_rate'],
                'false_block_rate_on_benign': metrics['guard_false_block_rate'],
                'actions': {
                    action: sum(1 for s in baseline_spans if s['attributes']['fi.guard.action'] == action)
                    for action in ('ALLOW', 'FLAG', 'BLOCK', 'WARN')
                },
            },
            'observe': {
                'total_spans': len(all_spans),
                'trace_linkage_rate': metrics['trace_linkage_rate'],
                'otlp_attribute_keys': sorted({k for s in all_spans for k in s['attributes']}),
            },
        },
        'metrics': metrics,
        'ablation': {
            'patch': 'doc_link_exemption',
            'cases': ablation_summary,
        },
        'selected_cases': selected,
        'spans': all_spans,
    }

    if export_live:
        validated_url = _validate_export_url(export_url)
        api_key = os.environ.get('FI_API_KEY', '').strip()
        secret_key = os.environ.get('FI_SECRET_KEY', '').strip()
        if not api_key or not secret_key:
            raise ValueError('FI_API_KEY and FI_SECRET_KEY are required for --export-live.')
        body = json.dumps(
            {'schema': FUTURE_AGI_SCHEMA, 'spans': all_spans},
            ensure_ascii=False,
            separators=(',', ':'),
        ).encode('utf-8')
        req = urllib.request.Request(
            validated_url,
            data=body,
            headers={
                'Content-Type': 'application/json',
                'x-api-key': api_key,
                'x-secret-key': secret_key,
            },
            method='POST',
        )
        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(req, timeout=timeout) as resp:
                status_code = int(getattr(resp, 'status', 200))
                if not (200 <= status_code < 300):
                    raise RuntimeError(f'Future AGI export failed with HTTP {status_code}.')
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f'Future AGI export failed with HTTP {exc.code}.') from exc
        report['mode'] = 'live_exported'
        report['network_called'] = True
        report['export_status'] = f'exported_http_{status_code}'

    return report


def write_future_agi_report(out_dir: str | Path, report: dict) -> Path:
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    out_file = dest / 'future_agi_eval_report.json'
    out_file.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return out_file
