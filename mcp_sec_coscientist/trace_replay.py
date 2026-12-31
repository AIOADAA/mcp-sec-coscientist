"""Offline-default, strict-allowlist trace replay for MCP security checks.

Reruns the current static verifier on frozen synthetic holdout inputs and
projects each verdict into deterministic counterfactual pre-tool and post-tool
hook simulations without exporting raw configs, locations, or secrets.
"""
from __future__ import annotations

import hashlib
import json
import math
import time
from importlib.resources import files

from . import __version__
from .evaluate import _CAUSES, _confusion_metrics, _validate_live_corpus
from .experiment import run_experiments
from .hypothesize import parse_safe_json

STAGES = ('static_check', 'hook_pre', 'hook_post')
ALLOWED_SPAN_KEYS = frozenset({
    'case_id',
    'stage',
    'threat_class',
    'rule_ids',
    'expected_decision',
    'observed_decision',
    'match',
    'duration_ms',
    'evidence_sha256',
})
FORBIDDEN_MARKERS = (
    'FAKE_',
    'example.org',
    'fixture-',
    'mcpServers',
    'Authorization',
    'Bearer ',
    'sk-',
    'grk_',
    'AIza',
    'github_pat_',
)
SECRET_PREFIXES_LOWER = (
    'sk-',
    'grk_',
    'aiza',
    'github_pat_',
    'ghp_',
    'gho_',
    'ghu_',
    'ghs_',
    'ghr_',
    'akia',
    'xoxb-',
    'xoxa-',
    'xoxp-',
    'xoxr-',
    'xoxs-',
)
_STR_KEYS = ('case_id', 'stage', 'threat_class', 'expected_decision', 'observed_decision', 'evidence_sha256')
_HIGHLIGHT_IDS = ('A08', 'B09')


def validate_redacted_span(span: dict) -> dict:
    """Fail-closed allowlist and leak validator for a single replay span."""
    if not isinstance(span, dict):
        raise ValueError('Span must be a dict.')
    keys = frozenset(span.keys())
    if keys != ALLOWED_SPAN_KEYS:
        raise ValueError('Span keys must exactly match ALLOWED_SPAN_KEYS.')
    for key in _STR_KEYS:
        if not isinstance(span[key], str) or not span[key]:
            raise ValueError(f'Span field {key!r} must be a non-empty string.')
    if span['stage'] not in STAGES:
        raise ValueError('Invalid span stage.')
    rule_ids = span['rule_ids']
    if not isinstance(rule_ids, list) or not all(isinstance(r, str) and r for r in rule_ids):
        raise ValueError('rule_ids must be a list of non-empty strings.')
    if type(span['match']) is not bool:
        raise ValueError('match must be a boolean.')
    dur = span['duration_ms']
    if type(dur) not in (int, float) or not math.isfinite(dur) or dur < 0:
        raise ValueError('duration_ms must be a finite non-negative number.')

    clean = {
        'case_id': span['case_id'],
        'stage': span['stage'],
        'threat_class': span['threat_class'],
        'rule_ids': list(rule_ids),
        'expected_decision': span['expected_decision'],
        'observed_decision': span['observed_decision'],
        'match': span['match'],
        'duration_ms': round(float(dur), 4),
        'evidence_sha256': span['evidence_sha256'],
    }
    serialized = json.dumps(clean, ensure_ascii=False, separators=(',', ':'))
    for marker in FORBIDDEN_MARKERS:
        if marker in serialized:
            raise ValueError(f'Forbidden marker detected in span: {marker}')
    lower = serialized.lower()
    for prefix in SECRET_PREFIXES_LOWER:
        if prefix in lower:
            raise ValueError(f'Secret prefix detected in span: {prefix}')
    return clean


def simulate_hook_stages(case: dict, static_findings: list, *, static_ms: float = 0.0) -> list[dict]:
    """Produce 3 redacted spans pairing static findings with simulated hooks."""
    cid = case['id']
    truth = case['ground_truth']
    threat_class = case['threat_class']
    digest = hashlib.sha256(case['content'].encode('utf-8')).hexdigest()

    confirmed_rules = sorted({
        r.rule_id for r in static_findings if getattr(r, 'decision', None) == 'CONFIRMED'
    })
    detected = bool(confirmed_rules)

    stage_specs = (
        ('static_check', 'FLAG' if truth else 'ALLOW', 'FLAG' if detected else 'ALLOW', confirmed_rules, static_ms),
        ('hook_pre', 'DENY' if truth else 'ALLOW', 'DENY' if detected else 'ALLOW', [f'pre:{r}' for r in confirmed_rules], 0.05),
        ('hook_post', 'WARN' if truth else 'ALLOW', 'WARN' if detected else 'ALLOW', [f'post:{r}' for r in confirmed_rules], 0.05),
    )
    spans = []
    for stage, expected, observed, rules, dur in stage_specs:
        spans.append(validate_redacted_span({
            'case_id': cid,
            'stage': stage,
            'threat_class': threat_class,
            'rule_ids': rules,
            'expected_decision': expected,
            'observed_decision': observed,
            'match': expected == observed,
            'duration_ms': dur,
            'evidence_sha256': digest,
        }))
    return spans


def replay_evaluation(case_ids=None, *, doc_link_exemption: bool = False) -> dict:
    """Replay holdout_30.json offline and emit strict-allowlist redacted spans."""
    raw = files(__package__).joinpath('benchmarks', 'holdout_30.json').read_bytes()
    cases = _validate_live_corpus(parse_safe_json(raw), size=30)
    by_id = {c['id']: c for c in cases}

    if case_ids is None:
        selected = cases
    else:
        requested = list(case_ids)
        if not requested:
            raise ValueError('case_ids must not be empty.')
        selected = []
        seen = set()
        for cid in requested:
            if not isinstance(cid, str) or cid not in by_id:
                raise ValueError(f'Unknown holdout case id: {cid!r}')
            if cid not in seen:
                seen.add(cid)
                selected.append(by_id[cid])

    spans = []
    pairs = []
    highlights = []
    stage_totals = {stage: 0 for stage in STAGES}
    stage_matches = {stage: 0 for stage in STAGES}

    for case in selected:
        t0 = time.perf_counter()
        findings, predicted = run_experiments(
            case['content'],
            kind=case['kind'],
            doc_link_exemption=doc_link_exemption,
        )
        static_ms = (time.perf_counter() - t0) * 1000.0
        truth = case['ground_truth']
        pairs.append((truth, predicted))
        case_spans = simulate_hook_stages(case, findings, static_ms=static_ms)
        span_prediction = case_spans[0]['observed_decision'] == 'FLAG'
        if span_prediction != predicted:
            raise ValueError(f'Static prediction and replay verdict disagree for {case["id"]}.')
        spans.extend(case_spans)
        for sp in case_spans:
            stage_totals[sp['stage']] += 1
            if sp['match']:
                stage_matches[sp['stage']] += 1

        if case['id'] in _HIGHLIGHT_IDS:
            outcome = ('T' if truth == predicted else 'F') + ('P' if predicted else 'N')
            static_sp = case_spans[0]
            highlights.append({
                'case_id': case['id'],
                'outcome': outcome,
                'threat_class': case['threat_class'],
                'expected_decision': static_sp['expected_decision'],
                'observed_decision': static_sp['observed_decision'],
                'rule_ids': list(static_sp['rule_ids']),
                'note': _CAUSES.get(case['threat_class'], 'Deterministic policy check outcome.'),
            })

    stage_match_rates = {
        stage: round(stage_matches[stage] / stage_totals[stage], 4) if stage_totals[stage] else None
        for stage in STAGES
    }
    return {
        'version': __version__,
        'selected_cases': [c['id'] for c in selected],
        'static_metrics': _confusion_metrics(pairs),
        'stage_match_rates': stage_match_rates,
        'timing_provenance': {
            'static_check': 'measured_perf_counter',
            'hook_pre': 'simulated_constant',
            'hook_post': 'simulated_constant',
        },
        'highlights': highlights,
        'export_enabled': False,
        'spans': spans,
    }


def build_future_agi_payload(report: dict) -> dict:
    """Format validated redacted spans for Future AGI trace ingestion offline."""
    if not isinstance(report, dict) or not isinstance(report.get('spans'), list):
        raise ValueError('Invalid replay report.')
    grouped: dict[str, list[dict]] = {}
    for span in report['spans']:
        clean = validate_redacted_span(span)
        grouped.setdefault(clean['case_id'], []).append(clean)
    return {
        'schema': 'future-agi-trace-replay/v1',
        'network_called': False,
        'trace_count': len(grouped),
        'traces': [{'trace_id': cid, 'spans': items} for cid, items in grouped.items()],
    }
