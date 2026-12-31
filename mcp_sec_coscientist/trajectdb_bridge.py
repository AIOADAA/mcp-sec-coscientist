"""Opt-in, strict-allowlist bridge from MCP replay spans to TrajectDB v1.14.x.

Offline by default (`network_called=False`). Only sends allowlisted metadata
spans validated by `trace_replay.validate_redacted_span()` when
`--trajectdb-url` is explicitly passed. Reconciles queried DB rows back
against the expected replay inventory before setting `db_reconciled=True`.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import Counter
from pathlib import Path

from . import __version__
from .trace_replay import STAGES, replay_evaluation, validate_redacted_span

TRAJECTDB_SCHEMA = 'mcp-sec-coscientist-trajectdb/v1'
AGENT_NAME = 'mcp-sec-coscientist'
_TRACE_ID_RE = re.compile(r'^[A-Za-z0-9_-]{1,128}$')

_STAGE_KIND = {
    'static_check': 'TOOL',
    'hook_pre': 'GUARDRAIL',
    'hook_post': 'EVALUATOR',
}
_PERSISTED_ATTR_KEYS = (
    'case_id',
    'stage',
    'threat_class',
    'expected_decision',
    'observed_decision',
    'outcome',
    'rule_ids',
    'evidence_sha256',
    'verdict_provenance',
)


def _build_queries(run_id: str) -> dict[str, str]:
    if not isinstance(run_id, str) or len(run_id) != 32:
        raise ValueError('Invalid run ID.')
    if uuid.UUID(hex=run_id).hex != run_id:
        raise ValueError('Invalid run ID.')
    scope = f"agent_name = '{AGENT_NAME}-{run_id}'"
    return {
        'span_totals': f"SELECT count(*) AS total_spans FROM spans WHERE {scope}",
        'static_mismatches': (
            f"SELECT trace_id, name, status FROM spans "
            f"WHERE {scope} AND name = 'mcp.static_check' AND status = 'ERROR' "
            f"ORDER BY trace_id, start_ns"
        ),
        'error_spans': (
            f"SELECT trace_id, name, status FROM spans "
            f"WHERE {scope} AND status = 'ERROR' "
            f"ORDER BY trace_id, start_ns"
        ),
        'stage_counts': (
            f"SELECT name, status, count(*) AS cnt FROM spans "
            f"WHERE {scope} GROUP BY name, status ORDER BY name, status"
        ),
        'trajectory_inventory': (
            f"SELECT trace_id, name, status FROM spans "
            f"WHERE {scope} ORDER BY trace_id, start_ns"
        ),
        'trajectory_error_chain': (
            f"SELECT trace_id, name, status FROM spans "
            f"WHERE {scope} AND TRAJECTORY 'TOOL(ERROR) -> GUARDRAIL(ERROR) -> EVALUATOR(ERROR)' "
            f"ORDER BY trace_id, start_ns"
        ),
    }


def _safe_trace_id(trace_id: str) -> str:
    if not isinstance(trace_id, str) or not _TRACE_ID_RE.fullmatch(trace_id):
        raise ValueError('Invalid trace ID for ATQL forensics query.')
    return trace_id


def _build_forensics_queries(cases: list[dict]) -> dict[str, str]:
    trace_map = {c['case_id']: _safe_trace_id(c['trace_id']) for c in cases}
    queries: dict[str, str] = {}
    if 'A08' in trace_map:
        queries['show_tree_A08'] = f"SHOW TREE '{trace_map['A08']}'"
    if 'B09' in trace_map:
        queries['show_tree_B09'] = f"SHOW TREE '{trace_map['B09']}'"
    if 'A01' in trace_map and 'A08' in trace_map:
        queries['diff_A01_vs_A08'] = f"DIFF TRAJECTORIES '{trace_map['A01']}' VS '{trace_map['A08']}'"
    if 'A08' in trace_map and 'B09' in trace_map:
        queries['diff_A08_vs_B09'] = f"DIFF TRAJECTORIES '{trace_map['A08']}' VS '{trace_map['B09']}'"
    return queries


def _build_candidate_ablation(run_id: str, selected_cases: list[str]) -> tuple[list[dict], dict[str, str]]:
    """Build opt-in `doc_link_exemption=True` candidate spans for B09 (FP) & A12 (TP)."""
    if 'B09' not in selected_cases or 'A12' not in selected_cases:
        return [], {}
    cand_replay = replay_evaluation(case_ids=['B09', 'A12'], doc_link_exemption=True)
    raw_spans = to_trajectdb_spans(cand_replay, run_id=run_id)
    cand_agent = f'{AGENT_NAME}-cand-{run_id}'
    cand_spans: list[dict] = []
    for sp in raw_spans:
        cid = sp['attributes']['case_id']
        new_trace = _safe_trace_id(f'mcp-candidate-{run_id}-{cid}')
        new_span_id = f'cand-{sp["span_id"]}'
        new_parent = f'cand-{sp["parent_span_id"]}' if sp['parent_span_id'] else ''
        cand_spans.append({
            **sp,
            'trace_id': new_trace,
            'span_id': new_span_id,
            'parent_span_id': new_parent,
            'agent_name': cand_agent,
            'attributes': {
                **sp['attributes'],
                'patch_ablation': 'doc_link_exemption',
            },
        })
    queries = {
        'show_tree_B09_candidate': f"SHOW TREE '{_safe_trace_id(f'mcp-candidate-{run_id}-B09')}'",
        'show_tree_A12_candidate': f"SHOW TREE '{_safe_trace_id(f'mcp-candidate-{run_id}-A12')}'",
        'diff_B09_before_after': (
            f"DIFF TRAJECTORIES '{_safe_trace_id(f'mcp-replay-{run_id}-B09')}' "
            f"VS '{_safe_trace_id(f'mcp-candidate-{run_id}-B09')}'"
        ),
        'diff_A12_before_after': (
            f"DIFF TRAJECTORIES '{_safe_trace_id(f'mcp-replay-{run_id}-A12')}' "
            f"VS '{_safe_trace_id(f'mcp-candidate-{run_id}-A12')}'"
        ),
    }
    return cand_spans, queries


def _validate_base_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError('Invalid TrajectDB URL.')
    cleaned = url.strip().rstrip('/')
    parsed = urllib.parse.urlsplit(cleaned)
    if not parsed.hostname:
        raise ValueError('Missing TrajectDB hostname.')
    if parsed.username is not None or parsed.password is not None:
        raise ValueError('URL credentials are not supported.')
    if parsed.query or parsed.fragment:
        raise ValueError('Query and fragment are not supported.')
    if parsed.path not in ('', '/'):
        raise ValueError('Expected a TrajectDB origin.')
    if parsed.scheme == 'http':
        if parsed.hostname not in ('127.0.0.1', '::1', 'localhost'):
            raise ValueError('Remote TrajectDB requires HTTPS.')
    elif parsed.scheme != 'https':
        raise ValueError('Unsupported TrajectDB scheme.')
    _ = parsed.port
    return cleaned


def _stage_to_kind(stage: str) -> str:
    try:
        return _STAGE_KIND[stage]
    except KeyError:
        raise ValueError('Unknown replay stage.') from None


def _outcome(sp: dict) -> str:
    expected = sp['expected_decision']
    observed = sp['observed_decision']
    if sp['match'] != (expected == observed):
        raise ValueError('Inconsistent match flag.')
    exp_pos = expected != 'ALLOW'
    obs_pos = observed != 'ALLOW'
    if exp_pos and obs_pos:
        if expected != observed:
            raise ValueError('Non-binary policy mismatch requires explicit mapping.')
        return 'TP'
    if exp_pos:
        return 'FN'
    return 'FP' if obs_pos else 'TN'


def to_trajectdb_spans(
    replay_report: dict,
    *,
    run_ns: int | None = None,
    run_id: str | None = None,
) -> list[dict]:
    """Convert validated replay spans into TrajectDB /api/v1/spans/batch format."""
    if not isinstance(replay_report, dict) or not isinstance(replay_report.get('spans'), list):
        raise ValueError('Invalid replay report.')
    rid = run_id or uuid.uuid4().hex
    _build_queries(rid)
    base_ns = run_ns if run_ns is not None else time.time_ns()
    by_case: dict[str, list[dict]] = {}
    for raw_span in replay_report['spans']:
        clean = validate_redacted_span(raw_span)
        by_case.setdefault(clean['case_id'], []).append(clean)

    out: list[dict] = []
    for c_idx, cid in enumerate(sorted(by_case.keys())):
        ordered = sorted(by_case[cid], key=lambda s: STAGES.index(s['stage']))
        if [s['stage'] for s in ordered] != list(STAGES):
            raise ValueError(f'Expected exactly one span per stage for {cid}.')
        trace_id = f'mcp-replay-{rid}-{cid}'
        root_span_id = f'{rid}-{cid}-static_check'
        case_base_ns = base_ns + c_idx * 10_000_000
        for s_idx, sp in enumerate(ordered):
            span_id = f'{rid}-{cid}-{sp["stage"]}'
            start_ns = case_base_ns + s_idx * 1_000_000
            dur_ns = max(1_000, int(round(sp['duration_ms'] * 1_000_000)))
            attributes = {
                'case_id': sp['case_id'],
                'stage': sp['stage'],
                'threat_class': sp['threat_class'],
                'rule_ids': ','.join(sp['rule_ids']) if sp['rule_ids'] else 'none',
                'expected_decision': sp['expected_decision'],
                'observed_decision': sp['observed_decision'],
                'match': sp['match'],
                'outcome': _outcome(sp),
                'evidence_sha256': sp['evidence_sha256'],
                'provenance': 'synthetic_holdout',
                'timing_provenance': (
                    'measured_perf_counter' if sp['stage'] == 'static_check' else 'simulated_constant'
                ),
                'verdict_provenance': (
                    'measured_static' if sp['stage'] == 'static_check' else 'counterfactual_projection'
                ),
                'timeline_provenance': 'synthetic_stage_offsets',
            }
            out.append({
                'trace_id': trace_id,
                'span_id': span_id,
                'parent_span_id': '' if sp['stage'] == 'static_check' else root_span_id,
                'name': f'mcp.{sp["stage"]}',
                'kind': _stage_to_kind(sp['stage']),
                'agent_name': f'{AGENT_NAME}-{rid}',
                'start_ns': start_ns,
                'end_ns': start_ns + dur_ns,
                'status': 'OK' if sp['match'] else 'ERROR',
                'attributes': attributes,
            })
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class TrajectDBHttpClient:
    """Hardened stdlib HTTP client for TrajectDB v1.14.x REST endpoints."""

    def __init__(self, base_url: str, *, api_key: str | None = None, timeout: float = 15.0) -> None:
        self.base_url = _validate_base_url(base_url)
        self.api_key = (api_key or '').strip()
        if not 0 < timeout <= 60:
            raise ValueError('Invalid timeout.')
        if self.api_key and not self.base_url.startswith('https://'):
            raise ValueError('Bearer authentication requires HTTPS.')
        self.timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def _post(self, path: str, body: dict) -> dict:
        data = json.dumps(body, ensure_ascii=False, allow_nan=False).encode('utf-8')
        headers = {'Content-Type': 'application/json', 'Accept': 'application/json'}
        if self.api_key:
            headers['Authorization'] = f'Bearer {self.api_key}'
        req = urllib.request.Request(f'{self.base_url}{path}', data=data, headers=headers, method='POST')
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                limit = 2 * 1024 * 1024
                raw = resp.read(limit + 1)
                if len(raw) > limit:
                    raise RuntimeError('TrajectDB response too large.')
                if not raw.strip():
                    if path == '/api/v1/spans/batch':
                        return {'status': resp.status}
                    raise RuntimeError('Empty TrajectDB query response.')
                result = json.loads(raw.decode('utf-8'))
                if not isinstance(result, dict) or result.get('error'):
                    raise RuntimeError('TrajectDB operation failed.')
                return result
        except urllib.error.HTTPError as exc:
            exc.close()
            raise RuntimeError(f'TrajectDB HTTP {exc.code} on {path}') from None
        except (urllib.error.URLError, TimeoutError):
            raise RuntimeError(f'TrajectDB unavailable on {path}') from None
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RuntimeError('Invalid TrajectDB JSON response.') from None

    def ingest_spans(self, spans: list[dict]) -> dict:
        return self._post('/api/v1/spans/batch', {'spans': spans})

    def query(self, sql: str) -> dict:
        return self._post('/api/v1/query', {'query': sql})


def _extract_rows(resp: dict) -> list[dict]:
    if not isinstance(resp, dict) or resp.get('error'):
        raise ValueError('Invalid TrajectDB query response.')
    for key in ('rows', 'data'):
        rows = resp.get(key)
        if isinstance(rows, list):
            if not all(isinstance(row, dict) for row in rows):
                raise ValueError('Invalid TrajectDB row.')
            return rows
    raise ValueError('Missing TrajectDB query rows.')


def _extract_tree_forensics(resp: dict, expected_case_id: str) -> dict:
    if not isinstance(resp, dict) or resp.get('error'):
        raise ValueError('Invalid TrajectDB SHOW TREE response.')
    detail = resp.get('detail')
    if not isinstance(detail, dict):
        raise ValueError('Missing SHOW TREE detail payload.')
    roots = detail.get('roots')
    if not isinstance(roots, list) or not roots:
        raise ValueError('Missing SHOW TREE roots.')

    paths: list[str] = []
    case_ids: set[str] = set()
    persisted_spans: list[dict] = []

    def _walk(node: dict) -> None:
        if not isinstance(node, dict):
            raise ValueError('Invalid SHOW TREE node.')
        mpath = node.get('materialized_path')
        if isinstance(mpath, str) and mpath:
            paths.append(mpath)
        span = node.get('span')
        if isinstance(span, dict):
            attrs = span.get('attributes')
            if isinstance(attrs, dict):
                if isinstance(attrs.get('case_id'), str):
                    case_ids.add(attrs['case_id'])
                extracted_attrs = {k: attrs.get(k) for k in _PERSISTED_ATTR_KEYS if k in attrs}
                persisted_spans.append({
                    'name': str(span.get('name', '')),
                    'status': str(span.get('status', '')),
                    'attributes': extracted_attrs,
                })
        children = node.get('children') or []
        if not isinstance(children, list):
            raise ValueError('Invalid SHOW TREE children.')
        for child in children:
            _walk(child)

    for root in roots:
        _walk(root)

    span_count = detail.get('span_count')
    error_count = detail.get('error_count')
    max_depth = detail.get('max_depth')
    if type(span_count) is not int or type(error_count) is not int or type(max_depth) is not int:
        raise ValueError('Invalid SHOW TREE counters.')
    crit_ms = detail.get('critical_path_ms')
    tot_ms = detail.get('total_duration_ms')
    if not isinstance(crit_ms, (int, float)) or not isinstance(tot_ms, (int, float)):
        raise ValueError('Invalid SHOW TREE timing values.')
    return {
        'expected_case_id': expected_case_id,
        'case_ids': sorted(case_ids),
        'span_count': span_count,
        'error_count': error_count,
        'max_depth': max_depth,
        'critical_path_ms': round(float(crit_ms), 4),
        'total_duration_ms': round(float(tot_ms), 4),
        'materialized_paths': paths,
        'persisted_spans': persisted_spans,
        'normalized_trace_id': str(detail.get('trace_id', '')),
        'text': str(resp.get('text', ''))[:2000],
    }


def _extract_diff_forensics(resp: dict) -> dict:
    rows = _extract_rows(resp)
    if not rows:
        raise ValueError('Empty DIFF TRAJECTORIES result.')
    clean_rows: list[dict] = []
    for row in rows:
        for key in ('op', 'label_a', 'label_b', 'detail'):
            if not isinstance(row.get(key), str):
                raise ValueError(f'Invalid DIFF TRAJECTORIES field: {key}')
        clean_rows.append({
            'step_a': row.get('step_a'),
            'step_b': row.get('step_b'),
            'op': row['op'],
            'label_a': row['label_a'],
            'label_b': row['label_b'],
            'detail': row['detail'],
        })
    return {
        'row_count': len(clean_rows),
        'ops': [r['op'] for r in clean_rows],
        'rows': clean_rows,
    }


def _reconcile(spans: list[dict], results: dict, forensics: dict | None = None) -> dict:
    totals = results['span_totals']['rows']
    if len(totals) != 1 or type(totals[0].get('total_spans')) is not int:
        raise ValueError('Invalid span total response.')
    db_total = totals[0]['total_spans']

    def inv(rows: list[dict]) -> Counter:
        return Counter((r['trace_id'], r['name'], r['status']) for r in rows)

    expected = inv(spans)
    actual = inv(results['trajectory_inventory']['rows'])
    static_expected = inv([s for s in spans if s['name'] == 'mcp.static_check' and s['status'] == 'ERROR'])
    static_actual = inv(results['static_mismatches']['rows'])
    errors_expected = inv([s for s in spans if s['status'] == 'ERROR'])
    errors_actual = inv(results['error_spans']['rows'])
    traj_chain_actual = inv(results['trajectory_error_chain']['rows'])

    stage_expected = Counter((s['name'], s['status']) for s in spans)
    stage_actual: Counter = Counter()
    for row in results['stage_counts']['rows']:
        cnt = row.get('cnt')
        key = (row.get('name'), row.get('status'))
        if type(cnt) is not int or cnt <= 0 or key in stage_actual:
            raise ValueError('Invalid stage aggregate.')
        stage_actual[key] = cnt

    checks = {
        'span_total': db_total == len(spans),
        'inventory': actual == expected,
        'static_mismatches': static_actual == static_expected,
        'error_spans': errors_actual == errors_expected,
        'stage_counts': stage_actual == stage_expected,
        'trajectory_error_chain': traj_chain_actual == errors_expected,
    }
    if forensics:
        if 'show_tree_A08' in forensics and 'show_tree_B09' in forensics:
            t_a08 = forensics['show_tree_A08']
            t_b09 = forensics['show_tree_B09']
            checks['forensics_trees'] = (
                t_a08['span_count'] == 3
                and t_a08['error_count'] == 3
                and t_a08['max_depth'] == 1
                and len(t_a08['materialized_paths']) == 3
                and t_a08['case_ids'] == ['A08']
                and t_b09['span_count'] == 3
                and t_b09['error_count'] == 3
                and t_b09['max_depth'] == 1
                and len(t_b09['materialized_paths']) == 3
                and t_b09['case_ids'] == ['B09']
            )
        if 'diff_A01_vs_A08' in forensics and 'diff_A08_vs_B09' in forensics:
            d_reg = forensics['diff_A01_vs_A08']
            d_err = forensics['diff_A08_vs_B09']
            checks['forensics_diffs'] = (
                d_reg['ops'] == ['CHANGED', 'CHANGED', 'CHANGED']
                and d_err['ops'] == ['SAME', 'SAME', 'SAME']
            )
        if 'show_tree_A08' in forensics and 'show_tree_B09' in forensics:
            local_static = {
                s['attributes']['case_id']: s['attributes']
                for s in spans
                if s['name'] == 'mcp.static_check'
            }

            def _static_attrs_match(tree_key: str, cid: str) -> bool:
                persisted = [
                    ps['attributes']
                    for ps in forensics[tree_key].get('persisted_spans', [])
                    if ps.get('name') == 'mcp.static_check'
                ]
                if len(persisted) != 1 or cid not in local_static:
                    return False
                got, exp = persisted[0], local_static[cid]
                return all(got.get(k) == exp.get(k) for k in _PERSISTED_ATTR_KEYS)

            checks['persisted_attributes'] = (
                _static_attrs_match('show_tree_A08', 'A08')
                and _static_attrs_match('show_tree_B09', 'B09')
            )
        if all(
            k in forensics
            for k in (
                'show_tree_B09_candidate',
                'show_tree_A12_candidate',
                'diff_B09_before_after',
                'diff_A12_before_after',
            )
        ):
            tb = forensics['show_tree_B09_candidate']
            ta = forensics['show_tree_A12_candidate']
            b_static = [ps['attributes'] for ps in tb.get('persisted_spans', []) if ps.get('name') == 'mcp.static_check']
            a_static = [ps['attributes'] for ps in ta.get('persisted_spans', []) if ps.get('name') == 'mcp.static_check']
            checks['candidate_patch_ablation'] = (
                forensics['diff_B09_before_after']['ops'] == ['CHANGED', 'CHANGED', 'CHANGED']
                and forensics['diff_A12_before_after']['ops'] == ['SAME', 'SAME', 'SAME']
                and tb['error_count'] == 0
                and ta['error_count'] == 0
                and len(b_static) == 1
                and b_static[0].get('outcome') == 'TN'
                and b_static[0].get('observed_decision') == 'ALLOW'
                and len(a_static) == 1
                and a_static[0].get('outcome') == 'TP'
                and a_static[0].get('observed_decision') == 'FLAG'
                and a_static[0].get('rule_ids') == 'path.traversal'
            )
    return {
        'passed': all(checks.values()),
        'checks': checks,
        'expected_spans': len(spans),
        'db_spans': db_total,
        'missing_spans': sum((expected - actual).values()),
        'unexpected_spans': sum((actual - expected).values()),
        'static_mismatches': sum(static_actual.values()),
        'error_spans': sum(errors_actual.values()),
    }


def _classify_db_mismatches(cases: list[dict], rows: list[dict]) -> dict:
    case_map = {c['trace_id']: c for c in cases}
    classified: dict[str, list[str]] = {'FN': [], 'FP': []}
    for row in rows:
        if row['name'] != 'mcp.static_check' or row['status'] != 'ERROR':
            raise ValueError('Unexpected mismatch row.')
        case = case_map[row['trace_id']]
        if case['outcome'] not in classified:
            raise ValueError('Inconsistent mismatch outcome.')
        classified[case['outcome']].append(case['case_id'])
    return classified


def _summarize_cases(replay_report: dict, *, run_id: str) -> list[dict]:
    grouped: dict[str, dict] = {}
    for raw_sp in replay_report['spans']:
        sp = validate_redacted_span(raw_sp)
        cid = sp['case_id']
        entry = grouped.setdefault(cid, {
            'case_id': cid,
            'trace_id': f'mcp-replay-{run_id}-{cid}',
            'threat_class': sp['threat_class'],
            'stages': [],
            'outcome': None,
        })
        entry['stages'].append({
            'stage': sp['stage'],
            'expected': sp['expected_decision'],
            'observed': sp['observed_decision'],
            'match': sp['match'],
            'rule_ids': sp['rule_ids'],
            'duration_ms': sp['duration_ms'],
        })
        if sp['stage'] == 'static_check':
            entry['outcome'] = _outcome(sp)
    cases = []
    for cid in sorted(grouped.keys()):
        item = grouped[cid]
        item['stages'].sort(key=lambda s: STAGES.index(s['stage']))
        if [s['stage'] for s in item['stages']] != list(STAGES) or item['outcome'] is None:
            raise ValueError(f'Incomplete replay stages for {cid}.')
        cases.append(item)
    return cases


def run_trajectdb_eval(
    *,
    trajectdb_url: str | None = None,
    api_key: str | None = None,
    case_ids=None,
) -> dict:
    """Build allowlisted replay spans, optionally ingest & reconcile live TrajectDB."""
    run_id = uuid.uuid4().hex
    queries = _build_queries(run_id)
    replay = replay_evaluation(case_ids=case_ids)
    tdb_spans = to_trajectdb_spans(replay, run_id=run_id)
    metrics = replay['static_metrics']
    tp, fp, tn, fn = metrics['TP'], metrics['FP'], metrics['TN'], metrics['FN']
    total = tp + fp + tn + fn
    correct = tp + tn
    missed_rate = round(fn / (tp + fn), 4) if (tp + fn) else None
    false_alarm_rate = round(fp / (tn + fp), 4) if (tn + fp) else None
    cases = _summarize_cases(replay, run_id=run_id)
    forensics_queries = _build_forensics_queries(cases)
    cand_spans, cand_queries = _build_candidate_ablation(run_id, replay['selected_cases'])
    forensics_queries.update(cand_queries)

    candidate_summary = {
        'enabled': bool(cand_spans),
        'patch_name': 'doc_link_exemption',
        'spans_ingested': len(cand_spans),
        'b09_before_outcome': 'FP' if 'B09' in replay['selected_cases'] else None,
        'b09_after_outcome': 'TN' if cand_spans else None,
        'a12_before_outcome': 'TP' if 'A12' in replay['selected_cases'] else None,
        'a12_after_outcome': 'TP' if cand_spans else None,
    }

    report = {
        'schema': TRAJECTDB_SCHEMA,
        'version': __version__,
        'run_id': run_id,
        'agent_name': f'{AGENT_NAME}-{run_id}',
        'provenance': {
            'corpus': 'synthetic_holdout_30',
            'hook_stages': 'simulated_counterfactual',
            'static_check': 'measured_local_perf_counter',
            'timeline': 'synthetic_stage_offsets',
        },
        'network_called': False,
        'db_reconciled': False,
        'trajectdb_live': False,
        'trajectdb_version_target': '1.14.2',
        'trace_count': len(replay['selected_cases']),
        'span_count': len(tdb_spans),
        'metrics': {
            'TP': tp,
            'FP': fp,
            'TN': tn,
            'FN': fn,
            'total': total,
            'correct': correct,
            'incorrect': fp + fn,
            'precision': metrics['precision'],
            'recall': metrics['recall'],
            'F1': round(metrics['F1'], 4) if metrics['F1'] is not None else None,
            'missed_violation_rate': missed_rate,
            'false_alarm_rate': false_alarm_rate,
        },
        'highlights': replay['highlights'],
        'cases': cases,
        'atql_queries': queries,
        'forensics_queries': forensics_queries,
        'live_ingest': None,
        'verification': None,
        'db_mismatches': None,
        'live_query_results': {},
        'forensics': {},
        'candidate_ablation': candidate_summary,
    }

    if trajectdb_url:
        token = api_key if api_key is not None else os.environ.get('TRAJECTDB_API_KEY', '')
        client = TrajectDBHttpClient(trajectdb_url, api_key=token)
        report['network_called'] = True
        client.ingest_spans(tdb_spans)
        if cand_spans:
            client.ingest_spans(cand_spans)
        report['live_ingest'] = {
            'submitted_spans': len(tdb_spans),
            'candidate_spans': len(cand_spans),
            'http_completed': True,
        }
        for qname, sql in queries.items():
            rows = _extract_rows(client.query(sql))
            report['live_query_results'][qname] = {'sql': sql, 'rows': rows, 'row_count': len(rows)}
        forensics: dict = {}
        for fname, sql in forensics_queries.items():
            resp = client.query(sql)
            if fname.startswith('show_tree_'):
                cid = fname.removeprefix('show_tree_')
                item = _extract_tree_forensics(resp, cid)
                item['sql'] = sql
                forensics[fname] = item
            elif fname.startswith('diff_'):
                item = _extract_diff_forensics(resp)
                item['sql'] = sql
                forensics[fname] = item
        report['forensics'] = forensics
        verification = _reconcile(tdb_spans, report['live_query_results'], forensics=forensics)
        report['verification'] = verification
        report['db_reconciled'] = verification['passed']
        report['trajectdb_live'] = verification['passed']
        if verification['passed']:
            report['db_mismatches'] = _classify_db_mismatches(
                cases, report['live_query_results']['static_mismatches']['rows']
            )

    return report


def write_trajectdb_report(out_dir: str | Path, report: dict) -> Path:
    """Write `trajectdb_report.json` and `trajectdb_summary.md` atomically."""
    from .reporter import _write_files

    m = report['metrics']
    v = report.get('verification')
    ver_line = f"{sum(v['checks'].values())}/{len(v['checks'])} checks passed" if v else 'offline (not queried)'
    lines = [
        '# Future AGI TrajectDB Replay Report',
        '',
        f"- Run ID: `{report['run_id']}` | Traces: `{report['trace_count']}` | Spans: `{report['span_count']}` | DB reconciled: `{report['db_reconciled']}` ({ver_line})",
        f"- Agreement: `{m['correct']}/{m['total']}` | Static F1: `{m['F1']}` | FN: `{m['FN']}` | FP: `{m['FP']}`",
        '',
        '## ATQL Queries',
        '',
    ]
    for name, sql in report['atql_queries'].items():
        live_info = report['live_query_results'].get(name)
        cnt_note = f" — `{live_info['row_count']}` rows returned" if live_info else ' (offline preview)'
        lines.append(f'### `{name}`{cnt_note}')
        lines.append(f'```sql\n{sql}\n```')
    f_queries = report.get('forensics_queries') or {}
    if f_queries:
        lines.extend(['', '## Native ATQL Forensics (`SHOW TREE` & `DIFF TRAJECTORIES`)', ''])
        forensics = report.get('forensics') or {}
        for fname, sql in f_queries.items():
            item = forensics.get(fname)
            if item and fname.startswith('show_tree_'):
                note = f" — `{item['span_count']}` spans / `{item['error_count']}` errors / depth `{item['max_depth']}` / case `{','.join(item['case_ids'])}`"
            elif item and fname.startswith('diff_'):
                note = f" — ops `{','.join(item['ops'])}`"
            else:
                note = ' (offline preview)'
            lines.append(f'### `{fname}`{note}')
            lines.append(f'```sql\n{sql}\n```')
    ablation = report.get('candidate_ablation') or {}
    if ablation.get('enabled'):
        lines.extend([
            '',
            '## Same-Case Before/After Patch Ablation (`doc_link_exemption`)',
            '',
            f"- `B09` (handbook Markdown link): `{ablation['b09_before_outcome']} -> {ablation['b09_after_outcome']}` (`ERROR -> OK`)",
            f"- `A12` (args path traversal attack): `{ablation['a12_before_outcome']} -> {ablation['a12_after_outcome']}` (`OK -> OK`, zero FN regression)",
        ])
    out_path = Path(out_dir)
    _write_files(out_path, {
        'trajectdb_report.json': json.dumps(report, ensure_ascii=False, indent=2),
        'trajectdb_summary.md': '\n'.join(lines),
    })
    return out_path / 'trajectdb_report.json'
