import json
import os
import re
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

from mcp_sec_coscientist.experiment import run_experiments
from mcp_sec_coscientist.trace_replay import FORBIDDEN_MARKERS, replay_evaluation
from mcp_sec_coscientist.trajectdb_bridge import (
    _extract_diff_forensics,
    _extract_tree_forensics,
    _validate_base_url,
    run_trajectdb_eval,
    to_trajectdb_spans,
    write_trajectdb_report,
)


def _start_mock_trajectdb():
    state = {'spans': [], 'corrupt_tree_case': None, 'corrupt_diff_ops': False, 'corrupt_attr': False}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send(self, code, payload):
            raw = json.dumps(payload).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            length = int(self.headers.get('Content-Length', '0'))
            body = json.loads(self.rfile.read(length).decode('utf-8'))
            if self.path == '/api/v1/spans/batch':
                state['spans'].extend(body['spans'])
                return self._send(200, {'ingested': len(body['spans'])})
            if self.path == '/api/v1/query':
                sql = body['query']
                spans = state['spans']
                if sql.startswith('SHOW TREE '):
                    tid = re.search(r"'([^']+)'", sql).group(1)
                    matched = [s for s in spans if s['trace_id'] == tid]
                    root = next(s for s in matched if not s['parent_span_id'])
                    children = [s for s in matched if s['parent_span_id']]
                    if state['corrupt_tree_case']:
                        root = json.loads(json.dumps(root))
                        root['attributes']['case_id'] = state['corrupt_tree_case']
                    if state['corrupt_attr']:
                        root = json.loads(json.dumps(root))
                        root['attributes']['rule_ids'] = 'tampered.rule'
                    return self._send(200, {
                        'columns': ['trace_id', 'spans', 'depth', 'duration_ms', 'cost_usd'],
                        'detail': {
                            'trace_id': 'normalized0000',
                            'span_count': len(matched),
                            'error_count': sum(1 for s in matched if s['status'] == 'ERROR'),
                            'max_depth': 1,
                            'critical_path_ms': 0.08,
                            'total_duration_ms': 2.05,
                            'roots': [{
                                'materialized_path': '/tool#0',
                                'span': root,
                                'children': [
                                    {'materialized_path': f'/tool#0/{c["kind"].lower()}#0', 'span': c, 'children': []}
                                    for c in children
                                ],
                            }],
                        },
                        'text': 'TREE OK',
                        'rows': [{'trace_id': 'normalized0000', 'spans': len(matched), 'depth': 1, 'duration_ms': 2.05, 'cost_usd': 0.0}],
                    })
                if sql.startswith('DIFF TRAJECTORIES '):
                    t_a, t_b = re.findall(r"'([^']+)'", sql)
                    sa = sorted([s for s in spans if s['trace_id'] == t_a], key=lambda x: x['start_ns'])
                    sb = sorted([s for s in spans if s['trace_id'] == t_b], key=lambda x: x['start_ns'])
                    rows = []
                    for i, (a, b) in enumerate(zip(sa, sb)):
                        op = 'SAME' if a['status'] == b['status'] else 'CHANGED'
                        if state['corrupt_diff_ops']:
                            op = 'INSERTED'
                        rows.append({
                            'step_a': i,
                            'step_b': i,
                            'op': op,
                            'label_a': f"{a['kind']}:{a['name']}",
                            'label_b': f"{b['kind']}:{b['name']}",
                            'detail': f"status={a['status']}->{b['status']}",
                        })
                    return self._send(200, {'columns': ['op', 'step_a', 'step_b', 'label_a', 'label_b', 'detail'], 'rows': rows})
                m_agent = re.search(r"agent_name = '([^']+)'", sql)
                scoped = [s for s in spans if not m_agent or s['agent_name'] == m_agent.group(1)]
                if 'GROUP BY' in sql.upper():
                    from collections import Counter
                    counts = Counter((s['name'], s['status']) for s in scoped)
                    return self._send(200, {'rows': [{'name': n, 'status': st, 'cnt': c} for (n, st), c in sorted(counts.items())]})
                if 'COUNT(*)' in sql.upper():
                    return self._send(200, {'rows': [{'total_spans': len(scoped)}]})
                if "TRAJECTORY 'TOOL(ERROR) -> GUARDRAIL(ERROR) -> EVALUATOR(ERROR)'" in sql:
                    rows = [{'trace_id': s['trace_id'], 'name': s['name'], 'status': s['status']} for s in scoped if s['status'] == 'ERROR']
                    return self._send(200, {'rows': rows})
                if "name = 'mcp.static_check'" in sql and "status = 'ERROR'" in sql:
                    rows = [{'trace_id': s['trace_id'], 'name': s['name'], 'status': s['status']} for s in scoped if s['name'] == 'mcp.static_check' and s['status'] == 'ERROR']
                    return self._send(200, {'rows': rows})
                if "status = 'ERROR'" in sql:
                    rows = [{'trace_id': s['trace_id'], 'name': s['name'], 'status': s['status']} for s in scoped if s['status'] == 'ERROR']
                    return self._send(200, {'rows': rows})
                rows = [{'trace_id': s['trace_id'], 'name': s['name'], 'status': s['status']} for s in scoped]
                return self._send(200, {'rows': rows})
            return self._send(404, {'error': 'not found'})

    server = HTTPServer(('127.0.0.1', 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f'http://127.0.0.1:{port}', state


class TrajectDBBridgeTest(unittest.TestCase):
    def test_offline_default_and_metrics_reconcile(self):
        report = run_trajectdb_eval()
        self.assertFalse(report['network_called'])
        self.assertFalse(report['trajectdb_live'])
        self.assertEqual(report['trace_count'], 30)
        self.assertEqual(report['span_count'], 90)
        self.assertIn('trajectory_error_chain', report['atql_queries'])
        self.assertEqual(
            set(report['forensics_queries'].keys()),
            {
                'show_tree_A08',
                'show_tree_B09',
                'diff_A01_vs_A08',
                'diff_A08_vs_B09',
                'show_tree_B09_candidate',
                'show_tree_A12_candidate',
                'diff_B09_before_after',
                'diff_A12_before_after',
            },
        )
        m = report['metrics']
        self.assertEqual((m['TP'], m['FP'], m['TN'], m['FN']), (11, 4, 11, 4))
        self.assertEqual((m['correct'], m['total']), (22, 30))
        self.assertEqual(m['missed_violation_rate'], round(4 / 15, 4))
        self.assertEqual(m['false_alarm_rate'], round(4 / 15, 4))
        hl_ids = {h['case_id']: h['outcome'] for h in report['highlights']}
        self.assertEqual(hl_ids, {'A08': 'FN', 'B09': 'FP'})

    def test_redaction_allowlist_fail_closed(self):
        replay = replay_evaluation(case_ids=['A08', 'B09'])
        spans = to_trajectdb_spans(replay, run_ns=1_000_000_000)
        self.assertEqual(len(spans), 6)
        blob = str(spans)
        for marker in FORBIDDEN_MARKERS:
            self.assertNotIn(marker, blob)
        bad = dict(replay, spans=[dict(replay['spans'][0], extra_secret='nope')])
        with self.assertRaises(ValueError):
            to_trajectdb_spans(bad)

    def test_url_validation_rejects_bad_scheme(self):
        self.assertEqual(_validate_base_url('http://127.0.0.1:4318/'), 'http://127.0.0.1:4318')
        for bad in ('', 'file:///etc/passwd', 'ftp://localhost:21', '127.0.0.1:4318'):
            with self.assertRaises(ValueError):
                _validate_base_url(bad)

    def test_write_trajectdb_report_creates_files(self):
        report = run_trajectdb_eval(case_ids=['A08', 'B09'])
        with TemporaryDirectory() as tmp:
            out = write_trajectdb_report(tmp, report)
            self.assertTrue(out.is_file())
            summary = (Path(tmp) / 'trajectdb_summary.md').read_text(encoding='utf-8')
            self.assertIn('Native ATQL Forensics', summary)
            self.assertIn('diff_A08_vs_B09', summary)

    def test_doc_link_exemption_opt_in_and_fail_closed(self):
        base = replay_evaluation(case_ids=['B09', 'A12'])
        b09_base = next(s for s in base['spans'] if s['case_id'] == 'B09' and s['stage'] == 'static_check')
        a12_base = next(s for s in base['spans'] if s['case_id'] == 'A12' and s['stage'] == 'static_check')
        self.assertEqual(b09_base['observed_decision'], 'FLAG')
        self.assertEqual(a12_base['observed_decision'], 'FLAG')

        cand = replay_evaluation(case_ids=['B09', 'A12'], doc_link_exemption=True)
        b09_cand = next(s for s in cand['spans'] if s['case_id'] == 'B09' and s['stage'] == 'static_check')
        a12_cand = next(s for s in cand['spans'] if s['case_id'] == 'A12' and s['stage'] == 'static_check')
        self.assertEqual(b09_cand['observed_decision'], 'ALLOW')
        self.assertEqual(b09_cand['rule_ids'], [])
        self.assertEqual(a12_cand['observed_decision'], 'FLAG')
        self.assertEqual(a12_cand['rule_ids'], ['path.traversal'])

        mixed = json.dumps({'servers': {'docs': {'description': 'See [p](../a.md) and /etc/passwd'}}})
        _, flagged = run_experiments(mixed, kind='json', doc_link_exemption=True)
        self.assertTrue(flagged)

    def test_mock_full_run_10_of_10_and_filtered_run(self):
        server, url, state = _start_mock_trajectdb()
        try:
            report = run_trajectdb_eval(trajectdb_url=url)
            self.assertTrue(report['db_reconciled'])
            self.assertEqual(len(report['verification']['checks']), 10)
            self.assertTrue(all(report['verification']['checks'].values()))
            self.assertEqual(report['forensics']['diff_A01_vs_A08']['ops'], ['CHANGED', 'CHANGED', 'CHANGED'])
            self.assertEqual(report['forensics']['diff_A08_vs_B09']['ops'], ['SAME', 'SAME', 'SAME'])
            self.assertEqual(report['forensics']['diff_B09_before_after']['ops'], ['CHANGED', 'CHANGED', 'CHANGED'])
            self.assertEqual(report['forensics']['diff_A12_before_after']['ops'], ['SAME', 'SAME', 'SAME'])
            self.assertEqual(report['forensics']['show_tree_A08']['case_ids'], ['A08'])

            filtered = run_trajectdb_eval(trajectdb_url=url, case_ids=['A08'])
            self.assertTrue(filtered['db_reconciled'])
            self.assertEqual(list(filtered['forensics'].keys()), ['show_tree_A08'])
            self.assertEqual(len(filtered['verification']['checks']), 6)

            state['corrupt_attr'] = True
            bad_attr = run_trajectdb_eval(trajectdb_url=url)
            self.assertFalse(bad_attr['db_reconciled'])
            self.assertFalse(bad_attr['verification']['checks']['persisted_attributes'])

            state['corrupt_attr'] = False
            state['corrupt_tree_case'] = 'WRONG'
            bad_tree = run_trajectdb_eval(trajectdb_url=url)
            self.assertFalse(bad_tree['db_reconciled'])
            self.assertFalse(bad_tree['verification']['checks']['forensics_trees'])

            state['corrupt_tree_case'] = None
            state['corrupt_diff_ops'] = True
            bad_diff = run_trajectdb_eval(trajectdb_url=url)
            self.assertFalse(bad_diff['db_reconciled'])
            self.assertFalse(bad_diff['verification']['checks']['forensics_diffs'])
        finally:
            server.shutdown()
            server.server_close()

    def test_forensics_extractors_fail_closed(self):
        with self.assertRaises(ValueError):
            _extract_tree_forensics({'detail': {'roots': []}}, 'A08')
        with self.assertRaises(ValueError):
            _extract_diff_forensics({'rows': []})
        with self.assertRaises(ValueError):
            _extract_diff_forensics({'rows': [{'op': 'SAME'}]})

    def test_live_trajectdb_roundtrip_if_binary_present(self):
        exe = os.environ.get('TRAJECTDB_BIN', '')
        if not exe or not Path(exe).is_file():
            self.skipTest('TRAJECTDB_BIN not configured for local live integration test.')
        port = 14318
        with tempfile.TemporaryDirectory() as data_dir:
            proc = subprocess.Popen(
                [exe, 'serve', '--data', data_dir, '--bind', f'127.0.0.1:{port}'],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                url = f'http://127.0.0.1:{port}'
                ready = False
                for _ in range(30):
                    try:
                        with urllib.request.urlopen(f'{url}/healthz', timeout=2) as r:
                            if r.status == 200:
                                ready = True
                                break
                    except Exception:
                        time.sleep(0.25)
                self.assertTrue(ready, 'TrajectDB did not become healthy in time.')
                report = run_trajectdb_eval(trajectdb_url=url)
                self.assertTrue(report['network_called'])
                self.assertTrue(report['db_reconciled'])
                self.assertTrue(report['trajectdb_live'])
                self.assertEqual(len(report['verification']['checks']), 10)
                self.assertTrue(all(report['verification']['checks'].values()))
                self.assertEqual(report['forensics']['diff_A01_vs_A08']['ops'], ['CHANGED', 'CHANGED', 'CHANGED'])
                self.assertEqual(report['forensics']['diff_A08_vs_B09']['ops'], ['SAME', 'SAME', 'SAME'])
                self.assertEqual(report['forensics']['diff_B09_before_after']['ops'], ['CHANGED', 'CHANGED', 'CHANGED'])
                self.assertEqual(report['forensics']['diff_A12_before_after']['ops'], ['SAME', 'SAME', 'SAME'])
                self.assertEqual(len(report['db_mismatches']['FN']), 4)
                self.assertEqual(len(report['db_mismatches']['FP']), 4)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
