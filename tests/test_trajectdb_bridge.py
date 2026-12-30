import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from mcp_sec_coscientist.trace_replay import FORBIDDEN_MARKERS, replay_evaluation
from mcp_sec_coscientist.trajectdb_bridge import (
    _validate_base_url,
    run_trajectdb_eval,
    to_trajectdb_spans,
    write_trajectdb_report,
)


class TrajectDBBridgeTest(unittest.TestCase):
    def test_offline_default_and_metrics_reconcile(self):
        report = run_trajectdb_eval()
        self.assertFalse(report['network_called'])
        self.assertFalse(report['trajectdb_live'])
        self.assertEqual(report['trace_count'], 30)
        self.assertEqual(report['span_count'], 90)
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
            self.assertTrue((Path(tmp) / 'trajectdb_summary.md').is_file())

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
                    import urllib.request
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
                self.assertTrue(all(report['verification']['checks'].values()))
                self.assertEqual(len(report['db_mismatches']['FN']), 4)
                self.assertEqual(len(report['db_mismatches']['FP']), 4)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
