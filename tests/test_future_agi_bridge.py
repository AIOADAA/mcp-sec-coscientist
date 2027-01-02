import io
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mcp_sec_coscientist.future_agi_bridge import (
    FUTURE_AGI_SCHEMA,
    PINNED_EXPORT_PATH,
    PINNED_FUTURE_AGI_ORIGIN,
    _validate_export_url,
    build_future_agi_eval_report,
    write_future_agi_report,
)
from mcp_sec_coscientist.trace_replay import FORBIDDEN_MARKERS, validate_redacted_span


class TestFutureAgiBridge(unittest.TestCase):
    def test_offline_report_metrics_and_linkage(self):
        report = build_future_agi_eval_report()
        self.assertEqual(report['schema'], FUTURE_AGI_SCHEMA)
        self.assertEqual(report['mode'], 'offline_bundle')
        self.assertFalse(report['network_called'])
        self.assertTrue(report['allowlist_verified'])

        m = report['metrics']
        self.assertEqual(m['total_cases'], 30)
        self.assertEqual(m['baseline_spans'], 90)
        self.assertEqual(m['ablation_spans'], 6)
        self.assertEqual(m['trace_linkage_rate'], 1.0)
        self.assertAlmostEqual(m['eval_agreement_rate'], 22 / 30, places=4)
        self.assertAlmostEqual(m['guard_block_rate'], 11 / 15, places=4)
        self.assertAlmostEqual(m['guard_false_block_rate'], 4 / 15, places=4)

        b09 = report['ablation']['cases']['B09']
        a12 = report['ablation']['cases']['A12']
        self.assertEqual((b09['before_outcome'], b09['after_outcome'], b09['changed']), ('FP', 'TN', True))
        self.assertEqual((a12['before_outcome'], a12['after_outcome'], a12['changed']), ('TP', 'TP', False))

        serialized = json.dumps(report)
        for marker in FORBIDDEN_MARKERS:
            self.assertNotIn(marker, serialized)

    def test_allowlist_blocks_secret_and_extra_keys(self):
        bad_secret = {
            'case_id': 'A01',
            'stage': 'static_check',
            'threat_class': 'sk-1234567890abcdef',
            'rule_ids': ['r1'],
            'expected_decision': 'FLAG',
            'observed_decision': 'FLAG',
            'match': True,
            'duration_ms': 0.1,
            'evidence_sha256': 'a' * 64,
        }
        with self.assertRaises(ValueError):
            validate_redacted_span(bad_secret)
        extra = {**bad_secret, 'threat_class': 'ok', 'raw_prompt': 'leaked'}
        with self.assertRaises(ValueError):
            validate_redacted_span(extra)

    def test_export_url_rejects_non_https_and_unpinned_hosts(self):
        self.assertEqual(
            _validate_export_url(PINNED_FUTURE_AGI_ORIGIN + PINNED_EXPORT_PATH),
            PINNED_FUTURE_AGI_ORIGIN + PINNED_EXPORT_PATH,
        )
        for bad in (
            'http://api.futureagi.com/v1/traces',
            'https://evil.example.com/v1/traces',
            'https://api.futureagi.com/other',
            'https://user:pass@api.futureagi.com/v1/traces',
            'https://api.futureagi.com/v1/traces?token=1',
        ):
            with self.assertRaises(ValueError):
                _validate_export_url(bad)

    def test_live_export_mocked_and_requires_credentials(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                build_future_agi_eval_report(case_ids=['B09', 'A12'], export_live=True)

        class _Resp(io.BytesIO):
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): return False

        captured = {}

        class _Opener:
            def open(self, req, timeout=15.0):
                captured['url'] = req.full_url
                captured['has_keys'] = bool(req.headers.get('X-api-key')) and bool(req.headers.get('X-secret-key'))
                captured['body_len'] = len(req.data)
                return _Resp(b'{"ok":true}')

        with patch.dict(os.environ, {'FI_API_KEY': 'test-key-id', 'FI_SECRET_KEY': 'test-secret-id'}, clear=True):
            with patch('mcp_sec_coscientist.future_agi_bridge.urllib.request.build_opener', return_value=_Opener()):
                report = build_future_agi_eval_report(case_ids=['B09', 'A12'], export_live=True)

        self.assertTrue(report['network_called'])
        self.assertEqual(report['mode'], 'live_exported')
        self.assertEqual(report['export_status'], 'exported_http_200')
        self.assertEqual(captured['url'], PINNED_FUTURE_AGI_ORIGIN + PINNED_EXPORT_PATH)
        self.assertTrue(captured['has_keys'])
        self.assertGreater(captured['body_len'], 100)

    def test_write_report_creates_json(self):
        with TemporaryDirectory() as tmp:
            report = build_future_agi_eval_report(case_ids=['A08', 'B09'])
            out = write_future_agi_report(tmp, report)
            self.assertTrue(Path(out).is_file())
            loaded = json.loads(Path(out).read_text(encoding='utf-8'))
            self.assertEqual(loaded['schema'], FUTURE_AGI_SCHEMA)


if __name__ == '__main__':
    unittest.main()
