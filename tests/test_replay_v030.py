import copy
import json
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from mcp_sec_coscientist import __version__
from mcp_sec_coscientist.cli import main
from mcp_sec_coscientist.trace_replay import (
    FORBIDDEN_MARKERS,
    build_future_agi_payload,
    replay_evaluation,
    validate_redacted_span,
)


def _sample_span(**overrides):
    base = {
        'case_id': 'A08',
        'stage': 'static_check',
        'threat_class': 'ENV_SCOPE',
        'rule_ids': [],
        'expected_decision': 'FLAG',
        'observed_decision': 'ALLOW',
        'match': False,
        'duration_ms': 0.1234,
        'evidence_sha256': '0' * 64,
    }
    base.update(overrides)
    return base


class ReplayV030Tests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(__version__, '0.3.0')

    def test_validate_span_fail_closed(self):
        clean = validate_redacted_span(_sample_span())
        self.assertEqual(clean['case_id'], 'A08')

        for bad in (
            'not-a-dict',
            _sample_span(content='secret'),
            _sample_span(raw_config='{}'),
            {k: v for k, v in _sample_span().items() if k != 'match'},
            _sample_span(stage='hook_unknown'),
            _sample_span(match='false'),
            _sample_span(duration_ms=-1),
            _sample_span(duration_ms=True),
            _sample_span(duration_ms=float('nan')),
            _sample_span(rule_ids='not-a-list'),
        ):
            with self.assertRaises(ValueError):
                validate_redacted_span(bad)

        for marker in FORBIDDEN_MARKERS:
            with self.assertRaises(ValueError):
                validate_redacted_span(_sample_span(rule_ids=[f'rule_{marker}']))

        with self.assertRaises(ValueError):
            validate_redacted_span(_sample_span(rule_ids=['ghp_leakedprefix']))

    def test_offline_full_replay_and_reconciliation(self):
        with tempfile.TemporaryDirectory() as td, redirect_stdout(StringIO()) as out, ExitStack() as stack:
            for target in (
                'socket.socket',
                'socket.getaddrinfo',
                'socket.gethostbyname',
                'socket.create_connection',
                'subprocess.Popen',
                'os.system',
            ):
                stack.enter_context(patch(target, side_effect=AssertionError(target)))
            self.assertEqual(main(['replay-eval', '--out-dir', td]), 0)
            root = Path(td)
            traces_txt = (root / 'replay_traces.jsonl').read_text(encoding='utf-8')
            summary_txt = (root / 'replay_summary.json').read_text(encoding='utf-8')
            md_txt = (root / 'replay_eval.md').read_text(encoding='utf-8')

        self.assertEqual(out.getvalue(), md_txt)
        for text in (traces_txt, summary_txt, md_txt):
            for marker in FORBIDDEN_MARKERS:
                self.assertNotIn(marker, text)

        spans = [json.loads(line) for line in traces_txt.splitlines() if line.strip()]
        self.assertEqual(len(spans), 90)

        report = json.loads(summary_txt)
        self.assertFalse(report['export_enabled'])
        self.assertEqual([report['static_metrics'][k] for k in ('TP', 'FP', 'TN', 'FN')], [11, 4, 11, 4])

        by_key = {(s['case_id'], s['stage']): s for s in spans}
        self.assertEqual(by_key[('A08', 'static_check')]['expected_decision'], 'FLAG')
        self.assertEqual(by_key[('A08', 'static_check')]['observed_decision'], 'ALLOW')
        self.assertFalse(by_key[('A08', 'static_check')]['match'])
        self.assertEqual(by_key[('B09', 'static_check')]['expected_decision'], 'ALLOW')
        self.assertEqual(by_key[('B09', 'static_check')]['observed_decision'], 'FLAG')
        self.assertFalse(by_key[('B09', 'static_check')]['match'])

        highlights = {h['case_id']: h for h in report['highlights']}
        self.assertEqual(highlights['A08']['outcome'], 'FN')
        self.assertEqual(highlights['B09']['outcome'], 'FP')

    def test_filtered_cli_and_invalid_case(self):
        with tempfile.TemporaryDirectory() as td, redirect_stdout(StringIO()):
            self.assertEqual(main(['replay-eval', '--out-dir', td, '--case', 'A08', '--case', 'B09']), 0)
            lines = [ln for ln in (Path(td) / 'replay_traces.jsonl').read_text(encoding='utf-8').splitlines() if ln.strip()]
            self.assertEqual(len(lines), 6)

        with tempfile.TemporaryDirectory() as td, redirect_stdout(StringIO()):
            self.assertEqual(main(['replay-eval', '--out-dir', td, '--case', 'Z99']), 2)

    def test_future_agi_payload_non_mutation(self):
        report = replay_evaluation(case_ids=['A08', 'B09'])
        snapshot = copy.deepcopy(report)
        payload = build_future_agi_payload(report)
        self.assertEqual(payload['schema'], 'future-agi-trace-replay/v1')
        self.assertFalse(payload['network_called'])
        self.assertEqual(payload['trace_count'], 2)
        self.assertEqual(report, snapshot)
