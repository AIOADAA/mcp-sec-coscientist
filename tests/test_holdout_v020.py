import hashlib
import json
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from importlib.resources import files
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from mcp_sec_coscientist import __version__
from mcp_sec_coscientist.cli import main
from mcp_sec_coscientist.evaluate import _validate_live_corpus, wilson_ci
from mcp_sec_coscientist.hypothesize import parse_safe_json


class HoldoutTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(__version__, '0.3.0')

    def test_wilson(self):
        self.assertEqual(wilson_ci(0, 0), (None, None))
        for k, expected in [(0, (0, .2775328)), (5, (.2365931, .7634069)), (10, (.7224672, 1))]:
            for actual, target in zip(wilson_ci(k, 10), expected):
                self.assertAlmostEqual(actual, target, places=6)
        for args in [(-1, 2), (2, 1), (1, 2, 0), (0, 1, float('nan'))]:
            with self.assertRaises(ValueError):
                wilson_ci(*args)

    def test_corpus(self):
        root = files('mcp_sec_coscientist').joinpath('benchmarks')
        raw = root.joinpath('holdout_30.json').read_text(encoding='utf-8')
        self.assertNotRegex(raw, r'(?i)(?:sk-|gh[pousr]_|github_pat_|AIza|grk_|AKIA|xox[baprs]-|BEGIN .*PRIVATE KEY)')
        cases = _validate_live_corpus(json.loads(raw), size=30)
        self.assertEqual(len({c['id'] for c in cases}), 30)
        self.assertEqual(sum(c['ground_truth'] for c in cases), 15)
        live = json.loads(root.joinpath('live_corpus_40.json').read_bytes())
        canonical = lambda c: json.dumps(parse_safe_json(c['content'].encode()), sort_keys=True)
        configs = {canonical(c) for c in cases}
        self.assertEqual(len(configs), 30)
        self.assertTrue(configs.isdisjoint(canonical(c) for c in live if c['kind'] == 'json'))
        for case in cases:
            self.assertEqual(case['kind'], 'json')
            self.assertTrue({'servers', 'mcpServers'}.intersection(json.loads(case['content'])))

    def test_offline_cli(self):
        with tempfile.TemporaryDirectory() as td, redirect_stdout(StringIO()) as out, ExitStack() as stack:
            for target in ('socket.socket', 'socket.getaddrinfo', 'socket.gethostbyname',
                           'socket.create_connection', 'subprocess.Popen', 'os.system'):
                stack.enter_context(patch(target, side_effect=AssertionError(target)))
            self.assertEqual(main(['holdout-eval', '--out-dir', td]), 0)
            reports = {p.suffix: p.read_text(encoding='utf-8') for p in Path(td).glob('holdout_eval.*')}
        self.assertEqual(out.getvalue(), reports['.md'])
        self.assertIn('live-bench', reports['.md'])
        self.assertIn('Wilson 95%', reports['.md'])
        for text in reports.values():
            for marker in ('FAKE_', 'example.org', 'fixture-', 'mcpServers'):
                self.assertNotIn(marker, text)
        report = json.loads(reports['.json'])
        self.assertEqual(len(report['verdicts']), 30)
        self.assertEqual([report['metrics'][k] for k in ('TP', 'FP', 'TN', 'FN')], [11, 4, 11, 4])
        self.assertAlmostEqual(report['metrics']['F1'], 11/15)
        self.assertAlmostEqual(report['wilson_95']['F1'][0], .5324, places=4)
        errors = {v['case_id']: v['outcome'] for v in report['verdicts'] if v['outcome'].startswith('F')}
        self.assertEqual(errors, {f['case_id']: f['outcome'] for f in report['failure_taxonomy']})
        for failure in report['failure_taxonomy']:
            self.assertIn(failure['case_id'], reports['.md'])
            self.assertNotIn('Review required', failure['root_cause'])
        log = json.loads(reports['.sarif'])
        self.assertEqual(log['version'], '2.1.0')
        run, = log['runs']
        self.assertEqual({r['id'] for r in run['tool']['driver']['rules']}, {'FP', 'FN'})
        cases = json.loads(files('mcp_sec_coscientist').joinpath('benchmarks', 'holdout_30.json').read_bytes())
        self.assertCountEqual([r['fingerprints']['evidenceSha256/v1'] for r in run['results']],
                              [hashlib.sha256(c['content'].encode()).hexdigest() for c in cases if c['id'] in errors])
