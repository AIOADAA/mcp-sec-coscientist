import json
import os
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from mcp_sec_coscientist import __version__
from mcp_sec_coscientist.cli import main
from mcp_sec_coscientist.evaluate import LIMIT, evaluate, fixture, parse, read_results, trace
from mcp_sec_coscientist.llm_adapter import CAP, NoRedirect, endpoint, review
from mcp_sec_coscientist.reporter import markdown, sarif


class Metrics(unittest.TestCase):
    def setUp(self):
        self.rows = fixture()
        self.s = evaluate(self.rows, synthetic=True)

    def test_packaging(self):
        cfg = tomllib.loads((Path(__file__).resolve().parents[1] / 'pyproject.toml').read_text())
        self.assertEqual(cfg['project']['version'], __version__)
        self.assertEqual(cfg['tool']['setuptools']['package-data']['mcp_sec_coscientist'], ['benchmarks/*.json'])

    def test_fixture(self):
        self.assertEqual(len(self.rows), 40)
        self.assertEqual(sum(r[0] for r in self.rows), 20)

    def test_all_outcomes(self):
        for i, row in enumerate(self.rows, 1):
            with self.subTest(case=i):
                self.assertEqual(row, [i <= 20, i <= 15 or 21 <= i <= 25, i <= 16 or 21 <= i <= 24, i, i*2])

    def test_baseline(self):
        self.assertEqual(self.s['baseline'], dict(TP=15, FP=5, TN=15, FN=5, precision=.75,
                         recall=.75, F1=.75, FPR=.25, FNR=.25, median_ms=20.5, p95_ms=38))

    def test_candidate(self):
        self.assertEqual(self.s['candidate'], dict(TP=16, FP=4, TN=16, FN=4, precision=.8,
                         recall=.8, F1=.8, FPR=.2, FNR=.2, median_ms=41, p95_ms=76))

    def test_delta(self):
        self.assertAlmostEqual(self.s['delta']['F1'], .05)
        self.assertAlmostEqual(self.s['delta']['FPR'], -.05)

    def test_no_predictions(self):
        s = evaluate([[True, False, False, 0, 0]])
        self.assertIsNone(s['baseline']['precision'])
        self.assertIsNone(s['delta']['FPR'])
        self.assertEqual(s['candidate']['FNR'], 1)

    def test_all_negative(self):
        s = evaluate([[False, False, False, 0, 0]])
        self.assertIsNone(s['candidate']['recall'])
        self.assertIsNone(s['delta']['F1'])

    def test_unequal_precision_recall(self):
        s = evaluate(self.rows[10:23])['baseline']
        self.assertEqual(s['precision'], 5/8)
        self.assertEqual(s['recall'], .5)
        self.assertEqual(s['F1'], 10/18)

    def test_order_independent(self):
        self.assertEqual(evaluate(self.rows), evaluate(self.rows[::-1]))

    def test_trace(self):
        log = list(trace(self.rows))
        self.assertEqual(len(log), 80)
        self.assertEqual(log, list(trace(self.rows)))
        self.assertEqual(len(set(e['row_sha256'] for e in log)), 40)
        self.assertRegex(log[0]['row_sha256'], '^[a-f0-9]{64}$')

    def test_sarif(self):
        report = sarif(self.rows, self.s)
        self.assertEqual(report['version'], '2.1.0')
        self.assertIn('$schema', report)
        run = report['runs'][0]
        self.assertEqual(len(run['results']), 20)
        self.assertEqual(run['tool']['driver']['rules'][0]['id'], run['results'][0]['ruleId'])

    def test_disclosure(self):
        self.assertIn('invented', markdown(self.s))
        self.assertIn('no detector', markdown(evaluate(self.rows)))


class Inputs(unittest.TestCase):
    def test_at_limit(self):
        self.assertEqual(parse(b'[[false,true,false,0,1]]'.ljust(LIMIT)), [[False, True, False, 0, 1]])

    def test_fractional_time(self):
        self.assertEqual(parse(b'[[true,true,true,0.125,1e-2]]')[0][-1], .01)


def invalid(data):
    def test(self):
        with self.assertRaises(ValueError):
            parse(data)
    return test


for label, data in {
    'oversize': b' ' * (LIMIT+1), 'deep': b'['*65 + b']'*65, 'empty': b'[]',
    'object': b'{}', 'duplicate': b'{"x":1,"x":2}', 'null': b'null', 'scalar': b'1',
    'bad_utf8': b'\xff', 'missing_column': b'[[true,false,true,0]]',
    'extra_column': b'[[true,false,true,0,1,2]]', 'integer_truth': b'[[1,true,true,0,0]]',
    'null_prediction': b'[[true,null,true,0,0]]', 'boolean_time': b'[[true,true,false,true,0]]',
    'negative_time': b'[[false,true,true,0,-1]]', 'text': b'[[true,true,false,0,"x"]]',
    'nan': b'[[false,true,true,NaN,0]]', 'infinity': b'[[false,true,true,0,Infinity]]',
    'overflow': b'[[false,true,true,1e500,0]]', 'trailing': b'[[true,true,false,0,1]][]',
}.items():
    setattr(Inputs, 'test_reject_' + label, invalid(data))


class Commands(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / 'data.json'
        self.path.write_text('[[false,true,false,1,2]]')
        self.out = self.root / 'out'

    def invoke(self, *args):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(list(map(str, args)))
        return code, out.getvalue(), err.getvalue()

    def run_format(self, fmt):
        return self.invoke('run', self.path, '--out-dir', self.out, '--format', fmt)

    def test_doctor(self):
        self.assertEqual(self.invoke('doctor')[0], 0)

    def test_benchmark(self):
        code, text, _ = self.invoke('benchmark', '--out-dir', self.out)
        self.assertEqual(code, 0)
        self.assertIn('self-test', text)
        self.assertEqual(len((self.out / 'experiment_log.jsonl').read_text().splitlines()), 80)

    def test_text(self):
        self.assertEqual(self.run_format('text')[0], 0)

    def test_json(self):
        self.assertEqual(json.loads(self.run_format('json')[1])['cases'], 1)

    def test_md(self):
        self.assertIn('| Metric |', self.run_format('md')[1])

    def test_sarif(self):
        self.assertEqual(json.loads(self.run_format('sarif')[1])['runs'][0]['results'], [])

    def test_positive(self):
        self.path.write_text('[[true,false,true,0,0]]')
        self.assertEqual(self.run_format('json')[0], 1)

    def test_missing(self):
        self.path.unlink()
        code, _, msg = self.run_format('json')
        self.assertEqual(code, 2)
        self.assertNotIn(self.path.name, msg)

    def test_no_echo(self):
        self.path.write_text('private-input')
        code, text, err = self.run_format('json')
        self.assertEqual(code, 2)
        self.assertNotIn('private-input', text + err)
        self.assertFalse(self.out.exists())

    def test_parent(self):
        with self.assertRaises(ValueError):
            read_results(self.root / 'x' / '..' / 'data.json')

    def test_reparse(self):
        with patch('mcp_sec_coscientist.evaluate.Path.lstat') as info:
            info.return_value.st_mode = 0
            info.return_value.st_file_attributes = 1024
            with self.assertRaises(ValueError):
                read_results(self.path)

    def test_symlink(self):
        with patch('mcp_sec_coscientist.evaluate.stat.S_ISLNK', return_value=True):
            with self.assertRaises(ValueError):
                read_results(self.path)

    def test_overwrite_input(self):
        self.out.mkdir()
        self.path = self.path.rename(self.out / 'benchmark_summary.json')
        self.assertEqual(self.run_format('text')[0], 2)
        self.assertEqual(len(read_results(self.path)), 1)


class Adapter(unittest.TestCase):
    def setUp(self):
        self.summary = evaluate(fixture())
        self.summary['note'] = 'private-input'
        env = patch.dict(os.environ, {'COSCIENTIST_MODEL': 'test-model'}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        opener = patch('mcp_sec_coscientist.llm_adapter.request.build_opener')
        self.client = opener.start().return_value
        self.addCleanup(opener.stop)
        self.read = self.client.open.return_value.__enter__.return_value.read
        self.read.return_value = b'{"choices":[{"message":{"content":"FPR"}}]}'

    def test_offline(self):
        self.assertEqual(review(self.summary), 'offline')
        self.client.open.assert_not_called()

    def test_missing(self):
        self.assertEqual(review(self.summary, 'nebius'), 'offline')
        self.client.open.assert_not_called()

    def test_nebius(self):
        os.environ['NEBIUS_API_KEY'] = 'mock-value'
        self.assertEqual(review(self.summary, 'nebius'), 'FPR')
        req = self.client.open.call_args.args[0]
        self.assertEqual(req.full_url, 'https://api.studio.nebius.com/v1/chat/completions')
        self.assertNotIn(b'private-input', req.data)
        self.assertNotIn(b'mock-value', req.data)
        self.assertEqual(self.client.open.call_args.kwargs['timeout'], 8)
        self.read.assert_called_once_with(CAP + 1)

    def test_upstage(self):
        os.environ['UPSTAGE_API_KEY'] = 'mock-value'
        self.assertEqual(review(self.summary, 'upstage'), 'FPR')
        self.assertEqual(self.client.open.call_args.args[0].full_url, 'https://api.upstage.ai/v1/chat/completions')

    def test_custom(self):
        os.environ.update(COSCIENTIST_API_KEY='mock-value', COSCIENTIST_API_BASE='http://localhost:8000/v1/')
        self.assertEqual(review(self.summary, 'custom'), 'FPR')

    def test_network_error(self):
        os.environ['NEBIUS_API_KEY'] = 'mock-value'
        self.client.open.side_effect = TimeoutError
        self.assertEqual(review(self.summary, 'nebius'), 'offline')

    def test_oversize(self):
        os.environ['UPSTAGE_API_KEY'] = 'mock-value'
        self.read.return_value += b' ' * CAP
        self.assertEqual(review(self.summary, 'upstage'), 'offline')

    def test_untrusted_reply(self):
        os.environ['UPSTAGE_API_KEY'] = 'mock-value'
        self.read.return_value = self.read.return_value.replace(b'FPR', b'private-input')
        self.assertEqual(review(self.summary, 'upstage'), 'offline')

    def test_redirect(self):
        self.assertIsNone(NoRedirect().redirect_request(None))

    def test_urls(self):
        for base in ('http://example.org', 'http://localhost.example.org', 'https://x@y',
                     'https://x#y', 'https://x?y', 'file:///x', 'https://x:99999', 'http://localhost\\x'):
            with self.subTest(base=base), self.assertRaises(ValueError):
                endpoint(base)
