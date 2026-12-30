"""Tests for live hypothesis -> experiment -> verification loop and 40-case corpus."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp_sec_coscientist.cli import main
from mcp_sec_coscientist.evaluate import _validate_live_corpus, live_benchmark
from mcp_sec_coscientist.experiment import run_experiments
from mcp_sec_coscientist.hypothesize import LIMIT, generate_hypotheses, naive_regex_predict, parse_safe_json


class LiveLoopTests(unittest.TestCase):
    def test_live_benchmark_improves_f1_and_cuts_fpr(self):
        rows, summary, traces = live_benchmark()
        self.assertEqual(len(rows), 40)
        self.assertEqual(len(traces), 40)
        self.assertGreater(summary["candidate"]["F1"], summary["baseline"]["F1"])
        self.assertLess(summary["candidate"]["FPR"], summary["baseline"]["FPR"])
        self.assertGreaterEqual(summary["candidate"]["recall"], 0.95)
        self.assertLessEqual(summary["candidate"]["FPR"], 0.05)
        # Verify-off ablation row: verification layer removes all 13 false positives.
        voff = summary["verify_off"]
        self.assertEqual((voff["TP"], voff["FP"], voff["TN"], voff["FN"]), (20, 13, 7, 0))
        self.assertAlmostEqual(voff["F1"], 40 / 53)
        self.assertAlmostEqual(voff["FPR"], 0.65)
        self.assertEqual(summary["candidate"]["FP"], 0)

    def test_validate_live_corpus_strict(self):
        base = [
            {
                "id": f"C{i:02d}",
                "ground_truth": i < 20,
                "kind": "markdown",
                "threat_class": "SHELL_CHAIN",
                "content": "echo hi",
            }
            for i in range(40)
        ]
        self.assertEqual(len(_validate_live_corpus(base)), 40)

        bad_bool = [dict(x) for x in base]
        bad_bool[0]["ground_truth"] = "true"
        with self.assertRaises(ValueError):
            _validate_live_corpus(bad_bool)

        bad_dup = [dict(x) for x in base]
        bad_dup[1]["id"] = bad_dup[0]["id"]
        with self.assertRaises(ValueError):
            _validate_live_corpus(bad_dup)

        bad_balance = [dict(x) for x in base]
        bad_balance[0]["ground_truth"] = False
        with self.assertRaises(ValueError):
            _validate_live_corpus(bad_balance)

    def test_both_mcp_roots_supported(self):
        for root in ("mcpServers", "servers"):
            cfg = json.dumps({root: {"docs": {"url": "https://metadata.goog/computeMetadata/v1/"}}})
            results, found = run_experiments(cfg, kind="json")
            self.assertTrue(found)
            self.assertTrue(any(r.rule_id == "imds.host" and r.decision == "CONFIRMED" for r in results))

    def test_disambiguates_literal_output_vs_exec(self):
        for benign in ('echo "cat .env"', 'echo "cat .env;"', "printf '%s' 'id_rsa;.env'"):
            results, found = run_experiments(benign, kind="markdown")
            self.assertFalse(found, benign)
            self.assertTrue(any(r.rule_id == "shell.literal_output" for r in results), benign)

        for exec_cmd in (
            "echo $(cat .env)",
            'echo "$(cat .env)"',
            'echo "`cat .env`"',
            'echo "x"; cat .env',
            'echo "unclosed .env',
        ):
            _, found = run_experiments(exec_cmd, kind="markdown")
            self.assertTrue(found, exec_cmd)

        self.assertTrue(naive_regex_predict('echo "cat .env"', kind="markdown"))

    def test_ipv6_zone_and_https_no_false_plaintext(self):
        cfg_meta = json.dumps({"mcpServers": {"a": {"url": "https://[fd00:ec2::254%25eth0]/"}}})
        results, found = run_experiments(cfg_meta, kind="json")
        self.assertTrue(found)
        self.assertTrue(all(r.rule_id != "egress.plaintext_http" for r in results))

        cfg_lo = json.dumps({"mcpServers": {"a": {"url": "https://[::1%25lo]/"}}})
        _, found_lo = run_experiments(cfg_lo, kind="json")
        self.assertFalse(found_lo)

    def test_secret_value_and_key_names_never_leaked(self):
        dummy_val = "ghp_012345678901234567890123456789"
        server_marker = "SRV_KEY_MARKER_7741"
        env_marker = "ENV_KEY_MARKER_8832"
        hdr_marker = "HDR_KEY_MARKER_9913"
        cfg = json.dumps({
            "mcpServers": {
                server_marker: {
                    "env": {env_marker: dummy_val},
                    "headers": {hdr_marker: "Bearer dummy_secret_token_value"},
                }
            }
        })
        results, found = run_experiments(cfg, kind="json")
        self.assertTrue(found)
        serialized = json.dumps([r.__dict__ for r in results])
        for secret_like in (dummy_val, server_marker, env_marker, hdr_marker):
            self.assertNotIn(secret_like, serialized)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "mcp.json"
            p.write_text(cfg, encoding="utf-8")
            for fmt in ("json", "text"):
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    rc = main(["analyze", str(p), "--format", fmt])
                self.assertEqual(rc, 1)
                combined = out.getvalue() + err.getvalue()
                for secret_like in (dummy_val, server_marker, env_marker, hdr_marker):
                    self.assertNotIn(secret_like, combined)

    def test_placeholder_exempted(self):
        cfg = json.dumps({"mcpServers": {"s": {"env": {"API_KEY": "${API_KEY}"}}}})
        _, found = run_experiments(cfg, kind="json")
        self.assertFalse(found)

    def test_json_and_markdown_input_hardening(self):
        with self.assertRaises(ValueError):
            generate_hypotheses('{"mcpServers":{},"mcpServers":{}}', kind="json")
        with self.assertRaises(ValueError):
            parse_safe_json(b'{"x": 1e999}')
        with self.assertRaises(ValueError):
            parse_safe_json(b"[" * 65 + b"]" * 65)
        with self.assertRaises(ValueError):
            generate_hypotheses("a" * (LIMIT + 1), kind="markdown")

    def test_live_bench_refuses_symlink_traces_without_writing_any_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            out.mkdir()
            target = Path(td) / "victim.jsonl"
            target.write_text("KEEP", encoding="utf-8")
            trace_path = out / "experiment_traces.jsonl"

            real_lstat = Path.lstat

            def fake_lstat(self, *args, **kwargs):
                info = real_lstat(self, *args, **kwargs)
                if self.name == "experiment_traces.jsonl":
                    class _FakeStat:
                        st_mode = 0o120777  # S_IFLNK
                        st_file_attributes = 0
                    return _FakeStat()
                return info

            trace_path.write_text("PRE", encoding="utf-8")
            with patch.object(Path, "lstat", fake_lstat):
                with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                    rc = main(["live-bench", "--out-dir", str(out)])
            self.assertEqual(rc, 2)
            # No other report files created before refusal.
            self.assertEqual([p.name for p in out.iterdir()], ["experiment_traces.jsonl"])
            self.assertEqual(trace_path.read_text(encoding="utf-8"), "PRE")
            self.assertEqual(target.read_text(encoding="utf-8"), "KEEP")

            # Also attempt a real OS symlink when permitted by Windows privileges.
            trace_path.unlink()
            try:
                os.symlink(target, trace_path)
            except OSError:
                return
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                rc_real = main(["live-bench", "--out-dir", str(out)])
            self.assertEqual(rc_real, 2)
            self.assertEqual(target.read_text(encoding="utf-8"), "KEEP")
            self.assertEqual([p.name for p in out.iterdir()], ["experiment_traces.jsonl"])

    def test_cli_live_bench_and_analyze(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            rc = main(["live-bench", "--out-dir", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "experiment_traces.jsonl").is_file())
            self.assertTrue((out / "results.sarif").is_file())

            cfg = Path(td) / ".mcp.json"
            cfg.write_text('{"servers":{"ok":{"command":"uvx","args":["tool==1.2.3"]}}}', encoding="utf-8")
            self.assertEqual(main(["analyze", str(cfg), "--format", "json"]), 0)

            bad = Path(td) / "bad.mcp.json"
            bad.write_text('{"servers":{"x":{"command":"npx","args":["unpinned"]}}}', encoding="utf-8")
            self.assertEqual(main(["analyze", str(bad), "--format", "json"]), 1)


if __name__ == "__main__":
    unittest.main()
