import argparse
import json
import sys

from .evaluate import evaluate, fixture, read_results
from .llm_adapter import PROVIDERS, review
from .reporter import markdown, sarif, write_reports


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, 'Invalid arguments. Use --help.\n')


def main(argv=None):
    parser = Parser(prog='mcp-sec-coscientist', description='Score precomputed binary outcomes.')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('doctor')
    bench = commands.add_parser('benchmark', help='Run synthetic scoring self-test')
    live = commands.add_parser('live-bench', help='Execute naive_regex baseline vs Co-Scientist on 40-case corpus')
    analyze = commands.add_parser('analyze', help='Analyze an MCP JSON config or skill file offline')
    run = commands.add_parser('run', help='Score a JSON array of precomputed results')
    holdout = commands.add_parser('holdout-eval', help='Evaluate 30 offline cases with Wilson intervals')
    replay = commands.add_parser('replay-eval', help='Export strict-allowlist offline trace replay spans')
    tdb = commands.add_parser('trajectdb-eval', help='Export replay spans and run opt-in TrajectDB ATQL evaluation')
    fi = commands.add_parser('future-agi-eval', help='Export strict-allowlist Future AGI Eval/Guard/Observe bundle')
    for p in (bench, live, run, holdout, replay, tdb, fi):
        p.add_argument('--out-dir', default='reports')
    replay.add_argument('--case', action='append', default=None, help='Holdout case ID to replay (repeatable)')
    tdb.add_argument('--case', action='append', default=None, help='Holdout case ID to replay (repeatable)')
    tdb.add_argument('--trajectdb-url', default=None, help='Optional live TrajectDB HTTP endpoint (default: offline)')
    fi.add_argument('--case', action='append', default=None, help='Holdout case ID to include (repeatable)')
    fi.add_argument('--export-live', action='store_true', help='Opt-in live export to pinned https://api.futureagi.com (requires FI_API_KEY & FI_SECRET_KEY)')
    analyze.add_argument('target')
    analyze.add_argument('--format', choices=['text', 'json'], default='text')
    run.add_argument('target')
    run.add_argument('--format', choices=['text', 'json', 'sarif', 'md'], default='text')
    run.add_argument('--mode', choices=['offline', *PROVIDERS], default='offline')
    args = parser.parse_args(argv)
    try:
        if args.command == 'future-agi-eval':
            from .future_agi_bridge import build_future_agi_eval_report, write_future_agi_report
            report = build_future_agi_eval_report(case_ids=args.case, export_live=args.export_live)
            out_file = write_future_agi_report(args.out_dir, report)
            print(str(out_file))
            return 0
        if args.command == 'trajectdb-eval':
            from .trajectdb_bridge import run_trajectdb_eval, write_trajectdb_report
            report = run_trajectdb_eval(trajectdb_url=args.trajectdb_url, case_ids=args.case)
            out_file = write_trajectdb_report(args.out_dir, report)
            print(str(out_file))
            return 0
        if args.command == 'replay-eval':
            from .reporter import write_replay
            from .trace_replay import replay_evaluation
            print(write_replay(args.out_dir, replay_evaluation(case_ids=args.case)))
            return 0
        if args.command == 'holdout-eval':
            from .evaluate import holdout_evaluation
            from .reporter import write_holdout
            print(write_holdout(args.out_dir, holdout_evaluation()))
            return 0
        if args.command == 'live-bench':
            from .evaluate import live_benchmark
            rows, summary, traces = live_benchmark()
            write_reports(
                args.out_dir,
                rows,
                summary,
                extra_files={'experiment_traces.jsonl': '\n'.join(json.dumps(t) for t in traces)},
            )
            print(markdown(summary))
            return 0
        if args.command == 'analyze':
            from .evaluate import checked_path
            from .experiment import run_experiments
            target = checked_path(args.target)
            if not target.is_file():
                raise ValueError
            kind = 'json' if target.suffix.lower() == '.json' else 'markdown'
            with target.open('rb') as stream:
                raw = stream.read(512 * 1024 + 1)
            if len(raw) > 512 * 1024:
                raise ValueError
            results, found = run_experiments(raw.decode('utf-8-sig'), kind=kind)
            payload = {
                'count': len(results),
                'confirmed': sum(1 for r in results if r.decision == 'CONFIRMED'),
                'results': [r.__dict__ for r in results],
            }
            if args.format == 'json':
                print(json.dumps(payload, indent=2))
            else:
                for r in results:
                    print(f'{r.hypothesis_id} [{r.decision}] {r.threat_class} ({r.owasp_asi}) -> {r.rule_id} @ {r.location} ({r.duration_ms}ms)')
                if not results:
                    print('No policy hypotheses triggered.')
            return int(found)
        synthetic = args.command != 'run'
        rows = fixture() if synthetic else read_results(args.target)
        summary = evaluate(rows, synthetic=synthetic)
        if synthetic:
            if (summary['baseline']['F1'], summary['candidate']['F1'], summary['candidate']['p95_ms']) != (.75, .8, 76):
                raise ValueError
            if args.command == 'doctor':
                print('OK: offline scorer and packaged 40-row self-test')
                return 0
        else:
            summary['review'] = review(summary, args.mode)
        write_reports(args.out_dir, rows, summary, getattr(args, 'target', None))
        fmt = getattr(args, 'format', 'md')
        if fmt == 'md':
            print(markdown(summary))
        elif fmt == 'text':
            print(summary['note'])
            for key in ('baseline', 'candidate', 'delta', 'review'):
                print(key, summary[key])
        else:
            print(json.dumps(summary if fmt == 'json' else sarif(rows, summary)))
        return int(not synthetic and any(row[2] for row in rows))
    except (ValueError, OSError, OverflowError, RuntimeError):
        if args.command in ('replay-eval', 'trajectdb-eval', 'future-agi-eval'):
            msg = 'Invalid replay/TrajectDB/Future AGI configuration, corpus or report destination.'
        else:
            msg = 'Invalid results, path or report destination.'
        print(msg, file=sys.stderr)
        return 2
