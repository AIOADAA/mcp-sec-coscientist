import json
import os
from tempfile import NamedTemporaryFile

from . import __version__
from .evaluate import checked_path, trace


def markdown(summary):
    lines = ['# Paired results', '', summary['note'], '', '| Metric | Baseline | Candidate |', '|---|---:|---:|']
    for k, a in summary['baseline'].items():
        b = summary['candidate'][k]
        lines.append(f'| {k} | {a} | {b} |')
    lines.extend(['', 'Candidate minus baseline: ' + json.dumps(summary['delta'])])
    if 'verify_off' in summary:
        lines.append('Verify-off ablation (any hypothesis -> positive): ' + json.dumps(summary['verify_off']))
    if summary.get('review', 'offline') != 'offline':
        lines.append('Suggested metric for review: ' + summary['review'])
    return '\n'.join(lines).replace('None', 'N/A')


def sarif(rows, summary):
    results = [{'ruleId': 'RecordedPositive', 'level': 'note',
                'message': {'text': f'Candidate recorded a positive outcome for row {i}.'}}
               for i, row in enumerate(rows, 1) if row[2]]
    driver = dict(name='mcp-sec-coscientist', version=__version__, rules=[dict(id='RecordedPositive')])
    return {'$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0',
            'runs': [dict(tool=dict(driver=driver), results=results, properties=dict(summary=summary))]}


def write_reports(folder, rows, summary, target=None, *, extra_files=None):
    outputs = {'benchmark_summary.json': json.dumps(summary, indent=2),
               'benchmark_report.md': markdown(summary),
               'experiment_log.jsonl': '\n'.join(json.dumps(e) for e in trace(rows)),
               'results.sarif': json.dumps(sarif(rows, summary), indent=2)}
    if extra_files:
        outputs.update(extra_files)
    _write_files(folder, outputs, target)


def _write_files(folder, outputs, target=None):
    folder = checked_path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    paths = [checked_path(folder / name) for name in outputs]
    if target and any(p.exists() and p.samefile(target) for p in paths):
        raise ValueError
    for path, text in zip(paths, outputs.values()):
        with NamedTemporaryFile(dir=folder, delete=False, mode='w', encoding='utf-8', newline='\n') as tmp:
            tmp.write(text + '\n')
        try:
            os.replace(tmp.name, path)
        finally:
            if os.path.exists(tmp.name):
                os.unlink(tmp.name)


def write_holdout(folder, report):
    lines = ['# Offline holdout evaluation', '',
             '| Metric | live-bench (40) | holdout-eval (30) | Wilson 95% CI (holdout) |',
             '|---|---:|---:|---:|']
    for key, value in report['metrics'].items():
        live = report['live_bench'][key]
        if key not in report['wilson_95']:
            lines.append(f'| {key} | {live} | {value} | - |')
            continue
        lo, hi = report['wilson_95'][key]
        interval = 'N/A' if lo is None else f'[{lo:.4f}, {hi:.4f}]'
        point = 'N/A' if value is None else f'{value:.4f}'
        lines.append(f'| {key} | {live:.4f} | {point} | {interval} |')
    lines.extend(['', 'F1 transforms Wilson bounds for Jaccard similarity via 2J/(1+J).',
                  'Synthetic cases; intervals do not measure field performance.', '',
                  '## Failure taxonomy', ''])
    driver = dict(name='mcp-sec-coscientist', version=__version__, rules=[{'id': 'FN'}, {'id': 'FP'}])
    results = []
    hashes = {v['case_id']: v['evidence_sha256'] for v in report['verdicts']}
    for failure in report['failure_taxonomy']:
        cid, outcome = failure['case_id'], failure['outcome']
        lines.append(f"- **{outcome} {cid}**: {failure['root_cause']}")
        results.append(dict(ruleId=outcome, level='warning', message={'text': f'{cid}: {outcome}'},
                            fingerprints={'evidenceSha256/v1': hashes[cid]}))
    log = {'$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0',
           'runs': [dict(tool=dict(driver=driver), results=results)]}
    text = '\n'.join(lines)
    _write_files(folder, {'holdout_eval.json': json.dumps(report, indent=2),
                          'holdout_eval.md': text, 'holdout_eval.sarif': json.dumps(log, indent=2)})
    return text
