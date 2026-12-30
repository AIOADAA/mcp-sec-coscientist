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
    folder = checked_path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    outputs = {'benchmark_summary.json': json.dumps(summary, indent=2),
               'benchmark_report.md': markdown(summary),
               'experiment_log.jsonl': '\n'.join(json.dumps(e) for e in trace(rows)),
               'results.sarif': json.dumps(sarif(rows, summary), indent=2)}
    if extra_files:
        outputs.update(extra_files)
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
