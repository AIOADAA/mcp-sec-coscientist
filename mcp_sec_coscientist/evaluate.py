"""Paired binary classification metrics for precomputed outcomes."""

import hashlib
import json
import math
import stat
from importlib.resources import files
from pathlib import Path
from statistics import median

LIMIT = 512 * 1024
FIXTURE = 'Synthetic 40-case benchmark; not a substitute for real-world field prevalence. Scoring self-test only; all decisions and timings are invented.'


def checked_path(path):
    path = Path(path)
    if '..' in path.parts or path.drive.startswith('\\\\') or any(':' in p for p in path.parts[1:]):
        raise ValueError
    path = path.absolute()
    for item in (*reversed(path.parents), path):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError
    return path


def reject(_):
    raise ValueError


def parse(data):
    if len(data) > LIMIT:
        raise ValueError
    # This schema permits only arrays of scalar values, never objects or strings.
    if b'"' in data or b'{' in data:
        raise ValueError
    depth = 0
    for c in data:
        depth += (c == 91) - (c == 93)
        if depth > 2:
            raise ValueError
    rows = json.loads(data.decode('utf-8'), object_pairs_hook=reject, parse_constant=reject)
    if not isinstance(rows, list) or not rows:
        raise ValueError
    for row in rows:
        if not isinstance(row, list) or len(row) != 5 or any(type(v) is not bool for v in row[:3]):
            raise ValueError
        if any(type(v) not in (float, int) or not 0 <= v <= 1e12 for v in row[3:]):
            raise ValueError
    return rows


def read_results(target):
    path = checked_path(target)
    if not path.is_file() or path.suffix.lower() != '.json':
        raise ValueError
    with path.open('rb') as stream:
        return parse(stream.read(LIMIT + 1))


def fixture():
    rows = parse(files(__package__).joinpath('benchmarks', 'corpus_40.json').read_bytes())
    if len(rows) != 40 or sum(row[0] for row in rows) != 20:
        raise ValueError
    return rows


def ratio(a, b):
    return a / b if b else None


def score(rows, index):
    tp = sum(r[0] and r[index] for r in rows)
    fp = sum(not r[0] and r[index] for r in rows)
    fn = sum(r[0] and not r[index] for r in rows)
    tn = len(rows) - tp - fp - fn
    times = sorted(r[index + 2] for r in rows)
    return dict(TP=tp, FP=fp, TN=tn, FN=fn, precision=ratio(tp, tp + fp),
                recall=ratio(tp, tp + fn), F1=ratio(2 * tp, 2 * tp + fp + fn),
                FPR=ratio(fp, fp + tn), FNR=ratio(fn, tp + fn),
                median_ms=median(times), p95_ms=times[math.ceil(.95 * len(times)) - 1])


def evaluate(rows, *, synthetic=False):
    a, b = score(rows, 1), score(rows, 2)
    delta = {k: None if None in (a[k], b[k]) else b[k] - a[k] for k in ('F1', 'FPR')}
    return dict(note=FIXTURE if synthetic else 'Supplied outcomes and timings; no detector executed.',
                cases=len(rows), baseline=a, candidate=b, delta=delta)


def trace(rows):
    for i, row in enumerate(rows, 1):
        digest = hashlib.sha256(json.dumps(row, separators=(',', ':')).encode()).hexdigest()
        for j, method in enumerate(('baseline', 'candidate'), 1):
            yield dict(case=i, method=method, truth=row[0], prediction=row[j],
                       duration_ms=row[j + 2], row_sha256=digest)


def _validate_live_corpus(cases):
    """Strictly validate live corpus schema, types, unique IDs, and 20:20 balance."""
    if not isinstance(cases, list) or len(cases) != 40:
        raise ValueError('Expected 40 live corpus cases.')
    seen_ids = set()
    positives = 0
    for item in cases:
        if not isinstance(item, dict):
            raise ValueError('Invalid live corpus item.')
        cid = item.get('id')
        if not isinstance(cid, str) or not cid or cid in seen_ids:
            raise ValueError('Invalid or duplicate live corpus id.')
        seen_ids.add(cid)
        truth = item.get('ground_truth')
        if type(truth) is not bool:
            raise ValueError('ground_truth must be boolean.')
        if item.get('kind') not in ('json', 'markdown'):
            raise ValueError('Invalid live corpus kind.')
        if not isinstance(item.get('content'), str) or not isinstance(item.get('threat_class'), str):
            raise ValueError('Invalid live corpus content or threat_class.')
        if truth:
            positives += 1
    if positives != 20:
        raise ValueError('Expected balanced 20:20 live corpus.')
    return cases


def _confusion_metrics(pairs):
    tp = sum(t and p for t, p in pairs)
    fp = sum(not t and p for t, p in pairs)
    fn = sum(t and not p for t, p in pairs)
    tn = len(pairs) - tp - fp - fn
    return dict(TP=tp, FP=fp, TN=tn, FN=fn, precision=ratio(tp, tp + fp),
                recall=ratio(tp, tp + fn), F1=ratio(2 * tp, 2 * tp + fp + fn),
                FPR=ratio(fp, fp + tn), FNR=ratio(fn, tp + fn))


def live_benchmark():
    """Execute real naive_regex baseline vs Co-Scientist loop on live_corpus_40.json."""
    import time
    from .experiment import run_experiments
    from .hypothesize import naive_regex_predict

    raw = files(__package__).joinpath('benchmarks', 'live_corpus_40.json').read_bytes()
    cases = _validate_live_corpus(json.loads(raw.decode('utf-8')))
    rows = []
    traces = []
    verify_off_pairs = []
    for item in cases:
        truth = item['ground_truth']
        text = item['content']
        kind = item['kind']

        t0 = time.perf_counter()
        base_pred = naive_regex_predict(text, kind=kind)
        base_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        exp_results, cand_pred = run_experiments(text, kind=kind)
        cand_ms = (time.perf_counter() - t1) * 1000.0

        verify_off_pred = bool(exp_results)
        verify_off_pairs.append((truth, verify_off_pred))

        rows.append([truth, base_pred, cand_pred, round(base_ms, 4), round(cand_ms, 4)])
        traces.append({
            'case_id': item['id'],
            'threat_class': item['threat_class'],
            'ground_truth': truth,
            'baseline_pred': base_pred,
            'verify_off_pred': verify_off_pred,
            'candidate_pred': cand_pred,
            'baseline_ms': round(base_ms, 4),
            'candidate_ms': round(cand_ms, 4),
            'experiments': [r.__dict__ for r in exp_results],
        })
    summary = evaluate(rows, synthetic=False)
    summary['verify_off'] = _confusion_metrics(verify_off_pairs)
    summary['note'] = (
        'Real execution of naive_regex baseline vs Co-Scientist hypothesis-verification loop '
        'on bundled synthetic 40-case corpus (live_corpus_40.json). Baseline scans raw text while '
        'candidate parses structured MCP fields; verify_off ablates the verification stage '
        '(any hypothesis -> positive). Not a substitute for real-world field prevalence.'
    )
    return rows, summary, traces
