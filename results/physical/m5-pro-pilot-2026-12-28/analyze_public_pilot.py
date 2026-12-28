#!/usr/bin/env python3
"""Recalculate public M5 Pro pilot summaries from local copies of unencrypted JSON.
Never fetch, extract or decode the contributor's encrypted trace archive.
"""
import argparse
import hashlib
import json
from math import ceil
from pathlib import Path
from statistics import median

CELLS = {'00-Control-CPU_AND_NE': 0, '01-W8-CPU_AND_NE': 8, '02-V32-CPU_AND_NE': 32}

def check(ok, reason):
    if not ok:
        raise ValueError(reason)

def summarize(root):
    results = []
    for cell, batch in CELLS.items():
        path = root / cell
        data = {n: (path / n).read_bytes() for n in ('untraced.json', 'report.json', 'exact.json')}
        u, r, e = (json.loads(data[n]) for n in ('untraced.json', 'report.json', 'exact.json'))
        check(u['binding'] == r['binding'] == e['binding'], f'{cell}: binding mismatch')
        check(u['traced'] is False and u['mode'] == 'predict', f'{cell}: wrong cohort')
        check(r['policy'] == 'CPU_AND_NE' and r['placement'] in ('NOT DEMONSTRATED',), f'{cell}: policy/placement')
        a = u['calls']
        check(len(a) == 72 and r['plain']['verified'] == 72, f'{cell}: count')
        check(all(c['exact'] is True and c['iteration'] == i and c['predict_ns'] == c['end_ns'] - c['start_ns'] > 0 for i,c in enumerate(a)), f'{cell}: invalid calls')
        check(all(i['end_ns'] <= j['start_ns'] for i,j in zip(a,a[1:])), f'{cell}: order/overlap')
        warmup = r['plain']['warmup_including_first']
        check(warmup == 8, f'{cell}: changed warmup')
        warm = a[warmup:]; w = [c['predict_ns'] for c in warm]
        check(median(w) == r['plain']['median_prediction_ns'], f'{cell}: median does not match report')
        item = {'cell':cell, 'useful_states_per_call':batch, 'verified_flags':len(a), 'warm_n':len(w),
                'median_us':median(w)/1000, 'p95_nearest_rank_us':sorted(w)[ceil(.95*len(w))-1]/1000,
                'summed_prediction_ns':sum(w), 'elapsed_call_span_ns':warm[-1]['end_ns']-warm[0]['start_ns'],
                'prediction_states_per_second':batch*len(w)*1e9/sum(w) if batch else None,
                'span_states_per_second':batch*len(w)*1e9/(warm[-1]['end_ns']-warm[0]['start_ns']) if batch else None,
                'public_input_sha256':{k:hashlib.sha256(v).hexdigest() for k,v in data.items()}}
        if batch:
            item['reported_exact_scope']={'raw':e['raw'], 'domains':e['domains'], 'mutations':e['mutations']}
        results.append(item)
    return results

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('public_receipts', type=Path)
    print(json.dumps(summarize(p.parse_args().public_receipts), indent=2, allow_nan=False))
