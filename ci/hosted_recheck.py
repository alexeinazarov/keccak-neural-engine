"""Small counterbalanced CPU-only follow-up after the hosted shortlist.

The order effect is a diagnostic, not a basis for choosing a physical winner.
Use fresh CI outputs only. Offline replay NEVER executes downloaded files.
"""
import csv
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
PANEL = ROOT / 'experiments/ane-core/native-shortlist'
sys.path.insert(0, str(PANEL))
from hosted_compat import HEADER, validate_timing
from verify_panel import need, sha, verify

H, W, REF = LABELS = ('New-Y-H-B32', 'New-Y-W-B32', 'H25-B32')
SEED = 20261231
SCOPE = 'hosted CPU_ONLY; descriptive single-session recheck; placement not evaluated'
MED = statistics.median
CALLS = 32


def design():
    rng = random.Random(SEED)
    orders = list(itertools.permutations(LABELS))
    records = []
    for cycle in range(2):
        rng.shuffle(orders)
        for order in orders:
            records.append(list(order))
    return records


def metrics(data):
    validate_timing(data, {'layout':'W', 'batch':32})
    header, *lines = data.decode('ascii').splitlines()
    info = dict(pair.split('=') for pair in header.split())
    rows = list(csv.DictReader(lines))
    prediction = [int(row['predict_ns']) for row in rows]
    encoding = [int(row['encode_ns']) + int(row['provider_ns']) for row in rows]
    decoding = [int(row['read_decode_ns']) for row in rows]
    # The driver checks every output. Report verification cost separately.
    service = [a+b+c for a,b,c in zip(encoding,prediction,decoding)]
    octets = [MED(prediction[k:k+8]) for k in range(0,CALLS,8)]
    return dict(predict_ns=MED(prediction), service_ns=MED(service), first_predict_ns=int(info['first_predict_ns']),
                encode_and_provider_ns=MED(encoding), read_decode_ns=MED(decoding),
                verify_ns=MED(int(row['verify_ns']) for row in rows),
                eight_call_medians_ns=octets, last_over_first_eight=octets[-1]/octets[0],
                wall_ns=int(info['wall_ns']), process_ns=int(info['process_ns']))


def phase_drift(orders, blocks):
    """Match by permutation, not slot in pass. Directional evidence, not causality."""
    fields = ('predict_ns', 'encode_and_provider_ns', 'read_decode_ns')
    def direction(a, b, field):
        # Sign of change in H/W without rounding. Zero host phases can occur
        # below clock resolution. Neither missing ratios nor ties count as agreement.
        x, y = (blocks[a][k][field] for k in (H,W))
        u, v = (blocks[b][k][field] for k in (H,W))
        if min(x,y,u,v) <= 0:
            return None
        # These are integer or half-integer medians; compare exact products.
        from fractions import Fraction
        delta = Fraction(u)*Fraction(y) - Fraction(x)*Fraction(v)
        return (delta>0) - (delta<0)

    pairs = []
    first = {tuple(order):i for i,order in enumerate(orders[:6])}
    for b in range(6,12):
        a = first[tuple(orders[b])]
        signs = {field:direction(a,b,field) for field in fields}
        span = [(blocks[i][H]['predict_ns'] - blocks[i][W]['predict_ns']) for i in (a,b)]
        pairs.append(dict(first_block=a+1,repeat_block=b+1,change_H_over_W=signs,
                          same_nonzero_direction=len(set(signs.values()))==1
                          and signs['predict_ns'] in (-1,1),
                          changed_winner=min(span)<0<max(span)))
    switches = []
    for i, block in enumerate(blocks):
        h,w = [block[k]['eight_call_medians_ns'] for k in (H,W)]
        need(len(h)==len(w)==4, 'incomplete octets')
        gaps = [u-v for u,v in zip(h,w)]
        if min(gaps)<0<max(gaps):
            switches.append(i+1)
    return dict(scope='Descriptive only; one guest. Not independent host trials or device attribution.',
                pairs=pairs, aligned_pairs=sum(t['same_nonzero_direction'] for t in pairs),
                changed_winner_pairs=sum(t['changed_winner'] for t in pairs),
                blocks_with_both_octet_winners=switches)


def summary(rows):
    orders = design()
    need(len(rows)==3*len(orders), 'incomplete session')
    blocks=[]
    previous=0
    for b,order in enumerate(orders):
        block={}
        for pos,label in enumerate(order):
            row=rows[3*b+pos]
            need(type(row['block']) is int and type(row['position']) is int
                 and (row['block'],row['position'],row['label'])==(b,pos,label),'mixed order')
            need(type(row['start_ns']) is int and type(row['end_ns']) is int
                 and row['end_ns']>row['start_ns']>=previous, 'overlapping launches')
            previous=row['end_ns']
            need(previous-row['start_ns']>=row['metrics']['wall_ns']>0, 'clock envelope')
            block[label]=row['metrics']
        blocks.append(block)

    def paired(left,right,field):
        ratios=[block[left][field]/block[right][field] for block in blocks]
        first=[v for order,v in zip(orders,ratios) if order.index(left)<order.index(right)]
        last=[v for order,v in zip(orders,ratios) if order.index(left)>order.index(right)]
        need(len(first)==len(last)==6,'unbalanced comparison')
        a,b=MED(first),MED(last)
        return dict(numerator=left,denominator=right,block_ratios=ratios,
                    median_ratio=MED(ratios),numerator_first_median=a,numerator_last_median=b,
                    order_sign_reversal=(a-1)*(b-1)<0,numerator_faster_blocks=sum(t<1 for t in ratios),
                    tied_blocks=sum(t==1 for t in ratios))

    return dict(scope=SCOPE,blocks=len(blocks),unique_input_states=256,
                phase_drift=phase_drift(orders,blocks),
                measured_calls=len(rows)*CALLS,
                pairwise={f:[paired(a,b,f) for a,b in itertools.combinations(LABELS,2)]
                          for f in ('predict_ns','service_ns')},
                within_window_last_over_first={k:[b[k]['last_over_first_eight'] for b in blocks]
                                               for k in LABELS},
                model_medians_by_position={k:[MED(b[k]['predict_ns'] for b,o in zip(blocks,orders)
                                                    if o[pos]==k) for pos in range(3)] for k in LABELS})


def seal(tree):
    need(tree.is_dir() and not tree.is_symlink(),'compiled model absent or linked')
    members=list(tree.rglob('*'))
    need(all(not p.is_symlink() and (p.is_file() or p.is_dir()) for p in members),'unsafe model entry')
    out={p.relative_to(tree).as_posix():sha(p) for p in members if p.is_file()}
    need(out,'empty package')
    return out


def qualify(base):
    need(sha(PANEL/'SHA256SUMS')=='cac42e14caa73b2a6f412e9c6f4a0578b3f48242363823c10548f86b8b5e1c50',
         'unreviewed source manifest')
    idx=verify(PANEL)
    receipt=json.loads((base/'receipt.json').read_bytes())
    labels=[m['label'] for m in idx['models']]
    need(receipt['panel']=='expanded' and not receipt['failures'] and len(labels)==10,'incomplete panel')
    need(receipt['source_manifest_sha256']==sha(PANEL/'SHA256SUMS'),'manifest changed')
    need([r['label'] for r in receipt['results']]==labels and
         [r['label'] for r in receipt['diagnostics']]==labels,'missing or reordered models')
    bench=base/'corebench'
    need(bench.is_file() and not bench.is_symlink(),'unsafe timing driver')
    x,y=[base/'corpus'/('0.'+s) for s in ('x','y')]
    for p,s in [(x,'x'),(y,'y')]:
        need(not p.is_symlink() and p.read_bytes()==(PANEL/('panel.'+s)).read_bytes()[:51200],
             'wrong timing corpus')
    driver=sha(bench)
    inputs=dict(x=sha(x),y=sha(y))
    models={}
    for m,r,d in zip(idx['models'],receipt['results'],receipt['diagnostics']):
        need(r['exact_states']==2048 and r['negative_rejected'] is True
             and r['tail_negative_rejected'] is True and r['source_model_sha256']==m['model_sha256'],
             'incorrect or unqualified model')
        need(d['bench_binary_sha256']==driver and d['bench_source_sha256']==sha(PANEL/'CoreBench.swift'),
             'timing driver mismatch')
        label=m['label']
        if label not in LABELS:
            continue
        need((m['layout'],m['batch'],m['alphabet'])==('W',32,'signed'),'model boundary mismatch')
        tree=base/'compiled'/label/'model.mlmodelc'
        need(tree.resolve().is_relative_to(base.resolve()),'model outside current job')
        models[label]=seal(tree)
        need(models[label]==r['compiled_files'] and
             models[label].get('weights/weight.bin')==m['weight_sha256'],'compiled model changed')
    need(set(models)==set(LABELS),'three models required')
    return dict(schema='hosted-drift/1',scope=SCOPE,seed=SEED,orders=design(),
                receipt_sha256=sha(base/'receipt.json'),driver_sha256=driver,inputs=inputs,models=models)


def dump(path,obj):
    with path.open('x') as out:
        json.dump(obj,out,indent=2,sort_keys=True,allow_nan=False)
        out.write('\n')


def replay(base,out):
    need(not (out/'incomplete.json').exists(),'unfinished measurement')
    need(json.loads((out/'design.json').read_bytes())==qualify(base),'design drift')
    listings=[line for line in (out/'windows.jsonl').read_text().splitlines() if line]
    need(len(listings)==36,'incomplete windows')
    rows=[]
    for i,line in enumerate(listings):
        row=json.loads(line)
        path=out/f'{i:02d}.txt'
        need(path.is_file() and not path.is_symlink() and path.stat().st_size<=32768, 'invalid timing file')
        raw=path.read_bytes()
        need(type(row['block']) is int and type(row['position']) is int and type(row['exit']) is int, 'incorrect record type')
        need(row['sha256']==hashlib.sha256(raw).hexdigest() and row['exit']==0,'changed window')
        need(row['metrics']==metrics(raw),'summary does not match timing rows')
        rows.append(row)
    return summary(rows)


def run(base,out):
    need(platform.system()=='Darwin' and platform.machine()=='arm64' and os.geteuid()!=0
         and os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted',
         'requires the hosted macOS job')
    temp=Path(os.environ['RUNNER_TEMP']).resolve()
    need(base.resolve()==temp/'shortlist-evidence' and out.resolve()==temp/'shortlist-bootstrap'/'hosted-recheck',
         'use only fresh outputs in this job')
    out.mkdir(mode=0o700)
    try:
        frozen=qualify(base)
        dump(out/'design.json',frozen)
        start=time.monotonic_ns()
        with (out/'windows.jsonl').open('x') as log:
            for b,order in enumerate(frozen['orders']):
                for pos,label in enumerate(order):
                    model=base/'compiled'/label/'model.mlmodelc'
                    bench=base/'corebench'
                    x,y=[base/'corpus'/('0.'+s) for s in ('x','y')]
                    need(sha(bench)==frozen['driver_sha256'] and seal(model)==frozen['models'][label]
                         and dict(x=sha(x),y=sha(y))==frozen['inputs'],'input drift')
                    slot=3*b+pos
                    t0=time.monotonic_ns()-start
                    need(t0<300_000_000_000,'recheck time budget exhausted')
                    with (out/f'{slot:02d}.txt').open('xb') as f:
                        p=subprocess.run([str(bench),str(model),'W','32',str(x),str(y),'cpu','32'],
                                         stdout=f,stderr=subprocess.STDOUT,timeout=30,check=False)
                    end=time.monotonic_ns()-start
                    raw=(out/f'{slot:02d}.txt').read_bytes()
                    need(p.returncode==0,f'failed CPU window {slot}: {p.returncode}')
                    record=dict(block=b,position=pos,label=label,start_ns=t0,end_ns=end,exit=p.returncode,
                                sha256=hashlib.sha256(raw).hexdigest(),metrics=metrics(raw))
                    log.write(json.dumps(record,sort_keys=True,allow_nan=False)+'\n')
                    log.flush()
        result=replay(base,out)
        dump(out/'summary.json',result)
    except Exception as exc:
        dump(out/'incomplete.json',dict(scope=SCOPE,status='INCOMPLETE',error=type(exc).__name__))
        raise


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--replay':
        root,dest=map(Path,sys.argv[2:])
        need(replay(root,dest)==json.loads((dest/'summary.json').read_bytes()),'stored summary changed')
        print('Replayed all timing windows without running the binaries.')
    elif len(sys.argv)==1:
        temp=Path(os.environ['RUNNER_TEMP']).resolve()
        run(temp/'shortlist-evidence',temp/'shortlist-bootstrap'/'hosted-recheck')
        print('Verified 12 counterbalanced CPU blocks, 36 timed windows. '+SCOPE)
    else:
        raise SystemExit('hosted_recheck.py [--replay EVIDENCE RECHECK]')
