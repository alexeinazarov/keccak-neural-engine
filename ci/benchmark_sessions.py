"""Independent-process counterbalanced eager benchmarking, in addition to legacy CI.

No compiler or hash implementation changes. Timed outputs are checked and
hashed after the clock stops; profiling and PMU probes are separate diagnostics.
"""
import argparse
import csv
import hashlib
import json
import os
import random
import statistics
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

MODES=tuple('BSPHRC')
SEED=20261225
FIELDS=['session','seed','batch','batch_position','regime','regime_position','trial','block','order','variant','wall_ns','process_cpu_ns','input_sha256','output_sha256','verified']

def balanced_orders(variants, trials, rng):
    if trials % len(variants):raise ValueError('trials must be a multiple of variant count')
    for start in range(0,trials,len(variants)):
        base=list(variants);rng.shuffle(base)
        offsets=list(range(len(base)));rng.shuffle(offsets)
        for offset in offsets:yield base[offset:]+base[:offset]


def session_order(session):
    return ((1,8) if session%2==0 else (8,1)), (('fixed','varying') if (session//2)%2==0 else ('varying','fixed'))


def summary(xs):
    qs=statistics.quantiles(xs,n=4,method='inclusive') if len(xs)>1 else [xs[0]]*3
    return {'n':len(xs),'median_ns':statistics.median(xs),'q1_ns':qs[0],'q3_ns':qs[2],'min_ns':min(xs),'max_ns':max(xs)}


def worker(output, session, trials, warmup):
    import torch, psutil
    from architecture_variants import Perm
    from variant_study import encode,decode
    from probes import pack,unpack,eq
    from oracle import permutation
    from validate import states
    from perf_counters import diagnostic
    torch.set_num_threads(1)
    seed=SEED+session*1009; rng=random.Random(seed)
    batch_order, regime_order=session_order(session); rows=[]; probes=[]
    allowed=sorted(os.sched_getaffinity(0)) if hasattr(os,'sched_getaffinity') else None
    affinity_error=None
    if allowed:
        try:os.sched_setaffinity(0,{allowed[0]})
        except OSError as exc:affinity_error=type(exc).__name__
    actual=sorted(os.sched_getaffinity(0)) if hasattr(os,'sched_getaffinity') else None
    def freq():
        try:
            f=psutil.cpu_freq();return {'current_mhz':f.current,'min_mhz':f.min,'max_mhz':f.max} if f else None
        except (OSError,NotImplementedError):return None
    meta={'session':session,'seed':seed,'batch_order':batch_order,'regime_order':regime_order,
          'affinity_available':allowed,'affinity_actual':actual,'affinity_error':affinity_error,
          'cpu_frequency_start_reported':freq(),'warmup_calls_per_variant_regime':warmup,
          'scope':'independent process; pre-encoded eager permutation only; check and output digest after clock. CPU frequency is reported by guest, not physical hardware measurement.', 'utc_start_ns':time.time_ns()}
    with torch.inference_mode():
        for bi,b in enumerate(batch_order):
            model_order=list(MODES);rng.shuffle(model_order);models={k:Perm(k,b).eval() for k in model_order}
            fixed=b''.join(states(8)[:b]); fixed_ref=b''.join(permutation(fixed[i:i+200]) for i in range(0,len(fixed),200))
            for ri,regime in enumerate(regime_order):
                local_rng=random.Random(seed+100*b+ri); orders=list(balanced_orders(MODES,trials,rng));
                # Identical logical states across variants within each trial. Fixed
                # regime reuses the actual same encoded tensor object. Varying
                # regime uses distinct prebuilt tensors and reference outputs.
                raws=[fixed]*trials if regime=='fixed' else [local_rng.randbytes(200*b) for _ in range(trials)]
                expected=[fixed_ref]*trials if regime=='fixed' else [b''.join(permutation(r[i:i+200]) for i in range(0,len(r),200)) for r in raws]
                X={k:([encode(k,pack(fixed))]*trials if regime=='fixed' else [encode(k,pack(r)) for r in raws]) for k in MODES}
                refs=[pack(r) for r in expected]; inhash=[hashlib.sha256(r).hexdigest() for r in raws]; outhash=[hashlib.sha256(r).hexdigest() for r in expected]
                for k in rng.sample(list(MODES),len(MODES)):
                    for i in range(warmup):eq(decode(k,models[k](X[k][i%trials])),refs[i%trials])
                for t,order in enumerate(orders):
                    for j,k in enumerate(order):
                        start=time.perf_counter_ns();cp=time.process_time_ns();out=models[k](X[k][t]);cpu=time.process_time_ns()-cp;wall=time.perf_counter_ns()-start
                        decoded=decode(k,out);eq(decoded,refs[t]); digest=hashlib.sha256(unpack(decoded)).hexdigest();assert digest==outhash[t]
                        rows.append(dict(session=session,seed=seed,batch=b,batch_position=bi,regime=regime,regime_position=ri,trial=t,block=t//len(MODES),order=j,variant=k,wall_ns=wall,process_cpu_ns=cpu,input_sha256=inhash[t],output_sha256=digest,verified=True))
                if regime=='fixed':
                    for k in MODES:
                        result=diagnostic(lambda:models[k](X[k][0]),20);last=result.pop('last_result',None)
                        if last is not None:eq(decode(k,last),refs[0]);result['last_output_sha256']=outhash[0]
                        probes.append({'session':session,'batch':b,'variant':k,**result})
    meta['cpu_frequency_end_reported']=freq();meta['utc_end_ns']=time.time_ns();meta['rows']=len(rows)
    output.write_text(json.dumps({'metadata':meta,'rows':rows,'pmu_diagnostics':probes},indent=2)+'\n')


def run(output, sessions, trials, warmup):
    output.mkdir(parents=True,exist_ok=True)
    allrows=[];metadata=[];pmu=[]
    for i in range(sessions):
        path=output/f'benchmark-session-{i}.json'
        if path.exists():raise FileExistsError(path)
        # Use a fresh OS process, not merely a different loop seed.
        subprocess.run([sys.executable,str(Path(__file__).resolve()),'--worker',str(i),'--output',str(path),'--trials',str(trials),'--warmup',str(warmup)],check=True)
        report=json.loads(path.read_text());meta=report['metadata'];rows=report['rows'];assert len(rows)==len(MODES)*2*2*trials
        assert all(r['verified'] for r in rows)
        metadata.append(meta);allrows.extend(rows);pmu.extend(report['pmu_diagnostics'])
    with (output/'benchmark-sessions.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(allrows)
    groups=defaultdict(list);pair_groups=defaultdict(dict)
    for r in allrows:
        groups[(r['session'],r['batch'],r['regime'],r['variant'])].append(r['wall_ns']);pair_groups[(r['session'],r['batch'],r['regime'],r['trial'])][r['variant']]=r['wall_ns']
    bysession=[{'session':s,'batch':b,'regime':regime,'variant':v,**summary(xs)} for (s,b,regime,v),xs in sorted(groups.items())]
    deltas=defaultdict(list)
    for (s,b,regime,t),v in pair_groups.items():
        for k in MODES:
            if k!='B':deltas[(s,b,regime,k)].append(v[k]-v['B'])
    pairs=[{'session':s,'batch':b,'regime':regime,'variant_minus_B':v,'faster_than_B':sum(x<0 for x in xs),**summary(xs)} for (s,b,regime,v),xs in sorted(deltas.items())]
    (output/'benchmark-session-summary.json').write_text(json.dumps({'scope':'per-session descriptive distributions and paired differences; no treating within-session calls as independent sessions or chip-to-chip attribution','metadata':metadata,'distributions':bysession,'paired':pairs,'pmu_diagnostics':pmu},indent=2)+'\n')
    print(f'{sessions} independent processes; {len(allrows)} exact verified timing rows')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--sessions',type=int,default=4);p.add_argument('--trials',type=int,default=30);p.add_argument('--warmup',type=int,default=10);p.add_argument('--worker',type=int);a=p.parse_args()
    if not __debug__ or not 1<=a.sessions<=8 or not 6<=a.trials<=60 or a.trials%6 or not 1<=a.warmup<=30:p.error('assertions, bounded session/trial/warmup counts; trials multiple of 6')
    if a.worker is None:run(a.output,a.sessions,a.trials,a.warmup)
    else:worker(a.output,a.worker,a.trials,a.warmup)
