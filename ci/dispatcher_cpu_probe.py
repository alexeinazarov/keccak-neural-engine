"""CPU-only dispatcher control: matched offered load, serial vs bounded queue.

This is not an accelerator router. It establishes reference whole-hash costs,
queue behavior and exact output under equal offered arrivals on available CPU.
"""
import argparse
import csv
import hashlib
import json
import queue
import random
import statistics
import threading
import time
from pathlib import Path

SEED=20261226
ROUTES=('hashlib','R','C')


def wait_until(deadline):
    delay=deadline-time.perf_counter_ns()
    if delay>0:time.sleep(delay/1e9)


def exercise(fn, workload, arrivals_hz, capacity, mode):
    """One server/worker in both modes. Actual arrival/admission recorded.

    Serial observes nominal arrival deadlines even if earlier service blocks
    ingestion; queue mode rejects instead of silently rescheduling a full queue.
    Exactness verification follows service clock and precedes worker's next call.
    """
    rows=[];interval=round(1e9/arrivals_hz);start=time.perf_counter_ns()+20_000_000
    def perform(i, item, due, admit, depth):
        messages,want=item;t0=time.perf_counter_ns();result=fn(messages);t1=time.perf_counter_ns()
        good=result==want
        digest=hashlib.sha256(b''.join(result)).hexdigest()
        rows.append(dict(batch_id=i,offered_offset_ns=i*interval,admit_offset_ns=admit-start,
                         service_start_offset_ns=t0-start,completion_offset_ns=t1-start,
                         admission_lag_ns=admit-due,queue_wait_ns=t0-admit,service_ns=t1-t0,
                         response_ns=t1-due,queue_depth_at_admit=depth,verified=good,
                         result_sha256=digest,status='completed' if good else 'incorrect'))
    if mode=='serial':
        for i,item in enumerate(workload):
            due=start+i*interval;wait_until(due);perform(i,item,due,time.perf_counter_ns(),0)
    else:
        q=queue.Queue(maxsize=capacity);errors=[]
        def worker():
            while True:
                x=q.get()
                try:
                    if x is None:return
                    perform(*x)
                except Exception as exc:errors.append(type(exc).__name__)
                finally:q.task_done()
        th=threading.Thread(target=worker);th.start()
        try:
            for i,item in enumerate(workload):
                due=start+i*interval;wait_until(due);admit=time.perf_counter_ns();depth=q.qsize()
                try:q.put_nowait((i,item,due,admit,depth))
                except queue.Full:rows.append(dict(batch_id=i,offered_offset_ns=i*interval,admit_offset_ns=admit-start,
                                                  admission_lag_ns=admit-due,queue_depth_at_admit=depth,status='rejected_full',verified=False))
        finally:q.put(None);q.join();th.join()
        if errors:raise RuntimeError('worker errors: '+','.join(errors))
    rows.sort(key=lambda r:r['batch_id']);assert len(rows)==len(workload)
    if any(r['status']=='incorrect' for r in rows):raise AssertionError('hash correctness failure')
    return rows


def run(output, count, rates, capacity):
    import torch
    from architecture_variants import Perm
    from variant_study import wrap
    from validate import hash_batch
    from oracle import blocks
    torch.set_num_threads(1);rng=random.Random(SEED);batch=8
    # Held-out deterministic messages with equal workload across every route.
    # Each batch has the same length pattern but distinct message bytes.
    lengths=(0,3,64,135,136,137,271,272)
    workload=[]
    for i in range(count):
        messages=[rng.randbytes(n) for n in lengths];want=[hashlib.sha3_256(m).digest() for m in messages];workload.append((messages,want))
    funcs={'hashlib':lambda ms:[hashlib.sha3_256(m).digest() for m in ms]}
    for k in ('R','C'):
        model=Perm(k,batch).eval()
        def route(ms,m=model,kind=k):
            with torch.inference_mode():return hash_batch(ms,wrap(kind,m),6)
        funcs[k]=route
    cases=[(hz,k,mode) for hz in rates for k in ROUTES for mode in ('serial','bounded_async')];rng.shuffle(cases)
    output.mkdir(parents=True,exist_ok=True);rows=[];summaries=[]
    for j,(hz,k,mode) in enumerate(cases):
        for messages,want in workload[:2]:assert funcs[k](messages)==want
        result=exercise(funcs[k],workload,hz,capacity,mode)
        for r,(messages,want) in zip(result,workload):
            r.update(case=j,route=k,mode=mode,offered_batches_per_s=hz,batch=8,queue_capacity=capacity,
                     total_rate_blocks=sum(len(blocks(m,6)) for m in messages),
                     input_sha256=hashlib.sha256(b''.join(len(m).to_bytes(4,'big')+m for m in messages)).hexdigest())
        rows.extend(result);complete=[r for r in result if r['status']=='completed'];lat=[r['response_ns'] for r in complete]
        # Throughput is based on nominal first arrival to last actual completion;
        # do not treat rejected loads as equivalent to completed useful work.
        last=max((r['completion_offset_ns'] for r in complete),default=0)
        summaries.append(dict(case=j,route=k,mode=mode,offered_batches_per_s=hz,offered_batches=count,
                              completed_batches=len(complete),rejected_batches=count-len(complete),verified_hashes=8*len(complete),
                              observed_hashes_per_s=8*len(complete)*1e9/last if last>0 else None,
                              response_median_ns=statistics.median(lat) if lat else None,
                              response_p95_ns=sorted(lat)[max(0,(95*len(lat)+99)//100-1)] if lat else None))
    fields=['case','route','mode','offered_batches_per_s','batch','queue_capacity','batch_id','total_rate_blocks','input_sha256','offered_offset_ns','admit_offset_ns','service_start_offset_ns','completion_offset_ns','admission_lag_ns','queue_wait_ns','service_ns','response_ns','queue_depth_at_admit','verified','result_sha256','status']
    with (output/'dispatcher-cpu-samples.csv').open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
    (output/'dispatcher-cpu-summary.json').write_text(json.dumps({'scope':'CPU-only single-server dispatcher control; no GPU/ANE, no energy or concurrent ML measurements; single process, no automatic route choice; offered schedules matched, achieved work may differ','seed':SEED,'message_lengths':lengths,'batches_per_case':count,'case_order':cases,'summaries':summaries},indent=2)+'\n')
    print('CPU dispatcher control:',len(rows),'offered batches,',sum(r['status']=='completed' for r in rows),'completed exact')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--count',type=int,default=32);p.add_argument('--rates',type=int,nargs='+',default=[20,100]);p.add_argument('--capacity',type=int,default=4);a=p.parse_args()
    if not __debug__ or not 1<=a.count<=64 or not 1<=a.capacity<=16 or not all(1<=n<=1000 for n in a.rates):p.error('bounded workloads and assertions required')
    run(a.output,a.count,a.rates,a.capacity)
