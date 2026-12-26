"""Re-evaluate the six Astra representation candidates on the public baseline.

Each path must match an independent scalar oracle, both message domains, and
exact encoded-value invariants. Timings are observed host CPU only.
"""
import argparse
import collections
import csv
import json
import random
import time
from pathlib import Path

import coremltools as ct
import numpy as np
import torch

from architecture_variants import Perm, shape
from architecture_milcheck import Saved
from probes import pack, unpack
from validate import states, verify_raw, verify_sponge
from oracle import permutation

MODES = tuple('BSPHRC')
SEED = 20261225


def encode(kind, x):
    n = len(x)
    if kind == 'H':
        data = np.frombuffer(unpack(x), np.uint8).reshape(n, 200)
        return torch.from_numpy(data.astype(np.float16))
    return (x if kind == 'B' else 1 - 2 * x).reshape(shape(kind, n))


def decode(kind, y):
    y = torch.as_tensor(y)
    if y.dtype != torch.float16 or tuple(y.shape) != shape(kind, len(y)) or not torch.isfinite(y).all():
        raise AssertionError('Invalid native representation shape/dtype')
    if kind == 'H':
        if not torch.all((y == torch.floor(y)) & (y >= 0) & (y <= 255)):
            raise AssertionError('Invalid packed-byte value')
        return pack(y.to(torch.uint8).numpy().tobytes())
    if not torch.all((y == 1) | (y == (0 if kind == 'B' else -1))):
        raise AssertionError('Invalid exact representation value')
    return (y.reshape(len(y), 1600) == (1 if kind == 'B' else -1)).to(torch.float16)


def wrap(k, f):
    return lambda x: decode(k, f(encode(k, x)))


def validate(f,b,count):
    raw = verify_raw(f,b,count=count); domains = verify_sponge(f,b)
    a=pack(b''.join(states(8)[:b])); want=pack(b''.join(permutation(z) for z in states(8)[:b]))
    assert torch.equal(f(a.flip(0)), want.flip(0))
    x=a.clone();x[0,0]=1-x[0,0];res=f(x)
    changed_raw = unpack(x[:1]); changed_ref = pack(permutation(changed_raw) + unpack(want[1:])) if b > 1 else pack(permutation(changed_raw))
    assert torch.equal(res,changed_ref) and not torch.equal(res[0],want[0])
    return {"raw_states":raw,"domains":domains,"mutated_row_exact":True,"unaffected_rows_checked":b-1,"reversal_nontrivial":b>1}


def build(k,b,graph_dir,count):
    d=graph_dir/f'variant-{k}{b}';d.mkdir(parents=True,exist_ok=False)
    model=Perm(k,b).eval();raw=states(8)[:b];x=pack(b''.join(raw));xx=encode(k,x)
    # The historic corpus's independent scalar trace contains five states/round.
    traces=[]
    for r in raw:
        t=[];permutation(r,t);traces.append(t)
    a=model.start(xx)
    for i in range(24):
        a=model.step(a,i)
        expect=pack(b''.join(t[5*i+4] for t in traces))
        assert torch.equal(decode('P' if k=='H' else k,a),expect)
    eager_receipt = validate(wrap(k,model),b,count)
    ep=torch.export.export(model,(xx,),strict=True);torch.export.save(ep,d/'graph.pt2')
    ep=torch.export.load(d/'graph.pt2');export_receipt=validate(wrap(k,ep.module()),b,count)
    aten=ep.run_decompositions({});(d/'aten.txt').write_text(str(aten))
    ml=ct.convert(aten,source='pytorch',compute_precision=ct.precision.FLOAT16,minimum_deployment_target=ct.target.macOS15,convert_to='mlprogram',skip_model_load=True)
    ml.save(str(d/'model.mlpackage'));(d/'mil.txt').write_text(str(ml._mil_program))
    offline=Saved(d/'model.mlpackage');offline_receipt=validate(wrap(k,lambda x: offline(x.numpy())),b,count)
    assert offline.stats['ops']==offline.stats['input_dependent']
    assert eager_receipt == export_receipt == offline_receipt
    return model, xx, {'variant':k,'batch':b,'raw_states_each':eager_receipt['raw_states'],'digest_cases_each_domain':eager_receipt['domains']['6']['messages'],'domains':[6,1],
                        'eager_export_offline_exact':True,'round_checkpoints_per_input':24,'batch_independence':b>1,
                        'executed_checks':{'eager':eager_receipt,'strict_reloaded_export':export_receipt,'offline_saved_mil':offline_receipt},
                        'static_cost':offline.stats,'scope':'offline MIL interpreter and CPU; no device placement claim'}


def run(output,graphs,batches,variants,count,repeats):
    output.mkdir(parents=True,exist_ok=True);graphs.mkdir(parents=True,exist_ok=True)
    torch.set_num_threads(1);rng=random.Random(SEED);result=[];samples=[];profiles=[]
    with torch.inference_mode():
        for b in batches:
            order=list(variants);rng.shuffle(order);models=[]
            for k in order:
                m,x,record=build(k,b,graphs,count);result.append(record);models.append((k,m,x))
                (output/'variant-validation.json').write_text(json.dumps(result,indent=2)+'\n')
            for k,m,x in models:
                for _ in range(3):m(x)
            for i in range(repeats):
                order=models.copy();rng.shuffle(order)
                for j,(k,m,x) in enumerate(order):
                    t=time.perf_counter_ns();m(x);elapsed=time.perf_counter_ns()-t
                    samples.append(dict(batch=b,variant=k,trial=i,order=j,eager_wall_ns=elapsed))
            # Profiling perturbs execution; record separately from timings.
            for k,m,x in models:
                try:
                    with torch.profiler.profile(activities=[torch.profiler.ProfilerActivity.CPU],profile_memory=True,record_shapes=True) as p:
                        for _ in range(3):m(x)
                    for event in p.key_averages(group_by_input_shape=True):
                        profiles.append(dict(batch=b,variant=k,operator=event.key,input_shapes=str(event.input_shapes),count=event.count,
                            self_cpu_time_total_us=event.self_cpu_time_total,cpu_time_total_us=event.cpu_time_total,
                            self_cpu_memory_usage_bytes=event.self_cpu_memory_usage))
                except Exception as exc: profiles.append(dict(batch=b,variant=k,operator='unavailable:'+type(exc).__name__))
    with (output/'variant-samples.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['batch','variant','trial','order','eager_wall_ns']);w.writeheader();w.writerows(samples)
    (output/'variant-torch-profiler.json').write_text(json.dumps(profiles,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--graphs',type=Path,required=True)
    p.add_argument('--batch',type=int,nargs='+',choices=[1,8],default=[1,8]);p.add_argument('--variants',nargs='+',choices=MODES,default=list(MODES))
    p.add_argument('--raw-count',type=int,default=128);p.add_argument('--repeats',type=int,default=31);a=p.parse_args()
    if not __debug__ or a.raw_count<8 or a.raw_count%8 or not 1<=a.repeats<=100: p.error('Assertions, raw-count a multiple of 8, bounded repeats required')
    run(a.output,a.graphs,a.batch,a.variants,a.raw_count,a.repeats)
