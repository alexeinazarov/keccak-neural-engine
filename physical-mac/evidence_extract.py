"""Closed projections for offline audit. Do not copy free text or publish anything."""
from pathlib import Path
import hashlib
import json
import re
import statistics
import sys

HEADER='iteration,relative_start_ns,encode_ns,provider_ns,predict_ns,read_decode_ns,verify_ns'
META=r'policy=cpu layout=W B=8 calls=8 load_ns=([0-9]{1,14}) wall_ns=([0-9]{1,14}) process_ns=([0-9]{1,14}) exact=yes placement=unknown'
UNKNOWN='UNRESOLVED'


def require(test):
    if not test:
        raise ValueError('evidence format, identity or range rejected')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stats(ns):
    require(ns and all(type(x) is int and 0<x<10**14 for x in ns))
    median=statistics.median(ns)
    return dict(n=len(ns),median_ns=median,min_ns=min(ns),max_ns=max(ns),
                mad_ns=statistics.median([abs(x-median) for x in ns]))


def hosted(raw,log):
    """Only these two whole files are safe to quote after validating their entire grammars."""
    require(0<len(raw)<4096 and 0<len(log)<512)
    match=re.fullmatch(META+r'\r?\n?',log.decode('ascii'))
    require(match is not None)
    load,wall,cpu=map(int,match.groups())
    require(min(load,wall,cpu)>0)
    lines=raw.decode('ascii').splitlines()
    require(len(lines)==9 and lines[0]==HEADER)
    rows=[]
    previous=0
    for i,line in enumerate(lines[1:]):
        require(re.fullmatch(r'[0-9]{1,14}(?:,[0-9]{1,14}){6}',line))
        row=list(map(int,line.split(',')))
        require(row[0]==i and row[1]>=previous)
        previous=row[1]+sum(row[2:])
        require(previous<=wall)
        rows.append(row)
    return dict(schema='w8-extract/1',placement=UNKNOWN,policy='CPU_ONLY',batch=8,
                predictions=stats([r[4] for r in rows]),exact_reported=True,
                raw_rows=rows,source_columns=HEADER.split(','),
                load_ns=load,wall_ns=wall,process_ns=cpu,
                sources=[dict(name='coreml-cpu.csv',sha256=digest(raw),lines=[1,9]),
                         dict(name='coreml-cpu.stderr.txt',sha256=digest(log),lines=[1,1])])


def control(raw, *, traced):
    """Use only *after* verifying order, binding and the complete call receipt.
    Private until the key is unblinded. Never infer activity from a requested policy.
    """
    require(type(traced) is bool and len(raw)<2**20)
    def unique(kv):
        d=dict(kv)
        require(len(kv)==len(d))
        return d
    obj=json.loads(raw,object_pairs_hook=unique)
    require(obj['traced'] is traced and obj['schema']=='paired-calibration/1'
            and obj['mode']=='predict' and len(obj['calls'])==32)
    rows=[]
    for i,c in enumerate(obj['calls']):
        t=c['predict_ns']
        require(type(c['iteration']) is int and c['iteration']==i and c['exact'] is True
                and type(c['vector']) is int and c['vector']==(i//2)%8
                and c['policy'] in ('CPU_ONLY','CPU_AND_NE') and type(t) is int
                and type(c['end_ns']) is int and type(c['start_ns']) is int
                and t==c['end_ns']-c['start_ns'] and 0<t<10**14)
        rows.append(dict(call=i,pair=i//2,fixture=c['vector'],policy=c['policy'],predict_ns=t))
    for i in range(0,32,2):
        require(rows[i]['policy']!=rows[i+1]['policy'])
        require(all(obj['calls'][i][k]==obj['calls'][i+1][k] for k in ('input','actual')))
    for i in range(16):
        require(rows[i]['policy']!=rows[i+16]['policy'])
    result=dict(schema='paired-extract/1',placement=UNKNOWN,traced=traced,
                source_sha256=digest(raw),locator='calls[call]',rows=rows,
                scope='diagnostic only; policy is not observed placement')
    if not traced:
        result['within_run_only']={p:stats([r['predict_ns'] for r in rows if r['policy']==p])
                                   for p in ('CPU_ONLY','CPU_AND_NE')}
    return result


if __name__=='__main__':
    require(len(sys.argv)==2)
    root=Path(sys.argv[1])
    print(json.dumps(hosted((root/'coreml-cpu.csv').read_bytes(),
                            (root/'coreml-cpu.stderr.txt').read_bytes()),
                     allow_nan=False,indent=2,sort_keys=True))
