"""Optional duration-only shadow replay for existing Mac prediction receipts.

Project-owner requested frozen Kalman primary plus stochastic reset shadow and
rolling-four and fixed training median benchmarks. Numerical core derives from the independently tested
private Mac-Timing kit; same prior, hazard, noise estimator and filter rules.
No capture, timing modification, acceptance gate or placement/device claim.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import statistics as st
import sys
from collections import defaultdict,deque

def params(train):
    need(len(train)==40)
    differences=[b-a for a,b in zip(train,train[1:])]
    med=st.median(differences)
    noise=st.median(abs(x-med) for x in differences)/(.67448975*math.sqrt(2))
    prior=st.stdev(train)
    need(noise>0 and prior>0)
    return st.mean(train),prior**2,noise**2

def lse(x):
    m=max(x)
    return m+math.log(sum(math.exp(v-m) for v in x))

def normal_logpdf(y,m,v):
    return -.5*(math.log(2*math.pi*v)+(y-m)**2/v)

P=1/16;RHO=15/16;Z=st.NormalDist().inv_cdf(.95)
METHODS=('kalman','jump','rolling4','fixed_median')
RECORD_ID=re.compile(r'[HPS][0-9]{3,6}')
MODEL=re.compile(r'[A-Za-z0-9-]{1,32}')
def need(ok):
    if not ok:raise ValueError('invalid duration stream or state')
def duration(n):
    need(type(n) is int and 0<n<2**64);return n/1000
def unique_pairs(items):
    d={}
    for k,v in items:
        need(k not in d);d[k]=v
    return d
def finite_float(s):
    v=float(s)
    need(math.isfinite(v))
    return v
def loads(raw):return json.loads(raw,object_pairs_hook=unique_pairs,parse_float=finite_float,parse_constant=lambda x:(_ for _ in ()).throw(ValueError('nonfinite')))
def line(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n'

class Shadow:
    """One explicit next/observe transaction; only the 40 training calls fit."""
    def __init__(self,train):
        need(type(train) is list and len(train)==40)
        values=[duration(n) for n in train]
        # MAE-aligned, non-temporal null learned from exactly the same 40
        # training durations. Never update this point with a held-out value.
        self.fixed_median=st.median(values)
        self.m0,self.pv,self.nv=params(values)
        self.m,self.v=self.m0,self.pv
        self.posterior=[];self.last=deque(maxlen=4);self.i=0;self.pending=None
        # Empirical-Bayes initialization exactly as frozen prior/filter:
        # parameters estimated once using training only, then replay training.
        for n in train:
            self._predict();self.observe(self.i,n)
    def _predict(self):
        need(self.pending is None)
        if not self.posterior:components=[(0.,self.m0,self.pv)]
        else:
            components=[(math.log(P),self.m0,self.pv)]
            components.extend((w+math.log1p(-P),m,v) for w,m,v in self.posterior)
        z=lse([w for w,m,v in components])
        components=[(w-z,m,v) for w,m,v in components]
        mean=sum(math.exp(w)*m for w,m,v in components)
        var=sum(math.exp(w)*(v+self.nv+(m-mean)**2) for w,m,v in components)
        sd=math.sqrt(self.v+self.nv)
        prediction=dict(index=self.i,
                        kalman_mean_us=self.m,kalman_predictive_sd_us=sd,
                        kalman_p90_low_us=self.m-Z*sd,kalman_p90_high_us=self.m+Z*sd,
                        jump_mean_us=mean,jump_predictive_sd_us=math.sqrt(var),
                        rolling4_mean_us=st.mean(self.last) if len(self.last)==4 else None,
                        fixed_median_us=self.fixed_median)
        self.pending=(prediction,components)
        return dict(prediction)
    def next(self):
        need(self.i>=40);return self._predict()
    def observe(self,index,n):
        need(self.pending is not None and type(index) is int and index==self.i)
        y=duration(n);prediction,components=self.pending
        log_joint=[w+normal_logpdf(y,m,v+self.nv) for w,m,v in components]
        logprob=lse(log_joint);kalman_log=normal_logpdf(y,self.m,self.v+self.nv)
        # Truth/error uses the immutable prediction issued before reading y.
        means={'kalman':prediction['kalman_mean_us'],'jump':prediction['jump_mean_us'],
               'rolling4':prediction['rolling4_mean_us'],'fixed_median':prediction['fixed_median_us']}
        result=dict(index=index,duration_ns=n,
                    absolute_error_us={k:abs(y-v) for k,v in means.items() if v is not None},
                    negative_log_score_nats={'kalman':-kalman_log,'jump':-logprob},
                    kalman_p90_status='BELOW' if y<prediction['kalman_p90_low_us'] else
                                     'ABOVE' if y>prediction['kalman_p90_high_us'] else 'INSIDE')
        gain=self.v/(self.v+self.nv);postmean=self.m+gain*(y-self.m);postvar=self.v*self.nv/(self.v+self.nv)
        self.m=self.m0+RHO*(postmean-self.m0);self.v=RHO*RHO*postvar+(1-RHO*RHO)*self.pv
        self.posterior=[]
        for (w,m,v),j in zip(components,log_joint,strict=True):
            gain=v/(v+self.nv)
            self.posterior.append((j-logprob,m+gain*(y-m),v*self.nv/(v+self.nv)))
        self.last.append(y);self.i+=1;self.pending=None
        return result

def identity(record,os,model):
    need(type(record) is str and RECORD_ID.fullmatch(record))
    need(os in ('15','26','UNTRACED_CELL','USER_STREAM') and type(model) is str and MODEL.fullmatch(model))
    return dict(recording_id=record,os=os,model=model)
def read_obs(iterator,index):
    # Parse one externally provided observation only when called.
    row=next(iterator,None);need(type(row) is dict and set(row)=={'index','duration_ns'})
    need(type(row['index']) is int and row['index']==index)
    n=row['duration_ns'];duration(n);return n
def series(ident,observations,count,predfile,truthfile,seen,summary):
    key=(ident['recording_id'],ident['os'],ident['model'])
    need(key not in seen and type(count) is int and 1<=count<=1024);seen.add(key)
    obs=iter(observations)
    train=[read_obs(obs,i) for i in range(40)]
    predictor=Shadow(train)
    for i in range(40,40+count):
        pred=predictor.next()
        # Flush forecast before consuming the next observation. In file
        # replay this is a logical ordering, not a live timestamp proof.
        predfile.write(line(dict(ident,**pred)));predfile.flush()
        n=read_obs(obs,i)
        truth=predictor.observe(i,n)
        truthfile.write(line(dict(ident,**truth)));truthfile.flush()
        summary.add(ident,truth)
    eos=object();need(next(obs,eos) is eos)
class Summary:
    def __init__(self):self.groups=defaultdict(list);self.clusters=defaultdict(lambda:defaultdict(list))
    def add(self,ident,t):
        group=ident['os'] if ident['os']!='UNTRACED_CELL' else 'UNTRACED_CELL_'+ident['model']
        self.groups[group].append(t);self.clusters[group][ident['recording_id']].append(t)
    def report(self):
        out={}
        for group,rows in sorted(self.groups.items()):
            result={}
            for k in METHODS:
                e=[r['absolute_error_us'][k] for r in rows]
                result[k]=dict(mae_us=st.mean(e),rmse_us=math.sqrt(st.mean(v*v for v in e)))
                if k in ('kalman','jump'):result[k]['mean_negative_log_score_nats']=st.mean(r['negative_log_score_nats'][k] for r in rows)
            inside=sum(r['kalman_p90_status']=='INSIDE' for r in rows)
            differences={record:st.mean(r['negative_log_score_nats']['kalman']-r['negative_log_score_nats']['jump'] for r in rr)
                         for record,rr in self.clusters[group].items()}
            out[group]=dict(calls=len(rows),scores=result,kalman_90=dict(inside=inside,
                below=sum(r['kalman_p90_status']=='BELOW' for r in rows),above=sum(r['kalman_p90_status']=='ABOVE' for r in rows),
                coverage=inside/len(rows)),paired_record_log_advantage=dict(records=len(differences),
                    jump_wins=sum(v>0 for v in differences.values()),kalman_wins=sum(v<0 for v in differences.values()),
                    ties=sum(v==0 for v in differences.values()),
                    median_kalman_minus_jump_nats=st.median(differences.values()),
                    min_kalman_minus_jump_nats=min(differences.values()),max_kalman_minus_jump_nats=max(differences.values()),
                    per_record_kalman_minus_jump_nats=differences))
        return out

# These explicit current receipt adapters are deliberately separate from the
# numerical state machine. Only duration scalars pass into the latter.
PANEL_LABELS=('New-G-H-B32','New-J-H-B32','New-I-H-B32','New-V-H-B32',
              'New-Y-H-B32','New-G2-H-B32','H25-B32','HA25-B32','HPC32-B32','New-Y-W-B32')
CELL_LABELS=frozenset(('R8','C8','W8','V8','R32','C32','V32','W32','W1','Control','ANEControl'))
POLICIES=frozenset(('CPU_ONLY','CPU_AND_NE','CPU_AND_GPU','ALL'))
HEX64=re.compile('[a-f0-9]{64}')
HEX40=re.compile('[a-f0-9]{40}')
MAX_RECEIPT=4*1024*1024

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def bounded(path,expected=None):
    """Snapshot one bounded regular file; a digest binds these exact bytes."""
    path=Path(path)
    need(path.is_file() and not path.is_symlink())
    if expected is not None:need(type(expected) is str and HEX64.fullmatch(expected))
    with path.open('rb') as f:raw=f.read(MAX_RECEIPT+1)
    need(len(raw)<=MAX_RECEIPT)
    if expected is not None:need(digest(raw)==expected)
    return raw

def hex_value(value,pattern=HEX64):
    return type(value) is str and pattern.fullmatch(value) is not None

def common_row(row,index,previous,vector):
    need(type(row) is dict and type(row['iteration']) is int and row['iteration']==index
         and type(row['vector']) is int and row['vector']==vector and row['exact'] is True)
    a,b,d=(row[k] for k in ('start_ns','end_ns','predict_ns'))
    need(type(a) is type(b) is type(d) is int and 0<=a<b<2**64 and previous<=a and b-a==d)
    need(hex_value(row['input']) and hex_value(row['actual']))
    return b,d

def panel_observations(model):
    rows=model['calls'];binding=model['binding'];previous=0;seen=set()
    need(hex_value(binding) and hex_value(model['receipt_sha256'])
         and hex_value(model['compiled_sha256']) and type(rows) is list and len(rows)==64)
    for i,row in enumerate(rows):
        previous,d=common_row(row,i,previous,i)
        need(row['policy']=='CPU_ONLY' and row.get('cell_binding')==binding
             and row['input'] not in seen)
        seen.add(row['input'])
        # Current panel has no discarded warmup. Yield before visiting next row.
        yield dict(index=i,duration_ns=d)

def panel_metadata(path,expected,build_path,build_expected):
    doc=loads(bounded(path,expected));build=loads(bounded(build_path,build_expected))
    need(type(doc) is dict and type(build) is dict and doc.get('schema')=='hosted-panel-cpu/1'
         and doc.get('policy')=='CPU_ONLY' and doc.get('placement')=='UNRESOLVED'
         and type(doc.get('calls')) is int and doc['calls']==640
         and type(doc.get('states')) is int and doc['states']==20480
         and hex_value(doc.get('source'),HEX40) and doc['source']==build.get('source_commit'))
    host=build.get('build_host')
    need(type(host) is str and re.fullmatch(r'(15|26)\.\d+(?:\.\d+)?',host))
    models=doc['models'];need(type(models) is list and tuple(m['label'] for m in models)==PANEL_LABELS)
    bindings=[m['binding'] for m in models]
    need(all(hex_value(b) for b in bindings) and len(set(bindings))==10)
    return host.split('.')[0],models

def untraced_observations(doc,expected,key,policy):
    need(type(doc) is dict and doc.get('mode')=='predict' and doc.get('traced') is False
         and doc.get('binding')==key and type(doc.get('calls')) is list and len(doc['calls'])==72
         and type(expected) is list and len(expected)==8)
    previous=0
    for i,row in enumerate(doc['calls']):
        previous,d=common_row(row,i,previous,i%8)
        pair=expected[i%8]
        need(type(pair) is dict and type(pair.get('index')) is int and pair['index']==i%8
             and hex_value(pair.get('input')) and hex_value(pair.get('expected'))
             and row['input']==pair['input'] and row['actual']==pair['expected'])
        need('policy' not in row or row['policy']==policy)
        # Match existing report.py: first eight verified calls are warmup.
        if i>=8:yield dict(index=i-8,duration_ns=d)

def cell_metadata(cell,expected_digest):
    cell=Path(cell);need(cell.is_dir() and not cell.is_symlink() and (cell/'vectors').is_dir() and not (cell/'vectors').is_symlink())
    doc=loads(bounded(cell/'untraced.json',expected_digest))
    binding_raw=bounded(cell/'binding.json');binding=loads(binding_raw)
    expected=loads(bounded(cell/'vectors'/'expected.json'))
    need(type(binding) is dict and binding.get('label') in CELL_LABELS and binding.get('policy') in POLICIES)
    key=digest(binding_raw);need(doc.get('binding')==key)
    return binding['label'],doc,expected,key,binding['policy']

def stream_rows():
    while True:
        raw=sys.stdin.buffer.readline(4097)
        if not raw:return
        need(len(raw)<=4096 and raw.endswith(b'\n'))
        yield loads(raw)

def run(args):
    need(type(args.recording_id) is str and RECORD_ID.fullmatch(args.recording_id)
         and args.recording_id[0]=={'panel':'H','untraced':'P','stream':'S'}[args.mode])
    # All file reads local; no new model, probe invocation, recording or timing.
    if args.mode=='panel':
        os_id,models=panel_metadata(args.receipt,args.sha256,args.build or args.receipt.parent/'BUILD.json',args.build_sha256)
        sources=[(identity(args.recording_id,os_id,m['label']),panel_observations(m),24) for m in models]
        scope='HOSTED_PANEL_ARCHIVED_REPLAY_ONLY';digest_checked=True;requested_policy='CPU_ONLY'
    elif args.mode=='untraced':
        label,doc,expected,key,policy=cell_metadata(args.cell,args.sha256)
        # UNTRACED_CELL is not a hardware assertion; use caller-declared
        # untraced cohort only, may be a VM run. Never pool it with the panel.
        sources=[(identity(args.recording_id,'UNTRACED_CELL',label),untraced_observations(doc,expected,key,policy),24)]
        scope='UNTRACED_CELL_ARCHIVED_REPLAY_ONLY';digest_checked=True;requested_policy=policy
    else:
        need(type(args.count) is int and 1<=args.count<=1024)
        need(args.model in CELL_LABELS or args.model in PANEL_LABELS)
        sources=[(identity(args.recording_id,'USER_STREAM',args.model),stream_rows(),args.count)]
        scope='USER_SUPPLIED_DURATION_STREAM_ONLY';digest_checked=False;requested_policy='UNKNOWN'
    out=args.out
    # Mode 0700 / files 0600; never append, overwrite or silently retry an
    # incomplete diagnostic, and never write success summary on failure.
    out.mkdir(mode=0o700,exist_ok=False)
    summary=Summary();seen=set()
    def private_write(name):
        fd=os.open(out/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        return os.fdopen(fd,'w',encoding='utf-8')
    with private_write('predictions.jsonl') as pred,private_write('truth.jsonl') as truth:
        for ident,observations,count in sources:
            series(ident,observations,count,pred,truth,seen,summary)
    result=dict(scope=scope,input_digest_checked=digest_checked,training_calls=40,hazard=P,latent_rho=RHO,
                primary='kalman',requested_policy=requested_policy,os_basis='COMPANION_BUILD_REPORTED' if args.mode=='panel' else 'NOT_ESTABLISHED',series=len(seen),groups=summary.report(),placement='UNRESOLVED',
                request_device_link='UNVERIFIED',clock_mapping='NOT_ASSESSED')
    with private_write('summary.json') as f:f.write(json.dumps(result,sort_keys=True,indent=2,allow_nan=False)+'\n')
    return result

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='mode',required=True)
    r=sub.add_parser('panel');r.add_argument('--receipt',type=Path,required=True)
    r.add_argument('--sha256',required=True,help='expected panel file SHA-256 from private verified receipt')
    r.add_argument('--build',type=Path,help='defaults to companion BUILD.json')
    r.add_argument('--build-sha256',required=True,help='expected companion BUILD.json SHA-256 from private verified receipt')
    r.add_argument('--out',type=Path,required=True);r.add_argument('--recording-id',required=True)
    u=sub.add_parser('untraced');u.add_argument('--cell',type=Path,required=True)
    u.add_argument('--sha256',required=True,help='expected untraced.json SHA-256 from private verified receipt')
    u.add_argument('--out',type=Path,required=True);u.add_argument('--recording-id',required=True)
    s=sub.add_parser('stream');s.add_argument('--out',type=Path,required=True)
    s.add_argument('--recording-id',required=True);s.add_argument('--model',required=True);s.add_argument('--count',type=int,required=True)
    args=p.parse_args(argv)
    try:
        result=run(args)
        print(json.dumps(result,sort_keys=True,indent=2,allow_nan=False));return 0
    except (ValueError,TypeError,KeyError,OSError,OverflowError,RecursionError,AttributeError):
        print('UNAVAILABLE_OR_INCOMPLETE: original receipt unchanged; no successful diagnostic summary',file=sys.stderr)
        return 2

if __name__=='__main__':sys.exit(main())
