"""Tools for controlled synthetic experiments. No raw Apple schema implied.
Functions check consistency *conditional on* reviewed normalization, calibration
and complete input. No evidence authentication, release decision or dispatch.
"""
import csv,itertools,json,random,re,secrets,sys
from fractions import Fraction
from pathlib import Path
def require(cond):
    if not cond: raise ValueError('inconsistent or incomplete control evidence')
def natural(i):return type(i) is int and i>=0
def plan():
    return secrets.token_hex(16),''.join(random.SystemRandom().sample('01234567',8))
def producer(path,token,order,stub=False):
    require(re.fullmatch('[a-f0-9]{32}',token) and sorted(order)==list('01234567'))
    with Path(path).open() as f:raw=list(csv.reader(f))
    require(len(raw)==8)
    result=[];end=-1;ids=set();pids=set()
    for j,row in enumerate(raw):
        require(len(row)==17 and row[:2]==[('fixture' if stub else 'mac'),token])
        pid,i,code,k,m,sid,pre,post,s,a,w,b,c,v,d=map(int,row[2:])
        pids.add(pid)
        require(pid>0 and i==j and code==int(order[j]) and k==code%4 and m==code//4)
        require(s==4999900000 and end<a<=b<c<=d and min(a,w,v)>0)
        if stub:require(pre==post==-1 and sid==0)
        elif m:
            require(0<sid<2**64-2 and sid not in ids)
            ids.add(sid)
        else:require(sid==0)
        result.append(dict(slot=i,calls=k,marked=bool(m),sid=sid,enabled=pre==post==1,
                           window=(b,c),anchors=((a,w,b),(c,v,d)),token=token,pid=pid,stub=stub))
        end=d
    require(len(pids)==1)
    return result
def clock(training,holdout,error):
    """Bounds where monotonic = other + offset + residual, |residual|<=error (ns).
    Independently justified residual bound for entire short session required.
    Each simultaneous pair is (monotonic_low,other,monotonic_high).
    This is a feasibility test. A holdout never tightens the fitted range.
    """
    require(len(training)>=2 and len(holdout)>=1 and natural(error))
    def band(x):
        a,b,c=x
        require(all(map(natural,x)) and a<=c)
        return a-b-error,c-b+error
    bands=list(map(band,training));lo=max(x for x,y in bands);hi=min(y for x,y in bands)
    require(lo<=hi)
    # Every bracket must share ONE offset. Individual intersections can
    # each be possible while the joint model is impossible.
    all_bands=bands+list(map(band,holdout))
    require(max(x for x,y in all_bands)<=min(y for x,y in all_bands))
    return lo-error,hi+error
def marker_test(pulses,observed,bounds):
    """Per qualified channel. Feed every candidate pair, do not preselect
    matching slots. Dispatcher must enforce provenance and loss separately.
    [token,pid,slot,id,start,end] with integer timestamp units in ns.
    """
    low,high=bounds
    require(type(low) is int and type(high) is int and low<=high)
    expected=[p for p in pulses if p['marked']]
    require(len(pulses)==8 and len(expected)==len(observed)==4)
    for p,r in zip(expected,observed):
        require(not p['stub'] and p['enabled'] and isinstance(r,list) and len(r)==6)
        require(r[:4]==[p[k] for k in ('token','pid','slot','sid')] and all(map(natural,r[1:])))
        a,b=p['window'];x,y=r[-2:]
        require(x<y and a<=x+low and y+high<=b)
    return 'PAIR_PATTERN_MATCH_ONLY'
def pt_test(pulses,sequence):
    # Independently decode all entries for these three functions. Boundary B,
    # active A, decoy D. Never infer absence from a statistical sample.
    require(len(pulses)==8 and all(not p['stub'] for p in pulses))
    target=''.join('B'+'A'*p['calls']+'D'*(4-p['calls']) for p in pulses)+'B'
    require(sequence==target)
    return 'PC_PATTERN_MATCH_ONLY'
def joint(scope,worlds):
    """Finite exact illustration. Predeclared unit IDs and all compatible worlds,
    each a mapping to a NONEMPTY SET of contributing compute devices.
    Include redundant or mixed computation. Do not silently drop observations.
    """
    if not isinstance(scope,(list,tuple)) or not scope or not all(isinstance(s,str) and s for s in scope) or len(scope)!=len(set(scope)):return 'INVALID'
    if not isinstance(worlds,(list,tuple)) or not worlds:return 'INVALID'
    outcomes=set()
    for w in worlds:
        if not isinstance(w,dict) or set(w)!=set(scope):return 'INVALID'
        for ds in w.values():
            if type(ds)!=list or not ds or any(type(d)!=str or d not in ('ANE','CPU','GPU') for d in ds) or len(ds)!=len(set(ds)):return 'INVALID'
        outcomes.add(all(ds==['ANE'] for ds in w.values()))
    return 'INCONCLUSIVE' if len(outcomes)==2 else ('PASS' if True in outcomes else 'FAIL')
def paired_p(differences):
    """One-sided sharp-null sign-flip p for a preselected metric and fair
    treatment order within each pair. A block difference, never a row, is the unit.
    No carryover, independent assignment, complete capture and no adaptive stopping.
    """
    require(1<=len(differences)<=16 and all(type(x) is int for x in differences))
    n=sum(sum(s*x for s,x in zip(signs,differences))>=sum(differences)
          for signs in itertools.product((-1,1),repeat=len(differences)))
    return Fraction(n,2**len(differences))
if __name__=='__main__':
    if len(sys.argv)==1:print(*plan())
    elif len(sys.argv)==4:
        x=producer(*sys.argv[1:])
        print(json.dumps({'arithmetic_and_schedule':'consistent','marked_enabled':all(p['enabled'] for p in x if p['marked']),'collection':'unexamined'}))
    else:raise SystemExit('usage: observations.py [producer.csv nonce order]')
