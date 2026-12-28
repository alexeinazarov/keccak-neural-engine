"""One pre-specified backend comparison at one batch and one timing boundary.
Use a single validated window per backend per independent paired block.
A block is the sampling unit. Never feed per-call rows from this derivative."""
import csv,sys,math,json,random,statistics as st
from collections import defaultdict
def need(test,s):
    if not test:raise ValueError(s)
def active(intervals,limit):
    total=0;last=0
    for a,b in sorted(intervals):
        need(0<=a<b<=limit,'clip attributable intervals to window first')
        total+=max(0,b-max(a,last));last=max(last,b)
    return total
def metrics(row):
    need(row['exact']=='yes','exactness failure')
    t=int(row['wall_ns']);n=int(row['useful_states']);b=int(row['batch'])
    need(t>0 and b>0 and n>0 and n==int(row['calls'])*b,'bad count')
    result={'rate':n*1e9/t}
    if row.get('joules',''):
        gross=float(row['joules']);idle=(float(row['idle_before_W'])+float(row['idle_after_W']))/2
        need(math.isfinite(gross) and math.isfinite(idle) and gross>0 and idle>=0,'energy input')
        result.update(gross_j=gross/n,net_j=(gross-idle*t*1e-9)/n)
    if row.get('active_pairs_ns',''):
        need(row['attribution']=='reviewed','unattributed events')
        result['duty']=active(json.loads(row['active_pairs_ns']),t)/t
    return result
def compare(rows,a,b):
    keys=set();blocks=defaultdict(dict)
    for r in rows:
        k=r['backend'];label=r['block']
        need(k in (a,b) and k not in blocks[label] and label,'unknown or duplicate pair')
        keys.add(tuple(r[z] for z in ('batch','corpus_sha256','boundary','power_domain')))
        blocks[label][k]=metrics(r)
    need(len(keys)==1 and len(blocks)>=12 and all(set(x)=={a,b} for x in blocks.values()),'mixed cell, insufficient or incomplete blocks')
    rg=random.Random(20261228);res={'n_blocks':len(blocks)}
    def interval(x):
        s=sorted(st.median(rg.choices(x,k=len(x))) for _ in range(20000))
        return [s[499],st.median(x),s[19499]]
    for k in ('rate','gross_j','net_j','duty'):
        for backend in [a,b]:
            vals=[x[backend][k] for x in blocks.values() if k in x[backend]]
            if vals:
                need(len(vals)==len(blocks),'missing windows')
                res[k+'_'+backend]=interval(vals)
        if all(k in x[a] and k in x[b] for x in blocks.values()):
            pairs=[(x[a][k],x[b][k]) for x in blocks.values()]
            res[k+'_difference_A_minus_B']=interval([x-y for x,y in pairs])
            if all(min(z)>0 for z in pairs):
                res[k+'_ratio_A_over_B']=list(map(math.exp,interval([math.log(x/y) for x,y in pairs])))
            else:res[k+'_ratio_A_over_B']='unresolved/nonpositive'
    return res
if __name__=='__main__':
    with open(sys.argv[1]) as f:print(json.dumps(compare(csv.DictReader(f),*sys.argv[2:4]),indent=2))
