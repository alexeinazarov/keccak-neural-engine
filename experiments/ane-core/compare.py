"""Same-host eager, pre-encoded whole permutations. 4 independent process blocks."""
from export_models import *
from core_candidates import decode,shape
from oracle import permutation
from probes import unpack
import random,csv,subprocess as sp,statistics as st,math,os,collections
from architecture_variants import Perm
from variant_study import encode as basein,decode as baseout
out=Path('analysis')
def table(p,r):
    with p.open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=r[0]);writer.writeheader();writer.writerows(r)
def run(i):
    if hasattr(os, "sched_setaffinity"):
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    torch.set_num_threads(1);seed=41000+i
    rng=random.Random(seed);d=[];batch=[8,32,1];rng.shuffle(batch)
    profiles=[];cost=[]
    with torch.inference_mode():
        for b in batch:
            kinds='RPCW' if b==1 else 'RCVW'
            # R and C controls, add P for B1. Archived C is especially backend sensitive.
            models={};inputs={};xs=[rng.randbytes(200*b) for _ in range(12)]
            expected=[b''.join(permutation(x[j:j+200]) for j in range(0,len(x),200)) for x in xs]
            for k in kinds:
                if k in 'VW':
                    label=k+str(b);m=Permutation(k,b).eval();enc=encode
                    receipt=json.loads(Path('artifacts',label,'tests.json').read_text())
                    assert receipt['exact'] and tree_hash(Path('artifacts',label,'model.mlpackage'))==receipt['package_sha256']
                else:m=Perm(k,b).eval();enc=basein
                models[k]=m;inputs[k]=[enc(k,pack(x)) for x in xs]
            orders=[]
            for _ in range(3):
                base=rng.sample(list(kinds),4)
                for j in rng.sample(list(range(4)),4):orders.append(base[j:]+base[:j])
            for t,order in enumerate(orders):
                for pos,k in enumerate(order):
                    m=models[k];x=inputs[k][t]
                    start=time.perf_counter_ns();cp=time.process_time_ns();y=m(x);cpu=time.process_time_ns()-cp;wall=time.perf_counter_ns()-start
                    raw=unpack(decode(k,y,b) if k in 'VW' else baseout(k,y))
                    assert raw==expected[t]
                    d.append(dict(session=i,seed=seed,batch=b,variant=k,trial=t,order=pos,regime='warmup' if t<4 else 'warm',wall_ns=wall,process_cpu_ns=cpu,input_sha256=sha(xs[t]),output_sha256=sha(raw),verified=True))
            if i==3:
                for k in kinds:
                    with torch.profiler.profile(activities=[torch.profiler.ProfilerActivity.CPU],profile_memory=True,record_shapes=True) as prof:
                        y=models[k](inputs[k][-1])
                    assert unpack(decode(k,y,b) if k in 'VW' else baseout(k,y))==expected[-1]
                    for e in prof.key_averages(group_by_input_shape=True):
                        profiles.append(dict(batch=b,variant=k,operator=e.key,shapes=str(e.input_shapes),count=e.count,self_us=e.self_cpu_time_total,inclusive_us=e.cpu_time_total,net_self_bytes=e.self_cpu_memory_usage))
    if profiles:table(out/'core-profile.csv',profiles)
    table(out/f'core-{i}.csv',d)
    print(i,len(d),sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else "affinity unavailable",flush=True)
def summary():
    sets=[];calls=[];details=[];reports=[]
    for i in range(4):
        with open(out/f'core-{i}.csv') as f:samples=list(csv.DictReader(f))
        assert len(samples)==144
        for b in [1,8,32]:
            block=[v for v in samples if int(v['batch'])==b and v['regime']=='warm']
            for trial in range(4,12):
                g=[v for v in block if int(v['trial'])==trial]
                assert len(g)==4 and len({(v['input_sha256'],v['output_sha256']) for v in g})==1
            byk={}
            for k in sorted(set(r['variant'] for r in block)):
                r=[x for x in block if x['variant']==k];w=[int(x['wall_ns']) for x in r]
                assert sorted(collections.Counter(x['order'] for x in r).values())==[2]*4
                byk[k]=st.median(w)
                q=st.quantiles(w,n=4,method='inclusive')
                details.append(dict(session=i,batch=b,variant=k,median_ns=byk[k],q1=q[0],q3=q[2],median_cpu_ns=st.median(int(x['process_cpu_ns']) for x in r)))
            for k in byk:sets.append(dict(batch=b,variant=k,med=byk[k],baselineC=byk['C'],baselineR=byk['R']))
    table(out/'core-sessions.csv',details)
    for b,k in sorted({(x['batch'],x['variant']) for x in sets}):
        a=[x for x in sets if x['batch']==b and x['variant']==k];v=[x['med'] for x in a]
        r=dict(batch=b,variant=k,median_of_medians_ns=st.median(v),min_session_ns=min(v),max_session_ns=max(v))
        for ctrl in ['C','R']:
            t=[math.log(x['med']/x['baseline'+ctrl]) for x in a]
            avg=st.mean(t);spread=3.182446*st.stdev(t)/2
            r.update({ctrl+'_ratio':math.exp(avg),ctrl+'_low95':math.exp(avg-spread),ctrl+'_high95':math.exp(avg+spread)})
        reports.append(r)
    table(out/'core-effects.csv',reports)
    with open(out/'core-profile.csv') as f:q=list(csv.DictReader(f))
    profile=[]
    for b,k in sorted(set((r['batch'],r['variant']) for r in q)):
        r=[x for x in q if x['batch']==b and x['variant']==k];c=collections.Counter();hits=collections.Counter()
        for x in r:c[x['operator']]+=float(x['self_us']);hits[x['operator']]+=int(x['count'])
        for name,val in c.most_common():profile.append(dict(batch=b,variant=k,operator=name,count=hits[name],self_us=val,self_pct=100*val/sum(c.values())))
    table(out/'core-profile-aggregate.csv',profile)
if __name__=='__main__':
    assert __debug__
    if len(sys.argv)>1:
        if sys.argv[1]=='summary':summary()
        else:run(int(sys.argv[1]))
    else:
        status=[]
        for i in range(4):
            start=utc();p=sp.run([sys.executable,'compare.py',str(i)])
            status.append(dict(command='python compare.py '+str(i),start=start,finish=utc(),exit=p.returncode))
            save(out/'core-commands.json',status)
            p.check_returncode()
        summary()

