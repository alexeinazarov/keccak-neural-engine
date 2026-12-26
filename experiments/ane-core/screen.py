import datetime, itertools, json,torch,math,csv
from pathlib import Path
from core_candidates import *
from probes import pack,unpack
from validate import states
from oracle import permutation
out=Path('analysis')
torch.set_num_threads(1)
def write(path,a):path.write_text(json.dumps(a,indent=2)+'\n')
def start():
    assert not (out/'selection.json').exists()
    # Enumerate two horizontal filters, coarse tap stride d, fine unit stride.
    config=[]
    for d,h,l in itertools.product(range(1,9),range(1,14),range(1,14)):
        if l<d or d*(h-1)+l!=64:continue
        pairs=[next((i,j) for i in range(h) for j in range(l) if i*d+j==r) for r in range(64)]
        for order in ['high-first','low-first']:
            taps,second,mid=(h,l,63+l) if order=='high-first' else (l,h,127-l+1)
            cost=625*(taps*mid+2*second*64)
            config.append(dict(d=d,high=h,low=l,order=order,mid=mid,dense_macs=cost,weights=625*(taps+2*second),unique=len(set(pairs))))
    def key(c):return (max(c['high'],c['low']),c['mid'],c['dense_macs'],c['weights'])
    config.sort(key=key)
    best=config[0];assert (best['d'],best['high'],best['low'],best['order'])==(8,8,8,'high-first')
    write(out/'selection.json',dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),pinned_order=['W8','W1','V32','V8','W32'],strict_constraint='All 24 rounds in one static signed FP16 ML Program, exact checks including conversion, must subsequently prove exclusive physical placement. No ANE latency target inferred.',hardware_evidence='Core ML CPU+NE permits fallback. Instrument tracks and Xcode unit mappings are complementary. Require complete per-call coverage. No Mac here.',preference='W ordinary channel mixing, fixed 4D width 64, no groups, transpose or gather. V alternative avoids dilation via channel folding and grouped rho, intended at width 32. D negative large tap screen only. Keep survivors only after tests. Compare to C and R. No CPU selection.',bounds='width<=13 and dilation<=8 as conservative reverse-engineering hypothesis for M1, all groups dense 25-channel for W. Exact total support 64. Objective lexicographic max tap count, intermediate width, dense MACs excluding theta, filter weights.',tested_integer_tuples=8*13*13,legal_ordered=config))
    # Exact truth tables
    for v in itertools.product([-1,1],repeat=11):
        assert fold(torch.tensor(1+sum(v),dtype=torch.float16)).item()==math.prod(v)
    for x,y,z in itertools.product([0,1],repeat=3):
        a,b,c=[1-2*i for i in (x,y,z)]
        assert a*(1-max(0,b-c))==1-2*(x^((1-y)&z))
    tests=[]
    with torch.inference_mode():
        for k,b in [('W',8),('V',32),('D',8)]:
            m=Permutation(k,b).eval()
            raw=states(b);x=encode(k,pack(b''.join(raw)));r=m(x)
            assert unpack(decode(k,r,b))==b''.join(permutation(a) for a in raw)
            tests.append(dict(k=k,b=b,states=b,rounds=24,exact=True,weights_bytes=sum(v.numel()*2 for v in m.buffers()),narrowest_width=b if k=='V' else 64,max_kernel_extent=max(max(v.shape[2:]) for name,v in m.named_buffers() if v.ndim==4 and not name.startswith('sign')),retained=k!='D'))
    write(out/'screen.json',dict(theta_combinations=2048,chi_combinations=8,tests=tests))
    print(best,tests)
if __name__=='__main__':start()

