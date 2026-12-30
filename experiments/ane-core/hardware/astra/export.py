"""Frozen or new circuit -> strict Torch export/reload -> serialized ML Program -> byte replay.
No model is loaded by Apple. Only deterministic arithmetic circuits on Linux CPU.
"""
from common import *
import numpy as np
import argparse,traceback
def encode(k,b):
    bits=np.unpackbits(np.frombuffer(b,dtype=np.uint8).reshape(-1,200),axis=1,bitorder='little').reshape(-1,25,64).astype('e')
    if not k.startswith('U'):bits=1-2*bits
    return bits.transpose((1,2,0) if k=='V' else (1,0,2))[None].copy()
def decode(k,x):
    need(x.dtype==np.float16 and np.all(np.isin(x,[0,1] if k.startswith('U') else [-1,1])),'alphabet')
    a=x[0].transpose((2,0,1) if k=='V' else (1,0,2))
    return np.packbits((a==(1 if k.startswith('U') else -1)).reshape(-1,1600),axis=1,bitorder='little').tobytes()
def conv(a,x,s):
    w=a['weight'];co,ci,kh,kw=w.shape;n,c,h,l=x.shape;g=int(a['groups'])
    need(n==1 and c==ci*g and co%g==0 and a['pad_type'] in (b'valid',b'custom'))
    need(set(a)<={'weight','bias','groups','strides','dilations','pad_type','pad'})
    need(not a['pad'].any() and np.all(a['strides']==1))
    dh,dw=map(int,a['dilations']);ho=h-dh*(kh-1);wo=l-dw*(kw-1)
    need(tuple(s)==(1,co,ho,wo) and min(dh,dw,ho,wo)>0)
    bias=np.asarray(a.get('bias',np.zeros(co))).reshape(co,1,1)
    for t in (w,x,2*bias):need(np.isfinite(t).all() and np.array_equal(t,np.rint(t)),'fractional conv')
    # Bound arbitrary partial sums. Exact integer products. For a half-integer bias require the tighter half-unit bound.
    bound=np.abs(w.astype('f')).sum((1,2,3))*np.abs(x).max()+np.abs(bias).ravel()
    need(np.max(bound)<=(2048 if np.array_equal(bias,np.rint(bias)) else 1024),'conv interval too wide')
    y,ch,u,v=np.nonzero(w);counts=np.bincount(y,minlength=co)
    need(counts.min()==counts.max() and counts.min()>0)
    fan=int(counts[0]);origin=((ch+(y//(co//g))*ci)*h+u*dh)*l+v*dw
    idx=origin.reshape(co,fan,1,1)+(np.arange(ho)*l)[:,None]+np.arange(wo)
    need(idx.min()>=0 and idx.max()<c*h*l)
    r=(x.astype(np.int32).reshape(-1)[idx]*w[y,ch,u,v].reshape(co,fan,1,1).astype(np.int32)).sum(1)+bias
    return r.reshape(s).astype('e')
def replay(net,x,watch=None):
    from architecture_milcheck import eval_op
    v={**net.const,net.input:x}
    need(x.shape==net.shape and x.dtype==net.dtype)
    for typ,args,n,s,dt,refs in net.ops:
        a={k:([v[j] for j in js] if k=='values' else v[js[0]]) for k,js in args.items()}
        if typ=='conv':y=conv({k:b for k,b in a.items() if k!='x'},a['x'],s)
        elif typ=='relu':y=np.maximum(a['x'],np.float16(0))
        elif typ=='clip':y=np.clip(a['x'],a['alpha'],a['beta'])
        elif typ=='minimum':y=np.minimum(a['x'],a['y'])
        elif typ=='linear_activation':y=a['x']*a['alpha']+a['beta']
        else:y=eval_op(typ,a)
        need(y.shape==s and y.dtype==dt and np.isfinite(y).all(),str((typ,n,y.shape,s,y.dtype,dt)))
        if watch:watch(typ,n,y)
        v[n]=y
    return v[net.output]
def stats(net):
    depth={net.input:0,**{i:0 for i in net.const}};ops=[];mac=useful=layout=0
    for typ,args,n,s,dt,refs in net.ops:
        d=depth[n]=max(depth[j] for j in refs)+1
        m=z=0
        if typ=='conv':
            w=net.const[args['weight'][0]]
            m=int(np.prod(s)*np.prod(w.shape[1:]));mac+=m
            z=int(np.count_nonzero(w)*np.prod(s[2:]));useful+=z
        if typ in ('reshape','transpose','concat','slice_by_index','gather'):layout+=net.sizes[n]
        ops.append([typ,n,list(s),d,[j for j in refs if j not in net.const],m,z])
    need(net.stats['input_dependent']==len(net.ops))
    return {**net.stats,'critical_path':depth[net.output],'mac':mac,'nonzero_mac':useful,'layout_output_B':layout},ops
def run(a,k,d):
    import torch,coremltools as ct
    from architecture_milcheck import Saved
    from core_candidates import Permutation
    from fused_linear import torch_model
    torch.set_num_threads(1)
    f=nettle() if a.depth==24 else module(a.src/'physical-mac/comparators/oracle.py','scalar').py_f
    if a.depth!=24:
        ref=f;f=lambda b:ref(b,a.depth)
    raw=corpus(a.batch);want=many(f,raw)
    cases=[(torch.from_numpy(encode(k,inputs(a.batch,g))),want[g*a.batch*200:(g+1)*a.batch*200]) for g in range(8)]
    if k in ('W','V'):m=Permutation(k,a.batch,a.depth).eval()
    elif k in ('F1','F3'):m=torch_model(int(k[-1]),a.depth)
    else:
        from circuits import Circuit
        m=Circuit(k,a.batch,a.depth).eval()
    with torch.inference_mode():
        ep=torch.export.export(m,(cases[0][0],),strict=True)
        torch.export.save(ep,d/'model.pt2')
        e=torch.export.load(d/'model.pt2');m2=e.module()
        for x,y in cases:
            for z in (m(x),m2(x)):
                need(z.shape==x.shape and decode(k,z.numpy())==y,'Torch arithmetic')
        ml=ct.convert(e.run_decompositions({}),source='pytorch',compute_precision=ct.precision.FLOAT16,minimum_deployment_target=ct.target.macOS15,convert_to='mlprogram',skip_model_load=True)
        p=d/'model.mlpackage';ml.save(str(p))
        net=Saved(p);st,ops=stats(net)
        dump(d/'ops.json',ops)
        for x,y in cases:need(decode(k,replay(net,x.numpy()))==y,'serialized permutation')
    rec=dict(scope='Offline Torch CPU, strict reload, saved ML Program interpreted on Linux. No Apple compilation or inference.',source=SHA,tree=TREE,variant=k,batch=a.batch,depth=a.depth,states=len(raw)//200,input_sha256=sha(raw),output_sha256=sha(want),oracle='nettle' if a.depth==24 else 'prefix scalar',numpy=np.__version__,torch=torch.__version__,coremltools=ct.__version__,stats=st,files={q.relative_to(d).as_posix():sha(q) for q in sorted(d.rglob('*')) if q.is_file()})
    dump(d/'receipt.json',rec)
    print(k,'OK',st,flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('src',type=Path);p.add_argument('out',type=Path);p.add_argument('variants',nargs='+')
    p.add_argument('--depth',type=int,choices=(1,2,6,12,24),default=24);p.add_argument('--batch',type=int,default=8)
    a=p.parse_args();a.src=source(a.src);need(1<=a.batch<=64)
    a.out.mkdir(mode=0o700);bad=[]
    for k in a.variants:
        need(k.isalnum());d=a.out/k;d.mkdir()
        try:run(a,k,d)
        except Exception as e:
            bad.append(k);traceback.print_exc();dump(d/'failure.json',dict(variant=k,error=type(e).__name__,reason=str(e)[:400]))
    if bad:raise SystemExit('unresolved: '+str(bad))
