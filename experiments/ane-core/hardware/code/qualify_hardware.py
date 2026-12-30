"""Qualify exact generated ML Programs, with a fresh independent basis/state corpus."""
from pathlib import Path
import sys, argparse, json, hashlib, traceback, time, os
import numpy as np
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'astra'))
from common import source,nettle,many,corpus,sha,dump,TREE,SHA,need
from export import encode,decode,replay,stats,conv
from arithmetic import raw_states
from architecture_milcheck import Saved
from hardware_graph import HardwareGraph,ARMS
from ledger import vector
import coremltools as ct,torch
# Allow only the newly introduced zero constant pad. Everything else uses vetted evaluator.
import architecture_milcheck as am
old_eval=am.eval_op
def eval_op(typ,a):
 if typ=='pad':
  x=a['x'];pad=np.asarray(a['pad']).reshape(-1,2)
  need(a['mode']==b'constant' and float(a['constant_val'])==0 and len(pad)<=x.ndim and (pad>=0).all(),'nonzero or unsupported padding')
  p=[(0,0)]*(x.ndim-len(pad))+[tuple(map(int,r)) for r in pad]
  return np.pad(x,p,mode='constant',constant_values=0)
 return old_eval(typ,a)
am.eval_op=eval_op
def audit(net):
 rows=[]
 for t,args,n,s,dt,refs in net.ops:
  if t=='conv':
   w=net.const[args['weight'][0]];d=net.const[args['dilations'][0]]
   groups=int(net.const[args['groups'][0]])
   rows.append(dict(name=n,shape=list(s),weight_shape=list(w.shape),groups=groups,dilation=list(map(int,d)),effective_width=int(1+d[1]*(w.shape[3]-1)),weight_bytes=w.nbytes,
       coeff_l1_max=float(np.abs(w.astype('f')).sum((1,2,3)).max())))
 return rows
def run(a,label,b):
 d=a.out/f'{label}-B{b}';d.mkdir()
 t=time.monotonic();raw=corpus(b)
 # independent fresh 256 full states + 32 edge cases; batch-aligned with full basis enabled
 data=raw_states() if a.extended else hashlib.shake_256(b'ANE-hardware-feasible-20261230-v1').digest(256*200)+bytes(200)+b'\xff'*200+b'\xaa\x55'*100+b''.join((1<<(64*i+(i*7)%64)).to_bytes(200,'little') for i in range(25))+b''.join((1<<i).to_bytes(200,'little') for i in (0,1,62,63))
 need(len(data)%200==0,'corpus'); want=many(nettle(),data)
 block=b*200;m=HardwareGraph(label,b).eval()
 x=torch.from_numpy(encode('W',raw[:block]))
 def compare(f,data):
  want=many(nettle(),data)
  for i in range(0,len(data),block):
   part=data[i:i+block];inp=encode('W',part.ljust(block,b'\0'));y=f(inp)
   need(decode('W',y)[:len(part)]==want[i:i+len(part)],f'{label} mismatch {i}')
 with torch.inference_mode():
  compare(lambda inp:m(torch.from_numpy(inp)).numpy(),raw)
  ep=torch.export.export(m,(x,),strict=True);p=d/'graph.pt2';torch.export.save(ep,p);loaded=torch.export.load(p);compare(lambda inp:loaded.module()(torch.from_numpy(inp)).numpy(),raw);torch_hash=sha(p);p.unlink()
  ml=ct.convert(loaded.run_decompositions({}),source='pytorch',compute_precision=ct.precision.FLOAT16,minimum_deployment_target=ct.target.macOS15,convert_to='mlprogram',skip_model_load=True)
  pkg=d/'model.mlpackage';ml.save(str(pkg));net=Saved(pkg);st,ops=stats(net)
  compare(lambda inp:replay(net,inp),data)
  # Structural mutant: shift one actual one-hot selector row. The replay must detect the changed output.
  convs=audit(net);chosen=next(r for r in convs if r['weight_shape'][2]*r['weight_shape'][3]>2 and r['groups']>1)
  op=next(o for o in net.ops if o[2]==chosen['name']);key=op[1]['weight'][0];original=net.const[key];mut=original.copy();flat=mut[0].reshape(-1);i=int(flat.argmax());flat[i]=0;flat[(i+1)%len(flat)]=1
  net.const[key]=mut; yy=decode('W',replay(net,x.numpy()));net.const[key]=original
  changed=sum(yy[j:j+200]!=many(nettle(),raw[:block])[j:j+200] for j in range(0,block,200));need(changed>0,'route mutant accepted')
 dump(d/'ops.json',ops);dump(d/'convolutions.json',convs)
 rec=dict(scope='Linux CPU eager, strict reload, offline saved MIL, no Apple compilation or placement',source=SHA,tree=TREE,label=f'{label}-B{b}',batch=b,depth=24,eager_states=len(raw)//200,saved_states=len(data)//200,input_sha256=sha(data),output_sha256=sha(want),oracle='nettle',numpy=np.__version__,torch=torch.__version__,coremltools=ct.__version__,torch_export_sha256=torch_hash,mutated_states_rejected=changed,stats=st,seconds=round(time.monotonic()-t,3))
 rec['cost']=vector(rec['label'],rec,ops);rec['files']={q.relative_to(d).as_posix():sha(q) for q in sorted(d.rglob('*')) if q.is_file()};dump(d/'receipt.json',rec)
 print(rec['label'],rec['saved_states'],rec['cost']['dense_per_state'],rec['seconds'],flush=True)
def main():
 p=argparse.ArgumentParser();p.add_argument('source',type=Path);p.add_argument('out',type=Path);p.add_argument('--batch',type=int,default=32,choices=[8,32]);p.add_argument('--extended',action='store_true');p.add_argument('labels',nargs='+',choices=ARMS);a=p.parse_args()
 source(a.source);need(torch.__version__=='2.7.0+cpu' and ct.__version__=='9.0' and np.__version__=='2.3.5','pin mismatch');torch.set_num_threads(1);a.out.mkdir(parents=True,exist_ok=True)
 bad=[]
 for l in a.labels:
  try:run(a,l,a.batch)
  except Exception as e:
   traceback.print_exc();dump(a.out/f'{l}-B{a.batch}'/'failure.json',dict(type=type(e).__name__,reason=str(e)));bad.append(l)
 if bad:raise SystemExit(str(bad))
if __name__=='__main__':main()
