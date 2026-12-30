"""Static public-operator graph, canonical signed FP16 shape [1,25,B,64].
Independent experimental overlay, not a physical ANE authorization path.
"""
import numpy as np
import torch
from torch.nn import functional as F
from interleave import R,rc,build
from compose import route

SCHEDULES={'plain':(0,)*24,'phase':(9,)*21+(11,28,28),
           'spread':tuple(11 if r==2 else 28 if r in (10,19) else 9 for r in range(24))}
assert all(len(p)==24 and sum(p)%64==0 for p in SCHEDULES.values())

def parameters(s,schedule):
 c=build(s);N,w=c['N'],c['w'];weights={k:c[k] for k in ('tc','left','right')};halos=[];p=0
 for h in sorted(set(schedule)):
  sh,mi,halo=route(s,h);r=np.zeros((N,1,1,halo+1),dtype=np.float16);m=np.zeros((N,N,1,1),dtype=np.float16)
  for i in range(N):
   r[i,0,0,halo-sh[i]]=1
   m[i,mi[i],0,0]=[2,-1,1]
  weights[f'route{h}']=r;weights[f'mix{h}']=m
 mask=np.ones((24,N,1,w),dtype=np.float16)
 for i,h in enumerate(schedule):
  p=(p+h)%64;halos.append(weights[f'route{h}'].shape[-1]-1)
  for z in range(64):
   if rc[i]>>z&1:
    q=(z+p)%64;mask[i,q%s,0,q//s]=-1
 weights['mask']=mask
 return weights,halos

class Interleaved(torch.nn.Module):
 def __init__(self,s,batch,schedule='plain'):
  super().__init__();self.s=s;self.b=batch;self.w=64//s;self.seq=SCHEDULES[schedule];self.N=25*s
  w,h=parameters(s,self.seq);self.halos=h
  for k,v in w.items():self.register_buffer(k,torch.from_numpy(v.copy()))
 def forward(self,a):
  s,b,w,N=self.s,self.b,self.w,self.N
  if s!=1:a=a.reshape(1,25,b,w,s).permute(0,1,4,2,3).reshape(1,N,b,w)
  for r,h in enumerate(self.seq):
   p=F.conv2d(a,self.tc);p=1-torch.abs(torch.abs(torch.abs(p+1)-4)-2)
   z=torch.cat((p[:,:,:,-1:],p),dim=3)
   d=F.conv2d(z,self.left)*F.conv2d(z,self.right)
   a=(a.reshape(1,5,5*s,b,w)*d.reshape(1,1,5*s,b,w)).reshape(1,N,b,w)
   k=self.halos[r];z=torch.cat((a[:,:,:,-k:],a),dim=3) if k else a
   q=F.conv2d(z,getattr(self,f'route{h}'),groups=N)
   a=(1-torch.relu(3-torch.abs(F.conv2d(q,getattr(self,f'mix{h}'))+1)))*self.mask[r].reshape(1,N,1,w)
  if s!=1:a=a.reshape(1,25,s,b,w).permute(0,1,3,4,2).reshape(1,25,b,64)
  return a
