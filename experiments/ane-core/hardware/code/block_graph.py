"""Matched two-residue channels in blocks of 25 or 32. Dummy channels never influence active state.
The 64-channel arm is a hardware-informed hypothesis, not a measured tiling claim.
"""
import numpy as np
import torch
from torch.nn import functional as F
from phase_graph import parameters,SCHEDULES

def block_parameters(k):
 assert k in (25,32);N=2*k
 base,halos=parameters(2,SCHEDULES['phase']);idx=np.array([j*k+l for l in range(25) for j in range(2)])
 w={name:base[name] for name in ('left','right')};w['tc']=np.zeros((10,N,1,1),dtype='e');w['tc'][:,idx]=base['tc']
 d=np.zeros((N,10,1,1),dtype='e')
 for l in range(25):
  for j in range(2):d[j*k+l,(l%5)*2+j,0,0]=1
 for j in range(2):
  for l in range(25,k):d[j*k+l,j,0,0]=1
 w['dmap']=d
 for h in sorted(set(SCHEDULES['phase'])):
  old=base[f'route{h}'];route=np.zeros((N,1,1,old.shape[-1]),dtype='e');route[idx]=old
  M=np.zeros((N,N,1,1),dtype='e');M[idx[:,None],idx[None,:],0,0]=base[f'mix{h}'][:,:,0,0]
  for j in range(2):
   for l in range(25,k):
    n=j*k+l;route[n,0,0,-1]=1;M[n,[j*k+25,j*k+26,j*k+27],0,0]=[2,-1,1]
  w[f'route{h}']=route;w[f'mix{h}']=M
 mask=np.zeros((24,N,1,32),dtype='e');mask[:,idx]=base['mask'];w['mask']=mask
 return w,halos
class BlockGraph(torch.nn.Module):
 def __init__(self,k,batch):
  super().__init__();self.k=k;self.N=2*k;self.b=batch;self.seq=SCHEDULES['phase'];w,halos=block_parameters(k);self.halos=halos
  for n,a in w.items():self.register_buffer(n,torch.from_numpy(a.copy()))
  if k>25:self.register_buffer('zero',torch.zeros((1,2,k-25,batch,32),dtype=torch.float16))
 def forward(self,a):
  b,k,N=self.b,self.k,self.N
  a=a.reshape(1,25,b,32,2).permute(0,4,1,2,3)
  if k>25:a=torch.cat((a,self.zero),dim=2)
  a=a.reshape(1,N,b,32)
  for r,h in enumerate(self.seq):
   p=F.conv2d(a,self.tc);p=1-torch.abs(torch.abs(torch.abs(p+1)-4)-2)
   z=torch.cat((p[:,:,:,-1:],p),dim=3)
   d=F.conv2d(z,self.left)*F.conv2d(z,self.right)
   a=a*F.conv2d(d,self.dmap)
   halo=self.halos[r];z=torch.cat((a[:,:,:,-halo:],a),dim=3)
   q=F.conv2d(z,getattr(self,f'route{h}'),groups=N)
   a=(1-torch.relu(3-torch.abs(F.conv2d(q,getattr(self,f'mix{h}'))+1)))*self.mask[r].reshape(1,N,1,32)
  a=a.reshape(1,2,k,b,32)
  if k>25:a=a[:,:,:25,:,:]
  return a.permute(0,2,3,4,1).reshape(1,25,b,64)
