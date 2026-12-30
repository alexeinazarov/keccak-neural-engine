"""Public static Core ML candidate family; dimensions are explicit experiment factors."""
import numpy as np
import torch
from torch.nn import functional as F
from frames import Forward, need

# name -> block size, group layout variant, theta pair, chi fold, rho route, spatial orientation, halo construction
ARMS = {
 'P25': (25,'plain',False,False,'direct','W','concat'),
 'P32': (32,'plain',False,False,'direct','W','concat'),
 'D32': (32,'dense_frame',False,False,'direct','W','concat'),
 'A32': (32,'group',False,False,'direct','W','concat'),
 'D25': (25,'dense_frame',False,False,'direct','W','concat'),
 'A25': (25,'group',False,False,'direct','W','concat'),
 'B32': (32,'plain',True,False,'direct','W','concat'),
 'C32': (32,'plain',False,True,'direct','W','concat'),
 'F32': (32,'group',False,False,'split3','W','concat'),
 'F25': (25,'group',False,False,'split3','W','concat'),
 'H32': (32,'group',False,False,'direct','H','concat'),
 'HF32': (32,'group',False,False,'split3','H','concat'),
 'HP32': (32,'group',False,False,'split3','H','padadd'),
 'HPC32': (32,'group',True,True,'split3','H','padadd'),
 'R32': (32,'group',False,False,'dilate4','W','concat'),
 'H25': (25,'group',False,False,'direct','H','concat'),
 'HA32': (32,'group',False,False,'direct','H','padadd'),
 'HA25': (25,'group',False,False,'direct','H','padadd'),
 'T32': (32,'group',False,False,'split3','H','concat'),
 'TB32': (32,'group',True,False,'split3','H','concat'),
}
class HardwareGraph(Forward):
 def __init__(self,label,batch):
  k,mode,pair,fold,route,orientation,halo=ARMS[label]
  super().__init__(mode,k,batch)
  self.pair,self.fold,self.route,self.orientation,self.halo_mode=pair,fold,route,orientation,halo
  if pair:
   self.register_buffer('paired',self.left+self.right)
  if label in ('T32','TB32'):
   # 10 -> 16 parity channels only: six benign copies are ignored by dmap.
   for name in set(t[0] for t in self.steps):
    w=getattr(self,name);setattr(self,name,torch.cat((w,w[:6]),0))
   for name in set(t[1] for t in self.steps):
    w=getattr(self,name);setattr(self,name,F.pad(w,(0,0,0,0,0,6)))
   for name in ('left','right','paired'):
    if hasattr(self,name):
     w=getattr(self,name);setattr(self,name,F.pad(torch.cat((w,w[:6]),0),(0,0,0,0,0,6)))
  self.parts={}
  for col,dm,rho,mix,rc,g,m in self.steps:
   if rho in self.parts: continue
   w=getattr(self,rho).numpy()
   need(np.all(w.sum(-1)==1) and np.all((w==0)|(w==1)), 'one-hot route')
   if route=='direct': caps=[m]; dilation=[1]
   elif route=='split3': caps=[9,9,m-18]; dilation=[1,1,1]
   elif route=='dilate4': caps=[6,m-24]; dilation=[4,1]
   else: raise ValueError(route)
   need(sum(c*d for c,d in zip(caps,dilation))==m and min(caps)>=0,'support')
   a=[np.zeros((2*k,1,1,c+1),'e') for c in caps]
   for i in range(2*k):
    t=int(np.argmax(w[i])); original=t
    for z,c,d in zip(a,caps,dilation):
     p=min(c,t//d);z[i,0,0,p]=1;t-=d*p
    need(t==0,'tap decomposition')
   names=[]
   for j,z in enumerate(a):
    name=rho+'part'+str(j);self.register_buffer(name,torch.from_numpy(z.copy()));names.append(name)
   self.parts[rho]=tuple(zip(names,dilation))
 def cv(self,x,w,groups=1,dilation=1):
  if self.orientation=='H':return F.conv2d(x,w.transpose(2,3),groups=groups,dilation=(dilation,1))
  return F.conv2d(x,w,groups=groups,dilation=(1,dilation))
 def halo(self,x,m):
  if self.orientation=='H':
   tail=x[:,:,-m:,:]
   if self.halo_mode=='concat':return torch.cat((tail,x),2)
   return F.pad(tail,(0,0,0,32))+F.pad(x,(0,0,m,0))
  tail=x[:,:,:,-m:]
  if self.halo_mode=='concat':return torch.cat((tail,x),3)
  return F.pad(tail,(0,32))+F.pad(x,(m,0))
 def forward(self,a):
  k,b,n=self.k,self.b,self.n
  a=a.reshape(1,25,b,32,2).permute(0,4,1,2,3)
  if k>25:
   if self.halo_mode=='padadd':a=F.pad(a,(0,0,0,0,0,k-25))
   else:a=torch.cat((a,self.padzero),2)
  a=a.reshape(1,n,b,32)
  if self.orientation=='H':a=a.transpose(2,3)
  for col,dm,rho,mix,rc,g,m in self.steps:
   p=self.cv(a,getattr(self,col))
   p=1-torch.abs(torch.abs(torch.abs(p+1)-4)-2)
   v=self.halo(p,1)
   if self.pair:d=torch.abs(self.cv(v,self.paired))-1
   else:d=self.cv(v,self.left)*self.cv(v,self.right)
   t=a*self.cv(d,getattr(self,dm))
   q=self.halo(t,m)
   for name,dil in self.parts[rho]:q=self.cv(q,getattr(self,name),groups=n,dilation=dil)
   v=torch.abs(self.cv(q,getattr(self,mix),groups=g)+1)
   y=2-torch.abs(v-4) if self.fold else 1-torch.relu(3-v)
   mask=getattr(self,rc)
   if self.orientation=='H':mask=mask.transpose(2,3)
   a=y*mask
  if self.orientation=='H':a=a.transpose(2,3)
  a=a.reshape(1,2,k,b,32)[:,:,:25,:,:]
  return a.permute(0,2,3,4,1).reshape(1,25,b,64)
