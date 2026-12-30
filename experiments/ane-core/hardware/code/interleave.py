"""Alternative bit interleavings for Keccak. NumPy FP16 exact circuit replay; torch graph builder optional.
Reference: Keccak implementation overview 3.2 section 2.1, applied to ANE-shaped tensors.
"""
import numpy as np,ctypes,hashlib,json,time,sys
from pathlib import Path
R=np.zeros(25,dtype=int); x,y=1,0
for t in range(24):R[x+5*y]=(t+1)*(t+2)//2%64;x,y=y,(2*x+3*y)%5
rc=[];lfsr=1
for r in range(24):
 c=0
 for j in range(7):
  if lfsr&1:c^=1<<((1<<j)-1)
  lfsr=((lfsr<<1)^(0x71 if lfsr&128 else 0))&255
 rc.append(c)
def build(s):
 assert s in (1,2,4,8,16,32,64)
 w=64//s;N=25*s;P=5*s
 # state channels are lane,residue; width is quotient in z=s*q+j
 tc=np.zeros((P,N,1,1),dtype='e');left=np.zeros((P,P,1,2),dtype='e');right=left.copy()
 for x in range(5):
  for j in range(s):
   k=x*s+j
   for y in range(5):tc[k,(x+5*y)*s+j,0,0]=1
   left[k,((x-1)%5)*s+j,0,1]=1
   right[k,((x+1)%5)*s+((j-1)%s),0,1-int(j==0)]=1
 # Rho: quotient shift attached to source residue; destination residue and pi are absorbed in chi matrix.
 shifts=np.array([(int(R[l])+j)//s%w for l in range(25) for j in range(s)])
 halo=int(shifts.max());route=np.zeros((N,1,1,halo+1),dtype='e'); inverse=np.full(N,-1,dtype=int)
 for l in range(25):
  x,y=l%5,l//5;dest=y+5*((2*x+3*y)%5)
  for j in range(s):
   source=l*s+j; target=dest*s+((j+int(R[l]))%s)
   route[source,0,0,halo-shifts[source]]=1;inverse[target]=source
 assert len(set(inverse))==N and min(inverse)==0
 mix=np.zeros((N,N,1,1),dtype='e');mi=[]
 for l in range(25):
  x,y=l%5,l//5
  for j in range(s):
   ids=[inverse[(5*y+(x+k)%5)*s+j] for k in range(3)];mi.append(ids)
   for i,weight in zip(ids,(2,-1,1)):mix[l*s+j,i,0,0]=weight
 mask=np.ones((24,N,1,w),dtype='e')
 for r in range(24):
  for z in range(64):
   if rc[r]>>z&1:mask[r,z%s,0,z//s]=-1
 # full dense MAC cost for the conv structure, not sparse hardware or measured operations.
 mac= (P*N+2*P*P*2+N*(halo+1)+N*N)*w
 return dict(s=s,w=w,N=N,P=P,halo=halo,shifts=shifts,tc=tc,left=left,right=right,route=route,inverse=inverse,mix=mix,mi=np.asarray(mi),mask=mask,dense_MAC_per_round=int(mac))
def encode(A,s):return (1-2*A.astype(np.int16)).reshape(-1,25,64//s,s).transpose(0,1,3,2).reshape(-1,25*s,64//s).astype('e')
def decode(B,s):return (B.reshape(-1,25,s,64//s).transpose(0,1,3,2).reshape(-1,1600)<0).astype(np.uint8)
def replay(A,c):
 s,w,N,P=c['s'],c['w'],c['N'],c['P'];b=encode(A,s)
 # Compute indices from the actual generated convolution weights, not a second hand-coded route.
 tc=np.nonzero(c['tc'][:, :, 0,0])[1].reshape(P,5)
 le=np.nonzero(c['left'][:,:,0,:]);ri=np.nonzero(c['right'][:,:,0,:]);m=np.nonzero(c['mix'][:,:,0,0]);weights=c['mix'][m[0],m[1],0,0].reshape(N,3)
 ch=m[1].reshape(N,3);qidx=(np.arange(w)[None,:]-c['shifts'][:,None])%w
 for r in range(24):
  q=b[:,tc,:].sum(2,dtype=np.float16);C=1-abs(abs(abs(q+1)-4)-2)
  h=np.concatenate([C[:,:,-1:],C],axis=2)
  L=h[:,le[1][:,None],np.arange(w)[None,:]+le[2][:,None]]
  H=h[:,ri[1][:,None],np.arange(w)[None,:]+ri[2][:,None]]
  t=(b.reshape(-1,5,5*s,w)*(L*H)[:,None,:,:]).reshape(-1,N,w)
  p=t[:,np.arange(N)[:,None],qidx]
  u=abs((p[:,ch,:]*weights[None,:,:,None]).sum(2,dtype=np.float16)+1)
  b=(1-np.maximum(np.float16(0),3-u))*c['mask'][r,:,0,:]
  assert b.dtype==np.float16 and np.all((b==1)|(b==-1))
 return decode(b,s)
# Optional static Torch implementation using precisely the same weights. The NumPy path qualifies arithmetic, not this exporter.
def torch_module(s,batch,canonical=True):
 import torch
 from torch.nn import functional as F
 c=build(s)
 class Graph(torch.nn.Module):
  def __init__(self):
   super().__init__()
   for k in ('tc','left','right','route','mix','mask'):self.register_buffer(k,torch.from_numpy(c[k].copy()))
  def forward(self,a):
   if canonical:
    a=a.reshape(1,25,batch,c['w'],s).permute(0,1,4,2,3).reshape(1,25*s,batch,c['w'])
   for r in range(24):
    p=F.conv2d(a,self.tc);p=1-torch.abs(torch.abs(torch.abs(p+1)-4)-2)
    h=torch.cat((p[:,:,:,-1:],p),dim=3)
    d=F.conv2d(h,self.left)*F.conv2d(h,self.right)
    x=(a.reshape(1,5,5*s,batch,c['w'])*d.reshape(1,1,5*s,batch,c['w'])).reshape(1,25*s,batch,c['w'])
    h=torch.cat((x[:,:,:,-c['halo']:],x),3) if c['halo'] else x
    q=F.conv2d(h,self.route,groups=25*s)
    a=(1-torch.relu(3-torch.abs(F.conv2d(q,self.mix)+1)))*self.mask[r].reshape(1,25*s,1,c['w'])
   if canonical:
    a=a.reshape(1,25,s,batch,c['w']).permute(0,1,3,4,2).reshape(1,25,batch,64)
   return a
 return Graph()
if __name__=='__main__':
 lib=ctypes.CDLL('libnettle.so.8');f=lib.nettle_sha3_permute;f.argtypes=[ctypes.c_void_p];f.restype=None
 rng=np.random.default_rng(20261230);A=np.concatenate([np.zeros((1,25,64),np.uint8),np.ones((1,25,64),np.uint8),np.eye(1600,dtype=np.uint8).reshape(1600,25,64),rng.integers(0,2,(198,25,64),dtype=np.uint8)])
 raw=np.packbits(A.reshape(-1,1600),axis=1,bitorder='little');expected=[]
 for a in raw:
  v=(ctypes.c_uint64*25).from_buffer_copy(a.tobytes());f(ctypes.byref(v));expected.append(bytes(v))
 expected=b''.join(expected);result=[]
 for s in (1,2,4,8,16):
  t=time.monotonic();c=build(s);outs=[]
  for i in range(0,len(A),64):outs.append(np.packbits(replay(A[i:i+64],c),axis=1,bitorder='little').tobytes())
  out=b''.join(outs);assert out==expected,s
  # Mutate the route shift map used by NumPy replay; require detectable discrepancy.
  m=build(s);k=int(np.flatnonzero(m['shifts']!=0)[0]);m['shifts'][k]=0
  wrong=replay(A[1600:1620],m);correct=replay(A[1600:1620],c);bad=int(np.any(wrong!=correct,axis=1).sum());assert bad>0
  row=dict(factor=s,channels=25*s,width=c['w'],FP16_width_bytes=2*c['w'],rho_halo=c['halo'],dense_conv_MACs_per_state_24rounds=c['dense_MAC_per_round']*24,number_nonzero_conv_weights=sum(int(np.count_nonzero(c[k])) for k in ('tc','left','right','route','mix')),states=len(A),mismatches=0,mutant_rejected=bad,output_sha256=hashlib.sha256(out).hexdigest(),seconds=round(time.monotonic()-t,3));result.append(row);print(row,flush=True)
 Path('interleave-receipt.json').write_text(json.dumps(dict(scope='NumPy float16 replay of generated sparse weights; unexecuted optional Torch module; no Core ML or physical ANE',rows=result),indent=2)+'\n')
