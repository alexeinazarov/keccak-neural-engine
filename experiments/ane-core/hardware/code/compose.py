"""Compose Keccak designers' interleaving with Astra's terminal-zero phase schedule."""
import numpy as np, ctypes, hashlib, json, time
from interleave import R,rc,build,encode,decode
from pathlib import Path
# Rho increment h in the stored z-coordinate; quotient shifts plus residue routing.
def route(s,h):
 c=build(s);w=c['w'];N=c['N'];shifts=np.zeros(N,int);inv=np.full(N,-1,int)
 for l in range(25):
  x,y=l%5,l//5;dest=y+5*((2*x+3*y)%5);rot=(int(R[l])+h)%64
  for j in range(s):
   source=l*s+j;shifts[source]=(j+rot)//s%w;inv[dest*s+(j+rot)%s]=source
 assert len(set(inv))==N and min(inv)==0
 src=[]
 for l in range(25):
  x,y=l%5,l//5
  for j in range(s):src.append([inv[(5*y+(x+k)%5)*s+j] for k in range(3)])
 halo=int(shifts.max());return shifts,np.asarray(src),halo
# Exact DP on this interleaved halo objective for each h, terminal phase zero.
def schedule(s):
 costs=[route(s,h)[2] for h in range(64)]
 for cap in sorted(set(costs)):
  D={0:(0,())}
  for _ in range(24):
   E={}
   for p,(cost,seq) in D.items():
    for h,v in enumerate(costs):
     if v<=cap:
      q=(p+h)%64;n=(cost+v,seq+(h,))
      if q not in E or n<E[q]:E[q]=n
   D=E
  if 0 in D:return D[0][1]
def replay(A,s,seq):
 c=build(s);w,N,P=c['w'],c['N'],c['P'];b=encode(A,s);p=0
 tc=np.nonzero(c['tc'][:,:,0,0])[1].reshape(P,5);le=np.nonzero(c['left'][:,:,0,:]);ri=np.nonzero(c['right'][:,:,0,:]);routes={h:route(s,h) for h in set(seq)}
 for r,h in enumerate(seq):
  C=1-abs(abs(abs(b[:,tc,:].sum(2,dtype=np.float16)+1)-4)-2);buf=np.concatenate([C[:,:,-1:],C],axis=2)
  L=buf[:,le[1][:,None],np.arange(w)[None,:]+le[2][:,None]];H=buf[:,ri[1][:,None],np.arange(w)[None,:]+ri[2][:,None]]
  t=(b.reshape(-1,5,5*s,w)*(L*H)[:,None,:,:]).reshape(-1,N,w);sh,mi,_=routes[h]
  q=t[:,np.arange(N)[:,None],(np.arange(w)[None,:]-sh[:,None])%w];u=abs((q[:,mi,:]*np.array([2,-1,1],dtype='e')[None,None,:,None]).sum(2,dtype=np.float16)+1)
  b=1-np.maximum(np.float16(0),3-u);p=(p+h)%64
  for z in range(64):
   if rc[r]>>z&1:
    k=(z+p)%64;b[:,k%s,k//s]*=-1
  assert b.dtype==np.float16 and np.all((b==1)|(b==-1))
 assert p==0
 return decode(b,s)
if __name__=='__main__':
 s=2;seq=schedule(s);reference=[9]*21+[11,28,28];assert sum(seq)%64==0 and sum(reference)%64==0
 rng=np.random.default_rng(20261230);A=np.concatenate([np.zeros((1,25,64),np.uint8),np.ones((1,25,64),np.uint8),np.eye(1600,dtype=np.uint8).reshape(1600,25,64),rng.integers(0,2,(198,25,64),dtype=np.uint8)])
 lib=ctypes.CDLL('libnettle.so.8');f=lib.nettle_sha3_permute;f.argtypes=[ctypes.c_void_p];f.restype=None;expect=[]
 for a in np.packbits(A.reshape(-1,1600),axis=1,bitorder='little'):
  v=(ctypes.c_uint64*25).from_buffer_copy(a.tobytes());f(ctypes.byref(v));expect.append(bytes(v))
 expect=b''.join(expect);rows=[]
 for name,incs in [('Astra-phase-interleaved',reference),('interleave-specific-optimized',seq)]:
  t=time.monotonic();outs=[]
  for i in range(0,len(A),64):outs.append(np.packbits(replay(A[i:i+64],s,incs),axis=1,bitorder='little').tobytes())
  out=b''.join(outs);assert out==expect;halos=[route(s,h)[2] for h in incs];c=build(s);mac=c['dense_MAC_per_round']*24+25*s*c['w']*(sum(halos)-24*c['halo']);row=dict(name=name,increments=list(incs),halos=halos,max_halo=max(halos),total_halo=sum(halos),dense_conv_MACs_per_state_24rounds=int(mac),states=len(A),mismatches=0,sha256=hashlib.sha256(out).hexdigest(),seconds=round(time.monotonic()-t,3));print(row,flush=True);rows.append(row)
 Path('compose-receipt.json').write_text(json.dumps(dict(scope='offline exact NumPy tensor replay, no hardware or MIL export',rows=rows),indent=2)+'\n')
