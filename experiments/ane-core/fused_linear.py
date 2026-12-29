"""Experimental F/F3 tensor circuits: fuse theta, rho, pi and optionally chi routing.
This is a numerical/graph-design experiment, not an ANE placement claim.
No device execution, conversion, scheduling, or commissioning hooks.
"""
import numpy as np


def rotations():
    out=[0]*25;x,y=1,0
    for t in range(24):
        out[5*y+x]=(t+1)*(t+2)//2%64
        x,y=y,(2*x+3*y)%5
    return out


def constants():
    lfsr=1
    for _ in range(24):
        v=0
        for j in range(7):
            v|=(lfsr&1)<<((1<<j)-1)
            lfsr=((lfsr<<1)^(0x71 if lfsr&128 else 0))&255
        yield v


def kernels(banks=1):
    """K[out,in,offset], circular pad 63 left, correlation at tap 63-delay.
    For each pi destination, exactly 11 distinct signed terms give theta parity.
    For F3 duplicate and permute the output filters, eliminating chi-neighbor
    gathers at the cost of 3x dense convolution work.
    """
    if banks not in (1,3):raise ValueError('banks must be 1 or 3')
    k=np.zeros((25,25,64),dtype=np.int8)
    for i,r in enumerate(rotations()):
        x,y=i%5,i//5; out=y+5*((2*x+3*y)%5)
        terms=[(i,r)] + [(5*j+(x-1)%5,r) for j in range(5)] + [(5*j+(x+1)%5,(r+1)%64) for j in range(5)]
        if len(set(terms))!=11:raise ValueError('unexpected coincident term')
        for src,delay in terms:k[out,src,63-delay]=1
    assert np.all(k.sum(axis=(1,2))==11)
    if banks==1:return k
    order=np.arange(25).reshape(5,5)
    return np.concatenate([k[np.roll(order,-d,axis=1).reshape(-1)] for d in range(3)],axis=0)


def indices(k):
    coords=np.array([np.argwhere(f) for f in k],dtype=np.int32)
    assert coords.shape==(len(k),11,2)
    return coords[:,:,0,None]*64+(np.arange(64)[None,None,:]+coords[:,:,1,None]-63)%64


def fold(v):
    return 1-np.abs(np.abs(np.abs(np.abs(v)-6)-4)-2)


def signs(raw):
    a=np.frombuffer(raw,dtype=np.uint8).reshape(-1,200)
    return (1-2*np.unpackbits(a,axis=1,bitorder='little').astype(np.int16)).reshape(-1,25,64)


def raw(a):
    if not np.all((a==1)|(a==-1)):raise ValueError('not exact signed bits')
    return np.packbits((a.reshape(-1,1600)==-1),axis=1,bitorder='little').tobytes()


def evaluate(a,banks=1,depth=24):
    """Sparse NumPy reference of exact dense filter banks, all sums int16.
    Return canonical signed layout (B,25,64). No Torch or Apple runtime required.
    """
    if not 1<=depth<=24:raise ValueError('bad depth')
    ind=indices(kernels(banks));rb=np.arange(64,dtype=np.uint64)
    a=np.asarray(a,dtype=np.int16)
    if a.ndim!=3 or a.shape[1:]!=(25,64) or not np.all((a==1)|(a==-1)):raise ValueError('bad signed input')
    for rc in list(constants())[:depth]:
        v=fold(a.reshape(-1,1600)[:,ind].sum(axis=2,dtype=np.int16)+1)
        if banks==1:
            v=v.reshape(-1,5,5,64);v=v*np.maximum(-np.roll(v,-1,axis=2),np.roll(v,-2,axis=2));a=v.reshape(-1,25,64)
        else:
            v,v1,v2=np.split(v,3,axis=1);a=v*np.maximum(-v1,v2)
        a[:,0,:]*=(1-2*((np.uint64(rc)>>rb)&1).astype(np.int16))
    return a


def torch_model(banks=1,depth=24):
    """Construct an isolated FP16 candidate with current W-layout [1,25,B,64].
    Torch / Core ML conversion and Apple execution have NOT been qualified.
    """
    import torch
    from torch import nn
    from torch.nn import functional as F
    if not 1<=depth<=24:raise ValueError('bad depth')
    class Fused(nn.Module):
        def __init__(self):
            super().__init__();self.register_buffer('k',torch.tensor(kernels(banks)[:,:,None,:],dtype=torch.float16))
            for i,rc in enumerate(list(constants())[:depth]):
                b=np.ones((1,25,1,64),dtype=np.float16)
                b[0,0,0,:]=[1-2*((rc>>j)&1) for j in range(64)]
                self.register_buffer('rc'+str(i),torch.from_numpy(b))
        def forward(self,a):
            for i in range(depth):
                h=F.conv2d(torch.cat((a[:,:,:,1:],a),dim=3),self.k)+1
                v=1-torch.abs(torch.abs(torch.abs(torch.abs(h)-6)-4)-2)
                if banks==1:
                    v=v.reshape(1,5,5,a.shape[2],64)
                    u1=torch.cat((v[:,:,1:],v[:,:,:1]),dim=2)
                    u2=torch.cat((v[:,:,2:],v[:,:,:2]),dim=2)
                    a=(v*torch.maximum(-u1,u2)).reshape(1,25,a.shape[2],64)
                else:
                    v,v1,v2=v[:,0:25],v[:,25:50],v[:,50:75];a=v*torch.maximum(-v1,v2)
                a=a*getattr(self,'rc'+str(i))
            return a
    return Fused().eval()
