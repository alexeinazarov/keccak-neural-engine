"""Static signed FP16 Keccak-f[1600]. External experimental module. No NumPy in forward."""
import torch
from torch.nn import functional as F
from rho import R
from graph import RC
def shape(k,b):
    if k=='V':return (1,25,64,b)
    if k in ('W','D'):return (1,25,b,64)
    raise ValueError(k)
def encode(k,x):
    a=(1-2*x).reshape(len(x),25,64)
    return (a.permute(1,2,0) if k=='V' else a.permute(1,0,2)).unsqueeze(0).contiguous()
def decode(k,y,b):
    assert y.dtype==torch.float16 and tuple(y.shape)==shape(k,b) and torch.all((y==1)|(y==-1))
    v=y[0].permute(2,0,1) if k=='V' else y[0].permute(1,0,2)
    return (v.reshape(b,1600)==-1).to(torch.float16)
def fold(v):
    # v = signed sum + 1
    return 1-torch.abs(torch.abs(torch.abs(torch.abs(v)-6)-4)-2)
class Permutation(torch.nn.Module):
    def __init__(self,k,b,depth=24):
        super().__init__()
        self.k=k;self.b=b;self.depth=depth;self.axis=2 if k=='V' else 3
        assert k in 'WVD' and b>=1 and 1<=depth<=24
        def weight(name,s):
            t=torch.zeros(s,dtype=torch.float16);self.register_buffer(name,t);return t
        t=weight('theta',(25,25,2,1) if k=='V' else (25,25,1,2)).view(25,25,2)
        weight('bias',(25,)).fill_(1)
        for i in range(25):
            t[i,i,1]=1
            for y in range(5):
                t[i,5*y+(i-1)%5,1]=1
                t[i,5*y+(i+1)%5,0]=1
        if k=='V':
            u=weight('rho',(1600,64,1,1))
            for i,r in enumerate(R):
                for z in range(64):u[64*i+z,(z-r)%64]=1
            taps=1
        elif k=='W':
            u=weight('high',(25,25,1,8))
            for i,r in enumerate(R):u[i,i,0,7-r//8]=1
            taps=8
        else:taps=64
        p=weight('direct',(25,25,1,taps))
        q=weight('diff',(25,25,1,taps))
        for i,r in enumerate(R):
            x=i%5;y=i//5;row=5*((2*x+3*y)%5)
            tap=taps-1-r%taps
            p[row+y,i,0,tap]=1
            q[row+(y-1)%5,i,0,tap]=1
            q[row+(y-2)%5,i,0,tap]=-1
        for j,c in enumerate(RC[:depth]):
            w=weight('sign'+str(j),shape(k,1));w.fill_(1)
            for z in range(64):w.view(25,64)[0,z]=1-2*((c>>z)&1)
    def theta_state(self,a):
        h=torch.cat((a.narrow(self.axis,63,1),a),dim=self.axis)
        return fold(F.conv2d(h,self.theta,self.bias))
    def rotate_mix(self,t):
        if self.k=='V':
            p=F.conv2d(t.reshape(1,1600,1,self.b),self.rho,groups=25).reshape(1,25,64,self.b)
        else:
            p=torch.cat((t.narrow(3,1,63),t),dim=3)
            if self.k=='W':p=F.conv2d(p,self.high,dilation=(1,8))
        return F.conv2d(p,self.direct),F.conv2d(p,self.diff)
    def step(self,a,i):
        t=self.theta_state(a)
        v,d=self.rotate_mix(t)
        return (v*(1-torch.relu(d)))*getattr(self,'sign'+str(i))
    def forward(self,a):
        for i in range(self.depth):a=self.step(a,i)
        return a

