"""Static FP16 public PyTorch operators. Import after putting the supplied source/ on sys.path."""
from itertools import product
import numpy as np
import torch
from torch.nn import functional as F
from block_graph import block_parameters
from interleave import R
from phase_graph import SCHEDULES

SEQ = tuple(SCHEDULES['phase'])
def need(ok, what):
    if not ok:
        raise ValueError(what)

def order(k, shift=None):
    """For each physical channel return its canonical Pk channel index."""
    v = np.arange(2*k)
    if shift is not None:
        for i, rot in enumerate(R):
            if (int(rot)+shift) % 2:
                v[i], v[k+i] = v[k+i], v[i]
    return v

def transitions(k=32):
    """Search the no-added-permutation family. A row is a five-cycle at fixed y,residue.
    A grouped projection forces all members of that cycle into one group.
    Test connectivity across two successive grouped stages even under arbitrary lane labels.
    """
    sizes = {}
    for h in sorted(set(SEQ)):
        sets = [{i} for i in range(20)]
        for x,y,j in product(range(5), range(5), range(2)):
            u = 5*j+y
            v = 10 + 5*((j+int(R[x+5*y])+h)%2) + (2*x+3*y)%5
            a = next(s for s in sets if u in s)
            b = next(s for s in sets if v in s)
            if a is not b:
                a.update(b)
                sets.remove(b)
        sizes[h] = sorted(map(len,sets))
    need(all(s == [20] for s in sizes.values()), 'consecutive grouping bound')
    w,_ = block_parameters(k)
    # First input ordering is fixed and its first mix crosses the group boundary.
    m = w['mix'+str(SEQ[0])][:,:,0,0]
    need(np.any(m[:k,k:]) and np.any(m[k:,:k]), 'first projection')
    # Directly check for a mixed-residue input row irrespective of output ordering.
    need(any(len(set(np.flatnonzero(row)//k)) == 2 for row in m[:25]), 'fixed first order')
    # Maximize number of group-2 projections for this fixed schedule, break ties deterministically.
    paths = {False: (0,())}
    for r in range(24):
        nxt = {}
        for prev,(cnt,seq) in paths.items():
            for grouped in (False,True):
                if grouped and (prev or r==0):
                    continue
                z = (cnt+int(grouped),seq+((r+1,) if grouped else ()))
                nxt[grouped] = max(nxt.get(grouped,(-1,())),z)
        paths = nxt
    score, rounds = max(paths.values())
    need(rounds == tuple(range(2,25,2)), 'expected interleaving')
    return dict(block=k, component_sizes=sizes, maximum_grouped=score, grouped_rounds=rounds)

def truth():
    for left,right in product((-1,1), repeat=2):
        need(abs(left+right)-1 == left*right, 'pair signs')
    for bits in product((0,1),repeat=5):
        row = tuple(1-2*v for v in bits)
        for i in range(5):
            a,b,c = (row[(i+t)%5] for t in range(3))
            u = abs(2*a-b+c+1)
            y = 1-2*(bits[i]^((1-bits[(i+1)%5])&bits[(i+2)%5]))
            need(2-abs(u-4) == y == 1-max(0,3-u), 'chi')
    # Each local stencil consists of two disjoint columns of five signs.
    for pattern in product((-1,1),repeat=10):
        def parity(x):
            return 1-abs(abs(abs(sum(x)+1)-4)-2)
        d = abs(parity(pattern[:5])+parity(pattern[5:]))-1
        need(d == (-1)**pattern.count(-1), 'theta signs')
    return dict(pair_domain=4, rows=32, row_bits=160, theta_patterns=1024, pair_max_abs=2,
                chi_abs_values=[1,3,5], bounded_half_integer_exact=True)

class Forward(torch.nn.Module):
    """Single permutation, signed [1,25,B,64]. No dynamic graph choices or host corrections.
    group = A. dense_frame = control with the same relabeling but no grouping.
    pair = B. fold = isolated optional chi ablation. plain = independent Pk control.
    """
    def __init__(self, mode='group', k=32, batch=32):
        super().__init__()
        need(k in (25,32) and mode in ('group','dense_frame','plain','pair','fold'), 'variant')
        self.k,self.b,self.n,self.mode = k,batch,2*k,mode
        n=self.n
        base,halos = block_parameters(k)
        self.halos = tuple(int(z) for z in halos)
        def reg(key, arr):
            self.register_buffer(key,torch.from_numpy(np.ascontiguousarray(arr,dtype='e').copy()))
        if k>25:
            reg('padzero',np.zeros((1,2,k-25,batch,32),dtype='e'))
        if mode=='pair':
            reg('both',base['left']+base['right'])
        else:
            reg('left',base['left'])
            reg('right',base['right'])
        reframe = mode in ('group','dense_frame')
        # Transform only constant weights. Reuse repeated tables rather than duplicating buffers.
        names = {}
        def use(label,value):
            a = np.ascontiguousarray(value,dtype='e')
            key = (label,a.shape,a.tobytes())
            if key not in names:
                name = label+str(len(names))
                reg(name,a)
                names[key]=name
            return names[key]
        steps = []
        for r,h in enumerate(SEQ):
            a = order(k,h if reframe and r%2==1 else None)
            z = order(k,SEQ[r+1] if reframe and r%2==0 else None)
            tc,dm = base['tc'][:,a], base['dmap'][a]
            rho = base['route'+str(h)][a]
            mix = base['mix'+str(h)][z][:,a]
            g = 2 if mode=='group' and r%2==1 else 1
            if g==2:
                need(not np.any(mix[:k,k:]) and not np.any(mix[k:,:k]), 'off-block term')
                mix = np.concatenate((mix[:k,:k],mix[k:,k:]),axis=0)
            mask = base['mask'][r,z].reshape(1,n,1,32)
            steps.append((use('col',tc),use('dmap',dm),use('rho',rho),use('mix',mix),
                          use('rc',mask),g,self.halos[r]))
        self.steps=tuple(steps)

    def forward(self, a):
        k,b,n = self.k,self.b,self.n
        a = a.reshape(1,25,b,32,2).permute(0,4,1,2,3)
        if k>25:
            a = torch.cat((a,self.padzero),2)
        a = a.reshape(1,n,b,32)
        for col,dm,rho,mix,rc,g,m in self.steps:
            p = F.conv2d(a,getattr(self,col))
            p = 1-torch.abs(torch.abs(torch.abs(p+1)-4)-2)
            v = torch.cat((p[:,:,:,-1:],p),3)
            if self.mode=='pair':
                d = torch.abs(F.conv2d(v,self.both))-1
            else:
                d = F.conv2d(v,self.left)*F.conv2d(v,self.right)
            t = a*F.conv2d(d,getattr(self,dm))
            u = torch.cat((t[:,:,:,-m:],t),3)
            q = F.conv2d(u,getattr(self,rho),groups=n)
            v = torch.abs(F.conv2d(q,getattr(self,mix),groups=g)+1)
            y = 2-torch.abs(v-4) if self.mode=='fold' else 1-torch.relu(3-v)
            a = y*getattr(self,rc)
        if k>25:
            a = a.reshape(1,2,k,b,32)[:,:,:25,:,:]
        else:
            a = a.reshape(1,2,25,b,32)
        return a.permute(0,2,3,4,1).reshape(1,25,b,64)
