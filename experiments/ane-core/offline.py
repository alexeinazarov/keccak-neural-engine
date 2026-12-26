"""Independent evaluator for these serialized packages. No eager model or round tables."""
import numpy as np
from architecture_milcheck import Saved,eval_op
def compile_conv(a,shape,output):
    w=a['weight'];co,ci,kh,kw=w.shape;n,c,h,l=shape;g=int(a['groups'])
    assert n==1 and c==ci*g and co%g==0 and a['pad_type'] in (b'valid',b'custom')
    assert set(a)<={'x','weight','bias','groups','strides','dilations','pad_type','pad'}
    assert not a['pad'].any() and np.all(a['strides']==1)
    assert w.dtype==np.float16 and np.isin(w,[-1,0,1]).all()
    dh,dw=map(int,a['dilations']);ho=h-dh*(kh-1);wo=l-dw*(kw-1)
    assert tuple(output)==(1,co,ho,wo) and min(dh,dw,ho,wo)>0
    y,ch,u,v=np.nonzero(w);counts=np.bincount(y,minlength=co)
    assert counts.min()==counts.max() and 1<=counts.max()<=11
    fan=int(counts.max())
    s=w[y,ch,u,v].reshape(co,fan,1,1).astype(np.int16)
    bias=np.asarray(a.get('bias',np.zeros(co))).reshape(co,1,1)
    assert np.isin(bias,[0,1]).all()
    origin=((ch+(y//(co//g))*ci)*h+u*dh)*l+v*dw
    idx=(origin.reshape(co,fan,1,1)+(np.arange(ho)*l)[:,None]+np.arange(wo)).astype(np.int32)
    assert idx.min()>=0 and idx.max()<c*h*l
    # All products are signed integers, partial magnitudes <= 12 on permutation inputs.
    def conv(x):
        assert np.isfinite(x).all() and (x==np.floor(x)).all() and np.max(np.abs(x))<=64
        r=(x.astype(np.int16).reshape(-1)[idx]*s).sum(1,dtype=np.int32)+bias
        return r.reshape(output).astype(np.float16)
    return conv
class Offline(Saved):
    def __init__(self,p):
        super().__init__(p)
        sizes={self.input:self.shape};self.conv={};memo={}
        for typ,args,n,s,dt,refs in self.ops:
            sizes[n]=s
            if typ=='conv':
                a={k:self.const[v[0]] for k,v in args.items() if k!='x'}
                sh=sizes[args['x'][0]]
                key=(tuple(sh),tuple(s),tuple((k,v[0]) for k,v in sorted(args.items()) if k!='x'))
                # Equal arguments must have identical bindings. Do not ignore dilation or bias.
                if key not in memo:memo[key]=compile_conv(a,sh,s)
                self.conv[n]=memo[key]
    def __call__(self,x,watch=None):
        assert x.shape==self.shape and x.dtype==self.dtype
        v={**self.const,self.input:x}
        for typ,args,n,s,dt,refs in self.ops:
            if typ=='conv':y=self.conv[n](v[args['x'][0]])
            elif typ=='relu':y=np.maximum(v[args['x'][0]],np.float16(0))
            else:
                a={k:([v[j] for j in js] if k=='values' else v[js[0]]) for k,js in args.items()}
                y=eval_op(typ,a)
            assert y.dtype==dt and y.shape==s
            if watch:watch(typ,n,y)
            v[n]=y
        return v[self.output]

