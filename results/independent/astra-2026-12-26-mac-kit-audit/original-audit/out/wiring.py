"""Independent expected tensors for the W graphs. No round-building routines imported.
Read constants/SSA using the inspected project's ML Program reader. Reject any unexplained input."""
from reference import *
def fold(v):return 1-abs(abs(abs(abs(v)-6)-4)-2)
def expected():
    t=np.zeros((25,25,1,2),'<f2')
    high=np.zeros((25,25,1,8),'<f2');direct=high.copy();delta=high.copy()
    # Output (u,v) pulls a source lane (x,y) with y=u and x=inv(2)*(v-3*u).
    def route(u,v):
        lane=5*u+((v-3*u)*3)%5
        return lane,7-(offset[lane]%8)
    for i in range(25):
        t[i,i,0,1]=1
        for j in range(25):
            if (j-i)%5==4:t[i,j,0,1]=1
            if (j-i)%5==1:t[i,j,0,0]=1
        high[i,i,0,7-offset[i]//8]=1
        v,u=divmod(i,5)
        for k,m,sign in [(0,direct,1),(1,delta,1),(2,delta,-1)]:
            j,s=route((u+k)%5,v);m[i,j,0,s]=sign
    return (t,high,direct,delta)
def check_w(model,b):
    weights=expected()
    assert model.shape==(1,25,b,64) and len(model.ops)==480
    state=model.input
    for rnd in range(24):
        rows=model.ops[rnd*20:rnd*20+20]
        def call(i,typ,**want):
            op,args,n,shape,dt,refs=rows[i]
            assert typ==op and set(want)==set(args) and dt==np.dtype('<f2')
            for k,x in want.items():
                if type(x)==str:assert args[k]==[x]
                elif k=='values':assert args[k]==x
                else:
                    [val]=args[k];a=model.const[val]
                    assert np.array_equal(a,x),(rnd,i,k)
                    if isinstance(x,np.ndarray) or type(x)==float:assert a.dtype==np.dtype('<f2')
            return n
        def extend(i,base,beg):
            sl=call(i,'slice_by_index',x=base,begin=[0,0,0,beg],end=[1,25,b,1],end_mask=[True]*4)
            return call(i+1,'concat',values=[sl,base],axis=3,interleave=False)
        def conv(i,j,base):
            kw={'bias':np.ones(25,'<f2')} if not j else {}
            return call(i,'conv',x=base,weight=weights[j],pad_type=b'valid',pad=[0]*4,groups=1,strides=[1,1],dilations=[1,8 if j==1 else 1],**kw)
        x=conv(2,0,extend(0,state,63))
        for i,k in zip([3,5,7],[6.,4.,2.]):x=call(i+1,'sub',x=call(i,'abs',x=x),y=k)
        t=call(10,'sub',x=1.,y=call(9,'abs',x=x))
        y=conv(13,1,extend(11,t,1))
        v=conv(14,2,y);q=conv(15,3,y)
        z=call(17,'sub',x=1.,y=call(16,'relu',x=q))
        w=call(18,'mul',x=v,y=z)
        mask=encode('W',[struct.pack('<Q',RC[rnd])+bytes(192)])
        state=call(19,'mul',x=w,y=mask)
    assert state==model.output
    return dict(batch=b,rounds=24,checked_ops=480,convolutions=96,round_masks=24,nonzero_by_conv=[int(np.count_nonzero(m)) for m in weights])
def main():
    check()
    assert all(fold(12-2*j)==(-1)**j for j in range(12))
    assert all((-1)**a*(1-max(0,(-1)**b-(-1)**c))==(-1)**(a^((1-b)&c)) for a in range(2) for b in range(2) for c in range(2))
    with tempfile.TemporaryDirectory(dir=work) as t:
        d=local_kit(t);sys.path.insert(0,str(d/'study'));from architecture_milcheck import Saved
        receipts=[]
        for n in [8,1,32]:
            m=Saved(d/f'artifacts/W{n}/model.mlpackage')
            receipts.append(check_w(m,n))
            if n==8:
                # Single sign corruptions in memory only. Do not write changed models.
                for i,k in [(2,'weight'),(13,'weight'),(14,'weight'),(15,'weight'),(479,'y')]:
                    [key]=m.ops[i][1][k];old=m.const[key];m.const[key]=old.copy();m.const[key].flat[0]+=1
                    try:check_w(m,8)
                    except AssertionError:pass
                    else:raise AssertionError
                    finally:m.const[key]=old
        put('wiring.json',dict(checked=receipts,rejected_in_memory_changes=5,theta_weights=12,chi_truth_rows=8))
        print('SSA and constants matched for',len(receipts),'W graphs')
if __name__=='__main__':main()
