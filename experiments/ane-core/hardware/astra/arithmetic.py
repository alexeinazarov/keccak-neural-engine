"""Finite alphabets, decoder cells, fresh raw permutations, prefixes, and domain edges."""
from common import *
import numpy as np, itertools, argparse
def small():
    from circuits import recip,parity5,parity11
    import torch
    for n in (5,10,11):
        bits=(np.arange(2**n)[:,None]>>np.arange(n))&1
        t=torch.tensor(bits.sum(1),dtype=torch.float16)
        p=parity5(t) if n==5 else parity11(t)
        need(np.array_equal(p.numpy(),bits.sum(1)%2))
    table=[]
    for a,b,c in itertools.product((0,1),repeat=3):
        v=2*a-b+c;want=a^((1-b)&c);s,t,u=(1-2*q for q in (a,b,c))
        need(max(0,1.5-abs(v-1.5))==want and 1-max(0,3-abs(2*s-t+u+1))==1-2*want)
        table.append([a,b,c,v,want])
    rec={}
    for n,b,h in ((5,6,4),(11,12,3),(11,16,2)):
        powers=b**np.arange(h)
        digits=np.array(list(itertools.product(range(n+1),repeat=h)))
        vals=digits@powers
        need(vals.max()<=2048 and len(set(vals))==len(vals))
        x=vals.astype('e');q=[];checks=[]
        for d in powers[:0:-1]:
            k=recip(9 if d==144 else int(d))
            v=np.floor(x*np.float16(1/16)) if d==144 else x
            a=np.floor(v*np.float16(k))
            z=np.floor(v.astype('d')*k)
            ramp=sum(np.clip(x-np.float16(j*d-1),np.float16(0),np.float16(1)) for j in range(1,n+1))
            need(a.dtype==np.float16 and ramp.dtype==np.float16)
            need(all(np.array_equal(s,x.astype(int)//d) for s in (a,z,ramp)))
            checks.append(dict(divisor=int(d),k=k,prescale_floor_16=bool(d==144)))
            q.append(a);x=x-a*np.float16(d)
        need(np.array_equal(np.stack([x]+q[::-1],axis=1),digits))
        rec[str(b)]={'coefficients':powers.tolist(),'tuples':len(vals),'maximum':int(vals.max()),'checks':checks,'group_bits':n*h}
    # All 2^20 binary columns, including packing and all five additions in FP16.
    weights=np.array([1,6,36,216],dtype='e')
    for i in range(0,1<<20,1<<14):
        patterns=((np.arange(i,i+(1<<14))[:,None]>>np.arange(20))&1).astype('e').reshape(-1,5,4)
        summed=(patterns*weights).sum(2,dtype='e').sum(1,dtype='e')
        need(np.array_equal(summed,patterns.astype(int).sum(1)@weights.astype(int)))
    a=np.arange(1728)
    def errors(k):return np.flatnonzero(np.floor(a.astype('e')*np.float16(k))!=a//144).tolist()
    e=errors(recip(144));need(e==[1439,1583,1727])
    rounded=np.float16(1/144)
    promoted=np.flatnonzero(np.floor(a.astype('d')*float(rounded))!=a//144).tolist()
    need(promoted and not errors(rounded))
    need(np.float16(2924)==np.float16(2925))
    return dict(chi=table,parity_patterns=32+1024+2048,radix=rec,radix6_bit_patterns=2**20,unsafe144_up=e,unsafe144_nearest_promoted=promoted,radix8_alias=[2924,2925])
def raw_states():
    return b''.join((1<<j).to_bytes(200,'little') for j in range(1600))+bytes(200)+bytes([255])*200+bytes([0x55,0xaa])*100+hashlib.shake_256(b'AN-20261229-raw-new-v2').digest(197*200)
def hashes(fn,b):
    from Crypto.Hash import keccak
    rows=[]
    for suffix in (6,1):
        for length in (0,1,7,8,134,135,136,137,270,271,272,273,543,544,545):
            msg=hashlib.shake_256(b'AN-boundary-test'+struct.pack('<I',length)).digest(length)
            pad=bytearray(msg)+bytes(136-len(msg)%136);pad[length]=suffix;pad[-1]|=128
            y=hashlib.sha3_256(msg).digest() if suffix==6 else keccak.new(digest_bits=256,data=msg).digest()
            rows.append((pad,y))
    for j in range(0,len(rows),b):
        grp=rows[j:j+b];state=[bytes(200)]*b
        for offset in range(0,max(len(p) for p,_ in grp),136):
            block=bytearray(b*200)
            for i,(p,_) in enumerate(grp):
                if offset<len(p):
                    block[200*i:200*i+200]=bytes(x^y for x,y in zip(state[i],p[offset:offset+136]+bytes(64)))
            out=fn(bytes(block))
            for i,(p,_) in enumerate(grp):
                if offset<len(p):state[i]=out[i*200:(i+1)*200]
        need(all(state[i][:32]==y for i,(_,y) in enumerate(grp)),'sponge')
    return len(rows)
def run(root,ks):
    from export import encode,decode
    from circuits import Circuit
    from core_candidates import Permutation
    import torch
    torch.set_num_threads(1)
    py=module(root/'physical-mac/comparators/oracle.py','oracle2').py_f
    data=raw_states();rows=[]
    need(len(set(data[i:i+200] for i in range(0,len(data),200)))==1800)
    want=many(nettle(),data)
    b=24;test=data[1596*200:1608*200]+inputs(12,101)
    prefixes={d:many(lambda x:py(x,d),test) for d in (1,2,6,12,24)}
    need(prefixes[24]==many(nettle(),test))
    with torch.inference_mode():
        for k in ks:
            model=Circuit(k,b)
            def perm(m,data):return decode(k,m(torch.from_numpy(encode(k,data))).numpy())
            def fn(x):return perm(model,x)
            out=b''.join(fn(data[i:i+b*200]) for i in range(0,len(data),b*200))
            need(out==want,'raw '+k)
            for d,y in prefixes.items():need(perm(Circuit(k,b,d),test)==y,k+' prefix')
            cnt=hashes(fn,b)
            # Check independence on a nontrivial batch. Change a single column of just one slot.
            twin=bytearray(test);twin[200*9+17]^=4;result=fn(bytes(twin));need(result==many(nettle(),bytes(twin)))
            changed=[i for i in range(b) if result[i*200:(i+1)*200]!=prefixes[24][i*200:(i+1)*200]]
            need(changed==[9])
            # Mutants stay inside the valid alphabet. All frames inspected outside the graph.
            if k.startswith('U'):model.rc11[0,0,0,2]=1-model.rc11[0,0,0,2]
            else:model.rc11[0,0,0,2]*=-1
            bad=fn(test);need(bad!=prefixes[24],k+' RC mutant')
            nr=sum(bad[i:i+200]!=prefixes[24][i:i+200] for i in range(0,len(bad),200))
            need(nr==b)
            rows.append(dict(variant=k,states=len(data)//200,full_sha256=sha(out),prefix_cases=len(prefixes)*b,domain_cases=cnt,slot_change=changed,round12_mutant_rejected=nr))
            print(k,rows[-1],flush=True)
    return dict(scope='synthetic offline eager, Linux CPU',source=SHA,torch=torch.__version__,numpy=np.__version__,batch=b,data=sha(data),prefix_input=sha(test),prefix_sha256={str(d):sha(y) for d,y in prefixes.items()},rows=rows)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('src');p.add_argument('out');p.add_argument('variants',nargs='*')
    a=p.parse_args();root=source(a.src)
    sm=small();print(sm,flush=True)
    dump(a.out,dict(truth=sm,**run(root,a.variants or 'WD T S U G5 S64 U6 U6R U12 U16'.split())))
