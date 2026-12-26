"""Independent inverse-index scalar verification. No imports from the project."""
from auditlib import *
import numpy as np
from Crypto.Hash import keccak
from functools import lru_cache
RC=[int(h,16) for h in """1 8082 800000000000808a 8000000080008000 808b 80000001
8000000080008081 8000000000008009 8a 88 80008009 8000000a 8000808b
800000000000008b 8000000000008089 8000000000008003 8000000000008002
8000000000000080 800a 800000008000000a 8000000080008081 8000000000008080 80000001 8000000080008008""".split()]
offset=[0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14]
def rotate(x,d):return ((x<<d)|(x>>(64-d)))&((1<<64)-1)
def slow(s,checks=None):
    a=struct.unpack('<25Q',s)
    def mark():
        if checks is not None:checks.append(struct.pack('<25Q',*a))
    for k in RC:
        c=[i^j^l^m^n for i,j,l,m,n in zip(*[a[j:j+5] for j in range(0,25,5)])]
        a=[v^c[(i-1)%5]^rotate(c[(i+1)%5],1) for i,v in enumerate(a)];mark()
        a=[rotate(v,d) for v,d in zip(a,offset)];mark()
        a=[a[5*u+3*(v-3*u)%5] for v in range(5) for u in range(5)];mark()
        a=[a[p+x]^((a[p+(x+1)%5]&a[p+(x+2)%5])^a[p+(x+2)%5]) for p in range(0,25,5) for x in range(5)];mark()
        a[0]^=k;mark()
    return struct.pack('<25Q',*a)
perm=lru_cache(None)(slow)
def blocks(m,d):
    z=m+bytes([d])+bytes((135-len(m))%136)
    z=z[:-1]+bytes([z[-1]|128])
    return [z[i:i+136]+bytes(64) for i in range(0,len(z),136)]
def nist():
    pdf=data/'nist.pdf'; assert sha(pdf)=='72c5a5d37ed639058421b0a292775605a6be1631cfc4c156a2fb4739e68f8e9c'
    t=sp.check_output(['pdftotext','-layout',pdf,'-']).decode()
    parts=re.split(r'After (?:Theta|Rho|Pi|Chi|Iota)\s*',t)[1:]
    v=[bytes.fromhex(''.join(re.findall(r'\b[0-9A-F]{2}\b',x)[:200])) for x in parts]
    a=[];assert slow(blocks(b'',6)[0],a)[:32]==hashlib.sha3_256(b'').digest()
    assert a==v and len(v)==120 and b''.join(v)==(src/'study/tests/nist0.bin').read_bytes()
    return dict(pdf=sha(pdf),steps=len(v),states_hash=sha(b''.join(v)))
def raw(n):
    r=random.Random(20240206)
    return ([blocks(x,6)[0] for x in (b'',b'abc')]+[bytes(200),b'\xff'*200]+[r.randbytes(200) for i in range(n)])[:n]
def encode(k,ss):
    v=np.frombuffer(b''.join(ss),'u1')
    a=(1-2*np.unpackbits(v,bitorder='little').astype('i2')).reshape(len(ss),25,64)
    if k=='W':a=a.transpose(1,0,2)[None]
    elif k=='V':a=a.transpose(1,2,0)[None]
    else:a=a.reshape(-1,5,5,64)
    return np.ascontiguousarray(a,dtype='<f2')
def pair(label,i):
    if label=='Control':
        x=np.random.default_rng(1168+i).choice([-1.,1.],(1,128,1,128)).astype('<f2')
        y=x.astype('i8')
        for layer in range(10):
            delta=y-np.roll(y,-1,axis=1)
            y=(delta[:,[(17*j+3+layer)%128 for j in range(128)]]+x.astype('i8')).clip(min=0)
        return x,y.astype('<f2')
    b=int(label[1:]);s=raw(b) if not i else [random.Random(8827+100*i+j).randbytes(200) for j in range(b)]
    return encode(label[0],s),encode(label[0],list(map(perm,s)))
def vectors(label,model=None):
    v=[]
    for i in range(8):
        x,y=pair(label,i)
        if model is not None:assert model(x).tobytes()==y.tobytes()
        v.append(dict(index=i,input=sha(x.tobytes()),expected=sha(y.tobytes()),shape=list(x.shape)))
    return v
def corpus(model=None,label="W8"):
    b=int(label[1:]);raws=raw(128);ev=[];dig=[]
    def apply(s,phase):
        t=list(map(perm,s));x=encode(label[0],s);y=encode(label[0],t)
        if model is not None:assert model(x).tobytes()==y.tobytes()
        ev.append(dict(index=len(ev),phase=phase,x=sha(x.tobytes()),y=sha(y.tobytes())))
        return t
    for i in range(0,128,b):apply(raws[i:i+b],'raw')
    r=random.Random(20240205)
    msgs=[b'',b'abc']+[bytes(range(256))[:n] if n<256 else (bytes(range(256))*16)[:n] for n in (1,31,32,63,64,65,127,134,135,136,137,200,271,272,273,4096)]
    msgs.extend(bytes(n) for n in (65,134,135,136,137));msgs.extend(r.randbytes(r.randrange(1025)) for _ in range(64))
    assert len(msgs)==87
    for dom in [6,1]:
        name='SHA3-256' if dom==6 else 'Keccak-256'
        for i in range(0,87,b):
            part=msgs[i:i+b];batch=part+[b'']*(b-len(part))
            bl=[blocks(m,dom) for m in batch];st=[bytes(200)]*b
            for j in range(max(map(len,bl))):
                res=apply([bytes(a^z for a,z in zip(l,h[j])) if len(h)>j else bytes(200) for l,h in zip(st,bl)],name)
                st=[q if len(h)>j else l for l,h,q in zip(st,bl,res)]
            for j,(m,v) in enumerate(zip(batch,st)):
                ref=hashlib.sha3_256(m) if dom==6 else keccak.new(digest_bits=256,data=m)
                assert v[:32]==ref.digest()
                if j<len(part):dig.append(dict(domain=name,index=i+j,length=len(m),input_sha256=sha(m),digest=ref.hexdigest()))
    base=raws[:b];apply(base[::-1],'reverse')
    for j in range(b):
        rows=base.copy();a=bytearray(rows[j]);off=(811*j)%1600;a[off//8]^=1<<(off%8);rows[j]=bytes(a);apply(rows,'row mutation')
    return ev,dig
if __name__=='__main__':
    print(nist());ev,dig=corpus();assert len(ev)==207
    print(collections.Counter(e['phase'] for e in ev))
    s=smoke()
    for c in get(s['run.json'])['cells']:
        l=c['label'];assert vectors(l)==get(s[c['directory']+'/vectors/expected.json'])
    for a,b in zip(ev,get(s['01-W8-CPU_ONLY/exact.json'])['events'],strict=True):assert (a['x'],a['y'])==(b['x'],b['y'])
    print('Independent reference matches both vector sets and all bridge output hashes.')

