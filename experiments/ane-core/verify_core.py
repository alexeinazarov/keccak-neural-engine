from export_models import *
from core_candidates import decode,shape
from offline import Offline
from oracle import permutation
from validate import verify_raw,verify_sponge
from probes import eq,unpack
import validate,copy,csv
def test(label):
 d=Path('artifacts')/label;pkg=d/'model.mlpackage'
 metadata=json.loads((d/'build.json').read_text());m,x=example(label)
 path=Path('scratch')/(label+'.pt2')
 assert tree_hash(pkg)==metadata['package_sha256'] and sha(path)==metadata['torch_export_sha256']
 ep=torch.export.load(path).module();off=Offline(pkg)
 info=dict(label=label,package_sha256=tree_hash(pkg),start=utc(),torch_export_sha256=sha(path))
 if label=='Control':
    # independent integer control reference
    z=x.numpy().astype(np.int32);w=z.copy()
    for j in range(10):
        p=(np.arange(128)*17+3+j)%128
        w=np.maximum(w[:,p]-w[:,(p+1)%128]+z,0)
    for result in [m(x).numpy(),ep(x).numpy(),off(x.numpy())]:assert np.array_equal(result,w)
    info.update(input_sha256=sha(x.numpy().tobytes()),expected_sha256=sha(w.astype('<f2').tobytes()),end=utc(),paths_exact=3)
    save(d/'tests.json',info);return
 b=int(label[1:]);k=label[0];tr=[]
 for r in states(b)[:b]:
    log=[];permutation(r,log);tr.append(log)
 nist=Path(validate.__file__).with_name('tests')/'nist0.bin'
 assert nist.read_bytes()==b''.join(tr[0]) and len(tr[0])==120
 def reference(i,j):return pack(b''.join(t[5*i+j] for t in tr))
 a=x
 for i in range(24):
    t=m.theta_state(a);eq(decode(k,t,b),reference(i,0))
    p,diff=m.rotate_mix(t);eq(decode(k,p,b),reference(i,2))
    assert ((diff==2)|(diff==0)|(diff==-2)).all()
    chi=p*(1-torch.relu(diff));eq(decode(k,chi,b),reference(i,3))
    a=chi*getattr(m,'sign'+str(i));eq(decode(k,a,b),reference(i,4))
    if k=='V':
        rk=torch.nn.functional.conv2d(t.reshape(1,1600,1,b),m.rho,groups=25).reshape(shape(k,b))
        eq(decode(k,rk,b),reference(i,1))
 checkpoints=[]
 def inspect(typ,name,y):
    if typ=='mul':
        i,j=divmod(len(checkpoints),2)
        eq(decode(k,torch.from_numpy(y),b),reference(i,j+3));checkpoints.append(name)
 assert np.array_equal(off(x.numpy(),inspect),a.numpy()) and len(checkpoints)==48
 info.update(nist_sha256=sha(nist),oracle_nist_matches=120,eager_step_rows=b,steps_per_round=['theta','rho_pi','chi','iota']+(['rho'] if k=='V' else []),offline_chi_iota_checkpoints=checkpoints)
 calls=[];receipt={}
 for mode,fn in [('eager',m),('reloaded_strict',ep),('serialized_mil',lambda x: torch.from_numpy(off(x.numpy())))]:
    def f(u):
        z=encode(k,u);r=fn(z);y=decode(k,r,b)
        calls.append(dict(path=mode,id=len(calls),input_sha256=sha(unpack(u)),output_sha256=sha(unpack(y)),tensor_in=sha(z.numpy().tobytes()),tensor_out=sha(r.contiguous().numpy().tobytes())))
        return y
    start=len(calls);raw=verify_raw(f,b,128);dom=verify_sponge(f,b)
    src=pack(b''.join(states(b)[:b]));expected=reference(23,4);eq(f(src.flip(0)),expected.flip(0))
    for j in range(b):
        changed=src.clone();changed[j,(j*811)%1600]=1-changed[j,(j*811)%1600]
        target=expected.clone();target[j:j+1]=pack(permutation(unpack(changed[j:j+1])))
        assert not torch.equal(target[j],expected[j]);eq(f(changed),target)
    receipt[mode]=dict(raw=raw,domains=dom,mutated_rows_verified=b,reversal_nontrivial=b>1,calls=len(calls)-start)
    print(label,mode,receipt[mode],flush=True)
 assert len(set(q['calls'] for q in receipt.values()))==1
 nc=receipt['eager']['calls']
 for i in range(nc):assert all(len({calls[i+n*nc][f] for n in range(3)})==1 for f in ('input_sha256','output_sha256','tensor_in','tensor_out'))
 with (d/'case-hashes.csv').open('w',newline='') as h:
    csvw=csv.DictWriter(h,fieldnames=calls[0]);csvw.writeheader();csvw.writerows(calls)
 info.update(receipts=receipt,exact=True)
 if b==8:
    z=hashlib.sha256()
    for i in range(0,1600,b):
        src=[(1<<j).to_bytes(200,'little') for j in range(i,i+b)]
        want=b''.join(permutation(a) for a in src)
        got=unpack(decode(k,m(encode(k,pack(b''.join(src)))),b));assert got==want;z.update(got)
    info.update(eager_basis=1600,basis_output_sha256=z.hexdigest())
 faults=[]
 for name in ['theta','rho' if k=='V' else 'high','direct','diff','sign23']:
    bad=copy.deepcopy(m)
    if name=='sign23':bad.sign23.reshape(-1)[0]*=-1
    else:getattr(bad,name).zero_()
    assert not torch.equal(bad(x),a);faults.append(name)
 invalid=a.clone();invalid.reshape(-1)[0]=.5
 try:decode(k,invalid,b)
 except AssertionError:faults.append('fractional')
 else:raise AssertionError
 info.update(detected=faults,end=utc());save(d/'tests.json',info);print('passed',label)
if __name__=='__main__':
 assert __debug__;torch.set_num_threads(1)
 with torch.inference_mode():
    for label in sys.argv[1:]:test(label)

