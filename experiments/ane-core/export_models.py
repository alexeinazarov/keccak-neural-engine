from pathlib import Path
import torch,numpy as np,coremltools as ct,json,hashlib,time,sys,datetime
from core_candidates import Permutation,encode
from probes import pack
from validate import states
from architecture_milcheck import Saved
def sha(x):return hashlib.sha256(x if isinstance(x,bytes) else Path(x).read_bytes()).hexdigest()
def save(p,z):Path(p).write_text(json.dumps(z,indent=2,allow_nan=False)+'\n')
def package_files(p):return {x.relative_to(p).as_posix():sha(x) for x in sorted(p.rglob('*')) if x.is_file()}
def tree_hash(p):return sha(''.join(f'{v}  {k}\n' for k,v in package_files(p).items()).encode())
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def structure(net):
 depth={net.input:0,**{i:0 for i in net.const}};ops=[];mac=0
 for typ,args,n,s,dt,refs in net.ops:
    d=max(depth[j] for j in refs)+1;depth[n]=d
    dims=list(s);num=0
    if typ=='conv':
        wt=net.const[args['weight'][0]]
        num=int(np.prod(s)*np.prod(wt.shape[1:]));mac+=num
    ops.append(dict(output=n,op=typ,shape=dims,depth=d,dtype=str(dt),activation_inputs=[i for i in refs if i not in net.const],logical_bytes=sum(net.sizes[r] for r in refs)+net.sizes[n],conv_macs=num))
 assert sum(r['logical_bytes'] for r in ops)==net.stats['logical_io_B'] and net.stats['ops']==net.stats['input_dependent']
 return dict(**net.stats,longest_path=depth[net.output],dense_conv_macs=mac,sequence=ops)
class Control(torch.nn.Module):
    # Conv/ReLU/skip stack. Integers and small slopes. No ANE claim until qualified.
    def __init__(self):
        super().__init__()
        for j in range(10):
            w=torch.zeros(128,128,1,1,dtype=torch.float16)
            for i in range(128):
                w[i,(i*17+3+j)%128]=1
                w[i,(i*17+4+j)%128]=-1
            self.register_buffer('w'+str(j),w)
    def forward(self,x):
        y=x
        for j in range(10):y=torch.relu(torch.nn.functional.conv2d(y,getattr(self,'w'+str(j)))+x)
        return y
def example(label):
 if label=='Control':
    return Control().eval(),torch.tensor(np.random.default_rng(1168).choice([-1.,1.],(1,128,1,128)),dtype=torch.float16)
 k=label[0];b=int(label[1:]);return Permutation(k,b).eval(),encode(k,pack(b''.join(states(b)[:b])))
def export(label):
 d=Path('artifacts')/label;d.mkdir(exist_ok=False,parents=True);t=utc()
 m,x=example(label)
 if label!='Control':
    from core_candidates import shape
    assert tuple(x.shape)==shape(label[0],int(label[1:]))
 ep=torch.export.export(m,(x,),strict=True)
 path=Path('scratch')/(label+'.pt2');path.parent.mkdir(exist_ok=True)
 torch.export.save(ep,path);e=torch.export.load(path);f=e.module()
 assert torch.equal(f(x),m(x))
 aten=e.run_decompositions({})
 ml=ct.convert(aten,source='pytorch',compute_precision=ct.precision.FLOAT16,minimum_deployment_target=ct.target.macOS15,convert_to='mlprogram',skip_model_load=True)
 p=d/'model.mlpackage';ml.save(str(p))
 net=Saved(p);stats=structure(net)
 save(d/'ops.json',stats['sequence']);del stats['sequence']
 save(d/'build.json',dict(label=label,utc_start=t,utc_end=utc(),torch=torch.__version__,converter=ct.__version__,strict=True,target='macOS15',reloaded_example_equal=True,torch_export_sha256=sha(path),package=package_files(p),package_sha256=tree_hash(p),stats=stats))
 print(label,stats,flush=True)
if __name__=='__main__':
 assert __debug__;torch.set_num_threads(1)
 for label in sys.argv[1:]:
    with torch.inference_mode():export(label)

