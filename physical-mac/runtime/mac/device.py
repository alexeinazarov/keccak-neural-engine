"""Public Core ML host compilation, binding, plan and same-compiled-asset oracle gate."""
from pathlib import Path
import sys,os,platform,time,subprocess as sp,hashlib,json,random
import numpy as np
import torch
from probes import pack,unpack
from validate import verify_raw,verify_sponge,states
from oracle import permutation
from core_candidates import encode as candidate_encode,decode as candidate_decode
from variant_study import encode as baseline_encode,decode as baseline_decode
from native_boundary import BoundaryError,signed_bits
def encode(k,x):
    return candidate_encode(k,x) if k in "WV" else baseline_encode(k,x)
def decode(k,y,b):
    return candidate_decode(k,y,b) if k in "WV" else baseline_decode(k,y)
def read(p):return json.loads(Path(p).read_text())
def dump(p,z):Path(p).write_text(json.dumps(z,indent=2,allow_nan=False,sort_keys=True)+'\n')
def sha(b):
    if isinstance(b,bytes):return hashlib.sha256(b).hexdigest()
    with Path(b).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def tree(p):
    assert Path(p).is_dir()
    a={}
    for x in sorted(Path(p).rglob('*')):
        if x.is_symlink():raise ValueError('Ambiguous link in artifact')
        if x.is_file():a[x.relative_to(p).as_posix()]=sha(x)
    assert a
    return sha(''.join(f'{v}  {k}\n' for k,v in a.items()).encode()),a
def reset_host():
    if not __debug__:raise RuntimeError('Assertions required')
    torch.set_num_threads(1)
def cmd(*args):
    try:p=sp.run(args,capture_output=True,text=True,timeout=30)
    except (OSError,sp.TimeoutExpired):return None
    return (p.stdout.strip() or None) if p.returncode==0 else None
def vectors(label,out):
    dst=out/'vectors';dst.mkdir(exist_ok=False)
    specs=[]
    for i in range(8):
        if label in ('Control','ANEControl'):
            spatial=1 if label=='Control' else 32
            x=np.random.default_rng(1168+i).choice([-1.,1.],(1,128,spatial,128)).astype('<f2')
            y=x.astype(np.int32)
            for j in range(10):
                p=(np.arange(128)*17+3+j)%128
                y=np.maximum(y[:,p]-y[:,(p+1)%128]+x.astype(np.int32),0)
            y=y.astype('<f2')
        else:
            k=label[0];b=int(label[1:])
            vals=states(b)[:b] if i==0 else [random.Random(8827+100*i+j).randbytes(200) for j in range(b)]
            x=encode(k,pack(b''.join(vals))).numpy()
            y=encode(k,pack(b''.join(map(permutation,vals)))).numpy()
        a=x.tobytes();e=y.tobytes()
        (dst/f'x{i}.bin').write_bytes(a);(dst/f'y{i}.bin').write_bytes(e)
        specs.append(dict(index=i,input=sha(a),expected=sha(e),shape=list(x.shape)))
    dump(dst/'expected.json',specs)
def exact(label,call):
    if label in ('Control','ANEControl'):return dict(scope='validated in Swift against independent int32 vectors')
    k=label[0];b=int(label[1:]);events=[]
    def f(x):
        arr=encode(k,x).numpy().copy()
        t=time.perf_counter_ns();y=call(arr);delta=time.perf_counter_ns()-t
        normalized,observed=signed_bits(y,arr.shape)
        result=decode(k,torch.from_numpy(normalized),b)
        events.append(dict(x=sha(arr.tobytes()),y=sha(normalized.tobytes()),bridge_wall_ns=delta,bridge_output_dtype=observed['dtype']))
        return result
    raw=verify_raw(f,b,128);domains=verify_sponge(f,b)
    src=pack(b''.join(states(b)[:b]));want=pack(b''.join(map(permutation,states(b)[:b])))
    assert torch.equal(f(src.flip(0)),want.flip(0))
    for j in range(b):
        x=src.clone();x[j,(j*811)%1600]=1-x[j,(j*811)%1600]
        expected=want.clone();expected[j:j+1]=pack(permutation(unpack(x[j:j+1])))
        assert torch.equal(f(x),expected)
    return dict(raw=raw,domains=domains,mutations=b,reversal_nontrivial=b>1,events=events)
def host(ct):
    keys=('hw.model','machdep.cpu.brand_string','hw.cpufamily','hw.cputype','hw.cpusubtype','hw.byteorder','hw.memsize','hw.logicalcpu','hw.physicalcpu','hw.ncpu','hw.cachelinesize','hw.pagesize','hw.nperflevels','hw.optional.neon','hw.optional.arm.FEAT_SHA3','hw.optional.arm.FEAT_SHA256','hw.l1dcachesize','hw.l1icachesize','hw.l2cachesize','hw.l3cachesize','hw.perflevel0.physicalcpu','hw.perflevel1.physicalcpu','hw.perflevel0.logicalcpu','hw.perflevel1.logicalcpu','kern.hv_vmm_present')
    vals={k:cmd('sysctl','-n',k) for k in keys}
    from host_fields import normalize_cpufamily
    vals['hw.cpufamily']=normalize_cpufamily(vals['hw.cpufamily'])
    levels=vals.get('hw.nperflevels')
    if levels and levels.isdigit():
        for i in range(min(int(levels),16)):
            for k in ('physicalcpu','logicalcpu','l1dcachesize','l1icachesize','l2cachesize','l3cachesize','cpusperl2','cpusperl3'):
                key=f'hw.perflevel{i}.{k}'
                vals[key]=cmd('sysctl','-n',key)
    # Only explicit hardware fields. Never retain the complete system_profiler output.
    raw=cmd('system_profiler','SPHardwareDataType','SPDisplaysDataType','-json')
    inventory={'hardware':[],'gpu':[],'status':'unavailable'}
    if raw:
        try:
            j=json.loads(raw);safe_hw=('chip_type','machine_model','number_processors','physical_memory','processor_name','processor_speed','cores')
            safe_gpu=('sppci_model','sppci_cores','sppci_vendor','sppci_bus','spdisplays_metal','spdisplays_vram','spdisplays_vram_shared')
            for source,fields,dest in [('SPHardwareDataType',safe_hw,'hardware'),('SPDisplaysDataType',safe_gpu,'gpu')]:
                for item in j.get(source,[]):inventory[dest].append({k:item[k] if isinstance(item.get(k),(str,int,float)) and item[k]!='' else None for k in fields})
            inventory['status']='allowlisted'
        except (ValueError,TypeError):inventory['status']='parse_failed'
    vals['hardware_inventory']=inventory
    vals.update(os=cmd('sw_vers','-productVersion'),build=cmd('sw_vers','-buildVersion'),sdk=cmd('xcrun','--sdk','macosx','--show-sdk-version'),xcode=cmd('xcodebuild','-version'),swift=cmd('xcrun','swiftc','--version'),compiler=sha(cmd('xcrun','--find','coremlcompiler')),ct=ct.__version__,machine=platform.machine())
    from coremltools.models.compute_device import MLComputeDevice
    all_devices=MLComputeDevice.get_all_compute_devices();available=ct.models.MLModel.get_available_compute_devices()
    vals['all']=[type(x).__name__ for x in all_devices]
    vals['available']=[type(x).__name__ for x in available]
    def device_details(devices):
        rows=[]
        for x in devices:
            kind=type(x).__name__;row={'class':kind}
            if kind=='MLNeuralEngineComputeDevice':
                try:row['total_core_count']=int(x.total_core_count)
                except Exception:row['total_core_count']=None
            rows.append(row)
        return rows
    vals['all_device_details']=device_details(all_devices)
    vals['available_device_details']=device_details(available)
    return vals
def plan(model,mode):
    from coremltools.models.compute_plan import MLComputePlan
    p=MLComputePlan.load_from_path(str(model),compute_units=mode)
    a=[]
    for i,op in enumerate(p.model_structure.program.functions['main'].block.operations):
        x=dict(ordinal=i,op=op.operator_name,outputs=[v.name for v in op.outputs],nested_blocks=len(getattr(op,'blocks',[]) or []))
        try:
            u=p.get_compute_device_usage_for_mlprogram_operation(op)
            x['preferred']=type(u.preferred_compute_device).__name__ if u else None
            x['supported']=[type(v).__name__ for v in u.supported_compute_devices] if u else []
            w=p.get_estimated_cost_for_mlprogram_operation(op)
            x['relative_cost']=float(w.weight) if w else None
        except Exception as exc:x['query_error']=type(exc).__name__
        a.append(x)
    return a
def crosswalk(ops,orig):
    # Preserve exact raw equality. A namespaced match is only a separate diagnostic.
    import re
    # Names can disappear under fusion. Never convert these hints into execution evidence.
    ref={}
    for o in ops:
        for name in o.get('outputs',[]):ref.setdefault(name,[]).append(o)
    result=[]
    for i,op in enumerate(orig):
        hits=ref.get(op['output'],[])
        result.append(dict(nonconstant=i,op=op['op'],output=op['output'],
             plan_ordinals=[o['ordinal'] for o in hits],
             preferred=[o.get('preferred') for o in hits],
             unique_ios_base_type_equal=len(hits)==1 and re.sub(r'^ios[0-9]+\.', '', hits[0]['op'])==op['op'],
             name_unique_type_equal=len(hits)==1 and hits[0]['op']==op['op']))
    return result
def main(label,policy,where):
    stage='initialization'; out=Path(where)
    def progress(name):
        nonlocal stage
        stage=name
    try:
        run_device(label,policy,where,progress)
    except (Exception,SystemExit) as exc:
        # Do not publish arbitrary exception text (it may contain local paths).
        failure=dict(label=label,policy=policy,stage=stage,exception=type(exc).__name__)
        if isinstance(exc,BoundaryError):failure.update(code=exc.code,details=exc.details)
        dump(out/'failure.json',failure)
        raise

def run_device(label,policy,where,progress):
    reset_host()
    if sys.platform!='darwin' or platform.machine()!='arm64':raise SystemExit('Native arm64 macOS required')
    import coremltools as ct
    if ct.__version__!='9.0':raise RuntimeError('Use locked environment')
    progress('package_and_environment')
    folder=Path(__file__).resolve().parents[1]/'artifacts'/label
    out=Path(where);pkg=folder/'model.mlpackage';build=read(folder/'build.json')
    assert tree(pkg)[0]==build['package_sha256']==read(folder/'tests.json')['package_sha256']
    import importlib.metadata as md
    lock=Path(os.environ['KREPO'])/'study/requirements-mac.lock'
    for pair in lock.read_text().splitlines():
        if not pair.strip() or pair.startswith('#'):continue
        name,version=pair.split('==')
        if md.version(name)!=version:raise ValueError('wrong pinned version '+name)
    mode=getattr(ct.ComputeUnit,policy)
    env=host(ct);env.update(lock=sha(lock),python=platform.python_version(),torch=torch.__version__,numpy=np.__version__,probe=sha(out/'probe'));dump(out/'host.json',env)
    progress('coreml_compile')
    t=time.perf_counter_ns()
    run=sp.run(['xcrun','coremlcompiler','compile',str(pkg),str(out)],timeout=240)
    compile_ns=time.perf_counter_ns()-t
    if run.returncode:raise SystemExit(run.returncode)
    compiled=out/'model.mlmodelc'
    digest,files=tree(compiled)
    binding=dict(label=label,package_sha256=build['package_sha256'],compiled_sha256=digest,compile_ns=compile_ns,compiled_files=files,policy=policy,host=env,compiler_command='xcrun coremlcompiler compile model.mlpackage OUTPUT',compiler_exit=0,compile_target=build['target'],program=build['stats'],ops_sha256=sha(folder/'ops.json'))
    dump(out/'binding.json',binding)
    progress('oracle_vectors')
    vectors(label,out)
    try:ops=plan(compiled,mode)
    except Exception as e:ops=[dict(query_error=type(e).__name__)]
    dump(out/'plan.json',ops)
    from mil_audit import compare
    try:audit=compare(out)
    except Exception as error:audit=dict(status='unresolved',error=type(error).__name__)
    dump(out/'mil-comparison.json',audit)
    dump(out/'name-hints.json',crosswalk(ops,read(folder/'ops.json')))
    progress('native_model_load')
    t=time.perf_counter_ns()
    model=ct.models.CompiledMLModel(str(compiled),compute_units=mode)
    load_ns=time.perf_counter_ns()-t
    s=build['stats']
    progress('native_exactness')
    check=exact(label,lambda a:model.predict({s['input']:a})[s['output']])
    progress('compiled_identity_recheck')
    assert tree(compiled)[0]==digest
    dump(out/'exact.json',dict(binding=sha(out/'binding.json'),load_ns=load_ns,**check))
if __name__=='__main__':main(*sys.argv[1:])

