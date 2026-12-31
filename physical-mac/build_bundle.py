"""Build a relocatable source+arm64 executable kit from immutable public model evidence.
The build runs on arm64 macOS in CI. A package is never a placement result.
"""
from pathlib import Path
import argparse, csv, hashlib, json, os, re, shutil, subprocess, sys
ROOT = Path(__file__).resolve().parents[1]
EXP = ROOT / 'experiments/ane-core'
ASTRA = ROOT / 'results/independent/astra-2026-12-26-61100c6-core'
BASE = ROOT / 'results/runs/51868244695-1'

def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def dump(p,v): Path(p).write_text(json.dumps(v,indent=2,sort_keys=True,allow_nan=False)+'\n')
def tree(p):
    p=Path(p); assert not any(x.is_symlink() for x in p.rglob('*'))
    return {f.relative_to(p).as_posix():sha(f) for f in sorted(p.rglob('*')) if f.is_file()}
def digest(d): return hashlib.sha256(''.join(f'{v}  {k}\n' for k,v in sorted(d.items())).encode()).hexdigest()

def checked_copy(artifact, target, manifest, relative):
    prefix=artifact.relative_to(relative).as_posix()+'/'
    needed={name for name in manifest if name.startswith(prefix)}
    if artifact.is_symlink() or not needed:raise ValueError('Bad artifact root or empty manifest')
    found=set()
    for f in artifact.rglob('*'):
        if f.is_symlink() or not (f.is_file() or f.is_dir()):raise ValueError('Unsafe source member')
        if f.is_file():found.add(f.relative_to(relative).as_posix())
    if found!=needed:raise ValueError('Artifact inventory mismatch')
    for f in artifact.rglob('*'):
        if f.is_file():
            name=f.relative_to(relative).as_posix()
            if manifest.get(name)!=sha(f): raise ValueError(f'Artifact manifest mismatch: {name}')
    shutil.copytree(artifact,target)

def build_ane_control(out_art):
    # New spatial calibration candidate; preserve historical Control unchanged.
    # Independent integer oracle is checked on all 8 inputs before conversion.
    from export_models import Control,structure
    from offline import Offline
    import torch,coremltools as ct
    import device
    torch.set_num_threads(1)
    import numpy as np
    with torch.inference_mode():
        m=Control().eval()
        d=out_art/'ANEControl';d.mkdir()
        pkg=d/'model.mlpackage'
        device.vectors('ANEControl',d)
        pairs=[]
        for i in range(8):
            src=(d/'vectors'/f'x{i}.bin').read_bytes()
            dst=(d/'vectors'/f'y{i}.bin').read_bytes()
            x=torch.from_numpy(np.frombuffer(src,dtype='<f2').copy().reshape(1,128,32,128))
            if m(x).contiguous().numpy().tobytes()!=dst:raise ValueError('control oracle')
            pairs.append((x,dst))
        graph=torch.export.export(m,(pairs[0][0],),strict=True).run_decompositions({})
        converted=ct.convert(graph,source='pytorch',compute_precision=ct.precision.FLOAT16,
                             minimum_deployment_target=ct.target.macOS15,
                             convert_to='mlprogram',skip_model_load=True)
        converted.save(str(pkg));offline=Offline(pkg)
        for x,dst in pairs:
            if offline(x.numpy()).tobytes()!=dst:raise ValueError('offline control')
        stats=structure(offline);dump(d/'ops.json',stats.pop('sequence'))
        with (d/'case-hashes.csv').open('w',newline='') as h:
            w=csv.writer(h);w.writerow(['case','tensor_in','tensor_out'])
            w.writerows((i,hashlib.sha256(x.contiguous().numpy().tobytes()).hexdigest(),hashlib.sha256(dst).hexdigest()) for i,(x,dst) in enumerate(pairs))
        files=tree(pkg);ph=digest(files)
        dump(d/'build.json',dict(label='ANEControl',target='macOS15',package_sha256=ph,
             package=files,stats=stats,source='P32-v2 spatial control candidate, placement unknown'))
        dump(d/'tests.json',dict(package_sha256=ph,control='P32-v2',integer_pairs=8,
             placement='UNVERIFIED',shape=[1,128,32,128]))
    return d

def build(out,source_commit,control_template=None):
    import platform
    if not re.fullmatch('[a-f0-9]{40}',source_commit):raise ValueError('Expected full source SHA')
    if subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip()!=source_commit:raise ValueError('Source commit mismatch')
    if subprocess.check_output(['git','-C',str(ROOT),'status','--porcelain','--untracked-files=normal'],text=True).strip():raise ValueError('Build requires clean source checkout')
    if platform.system()!='Darwin' or platform.machine()!='arm64':raise RuntimeError('Native arm64 macOS build host required')
    # Ignore rules are not a build input policy. Refuse ignored extras in copied trees.
    extra=subprocess.check_output(['git','-C',str(ROOT),'ls-files','-o','-i','--exclude-standard','-z','--','study','physical-mac/runtime/mac','physical-mac/comparators'])
    for name in os.fsdecode(extra).split('\0'):
        if not name:continue
        rel=Path(name)
        if '__pycache__' in rel.parts or rel.suffix=='.pyc':continue
        if rel.parts[0]=='study' and set(rel.parts[1:-1])&{'graphs','results','logs','.venv'}:continue
        raise ValueError('Ignored file would enter kit. Build from a fresh checkout')
    sys.path[:0]=[str(EXP), str(ROOT/'study'), str(ROOT/'ci'),str(ROOT/'physical-mac/runtime/mac')]
    import torch
    from export_models import structure
    from architecture_milcheck import Saved
    from oracle import permutation
    from probes import pack,unpack
    from validate import states
    from variant_study import encode as basein,decode as baseout
    from architecture_variants import Perm,shape
    import coremltools as ct
    import device
    if out.exists():raise FileExistsError(out)
    out.mkdir(parents=True)
    shutil.copytree(ROOT/'physical-mac/runtime/mac',out/'mac',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    for n in ('launch.py','run.sh','README.md','verify_bundle.py','receipt.py','import_result.py','protocol.py','screen_result.py','Start Research.command','requirements-mac-hashes.lock','commission.py','package_evidence.py'):
        shutil.copy2(ROOT/'physical-mac'/n,out/n)
    from shortlist_preflight import copy_into_kit
    copy_into_kit(out)
    shutil.copyfile(ROOT/'physical-mac/one_run.py',out/'one_run.py')
    shutil.copyfile(ROOT/'physical-mac/evidence_extract.py',out/'evidence_extract.py')
    shutil.copyfile(ROOT/'physical-mac/control_start.sh',out/'control_start.sh')
    if control_template is not None:
        if control_template.is_symlink() or not control_template.is_file() or not control_template.stat().st_size:
            raise ValueError('Expected regular non-empty control template')
        shutil.copyfile(control_template,out/'combined.tracetemplate')
    shutil.copytree(ROOT/'physical-mac/comparators',out/'comparators',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    shutil.copytree(ROOT/'study',out/'study',ignore=shutil.ignore_patterns('__pycache__','*.pyc','graphs','results','logs','.venv'))
    (out/'ci').mkdir();shutil.copy2(ROOT/'ci/variant_study.py',out/'ci/variant_study.py')
    for n in ('core_candidates.py','offline.py','export_models.py'):
        shutil.copy2(EXP/n,out/n)
    manifest={r['path']:r['sha256'] for r in json.loads((ASTRA/'publication-manifest.json').read_text())}
    baseline={r['path']:r['sha256'] for r in json.loads((BASE/'results/artifact_sha256.json').read_text())}
    out_art=out/'artifacts';out_art.mkdir()
    for label in ('W1','W8','W32','V8','V32','Control'):
        checked_copy(ASTRA/'artifacts'/label,out_art/label,manifest,ASTRA)
    build_ane_control(out_art)
    # R8/C8 controls are exactly the immutable, previously CI-validated packages.
    # Reference receipts generated using the scalar oracle, not pretending to have executed the native model.
    torch.set_num_threads(1)
    for label in ('R8','C8','R32','C32'):
        k=label[0];b=int(label[1:]);d=out_art/label;d.mkdir();pkg=d/'model.mlpackage'
        executed={}
        if b==8:
            source=BASE/'graphs'/f'variant-{label}'/'model.mlpackage'
            checked_copy(source,pkg,baseline,BASE)
            provenance='Verified GitHub run 51868244695-1; no new model conversion'
        else:
            provenance='Same unchanged baseline Perm source; new shape-specific CI export at batch 32'
            with torch.inference_mode():
                model=Perm(k,b).eval();x=basein(k,pack(b''.join(states(b)[:b])))
                assert tuple(x.shape)==shape(k,b)
                ep=torch.export.export(model,(x,),strict=True)
                tmp=d/'graph.pt2';torch.export.save(ep,tmp);reload=torch.export.load(tmp).module();assert torch.equal(model(x),reload(x))
                ml=ct.convert(ep.run_decompositions({}),source='pytorch',compute_precision=ct.precision.FLOAT16,minimum_deployment_target=ct.target.macOS15,convert_to='mlprogram',skip_model_load=True)
                ml.save(str(pkg));offline=Saved(pkg)
                for name,fn in [('eager',lambda a:model(torch.from_numpy(a)).numpy()),('reloaded_export',lambda a:reload(torch.from_numpy(a)).numpy()),('offline_mil',offline)]:
                    executed[name]=device.exact(label,fn)
                assert len({tuple((e['x'],e['y']) for e in rr['events']) for rr in executed.values()})==1
            tmp.unlink() # only the runtime model and verified receipts enter the kit
        stats=structure(Saved(pkg));seq=stats.pop('sequence');dump(d/'ops.json',seq)
        files=tree(pkg);ph=digest(files)
        dump(d/'build.json',dict(label=label,target='macOS15',package_sha256=ph,package=files,stats=stats,source=provenance))
        def reference(arr):
            from variant_study import decode,encode
            x=decode(label[0],torch.from_numpy(arr));raw=unpack(x)
            y=b''.join(permutation(raw[i:i+200]) for i in range(0,len(raw),200))
            return encode(label[0],pack(y)).numpy()
        receipt=device.exact(label,reference)
        with (d/'case-hashes.csv').open('w',newline='') as h:
            w=csv.writer(h);w.writerow(['path','tensor_in','tensor_out']);w.writerows(('scalar_reference',e['x'],e['y']) for e in receipt['events'])
        for name,rr in executed.items():
            assert [(e['x'],e['y']) for e in rr['events']]==[(e['x'],e['y']) for e in receipt['events']]
        dump(d/'tests.json',dict(label=label,package_sha256=ph,reference_only=True,reference='Independent scalar oracle; native execution pending.',receipts={'scalar_reference':{'domains':receipt['domains']}},new_portable_paths={name:{'raw':rr['raw'],'domains':rr['domains'],'mutations':rr['mutations'],'calls':len(rr['events'])} for name,rr in executed.items()}))
    bind=dict(schema=1,source_commit=source_commit,baseline_run='51868244695-1',baseline_source='8ac9cacffa6b6932f8d0472a7bdbee943b606bbe',astra_source='61100c69e71ebc8183a352b94091de1c9d78f8b6',packages={p.name:digest(tree(p/'model.mlpackage')) for p in sorted(out_art.iterdir())},build_host=platform.mac_ver()[0],compiler=subprocess.check_output(['xcrun','swiftc','--version'],text=True).strip(),sdk=subprocess.check_output(['xcrun','--sdk','macosx','--show-sdk-version'],text=True).strip())
    from package_evidence import build_evidence
    import numpy as np
    evidence=build_evidence(out_art,bind['packages'],Saved,{'python':platform.python_version(),'torch':str(torch.__version__),
        'coremltools':str(ct.__version__),'numpy':str(np.__version__),'sdk':bind['sdk'],'compiler':bind['compiler']})
    dump(out/'package-evidence.json',evidence)
    bind['package_evidence_sha256']=sha(out/'package-evidence.json')
    from build_capture import build_probe
    observation=build_probe(ROOT,out,source_commit)
    dump(out/'build-observation.json',observation)
    bind['build_observation_sha256']=sha(out/'build-observation.json')
    if control_template is not None:
        bind['control_template_sha256']=sha(out/'combined.tracetemplate')
    bind['binary_sha256']=sha(out/'bin/probe');dump(out/'BUILD.json',bind)
    entries=tree(out);(out/'SHA256SUMS').write_text(''.join(f'{v}  {k}\n' for k,v in sorted(entries.items())))
    subprocess.run([sys.executable,str(out/'verify_bundle.py'),str(out)],check=True)
    subprocess.run([sys.executable,'-B',str(out/'shortlist_preflight.py'),'--subset','expanded-10/1'],stdout=subprocess.DEVNULL,check=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--source-commit',required=True)
    p.add_argument('--control-template',type=Path,help='Optional operator-reviewed combined Instruments template, sealed at build time')
    a=p.parse_args();build(a.out.resolve(),a.source_commit,a.control_template)
