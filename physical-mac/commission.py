"""Private physical-Mac commissioning CLI. No automatic upload, target, privilege, or verdict.
Use with the verified kit run.sh and a locked native Python 3.12 environment.
"""
from pathlib import Path
import argparse, datetime, json, os, platform, shutil, subprocess as sp, sys, uuid
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT),str(ROOT/'mac'),str(ROOT/'runtime/mac'),str(ROOT/'study'),str(ROOT/'ci')]
from commission_state import (SCHEMA,STAGES,CONTROL,TARGET,need,sha,read,write_once,
                              files,session,prefix,stage,controls_sealed,require_target_release)
from verify_bundle import verify
MODES={'cpu':('cpu','CPUCombined','CPU'),'gpu':('gpu','GPUCombined','GPU'),'ane':('predict','Combined','ANE')}

def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def local_env():
    env=os.environ.copy();env.update(KREPO=str(ROOT),PYTHONPATH=os.pathsep.join(map(str,[ROOT,ROOT/'study',ROOT/'ci',ROOT/'mac'])),PYTHONDONTWRITEBYTECODE='1',PYTHONOPTIMIZE='',OMP_NUM_THREADS='1',MKL_NUM_THREADS='1',OPENBLAS_NUM_THREADS='1',PYTHONHASHSEED='0')
    return env

def invoke(argv,log,timeout=600):
    with log.open('xb') as f:
        result=sp.run(list(map(str,argv)),stdout=f,stderr=sp.STDOUT,env=local_env(),timeout=timeout)
    need(result.returncode==0,'stage command failed; inspect private log')

def physical_preflight():
    need(sys.platform=='darwin' and platform.machine()=='arm64' and os.geteuid()!=0,'non-root native Apple Silicon required')
    need(sys.version_info[:2]==(3,12) and sys.prefix!=sys.base_prefix,'locked native Python 3.12 venv required')
    import importlib.metadata as md
    for line in (ROOT/'study/requirements-mac.lock').read_text().splitlines():
        if line.strip() and not line.startswith('#'):
            name,version=line.split('==');need(md.version(name)==version,'wrong pinned package: '+name)
    from coremltools.models import MLModel
    dev={type(x).__name__ for x in MLModel.get_available_compute_devices()}
    need({'MLCPUComputeDevice','MLGPUComputeDevice','MLNeuralEngineComputeDevice'}<=dev,'CPU/GPU/ANE-positive controls require all three devices')
    def sysctl(k):
        p=sp.run(['/usr/sbin/sysctl','-n',k],capture_output=True,text=True,timeout=10)
        return p.stdout.strip() if p.returncode==0 else None
    model=sysctl('hw.model');need(model and 'virtual' not in model.lower() and sysctl('kern.hv_vmm_present')!='1','virtual or unidentified Mac')
    return sorted(dev)

def capability_receipt(root):
    commands={'xcode':['xcodebuild','-version'],'sdk':['xcrun','--sdk','macosx','--show-sdk-version'],
              'swift':['xcrun','swiftc','--version'],'templates':['xcrun','xctrace','list','templates'],
              'instruments':['xcrun','xctrace','list','instruments'],'power-source':['/usr/bin/pmset','-g','batt'],'power-policy':['/usr/bin/pmset','-g'],'xctrace-record-help':['xcrun','xctrace','help','record'],'xctrace-export-help':['xcrun','xctrace','help','export'],
              'log-stream-help':['/usr/bin/log','help','stream']}
    d=root/'tool-capabilities';d.mkdir(mode=0o700);receipt={}
    for key,args in commands.items():
        p=d/(key+'.txt')
        with p.open('xb') as f:
            try:r=sp.run(args,stdout=f,stderr=sp.STDOUT,timeout=30);rc=r.returncode
            except (OSError,sp.TimeoutExpired) as e:rc=type(e).__name__
        receipt[key]={'argv':args,'exit':rc,'sha256':sha(p)}
    write_once(d/'receipt.json',receipt)
    from native_tooling import inventory
    inventory(d/'native-tooling','physical-candidate')
    return files(root,d)

def checked_build():
    # Require observable native link provenance for a placement commissioning run. A failed
    # build observation still permits separately labelled compatibility smoke, never a target.
    b=read(ROOT/'BUILD.json');obs=read(ROOT/'build-observation.json')
    need(b.get('build_observation_sha256')==sha(ROOT/'build-observation.json') and obs.get('actual_ld_exact') is True,'actual linker invocation unresolved')
    need(obs['binary_sha256']==sha(ROOT/'bin/probe')==b['binary_sha256'],'wrong compiled probe')
    need(obs.get('schema')=='build-observation/2.1' and obs.get('dsym_uuid_matches') is True,'build observation incomplete')
    need(obs.get('source_commit')==b['source_commit'] and obs.get('probe_source')==sha(ROOT/'mac/Probe.swift'),'probe source mismatch')
    return b

def fresh_session(root,template):
    need(root.is_absolute() and not root.exists() and not root.is_symlink() and root.resolve()==root and not root.is_relative_to(ROOT),'use a new absolute private output outside the kit')
    need(template.is_file() and not template.is_symlink(),'choose an existing regular combined Instruments template')
    b=checked_build()
    devices=physical_preflight()
    root.mkdir(mode=0o700,parents=False);(root/'journal').mkdir(mode=0o700)
    shutil.copyfile(ROOT/'BUILD.json',root/'BUILD.json');shutil.copyfile(template,root/'combined.tracetemplate')
    need(sha(template)==sha(root/'combined.tracetemplate'),'template changed during copy')
    tools=capability_receipt(root)
    write_once(root/'run.json',{'schema':SCHEMA,'run_id':uuid.uuid4().hex,'created':now(),'source_commit':b['source_commit'],
        'build_sha256':sha(root/'BUILD.json'),'template_sha256':sha(root/'combined.tracetemplate'),'devices':devices,
        'tool_inventory':tools,'placement':'NOT DEMONSTRATED','plan':[{'label':'ANEControl','directory':CONTROL,'policy':'CPU_AND_NE'},{'label':'V32','directory':TARGET,'policy':'CPU_AND_NE'}]})


def prepare(root,which):
    if which=='v32':require_target_release()
    name=CONTROL if which=='control' else TARGET
    label='ANEControl' if which=='control' else 'V32'
    def action():
        if which=='v32':controls_sealed(root);all_reviews(root)
        cell=root/name;cell.mkdir(mode=0o700);shutil.copy2(ROOT/'bin/probe',cell/'probe')
        invoke([sys.executable,ROOT/'mac/device.py',label,'CPU_AND_NE',cell],cell/'compile-exact.log',1800)
        invoke([cell/'probe','predict',cell,cell/'untraced.json','plain',72],cell/'prediction.log')
        invoke([sys.executable,ROOT/'mac/report.py',cell],cell/'report.log',1800)
        return files(root,cell,skip_capture_dirs=True)
    stage(root,'prepare-'+which,action)

def review_one(root,kind):
    from report import binding,manual
    if kind=='v32':
        cell=root/TARGET;mode,sub,dev='predict','Combined','ANE'
    else:
        cell=root/CONTROL;mode,sub,dev=MODES[kind]
    v,k=binding(cell)
    label='V32' if kind=='v32' else 'ANEControl'
    need(v.get('label')==label and v.get('policy')=='CPU_AND_NE','foreign review cell')
    build=checked_build()
    need(sha(root/'BUILD.json')==sha(ROOT/'BUILD.json') and session(root).get('source_commit')==build['source_commit'],'foreign session')
    need(v['host']['probe']==build['binary_sha256'] and v['package_sha256']==build['packages'][label],'foreign program')
    n=v['program']['ops'] if mode=='predict' else 1
    t=manual(cell,sub,k,mode,dev,n,target=(kind=='v32'))
    need(t==session(root)['template_sha256'],'different template in review')
    return cell/sub

def all_reviews(root):
    for k in ('cpu','gpu','ane'):review_one(root,k)

def capture(root,kind):
    if kind=='v32':require_target_release()
    if kind=='v32':cell=root/TARGET;mode,sub='predict','Combined'
    else:cell=root/CONTROL;mode,sub,_=MODES[kind]
    def action():
        if kind=='v32':controls_sealed(root);all_reviews(root)
        if kind in ('gpu','ane'):review_one(root,'cpu')
        if kind=='ane':review_one(root,'gpu')
        # `record.py` enforces exact stage start, session/control/build/template identity.
        invoke([sys.executable,ROOT/'mac/record.py',cell,mode,root/'combined.tracetemplate',sub],cell/(sub+'-wrapper.log'),360)
        return files(root,cell/sub,skip_reviews=True)
    stage(root,'capture-'+kind,action)

def accept(root,kind):
    # Read-only validation first: a missing/incomplete manual review is not an interrupted stage.
    folder=review_one(root,kind)
    def hashes():
        return {p.relative_to(root).as_posix():sha(p) for p in (folder/'decoded-v2.json',folder/'review.json',folder/'intervals.csv')}
    def action():
        keys=hashes()
        need(review_one(root,kind)==folder and hashes()==keys,'review changed during validation')
        return keys
    stage(root,'review-'+kind,action)

def seal(root):
    all_reviews(root)
    def action():
        all_reviews(root)
        return files(root,root/CONTROL)
    stage(root,'seal-controls',action)

def status(root):
    completed,blocked,_=prefix(root)
    print(json.dumps({'session':session(root)['run_id'],'completed':completed,'interrupted':blocked,
        'next':None if blocked or len(completed)==len(STAGES) else STAGES[len(completed)],
        'placement':'NOT DEMONSTRATED','publication':'private; no automatic export'},indent=2))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['init','prepare-control','capture','review','seal-controls','prepare-v32','status']);p.add_argument('--session',type=Path,required=True);p.add_argument('--template',type=Path);p.add_argument('--kind',choices=['cpu','gpu','ane','v32']);a=p.parse_args()
    root=a.session.expanduser().absolute();need(root.resolve()==root,'session path must not traverse symlinks or ..')
    verify(ROOT)
    checked_build()
    if a.action=='status':
        need(sha(root/'BUILD.json')==sha(ROOT/'BUILD.json'),'different kit/session')
        status(root);return 0
    if a.action=='init':
        need(a.template is not None and a.kind is None,'init requires --template only');fresh_session(root,a.template.expanduser().absolute());status(root);return 0
    need(a.template is None,'template is fixed by session')
    h=session(root);need(h['source_commit']==read(ROOT/'BUILD.json')['source_commit'] and sha(root/'BUILD.json')==sha(ROOT/'BUILD.json'),'different kit/session')
    need(physical_preflight()==h['devices'],'available compute devices changed')
    if a.action=='prepare-control':need(a.kind is None,'unexpected --kind');prepare(root,'control')
    elif a.action=='prepare-v32':need(a.kind is None,'unexpected --kind');prepare(root,'v32')
    elif a.action=='capture':need(a.kind is not None,'choose --kind');capture(root,a.kind)
    elif a.action=='review':need(a.kind is not None,'choose --kind');accept(root,a.kind)
    else:need(a.kind is None,'unexpected --kind');seal(root)
    status(root);return 0

if __name__=='__main__':
    os.umask(0o077)
    try:sys.exit(main())
    except (ValueError,RuntimeError,OSError,KeyError,sp.TimeoutExpired) as e:
        print('Commissioning blocked:',type(e).__name__,str(e),file=sys.stderr);sys.exit(2)
