"""Relocatable host-side protocol driver. No automatic elevation, upload, or strict placement claim."""
from pathlib import Path
import argparse, datetime, hashlib, json, os, random, re, shutil, subprocess, sys, uuid, zipfile
from receipt import evidence_path,decode_public,hardware_provenance,DEVICE_TAG
ROOT=Path(__file__).resolve().parent

def safe_archive(run, archive):
    # Raw traces, XML, logs, local executable or compiled cache are private by default.
    files={}
    paths=[p for p in run.iterdir() if p.is_file()]
    for cell in run.iterdir():
        if cell.is_dir() and not cell.is_symlink() and re.fullmatch(r'\d+-[A-Za-z0-9]+-[A-Z_]+',cell.name):
            paths.extend(p for p in cell.iterdir() if p.is_file())
            paths.extend(p for d in cell.iterdir() if d.is_dir() and not d.is_symlink() and d.name in {'vectors','CoreML','Metal','CPU','GPU','Combined','CPUCombined','GPUCombined'} for p in d.iterdir() if p.is_file())
    for p in sorted(paths):
        name=p.relative_to(run).as_posix()
        if p.is_file() and not p.is_symlink() and evidence_path(name):
            data=p.read_bytes();decode_public(data) # validate, never rewrite evidence
            files[name]=data
    entries=[f'{hashlib.sha256(v).hexdigest()}  {k}\n' for k,v in sorted(files.items())]
    with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
        for k,v in sorted(files.items()):z.writestr(k,v)
        z.writestr('SHA256SUMS',''.join(entries))
    return len(files)

def invoke(argv,log,env,seconds=1800):
    with log.open('wb') as f:
        try:return subprocess.run(argv,stdout=f,stderr=subprocess.STDOUT,env=env,timeout=seconds).returncode
        except subprocess.TimeoutExpired:return 124
        except OSError:return 127

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True,help='New local output directory outside this kit');p.add_argument('--trace-template',type=Path,help='Optional independently selected combined Instruments template');p.add_argument('--venv',type=Path,help='Reuse a trusted Python 3.12 environment with exact locked dependencies');p.add_argument('--profile',choices=['pilot','full','smoke'],default='pilot');p.add_argument('--seed',type=int,default=20261226);p.add_argument('--trace-scope',choices=['pilot','all','none'],default='pilot',help='Bounded diagnostics, separate from ordinary timing');p.add_argument('--device-tag',help='Reuse a random tag in mac-<12 hex digits> format; default generated locally');p.add_argument('--hardware-provenance',type=Path,help='Optional controlled manufacturing metadata JSON');a=p.parse_args()
    if a.device_tag is None:
        # Random local laboratory pseudonym, not a serial/host fingerprint.
        state=Path.home()/'.config/keccak-neural-engine';state.mkdir(parents=True,exist_ok=True,mode=0o700)
        tagfile=state/'device-tag'
        if not tagfile.exists():
            try:
                with tagfile.open('x') as f:f.write('mac-'+uuid.uuid4().hex[:12]+'\n')
            except FileExistsError:pass
            os.chmod(tagfile,0o600)
        a.device_tag=tagfile.read_text().strip()
    if not DEVICE_TAG.fullmatch(a.device_tag) or a.device_tag=='unlabeled':raise ValueError('Use a generated mac-<12 hex digits> tag')
    provenance=hardware_provenance(json.loads(a.hardware_provenance.read_text()) if a.hardware_provenance else {})
    out=a.out.expanduser().resolve();archive=Path(str(out)+".zip")
    if out.exists() or archive.exists() or out.is_relative_to(ROOT):raise ValueError('Use a new output outside the kit')
    template=a.trace_template.expanduser().resolve() if a.trace_template else None
    if template and not template.is_file():raise ValueError('Template not a readable file')
    out.mkdir(parents=True);os.chmod(out,0o700)
    env=os.environ.copy();env.update(KREPO=str(ROOT),PYTHONPATH=os.pathsep.join(map(str,[ROOT,ROOT/'study',ROOT/'ci',ROOT/'mac'])),PYTHONDONTWRITEBYTECODE='1',PYTHONOPTIMIZE='',OMP_NUM_THREADS='1',OPENBLAS_NUM_THREADS='1',MKL_NUM_THREADS='1',PYTHONHASHSEED='0')
    shutil.copyfile(ROOT/'BUILD.json',out/'BUILD.json')
    venv=a.venv.expanduser().resolve() if a.venv else out/'venv';python=venv/'bin/python'
    results=[];run={'schema':1,'run_id':uuid.uuid4().hex,'device_tag':a.device_tag,'hardware_provenance':provenance,'profile':a.profile,'seed':a.seed,'trace_scope':a.trace_scope,'start':datetime.datetime.now(datetime.timezone.utc).isoformat(),'source_commit':json.loads((ROOT/'BUILD.json').read_text())['source_commit'],'cells':results,'placement':'NOT DEMONSTRATED','raw_trace_sharing':'Local private files excluded from default archive; independent attribution required.'}
    cells=[]
    try:
        if not a.venv:
            rc=invoke([sys.executable,'-m','venv',str(venv)],out/'venv.log',env);assert rc==0,'virtual environment failed'
            rc=invoke([str(python),'-m','pip','install','--only-binary=:all:','-r',str(ROOT/'study/requirements-mac.lock')],out/'dependencies.log',env);assert rc==0,'dependency installation failed'
        rc=invoke([str(python),'-I','-c','import sys,platform; sys.exit(0 if sys.version_info[:2]==(3,12) and platform.machine()=="arm64" else 2)'],out/'runtime-check.log',env)
        if rc:raise RuntimeError('Native arm64 Python 3.12 required in environment')
        rc=invoke([str(python),'-m','pip','check'],out/'dependency-check.log',env);assert rc==0,'dependency check failed'
        cells=[('Control','CPU_AND_NE'),('Control','CPU_ONLY')]
        if a.profile=='smoke':cells=[('Control','CPU_ONLY'),('W8','CPU_ONLY')]
        else:
            matched=[(k,p) for k in ('R8','C8','W8','V8','R32','C32','V32') for p in ('CPU_ONLY','CPU_AND_NE')];random.Random(a.seed).shuffle(matched);cells+=matched
            if a.profile=='full':
                cells += [('W32','CPU_ONLY'),('W32','CPU_AND_NE'),('W1','CPU_ONLY'),('W1','CPU_AND_NE')]
                rest=[(k,p) for k in ('R8','C8','W8','V8','R32','C32','V32','W32','W1') for p in ('CPU_AND_GPU','ALL')];random.Random(a.seed+1).shuffle(rest);cells+=rest
        for i,(label,policy) in enumerate(cells):
            cell=out/f'{i:02d}-{label}-{policy}';cell.mkdir();shutil.copy2(ROOT/'bin/probe',cell/'probe')
            row={'label':label,'policy':policy,'order':i,'directory':cell.name};results.append(row)
            row['compile_and_exact_exit']=invoke([str(python),str(ROOT/'mac/device.py'),label,policy,str(cell)],cell/'compile-exact.log',env)
            if row['compile_and_exact_exit']!=0:continue
            row['prediction_exit']=invoke([str(cell/'probe'),'predict',str(cell),str(cell/'untraced.json'),'plain','72'],cell/'prediction.log',env)
            if row['prediction_exit']!=0:continue
            row['report_exit']=invoke([str(python),str(ROOT/'mac/report.py'),str(cell)],cell/'report.log',env)
            if label=='Control':
                for mode in ('cpu','gpu'):
                    row[mode+'_exit']=invoke([str(cell/'probe'),mode,str(cell),str(cell/f'{mode}-plain.json'),'plain','8'],cell/f'{mode}.log',env)
            # Keep diagnostics separate from latency. No automatic sudo or security changes.
            if a.profile!='smoke' and a.trace_scope!='none' and policy=='CPU_AND_NE' and (a.trace_scope=='all' or label in ('Control','R8','C8','W8','V32')):
                tests=[('predict','Core ML','CoreML'),('predict','Metal System Trace','Metal')]
                if label=='Control':tests += [('cpu','Time Profiler','CPU'),('gpu','Metal System Trace','GPU')]
                if template:
                    tests += [('predict',str(template),'Combined')]
                    if label=='Control':tests += [('cpu',str(template),'CPUCombined'),('gpu',str(template),'GPUCombined')]
                row['diagnostics']={}
                for mode,tem,key in tests:
                    row['diagnostics'][key]=invoke([str(python),str(ROOT/'mac/record.py'),str(cell),mode,tem,key],cell/f'{key}-wrapper.log',env,360)
            (out/'run.json').write_text(json.dumps(run,indent=2)+'\n')
    except Exception as exc:
        run['error']=type(exc).__name__
        print('Run incomplete:',type(exc).__name__,file=sys.stderr)
    finally:
        run['end']=datetime.datetime.now(datetime.timezone.utc).isoformat();(out/'run.json').write_text(json.dumps(run,indent=2)+'\n')
        summary={'placement':'NOT DEMONSTRATED','cells':[{'label':r['label'],'policy':r['policy'],'passed':all(r.get(k)==0 for k in ('compile_and_exact_exit','prediction_exit','report_exit'))} for r in results]}
        (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
        n=safe_archive(out,archive);print(f'Private review required before sharing {archive} ({n} files). Keep {out} private.')
    complete='error' not in run and results and len(results)==len(cells)
    controls=all(r.get('cpu_exit')==r.get('gpu_exit')==0 for r in results if r['label']=='Control')
    if any(v!=0 for r in results for v in r.get('diagnostics',{}).values()):
        print('Incomplete diagnostics. Retain private files for review. No placement verdict.',file=sys.stderr)
    return 0 if complete and controls and all(r['passed'] for r in summary['cells']) else 2
if __name__=='__main__':sys.exit(main())
