"""Explicit compatibility-only native run; separate from physical commissioning. Never uploads or claims ANE."""
from pathlib import Path
import argparse, subprocess, platform, os, time, json, re, sys, shutil
from verify_panel import verify, need, sha
HEADER='iteration,relative_start_ns,encode_ns,provider_ns,predict_ns,read_decode_ns,verify_ns'
def natural(v):
 need(re.fullmatch(r'0|[1-9][0-9]{0,19}',v) is not None,'not canonical unsigned integer')
 n=int(v);need(n<2**64,'uint64 overflow');return n
def validate_timing(b,m):
 lines=b.decode('ascii').splitlines()
 need(len(lines)==34 and lines[1]==HEADER,'invalid record structure')
 fields={}
 for pair in lines[0].split():
  k,v=pair.split('=')
  need(k not in fields,'duplicate key')
  fields[k]=v
 fixed={'policy':'cpu','layout':m['layout'],'B':str(m['batch']),'calls':'32','exact':'yes','placement':'unknown'}
 num={'first_encode_ns','first_provider_ns','first_predict_ns','first_read_decode_ns','first_verify_ns','load_ns','wall_ns','process_ns'}
 need(fields.keys()==set(fixed)|num,'unexpected field set')
 need(all(fields[k]==v for k,v in fixed.items()),'header contradicts expected configuration')
 for k in num:natural(fields[k])
 need(int(fields['first_predict_ns'])>0,'nonpositive first prediction')
 end=0
 for n,line in enumerate(lines[2:]):
  row=line.split(',');need(len(row)==7,'wrong column count')
  j,t,a,b,c,d,e=map(natural,row)
  need(j==n and c>0,'invalid sample')
  need(t>=end,'overlap or clock reversal')
  end=t+a+b+c+d+e
  need(end<=int(fields['wall_ns']),'sample exceeds wall clock')


def validate_positive(raw,m):
 expected=(f"CPU_ONLY exact=yes, layout={m['layout']}, alphabet={m['alphabet']}, "
           f"batch={m['batch']}, states={m['batch']*8}, placement=not-evaluated\n")
 need(raw==expected.encode('ascii'),'invalid numerical receipt')

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);p.add_argument('--panel',choices=('core','expanded'),default='core');a=p.parse_args()
 root=Path(__file__).resolve().parent;idx=verify(root)
 need(platform.system()=='Darwin' and platform.machine()=='arm64' and os.getuid()!=0,'requires Apple Silicon native user environment')
 out=a.out.expanduser().resolve();need(not out.is_relative_to(root) and not out.exists(),'fresh output outside bundle')
 out.mkdir(mode=0o700,parents=False);logs=out/'logs';logs.mkdir();compiled=out/'compiled';compiled.mkdir()
 commands=[];results=[];fail=[];diagnostics=[]
 def dump():
  (out/'receipt.json').write_text(json.dumps(dict(commands=commands,results=results,failures=fail,diagnostics=diagnostics,scope='CPU_ONLY compatibility; placement not evaluated',panel=a.panel,source_manifest_sha256=sha(root/'SHA256SUMS')),indent=2)+'\n')
 def run(label,argv,timeout=240,expected=0,required=True):
  t=time.monotonic();log=logs/(label+'.txt');rc='timeout'
  with log.open('xb') as f:
   try:rc=subprocess.run([str(x) for x in argv],stdout=f,stderr=subprocess.STDOUT,timeout=timeout,check=False).returncode
   except subprocess.TimeoutExpired:pass
   except OSError as e:rc=type(e).__name__
  commands.append(dict(label=label,argv=[str(x) for x in argv],status=rc,elapsed_s=time.monotonic()-t,sha256=sha(log),bytes=log.stat().st_size));dump()
  if required:need(rc==expected,f'{label}: got {rc}, expected {expected}')
  return log.read_bytes()
 for label,argv in [('os',['sw_vers']),('arch',['uname','-m']),('xcode',['xcodebuild','-version']),('sdk',['xcrun','--sdk','macosx','--show-sdk-version']),('swift',['xcrun','swiftc','--version'])]:run(label,argv,30)
 run('native-tool-inventory',[sys.executable,'-B',root/'native_tooling.py','--out',out/'tool-inventory','--scope','hosted-virtual'],timeout=300,required=False)
 d=out/'cpu-compat';run('build',['xcrun','--sdk','macosx','swiftc','-v','-O','-g','-target','arm64-apple-macos15.0',root/'CPUCompatibility.swift','-framework','CoreML','-o',d])
 bench=out/'corebench';run('build-bench',['xcrun','--sdk','macosx','swiftc','-v','-O','-g','-target','arm64-apple-macos15.0',root/'CoreBench.swift','-framework','CoreML','-o',bench])
 for name,cmd in [('disasm',['xcrun','otool','-arch','arm64','-tvV',d]),('symbols',['xcrun','nm','-arch','arm64','-nm',d]),('loadcmds',['xcrun','otool','-L',d])]:run(name,cmd,60)
 for what,exe in [('compat',d),('bench',bench)]:
  for name,cmd in [('disasm',['xcrun','otool','-arch','arm64','-tvV',exe]),('symbols',['xcrun','nm','-arch','arm64','-nm',exe]),('loadcmds',['xcrun','otool','-l',exe]),('uuid',['xcrun','dwarfdump','--uuid',exe])]:run(what+'-'+name,cmd,60,required=False)
 panels=out/'corpus';panels.mkdir();raw=(root/'panel.x').read_bytes();y=(root/'panel.y').read_bytes()
 for j in range(8):
  for suffix,z in [('x',raw),('y',y)]: (panels/f'{j}.{suffix}').write_bytes(z[j*51200:(j+1)*51200])
 tail=bytearray((panels/'7.y').read_bytes());tail[-1]^=1;(panels/'bad-tail.y').write_bytes(tail)
 bad=bytearray((panels/'0.y').read_bytes());bad[0]^=1;(panels/'bad.y').write_bytes(bad)
 for m in idx['models']:
  if a.panel=='core' and m['role']=='contingent':continue
  label=m['label']
  try:
   folder=compiled/label;folder.mkdir()
   run(label+'-compile',['xcrun','coremlcompiler','compile',root/m['path'],folder])
   model=folder/'model.mlmodelc';need(model.is_dir(),'missing compiled package')
   hashes={f.relative_to(model).as_posix():sha(f) for f in sorted(model.rglob('*')) if f.is_file()};need(hashes,'compiled package empty')
   for j in range(8):
    a0=[d,model,m['layout'],m['alphabet'],m['batch'],panels/f'{j}.x',panels/f'{j}.y']
    good=run(label+f'-panel-{j}',a0);validate_positive(good,m)
   neg=run(label+'-negative',[d,model,m['layout'],m['alphabet'],m['batch'],panels/'0.x',panels/'bad.y'],expected=42);need(neg==b'oracle mismatch\n','negative not numerical')
   tail_neg=run(label+'-negative-tail',[d,model,m['layout'],m['alphabet'],m['batch'],panels/'7.x',panels/'bad-tail.y'],expected=42);need(tail_neg==b'oracle mismatch\n','tail negative not numerical')
   # Separate telemetry from exactness. A plan or timing failure is retained, not an ANE inference.
   plan_output=folder/'compute-plan.json'
   run(label+'-compute-plan',[sys.executable,'-B',root/'plan_probe.py',model,plan_output,(root/m['path']).parent/'semantic-operations.json'],timeout=180,required=False)
   plan_status=commands[-1]['status']
   # CPU-only process timing; keep host-dependent estimates out of physical ranking.
   timed=run(label+'-cpu-phase',[bench,model,m['layout'],m['batch'],panels/'0.x',panels/'0.y','cpu',32],timeout=240,required=False)
   phase_status=commands[-1]['status'];valid=False
   if phase_status==0:
    try:
     validate_timing(timed,m)
     valid=True
    except (ValueError,KeyError,UnicodeError):pass
   diagnostics.append(dict(label=label,plan_exit=plan_status,plan_sha256=sha(plan_output) if plan_output.is_file() else None,cpu_timing_exit=phase_status,cpu_timing_valid=valid,bench_binary_sha256=sha(bench),bench_source_sha256=sha(root/'CoreBench.swift'),scope='virtual CPU timing only; no physical placement'))
   need(hashes=={f.relative_to(model).as_posix():sha(f) for f in sorted(model.rglob('*')) if f.is_file()},'compiled package changed after diagnostics')
   results.append(dict(label=label,exact_states=2048,negative_rejected=True,tail_negative_rejected=True,compiled_files=hashes,source_model_sha256=m['model_sha256'],driver_sha256=sha(d),driver_source_sha256=sha(root/'CPUCompatibility.swift'),placement='not evaluated'));dump()
  except Exception as e:
   fail.append(dict(label=label,error=type(e).__name__,reason=str(e)));dump()
 expected_count=7 if a.panel=='core' else 10
 need(not fail and len(results)==expected_count,'incomplete hosted compatibility')
 print(expected_count,'models CPU_ONLY exact; no placement claim')
if __name__=='__main__':main()
