"""Compile the sealed synthetic ML Programs and perform exact CPU_ONLY smoke.
Requires normal arm64 Apple tooling, no physical/ANE placement or performance claim.
"""
import argparse,sys,subprocess,platform,json,time,os
from pathlib import Path
from transfer import verify,need,sha

def main():
 p=argparse.ArgumentParser();p.add_argument('input',type=Path);p.add_argument('out',type=Path);p.add_argument('source',type=Path);a=p.parse_args();root=a.input.resolve();out=a.out.resolve()
 need(platform.system()=='Darwin' and platform.machine()=='arm64' and os.getuid()!=0,'native macOS arm64 user required');idx=verify(root,a.source.resolve());out.mkdir(exist_ok=False,parents=True); logs=out/'logs';logs.mkdir();compiled=out/'compiled';compiled.mkdir();rows=[];commands=[];fail=[]
 def run(label,argv,expected=0):
  t=time.monotonic();log=logs/(label+'.txt')
  try:q=subprocess.run([str(x) for x in argv],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=300);log.write_bytes(q.stdout)
  except subprocess.TimeoutExpired as e:
   log.write_bytes(e.stdout or b'');commands.append(dict(label=label,args=[str(x) for x in argv],status='timeout',elapsed_s=round(time.monotonic()-t,3),sha256=sha(log)));(out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n');raise
  commands.append(dict(label=label,args=[str(x) for x in argv],status=q.returncode,elapsed_s=round(time.monotonic()-t,3),sha256=sha(log)));(out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n');need(q.returncode==expected,f'{label} exit {q.returncode} expected {expected}');return q.stdout
 run('xcode',['xcodebuild','-version']);run('sdk',['xcrun','--sdk','macosx','--show-sdk-version']);run('swift',['xcrun','swiftc','--version']);run('os',['sw_vers']);run('arch',['uname','-m'])
 src=Path(__file__).with_name('CPUCompatibility.swift');driver=out/'cpu-compat';run('build',['xcrun','--sdk','macosx','swiftc','-O','-g','-target','arm64-apple-macos15.0',src,'-framework','CoreML','-o',driver]);run('disasm',['xcrun','otool','-arch','arm64','-tvV',driver]);run('symbols',['xcrun','nm','-arch','arm64','-nm',driver]);run('loadcmds',['xcrun','otool','-L',driver])
 # Opaque compiled package bytes get a full file hash inventory, not interpreted as placement.
 for m in idx['models']:
  label=m['label']
  try:
   label=m['label'];b=m['batch'];pkg=root/m['path'];d=compiled/label;d.mkdir();run(label+'-compile',['xcrun','coremlcompiler','compile',pkg,d]);model=d/'model.mlmodelc';need(model.is_dir(),'missing compiled package');files={p.relative_to(model).as_posix():sha(p) for p in sorted(model.rglob('*')) if p.is_file()};need(files,'empty compiled package')
   X=root/'corpus'/f'B{b}.x.bin';Y=root/'corpus'/f'B{b}.y.bin';args=[driver,model,m['layout'],m['alphabet'],b,X,Y]
   good=run(label+'-exact',args);need(b'CPU_ONLY exact=yes' in good,'missing exact receipt');bad=bytearray(Y.read_bytes());bad[0]^=1;mut=out/f'{label}.bad.bin';mut.write_bytes(bad);result=run(label+'-negative',args[:-1]+[mut],expected=42);need(b'oracle mismatch' in result,'not a numerical negative');mut.unlink()
   rows.append(dict(**m,source_sha256=sha(pkg/'Data/com.apple.CoreML/model.mlmodel'),compiled_files=files,corpus_input_sha256=sha(X),corpus_expected_sha256=sha(Y),exact_states=8*b,negative_rejected=True,device_policy='CPU_ONLY',placement='not evaluated'));(out/'compatibility.json').write_text(json.dumps({'models':rows,'driver_sha256':sha(driver),'driver_source_sha256':sha(src),'scope':'hosted compatibility only'},indent=2)+'\n');print(label,'PASS',flush=True)
  except (Exception, subprocess.TimeoutExpired) as e:
   fail.append(dict(label=label,error=type(e).__name__,reason=str(e)))
   (out/'failures.json').write_text(json.dumps(fail,indent=2)+'\n')
 need(not fail and len(rows)==len(idx['models']),'incomplete: '+str(fail));print('ALL HOSTED CPU_ONLY exact',len(rows))
if __name__=='__main__':main()
