"""Generate and validate the scoped hosted experiment transfer on Linux."""
from pathlib import Path
import argparse, sys, os, subprocess, json
from transfer import ARM8,ARM32,seal,verify,need
def main():
 p=argparse.ArgumentParser();p.add_argument('source',type=Path);p.add_argument('out',type=Path);a=p.parse_args()
 src=a.source.resolve();out=a.out.resolve();root=Path(__file__).resolve().parent
 sys.path.insert(0,str(root/'astra'));from common import source;source(src)
 env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1','PYTHONOPTIMIZE':'','OMP_NUM_THREADS':'1','MKL_NUM_THREADS':'1','OPENBLAS_NUM_THREADS':'1','PYTHONHASHSEED':'0','PYTHONPATH':str(src/'study')}
 out.mkdir(parents=True,exist_ok=False);logs=out/'logs';logs.mkdir();models=out/'models'
 fail=[]
 def run(name,argv,timeout):
  with (logs/(name+'.txt')).open('wb') as l:
   try:
    q=subprocess.run([sys.executable,'-B',*map(str,argv)],env=env,stdout=l,stderr=subprocess.STDOUT,timeout=timeout)
    if q.returncode:fail.append([name,q.returncode])
   except subprocess.TimeoutExpired:fail.append([name,'timeout'])
 for b,arms in ((8,ARM8),(32,ARM32)):
  # Per-cell processes also bound conversion service state.
  for label in arms:
   run(f'{label}-B{b}',[root/'code/qualify_hardware.py',src,models,'--batch',b,label],240)
 run('corpus',[src/'physical-mac/comparators/corpus.py',out/'corpus','--batches',8,32],120)
 (out/'failures.json').write_text(json.dumps(fail)+'\n')
 need(not fail,'qualification incomplete; inspect logs')
 (out/'environment.json').write_text(json.dumps({'source':str(src.name),'python':sys.version,'packages':subprocess.check_output([sys.executable,'-m','pip','freeze'],text=True).splitlines(),'scope':'offline only'},indent=2)+'\n')
 idx=seal(out,src);need(verify(out,src)==idx,'transfer verification');print('sealed',len(idx['models']))
if __name__=='__main__':main()
