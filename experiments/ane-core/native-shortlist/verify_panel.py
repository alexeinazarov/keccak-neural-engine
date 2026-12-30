"""Integrity preflight; no Mac execution and no claim of placement."""
from pathlib import Path,PurePosixPath
import hashlib,json,sys
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def verify(root):
 root=Path(root);files={}
 for line in (root/'SHA256SUMS').read_text().splitlines():
  h,n=line.split('  ',1);p=PurePosixPath(n)
  need(not p.is_absolute() and '..' not in p.parts and n not in files,'invalid inventory')
  files[n]=h
 need(not any(p.is_symlink() for p in root.rglob('*')),'symlink')
 actual={p.relative_to(root).as_posix():sha(p) for p in root.rglob('*') if p.is_file() and p.name!='SHA256SUMS'}
 need(files==actual,'outer manifest mismatch')
 idx=json.loads((root/'index.json').read_text())
 oracle=json.loads((root/'independent-oracle.json').read_text())
 need(oracle['states']==2048 and sha(root/'panel.x')==oracle['x'] and sha(root/'panel.y')==oracle['y'],'corpus')
 need(len((root/'panel.x').read_bytes())==len((root/'panel.y').read_bytes())==409600,'corpus length')
 need(len(idx['models'])==10 and len({m['label'] for m in idx['models']})==10,'model count')
 for m in idx['models']:
  pkg=root/m['path'];need(pkg.resolve().is_relative_to(root.resolve()) and pkg.is_dir(),'package path')
  d=hashlib.sha256(''.join(sha(f)+'  '+f.relative_to(pkg).as_posix()+'\n' for f in sorted(pkg.rglob('*')) if f.is_file()).encode()).hexdigest()
  need(d==m['package_inventory_sha256'],'package inventory '+m['label'])
  need(sha(pkg/'Data/com.apple.CoreML/model.mlmodel')==m['model_sha256'],'model hash')
  need(sha(pkg/'Data/com.apple.CoreML/weights/weight.bin')==m['weight_sha256'],'weight hash')
  q=json.loads((pkg.parent/'offline-replay-receipt.json').read_text())
  need(q['states']==2048 and q['zero_mismatches'] and q['input']==oracle['x'] and q['output']==oracle['y'],'oracle receipt')
 return idx
if __name__=='__main__':
 root=Path(__file__).resolve().parent
 print('PASS',len(verify(root)['models']),'frozen complete model packages; placement not evaluated.')
