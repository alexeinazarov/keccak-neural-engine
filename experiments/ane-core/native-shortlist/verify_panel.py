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
 # Bind to the reviewed snapshot, not just a regenerated sibling manifest.
 need(sha(root/'index.json')=='184e850db64fc6a4aa2b50af2b29f803ef17a5fde01f9d866912fcf71ea59acb','panel identity')
 need(sha(root/'independent-oracle.json')=='769f6e427bed5f26b632a0ace9dc06f26da9a45f5e85f3a41c66e4e219225774','oracle identity')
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
  need(q['states']==2048 and q['label']==m['label'] and q['zero_mismatches'] is True and q['bad_expected_rejected'] is True and q['input']==oracle['x'] and q['output']==oracle['y'],'oracle receipt')
 return idx
def preflight(root):
 """Frozen B32 input/output bindings only. No execution or commission token."""
 idx=verify(root)
 x,y=[(root/f'panel.{suffix}').read_bytes() for suffix in ('x','y')]
 stride=32*200
 batches=[dict(call=i,offset=i*stride,
               input=hashlib.sha256(x[i*stride:(i+1)*stride]).hexdigest(),
               expected=hashlib.sha256(y[i*stride:(i+1)*stride]).hexdigest())
          for i in range(64)]
 models=[]
 for m in idx['models']:
  need((m['layout'],m['alphabet'],m['batch'])==('W','signed',32),'physical input contract')
  models.append(dict(m,corpus_sha256=sha(root/'panel.x'),expected_sha256=sha(root/'panel.y')))
 return dict(authorized=False,placement='UNRESOLVED',models=models,batches=batches)

def check_schedule(root,proposed):
 """Reconstruct independently; reject reordered, missing or type-confused records."""
 need(json.dumps(proposed,sort_keys=True)==json.dumps(preflight(root),sort_keys=True),'schedule mismatch')

if __name__=='__main__':
 root=Path(__file__).resolve().parent
 if sys.argv[1:]==['--bindings']:
  print(json.dumps(preflight(root),indent=2))
 else:
  need(not sys.argv[1:],'usage: verify_panel.py [--bindings]')
  print('Verified',len(preflight(root)['models']),'frozen complete model packages; execution not authorized.')
