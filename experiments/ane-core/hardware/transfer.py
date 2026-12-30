"""Independent exact artifact binding for the hardware experiment, not physical placement."""
from pathlib import Path,PurePosixPath
import json, hashlib, argparse,sys
def need(v,m):
 if not v:raise ValueError(m)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
SOURCE='1d2f17575ba3ea6fb391c49b5bdc7f950f34278e'
TREE='af3aed2965c1a16084462015c2ccd9bcaaa80c83'
ARM32='P25 P32 D32 A32 D25 A25 B32 C32 F32 F25 H32 HF32 HP32 HPC32 R32 T32 TB32 H25 HA32 HA25'.split()
ARM8='P25 P32 A32 H32 HF32 HP32 T32 TB32'.split()
def expected():
 return [(f'{label}-B{b}',b) for b,arms in ((8,ARM8),(32,ARM32)) for label in arms]
def paths(root):
 need(not any(p.is_symlink() for p in root.rglob('*')),'symlink')
 return {p.relative_to(root).as_posix():sha(p) for p in root.rglob('*') if p.is_file() and p!=root/'SHA256SUMS'}
def check(root,source):
 sys.dont_write_bytecode=True
 sys.path.insert(0,str(Path(__file__).resolve().parent/'astra'))
 from common import git_tree
 need(git_tree(source).hex()==TREE,'source tree')
 sys.path.insert(0,str(source/'physical-mac/comparators'))
 from corpus import states
 from oracle import py_f
 # Recompute corpus, not just lengths or hashes from mutable self-signed metadata.
 for b in (8,32):
  raw=[x for g in range(8) for x in states(b,g)]
  need((root/'corpus'/f'B{b}.x.bin').read_bytes()==b''.join(raw),'raw corpus mismatch')
  need((root/'corpus'/f'B{b}.y.bin').read_bytes()==b''.join(py_f(x) for x in raw),'oracle corpus mismatch')
 reference=json.loads(Path(__file__).with_name('expected-models.json').read_text())
 need(set(reference)=={label for label,b in expected()},'trusted reference coverage')
 model_rows=[]
 actual={p.name for p in (root/'models').iterdir()}
 need(actual=={label for label,b in expected()},'unexpected/missing model')
 for label,b in expected():
  d=root/'models'/label;rp=d/'receipt.json';r=json.loads(rp.read_text())
  need((r['source'],r['tree'],r['label'],r['batch'],r['depth'])==(SOURCE,TREE,label,b,24),'model identity')
  need(r['saved_states']>=288 and r['mutated_states_rejected']>0 and r['oracle']=='nettle','qualification')
  f={p.relative_to(d).as_posix():sha(p) for p in d.rglob('*') if p.is_file() and p!=rp}
  need(f==r['files'],'inner inventory')
  need(all(f.get(k)==v for k,v in reference[label].items()),'reference model identity '+label)
  manifest=json.loads((d/'model.mlpackage/Manifest.json').read_text());entries=manifest['itemInfoEntries'];need(manifest['fileFormatVersion']=='1.0.0' and len(entries)==2 and manifest['rootModelIdentifier'] in entries,'model manifest schema')
  need(entries[manifest['rootModelIdentifier']]['path']=='com.apple.CoreML/model.mlmodel' and {v['path'] for v in entries.values()}=={'com.apple.CoreML/model.mlmodel','com.apple.CoreML/weights'},'model manifest path')
  need({'model.mlpackage/Data/com.apple.CoreML/model.mlmodel','model.mlpackage/Data/com.apple.CoreML/weights/weight.bin','ops.json','convolutions.json'}<=set(f),'payload')
  model_rows.append(dict(label=label,batch=b,layout='W',alphabet='signed',path=f'models/{label}/model.mlpackage',receipt_sha256=sha(rp)))
 return dict(schema='keccak-hardware-matrix-v1',placement='not evaluated',models=model_rows)
def seal(root,source):
 idx=check(root,source)
 (root/'index.json').write_text(json.dumps(idx,indent=2)+'\n')
 p=paths(root);need(not any(s.endswith('.pt2') for s in p),'no Torch pickle transfer')
 (root/'SHA256SUMS').write_text(''.join(f'{h}  {n}\n' for n,h in sorted(p.items())))
 return idx
def verify(root,source):
 rows={}
 for line in (root/'SHA256SUMS').read_text().splitlines():
  h,n=line.split('  ',1);p=PurePosixPath(n)
  need(not p.is_absolute() and '..' not in p.parts and n not in rows,'manifest path')
  rows[n]=h
 need(rows==paths(root),'outer manifest mismatch')
 need(not any(s.endswith('.pt2') for s in rows),'no pickle')
 idx=check(root,source)
 need(idx==json.loads((root/'index.json').read_text()),'index mismatch')
 return idx
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('mode',choices=('seal','verify'));p.add_argument('root',type=Path);p.add_argument('source',type=Path);a=p.parse_args()
 print(len((seal if a.mode=='seal' else verify)(a.root,a.source)['models']))
