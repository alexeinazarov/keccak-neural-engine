"""Actual transfer negative fixtures; no fake package or length-only oracle."""
import argparse, tempfile, shutil, json, hashlib
from pathlib import Path
from transfer import verify,paths,need,sha
def rebind(root):
 p=paths(root);(root/'SHA256SUMS').write_text(''.join(f'{h}  {n}\n' for n,h in sorted(p.items())))
def crossbind(root,d):
 rp=d/'receipt.json';r=json.loads(rp.read_text());r['files']={p.relative_to(d).as_posix():sha(p) for p in d.rglob('*') if p.is_file() and p!=rp};rp.write_text(json.dumps(r))
 idx=json.loads((root/'index.json').read_text())
 for m in idx['models']:
  if m['label']==d.name:m['receipt_sha256']=sha(rp)
 (root/'index.json').write_text(json.dumps(idx));rebind(root)
def flip(p):
 x=bytearray(p.read_bytes());x[-1]^=1;p.write_bytes(x)
def main():
 p=argparse.ArgumentParser();p.add_argument('fixture',type=Path);p.add_argument('source',type=Path);p.add_argument('out',type=Path);a=p.parse_args()
 need(len(verify(a.fixture,a.source)['models'])==28,'fixture')
 output={}
 for case in ('unbound_corruption','rebound_oracle','missing_ledger','rebound_weight','rebound_substitute','rebound_scope','rebound_manifest_extra','rebound_manifest_redirect'):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td)/'stage';shutil.copytree(a.fixture,root);d=root/'models/H25-B32';w=d/'model.mlpackage/Data/com.apple.CoreML/weights/weight.bin'
   if case=='unbound_corruption':flip(w)
   elif case=='rebound_oracle':flip(root/'corpus/B32.y.bin');rebind(root)
   elif case=='missing_ledger':(d/'ops.json').unlink();rebind(root)
   elif case=='rebound_weight':flip(w);crossbind(root,d)
   elif case=='rebound_substitute':
    other=root/'models/HA25-B32'
    shutil.rmtree(d/'model.mlpackage');shutil.copytree(other/'model.mlpackage',d/'model.mlpackage')
    for f in ('ops.json','convolutions.json'):shutil.copyfile(other/f,d/f)
    crossbind(root,d)
   elif case=='rebound_scope':
    p=root/'index.json';i=json.loads(p.read_text());i['placement']='ANE';p.write_text(json.dumps(i));rebind(root)
   elif case=='rebound_manifest_redirect':
    p=d/'model.mlpackage/Manifest.json';i=json.loads(p.read_text());i['itemInfoEntries'][i['rootModelIdentifier']]['path']='com.apple.CoreML/weights';p.write_text(json.dumps(i));crossbind(root,d)
   else:(root/'extra.pt2').write_bytes(b'not a pickle');rebind(root)
   try:verify(root,a.source)
   except ValueError as e:output[case]=str(e)
   else:raise ValueError(case+' accepted')
   print(case,output[case],flush=True)
 a.out.write_text(json.dumps(output,indent=2)+'\n')
if __name__=='__main__':main()
