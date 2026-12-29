"""Byte and decoded straight-line MIL projection provenance.
A matching projection is not a proof of semantic equivalence, Core ML runtime
placement, or bit-reproducible compilation. Raw package hashes remain authority.
"""
import hashlib
import json
from pathlib import Path
import re
import stat
import numpy as np

SCHEMA='package-evidence/1'
LABELS=('ANEControl','C32','C8','Control','R32','R8','V32','V8','W1','W32','W8')
REGENERATED={'ANEControl','C32','R32'}

def need(ok,msg):
    if not ok: raise ValueError(msg)

def sha_bytes(b):return hashlib.sha256(b).hexdigest()
def sha_file(p):
    need(p.is_file() and not p.is_symlink(),'unsafe or missing file')
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def stable(obj):return json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('ascii')
def digest(obj):return sha_bytes(stable(obj))

def files(root):
    need(root.is_dir() and not root.is_symlink(),'unsafe package root')
    result={}
    for p in sorted(root.rglob('*')):
        mode=p.lstat().st_mode
        need(not p.is_symlink() and (stat.S_ISDIR(mode) or stat.S_ISREG(mode)),'unsupported package file')
        if p.is_file():
            name=p.relative_to(root).as_posix();need('\n' not in name and '\r' not in name,'unsafe package filename')
            result[name]={'sha256':sha_file(p),'bytes':p.stat().st_size}
    need(result,'empty package')
    return result

def tree_hash(manifest):
    return sha_bytes(''.join(f'{v["sha256"]}  {k}\n' for k,v in sorted(manifest.items())).encode())

def tensor(a):
    a=np.asarray(a);dt=a.dtype
    need(dt.kind in 'biufcS' and not dt.hasobject,'unsupported constant dtype')
    # Canonical little-endian numeric bytes and original tensor shape, including scalar ().
    dtype=dt.newbyteorder('<') if dt.byteorder!='|' else dt
    data=a.astype(dtype,copy=False).tobytes(order='C')
    return {'shape':list(a.shape),'dtype':dtype.str,'sha256':sha_bytes(data),'bytes':len(data)}

def graph_projection(net):
    # Canonical names: input, ordinal nonconstant operation outputs, content-addressed constants.
    # Preserve argument roles, list order, shapes, dtype and tensor values; normalize names only.
    # This depends on the Saved parser, not a general protobuf/mathematical equivalence checker.
    constants={k:tensor(v) for k,v in net.const.items()}
    need(net.input not in constants,'input/constant collision')
    refs={net.input:['input']};refs.update({name:['constant',digest(t)] for name,t in constants.items()})
    rows=[]
    for i,(typ,args,n,shape,dt,actual_refs) in enumerate(net.ops):
        need(n not in refs and isinstance(typ,str) and typ and isinstance(args,dict),'malformed operation')
        need(all(isinstance(v,list) and all(j in refs for j in v) for v in args.values()),'unknown dependency')
        need(sorted(actual_refs)==sorted(j for v in args.values() for j in v),'dependency census disagreement')
        row={'type':typ,'arguments':{k:[refs[j] for j in v] for k,v in sorted(args.items())},
             'shape':list(shape),'dtype':np.dtype(dt).newbyteorder('<').str}
        rows.append(row);refs[n]=['op',i]
    need(net.output in refs and refs[net.output][0]=='op','unbound output')
    # A multiset preserves multiplicity of otherwise equal constants including unused constants.
    all_constants=sorted(constants.values(),key=stable)
    projection={'input':{'shape':list(net.shape),'dtype':np.dtype(net.dtype).newbyteorder('<').str},
                'output':refs[net.output],'operations':rows,'constant_multiset':all_constants}
    return {'projection_sha256':digest(projection),'operations_sha256':digest(rows),
            'constant_multiset_sha256':digest(all_constants),'operations':len(rows),
            'constants':len(constants),'constant_bytes':sum(t['bytes'] for t in constants.values())}

def one(root, expected, parser):
    root=Path(root);pkg=root/'model.mlpackage'
    manifest=files(pkg);digest0=tree_hash(manifest)
    need(digest0==expected,'package differs from BUILD digest')
    proj=graph_projection(parser(pkg))
    # Detect accidental mutation across the parsing window.
    need(files(pkg)==manifest,'package changed during projection')
    obs={}
    for name in ('ops.json','tests.json','case-hashes.csv'):
        f=root/name
        if f.exists():obs[name]={'sha256':sha_file(f),'bytes':f.stat().st_size}
    need('ops.json' in obs and 'tests.json' in obs,'missing build evidence')
    # Rerun records are raw byte hashes; observed tests may include timestamps.
    return {'package_sha256':digest0,'files':manifest,'decoded_mil_projection':proj,'evidence_files':obs}

def build_evidence(artifacts, expected, parser, tools):
    need(tuple(sorted(expected))==LABELS,'unexpected model set')
    need(all(re.fullmatch('[a-f0-9]{64}',v) for v in expected.values()),'invalid package digest')
    data={}
    for label in LABELS:
        data[label]=one(artifacts/label,expected[label],parser)
        data[label]['origin']='regenerated' if label in REGENERATED else 'immutable historical copy'
    return {'schema':SCHEMA,'scope':'hosted or local build evidence; no placement claim',
            'projection_limit':'Decoded straight-line MIL parser projection; ignores unsupported protobuf metadata/attributes; not proof of semantic equivalence or bit-identical compiler output.',
            'tools':tools,'models':data}

def compare(a,b):
    need(a['schema']==b['schema']==SCHEMA and set(a['models'])==set(b['models'])==set(LABELS),'incompatible evidence')
    result={}
    for label in LABELS:
        x,y=a['models'][label],b['models'][label]
        left,right=x['files'],y['files'];need(tree_hash(left)==x['package_sha256'] and tree_hash(right)==y['package_sha256'],'inconsistent manifest')
        different=sorted(k for k in set(left)|set(right) if left.get(k)!=right.get(k))
        result[label]={'changed_files':different,'byte_identical':not different,
                       'decoded_projection_identical':x['decoded_mil_projection']==y['decoded_mil_projection'],
                       'case_hashes_identical':x['evidence_files'].get('case-hashes.csv')==y['evidence_files'].get('case-hashes.csv') if 'case-hashes.csv' in x['evidence_files'] and 'case-hashes.csv' in y['evidence_files'] else None}
    return result

if __name__=='__main__':
    import sys
    if len(sys.argv)!=3:raise SystemExit('usage: package_evidence.py LEFT.json RIGHT.json')
    print(json.dumps(compare(*(json.loads(Path(p).read_text()) for p in sys.argv[1:])),indent=2,sort_keys=True))
