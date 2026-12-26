"""Read-only public study inputs. Run scripts from the parent of out/, repo/, data/, logs/."""
import sys,os,re,hashlib,stat,subprocess as sp,unicodedata,json,csv,zipfile,io,struct,tempfile,shutil,collections,statistics,random,datetime
from pathlib import Path,PurePosixPath
REV='e551ea803aaf0ca9c938b4675d857e4a3181973e'
DOC='946217acdd940f46a6f3f8a237cc46caf0481169'
PUB='280f4685ff08c9a9b7fb61dc19e16f1c728b5074'
FAIL='9ad645a4e11b6319aab828971321bb4546326bb1'
TAG='mac-kit-v0.1.0'
ZIP='2697347bc5c2b371a3c4f2364a17865a05560307f940179f7f9c09c4d065467d'
CLI='2e17cc71de0f94bf4b22d5ed6f6ad1ddb08d20b480e41db1cb0f0fb28ed001c3'
src=Path('repo'); data=Path('data');out=Path('out');work=Path('private-work')
work.mkdir(mode=0o700,exist_ok=True)
assert __debug__
def sha(b):return hashlib.sha256(b if isinstance(b,bytes) else Path(b).read_bytes()).hexdigest()
def get(v):return json.loads(v if isinstance(v,bytes) else Path(v).read_bytes())
def put(name,v):(out/name).write_text(json.dumps(v,indent=2,sort_keys=True,allow_nan=False)+'\n')
def table(name,rows):
    with (out/name).open('w',newline='') as h:
        w=csv.DictWriter(h,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
def git(*a):return sp.check_output(['git','-C','repo',*a])
def gs(*a):return git(*a).decode().strip()
def blob(h,k):return git('show',h+':'+k)
def check():
    assert gs('rev-parse','HEAD')==gs('rev-parse',TAG+'^{}')==REV
    assert gs('status','--porcelain=v1','--untracked-files=all')==''
def tree(m):return sha(''.join(f'{v}  {k}\n' for k,v in sorted(m.items())).encode())
def manifest(raw):
    m={}
    for l in raw.decode('utf-8').splitlines():
        h,k=l.split('  ',1);assert re.fullmatch('[0-9a-f]{64}',h) and k not in m;m[k]=h
    return m
def kit():
    f=data/'keccak-mac-kit.zip'
    assert sha(f)==ZIP
    with zipfile.ZipFile(f) as z:
        a=z.infolist(); names=set();types={};perms={}
        assert len(a)<=250 and sum(x.file_size for x in a)<24000000
        for x in a:
            nm=x.filename;n=nm.rstrip('/');p=PurePosixPath(n)
            assert nm==x.orig_filename and nm==n+('/' if x.is_dir() else '') and p.as_posix()==n and p.parts[0]=='keccak-mac-kit'
            assert re.fullmatch(r'[A-Za-z0-9_./-]+',n) and all(t not in ('..','.') for t in p.parts)
            assert n.casefold() not in names;names.add(n.casefold());types[n]=x.is_dir()
            mode=x.external_attr>>16
            assert x.create_system==3 and (stat.S_ISDIR(mode) if x.is_dir() else stat.S_ISREG(mode))
            assert not mode&0o7022 and x.file_size<5000000 and x.file_size<=200*max(1,x.compress_size)
            assert x.compress_type in [0,8] and x.flag_bits in (0,8)
            perms[nm[15:]]=oct(mode&0o777)
        assert all(types.get(str(q),True) for n in types for q in PurePosixPath(n).parents)
        assert z.testzip() is None
        files={x.filename[15:]:z.read(x) for x in a if not x.is_dir()}
        m=manifest(files['SHA256SUMS'])
        assert len(m)==117 and {k:sha(v) for k,v in files.items() if k!='SHA256SUMS'}==m
        return files,perms
def receipt(pub=PUB):
    run='51951344621-1' if pub==PUB else '51947340323-1'
    prefix='results/runs/'+run+'/'
    return {f[len(prefix):]:blob(pub,f) for f in gs('ls-tree','-r','--name-only',pub,'--',prefix).splitlines()}
def smoke(pub=PUB):
    prefix='results/physical-mac-kit/smoke/'
    return {k[len(prefix):]:v for k,v in receipt(pub).items() if k.startswith(prefix)}
def archive(payload,p):
    # Repackage byte-identical public files and inner manifest. Original ZIP metadata unavailable.
    with zipfile.ZipFile(p,'x',zipfile.ZIP_DEFLATED) as z:
        for k,b in sorted(payload.items()):z.writestr('SHA256SUMS' if k=='SHA256SUMS.txt' else k,b)
def source_for(n):
    if n.startswith(('study/','ci/')):return n
    if n.startswith('mac/'):return 'physical-mac/runtime/'+n
    if n in ('core_candidates.py','offline.py','export_models.py'):return 'experiments/ane-core/'+n
    if n in ('run.sh','verify_bundle.py','receipt.py','launch.py','import_result.py','README.md'):return 'physical-mac/'+n
    if n.startswith('artifacts/'):
        _,k,r=n.split('/',2)
        if k in ['W1','W8','W32','V8','V32','Control']:return 'results/independent/astra-2026-12-26-61100c6-core/'+n
        if k in ['R8','C8'] and r.startswith('model.mlpackage/'):return 'results/runs/51868244695-1/graphs/variant-'+k+'/'+r
def local_kit(tmp):
    # Stage only after the fixed release digest, names, types, sizes, CRCs and every manifest entry pass.
    # No archive extraction API. Referenced Python/shell/Swift are compared and copied from reviewed Git, only.
    files,perms=kit();d=Path(tmp)/'relocated kit';d.mkdir()
    for k,b in files.items():
        name=source_for(k)
        if name:
            assert b==(src/name).read_bytes()
            b=(src/name).read_bytes()
        else:assert not k.endswith(('.py','.sh','.swift'))
        p=d/k;p.parent.mkdir(parents=True,exist_ok=True)
        with p.open('xb') as f:f.write(b)
        p.chmod(0o600)
    return d
