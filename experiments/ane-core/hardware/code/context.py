"""Use only the vetted user archive and pinned public source, both read-only."""
from pathlib import Path
import hashlib, sys, json, os

def digest(p):
    return hashlib.sha256(p if isinstance(p,bytes) else Path(p).read_bytes()).hexdigest()
def need(x,msg):
    if not x:
        raise ValueError(msg)
def dump(p,r):
    with Path(p).open('x') as out:
        json.dump(r,out,sort_keys=True,allow_nan=False,indent=2)
        out.write('\n')
def verified(a):
    need(__debug__,'do not use -O')
    sys.dont_write_bytecode=True
    for v in ('OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','OMP_NUM_THREADS'):
        os.environ[v]='1'
    a.bundle=a.bundle.resolve()
    a.src=a.src.resolve()
    a.out=a.out.resolve()
    need(not any(a.out.is_relative_to(x) for x in (a.bundle,a.src)),'output must be separate')
    manifest=a.bundle/'SHA256SUMS'
    need(digest(manifest)=='8aae4b9e57a5f1e41dbecc16479acd227be94593a5b2b1b41f19de92d6ec98d8','wrong input manifest')
    pairs=[l.split('  ',1) for l in manifest.read_text().splitlines()]
    need(len(pairs)==101 and all(not p.is_symlink() for p in a.bundle.rglob('*')),'inventory')
    need(sorted(pairs)==sorted([[digest(p),p.relative_to(a.bundle).as_posix()] for p in a.bundle.rglob('*') if p.is_file() and p!=manifest]),'input file mismatch')
    ref=a.bundle/'overlay/experiments/ane-core/next/astra'
    sys.path[0:0]=[str(ref),str(a.bundle/'source')]
    from common import source
    source(a.src)
    return digest(manifest)
