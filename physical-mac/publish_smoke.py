"""Copy byte-identical allowlisted smoke receipts for ordinary CI evidence publication.
Do not execute archive members or extract paths directly; verify every internal hash.
"""
import argparse, hashlib,json,re,zipfile
from pathlib import Path,PurePosixPath

def collect(archive,out):
    with zipfile.ZipFile(archive) as z:
        names=z.namelist();assert len(names)==len(set(names)) and 'SHA256SUMS' in names
        manifest={}
        for line in z.read('SHA256SUMS').decode().splitlines():
            h,name=line.split('  ',1);p=PurePosixPath(name)
            if not re.fullmatch('[a-f0-9]{64}',h) or p.is_absolute() or '..' in p.parts or name in manifest or p.suffix!='.json':raise ValueError('Unsafe manifest')
            if any(part.startswith('.') for part in p.parts) or len(p.parts)>3:raise ValueError('Unexpected path')
            manifest[name]=h
        assert set(names)==set(manifest)|{'SHA256SUMS'}
        data={}
        for name,h in manifest.items():
            info=z.getinfo(name); assert info.file_size < 40_000_000
            b=z.read(name);assert hashlib.sha256(b).hexdigest()==h;json.loads(b);data[name]=b
        assert sum(map(len,data.values())) < 40_000_000
        for name,b in data.items():
            p=out/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
        (out/'SHA256SUMS.txt').write_bytes(z.read('SHA256SUMS'))
    print('Copied',len(data),'exact smoke evidence files')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('archive',type=Path);p.add_argument('out',type=Path);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False);collect(a.archive,a.out)
