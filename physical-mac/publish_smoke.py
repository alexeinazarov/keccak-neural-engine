"""Copy byte-identical allowlisted smoke receipts for ordinary CI evidence publication.
Do not execute archive members or extract paths directly; verify every internal hash.
"""
import argparse
from pathlib import Path
from receipt import read_archive

def collect(archive,out):
    data,_,manifest=read_archive(archive)
    for name,b in data.items():
        p=out/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
    (out/'SHA256SUMS.txt').write_bytes(manifest)
    print('Copied',len(data),'exact smoke evidence files')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('archive',type=Path);p.add_argument('out',type=Path);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False);collect(a.archive,a.out)
