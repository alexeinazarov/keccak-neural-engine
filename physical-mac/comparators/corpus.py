#!/usr/bin/env python3
"""Generate disjoint synthetic raw-state corpora, same prefix across batches."""
import argparse, hashlib, json, struct
from pathlib import Path
from oracle import py_f

def states(batch, group):
    return [hashlib.shake_256(b'keccak-commissioning-v1\x00'+struct.pack('<QQ',group,slot)).digest(200) for slot in range(batch)]

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('out',type=Path);p.add_argument('--batches',type=int,nargs='+',default=[1,3,8,32,64,128]);a=p.parse_args()
    if len(set(a.batches))!=len(a.batches) or any(b<1 or b>4096 for b in a.batches):raise ValueError('bad batch sizes')
    for msg in (b'',b'abc'):
        x=bytearray(200);x[:len(msg)]=msg;x[len(msg)]=6;x[135]|=128
        if py_f(x)[:32]!=hashlib.sha3_256(msg).digest():raise ValueError('reference fails SHA3 known answer')
    a.out.mkdir(parents=True,exist_ok=False)
    files={}
    for b in a.batches:
        x=[s for g in range(8) for s in states(b,g)]
        if len(set(x))!=len(x):raise ValueError('state collision')
        for k,data in [('x',b''.join(x)),('y',b''.join(py_f(s) for s in x))]:
            name=f'B{b}.{k}.bin';(a.out/name).write_bytes(data);files[name]=hashlib.sha256(data).hexdigest()
    (a.out/'corpus.json').write_text(json.dumps({'schema':'synthetic-heldout-v1','sha256':files},indent=2)+'\n')
if __name__=='__main__':main()
