"""Portable, synthetic inputs only. No network, hardware or CI hooks."""
from pathlib import Path
import sys, hashlib, ctypes, ctypes.util, json, os, struct, importlib.util
SHA='1d2f17575ba3ea6fb391c49b5bdc7f950f34278e'
TREE='af3aed2965c1a16084462015c2ccd9bcaaa80c83'
def need(q,msg='check failed'):
    if not q: raise ValueError(msg)
def dump(p,v):
    with Path(p).open('x') as f: json.dump(v,f,indent=2,sort_keys=True,allow_nan=False); f.write('\n')
def sha(b):return hashlib.sha256(b if isinstance(b,bytes) else Path(b).read_bytes()).hexdigest()
def obj(t,b):
    return hashlib.sha1(t.encode()+b' '+str(len(b)).encode()+b'\0'+b).digest()
def git_tree(p):
    items=[x for x in Path(p).iterdir() if x.name!='.git']
    out=bytearray()
    for x in sorted(items,key=lambda q:q.name+('/' if q.is_dir() else '')):
        need(not x.is_symlink() and (x.is_dir() or x.is_file()),'unexpected file type')
        mode='40000' if x.is_dir() else ('100755' if x.stat().st_mode & 0o111 else '100644')
        out.extend((mode+' '+x.name).encode()+b'\0'+(git_tree(x) if x.is_dir() else obj('blob',x.read_bytes())))
    return obj('tree',out)
def source(p):
    need(__debug__,'do not disable assertions')
    sys.dont_write_bytecode=True
    p=Path(p).resolve()
    need(git_tree(p).hex()==TREE,'need clean pinned source snapshot with executable modes')
    sys.path[0:0]=[str(p/'study'),str(p/'experiments/ane-core')]
    return p
def module(p,name):
    s=importlib.util.spec_from_file_location(name,p)
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def nettle():
    lib=ctypes.util.find_library('nettle')
    need(lib and sys.byteorder=='little','need little endian system and libnettle')
    dll=ctypes.CDLL(lib);fn=dll.nettle_sha3_permute
    fn.argtypes=[ctypes.POINTER(ctypes.c_uint64)];fn.restype=None
    def f(x):
        need(len(x)==200,'state length')
        a=(ctypes.c_uint64*25).from_buffer_copy(x);fn(a);return bytes(a)
    return f
def many(f,b):
    need(len(b)%200==0);return b''.join(f(b[i:i+200]) for i in range(0,len(b),200))
def inputs(b,g):
    return b''.join(hashlib.shake_256(b'AN-20261229-canonical-v2\0'+struct.pack('<II',g,j)).digest(200) for j in range(b))
def corpus(b):
    return b''.join(inputs(b,i) for i in range(8))
