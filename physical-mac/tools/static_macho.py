"""Static local analysis of ONE approved, digest-pinned, thin arm64 executable.
No archive extraction, downloads, credentials, subprocess shell or target execution.
Use trusted, preinstalled LLVM and a private empty destination. Fail closed."""
from pathlib import Path
import hashlib,shutil,json,sys,struct,subprocess,re,os,argparse
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def need(x,msg):
    if not x:raise ValueError(msg)
def verify(p,sha):
    need(p.is_file() and not p.is_symlink() and 32<=p.stat().st_size<=512*1024**2,'unexpected input')
    need(re.fullmatch('[a-f0-9]{64}',sha) and digest(p)==sha,'digest mismatch')
    with p.open('rb') as h:
        magic,cpu,sub,filetype,n,total,flags,res=struct.unpack('<8I',h.read(32))
        need((magic,cpu,filetype)==(0xfeedfacf,0x0100000c,2) and (sub&0xffffff)==0,'need thin arm64 MH_EXECUTE')
        need(0<n<=65536 and 32+total<=p.stat().st_size,'load commands')
        for _ in range(n):
            pos=h.tell()
            cmd,size=struct.unpack('<II',h.read(8))
            need(size>=8 and size%8==0 and pos+size<=32+total,'bad load command')
            h.seek(pos+size)
        need(h.tell()==32+total,'invalid load command length')
def main():
    q=argparse.ArgumentParser()
    q.add_argument('file',type=Path);q.add_argument('expected_sha256');q.add_argument('dest',type=Path)
    q.add_argument('--objdump',default='llvm-objdump')
    a=q.parse_args();os.umask(0o077);verify(a.file,a.expected_sha256)
    tool=shutil.which(a.objdump)
    need(tool is not None,'trusted llvm-objdump unavailable')
    obj=Path(tool).resolve();src=a.file.resolve()
    need(not os.path.samefile(obj,src),'invalid tool')
    a.dest.mkdir(exist_ok=False)
    results=dict(target=a.expected_sha256,tool=digest(obj),scope='static only',status='incomplete',steps=[])
    def save():(a.dest/'index.json').write_text(json.dumps(results,indent=2)+'\n')
    save()
    for tag,opt in [('version','--version'),('help','--help'),('headers','--private-headers'),
                    ('symbols','--syms'),('imports','--indirect-symbols'),('libs','--dylibs-used'),
                    ('text','--disassemble')]:
        args=[str(obj)]+([opt] if tag in ('version','help') else ['--macho','--arch=arm64',opt,str(src)])
        out=a.dest/(tag+'.txt');err=a.dest/(tag+'.err')
        with out.open('xb') as f,err.open('xb') as g:
            rc=subprocess.run(args,stdout=f,stderr=g,timeout=90,stdin=subprocess.DEVNULL).returncode
        results['steps'].append(dict(argv=args,rc=rc,stdout=digest(out),stderr=digest(err)));save()
        need(rc==0 and out.stat().st_size and not err.stat().st_size,'unsupported option, error, empty result or warning in '+tag)
    need(re.search(rb'\b(bl|blr|ret)\b',(a.dest/'text.txt').read_bytes()),'unrecognized disassembly')
    verify(src,a.expected_sha256)
    results['status']='outputs produced; independent inspection required';save()
if __name__=='__main__':main()
