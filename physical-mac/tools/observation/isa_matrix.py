"""Static-only source factorial. No linking, no execution of generated target code.
python3 isa_matrix.py --cc clang-19 --dump llvm-objdump-19
Use --apple for a local Apple arm64 SDK compiler (pre-authorized separate work only).
"""
import argparse,hashlib,json,re,subprocess,tempfile
from pathlib import Path
C=['bcax','eor3','rax1','xar']
def census(s):
    out={}
    for line in s.splitlines():
        if line.startswith('_') and line.endswith(':'): symbol=line[:-1]
        m=re.match(r'^\s*([0-9a-f]+):\s+(?:[a-f0-9]{2}\s+){4}([a-z0-9]+)(?:\.[0-9a-z]+)?\s',line)
        if m and m[2] in C:
            if m[1] in out: raise ValueError('duplicate PC')
            out[m[1]]=(symbol,m[2])
    return out
def cmd(argv):
    return subprocess.run(argv,capture_output=True,timeout=60,check=True).stdout.decode()
def decode(dump,p):
    return cmd([dump,'--macho','--arch=arm64','--mattr=+sha3','--disassemble',str(p)])
def main():
    q=argparse.ArgumentParser(description=__doc__)
    q.add_argument('--cc',default='clang');q.add_argument('--dump',default='llvm-objdump')
    q.add_argument('--apple',action='store_true');q.add_argument('--kernel',type=Path,default=Path(__file__).resolve().parents[2]/'comparators/native/kernel.c')
    a=q.parse_args()
    with tempfile.TemporaryDirectory() as t:
        t=Path(t);o=t/'test.o';args=[a.cc,'-O3','-std=c11','-Wall','-Wextra','-Werror','-fno-lto']
        if not a.apple:
            # One freestanding header substitution only, no target libc or SDK.
            (t/'string.h').write_text('#include <stddef.h>\n#define memcpy __builtin_memcpy\n')
            args+=['-ffreestanding','--target=arm64-apple-macos15.0','-I',str(t)]
        else:
            import platform
            if (platform.system(),platform.machine())!=('Darwin','arm64'):raise SystemExit('need native arm64 Darwin')
        print(json.dumps({'compiler':cmd([a.cc,'--version']).splitlines()[0],'decoder':cmd([a.dump,'--version']).splitlines()[0],'kernel':hashlib.sha256(a.kernel.read_bytes()).hexdigest(),'sdk':a.apple}))
        modes=['-mcpu=generic+nosha3','-mcpu=generic+sha3','-mcpu=generic+sha3','-march=armv8-a+nosha3','-march=armv8-a+sha3','-mcpu=apple-m1+nosha3','-mcpu=apple-m1']
        if a.apple:modes+=['-mcpu=native','-mcpu=native+sha3']
        for i,flag in enumerate(modes):
            cc=args+[flag]+(['-DUSE_ARM_SHA3'] if i==2 else [])
            macros=cmd(cc+['-dM','-E','-x','c','/dev/null'])
            yes='#define __ARM_FEATURE_SHA3 1' in macros.splitlines()
            ir=cmd(cc+['-S','-emit-llvm',str(a.kernel),'-o','-'])
            cpu=re.search(r'"target-cpu"="([^"]+)"',ir)
            feat=re.search(r'"target-features"="([^"]+)"',ir)
            tokens=feat[1].split(',') if feat else []
            o.unlink(missing_ok=True)
            cmd(cc+['-c',str(a.kernel),'-o',str(o)])
            text=decode(a.dump,o);pcs=census(text)
            if '(_' not in text or '_permute_batch:' not in text or re.search(r'<unknown>|\.long\s+0x',text):
                raise ValueError('missing symbol or incomplete instruction decoding')
            counts={x:sum(v==x for _,v in pcs.values()) for x in C}
            print(json.dumps({'target':flag,'intrinsic':i==2,'macro':yes,'ir_cpu':cpu[1] if cpu else None,'ir_sha3':[x for x in tokens if x[1:]=='sha3'],'ungated_code':bool(pcs and not yes),'sites':counts,'object':hashlib.sha256(o.read_bytes()).hexdigest()}))
            if (i==0 and (yes or pcs)) or (i in (1,2) and not yes) or (i==2 and not all(counts.values())):
                raise ValueError('negative or positive control failed')
if __name__=='__main__':main()
