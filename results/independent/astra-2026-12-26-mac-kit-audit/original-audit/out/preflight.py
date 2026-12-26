"""Read-only preflight of the ORIGINAL published kit. Does not execute kit content or change policy."""
import hashlib,stat,sys,os,platform,subprocess,zipfile,io
from pathlib import Path
EXPECTED='2697347bc5c2b371a3c4f2364a17865a05560307f940179f7f9c09c4d065467d'
CLI='2e17cc71de0f94bf4b22d5ed6f6ad1ddb08d20b480e41db1cb0f0fb28ed001c3'
def need(b,reason):
    if not b:raise ValueError(reason)
def inspect(zip_path,dir_path=None):
    with open(zip_path,'rb') as f:raw=f.read(1245800)
    need(hashlib.sha256(raw).hexdigest()==EXPECTED,'Different ZIP. Stop.')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(z.testzip() is None,'Damaged ZIP')
        data={i.filename[15:]:z.read(i) for i in z.infolist() if not i.is_dir()}
        need(hashlib.sha256(data['bin/probe']).hexdigest()==CLI,'Wrong probe')
        checks=sorted((hashlib.sha256(v).hexdigest(),k) for k,v in data.items() if k!='SHA256SUMS')
        need(len(checks)==117 and checks==sorted(tuple(x.split('  ',1)) for x in data['SHA256SUMS'].decode().splitlines()),'Bad manifest')
    if dir_path:
        d=Path(dir_path)
        need(d.is_dir() and not d.is_symlink(),'Expected unpacked folder')
        seen=set()
        for p in d.rglob('*'):
            mode=p.lstat().st_mode
            need(stat.S_ISREG(mode) or stat.S_ISDIR(mode),'Special member')
            if stat.S_ISDIR(mode):continue
            k=p.relative_to(d).as_posix()
            need(k in data and p.stat().st_size==len(data[k]) and data[k]==p.read_bytes(),'Unexpected or changed file')
            if k in ('bin/probe','run.sh'):need(mode&0o100,'Lost executable mode')
            seen.add(k)
        need(seen==set(data),'Missing file')
    print('Exact release and 117 manifest entries match.' if not dir_path else 'Unpacked files match the pinned release.')
def mac():
    need(sys.platform=='darwin' and platform.machine()=='arm64' and platform.mac_ver()[0].split('.')[0].isdigit() and int(platform.mac_ver()[0].split('.')[0])>=15,'Requires native arm64 macOS 15+')
    need(sys.version_info[:2]==(3,12) and os.geteuid()!=0,'Use native Python 3.12 as a regular user')
    for args in [['xcodebuild','-version'],['xcrun','--sdk','macosx','--show-sdk-version'],['xcrun','--find','coremlcompiler'],['xcrun','--find','swiftc'],['xcrun','--find','xctrace']]:
        cp=subprocess.run(args,capture_output=True,timeout=30)
        need(cp.returncode==0 and cp.stdout.strip(),'Missing full Xcode tool or setup incomplete')
        print('Found',' '.join(args))
    print('Tools present. Placement, permissions, packages and Gatekeeper are untested.')
if __name__=='__main__':
    try:
        if sys.argv[1:]==['--mac']:mac()
        elif len(sys.argv) in (2,3):inspect(*sys.argv[1:])
        else:raise ValueError('Provide release ZIP [folder] or --mac')
    except (ValueError,OSError,subprocess.SubprocessError) as exc:print(type(exc).__name__,str(exc) if isinstance(exc,ValueError) else 'local check failed');sys.exit(2)

