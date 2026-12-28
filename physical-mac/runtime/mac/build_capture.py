"""Private build audit for a new Mac kit. No network, execution or symbol upload."""
from pathlib import Path
import json,subprocess as sp,sys,os,re,hashlib,platform
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def save(p,obj):p.write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')
def uuid(text):
    m=re.findall(r'(?im)^UUID:\s+([A-F0-9-]{36})\s+\(arm64\)',text)
    if len(m)!=1:raise ValueError('need one arm64 UUID')
    return m[0].lower()
def inventory(d):
    return {f.relative_to(d).as_posix():digest(f) for f in sorted(d.rglob('*')) if f.is_file() and not f.is_symlink()}
def names_output(argv,path):
    return argv.count('-o')==1 and argv.index('-o')+1<len(argv) and argv[argv.index('-o')+1]==str(path)

def build_probe(root,out,commit):
    if (sys.platform,platform.machine())!=('darwin','arm64'):raise RuntimeError('arm64 Darwin required')
    root=Path(root).resolve();out=Path(out).resolve()
    src=out/'mac/Probe.swift';exe=out/'bin/probe';exe.parent.mkdir()
    d=out.with_name(out.name+'.private-build');d.mkdir(mode=0o700)
    log=d/'commands.jsonl'
    def run(tag,*argv):
        cmd=list(map(str,argv));f=d/(tag+'.txt')
        with f.open('xb') as h:
            r=sp.run(cmd,stdout=h,stderr=sp.STDOUT,cwd=d,timeout=300)
        with log.open('a') as h:h.write(json.dumps(dict(tag=tag,argv=cmd,rc=r.returncode,output=digest(f)))+'\n')
        if r.returncode:raise RuntimeError('unsupported option or failed build step: '+tag)
        return f
    if run('revision','git','-C',root,'rev-parse','HEAD').read_text().strip()!=commit:raise ValueError('wrong source')
    if run('clean','git','-C',root,'status','--porcelain').stat().st_size:raise ValueError('dirty source')
    paths=run('tracked','git','-C',root,'ls-files','-z','--','physical-mac','study','experiments/ane-core','ci').read_bytes().split(b'\0')
    source={}
    for s in filter(None,paths):
        p=root/os.fsdecode(s)
        if p.is_symlink() or not p.is_file():raise ValueError('source is not a regular file')
        source[os.fsdecode(s)]=digest(p)
    if source['physical-mac/runtime/mac/Probe.swift']!=digest(src):raise ValueError('source copy differs')
    save(d/'sources.json',source)
    run('developer','xcode-select','-p');run('xcode','xcodebuild','-version')
    run('os','sw_vers');run('sdk-version','xcrun','--sdk','macosx','--show-sdk-version')
    sdk=run('sdk-path','xcrun','--sdk','macosx','--show-sdk-path').read_text().strip()
    tools={}
    for t in ('swiftc','clang','ld','otool','nm','dsymutil','dwarfdump','coremlcompiler','xctrace'):
        p=Path(run('locate-'+t,'xcrun','--sdk','macosx','--find',t).read_text().strip())
        if not p.is_absolute() or not p.is_file():raise RuntimeError(t+' unavailable')
        tools[t]=dict(path=str(p),sha256=digest(p))
    save(d/'tools.json',tools)
    run('swift-version','xcrun','swiftc','--version');run('clang-version','xcrun','clang','--version')
    run('linker-version','xcrun','ld','-version_details')
    help_text=run('driver-help','xcrun','swiftc','-help-hidden').read_text()
    swift=['xcrun','--sdk','macosx','swiftc','-sdk',sdk,'-target','arm64-apple-macos15.0']
    opts=['-O','-g','-swift-version','5','-module-name','probe']
    obj=d/'Probe.o';linkmap=d/'link.map';sym=d/'probe.dSYM'
    compile_args=opts+['-emit-object',src,'-o',obj]
    link_args=[obj,'-o',exe,'-framework','CoreML','-framework','Metal','-framework','CryptoKit',
               '-Xlinker','-v','-Xlinker','-map','-Xlinker',linkmap]
    # Ask the compiler driver for all planned jobs, but execute the exact selected
    # single link job directly if it is an unambiguous Darwin clang/ld command.
    # This makes final linker evidence possible even without Swift's optional
    # -Xlinker-driver flag. A planned command is never itself labelled observed.
    import shlex
    run('compile-planned',*swift,'-driver-print-jobs',*compile_args)
    run('compile-actual',*swift,'-v',*compile_args)
    planned=run('link-planned',*swift,'-driver-print-jobs',*link_args)
    jobs=[]
    for line in planned.read_text().splitlines():
        if line.strip():
            try:jobs.append(shlex.split(line))
            except ValueError:jobs.append([])
    actual_direct_ld=None
    link_job=jobs[0] if len(jobs)==1 else []
    if link_job and Path(link_job[0]).is_absolute() and Path(link_job[0]).is_file() and names_output(link_job,exe) and not any(a.startswith('@') for a in link_job):
        driver=Path(link_job[0]).name
        if driver in ('clang','clang++'):
            run('link-actual',link_job[0],'-v',*link_job[1:])
        elif driver in ('ld','ld64','ld-prime','ld-classic'):
            run('link-actual',*link_job);actual_direct_ld=link_job
        else:run('link-actual',*swift,'-v',*link_args)
    else:
        fallback=link_args+(['-Xlinker-driver','-v'] if '-Xlinker-driver' in help_text else [])
        run('link-actual',*swift,'-v',*fallback)
    lines=[]
    for line in (d/'link-actual.txt').read_text().splitlines():
        try:args=shlex.split(line)
        except ValueError:continue
        if args and Path(args[0]).name in ('ld','ld64','ld-prime','ld-classic') and names_output(args,exe):
            lines.append(line)
    exact_ld=actual_direct_ld is not None or len(lines)==1 and not any(a.startswith('@') for a in shlex.split(lines[0]))
    actual_args=actual_direct_ld if actual_direct_ld is not None else shlex.split(lines[0]) if exact_ld else None
    # Compatibility build can continue when actual ld arguments are unresolved.
    # The physical commissioning CLI rejects that build; no planned-job substitution.
    save(d/'actual-ld.json',dict(exact=exact_ld,args=actual_args,source='direct-subprocess' if actual_direct_ld else 'verbose-driver' if exact_ld else 'unresolved'))
    hash0=digest(exe)
    run('symbols','xcrun','dsymutil',exe,'-o',sym)
    binary_uuid=uuid(run('uuid-bin','xcrun','dwarfdump','--uuid',exe).read_text())
    debug_uuid=uuid(run('uuid-debug','xcrun','dwarfdump','--uuid',sym).read_text())
    if binary_uuid!=debug_uuid:raise RuntimeError('binary/dSYM UUID mismatch')
    for tag,flag in [('disasm','-tvV'),('load','-l'),('libs','-L'),('indirect','-Iv')]:
        run(tag,'xcrun','otool','-arch','arm64',flag,exe)
    run('nm','xcrun','nm','-arch','arm64','-nm',exe)
    run('imports','xcrun','nm','-arch','arm64','-u',exe)
    # Independent compiler invocations, never equated to linked bytes.
    for opt,ext in [('sil','sil'),('ir','ll'),('assembly','s')]:
        run('reemit-'+ext,*swift,*opts,'-emit-'+opt,src,'-o',d/('regenerated.'+ext))
    for f in [linkmap,obj,exe]+[d/s for s in ['disasm.txt','nm.txt','imports.txt','regenerated.sil','regenerated.ll','regenerated.s','compile-actual.txt','link-actual.txt']]:
        if not f.is_file() or not f.stat().st_size:raise ValueError('missing build evidence '+f.name)
    if digest(exe)!=hash0 or digest(src)!=source['physical-mac/runtime/mac/Probe.swift']:raise RuntimeError('input or executable changed')
    save(d/'private-inventory.json',inventory(d))
    return dict(schema='build-observation/2.1',source_commit=commit,probe_source=digest(src),
        binary_sha256=hash0,object_sha256=digest(obj),map_sha256=digest(linkmap),
        dsym_uuid_matches=True,actual_ld_exact=exact_ld,private_inventory_sha256=digest(d/'private-inventory.json'),
        regenerated=['sil','ir','assembly'],observed_execution=False)
