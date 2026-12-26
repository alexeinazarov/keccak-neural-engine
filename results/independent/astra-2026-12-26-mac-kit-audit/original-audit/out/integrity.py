from auditlib import *
import platform,ssl, importlib.metadata as md
def macho(b):
    def ver(n):return '.'.join(map(str,(n>>16,(n>>8)&255,n&255)))
    h=struct.unpack_from('<8I',b)
    assert h[:4]==(0xfeedfacf,0x100000c,0,2)
    result={'sha256':sha(b),'bytes':len(b),'type':'MH_EXECUTE thin arm64','load':[]};i=32
    for _ in range(h[4]):
        cmd,size=struct.unpack_from('<II',b,i);assert 8<=size<=len(b)-i
        if cmd==50:
            _,_,plat,mini,sdk,num=struct.unpack_from('<6I',b,i)
            assert plat==1
            result.update(platform='macOS',min_os=ver(mini),sdk=ver(sdk),build_tools=[(n,ver(v)) for n,v in struct.iter_unpack('<II',b[i+24:i+size])])
        if cmd in [12,0x80000018,0x8000001c,0x8000001f]:
            n=struct.unpack_from('<I',b,i+8)[0];path=b[i+n:i+size].split(b'\0')[0].decode()
            assert path.startswith(('/usr/lib/','/System/Library/','@'))
            result['load'].append([hex(cmd),path])
        if cmd==29:
            pos,sz=struct.unpack_from('<II',b,i+8);m=b[pos:pos+sz]
            assert pos+sz==len(b) and struct.unpack_from('>5I',m)==(0xfade0cc0,1074,1,0,20)
            c=m[20:1074];magic,length,v,flags,off,ident,special,codes,limit,width,kind,_,exp=struct.unpack_from('>9I4B',c)
            assert (magic,length,special,limit,width,kind)==(0xfade0c02,len(c),0,pos,32,2)
            step=1<<exp
            assert off+codes*width==len(c) and codes==(pos+step-1)//step
            assert c[off:]==b''.join(hashlib.sha256(b[j:min(pos,j+step)]).digest() for j in range(0,pos,step))
            result.update(cd_sha256=sha(c),code_slots=codes,page_bytes=step,cover_bytes=limit,flags=hex(flags),ad_hoc=bool(flags&2),cms=False,special_slots=special)
        i+=size
    assert i==32+h[5] and result['ad_hoc'] and result['min_os']=='15.0.0'
    return result
def subset(o,keys):return {k:o[k] for k in keys.split()}
def main():
    check();assert sp.run(['git','-C','repo','symbolic-ref','-q','HEAD']).returncode==1
    assert gs('rev-parse',PUB+'^')==REV and gs('rev-parse',DOC+'^')==PUB
    t={k:dict(tree=gs('rev-parse',k+'^{tree}'),parent=gs('rev-parse',k+'^'),committed=gs('show','-s','--format=%cI',k)) for k in (REV,DOC,PUB,FAIL)}
    x=dict(time_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),platform=platform.system(),kernel=platform.release(),arch=platform.machine(),python=platform.python_version(),git=gs('--version'),openssl=ssl.OPENSSL_VERSION,commands={k:bool(shutil.which(k)) for k in ('xcrun','swiftc','codesign','xctrace','pdftotext')},tag=TAG,head=gs('rev-parse','HEAD'),status=gs('status','--porcelain'),detached=True,commits=t,docs=gs('diff','--name-only',PUB,DOC).splitlines(),bridge_diff=gs('diff','--name-only',FAIL,REV).splitlines(),http={p.stem:p.read_text().strip()[:3] for p in Path('logs').glob('*.http')})
    x['installed']={k:md.version(k) for k,v in (l.split('==') for l in (src/'study/requirements-linux.lock').read_text().splitlines() if l and not l.startswith('#'))}
    x['ct_device_source_sha256']=sha(md.distribution('coremltools').locate_file('coremltools/models/compute_device.py'))
    x['linux_lock_sha256']=sha(src/'study/requirements-linux.lock')
    x['mac_lock_sha256']=sha(src/'study/requirements-mac.lock')
    for k in [51945156576,51947340323,51951344621]:
        a=get(data/f'runs-{k}-jobs')['jobs']
        x[str(k)]=[{**subset(j,'name head_sha conclusion started_at completed_at'), 'steps':[[f['name'],f['conclusion']] for f in j.get('steps',[])]} for j in a]
    x['actions_artifacts_metadata_only']=[subset(j,'id name size_in_bytes digest created_at expires_at') for j in get(data/'runs-51951344621-artifacts')['artifacts']]
    rel=get(data/'api-release');x['release']=subset(rel,'id tag_name prerelease immutable published_at')
    x['assets']=[subset(a,'name id digest size created_at') for a in rel['assets']]
    assert rel['tag_name']==TAG
    for a in x['assets']:
        path=data/a['name']; assert a['digest']=='sha256:'+sha(path) and a['size']==path.stat().st_size
    f,p=kit();build=get(f['BUILD.json'])
    assert manifest((data/'keccak-mac-kit.zip.sha256').read_bytes())=={'keccak-mac-kit.zip':ZIP}
    assert sha(f['bin/probe'])==build['binary_sha256']==CLI and build['source_commit']==REV
    x.update(binary=macho(f['bin/probe']),release_zip=ZIP,build=build,unpacked=sum(map(len,f.values())),file_count=len(f),dir_count=len(p)-len(f),file_modes=collections.Counter(p[k] for k in f),dir_modes=collections.Counter(p[k] for k in p if k not in f))
    inv=[];paths={}
    for pre,name in [('results/runs/51868244695-1/','results/artifact_sha256.json'),('results/independent/astra-2026-12-26-61100c6-core/','publication-manifest.json')]:
        for o in get(blob(REV,pre+name)):paths[pre+o['path']]=o
    for n,b in sorted(f.items()):
        s=source_for(n);origin='built'
        if s:
            assert b==blob(REV,s)
            origin='tracked'
            if n.startswith('artifacts/'):
                assert sha(b)==paths[s]['sha256'] and len(b)==paths[s]['bytes'];origin='tracked + prior manifest'
        inv.append(dict(path=n,mode=p[n],bytes=len(b),sha256=sha(b),origin=origin,git_path=s or ''))
        if n.endswith('pt2'):
            with zipfile.ZipFile(io.BytesIO(b)) as z:
                i=z.getinfo('serialized_exported_program.json');assert i.file_size<2000000
                content=z.read(i);x[n]={'json_size':i.file_size,'absolute_home_path_tokens':len(re.findall(rb'/(Users|home)/',content)),'loaded_as_export':False}
    for l,h in build['packages'].items():
        pr='artifacts/'+l+'/';pre=pr+'model.mlpackage/';m={k[len(pre):]:sha(v) for k,v in f.items() if k.startswith(pre)}
        cfg=get(f[pr+'build.json']);tests=get(f[pr+'tests.json'])
        assert cfg['package']==m and tree(m)==h==cfg['package_sha256']==tests['package_sha256']
        assert cfg['label']==tests['label']==l
        if cfg.get('torch_export_sha256') and pr+'graph.pt2' in f:assert cfg['torch_export_sha256']==sha(f[pr+'graph.pt2'])
        mp=get(f[pre+'Manifest.json'])
        for it in mp['itemInfoEntries'].values():
            prefix=pre+'Data/'+it['path'];assert prefix in f or any(n.startswith(prefix+'/') for n in f)
    x['origins']=collections.Counter(o['origin'] for o in inv)
    x['n_pkg_files']=sum('/model.mlpackage/' in k for k in f)
    table('assets.csv',inv);put('integrity.json',x)
    print(x['origins'],x['file_modes'],x['dir_modes'],x['n_pkg_files'],x['binary']['sdk'],[(k,v['absolute_home_path_tokens']) for k,v in x.items() if k.endswith('pt2')])
if __name__=='__main__':main()
