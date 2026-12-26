"""Read-only public PyPI metadata, no wheel installation/download. Python target approximated with packaging markers."""
from auditlib import *
from concurrent.futures import ThreadPoolExecutor
from packaging import tags,utils,requirements,specifiers,markers
def one(pair):
    name,v=pair;url='https://pypi.org/pypi/'+name+'/'+v+'/json';p=work/(name+'-'+v+'.json')
    cp=sp.run(['curl','-q','--proto','=https','--max-time','30','--retry','1','-sSfL',url,'-o',p],capture_output=True)
    if cp.returncode:return dict(name=name,version=v,url=url,status='unavailable',curl_exit=cp.returncode)
    data=get(p);assert utils.canonicalize_name(data['info']['name'])==utils.canonicalize_name(name)
    assert data['info']['version']==v
    opts=[]
    for f in data['urls']:
        if f['packagetype']!='bdist_wheel' or f['yanked']:continue
        n,ver,_,ts=utils.parse_wheel_filename(f['filename'])
        if n!=utils.canonicalize_name(name) or str(ver)!=v or not ts&accepted:continue
        if not specifiers.SpecifierSet(f['requires_python'] or '').contains('3.12.10'):continue
        opts.append(dict(filename=f['filename'],sha256=f['digests']['sha256'],size=f['size'],upload=f['upload_time_iso_8601']))
    req=[requirements.Requirement(r) for r in data['info']['requires_dist'] or []]
    req=[r for r in req if not r.marker or r.marker.evaluate(env)]
    missing=[str(r) for r in req if utils.canonicalize_name(r.name) not in pins or pins[utils.canonicalize_name(r.name)] not in r.specifier]
    return dict(name=name,version=v,url=url,status='metadata',curl_exit=0,candidate_files=opts,missing_or_mismatched_metadata=missing,requirements=[str(r) for r in req])
if __name__=='__main__':
    check()
    platforms=list(tags.mac_platforms(version=(15,0),arch='arm64'))
    accepted=set(tags.cpython_tags((3,12),abis=['cp312'],platforms=platforms))|set(tags.compatible_tags((3,12),'cp312',platforms))
    env=dict(os_name='posix',sys_platform='darwin',platform_system='Darwin',platform_machine='arm64',python_full_version='3.12.10',python_version='3.12',implementation_version='3.12.10',extra='')
    lock=[l.split('==') for l in (src/'study/requirements-mac.lock').read_text().splitlines() if l and not l.startswith('#')]
    pins={utils.canonicalize_name(k):v for k,v in lock}
    with ThreadPoolExecutor(max_workers=4) as ex:rows=list(ex.map(one,lock))
    put('wheel-metadata.json',dict(target='CPython 3.12.10 arm64 macOS 15.0',rows=rows))
    print(len(rows),'pins',sum(bool(r.get('candidate_files')) for r in rows),'with PyPI file candidates. Exceptions:')
    for r in rows:
        if not r.get('candidate_files') or r['missing_or_mismatched_metadata']:print(r['name'],r['status'],r.get('missing_or_mismatched_metadata'))

