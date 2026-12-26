from auditlib import *
import platform,importlib.metadata as md
check()
s,f=smoke(),smoke(FAIL);a,b=[get(p['BUILD.json']) for p in (s,f)]
delta={'models':{k:dict(success=a['packages'][k],prior=b['packages'][k],same=a['packages'][k]==b['packages'][k]) for k in a['packages']}}
for i in ('00-Control-CPU_ONLY','01-W8-CPU_ONLY'):
    x,y=[get(p[i+'/binding.json']) for p in (s,f)]
    dm=x['compiled_files'];prev=y['compiled_files']
    delta[i]={k:dict(success=dm.get(k),prior=prev.get(k),same=dm.get(k)==prev.get(k)) for k in set(dm)|set(prev)}
    assert [k for k,v in delta[i].items() if not v['same']]==['coremldata.bin']
delta['os']=platform.freedesktop_os_release()['PRETTY_NAME']
delta['linux_pin_mismatches']=[k for k,v in (l.split('==') for l in (src/'study/requirements-linux.lock').read_text().splitlines() if l and not l.startswith('#')) if md.version(k)!=v]
delta['converted_refs']={k:dict(eager_paths=get(v).get('new_portable_paths',{})) for k,v in kit()[0].items() if k.endswith('32/tests.json')}
delta['replay_flags']={'all':len(list(s)),'zip_strings_in_smoke':sum(len(re.findall(rb'/(?:Users|home)/',v)) for v in s.values())}
delta['agent_checks']=dict(detached=gs('rev-parse','HEAD'),status=gs('status','--porcelain=v1','--untracked-files=all'),patch=sha(out/'hardening.patch'))
for k in ('original','candidate'):
    j=get(out/(k+'-checks.json'))
    rows=list(csv.DictReader(open(out/(k+'-fixtures.csv'))))
    delta[k]=dict(fixtures=len(rows),structural_acceptance=sum(r['import_validation']=='accepted' for r in rows),release_screen_acceptance=sum(r['release_screen']=='accepted' for r in rows))
    for sim in j['mock_profiles']:
        delta[k][sim['fixture']]=dict(rc=sim['rc'],cells=len(sim['ordered_cells']),diagnostic_invocations=sim['diagnostic_launches'])
delta['release_scan']={}
for k,v in kit()[0].items():
    if k.endswith('.pt2'):
        with zipfile.ZipFile(io.BytesIO(v)) as z:
            p=z.read('serialized_exported_program.json')
            homes=re.findall(rb'/(?:Users|home)/([^/\\\s"]+)',p)
            delta['release_scan'][k]={'count':len(homes),'all_standard_ci_runner':all(h==b'runner' for h in homes)}
put('delta.json',delta)
print(delta['os'],delta['linux_pin_mismatches'],delta['release_scan'],delta['replay_flags'])

