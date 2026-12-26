"""Isolated local source tests. No launch, hardware or network. Never write fixtures into user's repository."""
from auditlib import *
from unittest.mock import patch
import warnings,uuid,contextlib
warnings.simplefilter('ignore',UserWarning)
flags=sys.argv[1:]; patched='--patched' in flags
source=(work/'patched' if patched else src).resolve()
prefix='candidate' if patched else 'original'
if '--screen' in flags:import screen
sys.path[:0]=[str(source/i) for i in ('physical-mac','physical-mac/runtime/mac','study','ci','experiments/ane-core')]
import receipt,import_result,launch,report,verify_bundle,record,build_bundle
def enc(x):return json.dumps(x,indent=2).encode()+b'\n'
def altered(kind):
    raw=smoke_cache.copy();raw.pop('SHA256SUMS.txt')
    obj={k:get(v) for k,v in raw.items()}
    w='01-W8-CPU_ONLY/'
    b=obj['BUILD.json'];r=obj['run.json'];s=obj['summary.json'];ex=obj[w+'exact.json'];p=obj[w+'untraced.json'];v=obj[w+'vectors/expected.json'];rep=obj[w+'report.json'];bind=obj[w+'binding.json']
    wrong='0'*64
    if kind=='empty':
        r['cells']=[];s['cells']=[];obj={k:v for k,v in obj.items() if '/' not in k}
    if kind=='missing-id':r.pop('run_id');r.pop('device_tag')
    if kind=='missing-control':obj.pop('00-Control-CPU_ONLY/gpu-plain.json')
    if kind=='bad-control':obj['00-Control-CPU_ONLY/cpu-plain.json']['calls'][0]['exact']=False
    if kind=='missing-vector':v.pop()
    if kind=='bad-duration':p['calls'][0]['predict_ns']+=1
    if kind=='false-exact':p['calls'][0]['exact']=False
    if kind=='wrong-output':p['calls'][0]['actual']=wrong
    if kind=='replaced-pair':
        v[0]['expected']=wrong
        for row in p['calls'][::8]:row['actual']=wrong
    if kind=='bad-shape':v[0]['shape']=[1]
    if kind=='missing-events':ex.pop('events')
    if kind=='wrong-events':ex['events'][0]['y']=wrong
    if kind=='bad-dtype':ex['events'][0]['bridge_output_dtype']='int32'
    if kind=='bad-summary':rep['plain']['median_prediction_ns']=1
    if kind=='bad-placement':rep['placement']='ANE'
    if kind=='fake-plan':obj[w+'plan.json']=[]
    if kind=='no-reversal':ex['reversal_nontrivial']=False
    if kind=='bad-binding':ex['binding']=wrong
    if kind=='bad-package':b['packages']['W8']=wrong
    if kind=='rebound-package':b['packages']['W8']=rep['package_sha256']=bind['package_sha256']=wrong
    if kind=='rebound-program':bind['program']['ops']=1
    if kind=='bad-compiled-list':bind['compiled_files']={}
    if kind=='rebound-cli':
        b['binary_sha256']=wrong
        for label in ('00-Control-CPU_ONLY/',w):
            for file in ('host','binding','report'):
                h=obj[label+file+'.json']
                (h if file=='host' else h['host'])['probe']=wrong
    if kind=='foreign-source':b['source_commit']=r['source_commit']=DOC
    if kind=='boolean-exit':r['cells'][1]['report_exit']=False
    if kind=='username':s['username']='TEST'
    if kind=='home':s['memo']='/Users/TEST/fixture'
    if kind=='mail':s['memo']='example@example.invalid'
    if kind=='extra-field':s['lab_note']='TEST-NODE.invalid'
    if kind=='address':s['note']='192.0.2.1'
    if kind=='opaque':s['sample_token']='TEST-SENTINEL'
    if kind=='future':r['hardware_provenance'].update(source='participant-reported',mac_assembly_month='2099-12',mac_assembly_country='XX')
    if kind=='process-text':r['hardware_provenance'].update(source='public-documentation',chip_process_designation='TEST-NODE')
    if kind=='not-finite':rep['plain']['load_ns']=float('nan')
    if kind=='orphan':obj[w+'failure.json']={'exception':'Unknown'}
    if kind=='zero-cells-error':r['error']='OSError'
    if kind=='invalid-label':r['cells'][1]['label']='R1'
    if kind=='no-report':obj.pop(w+'report.json')
    if kind in ('rebound-cli','rebound-package','bad-compiled-list','rebound-program'):
        for cell in r['cells']:
            lab=cell['directory']+'/'
            for key,ob in obj.items():
                if key.startswith(lab) and isinstance(ob,dict) and 'binding' in ob:
                    ob['binding']=sha(enc(obj[lab+'binding.json']))
    raw={k:(v if k=='BUILD.json' and obj[k]==get(v) else enc(obj[k])) for k,v in raw.items() if k in obj}|{k:enc(v) for k,v in obj.items() if k not in raw}
    # Preserve the actual binding bytes when no rebinding is intended.
    for k,data in smoke_cache.items():
        if k in raw and k.endswith('/binding.json') and obj[k]==get(data) and kind not in ('rebound-cli','rebound-package','bad-compiled-list','rebound-program'):raw[k]=data
    if kind=='duplicate-key':raw['summary.json']=b'{"placement":"ignored",'+raw['summary.json'][1:]
    if kind=='escape':raw['../probe.json']=b'{}'
    if kind=='absolute':raw['/probe.json']=b'{}'
    if kind=='raw-xml':raw[w+'trace.xml']=b'{}'
    return raw
smoke_cache=smoke()
def wrapper(kind,p):
    raw=altered(kind)
    lines=''.join(f'{sha(v)}  {k}\n' for k,v in sorted(raw.items()))
    if kind=='duplicate-manifest':lines+=lines.splitlines()[0]+'\n'
    if kind=='corrupt':raw['run.json']+=b' '
    if kind=='manifest-missing':raw.pop('BUILD.json')
    with zipfile.ZipFile(p,'x',zipfile.ZIP_DEFLATED) as z:
        for name,value in raw.items():
            i=zipfile.ZipInfo(name);i.create_system=3
            i.external_attr=(({'link':stat.S_IFLNK,'fifo':stat.S_IFIFO,'device':stat.S_IFCHR}.get(kind,stat.S_IFREG) if name=='summary.json' else stat.S_IFREG)|0o600)<<16
            z.writestr(i,value)
        if kind=='duplicate-entry':z.writestr('BUILD.json',raw['BUILD.json'])
        z.writestr('SHA256SUMS',lines)
def result(f):
    try:f()
    except Exception as e:return 'rejected:'+type(e).__name__
    return 'accepted'
def main(tmp):
    check();d=local_kit(tmp).resolve()
    # all staged paths deliberately non-executable
    fork=tmp/'clone'
    sp.run(['git','-c','advice.detachedHead=false','clone','-q','--local',str(src),str(fork)],check=True)
    obj={'missing_exec_permission':result(lambda:verify_bundle.verify(d))}
    (d/'bin/probe').chmod(0o600) # never invoke or enable
    orig=tmp/'genuine.zip';archive(smoke_cache,orig)
    path=import_result.import_receipt(orig,fork)
    assert all((path/k).read_bytes()==v for k,v in smoke_cache.items())
    obj['real_payload_bytes_identical']=True
    obj['duplicate_import']=result(lambda:import_result.import_receipt(orig,fork))
    assert obj['duplicate_import']!='accepted'
    for k in ('repeat','other-installation','symlink-parent'):
        q=smoke_cache.copy();r=get(q['run.json']);r['run_id']=uuid.uuid4().hex
        if k!='repeat':r['device_tag']='mac-'+uuid.uuid4().hex[:12]
        q['run.json']=enc(r)
        if k=='symlink-parent':(path.parent.parent/r['device_tag']).symlink_to(tmp,target_is_directory=True)
        q['SHA256SUMS.txt']=''.join(f'{sha(v)}  {n}\n' for n,v in sorted(q.items()) if n!='SHA256SUMS.txt').encode()
        z=tmp/(k+'.zip');archive(q,z)
        obj[k]=result(lambda:import_result.import_receipt(z,fork))
    assert obj['repeat']==obj['other-installation']=='accepted' and obj['symlink-parent']!='accepted'
    cases='empty missing-id missing-control bad-control missing-vector bad-duration false-exact wrong-output replaced-pair bad-shape missing-events wrong-events bad-dtype bad-summary bad-placement fake-plan no-reversal bad-binding bad-package rebound-package rebound-cli rebound-program bad-compiled-list foreign-source boolean-exit username home mail extra-field address opaque future process-text not-finite orphan zero-cells-error invalid-label no-report duplicate-key escape absolute raw-xml link fifo device duplicate-entry duplicate-manifest corrupt manifest-missing'.split()
    tests=[]
    def inspect(z):
        d,o,_=receipt.read_archive(z);import_result.inspect(o,d)
    for k in cases:
        z=tmp/(k+'.zip');wrapper(k,z)
        item=dict(test=k,import_validation=result(lambda:inspect(z)))
        if 'screen' in globals():item['release_screen']=result(lambda:screen.validate(z))
        tests.append(item)
    table(prefix+'-fixtures.csv',tests)
    if 'screen' in globals():
        assert screen.validate(orig)==2
        assert all(t['release_screen']!='accepted' for t in tests)
    obj['accepted_inert_fixtures']=[r['test'] for r in tests if r['import_validation']=='accepted']
    obj['fixture_count']=len(tests)
    arc=tmp/'under.zip'
    with zipfile.ZipFile(arc,'w') as z:z.writestr('run.json',b'{}');z.writestr('SHA256SUMS',sha(b'{}')+'  run.json\n')
    obj['small_size_budget']=result(lambda:receipt.read_archive(arc,max_total=4))
    a=tmp/'incomplete';a.mkdir();(a/'ok').write_bytes(b'{}')
    obj['absent_manifested_source']=result(lambda:build_bundle.checked_copy(a,tmp/'copied',{'incomplete/ok':sha(b'{}'),'incomplete/missing':sha(b'{}')},tmp))
    link=tmp/'source-link';link.mkdir();(link/'ok').symlink_to(a/'ok')
    obj['symlink_source']=result(lambda:build_bundle.checked_copy(link,tmp/'copy-link',{'source-link/ok':sha(b'{}')},tmp))
    pa=fork/'study/audit-fixture.zip';pa.write_bytes(b'fixture')
    obj['ignored_fixture']=sp.run(['git','-C',fork,'check-ignore','-q','study/audit-fixture.zip']).returncode==0
    shutil.copytree(fork/'study',tmp/'staged',ignore=shutil.ignore_patterns('__pycache__','*.pyc','graphs','results','logs','.venv'))
    obj['copytree_pattern_would_copy_fixture']=(tmp/'staged'/pa.name).exists()
    # A mocked launcher never invokes a process, computes a digest or asserts hardware evidence.
    trace=[]
    home=tmp/'home';home.mkdir()
    def sim(name,profile='smoke',bad='',custom=False,scope='pilot'):
        out=tmp/('sim-'+name);argv=['launch.py','--out',str(out),'--venv',str(tmp/'no-venv'),'--profile',profile,'--trace-scope',scope]
        if custom:argv.extend(['--trace-template',str(a/'ok')])
        def fake(cmd,log,env,*unused):
            if bad=='gpu' and log.name=='gpu.log':return 1
            if bad=='diag' and '-wrapper' in log.name:return 2
            return 0
        origcopy=shutil.copy2
        def copy(f,dest):
            if bad=='interrupted' and dest.parent.name.startswith('01-'):raise OSError()
            return origcopy(f,dest)
        with patch.object(launch,'ROOT',d),patch.object(launch,'invoke',side_effect=fake),patch.object(launch.shutil,'copy2',side_effect=copy),patch.object(sys,'argv',argv),patch.dict(os.environ,HOME=str(home)),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            rc=launch.main()
        r=get(out/'run.json');cs=r['cells']
        trace.append(dict(fixture=name,rc=rc,run_error=r.get('error'),ordered_cells=[c['label']+'-'+c['policy'] for c in cs],diagnostic_launches=sum(len(c.get('diagnostics',{})) for c in cs)))
        return r
    rr=[sim('mock-smoke'),sim('mock-pilot','pilot'),sim('mock-full','full',custom=True,scope='all'),sim('interrupted',bad='interrupted'),sim('bad-control',bad='gpu'),sim('trace-fail','pilot',bad='diag')]
    obj.update(mock_profiles=trace,stable_tag=len({r['device_tag'] for r in rr})==1,distinct_uuid4=len({r['run_id'] for r in rr if uuid.UUID(hex=r['run_id']).version==4})==len(rr))
    calls=[dict(start_ns=10*i,end_ns=10*i+9) for i in range(32)]
    anns=[dict(iteration=i,device='ANE',signpost=f's.xml#{i+1}',execution=f'e.xml#{i+1}',mapping='m.xml#1',first_op=0,last_op=479,start_ns=i*10+1,end_ns=i*10+2) for i in range(32)]
    def cov(items):report.coverage(480,calls,items,{'s.xml':32,'e.xml':32,'m.xml':1},'ANE')
    obj.update(abstract_coverage=result(lambda:cov(anns)),one_row_three_roles=result(lambda:cov([dict(a,execution=a['signpost'],mapping=a['signpost']) for a in anns])),missing_call=result(lambda:cov(anns[:-1])),partial=result(lambda:cov([dict(a,last_op=478) for a in anns])),unlocated_cpu=result(lambda:cov([{'device':'CPU'}])),unknown_device=result(lambda:cov([dict(a,device='unknown') for a in anns])))
    # Isolate host/control identity comparison from binding and manual review. Synthetic no-op prerequisites.
    h=dict(machine='arm64',available=['MLNeuralEngineComputeDevice'],os='test',sdk='test',compiler='test',build='test',xcode='test',probe='a')
    h.update({'hw.model':'test','machdep.cpu.brand_string':'test','kern.hv_vmm_present':'0'})
    def synthetic(p):
        return dict(label='W8' if p.name=='target' else 'Control',host=h if p.name=='target' else dict(h,probe='b'),policy='CPU_AND_NE',program=dict(ops=1)), 'test'
    with patch.object(report,'binding',side_effect=synthetic),patch.object(report,'manual',return_value='mock'):
        obj['different_control_cli_and_session_mock']=result(lambda:report.strict(tmp/'group'/'target',tmp/'other'/'control'))
    xml=tmp/'file.xml'
    for what,body in [('empty','<t/>'),('rows','<t><row><id/></row></t>'),('broken','<t>')]:
        xml.write_text(body);obj['xml_'+what]=result(lambda:record.summarize(xml)) if what=='broken' else record.summarize(xml)
    obj['xml_oversize']=record.summarize(xml,limit=1)
    put(prefix+'-checks.json',obj);print(prefix,len(tests),obj['accepted_inert_fixtures'],[(i['fixture'],i['rc'],i['diagnostic_launches']) for i in trace])
if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir=work) as t:main(Path(t).resolve())

