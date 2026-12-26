from auditlib import *
from unittest.mock import patch
from challenge import result,wrapper
import import_result,device,report,verify_bundle,receipt
assert '--patched' in sys.argv
def test(temp):
    src2=work/'patched';frozen=receipt_cache()
    q=temp/'ci';q.mkdir()
    for x in ('publish_results.py','hash_artifacts.py'):shutil.copy(src/'ci'/x,q/x)
    inc=temp/'study';dst=temp/'results/runs/51951344621-1'
    def run(args,ok=True):
        r=sp.run([sys.executable,*args],cwd=temp,capture_output=True,timeout=30)
        assert (r.returncode==0)==ok,(r.returncode,r.stderr[:300]);return r.returncode
    z=temp/'genuine.zip';archive(smoke(),z)
    for k,b in frozen.items():
        if k.startswith('results/') and '/smoke/' not in k and 'artifact_sha256' not in k:
            p=inc/k;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
    staging=temp/'smoke-stage';staging.mkdir()
    for n in ('publish_smoke.py','receipt.py'):shutil.copy(src/'physical-mac'/n,staging/n)
    tmp=inc/'results/physical-mac-kit/smoke'
    rc=[run(['smoke-stage/publish_smoke.py',str(z),str(tmp)]),run(['ci/hash_artifacts.py'])]
    assert (inc/'results/artifact_sha256.json').read_bytes()==frozen['results/artifact_sha256.json']
    args=['ci/publish_results.py','--incoming','study','--destination','results/runs/51951344621-1','--gate','physical-mac-kit','--tested-commit',REV,'--run-id','51951344621','--attempt','1','--status','success']
    rc.append(run(args));assert {str(f.relative_to(dst)):f.read_bytes() for f in dst.rglob('*') if f.is_file()}==frozen
    checks={'publish_smoke_hash_and_stage_exit':rc,'published_tree_equal_files':len(frozen),'refuse_existing_stage_exit':run(args,False)}
    p=tmp/'run.json';p.write_bytes(p.read_bytes()+b' ');args[4]='results/runs/51951344621-2';args[12]='2'
    checks['refuse_corrupt_stage_exit']=run(args,False)
    assert not (dst.parent/'51951344621-2').exists()
    d=local_kit(temp);data,objs,_=receipt.read_archive(z)
    # Release probe stays non-executable. Simulate only its known ZIP permissions when verifying the copy.
    real=Path.stat
    def from_central(self,*a,**kw):
        st=real(self,*a,**kw)
        if self in [d/'bin/probe',d/'run.sh']:return os.stat_result((st.st_mode|0o100,)+tuple(st)[1:])
        return st
    with patch.object(Path,'stat',from_central):
        assert verify_bundle.verify(d)==117
        import_result.compare_kit(objs,data,d)
        checks['candidate_operator_kit_branch']={'published':True,'mode_simulation':'owner execute from validated ZIP only'}
        for k in ['rebound-program','rebound-package','rebound-cli','wrong-events','foreign-source','replaced-pair']:
            u=temp/(k+'.zip');wrapper(k,u)
            raw,o,_=receipt.read_archive(u)
            status=result(lambda:(import_result.inspect(o,raw),import_result.compare_kit(o,raw,d)))
            checks['candidate_operator_kit_branch'][k]=status
            assert status!='accepted'
    for cell in get(smoke()['run.json'])['cells']:
        loc=cell['directory'];label=cell['label']
        orig=get(d/'artifacts'/label/'ops.json')
        hits=device.crosswalk(objs[loc+'/plan.json'],orig)
        assert all(x['unique_ios_base_type_equal'] and not x['name_unique_type_equal'] for x in hits)
        checks[label+'_qualified_unique_hints']=len(hits)
    calls=[dict(start_ns=1,end_ns=100)];rows={'a.xml':3}
    event=dict(device='CPU',iteration=0,first_op=0,last_op=12,execution='a.xml#1',mapping='a.xml#2',signpost='a.xml#3',start_ns=2,end_ns=10)
    def validate(e,target):return result(lambda:report.coverage(480,calls,[e],rows,'ANE',target=target))
    tests=checks['synthetic_rows']=dict(control_was_mixed=validate(event,False),target_was_mixed=validate(event,True),no_row=validate(dict(event,execution='a.xml#9'),True),ambiguous=validate(dict(event,mapping='a.xml#1'),True),malformed_clock=validate(dict(event,start_ns=0),True))
    assert tests['target_was_mixed']=='rejected:ObservedTargetFallback'
    assert all(v=='rejected:ValueError' for k,v in tests.items() if not k.startswith('target'))
    for pre,name in [('results/runs/51868244695-1/','results/artifact_sha256.json'),('results/independent/astra-2026-12-26-61100c6-core/','publication-manifest.json')]:
        import build_bundle
        m={r['path']:r['sha256'] for r in get(src/pre/name)}
        folders=(['graphs/variant-'+n+'/model.mlpackage' for n in ['R8','C8']] if pre.startswith('results/runs') else ['artifacts/'+n for n in ['W1','W8','W32','V8','V32','Control']])
        for i,k in enumerate(folders):build_bundle.checked_copy(src/pre/k,temp/('checked-'+name[:3]+str(i)),m,src/pre)
        checks['verified_copy_'+name]=len(folders)
    put('integration.json',checks);print(checks)
if __name__=='__main__':
    from auditlib import receipt as receipt_cache
    with tempfile.TemporaryDirectory(dir=work) as t:test(Path(t).resolve())

