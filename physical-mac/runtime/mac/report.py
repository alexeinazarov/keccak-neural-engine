"""Conservative evidence gate. A human auditor must inspect raw local instruments data.
No policy, plan, timer or schema count can turn this gate green by itself."""
from pathlib import Path
import sys,json,statistics,csv,tempfile
from device import read,dump,sha,tree
from record import filedigest
def need(test,reason):
    if not test:raise ValueError(reason)
def binding(run):
    p=run/'binding.json';v=read(p);key=sha(p)
    d=Path(__file__).resolve().parents[1]/'artifacts'/v['label']
    need(tree(d/'model.mlpackage')[0]==v['package_sha256']==read(d/'tests.json')['package_sha256'],'package')
    need(read(d/'build.json')['stats']==v['program'] and sha(d/'ops.json')==v['ops_sha256'],'program')
    need(tree(run/'model.mlmodelc')[0]==v['compiled_sha256'],'compiled')
    need(read(run/'host.json')==v['host'],'environment')
    from device import vectors
    need(v['host']['probe']==sha(run/'probe'),'probe program')
    with tempfile.TemporaryDirectory() as tmp:
        vectors(v['label'],Path(tmp))
        need(tree(Path(tmp)/'vectors')==tree(run/'vectors'),'vector set')
    x=read(run/'exact.json');need(x['binding']==key,'rebound execution')
    if v['label'] not in ('Control','ANEControl'):
        b=int(v['label'][1:]);test_receipt=read(d/'tests.json'); reference_path='scalar_reference' if test_receipt.get('reference_only') else 'eager';expected=test_receipt['receipts'][reference_path]
        need((x['raw'],x['mutations'],x['domains'])==(128,b,expected['domains']),'incomplete validation')
        with (d/'case-hashes.csv').open() as f:
            expected_pairs=[(r['tensor_in'],r['tensor_out']) for r in csv.DictReader(f) if r['path']==reference_path]
        need(expected_pairs==[(r['x'],r['y']) for r in x['events']],'per-call corpus hash mismatch')
    return v,key
def check_calls(run,path,key,n,traced,mode):
    a=read(path);r=a['calls']
    need(a['mode']==mode and a['binding']==key and a['traced'] is traced and len(r)==n,'call identity')
    expected=read(run/'vectors/expected.json')
    prev=0
    for i,c in enumerate(r):
        need(c['iteration']==i and c['exact'] is True and prev<=c['start_ns']<c['end_ns'],'incomplete or misordered receipt')
        if mode in ('cpu','gpu'):need(c.get('route')==mode,'wrong control route')
        if mode=='predict':
            e=expected[i%8]
            need(c['vector']==i%8 and c['input']==e['input'] and c['actual']==e['expected'],'wrong vector')
            need(c['predict_ns']==c['end_ns']-c['start_ns'],'duration')
        prev=c['end_ns']
    return r
def report(run):
    v,key=binding(run)
    a=check_calls(run,run/'untraced.json',key,72,False,'predict')
    scope={'binding':key,'policy':v['policy'],'label':v['label'],'compiled_sha256':v['compiled_sha256'],'package_sha256':v['package_sha256'],'host':v['host'],'plain':{'load_ns':a[0]['load_ns'],'first_ns':a[0]['predict_ns'],'warmup_including_first':8,'median_prediction_ns':statistics.median(c['predict_ns'] for c in a[8:]),'verified':len(a)},'placement':'NOT DEMONSTRATED','plain_scope':'Untraced Swift predict calls. Independent of any traced verdict. Permutations only unless control.'}
    dump(run/'report.json',scope)
    print(scope['label'],scope['plain'],scope['placement'])
def evidence(run,sub,key,mode):
    folder=run/sub;t=read(folder/'index.json')
    need(t.get('mode')==mode and t.get('requested')==32,'recorder identity')
    need(t['binding']==key and t['binary']==sha(run/'probe') and t['record']['exit']==0 and t['valid_record'] and t.get('status')=='enumerated','trace missing/failed')
    p=folder/'traced.json';need(t['workload_receipt']==sha(p),'receipt mismatch')
    calls=check_calls(run,p,key,32,True,mode)
    xml={}
    for tab in t['tables']:
        if tab['status']!='rows':continue
        f=folder/tab['file'];need(filedigest(f)==tab['sha256'],'trace table digest');xml[tab['file']]=tab['rows']
    need(xml,'no rows')
    return t,xml,calls
class ObservedTargetFallback(Exception):pass

def coverage(nops,calls,ranges,xml,device,*,target=False):
    """Check normalized independent event annotations. Only traced calls are in scope."""
    need(nops>0 and calls,'empty coverage')
    expected=set(range(nops));seen=[set() for _ in calls]
    origin={}
    for e in ranges:
        i=int(e['iteration']);need(0<=i<len(calls),'call')
        for role in ['execution','signpost']:
            need(origin.setdefault((role,e[role]),i)==i,'event claimed for two calls')
        mixed=e['device'] in ('CPU','GPU') and device=='ANE'
        lo=int(e['first_op']);hi=int(e['last_op'])
        need(0<=lo<=hi<nops and seen[i].isdisjoint(range(lo,hi+1)),'ambiguous map')
        roles=set()
        for field in ('signpost','execution','mapping'):
            file,row=e[field].rsplit('#',1)
            need(file in xml and str(int(row))==row and 1<=int(row)<=xml[file],'unverifiable event locator')
            roles.add(e[field])
        need(len(roles)==3,'distinct evidence locators required by this protocol')
        start,end=int(e['start_ns']),int(e['end_ns'])
        need(calls[i]['start_ns']<=start<end<=calls[i]['end_ns'],'unmatched execution time')
        if mixed and target:raise ObservedTargetFallback('reviewed target computation on '+e['device'])
        need(e['device']==device,'unknown or mismatched placement')
        seen[i].update(range(lo,hi+1))
    need(all(s==expected for s in seen),'partial call or operation coverage')
def manual(run,sub,key,mode,device,nops,*,target=False,decoder=None):
    tr,xml,calls=evidence(run,sub,key,mode)
    path=run/sub
    # A separately qualified decoder may disprove exclusivity before any
    # complete-map checks. No decoder is enabled by the CLI. Never accept one
    # from a file, environment variable, annotation, or review flag.
    if target and decoder is not None:
        from request_evidence import target_observations
        need(mode=='predict' and device=='ANE','unexpected observation scope')
        ident=read(run/'binding.json')
        need(sha(run/'binding.json')==key and ident['program']['ops']==nops,'observation binding')
        capture=read(path/'traced.json')['capture']
        index_digest=sha(path/'index.json')
        trace_digest=tree(path/'activity.trace')[0]
        observation=decoder(path/'activity.trace',path/'index.json')
        need(sha(path/'index.json')==index_digest and tree(path/'activity.trace')[0]==trace_digest
             and sha(path/'traced.json')==tr['workload_receipt'] and sha(run/'binding.json')==key,
             'observation changed during decode')
        from witness_v2 import xml_bind
        bad=target_observations(observation,capture=capture,program=ident['compiled_sha256'],
            ops=ident['ops_sha256'],nops=nops,count=len(calls),
            index_digest=index_digest,trace_digest=trace_digest,files=xml_bind(path,tr))
        if bad:
            i,device_name,_=bad[0]
            raise ObservedTargetFallback(f'independently decoded target computation on {device_name} at call {i}')
    q=read(path/'review.json')
    need(q.get('binding')==key and q.get('index')==sha(path/'index.json') and q.get('intervals')==sha(path/'intervals.csv'),'review unbound')
    need(q.get('method') and q.get('clock_alignment') and q.get('auditor_role'),'review must explain evidence')
    need(q.get('raw_trace')==tree(path/'activity.trace')[0],'raw trace changed')
    with (path/'intervals.csv').open() as f:raw=list(csv.DictReader(f))
    need(all(q.get(k) is True for k in ('independent_review','physical_mac_confirmed','same_process_and_clock','controls_identifiable')),'review incomplete')
    need(tr.get('template_sha256'),'need an explicit combined template file')
    from witness_v2 import check
    # Structural validation only. Untrusted annotations must never auto-certify placement.
    check(path,tr,calls,q,nops,device,target,raw)
    coverage(nops,calls,raw,xml,device,target=target)
    need(all(q.get(k) is True for k in ('complete_computational_coverage','no_event_loss','no_unresolved_partitions')),'review incomplete')
    return tr['template_sha256']
def strict(run,control,*,decoder=None):
    v,k=binding(run)
    need(v['label'] in ('W8','V32') and v['policy'] in ['CPU_AND_NE','ALL'],'policy')
    h=v['host']
    need(h['machine']=='arm64' and 'Virtual' not in str(h) and h['kern.hv_vmm_present']=='0' and 'MLNeuralEngineComputeDevice' in h['available'],'physical device unestablished')
    need(all(h[f] for f in ('os','build','sdk','compiler','xcode','hw.model','machdep.cpu.brand_string')),'unidentified host')
    need(run.resolve().parent==control.resolve().parent,'different sessions')
    from commission_state import CONTROL,TARGET,session as commissioning_session,controls_sealed
    root=run.parent.resolve();session=commissioning_session(root);controls_sealed(root)
    need(run.name==TARGET and control.name==CONTROL,'wrong staged cell')
    build=read(root/'BUILD.json')
    need(session['source_commit']==build['source_commit'] and session['run_id'],'source or session')
    need(build==read(Path(__file__).resolve().parents[1]/'BUILD.json'),'wrong review kit')
    def in_session(folder,b):
        need(b['host']['probe']==build['binary_sha256'] and b['package_sha256']==build['packages'][b['label']],'session build')
        need(any(z['directory']==folder.name and z['label']==b['label'] and z['policy']==b['policy'] for z in session['plan']),'session cell')
    in_session(run,v)
    a,j=binding(control)
    in_session(control,a)
    need(a['label']=='ANEControl' and v['host']==a['host'] and a['policy']=='CPU_AND_NE','control binding')
    t=manual(control,'Combined',j,'predict','ANE',a['program']['ops'])
    for name in ['CPU','GPU']:
        need(t==manual(control,name+'Combined',j,name.lower(),name,1),'control template mismatch')
    # Failed or unestablished calibration cannot be mistaken for target fallback.
    need(read(run/'Combined'/'index.json').get('template_sha256')==t,'target template mismatch')
    need(t==manual(run,'Combined',k,'predict','ANE',v['program']['ops'],target=True,decoder=decoder),'target template mismatch')
    # Structural evidence validation does not interpret event payload semantics, clocks
    # or compiled partitions. Never automatically certify a physical placement pass.
    return dict(result='NOT DEMONSTRATED',review_status='INDEPENDENT REVIEW SUPPLIED AND STRUCTURAL COVERAGE CHECKED',binding=k,control=j,scope='only the 32 annotated target calls',evidence='semantic attribution and corroborated independent physical review required')
if __name__=='__main__':
    run=Path(sys.argv[1])
    if len(sys.argv)==2:report(run)
    elif sys.argv[2]=='strict':
        try:res=strict(run,Path(sys.argv[3]));code=2
        except ObservedTargetFallback as e:res=dict(result='FAIL',reason=str(e));code=3
        except Exception as e:res=dict(result='NOT DEMONSTRATED',reason=str(e));code=2
        print(res)
        if run.is_dir():dump(run/'strict.json',res)
        sys.exit(code)
    elif sys.argv[2]=='adaptive':
        report(run);print('Fallback allowed. No exclusive-placement verdict.')
    else:raise SystemExit('Choose strict or adaptive')

