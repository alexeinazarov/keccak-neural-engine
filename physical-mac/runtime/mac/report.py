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
    if v['label']!='Control':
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
    need(t['binding']==key and t['binary']==sha(run/'probe') and t['record']['exit']==0 and t['valid_record'] and t.get('status')=='enumerated','trace missing/failed')
    p=folder/'traced.json';need(t['workload_receipt']==sha(p),'receipt mismatch')
    calls=check_calls(run,p,key,32,True,mode)
    xml={}
    for tab in t['tables']:
        if tab['status']!='rows':continue
        f=folder/tab['file'];need(filedigest(f)==tab['sha256'],'trace table digest');xml[tab['file']]=tab['rows']
    need(xml,'no rows')
    return t,xml,calls
def coverage(nops,calls,ranges,xml,device):
    """Check normalized independent event annotations. Only traced calls are in scope."""
    need(nops>0 and calls,'empty coverage')
    expected=set(range(nops));seen=[set() for _ in calls]
    origin={}
    for e in ranges:
        if e['device'] in ('CPU','GPU') and device=='ANE':raise ArithmeticError('observed computational '+e['device'])
    for e in ranges:
        i=int(e['iteration']);need(0<=i<len(calls),'call')
        for role in ['execution','signpost']:
            need(origin.setdefault((role,e[role]),i)==i,'event claimed for two calls')
        need(e['device']==device,'unknown placement')
        lo=int(e['first_op']);hi=int(e['last_op'])
        need(0<=lo<=hi<nops and seen[i].isdisjoint(range(lo,hi+1)),'ambiguous map')
        for field in ('signpost','execution','mapping'):
            file,row=e[field].rsplit('#',1)
            need(file in xml and 1<=int(row)<=xml[file],'unverifiable event locator')
        start,end=int(e['start_ns']),int(e['end_ns'])
        need(calls[i]['start_ns']<=start<end<=calls[i]['end_ns'],'unmatched execution time')
        seen[i].update(range(lo,hi+1))
    need(all(s==expected for s in seen),'partial call or operation coverage')
def manual(run,sub,key,mode,device,nops):
    tr,xml,calls=evidence(run,sub,key,mode)
    path=run/sub
    q=read(path/'review.json')
    need(q.get('binding')==key and q.get('index')==sha(path/'index.json') and q.get('intervals')==sha(path/'intervals.csv'),'review unbound')
    need(q.get('method') and q.get('clock_alignment') and q.get('auditor_role'),'review must explain evidence')
    need(q.get('raw_trace')==tree(path/'activity.trace')[0],'raw trace changed')
    with (path/'intervals.csv').open() as f:raw=list(csv.DictReader(f))
    if device=='ANE' and q.get('independent_review') is True:
        if any(e['device'] in ('CPU','GPU') for e in raw):
            raise ArithmeticError('independently reported computational fallback in '+sub)
    need(all(q.get(k) is True for k in ('independent_review','physical_mac_confirmed','complete_computational_coverage','same_process_and_clock','no_event_loss','controls_identifiable','no_unresolved_partitions')),'review incomplete')
    coverage(nops,calls,raw,xml,device)
    need(tr.get('template_sha256'),'need an explicit combined template file')
    return tr['template_sha256']
def strict(run,control):
    v,k=binding(run)
    identity=lambda z:{k:v for k,v in z['host'].items() if k!='probe'}
    need(v['label']!='Control' and v['policy'] in ['CPU_AND_NE','ALL'],'policy')
    h=v['host']
    need(h['machine']=='arm64' and 'Virtual' not in str(h) and h['kern.hv_vmm_present']!='1' and 'MLNeuralEngineComputeDevice' in h['available'],'physical device unestablished')
    need(all(h[f] for f in ('os','build','sdk','compiler','xcode','hw.model','machdep.cpu.brand_string')),'unidentified host')
    t=manual(run,'Combined',k,'predict','ANE',v['program']['ops'])
    a,j=binding(control)
    need(a['label']=='Control' and identity(v)==identity(a) and a['policy']=='CPU_AND_NE','control binding')
    need(t==manual(control,'Combined',j,'predict','ANE',a['program']['ops']),'ANE control mismatch')
    for name in ['CPU','GPU']:
        need(t==manual(control,name+'Combined',j,name.lower(),name,1),'control template mismatch')
    # The independent interpretation is an explicit trust input, never inferred from plan eligibility.
    return dict(result='INDEPENDENT REVIEW SUPPLIED AND COVERAGE CHECKED',binding=k,control=j,scope='only the 32 annotated target calls',evidence='reviewed local traces, manual attribution required')
if __name__=='__main__':
    run=Path(sys.argv[1])
    if len(sys.argv)==2:report(run)
    elif sys.argv[2]=='strict':
        try:res=strict(run,Path(sys.argv[3]));code=0
        except ArithmeticError as e:res=dict(result='FAIL',reason=str(e));code=3
        except Exception as e:res=dict(result='NOT DEMONSTRATED',reason=str(e));code=2
        print(res)
        if run.is_dir():dump(run/'strict.json',res)
        sys.exit(code)
    elif sys.argv[2]=='adaptive':
        report(run);print('Fallback allowed. No exclusive-placement verdict.')
    else:raise SystemExit('Choose strict or adaptive')

