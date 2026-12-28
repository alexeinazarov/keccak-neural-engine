"""Import an owner-reviewed result into a fork as an immutable directory.
No network calls, Git push, or executable extraction. Uses stdlib only.
"""
import argparse,csv,hashlib,io,json,statistics,subprocess,tempfile
from pathlib import Path
from receipt import read_archive,require,hardware_provenance,DEVICE_TAG,RUN_ID,SHA,COMMIT,LABELS,POLICIES
from protocol import cohort,DEVICES,GPU


# Fingerprints of the deterministic v1 vector corpus. Reproduce from device.vectors
# using SHA256(json.dumps(specs,sort_keys=True,separators=(',',':')).encode()).
# Vector changes need an independent recheck and versioned anchors.
VECTOR_SHA256 = {
    "C32": "ee786a0c8ceff1b2374a41afd2a882000a4ecbb1b0f6ee4635cfb7ccaa6af369",
    "C8": "2a9b105af3f490ee8c2ac018534ac1533fc9119ab08527d4d2422bab373cdea5",
    "Control": "88b824acd997dbd73a84006af37e535efe50d085704941af10295807e1f634df",
    "R32": "ee786a0c8ceff1b2374a41afd2a882000a4ecbb1b0f6ee4635cfb7ccaa6af369",
    "R8": "2a9b105af3f490ee8c2ac018534ac1533fc9119ab08527d4d2422bab373cdea5",
    "V32": "261b4a1c1c194bc5a09960c8292e0d1d1cb93a12d0409d0fd444e66d614ba8ca",
    "V8": "306041c32616f64bacf29c2907bc8750f3d212dfe2eb1cea68a4c3d540e03de2",
    "W1": "099eb97cc71fa1128936fc4213f2d1797dd905725b5a1cc948b36fddadcdbea1",
    "W32": "8609499a77e5e66344cc23f014d7f44c2620c19355b780e39749f7d9a568a840",
    "W8": "a0d8e96ebdaafbde02b1e492b92de6a832ba91557cc61782cd28faab1ae1e868"
}

def inspect(objects,data):
    for key in ('BUILD.json','run.json','summary.json'):require(key in objects,'Missing '+key)
    build,run,summary=[objects[k] for k in ('BUILD.json','run.json','summary.json')]
    require(isinstance(run,dict) and run.get('schema')==1,'Unsupported receipt schema')
    source=run.get('source_commit','');require(COMMIT.fullmatch(source) and build.get('source_commit')==source,'Source mismatch')
    tag=run['device_tag'];require(DEVICE_TAG.fullmatch(tag) and tag!='unlabeled','Current random installation tag required')
    runid=run['run_id']
    require(RUN_ID.fullmatch(runid),'Invalid run ID')
    require(SHA.fullmatch(build.get('binary_sha256','')),'Invalid compiled CLI identity')
    packages=build.get('packages',{});require(set(packages) in (LABELS,LABELS|{'ANEControl'}) and all(SHA.fullmatch(v) for v in packages.values()),'Invalid model identity map')
    if 'hardware_provenance' in run:require(hardware_provenance(run['hardware_provenance'])==run['hardware_provenance'],'Invalid hardware provenance')
    cells=run.get('cells',[]);require(isinstance(cells,list) and len(cells)<=50,'Invalid cell list')
    require(cells and set(summary)=={'placement','cells'},'Empty or extended summary')
    seen=set();statuses=[]
    for i,c in enumerate(cells):
        label,policy=c.get('label'),c.get('policy');require(label in LABELS and policy in POLICIES,'Unknown experiment cell')
        prefix=f'{i:02d}-{label}-{policy}';require(c.get('order')==i and c.get('directory')==prefix and (label,policy) not in seen,'Cell identity mismatch');seen.add((label,policy))
        bound=objects.get(prefix+'/binding.json');host=objects.get(prefix+'/host.json');exact=objects.get(prefix+'/exact.json');report=objects.get(prefix+'/report.json');plain=objects.get(prefix+'/untraced.json')
        key=hashlib.sha256(data[prefix+'/binding.json']).hexdigest() if bound is not None else None
        if bound is not None:
            require(bound.get('label')==label and bound.get('policy')==policy and bound.get('package_sha256')==packages[label] and SHA.fullmatch(bound.get('compiled_sha256','')),'Model binding mismatch')
            require(host==bound.get('host') and host.get('probe')==build['binary_sha256'],'Host or CLI binding mismatch')
        if exact is not None:require(key is not None and exact.get('binding')==key,'Exact result binding mismatch')
        if report is not None:require(key is not None and report.get('binding')==key and report.get('package_sha256')==packages[label] and report.get('compiled_sha256')==bound.get('compiled_sha256') and report.get('label')==label and report.get('policy')==policy and report.get('host')==host,'Report binding mismatch')
        if plain is not None:require(key is not None and plain.get('binding')==key and plain.get('mode')=='predict' and plain.get('traced') is False,'Timing binding mismatch')
        stages=('compile_and_exact_exit','prediction_exit','report_exit')
        require(all(type(c[k]) is int for k in stages if k in c),'Invalid exit type')
        passed=all(c.get(k)==0 for k in ('compile_and_exact_exit','prediction_exit','report_exit'))
        if passed:
            require(all(x is not None for x in (bound,host,exact,plain,report)),'Passing cell missing evidence')
            require(report.get('placement')=='NOT DEMONSTRATED','Unexpected claim')
            fs=bound.get('compiled_files',{})
            require(fs and all(SHA.fullmatch(v) for v in fs.values()),'Compiled inventory')
            payload=''.join(f'{v}  {k}\n' for k,v in sorted(fs.items())).encode()
            require(hashlib.sha256(payload).hexdigest()==bound['compiled_sha256'],'Compiled digest')
            if label!='Control':
                b=int(label[1:])
                require(exact.get('raw')==128 and exact.get('mutations')==b and exact.get('reversal_nontrivial') is (b>1),'Raw or batch tests')
                require(exact.get('domains')=={d:dict(messages=87,filler_messages=(-87)%b) for d in ('1','6')},'Domains')
                events=exact.get('events',[])
                require(events and all(e.get('bridge_output_dtype') in ('float16','float32','float64') and e.get('bridge_wall_ns',0)>0 for e in events),'Bridge events')
            calls=plain.get('calls',[]);expected=objects.get(prefix+'/vectors/expected.json',[])
            require(len(calls)==72 and len(expected)==8,'Missing timing or test-vector receipts')
            require(hashlib.sha256(json.dumps(expected,sort_keys=True,separators=(',',':')).encode()).hexdigest()==VECTOR_SHA256[label],'Vector fingerprint')
            require(objects.get(prefix+'/plan.json') and objects.get(prefix+'/name-hints.json'),'Missing plan or query status')
            require(not any(prefix+'/'+n in objects for n in ('failure.json','predict-failure.json')),'Conflicting result')
            require(all(e.get('index')==j and e.get('shape')==bound['program']['shape'] for j,e in enumerate(expected)),'Vector schema')
            last=0
            for j,row in enumerate(calls):
                e=expected[j%8];require(row.get('iteration')==j and row.get('vector')==j%8 and row.get('exact') is True and row.get('input')==e['input'] and row.get('actual')==e['expected'],'Call vector or correctness mismatch')
                start,end=row['start_ns'],row['end_ns'];require(last<=start<end and row.get('predict_ns')==end-start,'Invalid timing sequence');last=end
            require(all(v['load_ns']==calls[0]['load_ns']>0 for v in calls),'Model load')
            require(report['plain']==dict(first_ns=calls[0]['predict_ns'],load_ns=calls[0]['load_ns'],verified=72,warmup_including_first=8,median_prediction_ns=statistics.median(c['predict_ns'] for c in calls[8:])),'Untraced statistics')
            if label=='Control':
                for mode in ('cpu','gpu'):
                    if mode=='gpu' and c.get('gpu_status')=='NOT_EXPOSED':
                        require(run.get('profile') in ('strict','adaptive') and GPU not in run.get('capability',{}).get('devices',[]) and c.get('gpu_exit') is None,'Invalid GPU skip');continue
                    require(type(c.get(mode+'_exit')) is int,'Missing control exit')
                    if c.get(mode+'_exit')!=0:continue # preserve failed control evidence
                    a=objects[prefix+'/'+mode+'-plain.json']
                    require(a['binding']==key and a['mode']==mode and a['traced'] is False and len(a['calls'])==8,'Control record')
                    require(all(z['iteration']==j and z['exact'] is True and z['route']==mode and z['start_ns']<z['end_ns'] for j,z in enumerate(a['calls'])),'Control calls')
        statuses.append({'label':label,'policy':policy,'passed':passed})
    if all(z['passed'] for z in statuses):
        require('error' not in run,'Interrupted run, review partial data privately')
        profile=run.get('profile');cap=run.get('capability',{});devices=cap.get('devices',[])
        require(type(run.get('seed')) is int,'Invalid seed')
        if profile in ('strict','adaptive'):
            require(set(cap)=={'status','devices'} and cap['status'] in ('queried','unavailable') and type(devices) is list and len(set(devices))==len(devices) and set(devices)<=DEVICES,'Invalid capabilities')
        require([(z['label'],z['policy']) for z in statuses]==cohort(profile,run['seed'],devices),'Incomplete or reordered profile')
    require(summary.get('cells')==statuses and summary.get('placement')=='NOT DEMONSTRATED' and run.get('placement')=='NOT DEMONSTRATED','Default receipt cannot certify exclusive ANE placement')
    roots={x.split('/')[0] for x in objects if '/' in x};require(roots<={c['directory'] for c in cells},'Unreferenced cell data')
    return source,tag,runid,statuses


def compare_kit(objects,data,kit):
    # The operator must authenticate this kit independently. Never accept a kit from the receipt.
    from verify_bundle import verify
    verify(kit)
    require(data['BUILD.json']==(kit/'BUILD.json').read_bytes(),'Different build')
    for cell in objects['run.json']['cells']:
        key=cell['directory']+'/'
        if key+'binding.json' not in objects:continue
        d=kit/'artifacts'/cell['label']
        v=objects[key+'binding.json']
        require(v['program']==json.loads((d/'build.json').read_bytes())['stats'] and v['ops_sha256']==hashlib.sha256((d/'ops.json').read_bytes()).hexdigest(),'Different graph')
        if cell['label']=='Control' or key+'exact.json' not in objects:continue
        route='scalar_reference' if json.loads((d/'tests.json').read_bytes()).get('reference_only') else 'eager'
        with (d/'case-hashes.csv').open() as fp:
            expected=[(r['tensor_in'],r['tensor_out']) for r in csv.DictReader(fp) if r['path']==route]
        require(expected and expected==[(e['x'],e['y']) for e in objects[key+'exact.json']['events']],'Different corpus')

def import_receipt(archive,repo,*,trusted_kit=None):
    with Path(archive).open('rb') as fp:raw=fp.read(129*1024**2+1)
    require(len(raw)<=129*1024**2,'Archive container too large')
    repo=Path(repo).resolve();data,objects,manifest=read_archive(io.BytesIO(raw));source,tag,runid,status=inspect(objects,data)
    if trusted_kit is not None:compare_kit(objects,data,Path(trusted_kit))
    # Local object existence, not external signature or independently proven hardware provenance.
    subprocess.run(['git','-C',str(repo),'cat-file','-e',source+'^{commit}'],check=True,capture_output=True)
    destination=repo/'results/physical'/source/tag/runid
    require(not destination.exists(),'Run already imported; never overwrite')
    # Reject parent symlinks or escape from the intended repo tree.
    require(destination.resolve()==destination and destination.is_relative_to(repo),'Unsafe result destination')
    destination.parent.mkdir(parents=True,exist_ok=True)
    # Validate entire archive before creating any result files. Final directory is unique.
    with tempfile.TemporaryDirectory(prefix='.receipt-',dir=destination.parent) as tmp:
        temp=Path(tmp)/'payload';temp.mkdir()
        for name,b in data.items():
            p=temp/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
        (temp/'SHA256SUMS.txt').write_bytes(manifest)
        archive_sha256=hashlib.sha256(raw).hexdigest()
        report={'private_review_required':True,'compared_to_operator_kit':trusted_kit is not None,'archive_sha256':archive_sha256,'source_commit':source,'device_tag':tag,'run_id':runid,'files':len(data),'cells':status,'placement':'NOT DEMONSTRATED','verification':'Manifest, structural binding and available local source commit; not proof of hardware placement or external attestation.'}
        (temp/'IMPORT.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
        # Reserve the final unique path before moving any file; never replace an existing run.
        destination.mkdir(exist_ok=False)
        # POSIX rename atomically replaces only our reserved empty directory.
        try:temp.rename(destination)
        except OSError:
            destination.rmdir()
            raise
    return destination


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('--repo',type=Path,required=True,help='Local clone of your fork; no network upload');p.add_argument('--trusted-kit',required=True,type=Path,help='Independently authenticated matching kit folder');a=p.parse_args()
    from screen_result import validate
    validate(a.archive,a.trusted_kit) # complete, closed ordinary receipt only; otherwise private quarantine
    dest=import_receipt(a.archive,a.repo,trusted_kit=a.trusted_kit);print('Private staging only. Check personal data, vectors and cohort completeness manually:',dest.relative_to(a.repo.resolve()))
if __name__=='__main__':main()
