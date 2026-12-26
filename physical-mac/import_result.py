"""Import an owner-reviewed result into a fork as an immutable directory.
No network calls, Git push, or executable extraction. Uses stdlib only.
"""
import argparse,hashlib,json,subprocess,tempfile
from pathlib import Path
from receipt import read_archive,require,hardware_provenance,DEVICE_TAG,RUN_ID,SHA,COMMIT,LABELS,POLICIES


def inspect(objects,data):
    for key in ('BUILD.json','run.json','summary.json'):require(key in objects,'Missing '+key)
    build,run,summary=[objects[k] for k in ('BUILD.json','run.json','summary.json')]
    require(isinstance(run,dict) and run.get('schema')==1,'Unsupported receipt schema')
    source=run.get('source_commit','');require(COMMIT.fullmatch(source) and build.get('source_commit')==source,'Source mismatch')
    tag=run.get('device_tag','unlabeled');require(DEVICE_TAG.fullmatch(tag),'Invalid anonymous device tag')
    # Older kit receipts did not carry random IDs. Deterministic identity for imports;
    # new physical repetitions always use the generated random ID.
    runid=run.get('run_id') or hashlib.sha256(data['run.json']+data['BUILD.json']).hexdigest()[:32]
    require(RUN_ID.fullmatch(runid),'Invalid run ID')
    require(SHA.fullmatch(build.get('binary_sha256','')),'Invalid compiled CLI identity')
    packages=build.get('packages',{});require(set(packages)==LABELS and all(SHA.fullmatch(v) for v in packages.values()),'Invalid model identity map')
    if 'hardware_provenance' in run:require(hardware_provenance(run['hardware_provenance'])==run['hardware_provenance'],'Invalid hardware provenance')
    cells=run.get('cells',[]);require(isinstance(cells,list) and len(cells)<=50,'Invalid cell list')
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
        passed=all(c.get(k)==0 for k in ('compile_and_exact_exit','prediction_exit','report_exit'))
        if passed:
            require(all(x is not None for x in (bound,host,exact,plain,report)),'Passing cell missing evidence')
            calls=plain.get('calls',[]);expected=objects.get(prefix+'/vectors/expected.json',[])
            require(len(calls)==72 and len(expected)==8,'Missing timing or test-vector receipts')
            last=0
            for j,row in enumerate(calls):
                e=expected[j%8];require(row.get('iteration')==j and row.get('vector')==j%8 and row.get('exact') is True and row.get('input')==e['input'] and row.get('actual')==e['expected'],'Call vector or correctness mismatch')
                start,end=row['start_ns'],row['end_ns'];require(last<=start<end and row.get('predict_ns')==end-start,'Invalid timing sequence');last=end
        statuses.append({'label':label,'policy':policy,'passed':passed})
    require(summary.get('cells')==statuses and summary.get('placement')=='NOT DEMONSTRATED' and run.get('placement')=='NOT DEMONSTRATED','Default receipt cannot certify exclusive ANE placement')
    roots={x.split('/')[0] for x in objects if '/' in x};require(roots<={c['directory'] for c in cells},'Unreferenced cell data')
    return source,tag,runid,statuses


def import_receipt(archive,repo):
    repo=Path(repo).resolve();data,objects,manifest=read_archive(archive);source,tag,runid,status=inspect(objects,data)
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
        with Path(archive).open('rb') as f:archive_sha256=hashlib.file_digest(f,'sha256').hexdigest()
        report={'archive_sha256':archive_sha256,'source_commit':source,'device_tag':tag,'run_id':runid,'files':len(data),'cells':status,'placement':'NOT DEMONSTRATED','verification':'Manifest, structural binding and available local source commit; not proof of hardware placement or external attestation.'}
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
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('--repo',type=Path,required=True,help='Local clone of your fork; no network upload');a=p.parse_args()
    dest=import_receipt(a.archive,a.repo);print('Verified and imported:',dest.relative_to(a.repo.resolve()));print('Review these ordinary files, then git add, commit, and push to your own fork if desired.')
if __name__=='__main__':main()
