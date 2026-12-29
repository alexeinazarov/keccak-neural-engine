"""Run one explicitly selected benchmark arm from a digest-bound local comparator build.
Clean, process-time and sampling modes are intentionally separate. No root/automatic energy collection.
"""
from pathlib import Path
import argparse, csv, hashlib, json, os, platform, subprocess as sp, sys, time

def need(ok,msg):
    if not ok:raise ValueError(msg)

def sha(p):
    p=Path(p);need(p.is_file() and not p.is_symlink(),'not a regular input')
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def tree(p):
    p=Path(p);need(p.is_dir() and not p.is_symlink(),'invalid model')
    paths={}
    for f in p.rglob('*'):
        need(not f.is_symlink(),'linked model member')
        if f.is_file():paths[f.relative_to(p).as_posix()]=sha(f)
    need(paths,'empty model');return hashlib.sha256(''.join(f'{v}  {k}\n' for k,v in sorted(paths.items())).encode()).hexdigest()

def read(p):return json.loads(Path(p).read_text())
def command(args):
    # A reviewed new revision is required even if structural checks could succeed.
    if args.backend=='coreml' and args.policy=='ne':
        raise ValueError('NE benchmarking withheld pending physical semantic qualification and independent release review')
    b=args.batch;n=args.calls;need(1<=b<=128 and 8<=n<=100000 and n%8==0,'bad batch or call count')
    corpus=args.corpus.resolve();cm=read(corpus/'corpus.json');x=corpus/f'B{b}.x.bin';y=corpus/f'B{b}.y.bin'
    need(cm['schema']=='synthetic-heldout-v1' and all(sha(p)==cm['sha256'][p.name] and p.stat().st_size==8*b*200 for p in (x,y)),'corpus identity')
    build=args.build.resolve();bm=read(build/'build.json');need(bm['schema']=='comparators/1','unknown comparator build')
    name={'scalar':'native','pair':'native','arm':'native-arm','metal':'gpu','coreml':'corebench'}[args.backend]
    exe=build/name;need(sha(exe)==bm['outputs'][name],'comparator binary changed')
    bound={'build_sha256':sha(build/'build.json'),'binary_sha256':sha(exe),'corpus_sha256':sha(corpus/'corpus.json'),'x_sha256':sha(x),'y_sha256':sha(y)}
    if args.backend=='arm':
        from check_built_native import binding as native_binding, validate_case_records
        check=getattr(args,'native_check',None)
        need(check is not None,'ARM benchmark needs an exact built-native validation receipt')
        receipt=read(check);nb=native_binding(build)
        need(receipt.get('schema')=='built-native-oracle/1' and receipt.get('scope')=='physical-candidate' and
             receipt.get('status')=='exact_available_cpu_comparators; no placement claim' and receipt.get('binding')==nb and
             receipt.get('execution_gate',{}).get('eligible') is True and receipt.get('arm',{}).get('status')=='exact',
             'ARM comparator not qualified by matching physical-candidate CPU receipt')
        rc=receipt['corpus'];need(rc.get('manifest_sha256')==bound['corpus_sha256'] and rc.get('files')==cm.get('sha256'),'ARM corpus manifest differs from checked corpus')
        cases=receipt['arm']['cases'];validate_case_records(cases,rc,corpus);matches=[v for v in cases if v.get('batch')==b and v.get('backend')=='pair' and v.get('negative') is False]
        need(len(matches)==1 and matches[0].get('status')=='exact' and matches[0].get('exact_batches')==8 and
             matches[0].get('input_sha256')==bound['x_sha256'] and matches[0].get('expected_sha256')==bound['y_sha256'],
             'ARM corpus/validation receipt mismatch')
        bound['native_check_sha256']=sha(check)
    if args.backend in ('scalar','pair','arm'):
        need(args.model is None and args.policy is None and args.layout is None,'unneeded model/policy arguments')
        argv=[exe,'latency','scalar' if args.backend=='scalar' else 'pair',b,x,y,n]
    elif args.backend=='metal':
        need(args.model is None and args.policy is None and args.layout is None,'unneeded model/policy arguments')
        src=Path(__file__).resolve().parent/'gpu/Permutation.metal';need(sha(src)==bm['sources']['gpu/Permutation.metal'],'Metal source mismatch')
        bound['source_sha256']=sha(src);argv=[exe,src,b,x,y,n]
    else:
        need(args.model is not None and args.policy and args.layout,'Core ML requires model, policy and layout')
        model=args.model.resolve();binding=read(model.parent/'binding.json');bound['compiled_sha256']=tree(model)
        need(binding['compiled_sha256']==bound['compiled_sha256'] and binding['label']==args.layout+str(b),'different compiled model')
        if args.policy=='ne':
            need((args.layout,b,binding.get('policy'))==('V',32,'CPU_AND_NE'),'wrong staged policy or layout')
            need(model.name=='model.mlmodelc' and (model.parent/'Combined/review.json').is_file(),'missing canonical target review')
            kit=Path(__file__).resolve().parents[1];sys.path.insert(0,str(kit))
            import commission as gate
            root=model.parent.parent
            need(model.parent.name==gate.TARGET and gate.ROOT==kit,'different commissioning kit or target')
            gate.verify(kit);gate.checked_build()
            stages,blocked,head=gate.prefix(root)
            need(stages==list(gate.STAGES) and blocked is None,'incomplete commissioning chain')
            bound['control_seal']=gate.controls_sealed(root)
            gate.all_reviews(root);gate.review_one(root,'v32')
            from report import strict
            strict(root/gate.TARGET,root/gate.CONTROL)  # raises on mismatch, never certifies placement
            need(gate.prefix(root)==(stages,None,head),'review changed')
            bound.update(commission_head=head,kit_manifest=sha(kit/'SHA256SUMS'))
        argv=[exe,model,args.layout,b,x,y,args.policy,n]
    return list(map(str,argv)),bound

def validate_csv(rows,backend,calls,batch):
    need(len(rows)==calls and all(int(r['iteration'])==i for i,r in enumerate(rows)),'benchmark output incomplete')
    previous=-1
    for r in rows:
        if backend in ('scalar','pair','arm'):
            need(set(r)=={'iteration','batch','ns'} and int(r['batch'])==batch and int(r['ns'])>0,'native CSV schema')
        elif backend=='metal':
            need(set(r)=={'iteration','batch','copy_in_ns','submit_wait_ns','copy_out_ns','raw_service_ns','gpu_command_ns'} and int(r['batch'])==batch,'Metal CSV schema')
            a,b,c,t=(int(r[k]) for k in ('copy_in_ns','submit_wait_ns','copy_out_ns','raw_service_ns'))
            need(min(a,b,c)>=0 and b>0 and t==a+b+c,'invalid Metal timing boundary')
            if r['gpu_command_ns']:
                import math
                v=float(r['gpu_command_ns']);need(math.isfinite(v) and v>0,'invalid GPU timing')
        else:
            fields=('relative_start_ns','encode_ns','provider_ns','predict_ns','read_decode_ns','verify_ns')
            need(set(r)=={'iteration',*fields} and all(int(r[k])>=0 for k in fields) and int(r['predict_ns'])>0,'Core ML CSV schema')
            start=int(r['relative_start_ns']);need(start>=previous,'overlapping serial service')
            previous=start+sum(int(r[k]) for k in fields[1:])
    return True

def power_context(out,phase):
    """Private read-only power context; unknown fields remain unknown."""
    result={}
    for key,args in [('source',['/usr/bin/pmset','-g','batt']),('policy',['/usr/bin/pmset','-g']),('thermal',['/usr/bin/pmset','-g','therm'])]:
        q=out/f'{phase}-{key}.txt'
        with q.open('xb') as f:
            try:r=sp.run(args,stdout=f,stderr=sp.STDOUT,timeout=10);status=r.returncode
            except (OSError,sp.TimeoutExpired) as e:status=type(e).__name__
        result[key]={'status':status,'sha256':sha(q)}
    return result

def run(args):
    need(sys.platform=='darwin' and platform.machine()=='arm64' and os.geteuid()!=0,'non-root native Apple Silicon required')
    argv,binding=command(args)
    if args.backend=='arm':
        from arm_feature import live
        need(live()['eligible'],'ARM feature no longer positively exposed')
    if args.backend in ('scalar','pair'):
        from check_built_native import binding as native_binding, native_screen
        from arm_feature import live
        build=args.build.resolve()
        b=native_binding(build)
        need(b['portable_sha256']==binding['binary_sha256'] and b['build_sha256']==binding['build_sha256'],'different native build')
        binding['ordinary_screen']=native_screen(build,b,live())
    # Regenerate outside measured windows in a fresh interpreter to isolate the comparator oracle.
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        dest=Path(td)/'reference'
        q=sp.run([sys.executable,'-B',str(Path(__file__).with_name('corpus.py')),str(dest),'--batches',str(args.batch)],timeout=120)
        need(q.returncode==0 and all(sha(dest/f'B{args.batch}.{k}.bin')==binding[k+'_sha256'] for k in ('x','y')),'noncanonical corpus')
    out=args.out.absolute();need(not out.exists() and not out.is_symlink() and out.resolve()==out,'use a new absolute output')
    out.mkdir(mode=0o700)
    record={'schema':'comparator-execution/1','backend':args.backend,'batch':args.batch,'calls':args.calls,'mode':args.mode,'binding':binding,'argv':argv,'placement':'NOT DEMONSTRATED','status':'started'}
    def save():
        q=out/'receipt.next.json';q.write_text(json.dumps(record,indent=2,allow_nan=False)+'\n');os.replace(q,out/'receipt.json')
    record['power_before']=power_context(out,'before');save();start=time.monotonic_ns()
    cmd=(['/usr/bin/time','-l']+argv) if args.mode=='time' else argv
    with (out/'stdout.csv').open('xb') as f,(out/'stderr.txt').open('xb') as e:
        p=sp.Popen(cmd,stdout=f,stderr=e);sample=None
        try:
            if args.mode=='sample':
                # Sample the exact child launched above, never enumerate or attach to another process.
                if p.poll() is None:
                    with (out/'sample-command.txt').open('xb') as log:
                        sample=sp.run(['/usr/bin/sample',str(p.pid),'3','1','-file',str(out/'sample.txt')],stdout=log,stderr=sp.STDOUT,timeout=12)
                    record['sampling_exit']=sample.returncode
                    record['sampling_status']='recorded; inspect privately' if sample.returncode==0 and (out/'sample.txt').is_file() and p.poll() is None else 'incomplete or child ended'
                else:record['sampling_status']='child ended before sampling'
            rc=p.wait(timeout=600)
        except (OSError,sp.TimeoutExpired) as exc:
            if p.poll() is None:p.terminate()
            try:p.wait(timeout=5)
            except sp.TimeoutExpired:p.kill();p.wait()
            record.update(status='interrupted',error=type(exc).__name__);save();raise
    record.update(exit=rc,elapsed_ns=time.monotonic_ns()-start)
    record['power_after']=power_context(out,'after')
    if rc!=0:record['status']='failed';save();return 2
    with (out/'stdout.csv').open() as f:
        rows=list(csv.DictReader(f));validate_csv(rows,args.backend,args.calls,args.batch)
    need(command(args)[1]==binding,'source/model/corpus changed during benchmark')
    record['status']='exact outputs reported; placement unknown';record['files']={p.name:sha(p) for p in out.iterdir() if p.is_file() and p.name!='receipt.json'};save();return 0

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--corpus',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--backend',choices=['scalar','pair','arm','coreml','metal'],required=True);p.add_argument('--batch',type=int,required=True);p.add_argument('--calls',type=int,default=4096);p.add_argument('--mode',choices=['clean','time','sample'],default='clean');p.add_argument('--native-check',type=Path);p.add_argument('--model',type=Path);p.add_argument('--layout',choices=['W','V']);p.add_argument('--policy',choices=['cpu','ne','gpu']);a=p.parse_args();return run(a)
if __name__=='__main__':
    os.umask(0o077)
    try:sys.exit(main())
    except (ValueError,KeyError,OSError,sp.TimeoutExpired) as e:print('Benchmark blocked:',type(e).__name__,str(e),file=sys.stderr);sys.exit(2)
