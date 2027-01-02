"""Local-only xctrace recorder and table census. Raw traces and XML may be sensitive."""
from pathlib import Path
import sys,os,re,time,subprocess as sp,xml.etree.ElementTree as ET,collections,shutil,json
from device import sha,dump,read,tree
# Focus the expensive search on coverage of operations/intervals and positive controls.
def priority(s):
    # Priority is not evidence that a specific instrument worked.
    if any(w in s.lower() for w in ('loss','lost','drop','process-info','time-info','thread-info',
                                     'segment','partition','operation','request','mps-hw','time-profile')):return 0
    return next((i for i,k in enumerate(['signpost','coreml','core-ml','neural','ane-','metal-application-command-buffer-submissions','metal-gpu-intervals','metal-command-buffer-completed','metal-gpu-submission-to-command-buffer-id','gpu-counter','cpu-counter','time-profile','allocation','memory','metal','gpu','energy','power','compute']) if k in s.lower()),100)
def summarize(path,limit=256*1024**2):
    if path.stat().st_size>limit:return dict(status='oversize',bytes=path.stat().st_size)
    # Row counts only. Raw local XML is necessary for process and signpost joins.
    stack=[];count=0;tags=collections.Counter()
    for ev,e in ET.iterparse(path,events=['start','end']):
        if ev=='start':stack.append(e);continue
        parent=stack[-2] if len(stack)>1 else None
        if parent is not None and parent.tag.split('}')[-1]=='row':
            tags[e.tag.split('}')[-1]]+=1
        if e.tag.split('}')[-1]=='row':count+=1
        if parent is not None:parent.remove(e)
        stack.pop();e.clear()
    return dict(status='rows' if count else 'empty',rows=count,columns=dict(tags),bytes=path.stat().st_size)
def invoke(args,log,seconds):
    from stream_v2 import reap_direct
    start=time.monotonic();child=f=result=None
    def failure(reason,issues=()):
        value=dict(exit=None,reason=reason,elapsed=time.monotonic()-start)
        if issues:value['cleanup_issues']=list(issues)
        return value
    try:
        f=log.open('wb')
        child=sp.Popen(args,stdout=f,stderr=sp.STDOUT)
        rc=child.wait(timeout=max(1,seconds))
        if type(rc) is not int:result=failure('invalid_result',reap_direct(child,graceful=False))
        else:result=dict(exit=rc,elapsed=time.monotonic()-start)
    except sp.TimeoutExpired:
        result=failure('timeout',reap_direct(child,graceful=False) if child is not None else ())
    except OSError as e:
        result=failure(type(e).__name__,reap_direct(child,graceful=False) if child is not None else ())
    except BaseException:
        if child is not None:reap_direct(child,graceful=False)
        raise
    finally:
        if f is not None:
            try:f.close()
            except Exception:
                # A log-close failure is later than the child result; keep the
                # primary timeout/nonzero status, and never permit a nominal
                # successful export to hide this missing diagnostic evidence.
                if result is not None:
                    result.setdefault('cleanup_issues',[]).append('LOG_CLOSE_ERROR')
                    if result['exit']==0:
                        result.update(exit=None,child_exit=0,reason='log_close_error')
    return result
def census(d,trace,seconds=180,*,journal=None,profile='full',secondary=30,audit=None):
    from telemetry_diag import order,tool_state,Stop
    if profile not in ('full','primary'):raise ValueError('bad profile')
    def stage(code):
        if journal:journal.mark(code)
    def boundary(event,value):
        # Optional hosted-only shape observer. It cannot change an export's
        # disposition, timing policy, or original exception.
        if audit is not None:
            try:audit(event,value)
            except Exception:pass
    stage('TOC_EXPORT')
    start=time.monotonic();toc=d/'toc.xml'
    base=['xcrun','xctrace','export','--input',str(trace)]
    res=invoke(base+['--toc','--output',str(toc)],d/'toc.log',min(30,seconds))
    out=dict(toc=res,tables=[])
    if journal:
        journal.data.update(toc_result=tool_state(res,toc.is_file()),toc_elapsed_ms=int(1000*res['elapsed']),
                            toc_limit_ms=min(30,seconds)*1000)
        journal.flush()
    if res['exit']!=0 or not toc.exists():
        boundary('toc_status','EXPORT_FAILED')
        out['status']='toc_failed';return out
    stage('TOC_PARSE')
    if toc.stat().st_size>16*1024**2:
        boundary('toc_status','SCOPE_LIMIT')
        raise Stop('SCOPE_LIMIT')
    try:root=ET.parse(toc).getroot()
    except ET.ParseError:
        boundary('toc_status','PARSE_FAILED')
        out['status']='toc_parse_failed';return out
    boundary('toc',root)
    stage('TOC_ENUM')
    files=[]
    for run in root.iter('run'):
        rid=run.get('number','')
        for t in run.findall('./data/table'):
            s=t.get('schema','')
            files.append((priority(s),rid,s))
    out['status']='enumerated' if files else 'no_tables_discovered'
    from witness_v2 import VERSION, family_table, identities
    if journal:
        journal.data.update(instances=len(files))
        if len(files)>512:raise Stop('SCOPE_LIMIT')
        journal.selection(len(files),sum(prio!=100 for prio,_,_ in files))
    stage('TOC_HASH')
    out.update(protocol=VERSION,toc_sha256=filedigest(toc),toc_instances=len(files))
    stage('TOC_IDENTITIES')
    table_ids=identities(root)
    seq=collections.Counter()
    optional_end=None
    if profile=='primary':files.sort(key=lambda t:(order(t[2]),t))
    else:files.sort()
    for i,(prio,rid,s) in enumerate(files):
        seq[rid,s]+=1
        item=dict(schema=s,run=rid,matching_tables=files.count((prio,rid,s)),instance=seq[rid,s])
        item.update(table_ids[rid,s,item['instance']])
        out['tables'].append(item)
        if not (re.fullmatch('[0-9]{1,9}',rid) and re.fullmatch('[a-zA-Z0-9._-]+',s)):
            item['status']='unrecognized_schema'
            boundary('export',item)
            if journal:journal.item(item)
            continue
        if prio==100:
            item['status']='outside_filter'
            boundary('export',item)
            if journal:journal.item(item)
            continue
        p=d/f'table-{i}.xml';xpath=f'/trace-toc/run[@number="{rid}"]/data/table[@schema="{s}"]'
        if item['matching_tables']>1:xpath+='['+str(item['instance'])+']'
        item.update(xpath=xpath,status='planned')
        if journal:journal.item(item)
        # One monotonic budget including TOC. Optional work has a separate ceiling.
        if profile=='primary' and order(s)==3 and optional_end is None:
            optional_end=min(start+seconds,time.monotonic()+secondary)
        deadline=optional_end if profile=='primary' and order(s)==3 else start+seconds
        stage('TABLE_ADMISSION')
        remaining=deadline-time.monotonic()
        item.update(budget_left_ms=int(remaining*1000),timeout_cap='optional' if deadline<start+seconds else 'global')
        if remaining<1:item['status']='time_omitted'
        else:
            item['low_space']=shutil.disk_usage(d).free<1024**3
            if item['low_space']:item['status']='disk_omitted'
        if item['status']!='planned':
            boundary('export',item)
            if journal:journal.outcome(item)
            continue
        stage('TABLE_EXPORT')
        remaining=deadline-time.monotonic()
        if remaining<1:
            item.update(status='time_omitted',budget_left_ms=int(remaining*1000))
            boundary('export',item)
            if journal:journal.outcome(item)
            continue
        limit=min(40,remaining)
        item.update(status='running',limit_ms=int(limit*1000),budget_left_ms=int(remaining*1000))
        if limit<remaining:item['timeout_cap']='per_table'
        if journal:journal.outcome(item)
        result=invoke(base+['--xpath',xpath,'--output',str(p)],d/f'table-{i}.log',limit)
        item.update(export=result,elapsed_ms=int(1000*result['elapsed']),tool_state=tool_state(result,p.is_file()))
        if item['tool_state']!='ok':item['status']='export_failed'
        else:
            stage('TABLE_BYTES')
            item.update(file=p.name,bytes=p.stat().st_size)
            if item['bytes']>256*1024**2:item['status']='oversize'
            else:
                stage('TABLE_HASH')
                item['sha256']=filedigest(p)
                stage('TABLE_PARSE')
                try:item.update(summarize(p))
                except (ET.ParseError,OSError) as exc:item.update(status='parse_failed',reason=type(exc).__name__)
        boundary('export',item)
        if journal:journal.outcome(item)
    stage('CENSUS_SUMMARY')
    if journal:journal.data.update(census_ms=int(1000*(time.monotonic()-start)))
    out['families']=family_table(out['tables'])
    out['missing_families']=[k for k,v in out['families'].items() if v['state']=='absent']
    out['loss_status']='unknown'
    out['unexported']=[i['schema'] for i in out['tables'] if i['status'] not in ('rows','empty')]
    return out
def filedigest(path):
    import hashlib
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def record(run,mode,template,key):
    assert re.fullmatch('[A-Za-z0-9_-]+',key) and mode in ['cpu','gpu','predict']
    if sys.platform!='darwin':raise SystemExit('Physical Mac required')
    from commission_state import CONTROL,TARGET,need,require_target_release
    if run.name==TARGET:require_target_release()
    if run.name in (CONTROL,TARGET) or (run.parent/'journal').exists():
        expected={'cpu':'CPUCombined','gpu':'GPUCombined','predict':'Combined'}
        need(key==expected[mode],'noncanonical commissioning capture')
    d=run/key;d.mkdir()
    target=run/'probe'
    trace=d/'activity.trace';calls=d/'traced.json'
    r=dict(mode=mode,template=template if template in ('Core ML','Metal System Trace','Time Profiler') else 'custom',requested=32,binding=sha(run/'binding.json'),binary=sha(target))
    if Path(template).is_file():r['template_sha256']=filedigest(Path(template))
    from stream_v2 import run as observe
    from eligibility import permit,eligible
    import tempfile
    combined=key.endswith('Combined')
    observed=combined or os.environ.get('ANE_REVIEW_OBSERVER')=='1'
    def launch_capture():
        return invoke(['xcrun','xctrace','record','--template',template,'--output',str(trace),'--time-limit','60s','--launch','--',str(target),mode,str(run),str(calls),'trace','32'],d/'record.log',100)
    if combined:
        try:permit(run,key,mode,r.get('template_sha256'))
        except Exception as e:
            dump(d/'index.json',dict(r,status='preflight_blocked',failure=type(e).__name__,valid_record=False))
            raise
    if observed:
        # Keep raw log data inside the private diagnostic directory, excluded from sharing.
        private=d/'observer-private';private.mkdir(mode=0o700)
        r['record'],r['observer']=observe(target,mode,launch_capture,private,calls)
        r['observer_files']={p.name:filedigest(p) for p in private.iterdir() if p.is_file()}
        print('Private observer directory',private.name)
    else:r['record']=launch_capture()
    r['trace_present']=trace.exists();r['workload_receipt']=sha(calls) if calls.exists() else None
    r['valid_record']=r['record']['exit']==0 and trace.exists() and calls.is_file()
    if not combined:
        # Distinguish an intact capture from completion of the requested export.
        # Keep a fail-closed index even if census raises before it can return.
        r['capture_valid']=r['valid_record']
        r['valid_record']=False
        r['export_status']='NOT_RUN'
    dump(d/'index.json',r)
    if observed and calls.is_file():
        # This is not eligibility. Retain the independent observer projection
        # before XML export, even if the legacy route never requests strict replay.
        # A diagnostic write failure must not erase the existing capture verdict.
        try:
            from observer_census import physical_screen
            from commission_state import write_once
            write_once(d/'private-observer-screen.json',physical_screen(d,r,paired=False))
        except Exception:
            try:print('Private observer census unavailable; subsequent export unchanged.',file=sys.stderr)
            except Exception:pass
    if trace.exists() and r['record']['exit']==0:
        if not combined:
            r['export_status']='INCOMPLETE'
            dump(d/'index.json',r)
        r.update(census(d,trace))
        if combined:
            try:eligible(run,r,read(calls),d)
            except Exception as e:
                r.update(eligibility='blocked',failure=type(e).__name__,valid_record=False)
            else:r['eligibility']='transport_checked_semantics_pending'
        else:
            statuses=[t.get('status') for t in r.get('tables',[])]
            complete=(r.get('status')=='enumerated' and
                      any(s in ('rows','empty') for s in statuses) and
                      all(s in ('rows','empty','outside_filter') for s in statuses))
            r['export_status']='SELECTED_COMPLETE' if complete else 'FAILED'
            r['valid_record']=r['capture_valid'] and complete
        dump(d/'index.json',r)
    # Read only retained files AFTER the strict transport decision. A
    # diagnostic cannot repair, replace or invalidate a saved index.
    if r.get('families',{}).get('ane',{}).get('candidate_items'):
        try:
            from commission_state import write_once
            from ane_candidate import classify
            candidate=classify(d,r)
            write_once(d/'private-ane-candidate.json',candidate)
            print('ANE candidate:',candidate['state'],'ownership unknown; no placement claim.',file=sys.stderr)
        except Exception:
            try:print('ANE candidate unavailable; index unchanged.',file=sys.stderr)
            except Exception:pass
    print(key,'exit',r['record']['exit'],'receipt',bool(r['workload_receipt']),'schemas',collections.Counter(z['status'] for z in r.get('tables',[])))
    return r
if __name__=='__main__':
    r=record(Path(sys.argv[1]).resolve(),*sys.argv[2:])
    if not r['valid_record']:sys.exit(2)

