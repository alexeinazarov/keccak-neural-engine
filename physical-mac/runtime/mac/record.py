"""Local-only xctrace recorder and table census. Raw traces and XML may be sensitive."""
from pathlib import Path
import sys,os,re,time,subprocess as sp,xml.etree.ElementTree as ET,collections,shutil,json
from device import sha,dump,read,tree
# Focus the expensive search on coverage of operations/intervals and positive controls.
def priority(s):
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
    start=time.monotonic()
    with log.open('wb') as f:
        try:
            rc=sp.run(args,stdout=f,stderr=sp.STDOUT,timeout=max(1,seconds)).returncode
            return dict(exit=rc,elapsed=time.monotonic()-start)
        except sp.TimeoutExpired:return dict(exit=None,reason='timeout',elapsed=time.monotonic()-start)
        except OSError as e:return dict(exit=None,reason=type(e).__name__,elapsed=time.monotonic()-start)
def census(d,trace,seconds=180):
    start=time.monotonic();toc=d/'toc.xml'
    base=['xcrun','xctrace','export','--input',str(trace)]
    res=invoke(base+['--toc','--output',str(toc)],d/'toc.log',min(30,seconds))
    out=dict(toc=res,tables=[])
    if res['exit']!=0 or not toc.exists():out['status']='toc_failed';return out
    try:root=ET.parse(toc).getroot()
    except ET.ParseError:out['status']='toc_parse_failed';return out
    files=[]
    for run in root.iter('run'):
        rid=run.get('number','')
        for t in run.findall('./data/table'):
            s=t.get('schema','')
            files.append((priority(s),rid,s))
    out['status']='enumerated' if files else 'no_tables_discovered'
    out['missing_families']=[k for k in ['coreml','neural','ane-','gpu','metal','signpost','cpu'] if not any(k in s.lower() for _,_,s in files)]
    for i,(prio,rid,s) in enumerate(sorted(set(files))):
        item=dict(schema=s,run=rid,matching_tables=files.count((prio,rid,s)));out['tables'].append(item)
        if not (rid.isdigit() and re.fullmatch('[a-zA-Z0-9._-]+',s)):item['status']='unrecognized_schema';continue
        if prio==100:item['status']='outside_filter';continue
        remaining=seconds-(time.monotonic()-start)
        if remaining<1:item['status']='time_omitted';continue
        if shutil.disk_usage(d).free<1024**3:item['status']='disk_omitted';continue
        p=d/f'table-{i}.xml';xpath=f'/trace-toc/run[@number="{rid}"]/data/table[@schema="{s}"]'
        result=invoke(base+['--xpath',xpath,'--output',str(p)],d/f'table-{i}.log',min(40,remaining))
        item['export']=result
        if result['exit']!=0 or not p.exists():item['status']='export_failed';continue
        item['file']=p.name;item['sha256']=filedigest(p)
        try:item.update(summarize(p))
        except (ET.ParseError,OSError) as exc:item.update(status='parse_failed',reason=type(exc).__name__)
    return out
def filedigest(path):
    import hashlib
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def record(run,mode,template,key):
    assert re.fullmatch('[A-Za-z0-9_-]+',key) and mode in ['cpu','gpu','predict']
    if sys.platform!='darwin':raise SystemExit('Physical Mac required')
    d=run/key;d.mkdir()
    target=run/'probe'
    trace=d/'activity.trace';calls=d/'traced.json'
    r=dict(mode=mode,template=template if template in ('Core ML','Metal System Trace','Time Profiler') else 'custom',requested=32,binding=sha(run/'binding.json'),binary=sha(target))
    if Path(template).is_file():r['template_sha256']=filedigest(Path(template))
    r['record']=invoke(['xcrun','xctrace','record','--template',template,'--output',str(trace),'--time-limit','60s','--launch','--',str(target),mode,str(run),str(calls),'trace','32'],d/'record.log',100)
    r['trace_present']=trace.exists();r['workload_receipt']=sha(calls) if calls.exists() else None
    r['valid_record']=r['record']['exit']==0 and trace.exists() and calls.is_file()
    dump(d/'index.json',r)
    if trace.exists() and r['record']['exit']==0:
        r.update(census(d,trace))
        dump(d/'index.json',r)
    print(key,'exit',r['record']['exit'],'receipt',bool(r['workload_receipt']),'schemas',collections.Counter(z['status'] for z in r.get('tables',[])))
    return r
if __name__=='__main__':
    r=record(Path(sys.argv[1]).resolve(),*sys.argv[2:])
    if not r['valid_record']:sys.exit(2)

