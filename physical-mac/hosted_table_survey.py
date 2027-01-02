"""One disposable VM trace, after decisions. Only controlled aggregates leave the runner.

Enumerate by ordinal, not by a name prediction. Never read a path, shell
argument or output name from table values. Unrecognized fields still contribute
to row/column and reference counts. No survey data enter either vote.
"""
from collections import Counter
import hashlib
import json
import re
import shutil
import time
import xml.etree.ElementTree as ET

from hosted_echo import classify, ACCEPT
from witness_v2 import verify_instances

BUDGET = 360
MAX = 64*1024**2
CUSTOM = 'keccak-study-native-prediction-interval'
# A fixed display vocabulary only; never used to decide what to export.
WORDS = frozenset(('time start start-time end end-time sample-time timestamp duration delta time-info '
    'duration-ns event-time pid process process-id process-info start-process end-process target-process '
    'thread thread-id tid thread-info start-thread end-thread thread-state thread-status core cpu cpu-id '
    'wait wait-reason blocked running state scheduler context-switch wakeup backtrace stack frame '
    'signpost-name os-signpost os-signpost-arg os-signpost-interval identifier os-signpost-identifier '
    'request-id correlation-id event-type event-label model-name graph-event-label subsystem category '
    'coreml-os-signpost core-ml-os-signpost time-profile ane-hw-intervals ane-hw-intervals-internal neural-engine-hw-intervals '
    'device device-id engine operation queue gpu command-buffer-id memory allocation power energy '
    'loss lost-events dropped-events trace-loss data-loss uint64 uint32 int32 int64 string boolean '
    'address text-address double count name size value bytes sample weight message os-log-metadata').split())
def word(s):
    return s if s in WORDS else 'OTHER'

def enabled(root,env):
    # The single-use reservation is never shipped inside the Mac kit.
    file=root/'hosted-survey-once.txt'
    return (env.get('HOSTED_SPLIT')=='1' and env.get('GITHUB_ACTIONS')=='true'
            and env.get('GITHUB_EVENT_NAME')=='workflow_dispatch'
            and env.get('GITHUB_REPOSITORY')=='alexeinazarov/keccak-neural-engine'
            and env.get('GITHUB_REF')=='refs/heads/research/strict-ane-v2'
            and env.get('RUNNER_ENVIRONMENT')=='github-hosted' and env.get('RUNNER_OS')=='macOS'
            and env.get('GITHUB_RUN_ATTEMPT')=='1'
            and bool(re.fullmatch('[1-9][0-9]{0,8}',env.get('GITHUB_RUN_NUMBER','')))
            and file.is_file() and not file.is_symlink() and file.stat().st_size<=10
            and file.read_bytes()==(env['GITHUB_RUN_NUMBER']+'\n').encode())

def require(v):
    if not v:raise ValueError('survey input')
def single(p,limit=MAX):
    require(p.is_file() and not p.is_symlink() and p.stat().st_size<=limit)
    data=p.read_bytes()
    require(len(data)<=limit and b'<!DOCTYPE' not in data and b'<!ENTITY' not in data)
    return data
def digest(b):return hashlib.sha256(b).hexdigest()

def inspect(raw,t,toc,pid,token):
    root=ET.fromstring(raw)
    require(root.tag=='trace-query-result' and len(root)==1 and root[0].tag=='node')
    node=root[0]
    require(classify(node.get('xpath'),t,toc) in ACCEPT)
    require(len(node)>0 and node[0].tag=='schema' and node[0].get('name')==t['schema'])
    require(sum(1 for _ in root.iter('node'))==1 and sum(1 for _ in root.iter('schema'))==1)
    columns=node[0].findall('col')
    require(len(columns)<=256)
    n=len(node)-1
    require(n<=500000 and sum(1 for _ in node.iter('row'))==n)
    data=dict(rows=n,width=len(columns),uneven=0,token_rows=0,pid_literal_rows=0,
              thread_tag_rows=0,process_tag_rows=0,references=0,columns=[])
    for col in columns:
        data['columns'].append(dict(role=word(col.findtext('mnemonic')),
            type=word(col.findtext('engineering-type')),present=0,reference=0))
    for row in node[1:]:
        require(row.tag=='row')
        if len(row)!=len(columns):data['uneven']+=1
        for c,field in zip(data['columns'],row):
            c['present']+=int(bool(field.text or field.attrib or len(field)))
            c['reference']+=int('ref' in field.attrib)
        token_seen=pid_seen=proc=thread=False
        for e in row.iter():
            data['references']+=int('ref' in e.attrib)
            if token and not token_seen:
                token_seen=token in (e.text or '') or token in e.get('fmt','')
            if e.tag in ('pid','process-id') and pid and e.text==str(pid):pid_seen=True
            if e.tag in ('process','process-id','pid'):proc=True
            if e.tag in ('thread','thread-id','tid'):thread=True
        for key,flag in [('pid_literal_rows',pid_seen),('process_tag_rows',proc),
                         ('thread_tag_rows',thread),('token_rows',token_seen)]:
            data[key]+=int(flag)
    if not pid:data['pid_literal_rows']=None
    if not token:data['token_rows']=None
    return data

def survey(folder,idx,receipt,native,invoke,log,*,clock=time.monotonic,space=shutil.disk_usage):
    start=clock()
    toc_file=folder/'toc.xml'
    raw=single(toc_file,16*1024**2)
    require(digest(raw)==idx['toc_sha256'])
    toc=ET.fromstring(raw)
    require(toc.tag=='trace-toc' and len(toc.findall('run'))==1 and len(toc.findall('./run/data'))==1)
    items=sorted(idx['tables'],key=lambda t:t['toc_ordinal'])
    require(1<=len(items)<=512 and [t['toc_ordinal'] for t in items]==list(range(1,1+len(items))))
    verify_instances(toc,items)
    work=folder/'full-directory-survey'
    work.mkdir(mode=0o700)
    trace=folder/'activity.trace'
    require(trace.is_dir() and not trace.is_symlink())
    pid=receipt.get('producer_pid')
    if type(pid)!=int or not 0<pid<2**32:pid=None
    tok=receipt.get('capture')
    if not isinstance(tok,str) or not re.fullmatch('[a-f0-9]{32}',tok):tok=None
    rows=[];names={};used=set();launches=0;stop=False
    def say(text):
        try:log(text)
        except Exception:pass
    say(f'Inventory: {len(items)} directory entries. Reuse verified XML; independent {BUDGET}s budget. No new recording.')
    for original in items:
        t=original.copy()
        o=t['toc_ordinal'];s=t['schema'];status=t['status']
        schema_id=names.setdefault(s,len(names)+1)
        row=dict(ordinal=o,schema_id=schema_id,schema=word(s),source='NONE',state='INVALID',
                 filtered=status=='outside_filter')
        rows.append(row)
        try:
            require(re.fullmatch('[a-zA-Z0-9._-]{1,256}',s) and re.fullmatch('[0-9]{1,9}',t['run']))
            if clock()-start>=BUDGET:
                row['state']='TIME_LIMIT';continue
            if status in ('rows','empty'):
                row['source']='STANDARD'
                require(re.fullmatch(r'table-[0-9]+\.xml',t['file']) and t['file'] not in used)
                used.add(t['file'])
                path=folder/t['file']
                expected=t['sha256']
            elif status in ('outside_filter','time_omitted','disk_omitted'):
                xpath=f'/trace-toc/run[@number="{t["run"]}"]/data/table[@schema="{s}"]'
                if t['matching_tables']>1:xpath+=f'[{t["instance"]}]'
                t['xpath']=xpath
                if s==CUSTOM and t['matching_tables']==1 and native.get('xml_sha256'):
                    row['source']='NATIVE'
                    path=folder/'native-interval-export'/'table-0.xml'
                    require(not path.parent.is_symlink() and native['toc_sha256']==idx['toc_sha256'])
                    require(digest(single(path.parent/'toc.xml',16*1024**2))==idx['toc_sha256'])
                    expected=native['xml_sha256']
                elif s==CUSTOM and (folder/'native-interval-export'/'export.log').exists():
                    row['state']='PRIOR_EXPORT_NOT_USABLE';continue
                else:
                    if stop:row['state']='CLEANUP_STOP';continue
                    if space(work).free<1024**3:row['state']='DISK_LIMIT';continue
                    left=BUDGET-(clock()-start)
                    if left<1:row['state']='TIME_LIMIT';continue
                    path=work/f'ordinal-{o}.xml';expected=None
                    require(not path.exists() and not path.is_symlink())
                    row['source']='EXTRA';launches+=1
                    result=invoke(['xcrun','xctrace','export','--input',str(trace),'--xpath',xpath,
                                   '--output',str(path)],work/f'ordinal-{o}.log',min(40,left))
                    if result.get('cleanup_issues'):
                        stop=True;row['state']='CLEANUP_STOP';continue
                    if result.get('exit')!=0:
                        row['state']='TIMEOUT' if result.get('reason')=='timeout' else 'EXPORT_FAILED'
                        continue
            else:
                row['state']='PRIOR_EXPORT_NOT_USABLE';continue
            if not path.is_file() or path.is_symlink():row['state']='NO_FILE';continue
            if path.stat().st_size>MAX:row['state']='SIZE_LIMIT';continue
            xml=single(path)
            stamp=digest(xml)
            if expected is not None and stamp!=expected:row['state']='CHANGED';continue
            row['state']='UNBOUND_XML'
            stats=inspect(xml,t,toc,pid,tok)
            if status in ('rows','empty'):
                require(stats['rows']==t['rows'] and (status=='rows')==(stats['rows']>0))
            require(digest(single(path))==stamp)
            row.update(stats,state='ROWS' if stats['rows'] else 'EMPTY')
        except Exception:
            pass
        finally:
            say(f"Inventory {o}/{len(items)}: {row['source']} {row['state']} rows={row.get('rows','unknown')} columns={row.get('width','unknown')} (descriptive).")
    require(digest(single(toc_file,16*1024**2))==idx['toc_sha256'])
    counts=Counter(r['state'] for r in rows)
    return dict(schema='hosted-table-survey/1',scope='SINGLE_EXPORT_SHAPES_ONLY',
                attribution='UNRESOLVED',event_loss='UNKNOWN',tables=rows,total=len(rows),
                bound=counts['ROWS']+counts['EMPTY'],additional_exports=launches,
                empty=counts['EMPTY'],populated=counts['ROWS'],outcomes=dict(counts),
                budget_s=BUDGET,elapsed_ms=int(1000*(clock()-start)))

def run_once(root,j,out,write_once,log):
    import os
    if not enabled(root,os.environ):return
    if not hasattr(j,'inner_context'):
        log('Inventory unavailable: no verified recording context. No second capture.')
        return
    from record import invoke
    dual,d,idx,receipt=j.inner_context
    # A rejected roster can still have a byte-bound export. Never pass the
    # audit proof to a gate, or launch a second copy of this export.
    proof=dual.native_proof or getattr(dual,'native_audit_proof',{})
    report=survey(d,idx,receipt,proof,invoke,log)
    require(len(json.dumps(report))<2*1024**2)
    write_once(out/'table-survey-details.json',report)
    log(f"Inventory complete: {report['bound']}/{report['total']} bound; {report['additional_exports']} extra exports; no attribution.")

def projection_summary(data):
    for t in data.get('marker_explanation',{}).get('tables',[])[:64]:
        a=t.get('reference_decode',{}).get('typed_agreement',{})
        pairs=a.get('per_call',[])
        if not pairs:continue
        ordinal=t.get('ordinal')
        require(type(ordinal)==int and 1<=ordinal<=512 and type(pairs)==list and len(pairs)==32)
        require(all(type(p)==list and len(p)==2 and all(type(x)==int and 0<=x<=2**28 for x in p) for p in pairs))
        good=[i for i,p in enumerate(pairs) if p==[1,1]]
        if not good and not any(any(p) for p in pairs):continue
        shape=''.join('+' if p==[1,1] else '-' if p==[0,0] else '?' for p in pairs)
        yield (f'Typed pairs in table {ordinal}: {len(good)}/32; calls 0..31 [{shape}] '
               '(+ both once, - neither, ? partial or duplicate). Not attribution.')

def export_summary(data):
    rows=data.get('tables',[])
    if not rows:return
    require(type(rows)==list and len(rows)<=512)
    timed=[r for r in rows if r.get('status') in ('rows','empty') and
           type(r.get('elapsed_ms'))==int and 0<=r['elapsed_ms']<=3600000]
    empty=[r for r in timed if r['status']=='empty']
    skipped=sum(r.get('status')=='outside_filter' for r in rows)
    yield (f"Main pass only: {len(empty)}/{len(timed)} timed exports empty "
           f"({sum(r['elapsed_ms'] for r in empty)/1000:.3f}s of {sum(r['elapsed_ms'] for r in timed)/1000:.3f}s). "
           f"{skipped} outside the schema-name filter; row counts unknown to this pass.")
