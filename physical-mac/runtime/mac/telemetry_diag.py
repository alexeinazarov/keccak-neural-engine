"""Diagnostics only. Names, messages, selectors, hashes of raw records and XML stay local."""
import errno, json, os, re, subprocess, time
import xml.etree.ElementTree as ET
from collections import Counter
from hosted_fields import Columns
from hosted_echo import ACCEPT, classify, signature
from witness_v2 import FAMILIES, family_table, verify_instances, xml_bind

PRIMARY=('os','coreml','os_args')
def family(schema):
    return next((k for k,v in FAMILIES.items() if schema.casefold() in v),'other')
def order(s):
    f=family(s)
    return PRIMARY.index(f) if f in PRIMARY else 3

class Stop(ValueError):
    pass
def category(exc):
    if isinstance(exc,Stop) and exc.args and exc.args[0] in {
        'NO_MARKER_TABLE','NO_TOC','NO_TABLES','TOC_CHANGED','MISSING_SELECTOR','UNSUPPORTED_SELECTOR','ROW_LITERAL_GAP',
        'NO_COREML_ROWS','NO_COREML_TABLE','TIMEOUT','RECORD_FAILED','PRE_PING','NO_TRACE','NO_RECEIPT',
        'STREAM_MISMATCH','SCOPE_LIMIT','NO_TEMPLATE','AMBIGUOUS_RUN','DATA_CHANGED','EMPTY_OBSERVER',
        'UNBOUND_ROW','CONFLICT','OBSERVER_FAILURE','INCOMPLETE','TIMER','COVERAGE'}:
        return exc.args[0]
    if isinstance(exc,(TimeoutError,subprocess.TimeoutExpired)):return 'TIMEOUT'
    if isinstance(exc,PermissionError):return 'OS_DENIED'
    if isinstance(exc,FileNotFoundError):return 'MISSING_FILE'
    if isinstance(exc,OSError) and exc.errno==errno.ENOSPC:return 'NO_SPACE'
    if isinstance(exc,OSError):return 'IO'
    if isinstance(exc,ET.ParseError):return 'XML_PARSE'
    if isinstance(exc,subprocess.CalledProcessError):return 'TOOL_EXIT'
    if isinstance(exc,(KeyError,IndexError,TypeError)):return 'FIELD'
    if isinstance(exc,ValueError):return 'INVALID'
    return 'INTERRUPTED' if not isinstance(exc,Exception) else 'INTERNAL'
def tool_state(r,exists):
    if r.get('reason')=='timeout':return 'timeout'
    if r.get('reason')=='PermissionError':return 'os_denied'
    if r.get('exit') is None:return 'spawn_error'
    if r['exit']!=0:return 'tool_exit'
    return 'ok' if exists else 'missing_output'

class Journal:
    # Only controlled scalars go into this object. Never merge an index, receipt or tool result.
    def __init__(self,path=None,clock=time.monotonic):
        self.path=path;self.clock=clock;self.t0=clock()
        self.data=dict(schema='hosted-recorder/4',state='INCOMPLETE',phase='PRECHECK',
            transport='UNRESOLVED',event_loss='UNKNOWN',request_device_link='UNVERIFIED',
            placement='UNRESOLVED',record_attempts=0,stages=[],tables=[],scope='HOSTED_W8_CPU')
        self.flush()
    def flush(self):
        if self.path is None:return
        f=self.path.with_suffix('.next')
        with f.open('w') as stream:
            json.dump(self.data,stream,sort_keys=True,allow_nan=False)
            stream.flush();os.fsync(stream.fileno())
        os.replace(f,self.path)
    def mark(self,stage):
        self.data.update(phase=stage,elapsed_ms=int(1000*(self.clock()-self.t0)))
        self.data['stages'].append([stage,self.data['elapsed_ms']])
        self.flush()
    def stop(self,e):
        self.data.update(state='STOPPED',reason=category(e),elapsed_ms=int(1000*(self.clock()-self.t0)))
        self.flush()
    def done(self):
        from recorder_notice import nominal
        self.mark('ROW_SCREEN_ONLY')
        if not nominal(dict(self.data,state='DIAGNOSTIC_ONLY')):raise Stop('CONFLICT')
        self.data.update(state='DIAGNOSTIC_ONLY')
        self.flush()
    def selection(self,total,selected):
        # Optional console hook. The ordinary detailed journal stays unchanged.
        pass
    def item(self,item):
        row=dict(family=family(item['schema']),ordinal=item['toc_ordinal'],instance=item['instance'],
                 run=int(item['run']),status=item['status'])
        for k in ('rows','bytes','budget_left_ms','limit_ms','low_space','tool_state','elapsed_ms','timeout_cap'):
            if k in item:row[k]=item[k]
        self.data['tables'].append(row)
        self.flush()
    def outcome(self,item):
        # Refresh the in-flight slot, including timeouts and omissions.
        self.data['tables'].pop()
        self.item(item)

MARK=re.compile(r'v2 cap=([a-f0-9]{32}) call=(0|[1-9][0-9]?) mode=(predict|gpu|cpu) phase=([BE])')
def screen(folder,xml,token,mode='predict',count=32,locators=None):
    """Literal locations only. A matching string does not identify a signpost event."""
    if not re.fullmatch('[a-f0-9]{32}',token) or not 1<=count<=99:raise ValueError('scope')
    expected={(i,k) for i in range(count) for k in 'BE'}
    hits=Counter();sources=set();bad=0;prefix='v2 cap='+token
    for name,(schema,n) in xml.items():
        if family(schema) not in ('os','os_args'):continue
        row=None;rows=0;stack=[]
        for ev,el in ET.iterparse(folder/name,events=('start','end')):
            tag=el.tag.split('}')[-1]
            if ev=='start':
                stack.append(el)
                if tag=='row':
                    if row is not None:raise Stop('UNBOUND_ROW')
                    row=el;rows+=1;inrow=[];field=0
                continue
            if row is not None and el is not row:
                if stack[-2] is row:field+=1
                here=set()
                for val in (el.text or '',el.get('fmt','')):
                    if prefix not in val:continue
                    m=MARK.fullmatch(val)
                    if (not m or m[1]!=token or m[3]!=mode or stack[-2] is not row or
                        tag not in ('data','message','eventMessage','payload','argument') or len(el)):
                        bad+=1
                    else:here.add((int(m[2]),m[4]))
                if here:
                    scope={v for v in (el.text or '',el.get('fmt','')) if 'v2 cap=' in v}
                    if len(scope)>1:bad+=1
                    sources.add(name)
                if len(here)>1:bad+=1
                inrow.extend((p,field) for p in here)
            elif el is row:
                if len(inrow)>1:bad+=1
                for p,field in inrow:
                    hits[p]+=1
                    if locators is not None:
                        if len(locators)>=1024:raise Stop('SCOPE_LIMIT')
                        locators.append((name,rows,field,p[0],p[1]))
                row=None
            stack.pop()
            if stack and row is None:stack[-1].remove(el)
            if row is None:el.clear()
        if rows!=n:raise Stop('CONFLICT')
    return dict(marker_distinct=len(set(hits)&expected),marker_duplicates=sum(hits.values())-len(hits),
                unexpected_markers=len(set(hits)-expected)+bad+int(len(sources)>1),
                marker_tables_with_literals=len(sources),ambiguous_fields=bad)
def complete(result,n=32):
    return (result['marker_distinct']==2*n and not result['marker_duplicates'] and
            not result['unexpected_markers'])

def visibility(flags, element, token, pid):
    # Per-row presence, not identity. No reference following, decoding, or inferred joins.
    if 'ref' in element.attrib:flags.add('ref')
    tag=element.tag.split('}')[-1]
    if tag in ('message','eventMessage','data','payload','argument'):flags.add('carrier')
    for v in (element.text,element.get('fmt')):
        if not v:continue
        if v=='org.keccak.study':flags.add('subsystem')
        if v=='Permutation':flags.add('category')
        if v=='Prediction':flags.add('prediction')
        if v in ('com.apple.CoreML','com.apple.coreml','Core ML','CoreML'):flags.add('coreml')
        if '<private>' in v:flags.add('private')
        if 'v2 cap=' in v:flags.add('prefix')
        if token and token in v:flags.add('token')
        if type(pid) is int and pid>0 and tag in ('pid','processID') and v==str(pid):flags.add('pid')


def inspect_primary(d,t,token,pid,sha,toc=None):
    """Independent diagnostics only. xml_bind still checks the full cohort."""
    if not re.fullmatch(r'table-[0-9]+[.]xml',t['file']):return dict(code='FILE')
    path=d/t['file']
    if path.is_symlink() or not path.is_file():return dict(code='FILE')
    if sha(path)!=t['sha256']:return dict(code='HASH')
    nodes=count=outside=nested=wrapped=tail=conflicts=flat=0
    expected=dict(subsystem='org.keccak.study',category='Permutation',signpostName='Prediction',
                  eventType='signpostEvent',processID=str(pid))
    literal=False;fields={}
    core=family(t['schema'])=='coreml'
    hollow=0;declarations=0;different=False;fields_pid=set()
    # These are literal field counts, never request, device or process attribution.
    pid_counts=dict(same=0,different=0,unreadable=0,absent=0)
    columns=Columns(t['schema'],token,MARK)
    stack=[];echo='NO_NODE';shape=None;flags=set();visible=Counter()
    for ev,e in ET.iterparse(path,events=('start','end')):
        tag=e.tag.split('}')[-1]
        if ev=='start':
            columns.start(stack,tag)
            if tag=='node':
                nodes+=1
                x=e.get('xpath')
                echo=classify(x,t,toc)
                shape=signature(x,t) if echo not in ACCEPT else None
            if tag=='schema' and stack and stack[-1]=='node':
                declarations+=1
                different=different or e.get('name')!=t['schema']
            if tag=='row':
                fields_pid=set();flags=set()
                count+=1;literal=False;fields={}
                if 'node' not in stack:outside+=1
                elif 'row' in stack:nested+=1
                elif stack[-1]!='node':wrapped+=1
            if len(stack)>=256:raise Stop('SCOPE_LIMIT')
            stack.append(tag)
        else:
            columns.end(stack,e)
            if 'row' in stack:
                visibility(flags,e,token,pid)
                if tag=='row':visible.update(flags)
            # Only compare explicit same-row scalar values. Never follow unqualified references.
            if len(stack)>1 and stack[-2]=='row' and not len(e):
                for v in (e.text,e.get('fmt')):
                    if not v:continue
                    if tag in expected:fields.setdefault(tag,set()).add(v)
                    if token and v.startswith('v2 cap='+token+' ') and MARK.fullmatch(v):literal=True
            if core and tag=='processID' and len(stack)>1 and stack[-2]=='row':
                # Limit to direct decimal scalar fields, with no lookup through references.
                values={v.strip() for v in (e.text,e.get('fmt')) if v and v.strip()}
                if len(e) or 'ref' in e.attrib or not values:
                    fields_pid.add('opaque')
                for v in values:
                    fields_pid.add(v if re.fullmatch('[1-9][0-9]{0,9}',v) else 'opaque')
            if core and tag=='row':
                key=('absent' if not fields_pid else
                     'unreadable' if len(fields_pid)!=1 or 'opaque' in fields_pid or type(pid) is not int or pid<=0 else
                     'same' if fields_pid=={str(pid)} else 'different')
                pid_counts[key]+=1
            if core and tag=='row' and not len(e) and not e.attrib and not (e.text or '').strip():
                hollow+=1
            if tag=='row' and literal:
                if any(v!={expected[k]} for k,v in fields.items()):conflicts+=1
                elif len(fields)==len(expected):flat+=1
            if token and 'v2 cap='+token in (e.tail or ''):tail+=1
            stack.pop();e.clear()
    code=('NODE_COUNT' if nodes!=1 else 'ECHO' if echo not in ACCEPT else
          'OUTSIDE' if outside else 'NESTED' if nested else 'WRAPPED' if wrapped else
          'ROW_COUNT' if count!=t['rows'] or bool(count)!=(t['status']=='rows') else
          'TAIL' if tail else 'SIBLING_CONFLICT' if conflicts else 'OK')
    out=dict(code=code,nodes=nodes,echo=echo,rows=count,outside=outside,nested=nested,wrapped=wrapped,tail=tail,conflicts=conflicts,flat=flat)
    if shape is not None:out['selector_shape']=shape
    out['columns']=columns.result()
    out['visible_rows']=dict(visible)
    out['declaration']='DIFFERENT' if different or declarations>1 else 'MATCH' if declarations else 'ABSENT'
    if code=='OK' and (out['declaration']=='DIFFERENT' or (echo=='POSITIONAL' and not declarations)):
        out['code']='SCHEMA_DIFFERENCE'
    # A content-free row alone cannot qualify the export. An opaque row still proves no device attribution.
    if core:
        out['direct_pid_literals']=pid_counts
    if hollow:
        out['empty_elements']=hollow
        if code=='OK' and hollow==count:out['code']='EMPTY_ELEMENTS_ONLY'
    if token and family(t['schema']) in ('os','os_args') and not nested:
        # Even with a bad echo keep a separate UNBOUND occurrence count.
        try:
            a=screen(d,{t['file']:(t['schema'],count)},token)
            out['field_hits']=a['marker_distinct']
        except Exception:out['field_scan_failed']=True
    return out


def xml_snapshot(d,tables,r,receipt,sha,toc=None):
    tok=receipt.get('capture')
    if type(tok)!=str or not re.fullmatch('[0-9a-f]{32}',tok):tok=None
    for t,row in zip(tables,r['tables'],strict=True):
        if row['ordinal']!=t['toc_ordinal']:raise Stop('CONFLICT')
        if row['family'] not in PRIMARY or t['status'] not in ('rows','empty'):continue
        try:a=inspect_primary(d,t,tok,receipt.get('producer_pid'),sha,toc)
        except Exception as e:a=dict(code=category(e))
        row['audit']=a
        if a['code']!='OK':
            r.setdefault('first_xml_fault',dict(ordinal=row['ordinal'],code=a['code']))
    r['core_export_rows']=sum(t.get('rows',0) for t in tables if
        family(t['schema'])=='coreml' and t['status'] in ('rows','empty'))



def diagnose(d,trace,receipt,observer,j,census,inventory,save,stream,sha,profile='primary'):
    """Independent lanes on one saved capture. All omissions keep strict eligibility closed."""
    if profile not in ('primary','full'):raise ValueError('bad profile')
    r=j.data;r.update(profile=profile,budget_ms=180000,secondary_ms=150000,coverage='UNKNOWN',stream='UNKNOWN',
             live_match=observer.get('matched') is True,live_alive=observer.get('alive_after') is True)
    obs=d/'observer-private'
    j.mark('OBSERVER_INVENTORY')
    try:
        index=dict(observer=observer,observer_files=inventory(obs,obs))
    except Exception as e:
        index=dict(observer=observer,observer_files={})
        r.update(stream='INVENTORY_ERROR',stream_reason=category(e))
    else:
        j.mark('OBSERVER_REPLAY')
        if index['observer_files']:
            from observer_census import observe
            try:r['observer_screen']=observe(d,index,receipt,paired=False)
            except Exception as e:r['observer_screen']=dict(state='UNAVAILABLE',reason=category(e))
            j.flush()
        try:
            r.update(stream_endpoints=stream(d,index,receipt),process_matches_observer=True,stream='MATCHED')
            if r.get('observer_screen',{}).get('state')!='STRUCTURE_ONLY':r['stream']='COHORT_CONFLICT'
        except Exception as e:r.update(stream='REPLAY_ERROR',stream_reason=category(e))
    j.flush()
    if not trace.is_dir() or trace.is_symlink():
        j.mark('RECORD_CHECK');raise Stop('NO_TRACE')
    j.mark('CENSUS')
    idx=census(d,trace,seconds=180,journal=j,profile=profile,secondary=150)
    idx.update(index)
    # Preserve the exported counts before any fatal bind, including on partial coverage.
    j.mark('EXPORT_AUDIT')
    # A provisional TOC for diagnostics only. Verify it afresh before any bind.
    toc=None
    if idx['status']=='enumerated' and sha(d/'toc.xml')==idx['toc_sha256']:
        toc=ET.parse(d/'toc.xml').getroot()
    xml_snapshot(d,idx['tables'],r,receipt,sha,toc)
    j.mark('INDEX_WRITE')
    save(d/'index.json',idx)
    j.mark('INDEX_READ')
    if json.loads((d/'index.json').read_bytes())!=idx:raise Stop('DATA_CHANGED')
    if idx['status']!='enumerated':
        j.mark({'toc_failed':'TOC_EXPORT','toc_parse_failed':'TOC_PARSE',
                'no_tables_discovered':'TOC_ENUM'}.get(idx['status'],'TOC_ENUM'))
        if idx['status']=='toc_parse_failed':raise ET.ParseError()
        raise Stop('NO_TABLES' if idx['status']=='no_tables_discovered' else 'NO_TOC')
    j.mark('TOC_DIGEST')
    if sha(d/'toc.xml')!=idx['toc_sha256']:raise Stop('TOC_CHANGED')
    j.mark('TOC_PARSE_RECHECK')
    root=ET.parse(d/'toc.xml').getroot()
    j.mark('TOC_INSTANCES')
    tables=idx['tables']
    if any(t['status']=='unrecognized_schema' for t in tables):raise Stop('UNSUPPORTED_SELECTOR')
    verify_instances(root,tables)
    if len(list(root.iter('run')))!=1:raise Stop('AMBIGUOUS_RUN')
    j.mark('TABLE_COVERAGE')
    primary=[t for t in tables if family(t['schema']) in PRIMARY]
    incomplete=[t for t in tables if t['status'] not in ('rows','empty','outside_filter')]
    has_os=any(family(t['schema']) in ('os','os_args') for t in primary)
    has_core=any(family(t['schema'])=='coreml' for t in primary)
    r.update(marker_table_present=has_os,coreml_table_present=has_core,coverage='PARTIAL' if incomplete else 'SELECTED_ONLY',
             omissions=dict(Counter(t['status'] for t in incomplete)),
             excluded=sum(t['status']=='outside_filter' for t in tables),
             primary_complete=has_os and has_core and not any(t in primary for t in incomplete))
    j.flush()
    if any(t in primary for t in incomplete):raise Stop('COVERAGE')
    if not has_os:raise Stop('NO_MARKER_TABLE')
    # Preserve a primary screen even if ancillary work failed. Never alter the original index.
    j.mark('PRIMARY_BIND')
    def bind(data,strict):
        progress={}
        try:return xml_bind(d,data,require_selector_echo=strict,progress=progress,hosted_toc=root)
        except Exception:
            r['bind_failure']=progress
            raise
    view=bind({'tables':primary},False)
    if any(t.get('audit',{}).get('code') not in (None,'OK','ECHO') for t in r['tables']):
        raise Stop('UNBOUND_ROW')
    j.mark('SELECTOR_ECHO')
    r['primary_selector_echo']=echoes=not any('audit' in t and t['audit'].get('echo') not in ACCEPT for t in r['tables'])
    if not echoes:raise Stop('MISSING_SELECTOR')
    if r.get('producer_error') and not receipt.get('capture'):
        j.mark('RECEIPT');raise Stop('CONFLICT')
    j.mark('ROW_SCREEN')
    loc=[]
    r.update(screen(d,view,receipt['capture'],locators=loc))
    r.update(row_counts={k:v['observed_rows'] for k,v in family_table(primary).items() if k in PRIMARY})
    j.mark('LOCATOR_WRITE')
    save(d/'private-row-locations.json',loc)
    if incomplete:
        j.mark('TABLE_COVERAGE');raise Stop('COVERAGE')
    j.mark('XML_BIND')
    bind(idx,True)
    if not complete(r):
        # Explanation is independent of strict qualification and only emitted on failure.
        j.mark('ROW_SCREEN')
        try:
            from marker_explain import explain
            r['marker_explanation']=explain(d,primary,receipt['capture'],root,sha)
        except Exception as e:r['marker_explanation']=dict(state='UNAVAILABLE',reason=category(e))
        raise Stop('ROW_LITERAL_GAP')
    j.mark('COREML_ROWS')
    if not has_core:raise Stop('NO_COREML_TABLE')
    if not r['row_counts']['coreml']:raise Stop('NO_COREML_ROWS')
    if r['stream']=='MATCHED' and 'observer_screen' in r:
        j.mark('OBSERVER_RECHECK')
        r['observer_unchanged']=inventory(obs,obs)==index['observer_files']
        if not r['observer_unchanged']:raise Stop('DATA_CHANGED')
        if r['observer_screen']['state']!='STRUCTURE_ONLY':
            r['stream']='COHORT_CONFLICT'
    if r['stream']!='MATCHED':
        j.mark('OBSERVER_INVENTORY' if r['stream']=='INVENTORY_ERROR' else 'OBSERVER_REPLAY')
        raise Stop('OBSERVER_FAILURE')
    if r.get('producer_error'):
        j.mark(r['producer_error']['stage']);raise Stop('CONFLICT')
    j.done()
