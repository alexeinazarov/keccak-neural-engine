"""Private, read-only corroboration from already-exported CPU sample tables.

Apple Xcode 14.3 release notes document xctrace frame addresses and optional
symbols; WWDC25 session 308 shows signpost-window sampling. Perfetto's
instruments_xml_tokenizer.cc documents typed sample-time/thread/process and
backtrace/frame/binary, including same-file refs. This does not substitute for
Core ML Activity events, a request/device link, or elapsed-time calibration.
"""
from pathlib import Path
import re
import xml.etree.ElementTree as ET
from native_intervals import _resolve,_process_pid,_field,_number,MAX_IDS
from witness_v2 import verify_instances,xml_bind

SCHEMAS=('time-profile','cpu-profile')
MAX_BYTES=16*1024**2
MAX_TABLES=8
MAX_ROWS=32768
MAX_ELEMENTS=500000
COREML_PATHS=frozenset(('/System/Library/Frameworks/CoreML.framework/CoreML',
                        '/System/Library/Frameworks/CoreML.framework/Versions/A/CoreML'))
# Public Objective-C MLModel prediction selectors. A symbol with this spelling
# inside the known framework image is evidence of a sampled stack frame, not
# an assertion about the actual function return or all prediction operations.
SELECTOR=re.compile(r'-\[[A-Za-z0-9_$.]+ predictionFromFeatures:(?:options:)?error:\]')
COUNTS=('rows_checked','pid_both_match','pid_other','pid_conflict','pid_unresolved',
        'thread_only_pid_match','sample_time_unresolved','same_pid_stack_unresolved',
        'same_pid_coreml_image','same_pid_coreml_name_only','same_pid_coreml_top_frame',
        'same_pid_prediction_selector','raw_inside_samples_all_pid_states','same_pid_raw_inside',
        'same_pid_coreml_image_running_spelling','same_pid_coreml_image_raw_inside',
        'same_pid_prediction_selector_raw_inside','raw_inside_calls_with_coreml_image',
        'raw_inside_calls_with_prediction_selector')


def require(ok):
    if not ok:raise ValueError('unsupported CPU sample evidence')


def base():
    return dict(state='UNAVAILABLE',scope='SAME_CAPTURE_CPU_STACK_SAMPLES_ONLY',
        raw_time_relation='NOT_COMPARABLE',unit_equivalence='NOT_ESTABLISHED',
        epoch_equivalence='NOT_ESTABLISHED',event_loss='UNKNOWN',placement='UNRESOLVED',
        request_device_link='UNVERIFIED',coreml_activity_rows='NOT_INFERRED',projections=[])


def bounded_file(path,sha,expected):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=MAX_BYTES
            and sha(path)==expected)


def declared(schema,name):
    # Supported observed mnemonics only, never infer position from a tag.
    require(schema.tag=='schema' and schema.get('name')==name and 1<=len(schema)<=64)
    cols={}
    types={}
    for i,c in enumerate(schema):
        require(c.tag=='col')
        m=c.findall('mnemonic');k=c.findall('engineering-type')
        require(len(m)==1 and not len(m[0]) and
                re.fullmatch('[A-Za-z0-9._-]{1,128}',m[0].text or '') and len(k)<=1
                and (not k or not len(k[0])))
        col=m[0].text
        require(col not in cols)
        cols[col]=i
        types[col]=k[0].text if k else None
    require('time' in cols and 'thread' in cols and
            types['time'] in (None,'sample-time') and types['thread'] in (None,'thread'))
    if 'process' in cols:require(types['process'] in (None,'process'))
    if 'thread-state' in cols:require(types['thread-state'] in (None,'thread-state'))
    stack=[c for c in ('stack','backtrace') if c in cols]
    require(len(stack)==1 and types[stack[0]] in (None,'backtrace','tagged-backtrace','text-backtrace'))
    return cols,stack[0]


def register_cpu(element,ids,roles,role,depth=0):
    """Same-file closed refs, plus structural role equality for used fields."""
    require(depth<=64 and not (element.tail or '').strip())
    good=element.tag in ({'backtrace','tagged-backtrace'} if role=='stack' else {role})
    active=role if good else None
    if 'ref' in element.attrib:
        _resolve(element,ids)
        if active is not None:require(roles.get(element.get('ref'))==active)
        return
    if len(element):
        require(not (element.text or '').strip())
    for child in element:
        child_role=None
        if active=='thread' and child.tag=='process':child_role='process'
        if active=='process' and child.tag=='pid':child_role='pid'
        if active=='stack' and child.tag=='frame':child_role='frame'
        if active=='frame' and child.tag=='binary':child_role='binary'
        register_cpu(child,ids,roles,child_role,depth+1)
    if 'id' in element.attrib:
        key=element.get('id');_number(key)
        require(key not in ids and len(ids)<MAX_IDS)
        ids[key]=element
        roles[key]=active


def pid_value(element,ids):
    try:return _process_pid(element,ids)
    except (ValueError,TypeError,KeyError):return None


def thread_pid(element,ids):
    if element.tag!='thread':return None
    p=element.findall('process')
    return pid_value(p[0],ids) if len(p)==1 else None


def sample_stack(stack,ids):
    # Require direct frame/binary roles, recognized typed objects and exact
    # canonical framework path. Never match arbitrary names or path substring.
    # Older unsymbolicated raw-address layouts remain unresolved.
    if stack.tag not in ('backtrace','tagged-backtrace') or not len(stack):
        return None
    if len(stack)>512 or any(f.tag!='frame' for f in stack):
        return None
    image=name_hint=top=selector=False
    known=False
    for i,f0 in enumerate(stack):
        f=_resolve(f0,ids)
        bins=f.findall('binary')
        if len(bins)!=1:continue
        binary=_resolve(bins[0],ids)
        require(not len(binary))
        path=binary.get('path')
        name=binary.get('name')
        if path is not None:known=True
        if name=='CoreML' and path in COREML_PATHS:
            image=True
            top|=i==0
            selector|=bool(SELECTOR.fullmatch(f.get('name','')))
        elif name=='CoreML' and not path:
            name_hint=True
    return (image,name_hint,top,selector,known)


def windows(roster,clock):
    if not isinstance(clock,dict) or clock.get('state')!='RAW_NUMERIC_EQUALITY' or clock.get('all_projections_compared') is not True:
        return ()
    require(type(roster) is dict and set(roster)==set(range(32)))
    out=tuple(roster[i] for i in range(32))
    require(all(type(p) in (tuple,list) and len(p)==2 and
                all(type(v) is int and 0<=v<2**64 for v in p) and p[0]<p[1] for p in out)
            and all(a[1]<=b[0] for a,b in zip(out,out[1:])))
    return out


# Only recognized schema roles, never untrusted values or column titles.
PUBLIC_ROLES=frozenset(('time','sample-time','thread','process','core','thread-state',
    'weight','stack','backtrace','tagged-backtrace','text-backtrace','cpu','timestamp',
    'sample-weight','running-state','thread-id','process-id','uint64','duration','event-time'))


def column_shape(schema):
    def safe(xs):
        if not xs:return 'ABSENT'
        if len(xs)==1 and not len(xs[0]) and xs[0].text in PUBLIC_ROLES:
            return xs[0].text.upper().replace('-','_')
        return 'OTHER'
    if schema.tag!='schema' or len(schema)>64:return []
    return [[safe(c.findall('mnemonic')),safe(c.findall('engineering-type'))] for c in schema]


def sample_table(folder,item,root,sha,pid,ranges,progress):
    n=item.get('rows');ordinal=item['toc_ordinal']
    report=dict(ordinal=ordinal,schema=item['schema'],state='UNAVAILABLE',rows=n if type(n) is int and 0<=n<=MAX_ROWS else None)
    if item.get('status') not in ('rows','empty'):
        return dict(report,state='NOT_EXPORTED')
    if report['rows'] is None:return dict(report,state='SCOPE_LIMIT')
    name=item.get('file')
    require(type(name) is str and re.fullmatch(r'table-[0-9]+\.xml',name))
    p=folder/name
    bounded_file(p,sha,item['sha256'])
    # The caller binds every same-schema instance together; this parser never
    # accepts a table solely because its schema name or row count matches.
    progress['stage']='XML'
    doc=ET.parse(p).getroot()
    require(doc.tag=='trace-query-result' and len(doc)==1 and doc[0].tag=='node')
    node=doc[0];require(len(node)>0)
    if n==0:
        require(len(node)==1 and node[0].tag=='schema' and node[0].get('name')==item['schema'])
        return dict(report,state='EMPTY')
    progress['stage']='COLUMNS'
    progress['layout']=column_shape(node[0])
    report['layout']=progress['layout']
    cols,stack_col=declared(node[0],item['schema'])
    require(len(node)-1==n)
    ids={};roles={};counts=dict.fromkeys(COUNTS,0)
    # Schema/structural IDs cannot define an approved field. Reject
    # collisions instead of silently creating another intern namespace.
    require(not any('id' in e.attrib or 'ref' in e.attrib for e in (doc,node)))
    progress['stage']='DECLARATION_IDS'
    register_cpu(node[0],ids,roles,None)
    by_pos={cols['time']:'sample-time',cols['thread']:'thread',cols[stack_col]:'stack'}
    for col in ('process','thread-state'):
        if col in cols:by_pos[cols[col]]=col
    img_calls=set();sel_calls=set()
    elements=0
    for row in node[1:]:
        progress['stage']='ROW'
        require(row.tag=='row' and len(row)==len(cols) and not (row.text or '').strip())
        resolved=[]
        require('id' not in row.attrib and 'ref' not in row.attrib)
        progress['stage']='FIELDS_AND_REFERENCES'
        for pos,cell in enumerate(row):
            # All definitions have to precede reference use, in this file only.
            require(not (cell.tail or '').strip())
            elements+=sum(1 for _ in cell.iter())
            require(elements<=MAX_ELEMENTS)
            resolved.append(_resolve(cell,ids))
            register_cpu(cell,ids,roles,by_pos.get(pos))
        def val(col):return resolved[cols[col]]
        counts['rows_checked']+=1
        direct=pid_value(val('process'),ids) if 'process' in cols else None
        thread=thread_pid(val('thread'),ids)
        if direct is not None and thread is not None:
            relation='pid_conflict' if direct!=thread else 'pid_both_match' if direct==pid else 'pid_other'
        else:
            relation='pid_unresolved'
            if direct is None and thread==pid:counts['thread_only_pid_match']+=1
        counts[relation]+=1
        try:timestamp=_number(_field(val('time'),ids,{'sample-time'}))
        except (ValueError,TypeError,KeyError):
            timestamp=None;counts['sample_time_unresolved']+=1
        # Both raw PID paths must agree with the workload; a raw-time
        # coincidence or matching symbol alone never supplies process identity.
        i=next((i for i,(a,b) in enumerate(ranges) if timestamp is not None and a<timestamp<b),None)
        counts['raw_inside_samples_all_pid_states']+=int(i is not None)
        if relation!='pid_both_match':continue
        counts['same_pid_raw_inside']+=int(i is not None)
        progress['stage']='BACKTRACE'
        stack=sample_stack(val(stack_col),ids)
        if stack is None:
            counts['same_pid_stack_unresolved']+=1
            continue
        image,hint,top,selector,known=stack
        counts['same_pid_stack_unresolved']+=int(not known)
        counts['same_pid_coreml_image']+=int(image)
        counts['same_pid_coreml_name_only']+=int(hint and not image)
        counts['same_pid_coreml_top_frame']+=int(top)
        counts['same_pid_prediction_selector']+=int(selector)
        if image and 'thread-state' in cols:
            try:running=_field(val('thread-state'),ids,{'thread-state'})=='Running'
            except (ValueError,TypeError,KeyError):running=False
            counts['same_pid_coreml_image_running_spelling']+=int(running)
        if i is not None:
            if image:counts['same_pid_coreml_image_raw_inside']+=1;img_calls.add(i)
            if selector:counts['same_pid_prediction_selector_raw_inside']+=1;sel_calls.add(i)
    progress['stage']='FINAL_CHECK'
    counts['raw_inside_calls_with_coreml_image']=len(img_calls)
    counts['raw_inside_calls_with_prediction_selector']=len(sel_calls)
    bounded_file(p,sha,item['sha256'])
    return dict(report,**counts,state='SAMPLE_COUNTS_ONLY')


def inspect_cpu_samples(folder,idx,receipt,sha,roster,clock):
    """Bounded diagnostic of retained bytes; failures are separate from gates."""
    out=base()
    try:
        folder=Path(folder)
        pid=receipt.get('producer_pid')
        require(type(pid) is int and 0<pid<2**31)
        ranges=windows(roster,clock)
        if ranges:out['raw_time_relation']='NUMERIC_WITHIN_BOUND_MARKER_INTERVALS_ONLY'
        require(type(idx) is dict and idx.get('status')=='enumerated')
        toc=folder/'toc.xml'
        bounded_file(toc,sha,idx['toc_sha256'])
        root=ET.parse(toc).getroot()
        require(root.tag=='trace-toc' and len(list(root.iter('run')))==1)
        verify_instances(root,idx['tables'])
        selected=[t for t in idx['tables'] if t.get('schema') in SCHEMAS]
        if not selected:return dict(out,state='NOT_LISTED')
        if len(selected)>MAX_TABLES:return dict(out,state='SCOPE_LIMIT')
        for schema in SCHEMAS:
            cohort=[t for t in selected if t['schema']==schema]
            if not cohort:continue
            # Verify same-schema instance multiplicity collectively. Do not
            # discard a partially failed cohort and qualify another projection.
            try:
                if all(t.get('status') in ('rows','empty') for t in cohort):
                    total=0
                    for t in cohort:
                        name=t.get('file')
                        require(type(name) is str and re.fullmatch(r'table-[0-9]+\.xml',name))
                        path=folder/name
                        bounded_file(path,sha,t['sha256'])
                        total+=path.stat().st_size
                    require(total<=MAX_BYTES)
                    xml_bind(folder,dict(tables=cohort),require_selector_echo=True,hosted_toc=root)
                    for t in cohort:
                        progress={'stage':'FILE'}
                        try:r=sample_table(folder,t,root,sha,pid,ranges,progress)
                        except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError,ET.ParseError,RecursionError):
                            r=dict(ordinal=t['toc_ordinal'],schema=schema,state='UNSUPPORTED_OR_INVALID',**progress)
                        out['projections'].append(r)
                else:
                    for t in cohort:
                        out['projections'].append(dict(ordinal=t['toc_ordinal'],schema=schema,state='COHORT_NOT_EXPORTED'))
            except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError,ET.ParseError,RecursionError):
                for t in cohort:
                    out['projections'].append(dict(ordinal=t['toc_ordinal'],schema=schema,state='UNBOUND_COHORT'))
        bounded_file(toc,sha,idx['toc_sha256'])
        out['state']='OBSERVED_DIAGNOSTIC_ONLY'
        return out
    except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError,ET.ParseError,RecursionError):
        return base()
