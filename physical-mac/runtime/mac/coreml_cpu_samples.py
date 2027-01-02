"""Private, read-only corroboration from already-exported CPU sample tables.

Apple Xcode 14.3 release notes document xctrace frame addresses and optional
symbols; WWDC25 session 308 shows signpost-window sampling. Perfetto's
instruments_xml_tokenizer.cc documents typed sample-time/thread/process and
backtrace/frame/binary, including same-file refs. This does not substitute for
Core ML Activity events, a request/device link, or elapsed-time calibration.
"""
from collections import Counter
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
    # One bounded linear scan, not a rescan for each child.
    direct_frame_list=active=='stack' and all(x.tag=='frame' for x in element)
    for child in element:
        child_role=None
        if active=='thread' and child.tag=='process':child_role='process'
        if active=='process' and child.tag=='pid':child_role='pid'
        # Direct frame lists are observed in Xcode 27.1. A single explicit
        # backtrace inside tagged-backtrace is also present in the independent
        # ocaml-xctrace source fixture; no arbitrary recursive frame search.
        if direct_frame_list and child.tag=='frame':
            child_role='frame'
        if (active=='stack' and element.tag=='tagged-backtrace' and len(element)==1
                and child.tag=='backtrace'):
            child_role='stack'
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


# These labels are fixed, not copied from raw XML, attributes or symbols.
# Direct-frame form, stack/frame/binary references, truncation and sentinels:
# https://github.com/callstack/agent-device/commit/01923482c02bc6855b69b8ab23f57985983f2ca5
# Single explicit backtrace wrapper (synthetic primary source fixture):
# https://tangled.org/gazagnaire.org/monopampam/commit/9c0f96236c92ad333c34579e1b2e2315ea8b3901
# Neither establishes the actual shape of the missing private #50 export.
STACK_TAGS={'backtrace':'BACKTRACE','tagged-backtrace':'TAGGED_BACKTRACE','sentinel':'SENTINEL'}
SHAPE_ROLES={'backtrace':'BACKTRACE','tagged-backtrace':'TAGGED_BACKTRACE',
             'frame':'FRAME','binary':'BINARY','sentinel':'SENTINEL'}
STACK_FORMS=('REFERENCE','WRAPPED_REFERENCE','SENTINEL','EMPTY','OTHER_ROOT',
    'DIRECT_FRAMES','WRAPPED_FRAMES','DIRECT_EMPTY','WRAPPED_EMPTY',
    'DIRECT_FRAME_LIMIT','WRAPPED_FRAME_LIMIT','DIRECT_RAW_ADDRESS_LAYOUT','WRAPPED_RAW_ADDRESS_LAYOUT',
    'DIRECT_MIXED_OR_OTHER_CHILDREN','WRAPPED_MIXED_OR_OTHER_CHILDREN')
STACK_UNRESOLVED_REASONS=(*STACK_FORMS,'NO_SINGLE_DIRECT_BINARY','NO_NONEMPTY_IMAGE_PATH')



def shape(stack,ids=None):
    """Return a fixed structural form and an exact frame container or None.

    ids=None is the unbound, raw XML shape pass; never dereference there.
    The parser's separately registered closed, role-matched refs may be
    consulted by the same-PID evidence pass only.
    """
    if ids is None and 'ref' in stack.attrib:return 'REFERENCE',None
    if stack.tag=='sentinel' and not len(stack) and not (stack.text or '').strip():return 'SENTINEL',None
    if stack.tag not in ('backtrace','tagged-backtrace'):return 'OTHER_ROOT',None
    if not len(stack):return 'EMPTY',None
    wrapped=stack.tag=='tagged-backtrace' and len(stack)==1 and stack[0].tag=='backtrace'
    frames=stack[0] if wrapped else stack
    if wrapped and 'ref' in frames.attrib:
        if ids is None:return 'WRAPPED_REFERENCE',None
        frames=_resolve(frames,ids)
    prefix='WRAPPED_' if wrapped else 'DIRECT_'
    if not len(frames):return prefix+'EMPTY',None
    if all(f.tag=='frame' for f in frames):
        if len(frames)>512:return prefix+'FRAME_LIMIT',None
        return prefix+'FRAMES',frames
    if all(f.tag in ('text-address','text-addresses','process') for f in frames):
        return prefix+'RAW_ADDRESS_LAYOUT',None
    return prefix+'MIXED_OR_OTHER_CHILDREN',None


def raw_stack_census(node,cols,stack_col):
    """A bounded predecode shape count, not ownership or decoded stack evidence.

    Kept even if later role/ID validation fails. No arbitrary tag name,
    attribute value, symbol, identifier, or per-row position is emitted.
    """
    out=dict(state='RAW_SHAPE_ONLY',rows=0,width_mismatch=0,root_tags={},forms={},
             rows_with_id={},rows_with_ref={},rows_with_truncated_yes=0,
             rows_with_truncated_other=0,rows_with_unclassified_child=0)
    tags=Counter();forms=Counter();ids=Counter();refs=Counter()
    elements=0
    for row in node[1:]:
        if row.tag!='row' or len(row)!=len(cols):out['width_mismatch']+=1;continue
        stack=row[cols[stack_col]]
        out['rows']+=1;tags[STACK_TAGS.get(stack.tag,'OTHER')]+=1
        form,_=shape(stack)
        forms[form]+=1
        seen_id=set();seen_ref=set();truncated=False;truncated_other=False;other=False
        for e in stack.iter():
            elements+=1
            if elements>MAX_ELEMENTS:return dict(state='SCOPE_LIMIT')
            role=SHAPE_ROLES.get(e.tag,'OTHER')
            if 'id' in e.attrib:seen_id.add(role)
            if 'ref' in e.attrib:seen_ref.add(role)
            if e.get('truncated')=='YES':truncated=True
            elif 'truncated' in e.attrib:truncated_other=True
            if role=='OTHER':other=True
        ids.update(seen_id);refs.update(seen_ref)
        out['rows_with_truncated_yes']+=int(truncated)
        out['rows_with_truncated_other']+=int(truncated_other)
        out['rows_with_unclassified_child']+=int(other)
    out.update(root_tags=dict(tags),forms=dict(forms),rows_with_id=dict(ids),rows_with_ref=dict(refs))
    return out


# A supplemental, non-qualifying view. A tagged stack can have a named
# backtrace child AND other children. Keep this out of sample_stack: even
# one opaque sibling means we do not claim a complete decoded stack.
_AUX_ROLES=frozenset(('thread','process','pid','tid','tag','tags','tagged-backtrace',
    'backtrace','frame','binary','symbol','category','subsystem','weight','sentinel',
    'string','uint32','uint64','int32','int64','thread-state','address','text-address',
    'library','image','name','identifier','os-signpost-identifier','event-time','sample-time'))


class AdditionalFrames:
    """Trace only declared STACK → unique direct backtrace → frame → binary.

    Input references already passed the main reader's same-file/closed
    definition checks. Independently validate the role of each target in
    this path; never accept frames defined inside a sibling or other column.
    The report describes literal contents, not the meaning of sibling tags.
    """
    def __init__(self):
        self.approved={};self.seen=Counter();self.siblings=Counter()
        self.sizes=Counter();self.inside=set();self.selectors=set()
        self.paths=Counter();self.nodes=0;self.overflow=False

    def use(self,el,role,ids):
        obj=_resolve(el,ids)
        if 'ref' in el.attrib:
            require(self.approved.get(id(obj),self.pending.get(id(obj)))==role)
        else:
            require(obj.tag==role)
            self.pending[id(obj)]=role
        return obj

    def read(self,raw,ids):
        stack=self.use(raw,'tagged-backtrace',ids)
        self.nodes+=len(stack)
        require(self.nodes<=MAX_ELEMENTS)
        if not 2<=len(stack)<=16:return 'NOT_MIXED',None
        choices=stack.findall('backtrace')
        if len(choices)!=1:return 'NO_SINGLE_DIRECT_BACKTRACE',None
        side=[v for v in stack if v is not choices[0]]
        self.sizes[str(len(side))]+=1
        for tag in {w.tag if w.tag in _AUX_ROLES else 'other' for w in side}:
            self.siblings[tag.upper().replace('-','_')]+=1
        forbidden={'frame','binary','backtrace','tagged-backtrace','sentinel','text-address','image','library'}
        for sibling in side:
            value=_resolve(sibling,ids)
            if value.tag in ('thread','process','pid','tid'):return 'EXTRA_IDENTITY',None
            for x in value.iter():
                self.nodes+=1
                require(self.nodes<=MAX_ELEMENTS)
                # A second frame-bearing branch, even via an alias, is
                # ambiguous. Nested opaque references are never expanded.
                if x.tag in ('thread','process','pid','tid'):return 'EXTRA_IDENTITY',None
                if x.tag in forbidden or (x is not value and 'ref' in x.attrib):
                    return 'AMBIGUOUS_SIBLING',None
        frames=self.use(choices[0],'backtrace',ids)
        if not 1<=len(frames)<=512 or any(v.tag!='frame' for v in frames):
            return 'NO_DIRECT_FRAME_LIST',None
        image=selector=path=hint=False
        for v in frames:
            f=self.use(v,'frame',ids)
            self.nodes+=len(f)+1
            require(self.nodes<=MAX_ELEMENTS)
            binaries=f.findall('binary')
            if len(binaries)>1:return 'AMBIGUOUS_BINARY',None
            if not binaries:continue
            binary=self.use(binaries[0],'binary',ids)
            require(not len(binary))
            p=binary.get('path')
            path|=bool(p)
            if binary.get('name')!='CoreML':continue
            if p not in COREML_PATHS:
                hint=True
                continue
            image=True
            selector|=SELECTOR.fullmatch(f.get('name','')) is not None
        return 'LITERAL_FRAME_LIST',(path,image,selector,hint)

    def visit(self,raw,ids,same,window):
        if self.overflow or raw.tag!='tagged-backtrace':return
        # Register direct definitions for all rows, but never count a row
        # unless both source PID paths identify this run's process.
        self.pending={}
        try:
            state,values=self.read(raw,ids)
            if values is not None:self.approved.update(self.pending)
        except (ValueError,TypeError,KeyError,AttributeError,RecursionError):
            if self.nodes>MAX_ELEMENTS:
                self.overflow=True
                return
            state,values='UNRESOLVED_ROLE_OR_REF',None
        if not same:return
        self.seen[state]+=1
        if values is None:return
        path,image,selector,hint=values
        for k,b in [('with_image_path',path),('coreml_path',image),
                    ('prediction_selector',selector),('unconfirmed_name',hint and not image),
                    ('inside_any_window',window is not None),
                    ('coreml_path_inside',image and window is not None),
                    ('selector_inside',selector and window is not None)]:
            self.paths[k]+=int(b)
        if window is not None and image:self.inside.add(window)
        if window is not None and selector:self.selectors.add(window)

    def report(self):
        if self.overflow:return dict(state='SCOPE_LIMIT')
        return dict(state='LITERAL_CONTENT_ONLY',scope='NOT_STACK_ATTRIBUTION_OR_DEVICE_EVIDENCE',
          sibling_tags_all_rows=dict(self.siblings),sibling_counts_all_rows=dict(self.sizes),
          same_pid_forms=dict(self.seen),same_pid_counts=dict(self.paths),
          raw_windows_with_image=len(self.inside),raw_windows_with_selector=len(self.selectors))


def sample_stack(stack,ids,stats):
    # Exact direct frame/binary roles, recognized typed objects and canonical
    # framework path. A sentinel NEVER borrows a previous stack.
    form,frames=shape(stack,ids)
    stats['forms'][form]+=1
    if frames is None:
        stats['unresolved'][form]+=1
        return None
    if stack.get('truncated')=='YES' or frames.get('truncated')=='YES':
        stats['detail_rows']['TRUNCATED_YES']+=1
    image=name_hint=top=selector=False
    known=False;single_binary=False;details=set()
    for i,f0 in enumerate(frames):
        if 'ref' in f0.attrib:details.add('FRAME_REFERENCE')
        f=_resolve(f0,ids)
        bins=f.findall('binary')
        if len(bins)!=1:
            details.add('NO_DIRECT_BINARY' if not bins else 'MULTIPLE_DIRECT_BINARIES')
            continue
        single_binary=True
        if 'ref' in bins[0].attrib:details.add('BINARY_REFERENCE')
        binary=_resolve(bins[0],ids)
        require(not len(binary))
        path=binary.get('path')
        name=binary.get('name')
        if path:
            known=True
            details.add('NONEMPTY_IMAGE_PATH')
        else:
            details.add('IMAGE_PATH_ABSENT' if path is None else 'IMAGE_PATH_EMPTY')
        if not name:details.add('BINARY_NAME_ABSENT_OR_EMPTY')
        if name=='CoreML' and path in COREML_PATHS:
            image=True
            top|=i==0
            selector|=bool(SELECTOR.fullmatch(f.get('name','')))
        elif name=='CoreML' and not path:
            name_hint=True
        elif name=='CoreML':
            details.add('COREML_NAME_OTHER_PATH')
    stats['detail_rows'].update(details)
    if not known:
        stats['unresolved']['NO_SINGLE_DIRECT_BINARY' if not single_binary else 'NO_NONEMPTY_IMAGE_PATH']+=1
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
    # This first pass only records safe literal shapes. It cannot supply any
    # frame/PID/time attribution and survives subsequent invalid references.
    progress['stage']='RAW_STACK_SHAPE'
    progress['raw_stack_shape']=raw_stack_census(node,cols,stack_col)
    report['raw_stack_shape']=progress['raw_stack_shape']
    ids={};roles={};counts=dict.fromkeys(COUNTS,0)
    stack_stats={k:Counter() for k in ('forms','unresolved','detail_rows')}
    # Schema/structural IDs cannot define an approved field. Reject
    # collisions instead of silently creating another intern namespace.
    require(not any('id' in e.attrib or 'ref' in e.attrib for e in (doc,node)))
    progress['stage']='DECLARATION_IDS'
    register_cpu(node[0],ids,roles,None)
    by_pos={cols['time']:'sample-time',cols['thread']:'thread',cols[stack_col]:'stack'}
    for col in ('process','thread-state'):
        if col in cols:by_pos[cols[col]]=col
    extra=AdditionalFrames()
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
        try:extra.visit(row[cols[stack_col]],ids,relation=='pid_both_match',i)
        except Exception:extra.overflow=True
        if relation!='pid_both_match':continue
        counts['same_pid_raw_inside']+=int(i is not None)
        progress['stage']='BACKTRACE'
        stack=sample_stack(val(stack_col),ids,stack_stats)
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
    require(sum(stack_stats['forms'].values())==counts['pid_both_match']
            and sum(stack_stats['unresolved'].values())==counts['same_pid_stack_unresolved'])
    report['decoded_stack_shape']=dict(scope='BOTH_RAW_PID_PATHS_MATCH_ONLY',
        **{k:dict(v) for k,v in stack_stats.items()})
    report['additional_frames']=extra.report()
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
