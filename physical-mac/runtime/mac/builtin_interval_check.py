"""Recover descriptive interval correspondences from retained, bound exports.

The built-in singular schema is NOT a point-marker family. Unknown column
semantics are not inferred. No additional xctrace invocation, raw field data,
or qualification. Clock values are compared only numerically within one trace.
"""
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from projection_identity import (need,number,positive,count,visit,checked_ids,file_digest,
    MAX_PID,MAX_UINT,MAX_IDS,Limit)
from witness_v2 import FAMILIES,verify_instances,xml_bind
from marker_explain import explain
from interval_clock_check import locate,extract
from projection_identity import inspect_identity
from projection_metadata import inspect_metadata
from native_intervals import SCHEMA as CUSTOM

SCHEMA='os-signpost-interval'
SCOPE='SAME_SAVED_HOSTED_INTERVALS_ONLY'
MAX_ROWS=4096
MAX_BYTES=16*1024**2
MAX_TOTAL=64*1024**2
MAX_PROJECTIONS=16
MAX_COLS=64
NAMES=('start','duration','end','process','thread','start-thread','end-thread','start-process','end-process','identifier','signpost-id',
       'name','signpost-name','subsystem','category','scope','capture-b','capture-e','call-b','call-e')
TYPES=('start-time','event-time','end-time','duration','process','thread','pid','string','uint64',
       'os-signpost-identifier','signpost-name','subsystem','category')
# Supplemental roles are vetoes only. Never add them to semantic_role().
ENDPOINT_PROCESSES=('start-process','end-process')
# Independent endpoint roles must not overwrite the old single THREAD slot.
# Keep the new count family version-detectable in archived summaries.
ENDPOINT_ROWS=('start_thread_pid_rows','end_thread_pid_rows',
               'start_thread_pid_match_rows','end_thread_pid_match_rows',
               'both_endpoint_thread_pid_match_rows','name_match_rows')
ENDPOINT_CALLS=('start_thread_pid_id_time_calls','end_thread_pid_id_time_calls',
                'both_endpoint_thread_pid_id_time_calls','direct_and_both_endpoint_thread_pid_id_time_calls',
                'endpoint_pid_conflicting_time_calls','name_id_time_calls')
ROW_COUNTS=('time_rows','identifier_rows','direct_pid_rows','thread_pid_rows','direct_pid_match_rows',
            'thread_pid_match_rows','metadata_match_rows','private_capture_call_rows','native_pid_conflicting_rows',*ENDPOINT_ROWS)
CALL_COUNTS=('unique_time_calls','ambiguous_time_calls','id_time_calls','direct_pid_id_time_calls',
             'thread_pid_id_time_calls','both_pid_id_time_calls','metadata_id_time_calls','conflicting_time_calls',
             'capture_call_time_calls','direct_pid_capture_call_time_calls','thread_pid_capture_call_time_calls',
             'both_pid_capture_call_time_calls',*ENDPOINT_CALLS)
META={'name':'Prediction','subsystem':'org.keccak.study','category':'Permutation','scope':'Process'}
# Only explicit mnemonic + engineering type establishes an admissible role.
FIELD_TYPES={'start':{'start-time','event-time'},'duration':{'duration'},
             'end':{'start-time','event-time','end-time'},'process':{'process'},'thread':{'thread'},
             'start-thread':{'thread'},'end-thread':{'thread'},
             'start-process':{'process'},'end-process':{'process'},
             'identifier':{'os-signpost-identifier'},'signpost-id':{'os-signpost-identifier'},
             'name':{'signpost-name','string'},'signpost-name':{'signpost-name'},'subsystem':{'subsystem'},
             'category':{'category'},'scope':{'string'},'capture-b':{'string'},'capture-e':{'string'},
             'call-b':{'string','uint64'},'call-e':{'string','uint64'}}


def table_out(ordinal,state='UNAVAILABLE'):
    return dict(ordinal=ordinal,state=state,rows=0,column_count=0,columns=[],
                endpoint_process_calls={},**dict.fromkeys((*ROW_COUNTS,*CALL_COUNTS),0))


def endpoint_process_check(v,out,pid):
    """Partition uniquely timed calls for each declared supplementary role.

    An absent mnemonic has no entry. Unsupported types and unresolved refs
    are not matches. A single call may disagree at both ends; veto it once.
    """
    conflict=unresolved=False
    for role,counts in out['endpoint_process_calls'].items():
        raw=v.get(role.lower().replace('_','-'))
        if raw is None:
            counts['unresolved']+=1;unresolved=True
        elif raw!=pid:
            counts['conflicting']+=1;conflict=True
        else:counts['matched']+=1
    return conflict,unresolved


def endpoint_shape(e,typ,known,registered,origins):
    """Describe the exact reader's structural obstruction, never field data.

    Called before visiting the supplemental registry to preserve backward
    reference semantics. The existing visitor remains the only value reader.
    """
    def form(node):
        return 'REFERENCE' if 'ref' in node.attrib else 'DIRECT'
    shape=dict(process_form=form(e),pid_form='UNOBSERVED',
               process_fmt='fmt' in e.attrib,pid_fmt=False)
    def field_reason(node,role):
        if node.tag!=role:return 'WRONG_TAG'
        if 'ref' in node.attrib:
            if len(node) or (node.text or '').strip() or set(node.attrib)-{'ref','fmt'}:
                return 'MIXED_REFERENCE'
            target=number(node.get('ref'))
            if target is None:return 'INVALID_REFERENCE_ID'
            # Only file-local row and column coordinates, never the ID.
            if target in origins:
                row,col=origins[target]
                shape[role+'_definition_row']=row
                shape[role+'_definition_column']=col
            if target not in known:
                return 'REFERENCE_NOT_ADMISSIBLE' if target in registered else 'REFERENCE_NOT_PREVIOUSLY_BOUND'
            prior=known[target]
            if prior is None:return 'REFERENCE_NOT_CLOSED'
            if prior[0]!=role:return 'REFERENCE_ROLE_MISMATCH'
            return 'REFERENCE_VALUE_UNRESOLVED' if prior[1] is None else 'REFERENCE_VALUE'
        if set(node.attrib)-{'id','fmt'}:return 'UNSUPPORTED_ATTRIBUTES'
        return None
    def result(reason):
        return dict(shape,reason=reason)
    if typ!='process':return result('PROCESS_TYPE_NOT_DECLARED')
    reason=field_reason(e,'process')
    if reason is not None:
        if reason=='REFERENCE_VALUE':shape['pid_form']='INDIRECT'
        return result(reason)
    pids=e.findall('pid')
    if not pids:return result('PID_CHILD_MISSING')
    if len(pids)!=1:return result('PID_CHILD_MULTIPLE')
    p=pids[0];shape.update(pid_form=form(p),pid_fmt='fmt' in p.attrib)
    reason=field_reason(p,'pid')
    if reason is not None:return result(reason)
    if len(p):return result('PID_NOT_SCALAR')
    if not (p.text or '').strip():return result('PID_DISPLAY_ONLY' if 'fmt' in p.attrib else 'PID_TEXT_MISSING')
    return result('RAW_VALUE' if positive(number(p.text,MAX_PID),MAX_PID) else 'PID_RAW_INVALID')


def describe_endpoint_failures(rows,out,pid,roster,*,basis):
    """Finite report of uniquely located calls; unrelated rows are excluded.

    This function is not called by either gate. A missing or unreadable time
    can conceal duplicates, so suppress the call labels in that case.
    """
    roles=out.get('endpoint_process_calls',{})
    report=dict(ordinal=out['ordinal'],table_state=out['state'],basis=basis,
                state='NOT_COMPARABLE',calls=0,ambiguous=0,missing=0,failures=[])
    if rows is None:return report
    if not roles:
        report['state']='NO_DECLARED_ENDPOINT_PROCESS' if out['state'] in ('BOUND_ROWS','EMPTY','INCONSISTENT') else 'NOT_COMPARABLE'
        return report
    if basis=='OWN_CAPTURE_CALL':
        # Audit fallback only: both private capture fields and both raw call
        # fields must match. Never infer a call index from row order.
        keys=[v.get('call-b') if (v.get('capture-b') is True and v.get('capture-e') is True
               and v.get('call-b')==v.get('call-e')) else None for v in rows]
        if len(rows)!=32 or set(keys)!=set(range(32)):return report
        roster=range(32)
    else:
        keys=[v['time'] for v in rows]
        if not roster or len(roster)!=32 or None in keys:return report
    grouped={}
    for row,(v,key) in enumerate(zip(rows,keys),1):grouped.setdefault(key,[]).append((row,v))
    for i,interval in enumerate(roster):
        candidates=grouped.get(interval,[])
        if len(candidates)!=1:
            report['ambiguous' if candidates else 'missing']+=1
            continue
        row,v=candidates[0];report['calls']+=1
        for role in roles:
            name=role.lower().replace('_','-')
            raw=v.get(name)
            if raw==pid:continue
            shape=v.get('_endpoint_shapes',{}).get(name)
            if shape is None:shape=dict(reason='SHAPE_UNAVAILABLE',column=0,process_form='UNOBSERVED',
                                       pid_form='UNOBSERVED',process_fmt=False,pid_fmt=False)
            if raw is not None:status='CONFLICTING'
            else:status='UNRESOLVED'
            report['failures'].append(dict(call_index=i,row_ordinal=row,role=role,status=status,**shape))
    report['state']='DESCRIPTIVE_ONLY'
    return report


def record_endpoint_details(details,rows,out,pid,roster,*,basis):
    """Diagnostics errors must not affect evidence already read."""
    if details is None:return
    try:details.append(describe_endpoint_failures(rows,out,pid,roster,basis=basis))
    except Exception:pass


def label(s,known):
    return s.upper().replace('-','_') if s in known else 'OTHER'


def scalar_decl(col,tag):
    a=col.findall(tag)
    return a[0].text if len(a)==1 and not len(a[0]) and a[0].text else None


def columns(declaration,out):
    cols=declaration.findall('col')
    if len(cols)>MAX_COLS:raise Limit()
    out['column_count']=len(cols)
    seen=set();layout=[];valid=True
    for i,c in enumerate(cols,1):
        name=scalar_decl(c,'mnemonic');typ=scalar_decl(c,'engineering-type')
        out['columns'].append(dict(position=i,mnemonic=label(name,NAMES),
            engineering_type='ABSENT' if not c.findall('engineering-type') else label(typ,TYPES)))
        if not name or name in seen:valid=False
        seen.add(name)
        layout.append((name,typ) if typ in FIELD_TYPES.get(name,()) else (name,None))
    if not valid or len(cols)!=len(declaration):return None
    # Aliases recognized as possible literal names, not silently coalesced.
    if {'identifier','signpost-id'}<=seen or {'name','signpost-name'}<=seen:return None
    return layout


def semantic_role(name,typ):
    if typ is None:return None
    if name in ('process','thread'):return name
    # The observed built-in endpoint columns each declare thread. They may
    # refer to the same previously closed typed thread or process definition,
    # but their observations remain two different row positions.
    if name in ('start-thread','end-thread'):return 'thread'
    if name in ('identifier','signpost-id'):return 'os-signpost-identifier'
    return None


def scalar_role(name,typ):
    if typ is None:return None
    if name in ('start','end'):return 'time'
    if name=='duration':return 'duration'
    if name in ('capture-b','capture-e'):return 'capture'
    if name in ('call-b','call-e'):return 'call'
    if name in ('name','signpost-name'):return 'name'
    return name if name in META else None


def value_of(role,text,capture):
    if role in ('time','duration','call'):return number(text)
    if role=='capture':return text==capture if text else None
    if role in META:return text==META[role] if text else None
    return None


def scalar_visit(e,role,typ,known,capture):
    """Prior closed typed scalar registry, allowing only same semantic role."""
    rawid=e.get('id');ref=e.get('ref')
    if rawid is not None:
        key=number(rawid);need(key is not None and key not in known and ref is None)
        if len(known)>=MAX_IDS:raise Limit()
        known[key]=None
    good=role is not None and e.tag==typ and not len(e) and not (e.tail or '').strip()
    if ref is not None:
        need(not len(e))
        prior=known.get(number(ref))
        if (good and prior is not None and prior[:2]==(role,typ)
                and not (e.text or '').strip() and set(e.attrib)<={'ref','fmt'}):
            value=prior[2]
            # Do not let a conflicting explicit raw-looking display supply or
            # replace a value. Alternate formatting is not a measurement.
            fmt=e.get('fmt')
            numeric=number(fmt)
            if role=='call' and numeric is not None and numeric!=value:return None
            if role=='capture' and fmt and re.fullmatch('[a-fA-F0-9]{32}',fmt) and fmt!=capture:return False
            if role in META and fmt and fmt!=META[role] and value is True:return None
            return value
        return None
    for child in e:scalar_visit(child,None,None,known,capture)
    value=None
    if good and set(e.attrib)<={'id','fmt'} and isinstance(e.text,str) and len(e.text)<=4096:
        value=value_of(role,e.text,capture)
        fmt=e.get('fmt')
        if role in ('time','duration'):
            pass # A time display is not a canonical numeral in the raw unit.
        elif role=='call':
            numeric=number(fmt)
            if numeric is not None and numeric!=value:value=None
        elif role=='capture':
            if fmt and re.fullmatch('[a-fA-F0-9]{32}',fmt) and fmt!=capture:value=False
        elif fmt and fmt!=e.text:value=None
    if rawid is not None:known[key]=(role,typ,value) if good else (None,None,None)
    return value


def times(v):
    start=v.get('start');duration=v.get('duration');end=v.get('end')
    if start is None:return None
    if 'duration' in v:
        if not positive(duration,MAX_UINT) or start+duration>MAX_UINT:return None
        derived=start+duration
        if 'end' in v and end!=derived:return None
        end=derived
    if end is None or end<=start:return None
    return start,end


def observations(path,item,capture,sha,out,*,diagnostic_pid=None):
    file_digest(path,item['sha256'],sha)
    if path.stat().st_size>MAX_BYTES:raise Limit()
    root=ET.parse(path).getroot()
    need(root.tag=='trace-query-result' and len(root)==1 and root[0].tag=='node')
    node=root[0];need(len(node)>=1 and node[0].tag=='schema' and node[0].get('name')==item['schema'])
    layout=columns(node[0],out)
    rows=node[1:]
    need(len(rows)==item['rows']<=MAX_ROWS)
    out['rows']=len(rows)
    if layout is None or any(r.tag!='row' or len(r)!=len(layout) for r in rows):
        out['state']='LAYOUT_UNRECOGNIZED';return None
    # Limit tree complexity before recursive visitors. IDs are local to this
    # one file. No alias, subtree expansion, forward or duplicate definition.
    elements=0;stack=[(root,0)]
    while stack:
        e,depth=stack.pop()
        elements+=1
        if depth>64 or elements>262144:raise Limit()
        need('}' not in e.tag and all('}' not in key for key in e.attrib))
        if len(e) and (e.text or '').strip() or (e.tail or '').strip():
            out['state']='LAYOUT_UNRECOGNIZED';return None
        stack.extend((c,depth+1) for c in e)
    out['endpoint_process_calls']={label(name,NAMES):dict(matched=0,conflicting=0,unresolved=0)
                                   for name,_ in layout if name in ENDPOINT_PROCESSES}
    if not rows:
        file_digest(path,item['sha256'],sha);out['state']='EMPTY';return []
    identities={};scalars={};decoded=[];supplemental={};origins={}
    # Structural/schema IDs, when present, are never approved role sources.
    for e in (root,node,*node[0].iter()):
        need('ref' not in e.attrib)
        if e.get('id') is not None:
            k=number(e.get('id'));need(k is not None and k not in identities and e.get('ref') is None)
            if len(identities)>=MAX_IDS:raise Limit()
            identities[k]=(None,None);scalars[k]=(None,None,None)
    for row_number,row in enumerate(rows,1):
        need('ref' not in row.attrib)
        v={}
        if 'id' in row.attrib:
            k=number(row.get('id'));need(k is not None and k not in identities and 'ref' not in row.attrib)
            if len(identities)>=MAX_IDS:raise Limit()
            identities[k]=(None,None);scalars[k]=(None,None,None)
        for col,(e,(name,typ)) in enumerate(zip(row,layout),1):
            ir=semantic_role(name,typ);sr=scalar_role(name,typ)
            iv=visit(e,ir,identities);sv=scalar_visit(e,sr,typ,scalars,capture)
            # The original visitors still reserve *every* ID, but treat
            # endpoint process fields as opaque. Copy closed primary process
            # and PID definitions one way only, never re-evaluate primary
            # fields with the more permissive supplemental dictionary.
            if name in ENDPOINT_PROCESSES:
                if diagnostic_pid is not None:
                    try:
                        shape=endpoint_shape(e,typ,supplemental,identities,origins)
                        v.setdefault('_endpoint_shapes',{})[name]=dict(shape,column=col,
                            engineering_type=out['columns'][col-1]['engineering_type'])
                    except Exception:pass
                v[name]=visit(e,typ,supplemental)
            elif out['endpoint_process_calls'] and ir in ('process','thread'):
                for obj in e.iter():
                    if 'id' in obj.attrib and obj.tag in ('process','pid'):
                        k=number(obj.get('id'));supplemental[k]=identities[k]
            if ir is not None:v[name if name in ('start-thread','end-thread') else ir]=iv
            if sr is not None:v[name if name not in ('name','signpost-name') else 'name']=sv
            elif name in ('start','duration','end'):v[name]=None
            if diagnostic_pid is not None and out['endpoint_process_calls']:
                try:
                    for obj in e.iter():
                        if 'id' in obj.attrib:origins[number(obj.get('id'))]=(row_number,col)
                except Exception:pass
        v['time']=times(v)
        if diagnostic_pid is not None:
            # Retain only mismatch shapes; no need to accumulate the matched
            # majority across thousands of unrelated rows.
            shapes=v.get('_endpoint_shapes',{})
            for name in tuple(shapes):
                if v.get(name)==diagnostic_pid:del shapes[name]
        decoded.append(v)
    file_digest(path,item['sha256'],sha)
    out['state']='BOUND_ROWS'
    return decoded


def count_matches(decoded,out,pid,sids,point,*,native=False):
    if decoded is None:return
    for v in decoded:
        out['time_rows']+=int(v['time'] is not None)
        out['identifier_rows']+=int(v.get('os-signpost-identifier') is not None)
        out['direct_pid_rows']+=int(v.get('process') is not None)
        out['thread_pid_rows']+=int(v.get('thread') is not None)
        out['direct_pid_match_rows']+=int(v.get('process')==pid)
        out['thread_pid_match_rows']+=int(v.get('thread')==pid)
        start=v.get('start-thread');end=v.get('end-thread')
        out['start_thread_pid_rows']+=int(start is not None)
        out['end_thread_pid_rows']+=int(end is not None)
        out['start_thread_pid_match_rows']+=int(start==pid)
        out['end_thread_pid_match_rows']+=int(end==pid)
        out['both_endpoint_thread_pid_match_rows']+=int(start==end==pid)
        out['name_match_rows']+=int(v.get('name') is True)
        out['metadata_match_rows']+=int(all(v.get(k) is True for k in META))
        own=(v.get('capture-b') is True and v.get('capture-e') is True
             and v.get('call-b') is not None and v.get('call-b')==v.get('call-e') and v['call-b']<32)
        out['private_capture_call_rows']+=int(own)
        if native and own:
            out['native_pid_conflicting_rows']+=int(any(v.get(k) is not None and v[k]!=pid
                                                        for k in ('process','thread','start-thread','end-thread')))
    if out['native_pid_conflicting_rows']:out['state']='INCONSISTENT'
    # No unique interval claim if a malformed/unknown time could hide a
    # duplicate candidate. No cross-view merging or counting orphan times.
    if not point or out['time_rows']!=len(decoded):return
    grouped={}
    for v in decoded:grouped.setdefault(v['time'],[]).append(v)
    for i,interval in enumerate(point):
        candidates=grouped.get(interval,[])
        if len(candidates)>1:out['ambiguous_time_calls']+=1;continue
        if not candidates:continue
        v=candidates[0];out['unique_time_calls']+=1
        process_conflict,process_unknown=endpoint_process_check(v,out,pid)
        sid=v.get('os-signpost-identifier')
        direct=v.get('process');thread=v.get('thread')
        start=v.get('start-thread');end=v.get('end-thread')
        endpoint_conflict=any(raw is not None and raw!=pid for raw in (start,end))
        out['endpoint_pid_conflicting_time_calls']+=int(endpoint_conflict)
        if (native and process_conflict and v.get('capture-b') is True and v.get('capture-e') is True
                and v.get('call-b')==v.get('call-e')==i
                and not any(raw is not None and raw!=pid for raw in (direct,thread,start,end))):
            # Do not double count a native row already rejected above.
            out['native_pid_conflicting_rows']+=1;out['state']='INCONSISTENT'
        meta_conflict=any(v.get(k) is False for k in META)
        contradiction=(process_conflict or direct is not None and direct!=pid or thread is not None and thread!=pid or
                       endpoint_conflict or sid is not None and sid!=sids[i] or meta_conflict or
                       any(v.get(k) is False for k in ('capture-b','capture-e')) or
                       any(v.get(k) is not None and v[k]!=i for k in ('call-b','call-e')))
        if contradiction:out['conflicting_time_calls']+=1;continue
        if process_unknown:continue
        # Unknown declared PID path is not a match. Keep direct and nested
        # counts separate; only 'both' proves two countable raw paths.
        if sid==sids[i] and sid is not None:
            out['id_time_calls']+=1
            out['direct_pid_id_time_calls']+=int(direct==pid)
            out['thread_pid_id_time_calls']+=int(thread==pid)
            out['both_pid_id_time_calls']+=int(direct==thread==pid)
            out['start_thread_pid_id_time_calls']+=int(start==pid)
            out['end_thread_pid_id_time_calls']+=int(end==pid)
            out['both_endpoint_thread_pid_id_time_calls']+=int(start==end==pid)
            out['direct_and_both_endpoint_thread_pid_id_time_calls']+=int(direct==start==end==pid)
            out['name_id_time_calls']+=int(v.get('name') is True)
            out['metadata_id_time_calls']+=int(all(v.get(k) is True for k in META))
        if (v.get('capture-b') is True and v.get('capture-e') is True and
                v.get('call-b')==v.get('call-e')==i):
            out['capture_call_time_calls']+=1
            out['direct_pid_capture_call_time_calls']+=int(direct==pid)
            out['thread_pid_capture_call_time_calls']+=int(thread==pid)
            out['both_pid_capture_call_time_calls']+=int(direct==thread==pid)


def point_values(folder,idx,receipt,root,sha):
    try:
        selected=[t for t in idx['tables'] if t['schema'].casefold() in FAMILIES['os']]
        need(all(t['status'] in ('rows','empty') for t in selected))
        total=0
        for t in selected:
            need(re.fullmatch(r'table-[0-9]+\.xml',t['file']))
            p=folder/t['file'];file_digest(p,t['sha256'],sha);total+=p.stat().st_size
        if total>MAX_TOTAL:raise Limit()
        xml_bind(folder,dict(tables=selected),require_selector_echo=True,hosted_toc=root)
        exp=explain(folder,selected,receipt['capture'],root,sha)
        projections=locate(exp,selected)
        need(inspect_identity(folder,idx,receipt,sha,exp)['state']=='MATCHED')
        need(inspect_metadata(folder,idx,receipt,sha,exp)['state']=='MATCHED')
        by_ordinal={t['toc_ordinal']:t for t in selected}
        pairs=[extract(folder/by_ordinal[o]['file'],by_ordinal[o],profile,locs,sha)
               for o,profile,locs in projections]
        need(pairs and all(v==pairs[0] for v in pairs))
        return pairs[0],len(pairs)
    except Exception:return [],0


def inspect_builtin_intervals(folder,idx,receipt,sha,native_proof=None,*,endpoint_details=None):
    """Only fixed states, counts and declaration positions are returned."""
    out=dict(state='UNAVAILABLE',scope=SCOPE,point_state='UNRESOLVED',point_projections=0,builtin=[],native=None)
    collected=[]
    try:
        folder=Path(folder);pid=receipt.get('producer_pid');capture=receipt.get('capture')
        need(positive(pid,MAX_PID) and type(capture) is str and re.fullmatch('[a-f0-9]{32}',capture)
             and idx['status']=='enumerated' and len(idx['tables'])<=512)
        sids=checked_ids(receipt)
        toc=folder/'toc.xml';file_digest(toc,idx['toc_sha256'],sha)
        if toc.stat().st_size>MAX_BYTES:raise Limit()
        root=ET.parse(toc).getroot();need(root.tag=='trace-toc' and len(list(root.iter('run')))==1)
        verify_instances(root,idx['tables'])
        point,n=point_values(folder,idx,receipt,root,sha)
        if point and all(s is not None for s in sids):
            out['point_state']='MATCHED';out['point_projections']=n
        else:point=[]
        candidates=[t for t in idx['tables'] if t['schema']==SCHEMA]
        if len(candidates)>MAX_PROJECTIONS:raise Limit()
        total=0;bound=[]
        for t in candidates:
            q=table_out(t['toc_ordinal'],'NOT_EXPORTED')
            out['builtin'].append(q)
            if t['status'] not in ('rows','empty'):continue
            q['state']='UNAVAILABLE'
            try:
                need(re.fullmatch(r'table-[0-9]+\.xml',t['file']) and count(t['rows'],MAX_ROWS))
                p=folder/t['file'];file_digest(p,t['sha256'],sha)
                if p.stat().st_size>MAX_BYTES:raise Limit()
                total+=p.stat().st_size;bound.append((t,q))
            except Limit:q['state']='SCOPE_LIMIT'
            except Exception:pass
        if total>MAX_TOTAL:raise Limit()
        # If any sibling unavailable, do not pretend its projection was bound.
        if bound and len(bound)==len(candidates):
            try:
                xml_bind(folder,dict(tables=candidates),require_selector_echo=True,hosted_toc=root)
            except Exception:bound=[]
            for t,q in bound:
                try:
                    decoded=observations(folder/t['file'],t,capture,sha,q,
                                         diagnostic_pid=pid if endpoint_details is not None else None)
                    count_matches(decoded,q,pid,sids,point)
                    record_endpoint_details(collected if endpoint_details is not None else None,
                                            decoded,q,pid,point,basis='POINT_INTERVAL')
                except Limit:q.update(table_out(t['toc_ordinal'],'SCOPE_LIMIT'))
                except Exception:q.update(table_out(t['toc_ordinal']))
        native=[t for t in idx['tables'] if t['schema']==CUSTOM]
        if len(native)==1:
            t=dict(native[0]);q=table_out(t['toc_ordinal'],'UNAVAILABLE');out['native']=q
            if native_proof:
                try:
                    work=folder/'native-interval-export';ntoc=work/'toc.xml';p=work/'table-0.xml'
                    need(work.is_dir() and not work.is_symlink() and native_proof['toc_sha256']==idx['toc_sha256'])
                    file_digest(ntoc,native_proof['toc_sha256'],sha);file_digest(p,native_proof['xml_sha256'],sha)
                    if ntoc.stat().st_size>MAX_BYTES or p.stat().st_size>MAX_BYTES:raise Limit()
                    nt=ET.parse(ntoc).getroot()
                    rows=len(ET.parse(p).getroot().findall('./node/row'))
                    if rows>MAX_ROWS:raise Limit()
                    xpath=f'/trace-toc/run[@number="{t["run"]}"]/data/table[@schema="{CUSTOM}"]'
                    t.update(xpath=xpath,status='rows' if rows else 'empty',rows=rows,file=p.name,export={'exit':0},
                             sha256=native_proof['xml_sha256'])
                    xml_bind(work,dict(tables=[t]),require_selector_echo=True,hosted_toc=nt)
                    decoded=observations(p,t,capture,sha,q,diagnostic_pid=pid if endpoint_details is not None else None)
                    count_matches(decoded,q,pid,sids,point,native=True)
                    file_digest(ntoc,native_proof['toc_sha256'],sha)
                    record_endpoint_details(collected if endpoint_details is not None else None,
                                            decoded,q,pid,point,
                                            basis='POINT_INTERVAL' if point else 'OWN_CAPTURE_CALL')
                except Limit:q.update(table_out(t['toc_ordinal'],'SCOPE_LIMIT'))
                except Exception:q.update(table_out(t['toc_ordinal']))
        file_digest(toc,idx['toc_sha256'],sha)
        out['state']='DESCRIPTIVE_ONLY'
        if endpoint_details is not None:
            try:endpoint_details.extend(collected)
            except Exception:pass
        return out
    except Limit:return dict(state='SCOPE_LIMIT',scope=SCOPE,point_state='UNRESOLVED',
                             point_projections=0,builtin=[],native=None)
    except Exception:return dict(state='UNAVAILABLE',scope=SCOPE,point_state='UNRESOLVED',
                                  point_projections=0,builtin=[],native=None)
