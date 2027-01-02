"""Independent, optional diagnostics on ONE hosted CPU control recording.

The original recorder summary, its strict parser, budget and verdict are
unchanged. A bounded sibling receipt contains only fixed states and counts.
No model/accelerator attribution follows from either path or their agreement.
"""
import json
from copy import deepcopy
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import time
import xml.etree.ElementTree as ET

from witness_v2 import FAMILIES,identities,verify_instances,xml_bind

SCHEMA='keccak-study-native-prediction-interval'
TITLE='Keccak Native Interval Check'
NATIVE_STATES=set('NO_RECEIPT NOT_LISTED AMBIGUOUS_TABLE EXPORT_UNAVAILABLE PROVENANCE_ERROR LAYOUT_UNRECOGNIZED EMPTY FOREIGN_OR_CONFLICT INCOMPLETE DIAGNOSTIC_MATCHED UNBOUND_PROCESS PROVENANCE_OR_DECODE_ERROR'.split())
PREPARE_STATES=set('NON_MAC OPTIONS_UNAVAILABLE TOOL_UNAVAILABLE PACKAGES_UNAVAILABLE SOURCE_UNAVAILABLE BUILD_FAILED NO_PACKAGE BUILT BUILD_TIMEOUT PREFLIGHT_ERROR'.split())
EXPECTED=tuple((i,k) for i in range(32) for k in 'BE')
NATIVE_SECONDS=40
TOC_CAP=8*1024**2
XML_CAP=8*1024**2
TYPED_CAP=64*1024**2
TYPED_ROWS=32768


class LaneError(ValueError):
    def __init__(self,state):
        super().__init__('diagnostic lane unavailable')
        self.state=state


def need(ok):
    if not ok:raise LaneError('INVALID')


def uint(x,maximum=2**64-1):
    return type(x) is int and 0<=x<=maximum


def failure(exc):
    if isinstance(exc,LaneError) and exc.state in {
        'MISSING','EMPTY','TIMEOUT','INVALID','INCOMPLETE','CONFLICT','SCOPE_LIMIT','EXPORT_FAILED','UNAVAILABLE'}:
        return exc.state
    if isinstance(exc,(sp.TimeoutExpired,TimeoutError)):return 'TIMEOUT'
    if isinstance(exc,FileNotFoundError):return 'MISSING'
    if isinstance(exc,(ImportError,PermissionError)):return 'UNAVAILABLE'
    if isinstance(exc,(ValueError,TypeError,KeyError,IndexError,AttributeError,ET.ParseError)):return 'INVALID'
    return 'UNAVAILABLE'


def file_check(path,cap):
    if not path.is_file() or path.is_symlink():raise LaneError('MISSING')
    if path.stat().st_size>cap:raise LaneError('SCOPE_LIMIT')


def toc_info(path,sha,expected=None):
    file_check(path,TOC_CAP)
    stamp=sha(path)
    need(expected is None or stamp==expected)
    root=ET.parse(path).getroot()
    need(root.tag=='trace-toc' and len(root.findall('run'))==len(list(root.iter('run')))==1)
    run=root.find('run')
    need(len(run.findall('data'))==1 and re.fullmatch('[0-9]{1,9}',run.get('number','')))
    ids=identities(root)
    need(0<len(ids)<=512 and sha(path)==stamp)
    return root,ids,stamp


def status_for_exports(tables):
    bad=[t for t in tables if t.get('status') not in ('rows','empty')]
    if not bad:return None
    if any(t.get('tool_state')=='timeout' for t in bad):return 'TIMEOUT'
    if any(t.get('status')=='oversize' for t in bad):return 'SCOPE_LIMIT'
    if any(t.get('status') in ('parse_failed','unrecognized_schema') for t in bad):return 'INVALID'
    if any(t.get('status')=='export_failed' for t in bad):return 'EXPORT_FAILED'
    return 'INCOMPLETE'


# These are schema names, not an asserted data-source/binding graph. In
# particular the singular built-in interval table remains OUTSIDE the existing
# typed message lane, even when it has rows.
AUDIT_SCHEMAS={
    'os-signpost':'POINT_SCHEMA',
    'os-signpost-arg':'ARGUMENT_SCHEMA',
    'os-signpost-interval':'BUILTIN_INTERVAL_SINGULAR',
    'os-signpost-intervals':'BUILTIN_INTERVAL_PLURAL',
    'ossignpostintervals':'ALTERNATE_INTERVAL_SCHEMA',
    SCHEMA:'CUSTOM_INTERVAL_SCHEMA',
    'coreml-os-signpost':'COREML_SCHEMA',
    'core-ml-os-signpost':'COREML_SCHEMA',
}
AUDIT_ATTRIBUTE_KEYS={
    'subsystem':('subsystem',),
    'category':('category',),
    'signpost_name':('name','signpost-name','signpost_name'),
    'target_pid':('target-pid',),
}
AUDIT_EXPORT_STATES=set('unrecognized_schema outside_filter planned running rows empty time_omitted disk_omitted export_failed oversize parse_failed'.split())
AUDIT_SEQUENCES=('EXPECTED','INCOMPLETE','REORDERED','DUPLICATED')
AUDIT_LINE_LIMIT=32


def enum(value,known):
    return value if type(value) is str and value in known else 'UNKNOWN'


def bounded(value,cap):
    return value if uint(value,cap) else None


def shape_schema(value):
    name=value.casefold() if type(value) is str and len(value)<=128 else ''
    return dict(schema=name,role=AUDIT_SCHEMAS[name],schema_spelling='CANONICAL' if name==value else 'CASE_VARIANT',
                typed_message_lane=name in FAMILIES['os']) if name in AUDIT_SCHEMAS else None


def attribute_relation(attrs,keys,expected):
    a=[attrs[k] for k in keys if k in attrs]
    if not a:return 'ABSENT'
    if len(a)!=1 or type(a[0]) is not str or len(a[0])>256:return 'UNKNOWN'
    value=a[0]
    quoted=len(value)>=2 and value[0] in ('"',"'") and value[-1]==value[0]
    scalar=value[1:-1] if quoted else value
    suffix='_QUOTED' if quoted else '_UNQUOTED'
    # ALL is an explicit spelling, not established effective scope.
    # Do NOT infer wildcard/parameter expression behavior or decode escapes.
    if scalar=='ALL':return 'ALL'+suffix
    if not scalar or not scalar.isprintable() or scalar[0] in ('?','*','"',"'",'(','['):
        return 'UNKNOWN'
    if expected is not None and scalar==expected:return 'MATCH'+suffix
    if expected is None:return 'UNKNOWN'
    if keys==('target-pid',) and not re.fullmatch('[1-9][0-9]{0,9}',scalar):return 'UNKNOWN'
    return 'OTHER'+suffix


def audit_toc(root,producer_pid=None):
    """Project the actual parsed TOC before strict identity validation.

    Labels identify exactly equal parsed attribute maps (including schema)
    WITHIN this one directory, not the same stored events or modeler bindings.
    No raw attributes, digests, selector, run IDs, or names are returned.
    """
    result=dict(state='INVALID',table_count=0,views=[],other_schema_tables=0,
                attribute_equality='EXACT_PARSED_ATTRIBUTE_MAP_LOCAL_LABELS_ONLY',
                filter_relation='LEXICAL_EQUALITY_ONLY_EFFECTIVE_FILTER_UNPROVEN',
                attribution='UNRESOLVED')
    if not isinstance(root,ET.Element) or root.tag!='trace-toc':return result
    runs=root.findall('run')
    if len(runs)!=1 or len(runs[0].findall('data'))!=1:return result
    tables=runs[0].findall('./data/table')
    if len(tables)>512:return dict(result,state='SCOPE_LIMIT',table_count=None)
    result['table_count']=len(tables)
    labels={}
    probe={'subsystem':'org.keccak.study','category':'Permutation','signpost_name':'Prediction',
           'target_pid':str(producer_pid) if uint(producer_pid,2**32-1) and producer_pid else None}
    for ordinal,t in enumerate(tables,1):
        info=shape_schema(t.get('schema'))
        if info is None:
            result['other_schema_tables']+=1
            continue
        key=tuple(sorted(t.attrib.items()))
        label=labels.setdefault(key,len(labels)+1)
        result['views'].append(dict(info,ordinal=ordinal,attribute_set=label,
            attribute_count=len(t.attrib) if len(t.attrib)<=512 else None,
            attributes={k:attribute_relation(t.attrib,keys,probe[k]) for k,keys in AUDIT_ATTRIBUTE_KEYS.items()}))
    result['state']='OBSERVED_SHAPE_ONLY'
    return result


def audit_export(item):
    if type(item) is not dict:return None
    info=shape_schema(item.get('schema'))
    ordinal=item.get('toc_ordinal')
    if info is None or not uint(ordinal,512) or ordinal==0:return None
    state=enum(item.get('status'),AUDIT_EXPORT_STATES)
    rows=bounded(item.get('rows'),256*1024**2)
    if state not in ('rows','empty') or rows is None or (rows>0)!=(state=='rows'):
        rows=None
    return dict(info,ordinal=ordinal,export_state=state,rows=rows,
                count_scope='PARSED_XML_ROWS_BEFORE_BIND_NOT_EVENTS')


def count_and_order(value,rows):
    """Only finite bounded diagnostic fields, with consistency of per-call
    counts if available. A shape check does not validate row identity."""
    result=dict(rows=None,sequence='UNKNOWN',per_call_shape='UNAVAILABLE')
    if type(value) is not dict or rows is None:return result
    count=bounded(value.get('rows'),rows)
    if count is None:return dict(result,per_call_shape='INVALID')
    per=value.get('per_call')
    if (type(per) is not list or len(per)!=32 or
        any(type(pair) is not list or len(pair)!=2 or not all(uint(x,rows) for x in pair) for pair in per)
        or sum(x for p in per for x in p)!=count):
        return dict(result,per_call_shape='INVALID')
    claim=enum(value.get('sequence'),AUDIT_SEQUENCES)
    result=dict(rows=count,sequence='UNKNOWN',sequence_claim=claim,per_call_shape='COUNTS_CONSISTENT',
                locator_order='UNAVAILABLE')
    indices=value.get('row_indices_per_call')
    if indices is None:return result
    result['locator_order']='INVALID'
    if type(indices) is not list or len(indices)!=32:return result
    locations=[];omitted=0
    for i,pair in enumerate(indices):
        if type(pair) is not list or len(pair)!=2:return result
        for k,loc in enumerate(pair):
            if (type(loc) is not list or len(loc)!=min(per[i][k],4)
                or any(not uint(x,rows) or x==0 for x in loc)
                or any(a>=b for a,b in zip(loc,loc[1:]))):return result
            locations.extend((x,(i,'BE'[k])) for x in loc)
            omitted+=per[i][k]-len(loc)
    if (type(value.get('row_indices_omitted')) is not int or value['row_indices_omitted']!=omitted
        or len({x for x,_ in locations})!=len(locations)):return result
    if omitted:return dict(result,locator_order='TRUNCATED')
    seq=[q for _,q in sorted(locations)]
    order='INCOMPLETE'
    unique=list(dict.fromkeys(seq))
    if tuple(seq)==EXPECTED:order='EXPECTED'
    elif any(a>b for a,b in zip(unique,unique[1:])):order='REORDERED'
    elif len(unique)!=len(seq):order='DUPLICATED'
    return dict(result,locator_order=order,sequence=order if order==claim else 'UNKNOWN')


def audit_explanation(explanation):
    """Inspect actual argument shape, without running typed_roster or repairing
    malformed input. Projection-local counts only; no row values or timestamps."""
    result=dict(argument_shape='OTHER',state='UNKNOWN',table_shape='UNAVAILABLE',table_count=None,
                views=[],count_scope='PER_PROJECTION_ROWS_NOT_EVENTS')
    if type(explanation) is not dict:return result
    result.update(argument_shape='DICT',state=enum(explanation.get('state'),
        ('STRUCTURAL_ONLY','SCOPE_LIMIT','UNBOUND_TOKEN','UNAVAILABLE')))
    tables=explanation.get('tables')
    if type(tables) is not list:return result
    if len(tables)>512:return dict(result,table_shape='SCOPE_LIMIT')
    result.update(table_shape='LIST',table_count=len(tables))
    for pos,t in enumerate(tables,1):
        v=dict(input_position=pos,shape='OTHER',ordinal=None,rows=None)
        result['views'].append(v)
        if type(t) is not dict:continue
        ordinal=bounded(t.get('ordinal'),512)
        rows=bounded(t.get('rows'),TYPED_ROWS)
        v.update(shape='DICT',ordinal=ordinal if ordinal else None,rows=rows)
        flags=t.get('row_flags')
        v['token_rows']=bounded(flags.get('TOKEN',0),rows) if rows is not None and type(flags) is dict else None
        display=t.get('display_fmt')
        if type(display) is dict:
            v['display_state']=enum(display.get('state'),('EXACT_64_DISPLAY_TEXT_ONLY','EXACT_64_PADDED_DISPLAY_ONLY','INCOMPLETE_OR_CONFLICT'))
            v['display_slot']=count_and_order(display.get('slot'),rows)
            v['display_isolated']=count_and_order(display.get('isolated'),rows)
        ref=t.get('reference_decode')
        if type(ref) is not dict:
            v['reference_state']='UNAVAILABLE'
            continue
        v['reference_state']=enum(ref.get('state'),('UNAVAILABLE','SCOPE_LIMIT',
            'EXACT_64_TYPED_SCALARS_AGREE_ONLY','INCOMPLETE_OR_CONFLICT'))
        counts=('display_rows','direct_agree_rows','reference_assisted_agree_rows','contradictory_rows',
                'unresolved_rows','possible_own_indirect_rows')
        for k in counts:v[k]=bounded(ref.get(k),rows) if rows is not None else None
        v['typed_agreement']=count_and_order(ref.get('typed_agreement'),rows)
        reported=[v[k] for k in counts]
        typed=v['typed_agreement']['rows']
        v['count_validation']=('UNAVAILABLE' if any(x is None for x in (*reported,typed)) else
            'CONSISTENT' if sum(reported[1:5])==reported[0] and sum(reported[1:3])==typed else 'INCONSISTENT')
    return result


def audit_call(audit,event,value):
    if audit is not None:
        try:audit(event,value)
        except Exception:pass


IDENTITY_STATES=('MATCHED','MISMATCH','UNRESOLVED','UNAVAILABLE','SCOPE_LIMIT')
IDENTITY_COUNTS=('expected_rows','observed_rows','direct_pid_matches','thread_pid_matches',
    'both_pid_matches','pid_mismatch_rows','pid_unresolved_rows','signpost_id_matches',
    'signpost_id_mismatch_rows','signpost_id_unresolved_rows','complete_identity_rows')


def identity_projection(value,explanation):
    basis='RAW_PROCESS_IDENTITY_DIAGNOSTIC_ONLY'
    need(type(value) is dict and value.get('basis')==basis)
    state=value.get('state')
    count=value.get('projection_count')
    views=value.get('projections')
    need(type(state) is str and state in IDENTITY_STATES and uint(count,16)
         and type(views) is list and len(views)==count)
    tables=explanation.get('tables',[])
    need(type(tables) is list and len(tables)<=512)
    exact=[t.get('ordinal') for t in tables if type(t) is dict and type(t.get('reference_decode')) is dict
           and t['reference_decode'].get('state')=='EXACT_64_TYPED_SCALARS_AGREE_ONLY']
    need(all(uint(x,512) and x>0 for x in exact))
    cohort=set(exact)
    need(len(cohort)==len(exact))
    result=dict(state=state,basis=basis,projection_count=count,projections=[])
    seen=set()
    for v in views:
        need(type(v) is dict)
        ordinal=v.get('ordinal')
        st=v.get('state')
        need(uint(ordinal,512) and ordinal>0 and ordinal in cohort and ordinal not in seen
             and type(st) is str and st in IDENTITY_STATES)
        seen.add(ordinal)
        entry=dict(ordinal=ordinal,state=st)
        for k in IDENTITY_COUNTS:
            need(uint(v.get(k),64))
            entry[k]=v[k]
        n=entry['observed_rows']
        need(entry['expected_rows']==64 and all(entry[k]<=n for k in IDENTITY_COUNTS[2:]))
        direct,thread,both=(entry[k] for k in ('direct_pid_matches','thread_pid_matches','both_pid_matches'))
        sid=entry['signpost_id_matches'];complete=entry['complete_identity_rows']
        need(max(0,direct+thread-n)<=both<=min(direct,thread)
             and max(0,both+sid-n)<=complete<=min(both,sid)
             and both+entry['pid_mismatch_rows']+entry['pid_unresolved_rows']==n
             and sid+entry['signpost_id_mismatch_rows']+entry['signpost_id_unresolved_rows']==n)
        mismatch=entry['pid_mismatch_rows']+entry['signpost_id_mismatch_rows']
        if st in ('UNAVAILABLE','SCOPE_LIMIT'):
            need(n==0)
        else:
            need(n==64 and st==('MISMATCH' if mismatch else 'MATCHED' if complete==64 else 'UNRESOLVED'))
        result['projections'].append(entry)
    if views:
        need(explanation.get('state')=='STRUCTURAL_ONLY' and seen==cohort)
        states={v['state'] for v in result['projections']}
        need(state==next(s for s in ('MISMATCH','SCOPE_LIMIT','UNAVAILABLE','UNRESOLVED','MATCHED') if s in states))
    else:
        need(state in ('UNAVAILABLE','SCOPE_LIMIT'))
    return result



METADATA_MATCHES=('event_type_matches','scope_matches','name_matches','category_matches','subsystem_matches')
METADATA_COUNTS=('expected_rows','observed_rows',*METADATA_MATCHES,'complete_metadata_rows',
                 'metadata_mismatch_rows','metadata_unresolved_rows','metadata_display_conflict_rows')
METADATA_SPELLINGS={'event_type_spellings':('BEGIN','END','EVENT','INTERVAL_BEGIN','INTERVAL_END','START','STOP','OTHER','UNRESOLVED'),
                    'scope_spellings':('PROCESS','THREAD','SYSTEM','GLOBAL','OTHER','UNRESOLVED')}


def metadata_projection(value,explanation):
    basis='RAW_SIGNPOST_METADATA_DIAGNOSTIC_ONLY'
    need(type(value) is dict and value.get('basis')==basis)
    state=value.get('state')
    count=value.get('projection_count')
    views=value.get('projections')
    need(type(state) is str and state in IDENTITY_STATES and uint(count,16)
         and type(views) is list and len(views)==count)
    tables=explanation.get('tables',[])
    need(type(tables) is list and len(tables)<=512)
    exact=[t.get('ordinal') for t in tables if type(t) is dict and type(t.get('reference_decode')) is dict
           and t['reference_decode'].get('state')=='EXACT_64_TYPED_SCALARS_AGREE_ONLY']
    need(all(uint(x,512) and x>0 for x in exact))
    cohort=set(exact);need(len(cohort)==len(exact))
    result=dict(state=state,basis=basis,projection_count=count,projections=[])
    seen=set()
    for v in views:
        need(type(v) is dict)
        ordinal=v.get('ordinal');st=v.get('state')
        need(uint(ordinal,512) and ordinal>0 and ordinal in cohort and ordinal not in seen
             and type(st) is str and st in IDENTITY_STATES)
        seen.add(ordinal)
        entry=dict(ordinal=ordinal,state=st)
        for k in METADATA_COUNTS:
            need(uint(v.get(k),64));entry[k]=v[k]
        n=entry['observed_rows'];complete=entry['complete_metadata_rows']
        mismatch=entry['metadata_mismatch_rows'];unresolved=entry['metadata_unresolved_rows']
        matches=[entry[k] for k in METADATA_MATCHES]
        need(entry['expected_rows']==64 and all(entry[k]<=n for k in METADATA_COUNTS[2:])
             and max(0,sum(matches)-4*n)<=complete<=min(matches)
             and complete+mismatch+unresolved==n and entry['metadata_display_conflict_rows']<=mismatch)
        for k,spellings in METADATA_SPELLINGS.items():
            raw=v.get(k)
            need(type(raw) is dict and set(raw)==set(spellings)
                 and all(uint(raw[x],n) for x in spellings) and sum(raw.values())==n)
            entry[k]={x:raw[x] for x in spellings}
        events=entry['event_type_spellings'];scope=entry['scope_spellings']
        need(entry['event_type_matches']<=events['BEGIN']+events['END']
             and entry['scope_matches']<=scope['PROCESS'])
        if st in ('UNAVAILABLE','SCOPE_LIMIT'):need(n==0)
        else:
            need(n==64 and st==('MISMATCH' if mismatch else 'MATCHED' if complete==64 else 'UNRESOLVED'))
            if st=='MATCHED':need(events['BEGIN']==events['END']==32 and scope['PROCESS']==64)
        result['projections'].append(entry)
    if views:
        need(explanation.get('state')=='STRUCTURAL_ONLY' and seen==cohort)
        states={v['state'] for v in result['projections']}
        need(state==next(s for s in ('MISMATCH','SCOPE_LIMIT','UNAVAILABLE','UNRESOLVED','MATCHED') if s in states))
    else:need(state in ('UNAVAILABLE','SCOPE_LIMIT'))
    return result


def typed_roster(explanation):
    """Check every message projection independently; never pool endpoint candidates.

    Multiple complete tables may repeat the expected roster. Their row counts
    describe projections, not extra events; no table is privileged or merged.
    """
    result=dict(state='UNAVAILABLE',recognized_tables=0,exact_tables=0,endpoints=0,
                projected_endpoint_rows=0,exact_table_ordinals=[],
                roster_relation='NO_EXACT_PROJECTION',count_scope='PER_PROJECTION_ROWS_NOT_EVENTS',
                direct_agree_rows=0,reference_assisted_agree_rows=0,
                contradictory_rows=0,unresolved_rows=0)
    if explanation.get('state')=='SCOPE_LIMIT':
        result['state']='SCOPE_LIMIT'
        return result,()
    if explanation.get('state')!='STRUCTURAL_ONLY':
        return result,()
    tables=explanation['tables']
    need(type(tables) is list and len(tables)<=512)
    exact=[];ordinals=set();other_own=False;unknown=False;conflict=False;limited=False
    for table in tables:
        ordinal=table.get('ordinal')
        need(uint(ordinal,512) and ordinal>0 and ordinal not in ordinals)
        ordinals.add(ordinal)
        rows=table['rows']
        need(uint(rows,TYPED_ROWS))
        own=table.get('row_flags',{}).get('TOKEN',0)
        need(uint(own,rows))
        ref=table.get('reference_decode')
        if type(ref) is not dict:
            unknown|=rows>0
            continue
        result['recognized_tables']+=1
        state=ref.get('state')
        if state in ('UNAVAILABLE','SCOPE_LIMIT'):
            unknown|=rows>0
            limited|=state=='SCOPE_LIMIT'
            continue
        need(state in ('EXACT_64_TYPED_SCALARS_AGREE_ONLY','INCOMPLETE_OR_CONFLICT'))
        for key in ('direct_agree_rows','reference_assisted_agree_rows','contradictory_rows','unresolved_rows'):
            n=ref[key]
            need(uint(n,rows))
            result[key]+=n
        agree=ref['typed_agreement']
        n=agree['rows']
        need(uint(n,rows))
        display=ref.get('display_rows')
        need(uint(display,rows) and sum(ref[k] for k in ('direct_agree_rows','reference_assisted_agree_rows',
             'contradictory_rows','unresolved_rows'))==display
             and n==ref['direct_agree_rows']+ref['reference_assisted_agree_rows'])
        result['projected_endpoint_rows']+=n
        indirect=ref.get('possible_own_indirect_rows')
        need(uint(indirect,rows))
        conflict|=bool(ref['contradictory_rows'])
        if state!='EXACT_64_TYPED_SCALARS_AGREE_ONLY':
            other_own|=bool(own or n or indirect or display)
            continue
        # Independently validate the complete sequence, including the row
        # locators, not merely a positive string or a set of reconstructed IDs.
        need(n==64 and type(n) is int and agree['sequence']=='EXPECTED'
             and type(agree.get('per_call')) is list and len(agree['per_call'])==32
             and all(type(pair) is list and len(pair)==2 and all(type(x) is int and x==1 for x in pair)
                     for pair in agree['per_call'])
             and ref['direct_agree_rows']+ref['reference_assisted_agree_rows']==64
             and own==64 and ref['contradictory_rows']==ref['unresolved_rows']==indirect==0
             and ref.get('display_rows')==64 and ref.get('noncanonical_id_occurrences')==0
             and ref.get('shadowed_id_occurrences')==0 and agree.get('row_indices_omitted')==0)
        per=agree['row_indices_per_call']
        need(type(per) is list and len(per)==32)
        locations=[]
        for pair in per:
            need(type(pair) is list and len(pair)==2)
            for x in pair:
                need(type(x) is list and len(x)==1 and uint(x[0],rows) and x[0]>0)
                locations.append(x[0])
        need(all(a<b for a,b in zip(locations,locations[1:])))
        exact.append(ordinal)
    result['exact_tables']=len(exact)
    result['exact_table_ordinals']=sorted(exact)
    if conflict or (exact and other_own):
        result['state']='CONFLICT'
        result['roster_relation']='CONTRADICTORY_OR_EXTRA_OWN_ROWS'
    elif exact and not unknown:
        result['state']='EXACT_64_TYPED_SCALARS_AGREE_ONLY'
        result['roster_relation']=('ONE_EXACT_PROJECTION' if len(exact)==1 else
                                   'MULTIPLE_EXACT_PROJECTIONS_SAME_ROSTER')
        # All exact tables independently checked against EXPECTED. Return that
        # single logical roster once. This does not identify common trace events.
        result['endpoints']=len(EXPECTED)
        return result,EXPECTED
    elif limited:
        result['state']='SCOPE_LIMIT'
        result['roster_relation']='UNRESOLVED_PROJECTION'
    elif result['recognized_tables']:
        result['state']='INCOMPLETE'
        if unknown:result['roster_relation']='UNRESOLVED_PROJECTION'
    else:
        result['state']='UNAVAILABLE'
    return result,()


def typed_lane(d,idx,receipt,sha,explain,*,audit=None):
    if not idx or idx.get('status')!='enumerated':raise LaneError('MISSING')
    root,_,stamp=toc_info(d/'toc.xml',sha,idx['toc_sha256'])
    verify_instances(root,idx['tables'])
    selected=[t for t in idx['tables'] if t['schema'].casefold() in FAMILIES['os']]
    args=[t for t in idx['tables'] if t['schema'].casefold() in FAMILIES['os_args']]
    if not selected:raise LaneError('MISSING')
    status=status_for_exports(selected)
    if status:raise LaneError(status)
    total_bytes=total_rows=0
    for t in selected:
        need(type(t.get('file')) is str and re.fullmatch(r'table-[0-9]+\.xml',t['file']))
        p=d/t['file']
        file_check(p,TYPED_CAP)
        need(uint(t['rows'],TYPED_ROWS))
        total_bytes+=p.stat().st_size;total_rows+=t['rows']
    if total_bytes>TYPED_CAP or total_rows>TYPED_ROWS:raise LaneError('SCOPE_LIMIT')
    xml_bind(d,{'tables':selected},require_selector_echo=True,hosted_toc=root)
    if total_rows==0:raise LaneError('EMPTY')
    audit_call(audit,'explain_inputs',selected)
    explanation=explain(d,selected,receipt['capture'],root,sha)
    audit_call(audit,'typed_roster',explanation)
    if explanation.get('state')=='STRUCTURAL_ONLY':
        # The independently decoded table roster must be exactly the selected
        # bound roster. In particular a repeated table cannot count as a
        # second complete projection.
        need([(x.get('ordinal'),x.get('rows')) for x in explanation['tables']]==
             [(x['toc_ordinal'],x['rows']) for x in selected])
    audit_call(audit,'projection_identity',(idx,receipt,explanation))
    audit_call(audit,'projection_metadata',(idx,receipt,explanation))
    audit_call(audit,'typed_roster_invoked',None)
    result,roster=typed_roster(explanation)
    need(sha(d/'toc.xml')==stamp)
    result.update(message_tables=len(selected),argument_tables_not_joined=len(args))
    return result,roster


def checked_package_args(d,args):
    expected=d/'native-interval-preflight'/'prediction.instrdst'
    need(type(args) is list and args==['--package',str(expected),'--instrument',TITLE])
    need((expected.is_dir() or expected.is_file()) and not expected.is_symlink()
         and expected.resolve()==expected and expected.parent.resolve()==expected.parent)
    return list(args)


def invoke_export(invoke,trace,path,log,limit,selector=None):
    if limit<1:raise LaneError('TIMEOUT')
    args=['/usr/bin/xcrun','xctrace','export','--input',str(trace)]
    args+=['--toc'] if selector is None else ['--xpath',selector]
    args+=['--output',str(path)]
    res=invoke(args,log,limit)
    if res.get('reason')=='timeout':raise LaneError('TIMEOUT')
    if type(res.get('exit')) is not int or res['exit']!=0:raise LaneError('EXPORT_FAILED')
    file_check(path,TOC_CAP if selector is None else XML_CAP)
    return res


def native_lane(d,trace,idx,receipt,sha,invoke,summarize,reader,*,proof=None,audit_proof=None):
    """Independent exact schema export; never alter original census or record again."""
    if audit_proof is not None and audit_proof is not proof:audit_proof.clear()
    limit=time.monotonic()+NATIVE_SECONDS
    work=d/'native-interval-export';work.mkdir(mode=0o700)
    # Reuse the retained verified table directory when available; otherwise
    # permit ONE independent directory export from the same saved trace.
    retained=False
    try:
        if idx and idx.get('status')=='enumerated':
            _,_,stamp=toc_info(d/'toc.xml',sha,idx['toc_sha256'])
            shutil.copyfile(d/'toc.xml',work/'toc.xml')
            need(sha(work/'toc.xml')==stamp and sha(d/'toc.xml')==stamp)
            retained=True
    except Exception:
        if (work/'toc.xml').exists():(work/'toc.xml').unlink()
    if not retained:
        invoke_export(invoke,trace,work/'toc.xml',work/'toc.log',min(20,limit-time.monotonic()))
    root,ids,stamp=toc_info(work/'toc.xml',sha)
    matches=[(key,v) for key,v in ids.items() if key[1]==SCHEMA]
    if not matches:return dict(state='NOT_LISTED',rows=0,matched=0,pid_bound=0),(),{}
    if len(matches)!=1:return dict(state='AMBIGUOUS_TABLE',rows=0,matched=0,pid_bound=0),(),{}
    (rid,schema,instance),identity=matches[0]
    need(instance==1 and re.fullmatch('[0-9]{1,9}',rid))
    selector=f'/trace-toc/run[@number="{rid}"]/data/table[@schema="{SCHEMA}"]'
    path=work/'table-0.xml'
    res=invoke_export(invoke,trace,path,work/'export.log',min(20,limit-time.monotonic()),selector)
    shape=summarize(path)
    rows=shape['rows']
    need(uint(rows,1024) and shape.get('status')==('rows' if rows else 'empty'))
    table=dict(schema=SCHEMA,run=rid,instance=1,matching_tables=1,**identity,
               xpath=selector,file=path.name,status=shape['status'],rows=rows,
               sha256=sha(path),export={'exit':res['exit']})
    # Explicit selector/row/hash check as well as native parser's own provenance checks.
    xml_bind(work,{'tables':[table]},require_selector_echo=True,hosted_toc=root)
    public,private=reader(work,[table],receipt['capture'],receipt['producer_pid'])
    need(sha(work/'toc.xml')==stamp and sha(path)==table['sha256'])
    state=public.get('state')
    need(type(state) is str and state in NATIVE_STATES)
    result={'state':state}
    for key,cap in (('rows',1024),('matched',32),('pid_bound',32)):
        need(uint(public.get(key),cap))
        result[key]=public[key]
    if state not in ('DIAGNOSTIC_MATCHED','UNBOUND_PROCESS'):
        need(not private)
        # An optional independent diagnostic can inspect the already-bound
        # rejected export, but only for known semantic/layout failures and
        # only with verified, unchanged input digests. This is not a roster
        # proof and must never be supplied to the marker qualification path.
        if (state in ('FOREIGN_OR_CONFLICT','LAYOUT_UNRECOGNIZED')
                and type(private) is dict and audit_proof is not None and audit_proof is not proof):
            audit_proof.update(toc_sha256=stamp,xml_sha256=table['sha256'])
        return result,(),{}
    need(type(private) is dict and len(private)==32 and all(type(i) is int and 0<=i<32 for i in private)
         and result['rows']==result['matched']==32
         and (result['pid_bound']==32 if state=='DIAGNOSTIC_MATCHED' else result['pid_bound']<32))
    ordered=[]
    for i in range(32):
        pair=private[i]
        need(type(pair) in (tuple,list) and len(pair)==2 and all(uint(x) for x in pair) and pair[0]<pair[1])
        ordered.append(pair)
    need(all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])))
    # In-memory digest of the actual validated input for the final marker
    # binding recheck. Never publish private artifact digests.
    if proof is not None:proof.update(toc_sha256=stamp,xml_sha256=table['sha256'])
    # Never publish interval times, token, process identity or raw rows.
    return result,tuple((i,k) for i in sorted(private) for k in 'BE'),dict(zip(range(32),map(tuple,ordered)))


def compare(typed,tokens,native,native_tokens):
    result=dict(state='NOT_COMPARABLE',basis='ENDPOINT_ROSTER_ONLY',timing_equivalence='NOT_ESTABLISHED')
    if tokens and native_tokens:
        if tokens!=native_tokens:
            result['state']='MISMATCH'
        elif native['state']=='UNBOUND_PROCESS':
            result['state']='ROSTER_MATCH_PROCESS_UNBOUND'
        else:
            result['state']='ROSTER_MATCH_DIAGNOSTIC_ONLY'
    elif typed.get('state')=='CONFLICT' or native.get('state') in ('FOREIGN_OR_CONFLICT','AMBIGUOUS_TABLE','CONFLICT'):
        result['state']='CONFLICT_REPORTED'
    return result


CLOCK_REASONS=set("""NATIVE_ROSTER_MISSING NATIVE_ROSTER_INVALID NATIVE_ORDER_INVALID FILE_MISSING
SCOPE_LIMIT STALE_DIGEST TOC_UNAVAILABLE RECEIPT_UNBOUND SINGLE_RUN_UNPROVEN TOC_IDENTITY_INVALID
OS_TABLES_INCOMPLETE FILE_UNBOUND ROW_COUNT_INVALID XML_BIND_INVALID TYPED_UNAVAILABLE
TYPED_ROSTER_INVALID TYPED_LOCATORS_INVALID TYPED_CONFLICT_OR_UNAVAILABLE TIME_TAG_UNSUPPORTED
TIME_REFERENCE_UNSUPPORTED TIME_SHAPE_UNSUPPORTED TIME_ID_UNSUPPORTED TIME_TEXT_INVALID TIME_LAYOUT_CHANGED
TIME_COLUMN_AMBIGUOUS TIME_TYPE_UNPROVEN TIME_ROW_LAYOUT_INVALID TIME_ROW_COUNT_CHANGED TIME_ORDER_INVALID
XML_MALFORMED COMPARISON_UNAVAILABLE PROJECTION_LIMIT""".split())


CLOCK_COUNTS=('equal_start_values','equal_end_values','equal_interval_pairs','mismatched_interval_pairs')
CLOCK_STATES=('RAW_NUMERIC_EQUALITY','RAW_NUMERIC_MISMATCH')


def clock_counts(value):
    need(type(value) is dict and value.get('state') in CLOCK_STATES
         and type(value.get('compared_calls')) is int and value['compared_calls']==32)
    result=dict(state=value['state'],compared_calls=32)
    for k in CLOCK_COUNTS:
        need(uint(value.get(k),32))
        result[k]=value[k]
    a,b,p=(result[k] for k in CLOCK_COUNTS[:3])
    need(max(0,a+b-32)<=p<=min(a,b) and result['mismatched_interval_pairs']==32-p
         and (result['state']=='RAW_NUMERIC_EQUALITY')==(p==32))
    return result


def clock_projection(value,exact_ordinals):
    fixed=dict(basis='RAW_NUMERIC_SAME_TRACE_PROJECTIONS_ONLY',unit_equivalence='NOT_ESTABLISHED',
               epoch_equivalence='NOT_ESTABLISHED',native_provenance='CALLER_BOUND_ROSTER',
               placement='UNRESOLVED',request_device_link='UNVERIFIED',event_loss='UNKNOWN')
    need(type(value) is dict and all(value.get(k)==v for k,v in fixed.items()))
    state=value.get('state')
    count=value.get('projection_count')
    compared=value.get('all_projections_compared')
    need(state in ('NOT_COMPARABLE',*CLOCK_STATES) and uint(count,16) and type(compared) is bool
         and type(exact_ordinals) is list and all(uint(i,512) and i>0 for i in exact_ordinals)
         and sorted(set(exact_ordinals))==exact_ordinals)
    result=dict(fixed,state=state,compared_calls=value.get('compared_calls'),
                projection_count=count,all_projections_compared=compared)
    need(type(result['compared_calls']) is int)
    a=value.get('comparisons_to_native',[])
    b=value.get('comparisons_between_projections',[])
    statuses=value.get('projection_statuses',[])
    need(type(statuses) is list and len(statuses)<=16)
    checked={}
    for item in statuses:
        ordinal=item.get('ordinal')
        st=item.get('state')
        need(uint(ordinal,512) and ordinal in exact_ordinals and ordinal not in checked
             and st in ('RAW_VALUES_READ','NOT_COMPARABLE'))
        entry=dict(ordinal=ordinal,state=st)
        if st=='NOT_COMPARABLE':
            reason=item.get('reason')
            need(type(reason) is str and reason in CLOCK_REASONS)
            entry['reason']=reason
        else:
            need('reason' not in item)
        checked[ordinal]=entry
    result['projection_statuses']=[checked[i] for i in sorted(checked)]
    if state=='NOT_COMPARABLE':
        reason=value.get('reason')
        need(result['compared_calls']==0 and not compared and type(reason) is str and reason in CLOCK_REASONS
             and a==[] and b==[] and not any(k in value for k in CLOCK_COUNTS))
        return dict(result,reason=reason,comparisons_to_native=[],comparisons_between_projections=[])
    need(result['compared_calls']==32 and compared and value.get('single_run_checked') is True
         and count==len(exact_ordinals)>0 and set(checked)==set(exact_ordinals)
         and all(x['state']=='RAW_VALUES_READ' for x in checked.values())
         and type(a) is list and len(a)==count
         and type(b) is list and len(b)==count*(count-1)//2)
    by_native={};between={}
    for item in a:
        ordinal=item.get('ordinal')
        need(uint(ordinal,512) and ordinal in exact_ordinals and ordinal not in by_native)
        by_native[ordinal]=dict(ordinal=ordinal,**clock_counts(item))
    for item in b:
        left,right=item.get('left_ordinal'),item.get('right_ordinal')
        need(uint(left,512) and uint(right,512) and left in exact_ordinals and right in exact_ordinals
             and left!=right)
        left,right=sorted((left,right))
        need((left,right) not in between)
        between[left,right]=dict(left_ordinal=left,right_ordinal=right,**clock_counts(item))
    need(set(by_native)==set(exact_ordinals)
         and set(between)=={(i,j) for i in exact_ordinals for j in exact_ordinals if i<j})
    # Pairwise equality counts on the same 32 calls must satisfy Hamming
    # distance triangle bounds via the native roster. This is purely numeric
    # consistency, not a timebase or event-identity inference.
    for (i,j),peer in between.items():
        for k in CLOCK_COUNTS[:3]:
            u,v=by_native[i][k],by_native[j][k]
            need(max(0,u+v-32)<=peer[k]<=32-abs(u-v))
    all_equal=all(x['state']=='RAW_NUMERIC_EQUALITY' for x in (*by_native.values(),*between.values()))
    need((state=='RAW_NUMERIC_EQUALITY')==all_equal)
    if count==1:
        counts=clock_counts(value)
        need(all(counts[k]==by_native[exact_ordinals[0]][k] for k in (*CLOCK_COUNTS,'state','compared_calls')))
        result.update(counts)
    else:
        need(not any(k in value for k in CLOCK_COUNTS)) # no pooled interval counts
    return dict(result,single_run_checked=True,
                comparisons_to_native=[by_native[i] for i in exact_ordinals],
                comparisons_between_projections=[between[k] for k in sorted(between)])


class DualPaths:
    def __init__(self,d,path,j,sha,invoke,summarize,source=None,kit=None):
        self.d,self.path,self.j,self.sha,self.invoke,self.summarize=d,path,j,sha,invoke,summarize
        self.source,self.kit=source,kit
        self.data=dict(schema='hosted-dual-path/1',scope='SAME_HOSTED_CPU_CONTROL_CAPTURE',
            recording='PENDING',record_attempts=0,placement='UNRESOLVED',event_loss='UNKNOWN',
            request_device_link='UNVERIFIED',typed={'state':'PENDING'},
            native={'prepare':'PENDING','state':'PENDING'},
            comparison=compare({},(),{},()),interval_clock={'state':'NOT_COMPARABLE'},
            before_calls=dict(toc={'state':'NOT_OBSERVED'},exports=[],typed_roster={'state':'NOT_REACHED'}))
        self._audit_export_lines=0
        self.native_module=None
        self.native_proof={}
        self.native_audit_proof={}
        self.enabled=False
        self._own_file=False
        self._flush()

    def _log(self,text):
        # Caller only supplies fixed wording and bounded state/count fields.
        try:
            self.j._safe(self.j._emit,text)
        except Exception:
            pass

    def _flush(self):
        try:
            if self.path.is_symlink() or (self.path.exists() and not self._own_file):return
            temp=self.path.with_suffix('.next')
            with temp.open('x') as out:
                json.dump(self.data,out,sort_keys=True,allow_nan=False)
                out.flush();os.fsync(out.fileno())
            os.replace(temp,self.path)
            self._own_file=True
        except Exception:
            self._log('Optional dual-path aggregate unavailable; strict receipt unchanged.')

    def census_boundary(self,event,value,producer_pid=None):
        # Called from the base census without changing any decisions there.
        before=self.data['before_calls']
        if event=='toc':
            snapshot=audit_toc(value,producer_pid)
            before['toc']=snapshot
            self._flush()
            self._log(f'Before TOC validation: {snapshot["state"]}; tables={snapshot["table_count"]}, '
                      f'known views={len(snapshot["views"])}; schema and local attribute labels, not bindings.')
            for v in snapshot['views'][:AUDIT_LINE_LIMIT]:
                a=v['attributes']
                self._log(f'TOC view ordinal={v["ordinal"]} schema={v["schema"]} role={v["role"]} '
                          f'attribute_set={v["attribute_set"]} subsystem={a["subsystem"]} '
                          f'category={a["category"]} name={a["signpost_name"]} target_pid={a["target_pid"]}.')
            if len(snapshot['views'])>AUDIT_LINE_LIMIT:self._log('Remaining TOC views retained in the sibling receipt.')
        elif event=='toc_status':
            before['toc']={'state':enum(value,('EXPORT_FAILED','PARSE_FAILED','SCOPE_LIMIT'))}
            self._flush()
            self._log(f'Before TOC validation: {before["toc"]["state"]}.')
        elif event=='export':
            entry=audit_export(value)
            if entry is None:return
            if len(before['exports'])>=512:return
            before['exports'].append(entry)
            self._flush()
            if self._audit_export_lines<AUDIT_LINE_LIMIT:
                self._audit_export_lines+=1
                self._log(f'Before XML bind: ordinal={entry["ordinal"]} schema={entry["schema"]} '
                          f'export={entry["export_state"]} parsed_rows={entry["rows"]}.')
            elif self._audit_export_lines==AUDIT_LINE_LIMIT:
                self._audit_export_lines+=1
                self._log('Remaining known exports retained in the sibling receipt.')

    def typed_boundary(self,event,value):
        before=self.data['before_calls']
        if event=='explain_inputs':
            before['explain_inputs']=[x for t in value if (x:=audit_export(t)) is not None]
            self._flush()
            self._log(f'Before explain: {len(before["explain_inputs"])} bound message-lane views; see sibling receipt order.')
        elif event=='typed_roster':
            snapshot=audit_explanation(value)
            snapshot['call_attempted']=False
            before['typed_roster']=snapshot
            self._flush()
            self._log(f'Before typed_roster: argument={snapshot["argument_shape"]}, state={snapshot["state"]}, '
                      f'table_shape={snapshot["table_shape"]}, tables={snapshot["table_count"]}; no event pooling.')
            for v in snapshot['views'][:AUDIT_LINE_LIMIT]:
                typed=v.get('typed_agreement',{})
                slot=v.get('display_slot',{})
                self._log(f'Typed argument view input_position={v["input_position"]}, ordinal={v["ordinal"]}, '
                          f'rows={v["rows"]}, token_rows={v.get("token_rows")}, display_slot_rows={slot.get("rows")}, '
                          f'display_isolated_rows={v.get("display_isolated",{}).get("rows")}, '
                          f'display_order={slot.get("sequence","UNKNOWN")}, reference_state={v.get("reference_state","UNKNOWN")}, '
                          f'ref_display_rows={v.get("display_rows")}, typed_rows={typed.get("rows")}, '
                          f'direct={v.get("direct_agree_rows")}, assisted={v.get("reference_assisted_agree_rows")}, '
                          f'contradictions={v.get("contradictory_rows")}, unresolved={v.get("unresolved_rows")}, '
                          f'typed_order={typed.get("sequence","UNKNOWN")}, '
                          f'count_validation={v.get("count_validation","UNAVAILABLE")}.')
            if len(snapshot['views'])>AUDIT_LINE_LIMIT:self._log('Remaining typed argument views retained in the sibling receipt.')
        elif event=='projection_identity':
            result=dict(state='UNAVAILABLE',basis='RAW_PROCESS_IDENTITY_DIAGNOSTIC_ONLY',
                        projection_count=0,projections=[])
            try:
                self._bound_source('projection_identity.py')
                from projection_identity import inspect_identity
                idx,receipt,explanation=value
                # A defect in the optional checker must not edit the actual
                # arguments about to enter typed_roster.
                returned=inspect_identity(self.d,deepcopy(idx),deepcopy(receipt),self.sha,deepcopy(explanation))
                result=identity_projection(returned,explanation)
            except Exception:
                pass
            self.data['projection_identity']=result
            self._flush()
            self._log(f'Projection identity diagnostics: {result["state"]}; projections={result["projection_count"]}; no attribution claim.')
        elif event=='projection_metadata':
            result=dict(state='UNAVAILABLE',basis='RAW_SIGNPOST_METADATA_DIAGNOSTIC_ONLY',
                        projection_count=0,projections=[])
            try:
                self._bound_source('projection_metadata.py','projection_identity.py')
                from projection_metadata import inspect_metadata
                idx,receipt,explanation=value
                returned=inspect_metadata(self.d,deepcopy(idx),deepcopy(receipt),self.sha,deepcopy(explanation))
                result=metadata_projection(returned,explanation)
            except Exception:
                pass
            self.data['projection_metadata']=result
            self._flush()
            self._log(f'Projection metadata diagnostics: {result["state"]}; projections={result["projection_count"]}; no attribution claim.')
        elif event=='typed_roster_invoked':
            if 'call_attempted' in before['typed_roster']:
                before['typed_roster']['call_attempted']=True
                self._flush()
            self._log('Invoking typed_roster on the preceding argument.')

    def _bound_source(self,*names):
        if self.source is None or self.kit is None:return # isolated test doubles
        for name in names:
            a,b=self.source/name,self.kit/name
            if (not a.is_file() or not b.is_file() or a.is_symlink() or b.is_symlink()
                    or self.sha(a)!=self.sha(b)):
                raise LaneError('UNAVAILABLE')

    def prepare(self,usage):
        self._log('Native interval package: optional local preflight; original template unchanged on failure.')
        args=[]
        state='PREFLIGHT_ERROR'
        try:
            self._bound_source('native_intervals.py','native_prediction.instrpkg')
            import native_intervals as native
            need(native.SCHEMA==SCHEMA and native.TITLE==TITLE)
            built=native.prepare(self.d,usage)
            state=built.get('state')
            need(type(state) is str and state in PREPARE_STATES)
            if state=='BUILD_FAILED':
                for key,cap,lo in (('exit_code',255,-255),('line',10000,1),('column',10000,1)):
                    value=built.get(key)
                    if type(value) is int and lo<=value<=cap:
                        self.data['native']['prepare_'+key]=value
            if state=='BUILT':
                args=checked_package_args(self.d,built.get('record_args'))
                self.native_module=native
                self.enabled=True
            else:
                need(built.get('record_args')==[])
        except Exception as e:
            state='BUILD_TIMEOUT' if failure(e)=='TIMEOUT' else 'SOURCE_UNAVAILABLE' if isinstance(e,(ImportError,LaneError)) and failure(e)=='UNAVAILABLE' else 'PREFLIGHT_ERROR'
            self.enabled=False
            args=[]
        self.data['native']['prepare']=state
        self._log(f'Native interval preflight: {state}; '+('requested for the single recording.' if args else 'not requested.'))
        self._flush()
        return args

    def finish(self,trace,record,attempts,receipt,idx,*,interrupted=False):
        self.native_audit_proof={}
        self.data['record_attempts']=attempts if uint(attempts,1) else 0
        # No diagnostic export from a failed, timed-out, interrupted, or
        # unverified recording. Never retry recording with another template.
        if interrupted:
            disposition='INTERRUPTED'
        elif attempts!=1 or not record:
            disposition='NOT_RECORDED'
        elif record.get('reason')=='timeout':
            disposition='TIMEOUT'
        elif type(record.get('exit')) is not int or record['exit']!=0:
            disposition='RECORD_FAILED'
        elif not trace.is_dir() or trace.is_symlink():
            disposition='NO_TRACE'
        elif not receipt or type(receipt.get('producer_pid')) is not int or receipt['producer_pid']<=0:
            disposition='NO_VERIFIED_RECEIPT'
        else:
            disposition='ONE_SAVED_TRACE'
        self.data['recording']=disposition
        if disposition!='ONE_SAVED_TRACE':
            self.data['typed']['state']=disposition
            self.data['native']['state']=disposition if self.enabled else 'NOT_REQUESTED'
            self._log(f'Dual-path diagnostics: {disposition}; no additional recording.')
            self._flush()
            return
        self._log('Typed XML reader: independent message-projection check on the saved trace.')
        typed_tokens=native_tokens=()
        private_roster={}
        self.native_proof={}
        try:
            self._bound_source('marker_explain.py','message_refs.py')
            from marker_explain import explain
            typed,typed_tokens=typed_lane(self.d,idx,receipt,self.sha,explain,audit=self.typed_boundary)
        except Exception as e:
            typed={'state':failure(e)}
        self.data['typed']=typed
        self._log(f'Typed XML reader: {typed["state"]}; exact projections={typed.get("exact_tables",0)}, '
                  f'projected endpoint rows={typed.get("projected_endpoint_rows",0)}, '
                  f'comparable endpoint roster={typed.get("endpoints",0)}; not pooled event counts.')
        self._flush()
        prepare=self.data['native']['prepare']
        if self.enabled:
            self._log(f'Native interval reader: independent export from the same trace, bounded to {NATIVE_SECONDS}s.')
            try:
                native,native_tokens,private_roster=native_lane(self.d,trace,idx,receipt,self.sha,self.invoke,self.summarize,
                                                  self.native_module.read_intervals,proof=self.native_proof,
                                                  audit_proof=self.native_audit_proof)
            except Exception as e:
                native={'state':failure(e)}
        else:
            native={'state':'NOT_REQUESTED'}
        self.data['native']=dict(native,prepare=prepare,**{
            k:v for k,v in self.data['native'].items() if k in
            ('prepare_exit_code','prepare_line','prepare_column')})
        self._log(f'Native interval reader: {native["state"]}.')
        self.data['comparison']=compare(typed,typed_tokens,native,native_tokens)
        if typed_tokens==native_tokens==EXPECTED and private_roster:
            self._log('Interval clock cross-check: comparing raw diagnostic interval values only.')
            try:
                self._bound_source('interval_clock_check.py')
                from interval_clock_check import compare_intervals
                value=compare_intervals(self.d,idx,receipt,self.sha,private_roster)
                self.data['interval_clock']=clock_projection(value,typed['exact_table_ordinals'])
            except Exception as e:
                self.data['interval_clock']={'state':failure(e)}
            clock=self.data['interval_clock']
            self._log(f'Interval clock cross-check: {clock["state"]}; projections={clock.get("projection_count",0)}, '
                      f'native comparisons={len(clock.get("comparisons_to_native",[]))}, '
                      f'peer comparisons={len(clock.get("comparisons_between_projections",[]))}; no timing-equivalence claim.')
        self._log(f'Dual-path comparison: {self.data["comparison"]["state"]}; no timing-equivalence or device claim.')
        # Re-read native and built-in XML without the point message decoder.
        # Never pass the audit-only handle after native refusal. Keep results
        # separate: a corroborating view never changes the original verdict.
        try:
            self._bound_source('native_interval_join.py','builtin_interval_check.py','native_intervals.py')
            from native_interval_join import inspect_native_interval_join
            details=[]
            joined=inspect_native_interval_join(self.d,idx,receipt,self.sha,self.native_proof,
                                                 receipt_stamp=getattr(self,'receipt_stamp',None),endpoint_details=details)
            self.data['native_to_builtin']=joined
            try:
                from commission_state import write_once
                write_once(self.path.parent/'endpoint-process-native-join-details.json',
                           dict(schema='endpoint-process-details/1',scope='DESCRIPTIVE_ONLY',
                                reader_state=joined['state'],tables=details))
                self._log(f'Endpoint process detail (native join): {sum(t["calls"] for t in details)} comparisons across views, {sum(len(t["failures"]) for t in details)} discrepant role/call observations; see endpoint-process-native-join-details.json (descriptive only).')
            except Exception:
                self._log('Endpoint process detail (native join) unavailable; original join retained.')
            self._log(f'Native to built-in (independent of point text): {joined["state"]}; '
                      f'native={joined["native"]["state"]}; no attribution.')
            for v in joined['builtin']:
                self._log(f'Native to built-in table={v["ordinal"]}: state={v["state"]}; '
                          f'rows={v["rows"]}; timed rows={v["time_rows"]}; '
                          f'unique times={v["unique_time_calls"]}; ID and direct PID={v["direct_pid_id_time_calls"]}; '
                          f'plus both endpoint PIDs={v["direct_and_both_endpoint_thread_pid_id_time_calls"]}; '
                          f'plus name/category/subsystem={v["joint_known_metadata_id_time_calls"]}; '
                          f'conflicting candidates={v["conflicting_time_calls"]}.')
        except Exception:
            self.data['native_to_builtin']={'state':'UNAVAILABLE'}
        # Independent private-byte sampling diagnostic, no additional exports
        # or capture, never changes strict or marker eligibility.
        try:
            self._bound_source('coreml_cpu_samples.py','native_intervals.py')
            from coreml_cpu_samples import inspect_cpu_samples,STACK_UNRESOLVED_REASONS,STACK_FORMS
            samples=inspect_cpu_samples(self.d,idx,receipt,self.sha,private_roster,self.data['interval_clock'])
            self.data['coreml_cpu_samples']=samples
            self._log(f'Core ML CPU stack samples: {enum(samples.get("state"),("OBSERVED_DIAGNOSTIC_ONLY","UNAVAILABLE","NOT_LISTED","SCOPE_LIMIT"))}; '
                      f'views={len(samples["projections"])}; no Activity-event or device claim.')
            for v in samples['projections']:
                def count(k):return bounded(v.get(k),32768)
                same_pid=count('pid_both_match');unresolved=count('same_pid_stack_unresolved')
                all_unresolved=(same_pid is None or not same_pid or unresolved is None or unresolved>=same_pid)
                observed=lambda k:'UNDETERMINED' if all_unresolved else count(k)
                state=enum(v.get('state'),('SAMPLE_COUNTS_ONLY','EMPTY','SCOPE_LIMIT','NOT_EXPORTED',
                    'COHORT_NOT_EXPORTED','UNSUPPORTED_OR_INVALID','UNBOUND_COHORT','UNAVAILABLE'))
                self._log(f'CPU sample view ordinal={bounded(v.get("ordinal"),512)}: state={state}; '
                          f'rows={count("rows")}; same-PID={same_pid}; same-PID stacks unresolved={unresolved}; '
                          f'same-PID framework observations={observed("same_pid_coreml_image")}; '
                          f'public-selector spelling observations={observed("same_pid_prediction_selector")}; '
                          f'raw-window framework observations={observed("same_pid_coreml_image_raw_inside")}.')
                extra=v.get('additional_frames',{})
                if extra.get('state')=='LITERAL_CONTENT_ONLY':
                    n=extra['same_pid_forms'].get('LITERAL_FRAME_LIST',0)
                    if uint(n,32768) and n>0:
                        counts=extra['same_pid_counts']
                        paths=counts['coreml_path'];named=counts['prediction_selector']
                        windows=extra['raw_windows_with_selector']
                        if uint(paths,n) and uint(named,paths) and uint(windows,min(named,32)):
                            self._log(f'Extra-child projection only: explicit frame lists={n}; '
                                      f'CoreML path={paths}; prediction spelling={named}; '
                                      f'raw windows with spelling={windows}; not stack attribution.')
                # Only fixed labels and bounded integer values enter the
                # console, never XML tags, attributes, names or exception text.
                for field,field2,labels,prefix in (
                    ('decoded_stack_shape','unresolved',STACK_UNRESOLVED_REASONS,'Same-PID unresolved reasons'),
                    ('raw_stack_shape','forms',STACK_FORMS,'Raw stack column forms')):
                    values=v.get(field,{}).get(field2,{})
                    if not isinstance(values,dict):continue
                    compact=', '.join(f'{k}={values[k]}' for k in labels if uint(values.get(k),32768) and values[k]>0)
                    if compact:self._log(prefix+': '+compact+'.')
        except Exception:
            self.data['coreml_cpu_samples']={'state':'UNAVAILABLE'}
        self._flush()
        if self._own_file:self._log('Optional receipt is dual-path-diagnostics.json in the compatibility artifact.')
