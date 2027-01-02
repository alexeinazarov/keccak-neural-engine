"""One-pass assessment of the existing hosted CPU calibration receipts only.

Independent diagnostic lanes, never a new strict gate, recorder, or device
verdict. A matching aggregate records what the current invocation checked;
it does not re-observe private inputs or prove physical placement.
"""
from collections import Counter
import re
import marker_calibration as mc

SCHEMA='hosted-recorder-assessment/1'
GOOD=('rows','empty')
EXACT='EXACT_64_TYPED_SCALARS_AGREE_ONLY'
SOURCES={'recorder':('recorder-summary.json',1024**2),
         'dual':('dual-path-diagnostics.json',4*1024**2),
         'marker':('marker-calibration.json',16384),
         'inner':('inner-point-diagnostics.json',128*1024),
         'builtin':('builtin-interval-diagnostics.json',256*1024),
         'panel':('one-hosted-cpu.json',4*1024**2)}
UNMEASURED={'PENDING','TIMEOUT','NOT_REQUESTED','NOT_RECORDED','RECORD_FAILED','NO_TRACE','NO_VERIFIED_RECEIPT',
            'INTERRUPTED','UNAVAILABLE','MISSING','EMPTY','SCOPE_LIMIT','NOT_LISTED','EXPORT_UNAVAILABLE',
            'PROVENANCE_OR_DECODE_ERROR','LAYOUT_UNRECOGNIZED','INCOMPLETE','EXPORT_FAILED','INVALID'}


def integer(x,lo=0,hi=2**31):
    mc.need(mc.integer(x,lo,hi))
    return x


def panel_count(doc,source):
    """Prior same-workspace CPU-only panel claims, not a new vector check.
    The existing panel format has a build-source identity, not a fresh nonce.
    """
    mc.exact_fields(doc,dict(schema='hosted-panel-cpu/1',source=source,calls=640,states=20480,
                              policy='CPU_ONLY',placement='UNRESOLVED'))
    models=doc['models'];mc.need(type(models) is list and len(models)==10)
    labels=set();count=0
    for m in models:
        label=m['label'];mc.need(type(label) is str and label not in labels);labels.add(label)
        rows=m['calls'];mc.need(type(rows) is list and len(rows)==64)
        for i,c in enumerate(rows):
            mc.exact_fields(c,dict(iteration=i,policy='CPU_ONLY'))
            mc.need(all(type(c[k]) is str and re.fullmatch('[a-f0-9]{64}',c[k]) for k in ('actual','input')))
            mc.need(type(c['exact']) is bool);count+=int(c['exact'])
    return count


def remember_panel(folder,source):
    """Optional earlier output of this verified source build. No new work."""
    try:
        p=folder/SOURCES['panel'][0]
        if not p.exists() and not p.is_symlink():return None
        doc,digest=mc.bounded_document(p,SOURCES['panel'][1])
        return (source,digest,panel_count(doc,source))
    except Exception:return (None,None,None)


def same_session(folder,expected,stamps=None):
    """Use only the current invocation's in-memory results, corroborated by
    their exact local aggregate file contents. Never admit a stray old file.
    """
    docs={};bindings={};states={}
    for key,(name,cap) in SOURCES.items():
        p=folder/name
        try:
            want=expected.get(key)
            if want is None:
                states[key]='UNBOUND_FILE' if p.exists() or p.is_symlink() else 'ABSENT'
                continue
            doc,digest=mc.bounded_document(p,cap)
            if stamps is not None and key!='panel':mc.need(stamps.get(key)==digest)
            if key=='panel':
                source,stamp,count=want
                mc.need(source is not None and digest==stamp and count==panel_count(doc,source))
                docs[key]={'exact':count}
            else:
                mc.need(mc.same(doc,want))
                docs[key]=doc
            states[key]='MATCHED_LOCAL_AGGREGATE';bindings[key]=digest
        except Exception:states[key]='CHANGED_OR_INVALID'
    return docs,states,bindings


PROCESS_ROLES=('START_PROCESS','END_PROCESS')


def endpoint_process_projection(t):
    """Return only closed role/count dictionaries, never XML values.

    Empty means no such declaration in a decoded layout. A missing map
    means an older reader did not perform this check, not zero conflicts.
    """
    measured=t.get('endpoint_process_calls')
    mc.need(type(measured) is dict)
    if t['state'] not in ('BOUND_ROWS','EMPTY','INCONSISTENT'):
        mc.need(not measured)
        return {}
    cols=[c for c in t['columns'] if c['mnemonic'] in PROCESS_ROLES]
    mc.need(len(cols)==len(measured) and set(measured)=={c['mnemonic'] for c in cols})
    unique=integer(t['unique_time_calls'],0,32)
    clean={}
    for c in cols:
        role=c['mnemonic'];v=measured[role]
        mc.need(type(v) is dict and set(v)=={'matched','unresolved','conflicting'})
        counts={k:integer(v[k],0,unique) for k in ('matched','unresolved','conflicting')}
        mc.need(sum(counts.values())==unique and counts['conflicting']<=t['conflicting_time_calls']
                and max(t['id_time_calls'],t['capture_call_time_calls'])<=counts['matched'])
        if c['engineering_type']!='PROCESS':mc.need(counts['unresolved']==unique)
        clean[role]=counts
    return clean


def project_builtin(value,allowed_builtin=None,allowed_native=None):
    """Fixed schema/column/count projection of optional interval diagnostics.
    This reader is descriptive; no join promotes the marker or PID gate.
    """
    mc.need(type(value) is dict and value.get('scope')=='SAME_SAVED_HOSTED_INTERVALS_ONLY')
    state=value['state'];point=value['point_state'];n=integer(value['point_projections'],0,16)
    mc.need(state in ('DESCRIPTIVE_ONLY','UNAVAILABLE','SCOPE_LIMIT') and point in ('MATCHED','UNRESOLVED')
            and (n>0)==(point=='MATCHED'))
    if state!='DESCRIPTIVE_ONLY':
        mc.need(value['builtin']==[] and value['native'] is None and n==0)
        return dict(state=state,scope='SAME_SAVED_HOSTED_INTERVALS_ONLY',point_state=point,
                    point_projections=n,builtin=[],native=None)
    import builtin_interval_check as bi
    names={x.upper().replace('-','_') for x in bi.NAMES}|{'OTHER'}
    types={x.upper().replace('-','_') for x in bi.TYPES}|{'ABSENT','OTHER'}
    seen=set()
    def table(t,allowed,is_native=False):
        mc.need(type(t) is dict)
        ordinal=integer(t['ordinal'],1,512);rows=integer(t['rows'],0,4096);width=integer(t['column_count'],0,64)
        st=t['state'];mc.need(ordinal not in seen and (allowed is None or ordinal in allowed)
            and st in ('BOUND_ROWS','EMPTY','NOT_EXPORTED','UNAVAILABLE','SCOPE_LIMIT','LAYOUT_UNRECOGNIZED','INCONSISTENT'))
        seen.add(ordinal)
        cols=t['columns'];mc.need(type(cols) is list and len(cols)<=width)
        if st in ('BOUND_ROWS','EMPTY','INCONSISTENT'):mc.need(len(cols)==width and (rows>0)==(st!='EMPTY'))
        if st in ('NOT_EXPORTED','UNAVAILABLE','SCOPE_LIMIT'):mc.need(rows==width==0 and not cols)
        clean=[]
        for i,col in enumerate(cols,1):
            mc.need(mc.same(col['position'],i) and col['mnemonic'] in names and col['engineering_type'] in types)
            clean.append(dict(position=i,mnemonic=col['mnemonic'],engineering_type=col['engineering_type']))
        extra=set(getattr(bi,'ENDPOINT_ROWS',()))|set(getattr(bi,'ENDPOINT_CALLS',()))
        # Previous receipts contain NONE of the split thread counters. Do
        # not coerce those missing observations to zero on historical replay.
        extended=bool(extra and extra.intersection(t))
        if allowed is not None or extended:mc.need(extra<=set(t))
        counts={k:integer(t[k],0,rows if k in bi.ROW_COUNTS else 32)
                for k in (*bi.ROW_COUNTS,*bi.CALL_COUNTS) if extended or k not in extra}
        if st not in ('BOUND_ROWS','INCONSISTENT'):mc.need(not any(counts.values()))
        conflicts=counts.get('native_pid_conflicting_rows',0)
        mc.need((st=='INCONSISTENT')==(is_native and conflicts>0) and (is_native or conflicts==0))
        q=counts
        mc.need(q['direct_pid_match_rows']<=q['direct_pid_rows'] and q['thread_pid_match_rows']<=q['thread_pid_rows']
            and q['unique_time_calls']+q['ambiguous_time_calls']<=32 and q['unique_time_calls']<=q['time_rows']
            and q['conflicting_time_calls']<=q['unique_time_calls'])
        for base in ('id_time','capture_call_time'):
            base_count=q[base+'_calls']
            mc.need(base_count+q['conflicting_time_calls']<=q['unique_time_calls'])
            direct=q['direct_pid_'+base+'_calls'];thread=q['thread_pid_'+base+'_calls']
            mc.need(direct<=base_count and thread<=base_count
                    and max(0,direct+thread-base_count)<=q['both_pid_'+base+'_calls']<=min(direct,thread))
        mc.need(q['metadata_id_time_calls']<=q['id_time_calls'])
        if extended:
            def intersection(x,y,z,scope):
                mc.need(max(0,x+y-scope)<=z<=min(x,y))
            roles={c['mnemonic'] for c in clean if c['engineering_type']=='THREAD'}
            for role in ('start_thread','end_thread'):
                n=q[role+'_pid_rows'];matched=q[role+'_pid_match_rows']
                mc.need(matched<=n and q[role+'_pid_id_time_calls']<=matched)
                if role.upper() not in roles:mc.need(n==0)
            intersection(q['start_thread_pid_match_rows'],q['end_thread_pid_match_rows'],
                         q['both_endpoint_thread_pid_match_rows'],rows)
            both=q['both_endpoint_thread_pid_id_time_calls']
            intersection(q['start_thread_pid_id_time_calls'],q['end_thread_pid_id_time_calls'],
                         both,q['id_time_calls'])
            intersection(q['direct_pid_id_time_calls'],both,
                         q['direct_and_both_endpoint_thread_pid_id_time_calls'],q['id_time_calls'])
            mc.need(both<=q['both_endpoint_thread_pid_match_rows']
                and q['endpoint_pid_conflicting_time_calls']<=q['conflicting_time_calls']
                and q['name_id_time_calls']<=min(q['name_match_rows'],q['id_time_calls']))
        if point=='UNRESOLVED':mc.need(not any(q.get(k,0) for k in bi.CALL_COUNTS))
        # Live capture must include the complete new family. Historical
        # assessment replay must neither invent fields nor certify them.
        if allowed is not None or 'endpoint_process_calls' in t:
            counts['endpoint_process_calls']=endpoint_process_projection(t)
        return dict(ordinal=ordinal,state=st,rows=rows,column_count=width,columns=clean,**counts)
    rows=value['builtin'];mc.need(type(rows) is list and len(rows)<=16)
    builtin=[table(t,allowed_builtin) for t in rows]
    native=None if value['native'] is None else table(value['native'],allowed_native,True)
    if state!='DESCRIPTIVE_ONLY':mc.need(not builtin and native is None and n==0)
    return dict(state=state,scope='SAME_SAVED_HOSTED_INTERVALS_ONLY',point_state=point,
                point_projections=n,builtin=builtin,native=native)


def assess(docs,states,bindings,live_binding):
    """Every check is separately guarded. Missing prerequisites are not zero
    measurements; malformed positive claims remain inconsistencies.
    """
    strict=docs.get('recorder',{});dual=docs.get('dual',{});marker=docs.get('marker');inner=docs.get('inner')
    checks={}
    def emit(name,state,reason,**counts):
        checks[name]=dict(state=state,reason=reason,**counts)
    def matched(name,reason,**counts):emit(name,'SUPPORTED',reason,**counts)
    def observed(name,reason,**counts):emit(name,'OBSERVED',reason,**counts)
    def blocked(name,reason,**counts):emit(name,'BLOCKED',reason,**counts)
    def missing(name,reason,**counts):emit(name,'NOT_MEASURED',reason,**counts)
    def run(name,fn):
        try:fn()
        except Exception:emit(name,'INCONSISTENT','AGGREGATE_VALIDATOR_REFUSED')
    def require(source,name):
        state=states.get(source,'ABSENT')
        if state=='MATCHED_LOCAL_AGGREGATE':return True
        if state=='ABSENT':missing(name,'NO_CURRENT_AGGREGATE')
        else:emit(name,'INCONSISTENT','CURRENT_AGGREGATE_NOT_BOUND')
        return False

    def legacy():
        if not require('recorder','legacy'):return
        from recorder_notice import nominal,REASONS
        mc.exact_fields(strict,dict(schema='hosted-recorder/4',scope='HOSTED_W8_CPU'))
        if strict['state']=='STOPPED':
            mc.need(type(strict['reason']) is str and strict['reason'] in REASONS)
            blocked('legacy',strict['reason'])
        elif strict['state']=='DIAGNOSTIC_ONLY':
            mc.need(nominal(strict));matched('legacy','EXISTING_NOMINAL_CONTRACT')
        elif strict['state']=='INCOMPLETE':missing('legacy','NOT_TERMINATED')
        else:mc.need(False)
    run('legacy',legacy)

    def recording():
        if not require('recorder','recording'):return
        attempts=integer(strict.get('record_attempts',0),0,1)
        if attempts==0:return missing('recording','NOT_ATTEMPTED')
        result=strict.get('record_result')
        if result=='timeout':
            mc.need(not dual or dual.get('recording')=='TIMEOUT')
            return blocked('recording','PARENT_TIMEOUT',attempts=1,elapsed_ms=integer(strict['record_ms']))
        if result=='ok':
            mc.need(strict.get('trace_present') is True)
            if dual:mc.need(dual.get('recording') in ('ONE_SAVED_TRACE','NO_VERIFIED_RECEIPT','INTERRUPTED'))
            return observed('recording','ONE_SAVED_TRACE',attempts=1,elapsed_ms=integer(strict['record_ms']))
        blocked('recording','RECORD_NOT_COMPLETED',attempts=1)
    run('recording',recording)

    def traced_cpu():
        if not require('recorder','traced_outputs'):return
        n=strict.get('exact_cpu_calls')
        if n is None:return missing('traced_outputs','NO_VERIFIED_TRACED_OUTPUTS')
        integer(n,0,32)
        if n==32 and strict.get('receipt_present') is True and 'producer_error' not in strict:
            matched('traced_outputs','RECORDED_EXACT_OUTPUT_COUNT',calls=n)
        else:blocked('traced_outputs','TRACED_OUTPUTS_NOT_VERIFIED',calls=n)
    run('traced_outputs',traced_cpu)
    def plain():
        if not require('panel','plain_panel'):return
        count=integer(docs['panel']['exact'],0,640)
        if count==640:observed('plain_panel','REPORTED_EXACT_SOURCE_MATCH_NOT_SESSION_NONCE',exact=count,calls=640)
        else:blocked('plain_panel','REPORTED_NONEXACT',exact=count,calls=640)
    run('plain_panel',plain)

    tables=strict.get('tables')
    def coverage():
        if not require('recorder','coverage'):return
        if not tables:return missing('coverage','NO_CENSUS')
        mc.need(type(tables) is list and 1<=len(tables)<=512 and mc.same(strict['instances'],len(tables)))
        mc.need(all(type(t['ordinal']) is int for t in tables) and
                sorted(t['ordinal'] for t in tables)==list(range(1,len(tables)+1)))
        mc.need(len({t['run'] for t in tables})==1)
        omitted=Counter(t['status'] for t in tables if t['status'] not in (*GOOD,'outside_filter'))
        excluded=sum(t['status']=='outside_filter' for t in tables)
        mc.need(mc.same(dict(omitted),strict['omissions']) and mc.same(excluded,strict['excluded']))
        facts=dict(instances=len(tables),excluded=excluded,omitted=sum(omitted.values()))
        if omitted:return blocked('coverage','SELECTED_EXPORTS_INCOMPLETE',**facts)
        matched('coverage','SELECTED_EXPORTS_ONLY',**facts)
    run('coverage',coverage)

    def bind():
        if not require('recorder','xml_binding'):return
        if not tables:return missing('xml_binding','NO_CENSUS')
        primary=[t for t in tables if t['family'] in ('os','os_args','coreml')]
        if not primary:return missing('xml_binding','NO_PRIMARY_TABLES')
        if any(t['status'] not in GOOD for t in primary) or strict.get('primary_selector_echo') is not True:
            return blocked('xml_binding','PRIMARY_BIND_NOT_COMPLETED')
        # Existing complete catalogue/selector validator, not a new gate.
        mc.trace_catalogue(strict)
        matched('xml_binding','PRIMARY_BIND_RETAINED',tables=len(primary))
    run('xml_binding',bind)

    def literal():
        if not require('recorder','literal'):return
        if 'marker_distinct' not in strict:return missing('literal','NOT_SCREENED')
        facts={k:integer(strict[k],0,32768) for k in
               ('marker_distinct','marker_duplicates','unexpected_markers','ambiguous_fields','marker_tables_with_literals')}
        if facts['marker_distinct']==64 and not facts['marker_duplicates'] and not facts['unexpected_markers'] and facts['marker_tables_with_literals']==1:
            matched('literal','LEGACY_LITERAL_MATCH',**facts)
        else:blocked('literal','LEGACY_FLAT_LITERAL_GAP',**facts)
    run('literal',literal)

    def coreml():
        if not require('recorder','coreml'):return
        if not tables:return missing('coreml','NO_CENSUS')
        selected=[t for t in tables if t['family']=='coreml']
        if not selected:return blocked('coreml','SCHEMA_NOT_LISTED',listed=0)
        good=[t for t in selected if t['status'] in GOOD]
        rows=sum(integer(t['rows']) for t in good)
        mc.need(all(t['status']==('rows' if t['rows'] else 'empty') for t in good))
        if 'core_export_rows' in strict:mc.need(mc.same(rows,strict['core_export_rows']))
        facts=dict(listed=len(selected),exported=len(good),rows=rows)
        if len(good)!=len(selected):blocked('coreml','EXPORT_INCOMPLETE',**facts)
        elif rows==0:blocked('coreml','EXPORTED_EMPTY',**facts)
        else:observed('coreml','ROWS_PRESENT_NOT_REQUEST_ATTRIBUTED',**facts)
    run('coreml',coreml)

    def body():
        if not require('recorder','observer_body'):return
        if not strict.get('stream'):return missing('observer_body','WORKLOAD_BODY_NOT_VERIFIED')
        if strict.get('stream')!='MATCHED' and strict.get('frame_replay',{}).get('state')!='EXACT_68_CHECKS_PASSED':
            return blocked('observer_body','BODY_REPLAY_NOT_VERIFIED')
        matched('observer_body',mc.observer_kind(strict),records=68,workload_endpoints=64,sentinel_endpoints=4)
    run('observer_body',body)
    def footer():
        if not require('recorder','observer_footer'):return
        frame=strict.get('observer_screen',{}).get('frame')
        if frame is None:
            if strict.get('stream')=='MATCHED':matched('observer_footer','STRICT_UNFRAMED_REPLAY')
            else:missing('observer_footer','NO_RETAINED_FRAME')
        elif mc.same(frame,mc.EXPECTED_FRAME):blocked('observer_footer','FINISHED_COUNT_NOT_LEGACY_DROPPED_COUNT')
        elif mc.same(frame,mc.STRICT_FRAMED_BODY['frame']):matched('observer_footer','STRICT_FRAME')
        else:blocked('observer_footer','UNRECOGNIZED_OR_INCOMPLETE_FRAME')
    run('observer_footer',footer)
    def sentinels():
        if not require('recorder','observer_sentinels'):return
        groups=strict.get('observer_screen',{}).get('groups',{})
        if not groups:return missing('observer_sentinels','NOT_MEASURED')
        count=sum(2 for k in ('pre','post') if mc.same(groups.get(k),mc.EXPECTED_OBSERVER['groups'][k]))
        if count==4:matched('observer_sentinels','ALL_SENTINEL_ENDPOINTS',endpoints=count)
        else:blocked('observer_sentinels','SENTINELS_NOT_COMPLETE',endpoints=count)
    run('observer_sentinels',sentinels)


    def loss():
        mc.need(all(x.get('event_loss','UNKNOWN')=='UNKNOWN' for x in (strict,dual,marker or {},inner or {})))
        shape=strict.get('observer_screen',{}).get('frame',{}).get('shape',{})
        scope=('NOT_REPORTED' if shape.get('loss_scope')=='NOT_REPORTED' else
               'FILTERED_FOOTER_ZERO_ONLY' if shape.get('summary')=='COUNT_68_DROPPED_0' else 'UNKNOWN')
        missing('event_loss','GLOBAL_LOSS_UNKNOWN_NOT_INFERRED_FROM_FILTERED_COUNT',footer_loss_scope=scope)
    run('event_loss',loss)

    def same_capture_claim():
        # A reported positive raw lane can only originate after finish() has
        # accepted one saved recording and its producer receipt. This is a
        # consistency check, not a reconstruction of private provenance.
        mc.exact_fields(dual,dict(schema='hosted-dual-path/1',scope='SAME_HOSTED_CPU_CONTROL_CAPTURE',
            recording='ONE_SAVED_TRACE',record_attempts=1,placement='UNRESOLVED',
            request_device_link='UNVERIFIED',event_loss='UNKNOWN'))
        if strict:
            mc.exact_fields(strict,dict(record_attempts=1,record_result='ok',trace_present=True,
                                        receipt_present=True,exact_cpu_calls=32))
            mc.need('producer_error' not in strict)

    def native_reader_claim():
        same_capture_claim()
        n=dual['native'];st=n['state']
        mc.need(st in ('UNBOUND_PROCESS','DIAGNOSTIC_MATCHED'))
        mc.exact_fields(n,dict(prepare='BUILT',rows=32,matched=32))
        count=integer(n['pid_bound'],0,32)
        mc.need((count==32)==(st=='DIAGNOSTIC_MATCHED'))
        return count

    def complete_native_claim():
        count=native_reader_claim()
        mc.exact_fields(dual['comparison'],dict(basis='ENDPOINT_ROSTER_ONLY',timing_equivalence='NOT_ESTABLISHED',
                 state='ROSTER_MATCH_PROCESS_UNBOUND' if count<32 else 'ROSTER_MATCH_DIAGNOSTIC_ONLY'))
        return count

    context=dict(msg=None,ordinals=[],exact=False)
    def typed():
        if not require('recorder','structured_xml'):return
        e=strict.get('marker_explanation')
        if e is None or type(e) is dict and e.get('state') in ('UNAVAILABLE','SCOPE_LIMIT','UNBOUND_TOKEN'):
            # The strict explanation also includes argument tables and may
            # never run (or exceed its scope) while the independent message
            # lane does succeed. Absence of corroboration is not contradiction.
            claim=dual.get('typed',{})
            if claim.get('state')==EXACT:
                same_capture_claim()
                ordinals=claim['exact_table_ordinals']
                mc.need(type(ordinals) is list and 1<=len(ordinals)<=16
                    and all(mc.integer(n,1,512) for n in ordinals) and sorted(set(ordinals))==ordinals)
                mc.exact_fields(claim,dict(exact_tables=len(ordinals),endpoints=64,
                    projected_endpoint_rows=64*len(ordinals),contradictory_rows=0,unresolved_rows=0))
                return missing('structured_xml','STRICT_EXPLANATION_UNAVAILABLE_DUAL_UNCORROBORATED',
                               reported_projections=len(ordinals),reported_endpoints=64)
            return missing('structured_xml','NO_STRUCTURED_EXPLANATION')
        mc.exact_fields(e,dict(state='STRUCTURAL_ONLY',scope='PER_TABLE_NOT_EVENT_OR_DEVICE'))
        primary=[t for t in tables if t['family'] in ('os','os_args')]
        entries=e['tables'];mc.need(type(entries) is list and len(entries)==len(primary)<=512)
        mc.need(mc.same([(x['ordinal'],x['rows']) for x in entries],[(x['ordinal'],x['rows']) for x in primary]))
        ids={t['ordinal'] for t in primary if t['family']=='os'}
        msg=dict(e,tables=[x for x in entries if x['ordinal'] in ids]);context['msg']=msg
        from dual_paths import typed_roster,EXPECTED
        value,roster=typed_roster(msg);context.update(ordinals=value['exact_table_ordinals'],exact=roster==EXPECTED)
        value.update(message_tables=len(ids),argument_tables_not_joined=len(primary)-len(ids))
        if not require('dual','structured_xml'):return
        mc.need(mc.same(value,dual['typed']))
        facts=dict(projections=len(context['ordinals']),projected_rows=value['projected_endpoint_rows'],endpoints=value['endpoints'])
        if context['exact']:
            same_capture_claim();matched('structured_xml','SAME_LOGICAL_ROSTER_PER_VIEW',**facts)
        elif value['state']=='CONFLICT':blocked('structured_xml','CONTRADICTORY_PROJECTIONS',**facts)
        else:missing('structured_xml','INCOMPLETE_TYPED_ROSTER',**facts)
    run('structured_xml',typed)

    def projection(name,key,validator_name,count_key):
        if not require('dual',name):return
        value=dual.get(key)
        if value is None:return missing(name,'NOT_CAPTURED')
        # Internal shape still checked on its own ordinals when the strict
        # explanation is unavailable; this can never establish cohort match.
        msg=context['msg']
        if msg is None:
            views=value.get('projections',[]);mc.need(type(views) is list and len(views)<=16)
            msg=dict(state='STRUCTURAL_ONLY',tables=[dict(ordinal=integer(x['ordinal'],1,512),
                        reference_decode={'state':EXACT}) for x in views])
        import dual_paths as dp
        result=getattr(dp,validator_name)(value,msg)
        facts=dict(projections=[dict(ordinal=x['ordinal'],complete=x[count_key],observed=x['observed_rows'])
                                 for x in result['projections']])
        if result['state'] in ('MATCHED','MISMATCH'):same_capture_claim()
        if result['state']=='MISMATCH':blocked(name,'MEASURED_CONTRADICTION',**facts)
        elif result['state']=='MATCHED' and context['exact']:matched(name,'ALL_EXPECTED_PROJECTIONS_MATCH',**facts)
        else:missing(name,'UNRESOLVED_OR_UNBOUND_COHORT',**facts)
    run('xml_pid_ids',lambda:projection('xml_pid_ids','projection_identity','identity_projection','complete_identity_rows'))
    run('xml_metadata',lambda:projection('xml_metadata','projection_metadata','metadata_projection','complete_metadata_rows'))

    def preflight():
        if not require('dual','native_package'):return
        from dual_paths import PREPARE_STATES
        value=dual.get('native',{}).get('prepare')
        if value in (None,'PENDING'):return missing('native_package','NO_COMPLETED_PREFLIGHT')
        mc.need(value in PREPARE_STATES)
        if value=='BUILT':observed('native_package','OPTIONAL_NATIVE_PACKAGE_BUILT')
        else:blocked('native_package',value)
    run('native_package',preflight)


    def native():
        if not require('dual','native_roster'):return
        n=dual.get('native',{});st=n.get('state')
        if st in UNMEASURED or st is None:return missing('native_roster','NOT_COMPARABLE')
        if st in ('FOREIGN_OR_CONFLICT','AMBIGUOUS_TABLE','PROVENANCE_ERROR'):return blocked('native_roster','NATIVE_CONFLICT')
        native_reader_claim()
        if context['exact']:
            complete_native_claim()
            matched('native_roster','MATCHED_ROSTER_ONLY',intervals=32)
        else:
            c=dual['comparison']
            mc.exact_fields(c,dict(basis='ENDPOINT_ROSTER_ONLY',timing_equivalence='NOT_ESTABLISHED'))
            if c['state'] in ('MISMATCH','CONFLICT_REPORTED'):
                return blocked('native_roster','XML_NATIVE_COMPARISON_CONFLICT',reported_intervals=32)
            if c['state']!='NOT_COMPARABLE':complete_native_claim()
            missing('native_roster','UNBOUND_XML_COHORT',reported_intervals=32)
    run('native_roster',native)
    def native_pid():
        if not require('dual','native_pid'):return
        n=dual.get('native',{});st=n.get('state')
        if st=='FOREIGN_OR_CONFLICT':return missing('native_pid','NATIVE_CONFLICT_PREVENTED_PID_BIND')
        if st not in ('UNBOUND_PROCESS','DIAGNOSTIC_MATCHED'):return missing('native_pid','NOT_MEASURED')
        count=native_reader_claim()
        if count==32:matched('native_pid','NATIVE_PROCESS_BOUND',bound=count)
        else:blocked('native_pid','NATIVE_PROCESS_UNBOUND',bound=count,required=32)
    run('native_pid',native_pid)
    def clock():
        if not require('dual','raw_clock'):return
        value=dual.get('interval_clock',{});st=value.get('state')
        if not value or value=={'state':'NOT_COMPARABLE'} or st in UNMEASURED:return missing('raw_clock','NOT_COMPARABLE')
        from dual_paths import clock_projection
        ordinals=context['ordinals'] or dual.get('typed',{}).get('exact_table_ordinals',[])
        result=clock_projection(value,ordinals)
        if st=='NOT_COMPARABLE':return missing('raw_clock',result['reason'])
        # The matrix validator alone cannot establish that a complete native
        # roster ever existed. Refuse positive comparisons on a rejected or
        # malformed native recording, even when the pair-count matrix fits.
        try:complete_native_claim()
        except Exception:return emit('raw_clock','INCONSISTENT','NATIVE_ROSTER_REQUIRED_FOR_CLOCK_COMPARISON')
        facts=dict(calls=result['compared_calls'],native_comparisons=len(result['comparisons_to_native']),
                   peer_comparisons=len(result['comparisons_between_projections']))
        if st=='RAW_NUMERIC_MISMATCH':blocked('raw_clock','NUMERIC_MISMATCH',**facts)
        elif context['exact']:matched('raw_clock','RAW_NUMERIC_EQUALITY_ONLY',**facts)
        else:missing('raw_clock','UNBOUND_XML_COHORT',**facts)
    run('raw_clock',clock)

    def inner_points():
        if not require('inner','inner_points'):return
        import inner_point_check as ipc
        PAIR_KEYS,gaps=ipc.PAIR_KEYS,ipc.gaps
        new=set(getattr(ipc,'NEW_COUNTS',()))
        mc.exact_fields(inner,dict(basis='BOUND_POINT_ROW_CONTAINMENT_AND_RAW_IDENTITY_ONLY',
                               placement='UNRESOLVED',event_loss='UNKNOWN',request_device_link='UNVERIFIED'))
        views=inner['projections'];mc.need(type(views) is list and len(views)<=16 and mc.same(len(views),inner['projection_count']))
        seen=set();summaries=[];checked=0
        entries={x['ordinal']:x for x in context['msg']['tables']} if context['msg'] else {}
        for v in views:
            ordinal=integer(v['ordinal'],1,512);mc.need(ordinal not in seen);seen.add(ordinal)
            h={k:integer(v[k],0,32) for k in ('gaps_zero','gaps_one','gaps_two','gaps_more')}
            mc.need(mc.same(v['calls'],32) and sum(h.values())==32)
            if ordinal in entries:
                loc=[x[0] for pair in entries[ordinal]['reference_decode']['typed_agreement']['row_indices_per_call'] for x in pair]
                _,expected=gaps(loc);mc.need(mc.same(h,expected))
            summary=dict(ordinal=ordinal,**h);st=v['state']
            mc.need(st in ('DESCRIPTIVE_ONLY','UNAVAILABLE','SCOPE_LIMIT'))
            if st=='DESCRIPTIVE_ONLY':
                checked+=1;p=v['pair_counts'];cap=h['gaps_two']
                # Historical retained aggregates may have the exact prior
                # key-set. Never treat missing new observations as zero.
                mc.need(type(p) is dict and set(p) in (set(PAIR_KEYS),set(PAIR_KEYS)-new)
                        and all(mc.integer(n,0,cap) for n in p.values()) and p['pairs_checked']==cap)
                partitions=[('both_pid_pairs','pid_mismatch_pairs','pid_unresolved_pairs'),
                    ('both_within_closed_raw_pairs','time_outside_pairs','time_order_conflict_pairs','time_unresolved_pairs'),
                    ('inner_same_nonzero_id_pairs','inner_different_id_pairs','inner_id_unresolved_pairs'),
                    ('all_four_same_nonzero_id_pairs','all_four_id_mismatch_pairs','all_four_id_unresolved_pairs'),
                    ('all_four_receipt_id_match_pairs','receipt_id_mismatch_pairs','receipt_id_unresolved_pairs'),
                    ('both_study_subsystem_pairs','other_subsystem_pairs','subsystem_unresolved_pairs'),
                    ('both_study_category_pairs','other_category_pairs','category_unresolved_pairs'),
                    ('both_prediction_name_pairs','other_name_pairs','name_unresolved_pairs'),
                    ('begin_end_raw_spelling_pairs','other_event_role_spelling_pairs','event_role_unresolved_pairs')]
                mc.need(all(sum(p[k] for k in partition)==cap for partition in partitions))
                mc.need(p['joint_pid_time_id_begin_end_pairs']<=min(p[k] for k in
                    ('both_pid_pairs','both_strict_inside_raw_pairs','inner_same_nonzero_id_pairs','begin_end_raw_spelling_pairs'))
                    and p['joint_coreml_subsystem_hint_pairs']<=min(p['joint_pid_time_id_begin_end_pairs'],p['both_coreml_subsystem_hint_pairs']))
                summary.update(pairs_checked=cap,joint_pairs=p['joint_pid_time_id_begin_end_pairs'],
                    receipt_id_mismatch=p['receipt_id_mismatch_pairs'],coreml_hint=p['both_coreml_subsystem_hint_pairs'],
                    joint_coreml_hint=p['joint_coreml_subsystem_hint_pairs'])
                if new and new<=set(p):
                    eq=[]
                    for label in ('subsystem','category','name'):
                        counts=[p[f'{label}_raw_{kind}_pairs'] for kind in ('equal','different','unresolved')]
                        mc.need(sum(counts)==cap);eq.append(counts[0])
                    coherent=p['coherent_label_signature_pairs'];distinct=p['distinct_coherent_label_signatures']
                    largest=p['largest_coherent_label_signature_pairs'];joint=p['joint_coherent_label_signature_pairs']
                    raw_joint=p['joint_pid_time_id_begin_end_pairs'];ratio=p['raw_duration_ratio_pairs']
                    bins={k:p[f'raw_duration_ratio_{k}_pairs'] for k in ('lt_quarter','quarter_to_half',
                              'half_to_three_quarters','ge_three_quarters')}
                    mc.need(max(0,sum(eq)-2*cap)<=coherent<=min(eq)
                        and max(0,coherent+raw_joint-cap)<=joint<=min(coherent,raw_joint)
                        and ((coherent==distinct==largest==0) or (1<=distinct<=coherent and
                             1<=largest<=coherent-distinct+1 and largest*distinct>=coherent))
                        and sum(bins.values())==ratio and ratio<=joint
                        and ratio+p['raw_duration_ratio_unresolved_pairs']==cap)
                    summary.update(extended_labels='OBSERVED',coherent_labels=coherent,
                                   distinct_label_signatures=distinct,largest_label_signature=largest,
                                   joint_coherent_labels=joint,qualified_raw_ratio_bins=bins)
                else:summary['extended_labels']='NOT_CAPTURED'
            summaries.append(summary)
        if views and context['exact']:mc.need(seen==set(context['ordinals']))
        expected='DESCRIPTIVE_ONLY' if views and checked==len(views) else 'PARTIAL' if checked else 'UNAVAILABLE'
        mc.need(inner['state']==expected or not views and inner['state']=='SCOPE_LIMIT')
        if checked:observed('inner_points','DESCRIPTIVE_PAIR_COUNTS_NOT_ATTRIBUTION',projections=summaries)
        else:missing('inner_points','NO_BOUND_PAIR_MEASUREMENT')
    run('inner_points',inner_points)

    def interval_layout():
        if not require('builtin','interval_layout'):return
        value=project_builtin(docs['builtin'])
        if value['state']!='DESCRIPTIVE_ONLY':return missing('interval_layout',value['state'])
        built=[dict(ordinal=t['ordinal'],state=t['state'],rows=t['rows'],columns=t['column_count'],
                    unique_numeric_calls=t['unique_time_calls'],ambiguous_numeric_calls=t['ambiguous_time_calls'],
                    pid_id_numeric_calls=t['both_pid_id_time_calls'],conflicting_calls=t['conflicting_time_calls'])
               for t in value['builtin']]
        for t,summary in zip(value['builtin'],built):
            if 'endpoint_process_calls' in t:summary['endpoint_process_calls']=t['endpoint_process_calls']
            # Preserve the old single THREAD statistic. It is not the same
            # field as Instruments' two endpoint threads. Do not invent 0/32
            # when a layout, column or measurement was not available.
            full=t['state']=='BOUND_ROWS' and value['point_state']=='MATCHED' and t['rows']==t['time_rows']
            roles={(c['mnemonic'],c['engineering_type']) for c in t['columns']}
            direct=('PROCESS','PROCESS') in roles
            split={('START_THREAD','THREAD'),('END_THREAD','THREAD')}<=roles
            readable=full and direct and any((k,'OS_SIGNPOST_IDENTIFIER') in roles for k in ('IDENTIFIER','SIGNPOST_ID'))
            summary.update(direct_pid_id_numeric_calls=t['direct_pid_id_time_calls'] if readable else None,
                single_thread_listed=('THREAD','THREAD') in roles,split_threads_listed=split,
                direct_and_split_pid_id_numeric_calls=t.get('direct_and_both_endpoint_thread_pid_id_time_calls')
                    if readable and split else None,endpoint_conflicts=t.get('endpoint_pid_conflicting_time_calls')
                    if full and split else None)
        point_disagree=(context['exact'] and value['point_state']=='MATCHED'
                        and value['point_projections']!=len(context['ordinals']))
        same_points=(context['exact'] and value['point_state']=='MATCHED' and not point_disagree)
        n=value['native'];native=None
        if n is not None:
            cols=n['columns']
            supplemental=n.get('endpoint_process_calls')
            role_cols=[c for c in cols if c['mnemonic'] in ('PROCESS','THREAD','START_THREAD','END_THREAD')
                       or supplemental is not None and c['mnemonic'] in PROCESS_ROLES]
            full=n['state'] in ('BOUND_ROWS','EMPTY','INCONSISTENT') and len(cols)==n['column_count']>0
            contradiction=n['state']=='INCONSISTENT' or n.get('native_pid_conflicting_rows',0)>0
            native=dict(ordinal=n['ordinal'],state=n['state'],rows=n['rows'],columns=n['column_count'],
                process_columns=len(role_cols),process_fields='KNOWN_PROCESS_COLUMNS_LISTED' if role_cols else
                    'NO_KNOWN_PROCESS_COLUMN_LISTED' if full else 'NOT_ESTABLISHED',
                direct_pid_rows=n['direct_pid_rows'],thread_pid_rows=n['thread_pid_rows'],
                direct_pid_matches=n['direct_pid_match_rows'],thread_pid_matches=n['thread_pid_match_rows'],
                conflicting_calls=n['conflicting_time_calls'],native_pid_conflicting_rows=n.get('native_pid_conflicting_rows',0))
            if supplemental is not None:
                native['endpoint_process_calls']=supplemental
                contradiction=contradiction or any(v['conflicting'] for v in supplemental.values())
            # Explicit native contradictory values are different from absent
            # process fields. Never substitute PID from matching point views.
            if contradiction:
                previous=checks['native_pid']
                emit('native_pid','INCONSISTENT' if previous['state']=='SUPPORTED' else 'BLOCKED',
                     'NATIVE_PID_EXPLICIT_CONTRADICTION',**{k:native[k] for k in
                       ('direct_pid_rows','thread_pid_rows','direct_pid_matches','thread_pid_matches','native_pid_conflicting_rows')})
            elif (supplemental and any(v['matched']!=32 for v in supplemental.values())
                  and checks['native_pid']['state']!='INCONSISTENT'):
                blocked('native_pid','NATIVE_ENDPOINT_PROCESS_UNRESOLVED',process_fields=native['process_fields'])
            elif full:
                checks['native_pid']['process_fields']=native['process_fields']
                # The native reader's sole positive PID binding basis is a
                # direct "process" column. An absent direct declaration in a
                # fully enumerated same-table layout contradicts bound=32;
                # a thread match cannot substitute for it.
                if (checks['native_pid']['state']=='SUPPORTED'
                    and not any(c['mnemonic']=='PROCESS' for c in cols)):
                    emit('native_pid','INCONSISTENT','NATIVE_PID_DECLARATION_CONTRADICTION',
                         process_fields=native['process_fields'])
                elif (checks['native_pid']['state']=='SUPPORTED' and supplemental is not None
                      and (n['direct_pid_match_rows']!=32
                           or not any(c['mnemonic']==c['engineering_type']=='PROCESS' for c in cols))):
                    # The current reader must corroborate direct binding
                    # without help from the supplemental ID registry.
                    blocked('native_pid','NATIVE_DIRECT_PROCESS_NOT_CORROBORATED',
                            direct_pid_matches=n['direct_pid_match_rows'])
            if full and dual.get('native',{}).get('state') in ('UNBOUND_PROCESS','DIAGNOSTIC_MATCHED') and n['rows']!=32:
                emit('native_roster','INCONSISTENT','NATIVE_LAYOUT_ROW_CONTRADICTION',observed_rows=n['rows'])
                if checks['raw_clock']['state']=='SUPPORTED':
                    emit('raw_clock','INCONSISTENT','NATIVE_LAYOUT_ROW_CONTRADICTION')
            # Independent point re-read + every native interval time decoded
            # is required before comparing this optional view with the clock
            # equality claim. Unknown layout or time decoding does not refute
            # equality; a complete numeric view with unmatched/duplicate
            # pairs does. Do not equate this with host-clock equivalence.
            elif (full and same_points and n['rows']==n['time_rows']==32
                    and checks['raw_clock']['state']=='SUPPORTED'
                    and (n['unique_time_calls']!=32 or n['ambiguous_time_calls']!=0)):
                emit('raw_clock','INCONSISTENT','NATIVE_LAYOUT_NUMERIC_CONTRADICTION',
                     unique_numeric_calls=n['unique_time_calls'],ambiguous_numeric_calls=n['ambiguous_time_calls'])
        facts=dict(builtin=built,native=native,point_projections=value['point_projections'])
        if point_disagree:emit('interval_layout','INCONSISTENT','POINT_PROJECTION_COHORT_CONTRADICTION',**facts)
        else:observed('interval_layout','BOUND_DECLARATIONS_AND_NUMERIC_CORRESPONDENCES_NOT_ATTRIBUTION',**facts)
    run('interval_layout',interval_layout)


    def marker_decision():
        if not require('marker','marker_only'):return
        if states.get('recorder')!='MATCHED_LOCAL_AGGREGATE' or states.get('dual')!='MATCHED_LOCAL_AGGREGATE':
            if marker.get('state')=='MATCHED_STRUCTURED_MARKERS_ONLY':mc.need(False)
            return missing('marker_only','MISSING_BOUND_SOURCE_AGGREGATES')
        digests=dict(recorder_sha256=bindings['recorder'],dual_sha256=bindings['dual'])
        decision=mc.evaluate(strict,dual,live_binding=live_binding)
        mc.need(mc.same(marker,dict(decision,aggregate_binding=digests)))
        if decision['state']=='MATCHED_STRUCTURED_MARKERS_ONLY':
            matched('marker_only','MATCHED_STRUCTURED_MARKERS_ONLY',endpoints=decision['endpoint_roster'])
        else:blocked('marker_only',decision['first_unfulfilled_marker_requirement'])
    run('marker_only',marker_decision)
    def limits():
        mc.need(all(x.get('placement','UNRESOLVED')=='UNRESOLVED' and x.get('request_device_link','UNVERIFIED')=='UNVERIFIED'
                    for x in (strict,dual,marker or {},inner or {})))
        missing('request_device','NO_REQUEST_TO_DEVICE_BINDING')
    run('request_device',limits)
    def alignment():
        for v in (dual.get('interval_clock',{}),marker or {}):
            mc.need(all(v.get(k,'NOT_ESTABLISHED')=='NOT_ESTABLISHED' for k in
                        ('unit_equivalence','epoch_equivalence','host_clock_alignment')))
        missing('clock_alignment','UNITS_EPOCH_HOST_ALIGNMENT_NOT_ESTABLISHED')
    run('clock_alignment',alignment)

    # Modern assessment is explicitly separate from old representation tests.
    # Group shared requirements, not speculative independent root causes.
    old=[];remaining=[];unmeasured=[];inconsistent=[]
    for name,value in checks.items():
        st=value['state']
        if st=='INCONSISTENT':inconsistent.append(name)
        elif st=='NOT_MEASURED':unmeasured.append(name)
        elif st=='BLOCKED' and name in ('literal','observer_footer'):old.append(name)
        elif st=='BLOCKED' and name not in ('legacy','marker_only'):remaining.append(name)
    if checks['legacy']['state']=='BLOCKED' and checks['legacy']['reason'] not in ('ROW_LITERAL_GAP','TIMEOUT','NO_COREML_ROWS','NO_COREML_TABLE'):
        remaining.append('legacy')
    marker_state=checks['marker_only']
    cross_reasons=('NATIVE_PID_EXPLICIT_CONTRADICTION','NATIVE_PID_DECLARATION_CONTRADICTION',
                   'NATIVE_LAYOUT_ROW_CONTRADICTION','NATIVE_LAYOUT_NUMERIC_CONTRADICTION',
                   'POINT_PROJECTION_COHORT_CONTRADICTION')
    cross=next((checks[k]['reason'] for k in ('native_pid','native_roster','raw_clock','interval_layout')
                if checks[k]['reason'] in cross_reasons),None)
    marker_matched=marker_state['state']=='SUPPORTED' and cross is None
    assessment=dict(schema=SCHEMA,scope='HOSTED_CPU_SAME_SESSION_AGGREGATES_ONLY',
        marker_assessment='MATCHED_STRUCTURED_MARKERS_ONLY' if marker_matched else 'UNRESOLVED',
        marker_requirement=cross if cross is not None else
            'NONE' if marker_matched else marker_state['reason'],legacy_compatibility_gaps=old,
        remaining_measured_blocks=remaining,not_measured=unmeasured,inconsistencies=inconsistent,
        source_states=states,aggregate_binding=bindings,checks=checks,
        placement='UNRESOLVED',event_loss='UNKNOWN',request_device_link='UNVERIFIED')
    return assessment


def capture(folder,expected,live_binding,*,stamps=None):
    docs,states,bindings=same_session(folder,expected,stamps)
    return assess(docs,states,bindings,live_binding)


def console(result):
    # All labels are formed here or come from closed validated enums.
    def group(key):return ','.join(result[key]) or 'NONE'
    c=result['checks'];xml=c['structured_xml'];body=c['observer_body'];pid=c['native_pid'];core=c['coreml']
    builtin=','.join(str(v['rows']) for v in c['interval_layout'].get('builtin',[])) or 'N/A'
    def per_view(key):
        return ','.join(str(t[key]) if t.get(key) is not None else 'N/A'
                        for t in c['interval_layout'].get('builtin',[])) or 'N/A'
    direct=per_view('direct_pid_id_numeric_calls')
    endpoints=per_view('direct_and_split_pid_id_numeric_calls')
    return (f'Marker={result["marker_assessment"]}; marker requirement={result["marker_requirement"]}; '
            f'XML endpoints={xml.get("endpoints","N/A")} projections={xml.get("projections","N/A")}; '
            f'XML PID/IDs={c["xml_pid_ids"]["state"]}; metadata={c["xml_metadata"]["state"]}; '
            f'observer={body["reason"]} records={body.get("records","N/A")}; '
            f'native PID={pid.get("bound","N/A")}/32 ({pid["reason"]}, {pid.get("process_fields","NOT_ESTABLISHED")}); Core ML rows={core.get("rows","N/A")}; '
            f'raw interval agreement={c["raw_clock"]["state"]}; built-in rows/view={builtin}; '
            f'built-in ID+time+process={direct}; plus both endpoint threads={endpoints}; '
            f'legacy compatibility={group("legacy_compatibility_gaps")}; '
            f'remaining measured blocks={group("remaining_measured_blocks")}; '
            f'not measured={group("not_measured")}; inconsistencies={group("inconsistencies")}; '
            'event loss UNKNOWN, no request/device/placement claim.')
