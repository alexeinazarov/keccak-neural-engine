"""Hosted W8 CPU marker calibration only, independent of legacy strict transport.

No physical gate, timebase calibration, event-loss estimate or device inference.
Aggregate replay is explicitly not a fresh private-byte examination.
"""
import json
from pathlib import Path
import sys

SCHEMA='hosted-marker-calibration/1'
SCOPE='HOSTED_W8_CPU_MARKERS_ONLY'
STATES=('UNRESOLVED','REPLAY_CONSISTENT_STRUCTURED_MARKERS','MATCHED_STRUCTURED_MARKERS_ONLY')
REQUIREMENTS=('HOSTED_CPU_RECEIPT','TRACE_STRUCTURE','OBSERVER_COMPLETION_BODY','TYPED_MESSAGE_ROSTER',
              'PROJECTION_IDENTITY','NATIVE_INTERVAL_ROSTER','RAW_INTERVAL_EQUALITY',
              'ROW_METADATA','PRIVATE_RECHECK','NONE')
BINDING_STATES=('REPLAY_ONLY','NOT_RECHECKED','RECHECK_FAILED','RECHECKED')
NEXT_REQUIREMENTS=('LEGACY_GATE_UNRESOLVED','COREML_ROWS_NOT_OBSERVED','GLOBAL_EVENT_LOSS_UNKNOWN')
EXPECTED_FRAME=dict(interior='EXACT_68',shape=dict(banner=True,blank=True,terminated=True,summary='UNKNOWN',
    footer_parse='OBJECT',size=2,completion='ONE',volume='ROSTER_SIZE',loss_hint='ABSENT',
    event_like=False,known_fields={'count':'ROSTER_SIZE','finished':'ONE'},other_keys=0,loss_scope='NOT_REPORTED'))
EXPECTED_OBSERVER=dict(frame=EXPECTED_FRAME,state='UNRESOLVED',sequence='AS_EXPECTED',
    malformed_lines=2,unexpected_own_text=0,groups={k:dict(expected=n,matched=n,absent=0,duplicates=0,
        metadata_mismatch=0,pid_mismatch=0) for k,n in (('pre',2),('predict',64),('post',2))},
    lines=dict(total=71,bad=3,first=2,last=69,counts=dict(BLANK=1,FILTER_LIKE=1,NO_MESSAGE=1),
               locations=[[1,'BEFORE','FILTER_LIKE'],[70,'AFTER','BLANK'],[71,'AFTER','NO_MESSAGE']]))
STRICT_BODY=dict(state='STRUCTURE_ONLY',sequence='AS_EXPECTED',malformed_lines=0,
    unexpected_own_text=0,groups=EXPECTED_OBSERVER['groups'],
    lines=dict(total=68,bad=0,first=1,last=68,counts={},locations=[]))
STRICT_FRAMED_BODY=dict(STRICT_BODY,lines=dict(STRICT_BODY['lines'],total=71,first=2,last=69),
    frame=dict(interior='EXACT_68',shape=dict(banner=True,blank=True,terminated=True,summary='COUNT_68_DROPPED_0')))

META_FIELDS=('event_type_matches','scope_matches','name_matches','category_matches','subsystem_matches',
             'complete_metadata_rows')
META_FAILURES=('metadata_mismatch_rows','metadata_unresolved_rows','metadata_display_conflict_rows')


def same(a,b):
    # JSON equality distinguishes boolean from integer and rejects nonfinite values.
    return json.dumps(a,allow_nan=False,sort_keys=True)==json.dumps(b,allow_nan=False,sort_keys=True)


def need(ok):
    if not ok:raise ValueError('marker evidence absent or inconsistent')


def exact_fields(data,expected):
    need(type(data) is dict and same({k:data[k] for k in expected},expected))


def integer(v,lo,hi):
    return type(v) is int and lo<=v<=hi


def source_helpers():
    # Standalone notice invocation does not import the runner or model tools.
    p=str(Path(__file__).resolve().parent/'runtime/mac')
    if p not in sys.path:sys.path.insert(0,p)
    from dual_paths import EXPECTED,typed_roster,identity_projection,clock_projection
    return EXPECTED,typed_roster,identity_projection,clock_projection


def observer_kind(strict):
    exact_fields(strict,dict(pre_ping=True,post_ping=True,pre_ping_result='observed',
                             post_ping_result='observed',live_match=True,live_alive=True))
    if strict.get('stream')=='MATCHED':
        exact_fields(strict,dict(raw_gate='VERIFIED',stream_endpoints=64,process_matches_observer=True))
        need('frame_replay' not in strict and 'stream_reason' not in strict)
        screen=strict['observer_screen']
        need(same(screen,STRICT_BODY) or same(screen,STRICT_FRAMED_BODY))
        return 'STRICT_VERIFIED'
    exact_fields(strict,dict(stream='REPLAY_ERROR',raw_gate='ENVELOPE',
        frame_replay=dict(state='EXACT_68_CHECKS_PASSED',gate='CHECKED',event_loss='UNKNOWN'),
        observer_screen=EXPECTED_OBSERVER))
    return 'FINISHED_COUNT_BODY_ONLY'


def trace_catalogue(strict):
    tables=strict['tables']
    need(type(tables) is list and 1<=len(tables)<=512 and same(strict['instances'],len(tables)))
    by_id={}
    primary=[]
    runs=set()
    for t in tables:
        n=t['ordinal'];run=t['run']
        need(integer(n,1,len(tables)) and n not in by_id and integer(run,1,10**9-1))
        by_id[n]=t;runs.add(run)
        family=t['family']
        need(family in ('os','os_args','coreml','process','cpu','loss','ane','gpu','gpu_submit','other'))
        status=t['status']
        if status=='outside_filter':
            need(family not in ('os','os_args','coreml'))
            continue
        rows=t['rows']
        need(integer(rows,0,256*1024**2) and status==('rows' if rows else 'empty') and t['tool_state']=='ok')
        if family in ('os','os_args','coreml'):
            a=t['audit'];need(a['code']=='OK' and a['echo'] in ('EXACT','QUOTE_ONLY','LEXICAL','POSITIONAL'))
            exact_fields(a,dict(rows=rows,nodes=1,outside=0,nested=0,wrapped=0,tail=0,conflicts=0))
            need(a['declaration'] in ('ABSENT','MATCH') and (a['echo']!='POSITIONAL' or a['declaration']=='MATCH'))
            primary.append(t)
    need(set(by_id)==set(range(1,len(tables)+1)) and len(runs)==1)
    counts={f:sum(t['rows'] for t in primary if t['family']==f) for f in ('os','os_args','coreml')}
    need(same(strict['row_counts'],counts) and same(strict['core_export_rows'],counts['coreml']))
    need(same(strict['excluded'],sum(t['status']=='outside_filter' for t in tables)))
    return primary


def metadata_matched(metadata,ordinals):
    exact_fields(metadata,dict(state='MATCHED',basis='RAW_SIGNPOST_METADATA_DIAGNOSTIC_ONLY',
                               projection_count=len(ordinals)))
    entries=metadata['projections']
    need(type(entries) is list and len(entries)==len(ordinals)>0)
    seen=set()
    for p in entries:
        ordinal=p['ordinal'];need(integer(ordinal,1,512) and ordinal in ordinals and ordinal not in seen)
        seen.add(ordinal)
        exact_fields(p,dict(state='MATCHED',observed_rows=64,expected_rows=64,
                            **dict.fromkeys(META_FIELDS,64),**dict.fromkeys(META_FAILURES,0)))
        for key,expected,known in (
            ('event_type_spellings',{'BEGIN':32,'END':32},('BEGIN','END','EVENT','INTERVAL_BEGIN','INTERVAL_END','START','STOP','OTHER','UNRESOLVED')),
            ('scope_spellings',{'PROCESS':64},('PROCESS','THREAD','SYSTEM','GLOBAL','OTHER','UNRESOLVED'))):
            values=p[key]
            need(type(values) is dict and set(values)<=set(known)
                 and all(integer(v,0,64) for v in values.values()))
            need({k:v for k,v in values.items() if v}==expected)
    need(seen==set(ordinals))


def corroborate_projection(table):
    """Check redundant claims for one exact roster, never infer missing ones.

    typed_roster already checks 32 ordered pairs and their row locators. Some
    older summaries omit the display or declaration breakdown. Compare only
    known fields if retained; the pre-reference candidate screen is distinct.
    """
    def reported(doc,expected):
        need(type(doc) is dict)
        for key,value in expected.items():
            if key in doc:need(same(doc[key],value))

    ref=table['reference_decode']
    agree=ref['typed_agreement']
    roster=dict(rows=64,unique=64,duplicates=0,missing_candidates=0,
                complete_call_pairs=32,begins=32,ends=32,sequence='EXPECTED',
                per_call=agree['per_call'],row_indices_per_call=agree['row_indices_per_call'],
                row_indices_omitted=0)
    reported(agree,roster)
    reported(ref,dict(noncanonical_id_occurrences=0,shadowed_id_occurrences=0,
                      possible_own_indirect_rows=0,possible_own_indirect_refs=0))
    display=table.get('display_fmt',{})
    reported(display,dict(own_token_rows=64,token_rows_without_canonical_slot=0))
    if 'state' in display:
        need(display['state'] in ('EXACT_64_DISPLAY_TEXT_ONLY','EXACT_64_PADDED_DISPLAY_ONLY'))
    for key in ('slot','isolated'):
        if key in display:reported(display[key],roster)

    # If retained, the schema must support the claimed raw time, identity
    # and metadata reads. The message field alone may lack a declared type
    # for the canonical (not padded) display. Ignore unrelated columns.
    declaration=table.get('declaration',{})
    need(type(declaration) is dict)
    if 'declared_roles' not in declaration:return
    roles=declaration['declared_roles']
    need(type(roles) is list and len(roles) in (12,13))
    reported(table,dict(profile='MESSAGE' if len(roles)==13 else 'MESSAGE_12'))
    reported(declaration,dict(columns=len(roles),matching_positions=len(roles),
                              target_mnemonic_positions=[12]))
    required={0:('TIME','EVENT_TIME'),1:('THREAD','THREAD'),2:('PROCESS','PROCESS'),
              3:('EVENT_TYPE','EVENT_TYPE'),4:('SCOPE','STRING'),
              5:('IDENTIFIER','OS_SIGNPOST_IDENTIFIER'),6:('NAME','SIGNPOST_NAME'),
              9:('SUBSYSTEM','SUBSYSTEM'),10:('CATEGORY','CATEGORY'),11:('MESSAGE','OS_LOG_METADATA')}
    for index,(name,expected) in required.items():
        field=roles[index]
        need(type(field) is list and len(field)==2 and field[0]==name)
        if name=='MESSAGE' and field[1]=='ABSENT':
            reported(ref,dict(engineering_type='ABSENT'))
        else:
            need(field[1]==expected)
            if name=='MESSAGE':reported(ref,dict(engineering_type='MATCH'))


def evaluate(strict,dual,*,live_binding='REPLAY_ONLY'):
    """Refuse the first unfulfilled evidence requirement. LIVE binding is set
    only by the hosted entry after rechecking private inputs, not by this
    aggregate evaluator. Historical reports lack that observation.
    """
    binding=live_binding if type(live_binding) is str and live_binding in BINDING_STATES else 'NOT_RECHECKED'
    result=dict(schema=SCHEMA,scope=SCOPE,state='UNRESOLVED',first_unfulfilled_marker_requirement=REQUIREMENTS[0],
        first_unfulfilled_strict_requirement='LEGACY_GATE_UNRESOLVED',private_binding=binding,
        prior_marker_evidence='UNRESOLVED',projections=0,endpoint_roster=0,observer_body_records=0,
        raw_numeric_calls=0,observer_kind='UNRESOLVED',row_metadata='NOT_CHECKED' if type(dual) is dict and 'projection_metadata' in dual else 'NOT_CAPTURED',event_loss='UNKNOWN',unit_equivalence='NOT_ESTABLISHED',epoch_equivalence='NOT_ESTABLISHED',
        host_clock_alignment='NOT_ESTABLISHED',placement='UNRESOLVED',request_device_link='UNVERIFIED',
        native_process_binding='UNRESOLVED',coreml_rows='UNKNOWN')
    def gate(requirement):result['first_unfulfilled_marker_requirement']=requirement
    try:
        # Legacy failure reason is NOT a calibration success. This v1 branch is
        # deliberately narrow: one known literal-representation stop, AFTER
        # the complete directory, primary exports, and final strict XML bind.
        exact_fields(strict,dict(schema='hosted-recorder/4',scope='HOSTED_W8_CPU',record_attempts=1,
            record_result='ok',exact_cpu_calls=32,receipt_present=True,trace_present=True,
            placement='UNRESOLVED',transport='UNRESOLVED',event_loss='UNKNOWN',request_device_link='UNVERIFIED'))
        need('producer_error' not in strict)
        exact_fields(dual,dict(schema='hosted-dual-path/1',scope='SAME_HOSTED_CPU_CONTROL_CAPTURE',
            recording='ONE_SAVED_TRACE',record_attempts=1,placement='UNRESOLVED',event_loss='UNKNOWN',
            request_device_link='UNVERIFIED'))
        gate('TRACE_STRUCTURE')
        exact_fields(strict,dict(state='STOPPED',phase='ROW_SCREEN',reason='ROW_LITERAL_GAP',
            toc_result='ok',profile='primary',coverage='SELECTED_ONLY',omissions={},
            primary_complete=True,primary_selector_echo=True,marker_table_present=True,coreml_table_present=True))
        need('first_xml_fault' not in strict)
        stages=strict['stages']
        need(type(stages) is list and 1<=len(stages)<=4096)
        names=[x[0] for x in stages]
        required='VERIFY_OUTPUTS CLOCK_ANCHORS RECEIPT OBSERVER_REPLAY TOC_INSTANCES TABLE_COVERAGE PRIMARY_BIND SELECTOR_ECHO ROW_SCREEN LOCATOR_WRITE XML_BIND'.split()
        at=-1
        for stage in required:at=names.index(stage,at+1)
        need(names[-1]=='ROW_SCREEN')
        primary=trace_catalogue(strict)
        result['coreml_rows']='EMPTY' if strict['core_export_rows']==0 else 'ROWS_PRESENT_NOT_ATTRIBUTED'
        gate('OBSERVER_COMPLETION_BODY')
        result['observer_kind']=observer_kind(strict)
        result['observer_body_records']=68
        result['first_unfulfilled_strict_requirement']=('COREML_ROWS_NOT_OBSERVED' if strict['core_export_rows']==0
                                                       else 'GLOBAL_EVENT_LOSS_UNKNOWN')
        gate('TYPED_MESSAGE_ROSTER')
        expected,typed_roster,identity_projection,clock_projection=source_helpers()
        explanation=strict['marker_explanation']
        exact_fields(explanation,dict(state='STRUCTURAL_ONLY',scope='PER_TABLE_NOT_EVENT_OR_DEVICE'))
        messages=[t for t in primary if t['family']=='os']
        arguments=[t for t in primary if t['family']=='os_args']
        entries=explanation['tables']
        need(type(entries) is list and len(entries)==len(messages)+len(arguments))
        relevant=[t for t in primary if t['family'] in ('os','os_args')]
        need(same([(t['ordinal'],t['rows']) for t in entries],[(t['ordinal'],t['rows']) for t in relevant]))
        message_ids={t['ordinal'] for t in messages}
        msg=dict(explanation,tables=[t for t in entries if t['ordinal'] in message_ids])
        typed,roster=typed_roster(msg)
        typed.update(message_tables=len(messages),argument_tables_not_joined=len(arguments))
        need(roster==expected and same(typed,dual['typed']))
        ordinals=typed['exact_table_ordinals']
        need(1<=len(ordinals)<=16 and typed['projected_endpoint_rows']==64*len(ordinals))
        for t in msg['tables']:
            if t['ordinal'] in ordinals:corroborate_projection(t)
        # The alternative branch replaces one representation obstruction,
        # not arbitrary extra flat/literal hits or unresolved ambiguities.
        # A padded display does not contribute a flat prefix+token hit.
        # Admit a separate homogeneous representation only after independent
        # exact ordered raw scalar reconstruction on every projection.
        padded=[t for t in msg['tables'] if t['ordinal'] in ordinals and
                t.get('display_fmt',{}).get('state')=='EXACT_64_PADDED_DISPLAY_ONLY']
        expected_bad=64*len(ordinals)
        if padded:
            need(len(padded)==len(ordinals))
            for t in padded:
                need(t['profile']=='MESSAGE')
                exact_fields(t['row_flags'],dict(TOKEN_HORIZONTAL_PADDING=64,TOKEN=64,
                    PREFIX_TOKEN_NOT_CONTIGUOUS_IN_ROW=64,CARRIER_FMT_TOKEN_WITH_CHILDREN=64))
                exact_fields(t['display_fmt']['row_flags'],dict(ISOLATED_PADDED_FMT=64,MESSAGE_FMT_ARGUMENT_PADDING=64))
                ref=t['reference_decode']
                need(ref['engineering_type']=='MATCH' and same(ref['row_flags']['ALL_FIVE_TEXT_BACKED'],64)
                     and same(ref['row_flags'].get('DEPENDS_ON_LEAF_FMT',0),0))
            expected_bad=0
        exact_fields(strict,dict(marker_distinct=0,marker_duplicates=0,marker_tables_with_literals=0,
                                 unexpected_markers=expected_bad,ambiguous_fields=expected_bad))
        need(all(same(t['audit']['flat'],0) and same(t['audit']['field_hits'],0)
                 for t in relevant))
        result['projections']=len(ordinals);result['endpoint_roster']=64
        gate('PROJECTION_IDENTITY')
        identity=identity_projection(dual['projection_identity'],msg)
        need(identity['state']=='MATCHED' and identity['projection_count']==len(ordinals))
        gate('NATIVE_INTERVAL_ROSTER')
        native=dual['native'];comparison=dual['comparison']
        exact_fields(native,dict(prepare='BUILT',rows=32,matched=32))
        state=native['state'];bound=native['pid_bound']
        need((state=='UNBOUND_PROCESS' and integer(bound,0,31)) or
             (state=='DIAGNOSTIC_MATCHED' and same(bound,32)))
        result['native_process_binding']='UNBOUND' if state=='UNBOUND_PROCESS' else 'MATCHED_DIAGNOSTIC_ONLY'
        exact_fields(comparison,dict(basis='ENDPOINT_ROSTER_ONLY',timing_equivalence='NOT_ESTABLISHED',
            state='ROSTER_MATCH_PROCESS_UNBOUND' if state=='UNBOUND_PROCESS' else 'ROSTER_MATCH_DIAGNOSTIC_ONLY'))
        gate('RAW_INTERVAL_EQUALITY')
        clock=clock_projection(dual['interval_clock'],ordinals)
        need(clock['state']=='RAW_NUMERIC_EQUALITY' and clock['all_projections_compared'] is True)
        result['raw_numeric_calls']=32
        result['prior_marker_evidence']='CONSISTENT_STRUCTURED_MARKERS'
        gate('ROW_METADATA')
        if 'projection_metadata' in dual:result['row_metadata']='UNRESOLVED'
        metadata_matched(dual['projection_metadata'],ordinals)
        result['row_metadata']='MATCHED'
        gate('PRIVATE_RECHECK')
        if binding=='REPLAY_ONLY':
            result['state']='REPLAY_CONSISTENT_STRUCTURED_MARKERS'
            return result
        need(binding=='RECHECKED')
        result['state']='MATCHED_STRUCTURED_MARKERS_ONLY'
        gate('NONE')
    except Exception:
        # No raw error messages or values in this independent marker receipt.
        pass
    return result


def fields(result):
    """Fixed console projection, also used after a receipt has been reproduced."""
    need(result.get('schema')==SCHEMA and result.get('scope')==SCOPE)
    values=dict(marker_calibration=result['state'],
        marker_next=result['first_unfulfilled_marker_requirement'],
        strict_evidence_next=result['first_unfulfilled_strict_requirement'],
        marker_binding=result['private_binding'],marker_projections=result['projections'],
        marker_roster=result['endpoint_roster'],observer_body=result['observer_body_records'],
        marker_observer=result['observer_kind'],marker_metadata=result['row_metadata'],
        raw_numeric_calls=result['raw_numeric_calls'],marker_event_loss=result['event_loss'],
        marker_coreml=result['coreml_rows'],native_process_binding=result['native_process_binding'])
    for k,allowed in (('marker_calibration',STATES),('marker_next',REQUIREMENTS),
                      ('strict_evidence_next',NEXT_REQUIREMENTS),('marker_binding',BINDING_STATES),
                      ('marker_event_loss',('UNKNOWN',)),('marker_observer',('UNRESOLVED','STRICT_VERIFIED','FINISHED_COUNT_BODY_ONLY')),
                      ('marker_metadata',('NOT_CAPTURED','NOT_CHECKED','UNRESOLVED','MATCHED')),('marker_coreml',('UNKNOWN','EMPTY','ROWS_PRESENT_NOT_ATTRIBUTED')),
                      ('native_process_binding',('UNRESOLVED','UNBOUND','MATCHED_DIAGNOSTIC_ONLY'))):
        need(type(values[k]) is str and values[k] in allowed)
    for k,cap in (('marker_projections',16),('marker_roster',64),('observer_body',68),('raw_numeric_calls',32)):
        need(integer(values[k],0,cap))
    return values


def bounded_document(path,cap):
    import hashlib
    def pairs(items):
        d=dict(items);need(len(d)==len(items));return d
    need(path.is_file() and not path.is_symlink())
    with path.open('rb') as f:raw=f.read(cap+1)
    need(len(raw)<=cap)
    value=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda s:need(False))
    need(type(value) is dict)
    return value,hashlib.sha256(raw).hexdigest()


def aggregate_pair(folder):
    strict,sha1=bounded_document(folder/'recorder-summary.json',1024**2)
    dual,sha2=bounded_document(folder/'dual-path-diagnostics.json',4*1024**2)
    return strict,dual,dict(recorder_sha256=sha1,dual_sha256=sha2)


def make_receipt(folder,strict_memory,dual_memory,binding):
    """Only the live runner calls this after its raw-input recheck. Bind to the
    exact two privacy-screened output files, not private file hashes."""
    try:
        strict,dual, digests=aggregate_pair(folder)
        if not same(strict,strict_memory) or not same(dual,dual_memory):binding='RECHECK_FAILED'
    except Exception:
        strict,dual,digests=strict_memory,{},None
        binding='RECHECK_FAILED'
    return dict(evaluate(strict,dual,live_binding=binding),aggregate_binding=digests)


def check_receipt(folder):
    """Independently recompute from exact retained aggregates. This checks a
    recorded live decision's documentary consistency, NOT raw authenticity.
    As for other hosted receipts, archive provenance must be trusted separately.
    """
    folder=Path(folder)
    need(folder.is_dir() and not folder.is_symlink())
    strict,dual,digests=aggregate_pair(folder)
    saved,_=bounded_document(folder/'marker-calibration.json',16384)
    binding=saved['private_binding']
    need(type(binding) is str and binding in BINDING_STATES and binding!='REPLAY_ONLY')
    expected=dict(evaluate(strict,dual,live_binding=binding),aggregate_binding=digests)
    need(same(saved,expected))
    return expected


def main():
    if len(sys.argv)!=3 or sys.argv[1] not in ('--check','--replay'):return 2
    mode=sys.argv[1]
    try:
        folder=Path(sys.argv[2])
        if mode=='--check':
            result=check_receipt(folder)
            scope='RETAINED_MARKER_DECISION_CONSISTENCY_ONLY'
            success=result['state']=='MATCHED_STRUCTURED_MARKERS_ONLY'
        else:
            strict,dual,_=aggregate_pair(folder)
            result=evaluate(strict,dual)
            scope='AGGREGATE_REPLAY_NOT_RAW_VERIFICATION'
            success=result['state']=='REPLAY_CONSISTENT_STRUCTURED_MARKERS'
        print(json.dumps(dict(check_scope=scope,**result),sort_keys=True,allow_nan=False))
        return 0 if success else 2
    except Exception:
        print(json.dumps(dict(check_scope='RETAINED_MARKER_DECISION_CONSISTENCY_ONLY' if mode=='--check' else
                              'AGGREGATE_REPLAY_NOT_RAW_VERIFICATION',state='UNAVAILABLE'),sort_keys=True))
        return 2


if __name__=='__main__':sys.exit(main())
