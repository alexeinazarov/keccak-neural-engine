"""Fixed projection of the hosted CPU recorder summary to one CI notice."""
import hashlib
import json
from pathlib import Path
import sys

PHASES=frozenset("""PRECHECK TEMPLATE LIST_TEMPLATES LIST_INSTRUMENTS HELP_RECORD
OBSERVER_START RECORD OBSERVER_TAIL RECORD_CHECK VERIFY_OUTPUTS CLOCK_ANCHORS
RECEIPT OBSERVER_INVENTORY OBSERVER_REPLAY CENSUS TOC_EXPORT TOC_PARSE TOC_ENUM
TOC_HASH TOC_IDENTITIES TABLE_ADMISSION TABLE_EXPORT TABLE_BYTES TABLE_HASH
TABLE_PARSE CENSUS_SUMMARY EXPORT_AUDIT INDEX_WRITE INDEX_READ TOC_DIGEST TOC_PARSE_RECHECK
TOC_INSTANCES TABLE_COVERAGE PRIMARY_BIND SELECTOR_ECHO ROW_SCREEN LOCATOR_WRITE
XML_BIND COREML_ROWS OBSERVER_RECHECK ROW_SCREEN_ONLY""".split())
REASONS=frozenset("""NO_MARKER_TABLE NO_TOC NO_TABLES TOC_CHANGED MISSING_SELECTOR
UNSUPPORTED_SELECTOR ROW_LITERAL_GAP NO_COREML_ROWS NO_COREML_TABLE TIMEOUT
RECORD_FAILED PRE_PING NO_TRACE NO_RECEIPT STREAM_MISMATCH SCOPE_LIMIT NO_TEMPLATE
AMBIGUOUS_RUN DATA_CHANGED EMPTY_OBSERVER UNBOUND_ROW CONFLICT OBSERVER_FAILURE
INCOMPLETE TIMER COVERAGE OS_DENIED MISSING_FILE NO_SPACE IO XML_PARSE TOOL_EXIT
FIELD INVALID INTERRUPTED INTERNAL""".split())
ENUMS={
    'phase':PHASES,'state':{'INCOMPLETE','STOPPED','DIAGNOSTIC_ONLY'},
    'transport':{'UNRESOLVED'},'reason':REASONS}
COUNTS={'exact_cpu_calls':32,'stream_endpoints':64,'marker_distinct':64}


def unique(items):
    result=dict(items)
    if len(result)!=len(items):raise ValueError("duplicate key")
    return result


def nominal(d):
    """Single v3/v4 success contract for the producer and its isolated notice reader."""
    def need(b):
        if not b:raise ValueError()
    def same(a,b):
        need(json.dumps(a,allow_nan=False,sort_keys=True)==json.dumps(b,allow_nan=False,sort_keys=True))
    def number(x,minimum=0):need(type(x) is int and minimum<=x<2**63)
    try:
        fixed=dict(schema='hosted-recorder/3',scope='HOSTED_W8_CPU',phase='ROW_SCREEN_ONLY',
            state='DIAGNOSTIC_ONLY',raw_gate='VERIFIED',transport='UNRESOLVED',placement='UNRESOLVED',event_loss='UNKNOWN',
            request_device_link='UNVERIFIED',record_attempts=1,record_result='ok',toc_result='ok',
            pre_ping_result='observed',post_ping_result='observed',stream='MATCHED',profile='primary',
            budget_ms=180000,secondary_ms=150000,toc_limit_ms=30000,coverage='SELECTED_ONLY',omissions={},
            exact_cpu_calls=32,stream_endpoints=64,marker_distinct=64,marker_duplicates=0,
            unexpected_markers=0,ambiguous_fields=0,marker_tables_with_literals=1)
        for k in ('pre_ping post_ping trace_present receipt_present live_alive live_match process_matches_observer '
                  'marker_table_present coreml_table_present primary_complete primary_selector_echo observer_unchanged').split():
            fixed[k]=True
        v4=d.get('schema')=='hosted-recorder/4'
        if v4:fixed['schema']=d['schema']
        same({k:d[k] for k in fixed},fixed)
        numeric='record_ms toc_elapsed_ms census_ms elapsed_ms instances excluded core_export_rows'.split()
        for k in numeric:number(d[k])
        need(set(d)==set(fixed)|set(numeric)|{'tables','row_counts','observer_screen','stages','added_marker_instrument'})
        need(type(d['added_marker_instrument']) is bool)
        # Durations cannot be longer than the whole diagnostic. Do not equate timeouts and runtime.
        need(all(d[k]<=d['elapsed_ms'] for k in ('record_ms','toc_elapsed_ms','census_ms')))
        t=d['tables'];n=len(t)
        need(n==d['instances'] and 1<=n<=512 and len({x['run'] for x in t})==1)
        need(sorted(x['ordinal'] for x in t)==list(range(1,n+1)))
        primary=dict(os=0,coreml=0,os_args=0);excluded=0;hits=0
        for x in t:
            for k in ('ordinal','instance','run'):number(x[k],1)
            # A schema cannot occur more times than its entire family.
            need(x['instance']<=sum(y['family']==x['family'] for y in t) and x['run']<10**9)
            f=x['family']
            need(f in 'os os_args coreml process cpu loss ane gpu gpu_submit other'.split())
            keys={'ordinal','instance','run','status','family'}
            if x['status']=='outside_filter':
                need(f not in primary and set(x)==keys);excluded+=1;continue
            for k in ('elapsed_ms','bytes','budget_left_ms','limit_ms','rows'):number(x[k]);keys.add(k)
            need(x['tool_state']=='ok' and x['low_space'] is False and x['bytes']>0 and
                 x['timeout_cap'] in ('per_table','global','optional') and
                 1000<=x['limit_ms']==min(40000,x['budget_left_ms']) and x['bytes']<=256*1024**2)
            need(x['elapsed_ms']<=d['elapsed_ms'] and x['budget_left_ms']<=d['budget_ms'])
            need(x['timeout_cap']!='optional' or (f not in primary and x['budget_left_ms']<=d['secondary_ms']))
            need(x['status']==('rows' if x['rows'] else 'empty'))
            if f in primary:
                primary[f]+=x['rows'];keys.add('audit')
                flat=x['audit']['flat'];number(flat);need(flat<=x['rows'])
                a=dict(code='OK',nodes=1,echo='EXACT',rows=x['rows'],outside=0,nested=0,wrapped=0,tail=0,conflicts=0,flat=flat)
                if v4:
                    echo=x['audit']['echo'];visible=x['audit']['visible_rows']
                    need(echo in ('EXACT','QUOTE_ONLY','LEXICAL','POSITIONAL'))
                    need(type(visible) is dict and set(visible)<=set(
                        'ref carrier subsystem category prediction coreml private prefix token pid'.split()))
                    for v in visible.values():number(v,1);need(v<=x['rows'])
                    need(x['audit']['declaration'] in ('ABSENT','MATCH'))
                    if echo=='POSITIONAL':need(x['audit']['declaration']=='MATCH')
                    columns=x['audit']['columns'];profile=columns['profile'];counts=columns['counts']
                    need(profile in ('ABSENT',
                                     {'os':'MESSAGE','os_args':'VALUE','coreml':'COREML'}[f]))
                    if profile=='COREML':allowed='event_label model_name event_type'
                    elif profile in ('MESSAGE','VALUE'):
                        allowed=('carrier other_tag children typed_payload fmt text token literal conflict mixed_ref '
                                 'unknown_ref other_column_ref prior_ref prior_literal')
                        need(counts.get('carrier',0)+counts.get('other_tag',0)==x['rows'])
                        need(counts.get('typed_payload',0)<=counts.get('children',0)<=counts.get('carrier',0))
                        need(counts.get('prior_literal',0)<=counts.get('prior_ref',0))
                        need(not any(k in counts for k in ('conflict','mixed_ref','prior_literal')))
                        need(counts.get('literal',0)<=counts.get('token',0))
                    else:allowed=''
                    need(type(counts) is dict and set(counts)<=set(allowed.split()))
                    for v in counts.values():number(v,1);need(v<=x['rows'])
                    a['columns']=dict(profile=profile,counts=counts)
                    a.update(echo=echo,visible_rows=visible,declaration=x['audit']['declaration'])
                if f!='coreml':
                    v=x['audit']['field_hits'];number(v);need(v in (0,64) and flat<=v<=x['rows']);hits+=v;a['field_hits']=v
                    if v4 and v:need(all(visible.get(k,0)>=v for k in ('token','prefix','carrier')))
                if f=='coreml':
                    p=x['audit']['direct_pid_literals']
                    need(type(p) is dict and set(p)=={'same','different','unreadable','absent'})
                    for v in p.values():number(v)
                    need(sum(p.values())==x['rows'] and x['audit']['declaration'] in ('ABSENT','MATCH'))
                    a.update(direct_pid_literals=p,declaration=x['audit']['declaration'])
                if f=='coreml' and 'empty_elements' in x['audit']:
                    blank=x['audit']['empty_elements'];number(blank,1);need(blank<x['rows']);a['empty_elements']=blank
                same(x['audit'],a)
            need(set(x)==keys|{'timeout_cap','tool_state','low_space'})
        same(d['row_counts'],primary)
        need(hits==64 and excluded==d['excluded'] and primary['coreml']==d['core_export_rows']>0)
        groups={k:dict(expected=n,matched=n,absent=0,duplicates=0,metadata_mismatch=0,pid_mismatch=0)
                for k,n in [('pre',2),('predict',64),('post',2)]}
        screen=dict(groups=groups,state='STRUCTURE_ONLY',sequence='AS_EXPECTED',
            malformed_lines=0,unexpected_own_text=0,lines=dict(total=68,bad=0,counts={},first=1,last=68,locations=[]))
        if v4 and 'frame' in d['observer_screen']:
            screen['lines'].update(total=71,first=2,last=69)
            screen['frame']=dict(interior='EXACT_68',shape=dict(
                banner=True,blank=True,terminated=True,summary='COUNT_68_DROPPED_0'))
        same(d['observer_screen'],screen)
        seq='''TEMPLATE LIST_TEMPLATES LIST_INSTRUMENTS HELP_RECORD OBSERVER_START RECORD OBSERVER_TAIL
        RECORD_CHECK VERIFY_OUTPUTS CLOCK_ANCHORS RECEIPT OBSERVER_INVENTORY OBSERVER_REPLAY CENSUS
        TOC_EXPORT TOC_PARSE TOC_ENUM TOC_HASH TOC_IDENTITIES'''.split()
        seq+='TABLE_ADMISSION TABLE_EXPORT TABLE_BYTES TABLE_HASH TABLE_PARSE'.split()*(n-excluded)
        seq+='''CENSUS_SUMMARY EXPORT_AUDIT INDEX_WRITE INDEX_READ TOC_DIGEST TOC_PARSE_RECHECK TOC_INSTANCES
        TABLE_COVERAGE PRIMARY_BIND SELECTOR_ECHO ROW_SCREEN LOCATOR_WRITE XML_BIND COREML_ROWS OBSERVER_RECHECK ROW_SCREEN_ONLY'''.split()
        need([k for k,_ in d['stages']]==seq)
        last=0
        for _,ms in d['stages']:number(ms,last);last=ms
        return last==d['elapsed_ms']
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,RecursionError):return False



def failure_details(doc):
    """Only print fixed diagnostic labels, never XML, paths, or raw observer values."""
    out={}
    if doc.get('state')!='STOPPED' or doc.get('schema')!='hosted-recorder/4':return out
    if doc.get('stream')=='REPLAY_ERROR':
        out['endpoint_count']='UNVERIFIED'
        gate=doc.get('raw_gate')
        if gate in ('FILTER','STDERR','ENVELOPE_HEADER','RECORDS','ENVELOPE','ENVELOPE_TAIL',
                    'INVENTORY','EXIT','PID_SET','DERIVATION','PHASES','SENTINELS','WORKLOAD_PID','LIVE_FLAGS'):
            out['stream_stop']=gate
        trial=doc.get('frame_replay')
        if type(trial) is dict:
            if trial==dict(state='EXACT_68_CHECKS_PASSED',gate='CHECKED',event_loss='UNKNOWN'):
                out['diagnostic_body']='68_RECHECKED'
            elif trial.get('state')=='REJECTED':out['diagnostic_body']='NOT_VERIFIED'
            out['event_loss']='UNKNOWN'
    if doc.get('reason')!='ROW_LITERAL_GAP':return out
    extra=doc.get('marker_explanation')
    if type(extra) is not dict or extra.get('state')!='STRUCTURAL_ONLY' or extra.get('scope')!='PER_TABLE_NOT_EVENT_OR_DEVICE':return out
    tables=extra.get('tables')
    if type(tables) is not list or len(tables)>512:return out
    # Report one projection, not a sum across overlapping views of the same events.
    best=None
    for table in tables:
        if type(table) is not dict or table.get('profile') not in ('MESSAGE','MESSAGE_12','UNRECOGNIZED'):continue
        ordinal=table.get('ordinal');rows=table.get('rows');flags=table.get('row_flags')
        if type(ordinal) is not int or not 1<=ordinal<=512 or type(rows) is not int or not 1<=rows<=32768 or type(flags) is not dict:continue
        n=flags.get('TOKEN')
        if type(n) is not int or not 1<=n<=rows:continue
        if best is None or n>best[0]:best=n,ordinal,flags,table
    if best:
        n,ordinal,flags,table=best
        profile=table['profile']
        candidates=table.get('candidates') if profile=='MESSAGE' else None
        out['message_table' if profile!='UNRECOGNIZED' else 'unclassified_table']=ordinal
        out.update(token_rows=n,layout=profile)
        decl=table.get('declaration')
        if type(decl) is dict:
            width=decl.get('columns')
            if type(width) is int and 0<=width<=4096:out['columns']=width
        display=table.get('display_fmt')
        if (profile!='UNRECOGNIZED' and type(display) is dict and
                display.get('scope')=='DIRECT_DECLARED_MESSAGE_FMT_TEXT_ONLY'):
            for lane in ('slot','isolated'):
                report=display.get(lane)
                if type(report) is not dict:continue
                total=report.get('rows');distinct=report.get('unique');pairs=report.get('complete_call_pairs')
                if (all(type(v) is int for v in (total,distinct,pairs)) and
                        0<=distinct<=min(total,n,64) and 0<=total<=n and 0<=2*pairs<=distinct):
                    out['fmt_'+lane+'_distinct']=distinct
                    if lane=='isolated':
                        out['fmt_isolated_pairs']=pairs
                        if total>distinct:out['fmt_isolated_duplicates']=total-distinct
            out['fmt_scope']='DISPLAY_ONLY'
        for label,key in [('canonical_rows','CANONICAL_TEXT'),('adjacent','ADJACENT_PREFIX_TOKEN'),('separated','PREFIX_TOKEN_NOT_CONTIGUOUS_IN_ROW'),
                          ('typed','TYPED_TEMPLATE_EXACT'),('token_only_rows','TOKEN_WITHOUT_PREFIX_IN_ROW')]:
            v=flags.get(key,0)
            if type(v) is int and 0<=v<=n:out[label]=v
        if type(candidates) is dict:
            m=candidates.get('unique')
            if type(m) is int and 0<=m<=min(n,64):out['candidate_endpoints']=m
        if 'typed' in out:out['typed_scope']='DIRECT_TEMPLATE_ONLY'
        if 'candidate_endpoints' in out:out['candidate_scope']='BEFORE_REFERENCE_RESOLUTION'
        out['attribution']='UNVERIFIED'
    return out


def marker_breakdown(doc,marker):
    """Explain a reproduced marker-only decision, never replace either reader.

    The old screen requires contiguous prefix+token and a childless field
    with an allowed tag. A nested display can fail either or both conditions.
    Report a common breakdown only if every matching view supports it.
    """
    from marker_calibration import exact_fields,need,same
    if marker['state']!='MATCHED_STRUCTURED_MARKERS_ONLY':return {}
    messages={t['ordinal'] for t in doc['tables'] if t['family']=='os'}
    views=[t for t in doc['marker_explanation']['tables']
           if t['ordinal'] in messages and t['row_flags'].get('TOKEN')]
    need(len(views)==marker['projections'])
    breakdowns=set()
    for t in views:
        display=t['display_fmt'];ref=t['reference_decode']
        exact_fields(ref,dict(state='EXACT_64_TYPED_SCALARS_AGREE_ONLY',
                              scope='SAME_TABLE_SCALAR_REFERENCE_DIAGNOSTIC_ONLY'))
        exact_fields(display,dict(scope='DIRECT_DECLARED_MESSAGE_FMT_TEXT_ONLY',own_token_rows=64,
                                  slot=ref['typed_agreement'],isolated=ref['typed_agreement']))
        exact_fields(ref['typed_agreement'],dict(unique=64,duplicates=0,complete_call_pairs=32))
        flags=t['row_flags']
        exact_fields(flags,dict(CARRIER_FMT_TOKEN_WITH_CHILDREN=64,STRICT_WRONG_TAG=64,STRICT_HAS_CHILDREN=64))
        if display['state']=='EXACT_64_PADDED_DISPLAY_ONLY':
            shape='NESTED_PADDED_FMT'
            exact_fields(flags,dict(TOKEN_HORIZONTAL_PADDING=64,PREFIX_TOKEN_NOT_CONTIGUOUS_IN_ROW=64))
        else:
            need(display['state']=='EXACT_64_DISPLAY_TEXT_ONLY')
            shape='NESTED_CANONICAL_FMT'
            exact_fields(flags,dict(ADJACENT_PREFIX_TOKEN=64,CANONICAL_TEXT=64))
        direct=ref['direct_agree_rows'];assisted=ref['reference_assisted_agree_rows']
        counts=ref['row_flags']
        need(same(flags.get('TYPED_TEMPLATE_EXACT',0),direct))
        need(same(counts.get('DIRECT_TYPED_AGREES',0),direct))
        need(same(counts.get('REFERENCE_ASSISTED_AGREES',0),assisted))
        breakdowns.add((shape,direct,assisted))
    if len(breakdowns)!=1:return {}
    shape,direct,assisted=breakdowns.pop()
    return dict(literal_gap_shape=shape,typed_direct_per_view=direct,
                typed_via_refs_per_view=assisted,marker_roster_scope='PER_VIEW_NOT_ADDITIVE')


def cpu_sample_notice(samples):
    """Report one sampled view only. Unresolved stack rows never imply absence."""
    if type(samples) is not dict or samples.get('state')!='OBSERVED_DIAGNOSTIC_ONLY':
        return {}
    views=samples.get('projections')
    if type(views) is not list or len(views)!=1 or type(views[0]) is not dict:return {}
    t=views[0]
    if t.get('state')!='SAMPLE_COUNTS_ONLY':return {'cpu_stacks':'NOT_MEASURED'}
    def number(k):
        x=t[k]
        if type(x) is not int or not 0<=x<=32768:raise ValueError()
        return x
    total=number('rows_checked');matched=number('pid_both_match')
    if total!=number('rows') or total!=sum(number(k) for k in ('pid_both_match','pid_unresolved','pid_other','pid_conflict')):
        raise ValueError()
    bad=number('same_pid_stack_unresolved')
    known=matched-bad
    hits=number('same_pid_coreml_image')
    if hits>known:raise ValueError()
    result=dict(cpu_samples_same_pid=matched,cpu_stack_images_unresolved=bad,
                cpu_samples_with_coreml_image=hits if known else 'UNMEASURED')
    if samples.get('raw_time_relation')=='NUMERIC_WITHIN_BOUND_MARKER_INTERVALS_ONLY':
        inside=number('same_pid_raw_inside')
        if inside>matched:raise ValueError()
        result['cpu_raw_window_samples']=inside
    return result


def endpoint_process_notice(check):
    """Render the already validated partitions, never infer a PID from a thread.

    The aggregate reader verified declarations and partition totals against
    each source table's unique numeric calls. Never pool views or roles.
    """
    fields={}
    def show(prefix,view):
        counts=view.get('endpoint_process_calls')
        if counts is None or view['state'] not in ('BOUND_ROWS','INCONSISTENT','EMPTY'):
            fields[prefix+'_endpoint_process']='NOT_MEASURED'
        elif not counts:
            fields[prefix+'_endpoint_process']='NOT_LISTED'
        else:
            for role in ('START_PROCESS','END_PROCESS'):
                if role not in counts:continue
                v=counts[role]
                parts=('matched','conflicting','unresolved')
                if not all(type(v[k]) is int and 0<=v[k]<=32 for k in parts):raise ValueError()
                fields[prefix+'_'+role.lower()]=(','.join(f'{k}:{v[k]}' for k in parts)
                    if any(v[k] for k in parts) else 'NO_UNIQUE_CALLS')
    views=check['builtin']
    for view in views:
        prefix='builtin' if len(views)==1 else 'builtin_table_%d'%view['ordinal']
        show(prefix,view)
    if check['native'] is not None:show('native',check['native'])
    return fields


def failure_panel(result,doc):
    """Compare independent checks once the retained assessment is reproduced.

    All values are finite labels or bounded counts from the aggregate reader.
    No original trace, process names, private identifiers or device verdict.
    Missing inputs are not zero measurements; views are never summed.
    """
    checks=result['checks']
    states=('SUPPORTED','OBSERVED','BLOCKED','NOT_MEASURED','INCONSISTENT')
    names=('legacy','recording','traced_outputs','plain_panel','coverage','xml_binding',
           'literal','coreml','observer_body','observer_footer','observer_sentinels',
           'event_loss','structured_xml','xml_pid_ids','xml_metadata','native_package',
           'native_roster','native_pid','raw_clock','inner_points','interval_layout',
           'marker_only','request_device','clock_alignment')
    if set(checks)!=set(names):raise ValueError()
    def value(name,k,cap=2**31):
        x=checks[name][k]
        if type(x) is not int or not 0<=x<=cap:raise ValueError()
        return x
    def ratio(name,k,required,states_allowed,cap=None):
        c=checks[name]
        if c['state'] not in states_allowed or k not in c:return 'UNVERIFIED'
        return str(value(name,k,required if cap is None else cap))+'/'+str(required)
    def classify(name,labels):
        c=checks[name]
        return labels.get(c['reason'],c['state'])
    fields=dict(failure_panel='REPRODUCED_AGGREGATES_ONLY')
    fields['observed_cpu_calls']=ratio('traced_outputs','calls',32,('SUPPORTED','BLOCKED'))
    fields['flat_leaf_endpoints']=ratio('literal','marker_distinct',64,('SUPPORTED','BLOCKED'),32768)
    # A refused roster returns endpoints=0 as a placeholder, not a measured
    # zero in any view. Only a supported complete roster has a cardinality.
    fields['structured_endpoints_per_view']=ratio('structured_xml','endpoints',64,('SUPPORTED',))
    fields['structured_check']=classify('structured_xml',dict(
        CONTRADICTORY_PROJECTIONS='CONTRADICTORY_PROJECTIONS',
        INCOMPLETE_TYPED_ROSTER='INCOMPLETE_TYPED_ROSTER'))
    if checks['structured_xml']['state']=='SUPPORTED':
        fields['structured_views']=value('structured_xml','projections',16)
    fields['coreml_expected']='NONEMPTY_EXPORT'
    fields['coreml_observed']=classify('coreml',dict(
        SCHEMA_NOT_LISTED='NOT_LISTED',EXPORT_INCOMPLETE='EXPORT_INCOMPLETE',
        EXPORTED_EMPTY='EXPORTED_EMPTY',ROWS_PRESENT_NOT_REQUEST_ATTRIBUTED='ROWS_NOT_ATTRIBUTED',
        NO_CENSUS='NO_CENSUS'))
    if fields['coreml_observed'] in ('NOT_LISTED','EXPORT_INCOMPLETE','EXPORTED_EMPTY','ROWS_NOT_ATTRIBUTED'):
        fields['coreml_tables_listed']=value('coreml','listed',512)
        if fields['coreml_observed']!='NOT_LISTED':
            fields['coreml_tables_exported']=value('coreml','exported',512)
            fields['coreml_exported_rows']=value('coreml','rows')
    fields['observer_body_records']=ratio('observer_body','records',68,('SUPPORTED',))
    fields['observer_workload_endpoints']=ratio('observer_body','workload_endpoints',64,('SUPPORTED',))
    fields['observer_sentinel_endpoints']=ratio('observer_sentinels','endpoints',4,('SUPPORTED','BLOCKED'))
    fields['observer_expected']='STRICT_REPLAY'
    fields['observer_footer_observed']=classify('observer_footer',dict(
        STRICT_UNFRAMED_REPLAY='STRICT_UNFRAMED',STRICT_FRAME='COUNT_68_DROPPED_0',
        FINISHED_COUNT_NOT_LEGACY_DROPPED_COUNT='COUNT_ONLY_NO_DROPS_FIELD',
        UNRECOGNIZED_OR_INCOMPLETE_FRAME='UNRECOGNIZED_OR_INCOMPLETE',
        NO_RETAINED_FRAME='NO_FRAME'))
    if fields['observer_footer_observed']=='UNRECOGNIZED_OR_INCOMPLETE':
        screen=doc.get('observer_screen')
        frame=screen.get('frame') if type(screen) is dict else None
        shape=frame.get('shape') if type(frame) is dict else None
        # A parse-failure projection has exactly these fields. Unlike a
        # count-only frame, this cannot support even diagnostic body replay.
        if (type(shape) is dict and set(shape)=={'banner','blank','terminated','summary','footer_parse'}
                and all(type(shape[k]) is bool for k in ('banner','blank','terminated'))
                and shape['summary']=='UNKNOWN' and shape['footer_parse'] in
                ('UTF8','DUPLICATE_KEY','NONFINITE','INVALID','NON_OBJECT')):
            fields['observer_footer_census_parse']=shape['footer_parse']
    fields['native_pid_bound']=ratio('native_pid','bound',32,('SUPPORTED','BLOCKED'))
    fields['native_process_observed']=classify('native_pid',dict(
        NATIVE_PROCESS_BOUND='BOUND',NATIVE_PROCESS_UNBOUND='UNBOUND',
        NATIVE_PID_EXPLICIT_CONTRADICTION='EXPLICIT_CONTRADICTION',
        NATIVE_PID_DECLARATION_CONTRADICTION='DECLARATION_CONTRADICTION',
        NATIVE_ENDPOINT_PROCESS_UNRESOLVED='ENDPOINT_PROCESS_UNRESOLVED',
        NATIVE_DIRECT_PROCESS_NOT_CORROBORATED='DIRECT_PROCESS_NOT_CORROBORATED',
        NATIVE_CONFLICT_PREVENTED_PID_BIND='NATIVE_CONFLICT',NOT_MEASURED='NOT_MEASURED'))
    pid=checks['native_pid']
    process=pid.get('process_fields')
    if process in ('NO_KNOWN_PROCESS_COLUMN_LISTED','KNOWN_PROCESS_COLUMNS_LISTED','NOT_ESTABLISHED'):
        fields['native_process_columns']=process
    if fields['native_process_observed']=='EXPLICIT_CONTRADICTION':
        fields['native_pid_conflicting_rows']=value('native_pid','native_pid_conflicting_rows',4096)
    # These are simultaneous findings, not a causal diagnosis from the first
    # stop. An inconsistency may coexist with independently observed counts.
    for label,seq in (
            ('legacy_gaps',result['legacy_compatibility_gaps']),
            ('measured_blocks',result['remaining_measured_blocks']),
            ('not_measured',result['not_measured']),
            ('inconsistencies',result['inconsistencies'])):
        if type(seq) is not list or len(seq)>len(names) or any(n not in names for n in seq):raise ValueError()
        fields['panel_'+label]=','.join(seq) or 'NONE'
    for name in names:
        if checks[name]['state'] not in states:raise ValueError()
    conflicts=[]
    allowed=('AGGREGATE_VALIDATOR_REFUSED','CURRENT_AGGREGATE_NOT_BOUND',
             'NATIVE_PID_EXPLICIT_CONTRADICTION','NATIVE_PID_DECLARATION_CONTRADICTION',
             'NATIVE_LAYOUT_ROW_CONTRADICTION','NATIVE_LAYOUT_NUMERIC_CONTRADICTION',
             'POINT_PROJECTION_COHORT_CONTRADICTION','NATIVE_ROSTER_REQUIRED_FOR_CLOCK_COMPARISON')
    for name in result['inconsistencies']:
        reason=checks[name]['reason']
        conflicts.append(name+':'+(reason if reason in allowed else 'UNRESOLVED'))
    fields['panel_conflict_reasons']=','.join(conflicts) or 'NONE'
    # Reader-validated measured discrepancies may also be BLOCKED, rather
    # than internally inconsistent. Make these distinctions actionable.
    reasons=('MEASURED_CONTRADICTION','CONTRADICTORY_PROJECTIONS','NUMERIC_MISMATCH',
             'NATIVE_CONFLICT','XML_NATIVE_COMPARISON_CONFLICT','NATIVE_PID_EXPLICIT_CONTRADICTION',
             'NATIVE_PID_DECLARATION_CONTRADICTION','NATIVE_LAYOUT_ROW_CONTRADICTION',
             'NATIVE_LAYOUT_NUMERIC_CONTRADICTION')
    fields['panel_measured_conflicts']=','.join(n+':'+checks[n]['reason'] for n in names
        if checks[n]['state']=='BLOCKED' and checks[n]['reason'] in reasons) or 'NONE'
    return fields


def interval_notice(folder,doc,marker,headline=None,panel=None):
    """Report one unambiguous view, only after reproducing the bounded receipts.

    These are the built-in view's PID counts, not a way to repair a missing
    process column in the separate custom/native view or to infer placement.
    Never import from the receipt directory or interpolate an Apple string.
    """
    import os
    import marker_calibration as mc
    import hosted_assessment as ha
    mac=str(Path(__file__).resolve().parent/'runtime'/'mac')
    if mac not in sys.path:sys.path.insert(0,mac)
    saved,_=mc.bounded_document(folder/'hosted-assessment.json',256*1024)
    expected={}
    for key,(filename,cap) in ha.SOURCES.items():
        path=folder/filename
        # A stopped recorder can legitimately have no built-in receipt. Its
        # absence is captured in the saved assessment; do not require one to
        # diagnose the other lanes, and never skip a broken symlink.
        if key not in ('recorder','marker','dual') and not path.exists() and not path.is_symlink():continue
        value,_=mc.bounded_document(path,cap)
        if key=='panel':
            source=value['source']
            mc.need(isinstance(source,str) and source==os.environ.get('GITHUB_SHA',source))
            value=ha.remember_panel(folder,source)
        expected[key]=value
    mc.need(mc.same(doc,expected['recorder']) and mc.same(marker,expected['marker']))
    result=ha.capture(folder,expected,marker['private_binding'])
    mc.need(mc.same(saved,result))
    checked=headline is not None and (folder/'hosted-checks.json').exists()
    if checked:
        from hosted_decision import recheck
        headline.append(recheck(folder,doc,result))
    # The independent assessment is reproduced before considering the
    # built-in join. Its missing/conflicting layout must not conceal the
    # other validated findings.
    if panel is not None:
        panel.update(failure_panel(result,doc))
    check=result['checks']['interval_layout']
    mc.need(check['state']=='OBSERVED' and result['source_states']['builtin']=='MATCHED_LOCAL_AGGREGATE')
    supplemental=endpoint_process_notice(check)
    # A reproduced contradiction can itself veto a join. Show why without
    # presenting any of the rejected joined counts as a successful check.
    rejected=dict(builtin_interval_check='UNVERIFIED',**supplemental)
    flat=nominal(doc)
    if (result['marker_requirement']=='NATIVE_PID_EXPLICIT_CONTRADICTION' and
            (result['checks']['marker_only']['state']=='SUPPORTED' or (flat and checked)) and
            marker['private_binding']=='RECHECKED' and not set(result['inconsistencies'])-{'native_pid'}):
        return rejected
    mc.need(not result['inconsistencies'])
    if flat:
        # The gap-only v1 receipt cannot describe a nominal flat success.
        # Show the independently reproduced built-in counts, not a replayed
        # structured verdict: that further check requires live inputs.
        from hosted_decision import both_endpoints
        mc.need(checked and marker['private_binding']=='RECHECKED')
        if not both_endpoints(result['checks']):return rejected
    else:
        mc.need(result['marker_assessment']=='MATCHED_STRUCTURED_MARKERS_ONLY')
    views=check['builtin']
    if len(views)!=1:return dict(builtin_views=len(views),**supplemental)
    view=views[0]
    mc.need(view['state']=='BOUND_ROWS')
    # No addition across tables. A null count means that the reader did not
    # measure the required fields, not that zero events matched.
    fields=dict(builtin_table=view['ordinal'],**supplemental)
    if flat:fields['structured_vote']='SEE_LIVE_COMPATIBILITY_JOB'
    for k,out in [('direct_pid_id_numeric_calls','builtin_direct_pid_id_time_calls'),
                  ('direct_and_split_pid_id_numeric_calls','builtin_direct_and_endpoint_pid_id_time_calls'),
                  ('conflicting_calls','builtin_conflicting_time_calls')]:
        v=view[k]
        mc.need(v is None or mc.integer(v,0,32))
        fields[out]='UNMEASURED' if v is None else v
    try:fields.update(cpu_sample_notice(expected['dual'].get('coreml_cpu_samples')))
    except (ValueError,TypeError,KeyError):fields['cpu_stacks']='UNVERIFIED'
    return fields


def notice(path):
    doc={}
    try:
        if path.is_file() and not path.is_symlink():
            with path.open('rb') as f:raw=f.read(1024**2+1)
            if len(raw)<=1024**2:
                candidate=json.loads(raw,object_pairs_hook=unique)
                if (isinstance(candidate,dict) and candidate.get('schema') in ('hosted-recorder/2','hosted-recorder/3','hosted-recorder/4')
                        and candidate.get('scope')=='HOSTED_W8_CPU'):
                    doc=candidate
                    recorder_digest=hashlib.sha256(raw).hexdigest()
                    if doc.get('state')=='DIAGNOSTIC_ONLY' and not nominal(doc):doc={}
    except (OSError,ValueError,RecursionError):
        pass
    # If the final stop could not be persisted, do not announce the
    # last successful checkpoint as the outcome of that invocation.
    side=path.with_name('hosted-exit-diagnostics.json')
    if path.name=='recorder-summary.json' and (side.exists() or side.is_symlink()):
        try:
            if side.is_symlink() or not side.is_file():raise ValueError()
            with side.open('rb') as f:raw=f.read(16385)
            if len(raw)>16384:raise ValueError()
            final=json.loads(raw,object_pairs_hook=unique)
            if (type(final) is not dict or final.get('schema')!='hosted-recorder-exit/1' or
                final.get('final_recorder_receipt')!='SAVED' or
                type(final.get('recorder_exit')) is not int or
                final['recorder_exit']!=(0 if doc.get('state')=='DIAGNOSTIC_ONLY' else 2)):
                raise ValueError()
        except (OSError,ValueError,TypeError,RecursionError):
            return '::notice title=Hosted CPU recorder::state=UNVERIFIED final_receipt=UNVERIFIED'
    fields={}
    for key,allowed in ENUMS.items():
        value=doc.get(key)
        fields[key]=value if type(value) is str and value in allowed else 'UNKNOWN'
    for key,limit in COUNTS.items():
        value=doc.get(key)
        fields[key]=value if type(value) is int and 0<=value<=limit else -1
    if fields['marker_distinct']>=0:fields['marker_distinct_scope']='FLAT_LEAF_ONLY'
    # Extra terse triage. No strings from an unvalidated field are echoed.
    issue=doc.get('first_xml_fault')
    if type(issue) is dict:
        code,n=issue.get('code'),issue.get('ordinal')
        if type(code) is str and code in ('NODE_COUNT','ECHO','OUTSIDE','NESTED','WRAPPED','ROW_COUNT','TAIL','FILE','HASH','SIBLING_CONFLICT','EMPTY_ELEMENTS_ONLY','SCHEMA_DIFFERENCE'):
            fields['xml']=code
            if type(n) is int and 1<=n<=512:fields['ordinal']=n
    if doc.get('schema')=='hosted-recorder/4':
        n=doc.get('core_export_rows')
        if type(n) is int and 0<=n<2**31:fields['core_export_rows']=n
        obs=doc.get('observer_screen')
        frame=obs.get('frame') if type(obs) is dict else None
        if type(frame) is dict and frame.get('interior') in ('EXACT_68','INVALID'):
            fields['interior']=frame['interior']
    if doc.get('coverage') in ('PARTIAL','SELECTED_ONLY'):fields['coverage']=doc['coverage']
    if doc.get('stream') in ('REPLAY_ERROR','COHORT_CONFLICT','MATCHED','INVENTORY_ERROR'):fields['stream']=doc['stream']
    fields.update(failure_details(doc))
    headline=[]
    # Reproduce the separate versioned marker receipt from its exact paired
    # aggregates. A malformed, missing or stale receipt cannot imply success.
    try:
        # Isolated Python (-I) does not add the script directory.
        root=str(Path(__file__).resolve().parent)
        if root not in sys.path:sys.path.insert(0,root)
        from marker_calibration import check_receipt,fields as marker_fields
        if path.name=='recorder-summary.json' and doc:
            marker=check_receipt(path.parent)
            # Do not splice a newer receipt into the earlier literal counts.
            if marker['aggregate_binding']['recorder_sha256']!=recorder_digest:raise ValueError()
            fields.update(marker_fields(marker))
            try:fields.update(marker_breakdown(doc,marker))
            except (KeyError,ValueError,TypeError,AttributeError):pass
            panel={}
            try:fields.update(interval_notice(path.parent,doc,marker,headline,
                                              panel if doc.get('state')=='STOPPED' else None))
            except Exception:
                # Missing or stale optional evidence must not hide either
                # of the independent, already reproduced decisions.
                fields['builtin_interval_check']='UNVERIFIED'
            if doc.get('state')=='STOPPED':
                fields.update(panel or {'failure_panel':'UNVERIFIED'})
    except Exception:
        pass
    if doc.get('schema')=='hosted-recorder/4' and doc.get('state')=='STOPPED':
        fields.setdefault('failure_panel','UNVERIFIED')
    # Keep the older counters intact, but label their scope. No trace
    # certification follows from application markers alone.
    first=(headline[0]+' | legacy_recorder: ') if len(headline)==1 else ''
    return "::notice title=Hosted CPU recorder::"+first+' '.join(f'{k}={v}' for k,v in fields.items())


if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit(2)
    print(notice(Path(sys.argv[1])))
