"""Separate verified application markers from the rest of the hosted capture.

The legacy recorder still writes its original receipt and result. This layer
never treats a missing trace, empty Activity table, or count-only trailer as
success. It is not a physical eligibility or a device selection test.
"""
import marker_calibration as mc


def both_endpoints(c):
    """Built-in point comparison only, not the native PID or live CI vote."""
    layout=c['interval_layout']
    views=layout.get('builtin',[])
    if layout['state']=='OBSERVED' and len(views)==1:
        v=views[0]
        if all(mc.same(v.get(k),n) for k,n in [('unique_numeric_calls',32),('ambiguous_numeric_calls',0),
                ('conflicting_calls',0),('direct_pid_id_numeric_calls',32),
                ('direct_and_split_pid_id_numeric_calls',32),('endpoint_conflicts',0)]):
            return True
    return False


def summary(legacy_rc,strict,marker,a):
    """Only call with this invocation's fresh, byte-rechecked assessment."""
    mc.need(type(legacy_rc) is int and legacy_rc in (0,2))
    mc.exact_fields(a,dict(schema='hosted-recorder-assessment/1',
        scope='HOSTED_CPU_SAME_SESSION_AGGREGATES_ONLY',placement='UNRESOLVED',
        request_device_link='UNVERIFIED',event_loss='UNKNOWN'))
    c=a['checks']
    status=dict(schema='hosted-checks/1',scope='HOSTED_CPU_DIAGNOSTIC_ONLY',
        marker_check='NOT_VERIFIED',activity='NOT_MEASURED',observer='NOT_VERIFIED',
        process_crosscheck='NOT_VERIFIED',legacy_exit=legacy_rc,exit_code=legacy_rc,
        blockers=[],placement='UNRESOLVED',event_loss='UNKNOWN')
    activity=c['coreml']
    if activity.get('reason')=='EXPORTED_EMPTY' and mc.same(activity.get('rows'),0):
        status['activity']='EMPTY'
    if (activity.get('reason')=='ROWS_PRESENT_NOT_REQUEST_ATTRIBUTED'
            and mc.integer(activity.get('rows'),1,2**31)):
        status['activity']='ROWS_NOT_ATTRIBUTED'
    if c['observer_body']['state']=='SUPPORTED' and c['observer_sentinels']['state']=='SUPPORTED':
        if c['observer_footer']['state']=='SUPPORTED':
            status['observer']='VERIFIED'
        elif c['observer_body']['reason']=='FINISHED_COUNT_BODY_ONLY':
            status['observer']='BODY_ONLY'
    # Existing successful flat diagnostics have already passed nominal().
    if legacy_rc==0:
        from recorder_notice import nominal
        mc.need(nominal(strict))
        status['marker_check']='FLAT_VERIFIED'
        # The v1 marker receipt covers the literal-gap path only. Its
        # absence of a verdict does not erase the independent built-in join.
        if (marker.get('private_binding')=='RECHECKED' and not a['inconsistencies']
                and both_endpoints(c)):
            status['process_crosscheck']='BOTH_ENDPOINTS_32'
        if c['native_pid'].get('reason')=='NATIVE_PROCESS_UNBOUND':
            status['blockers'].append('NATIVE_DIAGNOSTIC_PID_UNBOUND')
        return status
    if strict.get('reason')!='ROW_LITERAL_GAP':
        status['blockers']=['RECORDING_TIMEOUT' if strict.get('reason')=='TIMEOUT' else 'RECORDER_FAILURE']
        return status
    required=('traced_outputs','coverage','xml_binding','structured_xml','xml_pid_ids',
              'xml_metadata','native_roster','raw_clock','marker_only','observer_body','observer_sentinels')
    matched=(a['marker_assessment']=='MATCHED_STRUCTURED_MARKERS_ONLY' and
        marker.get('state')=='MATCHED_STRUCTURED_MARKERS_ONLY' and
        marker.get('private_binding')=='RECHECKED' and
        all(mc.same(marker.get(k),v) for k,v in (('endpoint_roster',64),('raw_numeric_calls',32),
                                                  ('observer_body_records',68))) and
        not a['inconsistencies'] and all(c[k]['state']=='SUPPORTED' for k in required))
    if matched:status['marker_check']='STRUCTURED_VERIFIED'
    else:status['blockers'].append('MARKER_EVIDENCE_INCOMPLETE')
    if status['activity']!='ROWS_NOT_ATTRIBUTED':
        status['blockers'].append('COREML_ACTIVITY_EMPTY' if status['activity']=='EMPTY' else 'COREML_ACTIVITY_UNVERIFIED')
    if status['observer']!='VERIFIED':status['blockers'].append('STRICT_OBSERVER_UNVERIFIED')
    if both_endpoints(c):status['process_crosscheck']='BOTH_ENDPOINTS_32'
    if status['process_crosscheck']!='BOTH_ENDPOINTS_32':
        status['blockers'].append('BUILTIN_PROCESS_JOIN_UNVERIFIED')
    # Never infer an unavailable direct native PID from a different table.
    if c['native_pid']['state']!='SUPPORTED':status['blockers'].append('NATIVE_DIAGNOSTIC_PID_UNBOUND')
    if a['inconsistencies']:status['blockers'].append('INCONSISTENT_INPUTS')
    # The summary is not a certification authority. If a reader has no
    # further evidence gaps but the full recorder failed, preserve that stop.
    if not status['blockers']:status['blockers'].append('STRICT_CAPTURE_NOT_VERIFIED')
    return status


def line(result):
    return ('markers='+result['marker_check']+' activity='+result['activity']+
            ' observer='+result['observer']+' process_crosscheck='+result['process_crosscheck']+
            ' blockers='+(','.join(result['blockers']) or 'NONE')+
            ' placement=UNRESOLVED')


def recheck(folder,strict,assessment):
    """CLI display only. Never promote a stale result or echo supplied strings."""
    saved,_=mc.bounded_document(folder/'hosted-checks.json',16384)
    marker=mc.check_receipt(folder)
    rc=0 if strict['state']=='DIAGNOSTIC_ONLY' else 2
    expected=summary(rc,strict,marker,assessment)
    mc.need(mc.same(saved,expected))
    return line(expected)
