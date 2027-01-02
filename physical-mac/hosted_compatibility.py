"""One hosted capture, two different questions. No recorder exit override.

Called only from the live hosted entry point. The inputs include that invocation's
in-memory results, not just a path to an archive. All comparisons are against
aggregates; the recorder itself is responsible for rechecking the private bytes.
"""
import json
import re

import hosted_assessment as ha
import hosted_decision
from marker_calibration import bounded_document, exact_fields, need, same


def stamp(doc):
    """Exact serialization used by commission_state.write_once."""
    import hashlib
    raw = (json.dumps(doc, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    return hashlib.sha256(raw).hexdigest()


def panel_outputs(panel, source):
    """Check all actuals against the frozen expected tensors, not just exact=True."""
    import one_run as runner
    p = runner.panel
    need(re.fullmatch('[a-f0-9]{40}', source) and ha.panel_count(panel, source) == 640)
    plan = p.preflight(runner.SUBSET)
    vectors = [dict(call=i, raw_input=p.sha(x), raw_expected=p.sha(y),
                    input=p.sha(runner.packed(x)), actual=p.sha(runner.packed(y)))
               for i, x, y in p.ordered_batches(plan)]
    vector_stamp = stamp(vectors)
    for model, result in zip(plan['models'], panel['models'], strict=True):
        compiled = result['compiled_sha256']
        need(re.fullmatch('[a-f0-9]{64}', compiled) and model['label'] == result['label'])
        binding = stamp(dict(schema='panel-cpu/1', label=model['label'], program={'shape': runner.SHAPE},
                             policy='CPU_ONLY', compiled_sha256=compiled,
                             package=model['package_inventory_sha256'], vectors=vector_stamp))
        need(result['binding'] == binding)
        runner.verify_timing_cell(result, binding)
        last = 0
        for i, (row, v) in enumerate(zip(result['calls'], vectors, strict=True)):
            last = runner.check_prediction(row, i, last, i, v['input'], v['actual'], 'CPU_ONLY')


def process_agreement(strict, dual, layout):
    """Require the point and native joins to the same single built-in view.

    A native process column may be absent, or present and fully matched.
    Never substitute a PID from another table.
    """
    native = layout['native']
    def supplemental(table):
        counts = ha.endpoint_process_projection(table)
        for values in counts.values():
            exact_fields(values, dict(matched=32, conflicting=0, unresolved=0))
        return counts

    supplemental(native)
    exact_fields(native, dict(state='BOUND_ROWS', rows=32, time_rows=32, unique_time_calls=32,
                              ambiguous_time_calls=0, conflicting_time_calls=0,
                              capture_call_time_calls=32, native_pid_conflicting_rows=0,
                              endpoint_pid_conflicting_time_calls=0))
    bound = dual['native']['pid_bound']
    state = dual['native']['state']
    exact_fields(dual['native'], dict(prepare='BUILT', rows=32, matched=32))
    exact_fields(dual['comparison'], dict(basis='ENDPOINT_ROSTER_ONLY', timing_equivalence='NOT_ESTABLISHED',
                 state='ROSTER_MATCH_PROCESS_UNBOUND' if bound==0 else 'ROSTER_MATCH_DIAGNOSTIC_ONLY'))
    if state == 'UNBOUND_PROCESS':
        need(same(bound, 0) and not any(c['mnemonic'] in ('PROCESS','THREAD','START_THREAD','END_THREAD')
                                        for c in native['columns']))
    else:
        need(state == 'DIAGNOSTIC_MATCHED' and same(bound, 32))
        need(any(c['mnemonic'] == c['engineering_type'] == 'PROCESS' for c in native['columns']))
    exact_fields(native, dict(direct_pid_rows=bound, direct_pid_match_rows=bound,
                              direct_pid_capture_call_time_calls=bound))
    for role in ('thread','start_thread','end_thread'):
        total = native[role+'_pid_rows']
        need(same(total, native[role+'_pid_match_rows']) and (bound == 32 or total == 0))
    join = dual['native_to_builtin']
    exact_fields(join, dict(scope='SAME_SAVED_HOSTED_NATIVE_TO_BUILTIN_ONLY', state='DESCRIPTIVE_ONLY',
                            native=dict(state=state, ordinal=native['ordinal'], calls=32, pid_bound=bound)))
    view, = layout['builtin']
    peer, = join['builtin']
    need(same(supplemental(view), peer.get('endpoint_process_calls')))
    tables = {t['ordinal']: t for t in strict['tables']}
    exact_fields(tables[view['ordinal']], dict(status='rows', rows=view['rows'], family='other'))
    exact_fields(tables[native['ordinal']], dict(status='outside_filter', family='other'))
    # Both comparisons must find exactly 32 unambiguous work intervals, not
    # merely 32 rows. Unrelated rows need not belong to the workload process.
    need(same(peer['identifier_rows'], view['identifier_rows']))
    ha.integer(view['identifier_rows'], 32, view['rows'])
    for role in ('direct', 'start_thread', 'end_thread'):
        total, matched = role+'_pid_rows', role+'_pid_match_rows'
        exact_fields(peer, {total: view[total], matched: view[matched]})
        ha.integer(view[total], 32, view['rows'])
        ha.integer(view[matched], 32, view[total])
    for t in (view, peer):
        ha.integer(t['both_endpoint_thread_pid_match_rows'], 32,
                   min(view['start_thread_pid_match_rows'], view['end_thread_pid_match_rows']))
        exact_fields(t, dict(state='BOUND_ROWS', ordinal=view['ordinal'], rows=view['rows'],
                             time_rows=view['rows'], unique_time_calls=32, id_time_calls=32,
                             direct_pid_id_time_calls=32, start_thread_pid_id_time_calls=32,
                             end_thread_pid_id_time_calls=32, both_endpoint_thread_pid_id_time_calls=32,
                             direct_and_both_endpoint_thread_pid_id_time_calls=32,
                             ambiguous_time_calls=0, conflicting_time_calls=0, endpoint_pid_conflicting_time_calls=0))
    ha.integer(peer['known_metadata_match_rows'], 32, view['rows'])
    exact_fields(peer, dict(unresolved_identity_time_calls=0, known_metadata_id_time_calls=32,
                            joint_known_metadata_id_time_calls=32))


def nominal_markers(strict, dual, messages, layout):
    """Nominal flat screening is necessary here, never sufficient.

    Recheck the live typed-reader argument, all metadata and identities, and
    the complete numeric interval comparisons against the actual OS roster.
    This does not alter the narrower legacy marker-only receipt.
    """
    import dual_paths as dp
    from marker_calibration import metadata_matched, trace_catalogue
    primary = trace_catalogue(strict)
    tables = [t for t in primary if t['family'] == 'os']
    need(same([(t['ordinal'], t['rows']) for t in messages['tables']],
              [(t['ordinal'], t['rows']) for t in tables]))
    typed, roster = dp.typed_roster(messages)
    typed.update(message_tables=len(tables), argument_tables_not_joined=sum(t['family']=='os_args' for t in primary))
    need(roster == dp.EXPECTED and same(typed, dual['typed']))
    ordinals = typed['exact_table_ordinals']
    exact_fields(layout, dict(point_state='MATCHED', point_projections=len(ordinals)))
    need(dp.identity_projection(dual['projection_identity'], messages)['state']=='MATCHED')
    need(dp.metadata_projection(dual['projection_metadata'], messages)['state']=='MATCHED')
    metadata_matched(dual['projection_metadata'], ordinals)
    need(dp.clock_projection(dual['interval_clock'], ordinals)['state']=='RAW_NUMERIC_EQUALITY')


def vote(folder, source, rc, journal, assessment, decision, marker, inner, builtin, stamps):
    """Return only closed signals. Any error means no affirmative signal."""
    need(folder.is_dir() and not folder.is_symlink() and not getattr(journal, 'secondary_failures', None))
    side = folder/'hosted-exit-diagnostics.json'
    need(not side.exists() and not side.is_symlink())
    need(type(rc) is int and rc in (0, 2) and journal.marker_binding == 'RECHECKED')
    expected = dict(recorder=journal.data, dual=journal.marker_dual, marker=marker,
                    inner=inner, builtin=builtin, panel=journal.assessment_panel)
    fresh = ha.capture(folder, expected, journal.marker_binding, stamps=stamps)
    need(same(fresh, assessment))
    exact_fields(fresh, dict(source_states=dict.fromkeys(ha.SOURCES, 'MATCHED_LOCAL_AGGREGATE'),
                             inconsistencies=[]))
    need(set(fresh['remaining_measured_blocks']) <= {'coreml', 'native_pid'})
    checks = fresh['checks']
    exact_fields(checks['plain_panel'], dict(state='OBSERVED', exact=640))
    exact_fields(checks['interval_layout'], dict(state='OBSERVED'))
    projected, = checks['interval_layout']['builtin']
    exact_fields(projected, dict(direct_pid_id_numeric_calls=32, direct_and_split_pid_id_numeric_calls=32,
                                 endpoint_conflicts=0, conflicting_calls=0))
    for key in ('observer_body','observer_sentinels','traced_outputs','xml_binding','coverage'):
        need(checks[key]['state']=='SUPPORTED')
    current = hosted_decision.summary(rc, journal.data, marker, fresh)
    need(same(current, decision))
    need(current['activity'] in ('EMPTY','ROWS_NOT_ATTRIBUTED'))
    need(current['observer'] in ('BODY_ONLY','VERIFIED'))
    need(not {'cleanup_issues', 'drain_failure', 'secondary_failures'}.intersection(journal.data))
    if rc == 0:
        # summary() has rechecked nominal(). Require the same strong typed
        # and process evidence even on this ostensibly successful route.
        need(current['marker_check']=='FLAT_VERIFIED' and current['observer']=='VERIFIED')
        nominal_markers(journal.data, journal.marker_dual, journal.hosted_messages, builtin)
    else:
        exact_fields(journal.data, dict(reason='ROW_LITERAL_GAP'))
        if current['observer']=='BODY_ONLY':
            exact_fields(journal.data, dict(stream_reason='INVALID'))
            need(not {'stream_endpoints', 'process_matches_observer', 'observer_unchanged'}.intersection(journal.data))
        exact_fields(current, dict(marker_check='STRUCTURED_VERIFIED', process_crosscheck='BOTH_ENDPOINTS_32'))
        need(set(current['blockers']) <= {'COREML_ACTIVITY_EMPTY', 'STRICT_OBSERVER_UNVERIFIED',
                                          'NATIVE_DIAGNOSTIC_PID_UNBOUND', 'STRICT_CAPTURE_NOT_VERIFIED'})
    for filename, obj in [('hosted-assessment.json', fresh), ('hosted-checks.json', current)]:
        doc, digest = bounded_document(folder/filename, 256*1024)
        need(same(obj, doc) and digest == stamp(obj))
    process_agreement(journal.data, journal.marker_dual, builtin)
    name, cap = ha.SOURCES['panel']
    panel, digest = bounded_document(folder/name, cap)
    need(same(journal.assessment_panel, (source, digest, 640)) and digest == fresh['aggregate_binding']['panel'])
    panel_outputs(panel, source)
    return f'hosted_vote=structured_at_{rc}'


def recheck_handoff(folder, assessment, decision):
    """Confirm the same evidence bytes after panel verification and reporting."""
    need(folder.is_dir() and not folder.is_symlink())
    for key, (name, cap) in ha.SOURCES.items():
        _, digest = bounded_document(folder/name, cap)
        need(digest == assessment['aggregate_binding'][key])
    for name, value in [('hosted-assessment.json', assessment), ('hosted-checks.json', decision)]:
        _, digest = bounded_document(folder/name, 256*1024)
        need(digest == stamp(value))
    side = folder/'hosted-exit-diagnostics.json'
    need(not side.exists() and not side.is_symlink())
