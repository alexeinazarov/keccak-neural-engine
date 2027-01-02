"""Synthetic live entry tests. No recording, Mac, GitHub or private trace."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_hosted_assessment import SOURCE, cohort, ha, host
from test_hosted_exit_audit import nominal_fixture
import builtin_interval_check as bi
import native_interval_join as ni
import one_run as runner


def interval(ordinal, columns):
    t = bi.table_out(ordinal, 'BOUND_ROWS')
    t.update(column_count=len(columns), rows=32, time_rows=32, unique_time_calls=32,
             columns=[dict(position=i, mnemonic=m, engineering_type=e)
                      for i, (m, e) in enumerate(columns, 1)])
    return t


def fixture():
    strict, dual, inner, panel = cohort()
    strict.update(instances=5, excluded=1, stream_reason='INVALID')
    strict['tables'].extend([dict(ordinal=4, run=1, family='other', status='rows', rows=32, tool_state='ok'),
                             dict(ordinal=5, run=1, family='other', status='outside_filter')])
    view = interval(4, [('IDENTIFIER','OS_SIGNPOST_IDENTIFIER'), ('PROCESS','PROCESS'),
                        ('START_THREAD','THREAD'), ('END_THREAD','THREAD')])
    peer = ni.table_output(4,'BOUND_ROWS')
    for key in ni.JOIN_ROW_COUNTS + ni.JOIN_CALL_COUNTS:
        if key.startswith(('conflicting_', 'ambiguous_', 'endpoint_pid_conflicting_', 'unresolved_')):
            continue
        peer[key] = 32
        if key in view:
            view[key] = 32
    peer['rows'] = 32
    native = interval(5, [('CAPTURE_B','STRING'), ('CAPTURE_E','STRING'), ('CALL_B','STRING'), ('CALL_E','STRING')])
    native.update(capture_call_time_calls=32, private_capture_call_rows=32)
    dual['native_to_builtin'] = dict(scope=ni.SCOPE, state='DESCRIPTIVE_ONLY', builtin=[peer],
                                    native=dict(ordinal=5, state='UNBOUND_PROCESS', pid_bound=0, calls=32))
    layout = dict(scope=bi.SCOPE, state='DESCRIPTIVE_ONLY', point_state='MATCHED',
                  point_projections=2, builtin=[view], native=native)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        plan = runner.panel.preflight(runner.SUBSET)
        vectors = runner.make_vectors(work/'vectors', plan)
        host.write_once(work/'vectors.json', vectors)
        for i, (m, result) in enumerate(zip(plan['models'], panel['models'], strict=True)):
            file = work/f'binding-{i}.json'
            host.write_once(file, dict(schema='panel-cpu/1', label=m['label'], program={'shape':runner.SHAPE},
                                       policy='CPU_ONLY', compiled_sha256='3'*64, package=m['package_inventory_sha256'],
                                       vectors=host.sha(work/'vectors.json')))
            result.update(label=m['label'], compiled_sha256='3'*64, binding=host.sha(file))
            for n, (row, v) in enumerate(zip(result['calls'], vectors, strict=True)):
                row.update(vector=n, start_ns=2*n, end_ns=2*n+1, input=v['input'], actual=v['actual'],
                           cell_binding=result['binding'], predict_ns=1, before_call_ns=0, after_call_ns=0,
                           read_ns=0, compare_ns=0, digest_ns=0, pack_ns=0, provider_ns=0, pacing_window_ns=0)
                if n:
                    row.update(gap_before_ns=1, between_ns=1)
    return strict, dual, inner, panel, layout


def improved(strict, dual, panel, layout):
    # Positive Core ML rows and the accepted strict framing, same literal gap.
    import marker_calibration as mc
    strict.update(core_export_rows=1, stream='MATCHED', stream_endpoints=64,
                  raw_gate='VERIFIED', process_matches_observer=True,
                  observer_screen=deepcopy(mc.STRICT_BODY))
    strict.pop('stream_reason')
    strict.pop('frame_replay')
    strict['row_counts']['coreml'] = 1
    strict['tables'][2].update(status='rows', rows=1)
    strict['tables'][2]['audit'].update(rows=1)
    dual['native'].update(state='DIAGNOSTIC_MATCHED', pid_bound=32)
    dual['comparison']['state'] = 'ROSTER_MATCH_DIAGNOSTIC_ONLY'
    dual['native_to_builtin']['native'].update(state='DIAGNOSTIC_MATCHED', pid_bound=32)
    native = layout['native']
    native['columns'].append(dict(position=5, mnemonic='PROCESS', engineering_type='PROCESS'))
    native.update(column_count=5, direct_pid_rows=32, direct_pid_match_rows=32,
                  direct_pid_capture_call_time_calls=32)


def nominal_with_intervals():
    # Keep the original nominal contract and add another OS projection,
    # one built-in interval table, and the separately exported custom view.
    from recorder_notice import nominal
    doc = nominal_fixture()
    first, core = doc['tables']
    core['ordinal'] = 3
    second = deepcopy(first)
    second.update(ordinal=2, instance=2, rows=138)
    second['audit'].update(rows=138, flat=0, field_hits=0,
                           columns=dict(profile='MESSAGE', counts=dict(carrier=138)))
    view = dict(first, ordinal=4, rows=32, family='other')
    del view['audit']
    native = dict(ordinal=5, instance=1, run=1, family='other', status='outside_filter')
    doc.update(instances=5, excluded=1, tables=[first,second,core,view,native])
    doc['row_counts']['os'] = 202
    names = [name for name, _ in doc['stages']]
    i = names.index('TABLE_ADMISSION')
    names[i:i] = names[i:i+5]*2
    doc.update(stages=[[k,i+1] for i,k in enumerate(names)], elapsed_ms=len(names))
    if not nominal(doc):
        raise AssertionError('not a valid nominal fixture')
    return doc


class HostedCompatibility(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good = fixture()

    def entry(self, change=None, *, source=SOURCE, secondary=False, nominal=False, late=False, enabled=True, inspect=None,
              expected_rc=None):
        strict, dual, inner, panel, layout = deepcopy(self.good)
        if change:
            change(strict, dual, panel, layout)
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp).resolve()
            d = t/'compatibility-receipt'
            d.mkdir()
            host.write_once(d/'one-hosted-cpu.json', panel)
            output = t/'output'
            env = dict(RUNNER_TEMP=str(t), GITHUB_SHA=source, GITHUB_OUTPUT=str(output),
                       HOSTED_SPLIT='1' if enabled else '0')

            def record(root, j):
                if nominal == 'flat-only':
                    j.data = nominal_fixture()
                    j.flush()
                    return
                j.data.update(strict)
                j.assessment_panel = ha.remember_panel(d, source)
                j.marker_binding = 'RECHECKED'
                j.marker_dual = dual
                j.inner_context = ()
                host.write_once(d/'dual-path-diagnostics.json', dual)
                if secondary:
                    host._secondary_fact(j, 'OBSERVER_CLEANUP', 'DRAIN_ERROR')
                if nominal:
                    j.hosted_messages = strict['marker_explanation']
                    j.data = nominal_with_intervals()
                    j.flush()
                    return
                raise host.Stop(strict['reason'])

            write = host.write_once
            def writer(p, doc):
                write(p, doc)
                if late and p.name == 'hosted-checks.json':
                    with (d/late).open('ab') as f:
                        f.write(b' ')

            with patch.dict(host.os.environ, env), patch.object(sys, 'argv', ['hosted_trace_check.py', str(t)]), \
                 patch.object(host, 'run', side_effect=record), patch.object(host, 'write_once', writer), \
                 patch.object(host, 'inner_point_diagnostics', return_value=inner), \
                 patch.object(host, 'builtin_interval_diagnostics', return_value=layout), \
                 redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                expected = 0 if nominal else 2
                self.assertEqual(host.main(), expected if expected_rc is None else expected_rc)
            if inspect:
                notice = subprocess.check_output(
                    [sys.executable, '-IB', str(Path(host.__file__).with_name('recorder_notice.py')),
                     str(d/'recorder-summary.json')], env=dict(host.os.environ, GITHUB_SHA=source), text=True)
                inspect(host.read(d/'hosted-checks.json'), notice)
            return output.read_text() if output.exists() else ''

    def test_one_capture_separate_signals(self):
        self.assertEqual(self.entry(), 'hosted_vote=structured_at_2\n')
        self.assertEqual(self.entry(nominal='flat-only'), 'strict_nominal=true\n')
        self.assertEqual(self.entry(enabled=False), '')

    def test_supplemental_process_is_required_and_cross_checked_on_both_routes(self):
        def mutate(s,d,p,l):
            view=l['builtin'][0];peer=d['native_to_builtin']['builtin'][0]
            view['column_count']+=1
            view['columns'].append(dict(position=view['column_count'],mnemonic='END_PROCESS',engineering_type='PROCESS'))
            for table in (view,peer):
                counts=dict(matched=32,conflicting=0,unresolved=0)
                table['endpoint_process_calls']={'END_PROCESS':counts}
                if fault=='legacy':del table['endpoint_process_calls']
                if fault=='bool':counts['unresolved']=False
                if fault=='inflated':counts['conflicting']=1
                if fault=='wrong_role':table['endpoint_process_calls']={'START_PROCESS':counts}
                if fault in ('conflict','unresolved'):
                    counts['matched']=31
                    counts['conflicting' if fault=='conflict' else 'unresolved']=1
                    table['conflicting_time_calls']=int(fault=='conflict')
                    for k in ('id_time_calls','direct_pid_id_time_calls','start_thread_pid_id_time_calls',
                              'end_thread_pid_id_time_calls','both_endpoint_thread_pid_id_time_calls',
                              'direct_and_both_endpoint_thread_pid_id_time_calls'):table[k]=31
                    if table is peer:
                        table.update(unresolved_identity_time_calls=int(fault=='unresolved'),
                                     known_metadata_id_time_calls=31,joint_known_metadata_id_time_calls=31)
            if fault=='peer_missing':del peer['endpoint_process_calls']
            if fault=='peer_changed':peer['endpoint_process_calls']['END_PROCESS'].update(matched=31,unresolved=1)
            if fault=='native_missing':del l['native']['endpoint_process_calls']
            if fault=='type':view['columns'][-1].update(engineering_type='OTHER')
        for fault in ('ok','legacy','peer_missing','peer_changed','native_missing','wrong_role',
                      'bool','inflated','type','conflict','unresolved'):
            with self.subTest(fault=fault):
                self.assertEqual(self.entry(mutate),'hosted_vote=structured_at_2\n' if fault=='ok' else '')
                if fault in ('ok','conflict','unresolved','legacy'):
                    expected='strict_nominal=true\n'+('hosted_vote=structured_at_0\n' if fault=='ok' else '')
                    self.assertEqual(self.entry(mutate,nominal=True),expected)

    def test_better_evidence_is_not_a_failure(self):
        self.assertEqual(self.entry(improved), 'hosted_vote=structured_at_2\n')
        self.assertEqual(self.entry(improved, nominal=True), 'strict_nominal=true\nhosted_vote=structured_at_0\n')
        for change in (
            lambda s,d,p,l: l['builtin'][0].update(direct_pid_match_rows=31),
            lambda s,d,p,l: d['projection_metadata']['projections'][1].update(scope_matches=63),
            lambda s,d,p,l: d['projection_identity']['projections'][0].update(signpost_id_matches=63),
            lambda s,d,p,l: p['models'][0]['calls'][1].update(actual='0'*64),
        ):
            with self.subTest(line=change.__code__.co_firstlineno):
                self.assertEqual(self.entry(change, nominal=True), 'strict_nominal=true\n')

    def test_nominal_reports_builtin_without_changing_flat_result(self):
        def verified(checks, notice):
            self.assertEqual(checks['marker_check'], 'FLAT_VERIFIED')
            self.assertEqual(checks['process_crosscheck'], 'BOTH_ENDPOINTS_32')
            self.assertIn('process_crosscheck=BOTH_ENDPOINTS_32', notice)
            self.assertIn('builtin_direct_and_endpoint_pid_id_time_calls=32', notice)
            self.assertIn('structured_vote=SEE_LIVE_COMPATIBILITY_JOB', notice)
            self.assertIn('marker_calibration=UNRESOLVED', notice)  # v1 gap-only reader
            self.assertNotIn('builtin_interval_check=UNVERIFIED', notice)
        def refused(checks, notice):
            self.assertEqual(checks['process_crosscheck'], 'NOT_VERIFIED')
            self.assertNotIn('process_crosscheck=BOTH_ENDPOINTS_32', notice)
            self.assertNotIn('builtin_direct_and_endpoint_pid_id_time_calls=32', notice)
        self.assertEqual(self.entry(improved, nominal=True, inspect=verified),
                         'strict_nominal=true\nhosted_vote=structured_at_0\n')
        def unbound(checks, notice):
            verified(checks, notice)
            self.assertIn('NATIVE_DIAGNOSTIC_PID_UNBOUND', checks['blockers'])
        self.assertEqual(self.entry(nominal=True, inspect=unbound),
                         'strict_nominal=true\nhosted_vote=structured_at_0\n')
        self.assertEqual(self.entry(nominal='flat-only', inspect=refused), 'strict_nominal=true\n')
        def incomplete(s, d, p, layout):
            improved(s, d, p, layout)
            layout['builtin'][0].update(end_thread_pid_id_time_calls=31,
                both_endpoint_thread_pid_id_time_calls=31, direct_and_both_endpoint_thread_pid_id_time_calls=31)
        self.assertEqual(self.entry(incomplete, nominal=True, inspect=refused), 'strict_nominal=true\n')
        self.assertEqual(self.entry(improved, nominal=True, late='builtin-interval-diagnostics.json'),
                         'strict_nominal=true\n')

    def test_no_pass_on_corruption_or_different_stop(self):
        for mutation in (
            lambda s,d,p,l: s.update(reason='TIMEOUT'),
            lambda s,d,p,l: s.update(exact_cpu_calls=31),
            lambda s,d,p,l: s.update(process_matches_observer=False),
            lambda s,d,p,l: s.update(cleanup_issues=['DRAIN_ERROR']),
            lambda s,d,p,l: l['builtin'][0].update(direct_pid_match_rows=31),
            lambda s,d,p,l: d['native_to_builtin']['builtin'][0].update(direct_pid_match_rows=31),
            lambda s,d,p,l: s['observer_screen']['groups']['post'].update(matched=1),
            lambda s,d,p,l: d['projection_identity']['projections'][1].update(signpost_id_matches=63),
            lambda s,d,p,l: d['native_to_builtin']['builtin'][0].update(joint_known_metadata_id_time_calls=31),
            lambda s,d,p,l: d['native_to_builtin']['builtin'][0].update(conflicting_time_calls=True),
            lambda s,d,p,l: l['native'].update(native_pid_conflicting_rows=1),
            lambda s,d,p,l: l['builtin'][0].update(end_thread_pid_id_time_calls=31),
            lambda s,d,p,l: l.update(builtin=[]),
            lambda s,d,p,l: p['models'][9]['calls'][63].update(actual='0'*64),
            lambda s,d,p,l: p['models'][9]['calls'][63].update(exact=False),
            lambda s,d,p,l: p['models'][0].update(label='foreign'),
        ):
            with self.subTest(line=mutation.__code__.co_firstlineno):
                self.assertEqual(self.entry(mutation), '')
        self.assertEqual(self.entry(source='b'*40), '')
        self.assertEqual(self.entry(secondary=True), '')

    def test_late_changes(self):
        for name in ['hosted-assessment.json', 'hosted-checks.json', 'hosted-exit-diagnostics.json',
                     *(v[0] for v in ha.SOURCES.values())]:
            with self.subTest(name=name):
                self.assertEqual(self.entry(late=name), '')

    def test_receipt_mutation_during_final_recomputation(self):
        import hosted_compatibility as gate
        real = gate.panel_outputs
        for name in ['hosted-assessment.json', 'hosted-checks.json', 'hosted-exit-diagnostics.json',
                     *(v[0] for v in ha.SOURCES.values())]:
            with self.subTest(name=name):
                def change(panel, source):
                    folder = Path(host.os.environ['RUNNER_TEMP'])/'compatibility-receipt'
                    with (folder/name).open('ab') as out:
                        out.write(b' ')
                    return real(panel, source)
                with patch.object(gate, 'panel_outputs', new=change):
                    self.assertEqual(self.entry(), '')
                    damaged = name == 'recorder-summary.json'
                    result = self.entry(improved, nominal=True, expected_rc=2 if damaged else 0)
                    self.assertEqual(result, '' if damaged else 'strict_nominal=true\n')
