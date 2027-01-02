"""One-pass assessment gate isolation on the actual hosted CLI, synthetic only."""
from contextlib import redirect_stdout,redirect_stderr
from copy import deepcopy
from io import StringIO
from pathlib import Path
import json
import sys
import tempfile
import unittest
import types
from unittest.mock import patch
from test_dual_paths import dp,host
from test_marker_calibration import inputs
import hosted_assessment as ha
from inner_point_check import PAIR_KEYS

SOURCE='a'*40
SECRET='PRIVATE /path\n::error::token'


def cohort():
    a,b=inputs();a['record_ms']=24000
    # Actual producer uses full fixed spelling dictionaries (unlike the
    # minimal marker evaluator test double).
    for v in b['projection_metadata']['projections']:
        for k,keys in dp.METADATA_SPELLINGS.items():
            v[k]=dict.fromkeys(keys,0)|v[k]
    inner=dict(state='DESCRIPTIVE_ONLY',basis='BOUND_POINT_ROW_CONTAINMENT_AND_RAW_IDENTITY_ONLY',
               placement='UNRESOLVED',event_loss='UNKNOWN',request_device_link='UNVERIFIED',
               projection_count=2,projections=[dict(ordinal=i,state='DESCRIPTIVE_ONLY',calls=32,
                   gaps_zero=32,gaps_one=0,gaps_two=0,gaps_more=0,pair_counts=dict.fromkeys(PAIR_KEYS,0))
                   for i in (1,2)])
    panel=dict(schema='hosted-panel-cpu/1',source=SOURCE,calls=640,states=20480,policy='CPU_ONLY',
               placement='UNRESOLVED',models=[dict(label=str(i),calls=[dict(iteration=j,policy='CPU_ONLY',
                   actual='1'*64,input='2'*64,exact=True) for j in range(64)]) for i in range(10)])
    return a,b,inner,panel


class Assessment(unittest.TestCase):
    def entry(self,mutate=None,changed_file=False,inner_fail=False,builtin=None,builtin_module=None,inspect=None):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve();folder=t/'compatibility-receipt';folder.mkdir()
            a,b,inner,panel=cohort()
            if mutate:mutate(a,b,inner)
            host.write_once(folder/'one-hosted-cpu.json',panel)
            out,log=StringIO(),StringIO()
            def go(root,j):
                j.data.update(a);j.marker_dual=b;j.marker_binding='RECHECKED'
                j.assessment_panel=ha.remember_panel(folder,SOURCE)
                j.inner_context=() # synthetic already-screened local inner result
                host.write_once(folder/'dual-path-diagnostics.json',dict(b,extra=SECRET) if changed_file else b)
                raise host.Stop('ROW_LITERAL_GAP')
            def inner_diag(*args):
                if inner_fail:raise RuntimeError(SECRET)
                return inner
            def builtin_diag(*args):
                return builtin or dict(state='UNAVAILABLE',scope='SAME_SAVED_HOSTED_INTERVALS_ONLY',
                                       point_state='UNRESOLVED',point_projections=0,builtin=[],native=None)
            modules={'builtin_interval_check':builtin_module} if builtin_module else {}
            with patch.dict(host.os.environ,{'RUNNER_TEMP':str(t)}),patch.dict(sys.modules,modules),\
                 patch.object(sys,'argv',['hosted_trace_check.py',str(t)]),patch.object(host,'run',side_effect=go),\
                 patch.object(host,'inner_point_diagnostics',side_effect=inner_diag),\
                 patch.object(host,'builtin_interval_diagnostics',side_effect=builtin_diag),redirect_stdout(out),redirect_stderr(log):
                self.assertEqual(host.main(),2)
            doc=host.read(folder/'hosted-assessment.json')
            strict=host.read(folder/'recorder-summary.json')
            self.assertEqual(strict['reason'],'ROW_LITERAL_GAP')
            self.assertNotIn('assessment',strict)
            self.assertEqual(json.loads(out.getvalue()),dict(phase='ROW_SCREEN',state='STOPPED',transport='UNRESOLVED'))
            self.assertNotIn(SECRET,json.dumps(doc)+log.getvalue())
            self.assertNotIn(str(t),json.dumps(doc)+log.getvalue())
            self.assertEqual(doc['placement'],'UNRESOLVED')
            self.assertEqual(doc['event_loss'],'UNKNOWN')
            self.assertIn('Hosted assessment:',log.getvalue())
            if inspect:inspect(folder)
            return doc,log.getvalue()

    def test_existing_entry_displays_modern_and_legacy_results_together(self):
        r,log=self.entry();c=r['checks']
        self.assertEqual(r['marker_assessment'],'MATCHED_STRUCTURED_MARKERS_ONLY')
        self.assertEqual(r['legacy_compatibility_gaps'],['literal','observer_footer'])
        self.assertEqual(set(r['remaining_measured_blocks']),{'coreml','native_pid'})
        self.assertEqual(r['inconsistencies'],[])
        self.assertEqual(c['structured_xml']['endpoints'],64)
        self.assertEqual(c['observer_body']['records'],68)
        self.assertEqual(c['event_loss']['state'],'NOT_MEASURED')
        self.assertEqual(c['native_pid']['bound'],0)
        self.assertEqual(c['xml_pid_ids']['state'],'SUPPORTED')
        self.assertEqual(c['plain_panel']['exact'],640)
        self.assertEqual(c['inner_points']['state'],'OBSERVED')
        self.assertIn('Marker=MATCHED_STRUCTURED_MARKERS_ONLY',log)
        self.assertIn('observer=FINISHED_COUNT_BODY_ONLY records=68',log)
        self.assertIn('native PID=0/32 (NATIVE_PROCESS_UNBOUND, NOT_ESTABLISHED); Core ML rows=0',log)

    def test_simultaneous_corruptions_keep_other_results(self):
        def mutate(a,b,i):
            a['observer_screen']['frame']['shape']['known_fields']['count']='ONE'
            b['typed']['projected_endpoint_rows']=64
            b['projection_identity']['projections'][0]['signpost_id_matches']=63
            b['projection_metadata']['projections'][0]['category_matches']=63
            b['interval_clock']['comparisons_between_projections'].clear()
            b['native']['pid_bound']=32
            b['private']=SECRET
        r,_=self.entry(mutate);c=r['checks']
        self.assertEqual(r['marker_assessment'],'UNRESOLVED')
        self.assertTrue({'observer_body','structured_xml','xml_pid_ids','xml_metadata','raw_clock','native_pid'}<=set(r['inconsistencies']))
        self.assertEqual(c['coreml']['rows'],0)
        self.assertEqual(c['plain_panel']['exact'],640)
        self.assertEqual(c['inner_points']['state'],'OBSERVED')

    def test_changed_aggregate_unbound_and_optional_failure_isolated(self):
        r,_=self.entry(changed_file=True,inner_fail=True)
        self.assertEqual(r['source_states']['dual'],'CHANGED_OR_INVALID')
        self.assertEqual(r['checks']['native_pid']['state'],'INCONSISTENT')
        self.assertEqual(r['checks']['inner_points']['state'],'NOT_MEASURED')
        self.assertEqual(r['marker_assessment'],'UNRESOLVED')
        self.assertEqual(r['checks']['coreml']['rows'],0)
        self.assertEqual(r['checks']['observer_body']['records'],68)

    def test_panel_change_refused_without_other_lanes(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);_,_,_,p=cohort()
            host.write_once(d/'one-hosted-cpu.json',p);context=ha.remember_panel(d,SOURCE)
            path=d/'one-hosted-cpu.json';path.write_bytes(path.read_bytes()+b' ')
            result=ha.capture(d,dict(panel=context),'NOT_RECHECKED')
            self.assertEqual(result['checks']['plain_panel']['state'],'INCONSISTENT')
            self.assertEqual(result['checks']['recording']['state'],'NOT_MEASURED')

    def test_split_endpoint_process_projection_without_legacy_promotion(self):
        import builtin_interval_check as bi
        t=bi.table_out(87,'BOUND_ROWS')
        labels=[('START','START_TIME'),('DURATION','DURATION'),('IDENTIFIER','OS_SIGNPOST_IDENTIFIER'),
                ('PROCESS','PROCESS'),('START_THREAD','THREAD'),('END_THREAD','THREAD')]
        t.update(columns=[dict(position=i,mnemonic=m,engineering_type=e) for i,(m,e) in enumerate(labels,1)],
                 column_count=len(labels),rows=69,time_rows=69,direct_pid_rows=69,direct_pid_match_rows=69,
                 identifier_rows=69,unique_time_calls=32,id_time_calls=32,direct_pid_id_time_calls=32,
                 start_thread_pid_rows=69,end_thread_pid_rows=68,start_thread_pid_match_rows=67,
                 end_thread_pid_match_rows=66,both_endpoint_thread_pid_match_rows=65,
                 start_thread_pid_id_time_calls=32,end_thread_pid_id_time_calls=31,
                 both_endpoint_thread_pid_id_time_calls=31,direct_and_both_endpoint_thread_pid_id_time_calls=31)
        value=dict(state='DESCRIPTIVE_ONLY',scope=bi.SCOPE,point_state='MATCHED',point_projections=2,
                   builtin=[t],native=None)
        def check_notice(folder):
            import subprocess
            env=dict(host.os.environ,GITHUB_SHA=SOURCE)
            def notice():
                return subprocess.check_output([sys.executable,'-IB',str(Path(host.__file__).with_name('recorder_notice.py')),
                                                str(folder/'recorder-summary.json')],env=env,text=True)
            out=notice()
            self.assertIn('native_process_binding=UNBOUND',out)
            self.assertIn('builtin_direct_pid_id_time_calls=32',out)
            self.assertIn('builtin_direct_and_endpoint_pid_id_time_calls=31',out)
            self.assertIn('builtin_table=87',out)
            for name in ('builtin-interval-diagnostics.json','hosted-assessment.json','inner-point-diagnostics.json'):
                path=folder/name;before=path.read_bytes()
                if name=='hosted-assessment.json':
                    changed=host.read(path)
                    changed['checks']['interval_layout']['builtin'][0]['direct_pid_id_numeric_calls']=SECRET
                    path.write_text(json.dumps(changed))
                else:path.write_bytes(before+b' ')
                result=notice()
                self.assertIn('builtin_interval_check=UNVERIFIED',result)
                self.assertIn('native_process_binding=UNBOUND',result)
                self.assertNotIn('builtin_direct_pid_id_time_calls=',result)
                self.assertNotIn('PRIVATE',result)
                path.write_bytes(before)
        r,log=self.entry(builtin=value,inspect=check_notice)
        x=r['checks']['interval_layout']['builtin'][0]
        self.assertEqual(x['direct_pid_id_numeric_calls'],32)
        self.assertEqual(x['direct_and_split_pid_id_numeric_calls'],31)
        self.assertFalse(x['single_thread_listed'])
        self.assertTrue(x['split_threads_listed'])
        self.assertEqual(r['checks']['native_pid']['state'],'BLOCKED')
        self.assertIn('plus both endpoint threads=31',log)
        for k,bad in [('direct_and_both_endpoint_thread_pid_id_time_calls',32),
                      ('start_thread_pid_rows',66),('both_endpoint_thread_pid_match_rows',60),
                      ('endpoint_pid_conflicting_time_calls',1),('name_id_time_calls',1)]:
            v=deepcopy(value);v['builtin'][0][k]=bad
            with self.subTest(k=k),self.assertRaises(ValueError):ha.project_builtin(v)
        v=deepcopy(value)
        del v['builtin'][0]['endpoint_process_calls']
        for k in (*bi.ENDPOINT_ROWS,*bi.ENDPOINT_CALLS):del v['builtin'][0][k]
        self.assertNotIn('start_thread_pid_rows',ha.project_builtin(v)['builtin'][0])
        with self.assertRaises(ValueError):ha.project_builtin(v,{87},set())
        v['builtin'][0]['start_thread_pid_rows']=0
        with self.assertRaises(ValueError):ha.project_builtin(v)

    def test_endpoint_process_not_backfilled_or_inferred_from_legacy_projection(self):
        import builtin_interval_check as bi
        t=bi.table_out(4,'BOUND_ROWS')
        t.update(rows=32,time_rows=32,unique_time_calls=32,column_count=1,
                 columns=[dict(position=1,mnemonic='END_PROCESS',engineering_type='PROCESS')])
        del t['endpoint_process_calls']
        value=dict(state='DESCRIPTIVE_ONLY',scope=bi.SCOPE,point_state='MATCHED',point_projections=2,
                   builtin=[t],native=None)
        self.assertEqual(ha.project_builtin(value),value)
        with self.assertRaises(ValueError):ha.project_builtin(value,{4},set())
        r,_=self.entry(builtin=value)
        self.assertNotIn('endpoint_process_calls',r['checks']['interval_layout']['builtin'][0])
        valid=dict(matched=30,conflicting=1,unresolved=1)
        t.update(endpoint_process_calls={'END_PROCESS':valid},conflicting_time_calls=1)
        self.assertEqual(ha.project_builtin(value,{4},set()),value)
        r,_=self.entry(builtin=value)
        self.assertEqual(r['checks']['interval_layout']['builtin'][0]['endpoint_process_calls'],{'END_PROCESS':valid})
        for change in (dict(matched=31),dict(unresolved=True),dict(extra=SECRET),dict(conflicting=-1)):
            t['endpoint_process_calls']['END_PROCESS']=dict(valid,**change)
            with self.assertRaises(ValueError):ha.project_builtin(value)

    def test_native_missing_fields_vs_explicit_conflict(self):
        # The source-bound reader itself has separate raw XML tests; here
        # replay the two safe outputs through the actual hosted CLI.
        bi=types.SimpleNamespace(NAMES=('start','duration','process','thread'),
            TYPES=('start-time','duration','process','thread'),
            ROW_COUNTS=('time_rows','identifier_rows','direct_pid_rows','thread_pid_rows','direct_pid_match_rows',
                'thread_pid_match_rows','metadata_match_rows','private_capture_call_rows','native_pid_conflicting_rows'),
            CALL_COUNTS=('unique_time_calls','ambiguous_time_calls','id_time_calls','direct_pid_id_time_calls',
                'thread_pid_id_time_calls','both_pid_id_time_calls','metadata_id_time_calls','conflicting_time_calls',
                'capture_call_time_calls','direct_pid_capture_call_time_calls','thread_pid_capture_call_time_calls',
                'both_pid_capture_call_time_calls'))
        native=dict(ordinal=4,state='BOUND_ROWS',rows=32,column_count=2,columns=[
            dict(position=1,mnemonic='START',engineering_type='START_TIME'),
            dict(position=2,mnemonic='DURATION',engineering_type='DURATION')],
            **dict.fromkeys((*bi.ROW_COUNTS,*bi.CALL_COUNTS),0))
        native.update(time_rows=32,private_capture_call_rows=32,unique_time_calls=32,capture_call_time_calls=32)
        value=dict(state='DESCRIPTIVE_ONLY',scope='SAME_SAVED_HOSTED_INTERVALS_ONLY',
                   point_state='MATCHED',point_projections=2,builtin=[],native=native)
        r,log=self.entry(builtin=value,builtin_module=bi)
        self.assertEqual(r['marker_assessment'],'MATCHED_STRUCTURED_MARKERS_ONLY')
        self.assertEqual(r['checks']['native_pid']['process_fields'],'NO_KNOWN_PROCESS_COLUMN_LISTED')
        self.assertIn('NO_KNOWN_PROCESS_COLUMN_LISTED',log)
        native.update(state='INCONSISTENT',column_count=4,direct_pid_rows=32,direct_pid_match_rows=32,
                      thread_pid_rows=32,thread_pid_match_rows=0,native_pid_conflicting_rows=32,
                      conflicting_time_calls=32,capture_call_time_calls=0)
        native['columns'] += [dict(position=3,mnemonic='PROCESS',engineering_type='PROCESS'),
                              dict(position=4,mnemonic='THREAD',engineering_type='THREAD')]
        def claimed(a,b,i):
            b['native'].update(state='DIAGNOSTIC_MATCHED',pid_bound=32)
            b['comparison']['state']='ROSTER_MATCH_DIAGNOSTIC_ONLY'
        r,log=self.entry(claimed,builtin=value,builtin_module=bi)
        self.assertEqual(r['checks']['marker_only']['state'],'SUPPORTED') # original receipt retained
        self.assertEqual(r['marker_assessment'],'UNRESOLVED')
        self.assertEqual(r['checks']['native_pid']['state'],'INCONSISTENT')
        self.assertEqual(r['checks']['native_pid']['reason'],'NATIVE_PID_EXPLICIT_CONTRADICTION')
        self.assertEqual(r['checks']['xml_pid_ids']['state'],'SUPPORTED')
        self.assertNotIn('native PID=32/32',log)

    def test_prior_inner_receipt_does_not_invent_new_measurements(self):
        import inner_point_check as ipc
        new=set(getattr(ipc,'NEW_COUNTS',()))
        def strip(a,b,inner):
            for v in inner['projections']:
                for key in new:v['pair_counts'].pop(key)
        r,_=self.entry(strip)
        self.assertEqual(r['checks']['inner_points']['state'],'OBSERVED')
        self.assertTrue(all(v['extended_labels']=='NOT_CAPTURED' for v in r['checks']['inner_points']['projections']))

    def test_extended_inner_bins_when_current_module_provides_them(self):
        import inner_point_check as ipc
        if not getattr(ipc,'NEW_COUNTS',()):self.skipTest('earlier source; new optional reader integrated separately')
        def rows(a,b,inner):
            # Second projection has two inner rows in all 32 calls.
            a['marker_explanation']['tables'][1]['reference_decode']['typed_agreement']['row_indices_per_call']=[
                [[4*i+1],[4*i+4]] for i in range(32)]
            v=inner['projections'][1];v.update(gaps_zero=0,gaps_two=32)
            p=v['pair_counts'];p.update({k:32 for k in ('pairs_checked','both_direct_pid_pairs','both_thread_pid_pairs',
                'both_pid_pairs','both_strict_inside_raw_pairs','both_within_closed_raw_pairs','inner_same_nonzero_id_pairs',
                'all_four_id_mismatch_pairs','receipt_id_mismatch_pairs','other_subsystem_pairs','other_category_pairs',
                'other_name_pairs','begin_end_raw_spelling_pairs','joint_pid_time_id_begin_end_pairs','subsystem_raw_equal_pairs',
                'category_raw_equal_pairs','name_raw_equal_pairs','coherent_label_signature_pairs','largest_coherent_label_signature_pairs',
                'joint_coherent_label_signature_pairs','raw_duration_ratio_pairs','raw_duration_ratio_lt_quarter_pairs')})
            p['distinct_coherent_label_signatures']=1
        r,_=self.entry(rows)
        self.assertEqual(r['checks']['inner_points']['state'],'OBSERVED')
        self.assertEqual(r['checks']['inner_points']['projections'][1]['qualified_raw_ratio_bins']['lt_quarter'],32)
        def impossible(a,b,i):
            rows(a,b,i);i['projections'][1]['pair_counts']['raw_duration_ratio_lt_quarter_pairs']=31
        r,_=self.entry(impossible)
        self.assertEqual(r['checks']['inner_points']['state'],'INCONSISTENT')
        self.assertEqual(r['marker_assessment'],'MATCHED_STRUCTURED_MARKERS_ONLY')

    def test_strict_explanation_scope_limit_is_not_a_dual_contradiction(self):
        for explanation in (None,{'state':'UNAVAILABLE','reason':'INVALID'},{'state':'SCOPE_LIMIT'}):
            def unavailable(a,b,i):
                if explanation is None:a.pop('marker_explanation')
                else:a['marker_explanation']=explanation
            with self.subTest(explanation=explanation):
                r,_=self.entry(unavailable)
                self.assertEqual(r['checks']['structured_xml']['state'],'NOT_MEASURED')
                self.assertEqual(r['checks']['structured_xml']['reported_endpoints'],64)
                self.assertEqual(r['checks']['xml_pid_ids']['state'],'NOT_MEASURED')
                self.assertEqual(r['checks']['raw_clock']['state'],'NOT_MEASURED')
                self.assertEqual(r['marker_assessment'],'UNRESOLVED')
                self.assertEqual(r['checks']['observer_body']['records'],68)

    def test_native_pid_can_be_bound_without_comparable_xml(self):
        def native_only(a,b,i):
            a['marker_explanation']={'state':'SCOPE_LIMIT'}
            b['typed']=dict(state='INCOMPLETE')
            b['comparison']['state']='NOT_COMPARABLE'
            b['interval_clock']=dict(state='NOT_COMPARABLE')
            b['native'].update(state='DIAGNOSTIC_MATCHED',pid_bound=32)
        r,_=self.entry(native_only)
        self.assertEqual(r['checks']['native_pid']['state'],'SUPPORTED')
        self.assertEqual(r['checks']['native_roster']['state'],'NOT_MEASURED')
        self.assertEqual(r['checks']['raw_clock']['state'],'NOT_MEASURED')
        self.assertEqual(r['marker_assessment'],'UNRESOLVED')

    def test_clock_requires_positive_native_and_saved_trace_claims(self):
        def native_conflict(a,b,i):b['native']['state']='FOREIGN_OR_CONFLICT'
        r,_=self.entry(native_conflict)
        self.assertEqual(r['checks']['native_roster']['state'],'BLOCKED')
        self.assertEqual(r['checks']['raw_clock']['reason'],'NATIVE_ROSTER_REQUIRED_FOR_CLOCK_COMPARISON')
        self.assertEqual(r['checks']['raw_clock']['state'],'INCONSISTENT')
        self.assertEqual(r['checks']['xml_pid_ids']['state'],'SUPPORTED')
        def bad_rows(a,b,i):
            b['native'].update(state='DIAGNOSTIC_MATCHED',pid_bound=32,rows=31)
            b['comparison']['state']='ROSTER_MATCH_DIAGNOSTIC_ONLY'
        r,_=self.entry(bad_rows)
        self.assertEqual(r['checks']['native_pid']['state'],'INCONSISTENT')
        self.assertEqual(r['checks']['raw_clock']['state'],'INCONSISTENT')
        def timeout_claim(a,b,i):
            a['record_result']='timeout';b['recording']='TIMEOUT'
        r,_=self.entry(timeout_claim)
        self.assertEqual(r['checks']['recording']['reason'],'PARENT_TIMEOUT')
        self.assertTrue({'structured_xml','xml_pid_ids','xml_metadata','native_roster','raw_clock'}<=set(r['inconsistencies']))
        self.assertEqual(r['checks']['plain_panel']['state'],'OBSERVED')

    def test_native_layout_and_validated_numeric_roster_cross_checks(self):
        import builtin_interval_check as bi
        cols=[('START','START_TIME'),('DURATION','DURATION'),('CAPTURE_B','STRING'),
              ('CAPTURE_E','STRING'),('CALL_B','UINT64'),('CALL_E','UINT64')]
        native=bi.table_out(4,'BOUND_ROWS')
        native.update(rows=32,column_count=len(cols),
                      columns=[dict(position=i+1,mnemonic=k,engineering_type=v) for i,(k,v) in enumerate(cols)],
                      time_rows=32,private_capture_call_rows=32,unique_time_calls=31,capture_call_time_calls=31)
        value=dict(state='DESCRIPTIVE_ONLY',scope=bi.SCOPE,point_state='MATCHED',point_projections=2,builtin=[],native=native)
        r,_=self.entry(builtin=value)
        self.assertEqual(r['checks']['raw_clock']['reason'],'NATIVE_LAYOUT_NUMERIC_CONTRADICTION')
        self.assertEqual(r['checks']['raw_clock']['state'],'INCONSISTENT')
        self.assertEqual(r['checks']['marker_only']['state'],'SUPPORTED')
        self.assertEqual(r['marker_assessment'],'UNRESOLVED')
        # Fully decoded consistent times, but a claimed direct process field
        # cannot bind a native layout whose declaration has no PROCESS column.
        native.update(unique_time_calls=32,capture_call_time_calls=32)
        def claimed(a,b,i):
            b['native'].update(state='DIAGNOSTIC_MATCHED',pid_bound=32)
            b['comparison']['state']='ROSTER_MATCH_DIAGNOSTIC_ONLY'
        r,_=self.entry(claimed,builtin=value)
        self.assertEqual(r['checks']['native_pid']['reason'],'NATIVE_PID_DECLARATION_CONTRADICTION')
        self.assertEqual(r['checks']['native_pid']['state'],'INCONSISTENT')
        self.assertEqual(r['marker_assessment'],'UNRESOLVED')
        self.assertEqual(r['checks']['raw_clock']['state'],'SUPPORTED')
        # A matching ancillary process cannot rescue a direct-process
        # declaration without independently readable raw PIDs.
        insufficient=deepcopy(value);t=insufficient['native']
        t['columns'].extend([dict(position=7,mnemonic='END_PROCESS',engineering_type='PROCESS'),
                             dict(position=8,mnemonic='PROCESS',engineering_type='PROCESS')])
        t.update(column_count=8,endpoint_process_calls={'END_PROCESS':dict(matched=32,conflicting=0,unresolved=0)})
        r,_=self.entry(claimed,builtin=insufficient)
        self.assertEqual(r['checks']['native_pid']['reason'],'NATIVE_DIRECT_PROCESS_NOT_CORROBORATED')
        self.assertEqual(r['checks']['native_pid']['state'],'BLOCKED')
        # Missing optional raw numeric interpretation is NOT a refutation.
        native.update(time_rows=0,unique_time_calls=0,capture_call_time_calls=0)
        r,_=self.entry(builtin=value)
        self.assertEqual(r['checks']['raw_clock']['state'],'SUPPORTED')
        self.assertEqual(r['marker_assessment'],'MATCHED_STRUCTURED_MARKERS_ONLY')
        # Even with decoded native times, do not cross-compare independently
        # unavailable point values. Explicit disagreement in exact point count
        # (both lanes claim complete cohort) is different.
        native['time_rows']=32;value.update(point_state='UNRESOLVED',point_projections=0)
        r,_=self.entry(builtin=value)
        self.assertEqual(r['checks']['raw_clock']['state'],'SUPPORTED')
        self.assertEqual(r['marker_assessment'],'MATCHED_STRUCTURED_MARKERS_ONLY')
        value.update(point_state='MATCHED',point_projections=1)
        r,_=self.entry(builtin=value)
        self.assertEqual(r['checks']['interval_layout']['reason'],'POINT_PROJECTION_COHORT_CONTRADICTION')
        self.assertEqual(r['marker_assessment'],'UNRESOLVED')
