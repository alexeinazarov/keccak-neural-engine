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
    def entry(self,mutate=None,changed_file=False,inner_fail=False,builtin=None,builtin_module=None):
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
