"""Diagnostic summaries must be explicit, bounded and never certify placement."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import recorder_notice as n

def summary(profile):
    t=dict(ordinal=77,rows=138,profile=profile,declaration={'columns':12},
           row_flags=dict(TOKEN=64,CANONICAL_TEXT=64,ADJACENT_PREFIX_TOKEN=64),
           candidates=dict(unique=0))
    return dict(schema='hosted-recorder/4',state='STOPPED',reason='ROW_LITERAL_GAP',
                marker_explanation=dict(state='STRUCTURAL_ONLY',scope='PER_TABLE_NOT_EVENT_OR_DEVICE',tables=[t]))

class Notice(unittest.TestCase):
    def test_unknown_reports_rows_not_identity(self):
        out=n.failure_details(summary('UNRECOGNIZED'))
        self.assertEqual(out['unclassified_table'],77)
        self.assertEqual(out['canonical_rows'],64)
        self.assertNotIn('message_table',out)
        self.assertNotIn('candidate_endpoints',out)
        self.assertEqual(out['attribution'],'UNVERIFIED')

    def test_12_column_opposing_cases(self):
        for count,pairs in [(64,32),(1,0),(0,0)]:
            obj=summary('MESSAGE_12')
            t=obj['marker_explanation']['tables'][0]
            t['display_fmt']=dict(scope='DIRECT_DECLARED_MESSAGE_FMT_TEXT_ONLY',
                isolated=dict(rows=64 if count else 0,unique=count,complete_call_pairs=pairs),
                slot=dict(rows=64,unique=64,complete_call_pairs=32))
            out=n.failure_details(obj)
            self.assertEqual(out['message_table'],77)
            self.assertEqual(out['fmt_slot_distinct'],64)
            self.assertNotIn('candidate_endpoints',out)
            self.assertEqual(out['fmt_isolated_distinct'],count)
            self.assertEqual(out['fmt_isolated_pairs'],pairs)
            self.assertEqual(out['fmt_scope'],'DISPLAY_ONLY')
            self.assertEqual(out['attribution'],'UNVERIFIED')

    def test_no_injection_or_invalid_count(self):
        obj=summary('MESSAGE_12')
        table=obj['marker_explanation']['tables'][0]
        table['declaration']['columns']=True
        table['display_fmt']=dict(scope='DIRECT_DECLARED_MESSAGE_FMT_TEXT_ONLY',
            isolated=dict(rows=64,unique=1,complete_call_pairs=32),
            slot=dict(rows=64,unique='secret',complete_call_pairs=32))
        out=n.failure_details(obj)
        self.assertNotIn('columns',out)
        self.assertNotIn('fmt_slot_distinct',out)
        self.assertNotIn('fmt_isolated_distinct',out)
        self.assertNotIn('secret',str(out))
        table['profile']='secret'
        self.assertFalse(n.failure_details(obj))

    def test_stack_counts_preserve_unknowns(self):
        v=dict(state='SAMPLE_COUNTS_ONLY',rows=284,rows_checked=284,pid_both_match=284,
               pid_unresolved=0,pid_other=0,pid_conflict=0,same_pid_stack_unresolved=284,
               same_pid_coreml_image=0,same_pid_raw_inside=81)
        s=dict(state='OBSERVED_DIAGNOSTIC_ONLY',projections=[v],
               raw_time_relation='NUMERIC_WITHIN_BOUND_MARKER_INTERVALS_ONLY')
        fields=n.cpu_sample_notice(s)
        self.assertEqual(fields['cpu_samples_with_coreml_image'],'UNMEASURED')
        self.assertEqual(fields['cpu_raw_window_samples'],81)
        v['same_pid_stack_unresolved']=283
        self.assertEqual(n.cpu_sample_notice(s)['cpu_samples_with_coreml_image'],0)
        v['same_pid_coreml_image']=1
        self.assertEqual(n.cpu_sample_notice(s)['cpu_samples_with_coreml_image'],1)
        for key,bad in [('rows_checked',True),('pid_other',1),('same_pid_coreml_image',2),
                        ('same_pid_raw_inside',285),('same_pid_stack_unresolved','PRIVATE')]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                n.cpu_sample_notice(dict(s,projections=[dict(v,**{key:bad})]))
        self.assertEqual(n.cpu_sample_notice(dict(s,projections=[v,v])),{})
