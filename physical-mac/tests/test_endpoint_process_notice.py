"""Reproduce the hosted notice from synthetic, same-session aggregate fixtures."""
from pathlib import Path
import subprocess
import sys
import unittest

import test_hosted_assessment as audit
import builtin_interval_check as bi


def view(ordinal,**roles):
    table=bi.table_out(ordinal,'BOUND_ROWS')
    labels=[('START','START_TIME'),('DURATION','DURATION')]+[(name,'PROCESS') for name in roles]
    table.update(column_count=len(labels),rows=32,time_rows=32,unique_time_calls=32,
                 columns=[dict(position=i,mnemonic=m,engineering_type=e) for i,(m,e) in enumerate(labels,1)])
    for name,(matched,conflicting,unresolved) in roles.items():
        table['endpoint_process_calls'][name]=dict(matched=matched,conflicting=conflicting,unresolved=unresolved)
        table['conflicting_time_calls']=max(table['conflicting_time_calls'],conflicting)
    return table


class EndpointNotice(unittest.TestCase):
    def notice(self,views,native=None,stale=False):
        layout=dict(state='DESCRIPTIVE_ONLY',scope=bi.SCOPE,point_state='MATCHED',point_projections=2,
                    builtin=views,native=native)
        lines=[]
        def inspect(folder):
            if stale:
                p=folder/'builtin-interval-diagnostics.json'
                p.write_bytes(p.read_bytes()+b' ')
            lines.append(subprocess.check_output([sys.executable,'-IB',
                str(Path(audit.host.__file__).with_name('recorder_notice.py')),
                str(folder/'recorder-summary.json')],env=dict(audit.host.os.environ,GITHUB_SHA=audit.SOURCE),text=True))
        audit.Assessment().entry(builtin=layout,inspect=inspect)
        out,=lines
        self.assertIn('reason=ROW_LITERAL_GAP',out)
        self.assertNotIn('PRIVATE',out)
        return out

    def test_decoded_absence_distinct_from_legacy(self):
        old=view(87,END_PROCESS=(32,0,0));del old['endpoint_process_calls']
        out=self.notice([old],view(88))
        self.assertIn('builtin_endpoint_process=NOT_MEASURED',out)
        self.assertIn('native_endpoint_process=NOT_LISTED',out)
        self.assertNotIn('builtin_end_process=',out)
        self.assertIn('builtin_endpoint_process=NOT_LISTED',self.notice([view(87)]))
        empty=view(87,END_PROCESS=(0,0,0));empty['unique_time_calls']=0
        self.assertIn('builtin_end_process=NO_UNIQUE_CALLS',self.notice([empty]))

    def test_mixed_and_native_kept_separate(self):
        t=view(87,START_PROCESS=(32,0,0),END_PROCESS=(29,1,2))
        n=view(88,END_PROCESS=(30,0,2))
        out=self.notice([t],n)
        self.assertIn('builtin_start_process=matched:32,conflicting:0,unresolved:0',out)
        self.assertIn('builtin_end_process=matched:29,conflicting:1,unresolved:2',out)
        self.assertIn('native_end_process=matched:30,conflicting:0,unresolved:2',out)
        self.assertIn('builtin_conflicting_time_calls=1',out)
        self.assertIn('process_crosscheck=NOT_VERIFIED',out)
        self.assertNotIn('native_start_process=',out)
        out=self.notice([t,view(89,END_PROCESS=(32,0,0))])
        self.assertIn('builtin_table_87_end_process=matched:29,conflicting:1,unresolved:2',out)
        self.assertIn('builtin_table_89_end_process=matched:32,conflicting:0,unresolved:0',out)
        self.assertNotIn('builtin_end_process=',out)

    def test_native_contradiction_not_hidden_by_its_veto(self):
        n=view(88,END_PROCESS=(31,1,0))
        n.update(state='INCONSISTENT',native_pid_conflicting_rows=1,private_capture_call_rows=32)
        out=self.notice([view(87)],n)
        self.assertIn('native_end_process=matched:31,conflicting:1,unresolved:0',out)
        self.assertIn('builtin_interval_check=UNVERIFIED',out)
        self.assertNotIn('builtin_direct_pid_id_time_calls=',out)
        self.assertNotIn('markers=STRUCTURED_VERIFIED',out)

    def test_changed_or_invalid_counts_withheld(self):
        for matched in (True,31,33,audit.SECRET,32):
            with self.subTest(matched=matched):
                out=self.notice([view(87,END_PROCESS=(matched,0,0))],stale=matched==32)
                self.assertIn('builtin_interval_check=UNVERIFIED',out)
                self.assertNotIn('builtin_end_process=',out)
