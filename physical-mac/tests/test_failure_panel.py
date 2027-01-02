"""Reproduce the isolated CI notice from fresh synthetic assessment receipts."""
from pathlib import Path
import subprocess
import sys
import unittest

import test_hosted_assessment as audit
from test_endpoint_process_notice import view
import builtin_interval_check as bi


class FailurePanel(unittest.TestCase):
    def notice(self,mutate=None,native=None,stale=None):
        output=[]
        layout=dict(state='DESCRIPTIVE_ONLY',scope=bi.SCOPE,point_state='MATCHED',point_projections=2,
                    builtin=[view(87)],native=native)
        def inspect(folder):
            if stale:
                p=folder/stale
                p.write_bytes(p.read_bytes()+b' ')
            output.append(subprocess.check_output([sys.executable,'-IB',
                str(Path(audit.host.__file__).with_name('recorder_notice.py')),
                str(folder/'recorder-summary.json')],env=dict(audit.host.os.environ,GITHUB_SHA=audit.SOURCE),text=True))
        audit.Assessment().entry(mutate=mutate,builtin=layout,inspect=inspect)
        out,=output
        for secret in ('PRIVATE','::error::','/path','a'*40):self.assertNotIn(secret,out)
        self.assertIn('reason=ROW_LITERAL_GAP',out)
        return out

    def test_simultaneous_expected_vs_measured_failures(self):
        out=self.notice(native=view(88))
        for field in ('failure_panel=REPRODUCED_AGGREGATES_ONLY','observed_cpu_calls=32/32',
                      'flat_leaf_endpoints=0/64','structured_endpoints_per_view=64/64',
                      'structured_views=2','coreml_observed=EXPORTED_EMPTY',
                      'coreml_tables_listed=1','coreml_tables_exported=1','coreml_exported_rows=0',
                      'observer_body_records=68/68','observer_workload_endpoints=64/64','observer_sentinel_endpoints=4/4',
                      'observer_footer_observed=COUNT_ONLY_NO_DROPS_FIELD','native_pid_bound=0/32',
                      'native_process_columns=NO_KNOWN_PROCESS_COLUMN_LISTED',
                      'panel_legacy_gaps=literal,observer_footer','panel_measured_blocks=coreml,native_pid',
                      'panel_inconsistencies=NONE'):
            self.assertIn(field,out)

    def test_coreml_availability_distinct_from_attribution(self):
        for state,expect,rows in (('absent','NOT_LISTED',None),('not_exported','EXPORT_INCOMPLETE',0),
                                 ('present','ROWS_NOT_ATTRIBUTED',11)):
            def mutate(a,b,i):
                if state=='absent':
                    a['tables'].pop();a['instances']=2
                elif state=='not_exported':
                    a['tables'][-1].update(status='timeout');a['omissions']={'timeout':1}
                else:
                    a['tables'][-1].update(status='rows',rows=rows)
                    a['tables'][-1]['audit']['rows']=rows
                    a['core_export_rows']=a['row_counts']['coreml']=rows
            with self.subTest(state=state):
                out=self.notice(mutate,native=view(88))
                self.assertIn('coreml_observed='+expect,out)
                if rows is None:self.assertNotIn('coreml_exported_rows=',out)
                else:self.assertIn('coreml_exported_rows='+str(rows),out)

    def test_malformed_not_count_only_and_contradiction_not_absence(self):
        def mutate(a,b,i):
            a['observer_screen']['frame']['shape']=dict(banner=True,blank=True,terminated=True,
                                                          summary='UNKNOWN',footer_parse='DUPLICATE_KEY')
            a['frame_replay']=dict(state='REJECTED',gate='ENVELOPE',event_loss='UNKNOWN')
            b['typed']['projected_endpoint_rows']=True
            b['projection_identity']['projections'][0]['signpost_id_matches']=63
            b['interval_clock']['comparisons_between_projections'].clear()
        n=view(88,END_PROCESS=(31,1,0))
        n.update(state='INCONSISTENT',native_pid_conflicting_rows=1,private_capture_call_rows=32)
        out=self.notice(mutate,native=n)
        self.assertIn('observer_footer_observed=UNRECOGNIZED_OR_INCOMPLETE',out)
        self.assertIn('observer_footer_census_parse=DUPLICATE_KEY',out)
        self.assertNotIn('observer_body_records=68/68',out)
        self.assertIn('native_process_observed=EXPLICIT_CONTRADICTION',out)
        self.assertIn('structured_xml:AGGREGATE_VALIDATOR_REFUSED',out)
        self.assertIn('xml_pid_ids:AGGREGATE_VALIDATOR_REFUSED',out)
        self.assertIn('raw_clock:AGGREGATE_VALIDATOR_REFUSED',out)
        self.assertIn('coreml_observed=EXPORTED_EMPTY',out)
        self.assertIn('observed_cpu_calls=32/32',out)

    def test_no_panel_from_stale_optional_receipt(self):
        for receipt in ('builtin-interval-diagnostics.json','hosted-checks.json','hosted-assessment.json',
                        'recorder-summary.json','dual-path-diagnostics.json'):
            with self.subTest(receipt=receipt):
                out=self.notice(native=view(88),stale=receipt)
                # The existing hosted-checks verdict is re-evaluated, not bound
                # by exact digest. Whitespace alone is not a changed verdict.
                if receipt in ('hosted-checks.json','hosted-assessment.json'):
                    self.assertIn('failure_panel=REPRODUCED_AGGREGATES_ONLY',out)
                else:
                    self.assertNotIn('failure_panel=REPRODUCED_AGGREGATES_ONLY',out)
                    self.assertNotIn('coreml_observed=EXPORTED_EMPTY',out)

if __name__=='__main__':unittest.main()
