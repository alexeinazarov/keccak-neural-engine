"""One saved synthetic trace; no recorder, compiler, model, or Apple tool executed."""
from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch
from copy import deepcopy
import json
import sys
import tempfile
import types
import unittest
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import hosted_trace_check as host
import dual_paths as dp
from hosted_progress import HostedJournal
from telemetry_diag import Stop

CAP='a'*32
RECEIPT=dict(capture=CAP,producer_pid=11)
PRIVATE='PRIVATE\n::error::secret'
ROSTER={i:(100*i,100*i+99) for i in range(32)}

def fixture(d,*,native=True,projections=1):
    d.mkdir();(d/'activity.trace').mkdir()
    schema='os-signpost'
    toc=ET.Element('trace-toc');data=ET.SubElement(ET.SubElement(toc,'run',number='1'),'data')
    for _ in range(projections):ET.SubElement(data,'table',schema=schema)
    if native:ET.SubElement(data,'table',schema=dp.SCHEMA)
    ET.ElementTree(toc).write(d/'toc.xml')
    ids=dp.identities(toc);tables=[]
    for i in range(projections):
        xpath='/trace-toc/run[@number="1"]/data/table[@schema="os-signpost"]'
        if projections>1:xpath+=f'[{i+1}]'
        node=ET.Element('node',xpath=xpath);ET.SubElement(node,'schema',name=schema)
        rows=64 if i==0 else 138
        for _ in range(rows):ET.SubElement(node,'row')
        path=d/f'table-{i}.xml';ET.ElementTree(node).write(path)
        tables.append(dict(run='1',schema=schema,instance=i+1,matching_tables=projections,**ids['1',schema,i+1],
                           xpath=xpath,file=path.name,status='rows',rows=rows,
                           sha256=host.sha(path),export={'exit':0}))
    if native:tables.append(dict(run='1',schema=dp.SCHEMA,instance=1,matching_tables=1,
                                  status='outside_filter',**ids['1',dp.SCHEMA,1]))
    return dict(status='enumerated',toc_sha256=host.sha(d/'toc.xml'),tables=tables)

def explanation(*args,projections=1):
    result=[]
    for i in range(projections):
        offset=0 if i==0 else 74
        agree=dict(rows=64,sequence='EXPECTED',per_call=[[1,1] for _ in range(32)],
                   row_indices_per_call=[[[2*j+1+offset],[2*j+2+offset]] for j in range(32)],row_indices_omitted=0)
        result.append(dict(ordinal=i+1,rows=64+offset,row_flags=dict(TOKEN=64),**{
            'reference_decode':dict(state='EXACT_64_TYPED_SCALARS_AGREE_ONLY',typed_agreement=agree,
                direct_agree_rows=1,reference_assisted_agree_rows=63,contradictory_rows=0,
                unresolved_rows=0,possible_own_indirect_rows=0,display_rows=64,noncanonical_id_occurrences=0,
                shadowed_id_occurrences=0), 'private':PRIVATE}))
    return dict(state='STRUCTURAL_ONLY',tables=result)

def clock_fixture(projections=1,mismatch=True):
    full=dict(state='RAW_NUMERIC_EQUALITY',compared_calls=32,equal_start_values=32,equal_end_values=32,
              equal_interval_pairs=32,mismatched_interval_pairs=0)
    partial=dict(state='RAW_NUMERIC_MISMATCH',compared_calls=32,equal_start_values=30,equal_end_values=31,
                 equal_interval_pairs=29,mismatched_interval_pairs=3)
    bad=partial if mismatch else full
    a=[dict(full if i!=projections else bad,ordinal=i) for i in range(1,projections+1)]
    b=[dict(bad if j==projections else full,left_ordinal=i,right_ordinal=j)
       for i in range(1,projections+1) for j in range(i+1,projections+1)]
    result=dict(state=bad['state'],basis='RAW_NUMERIC_SAME_TRACE_PROJECTIONS_ONLY',
        unit_equivalence='NOT_ESTABLISHED',epoch_equivalence='NOT_ESTABLISHED',
        native_provenance='CALLER_BOUND_ROSTER',placement='UNRESOLVED',request_device_link='UNVERIFIED',
        event_loss='UNKNOWN',compared_calls=32,single_run_checked=True,
        projection_count=projections,all_projections_compared=True,comparisons_to_native=a,
        comparisons_between_projections=b,projection_statuses=[dict(ordinal=i,state='RAW_VALUES_READ')
                for i in range(1,projections+1)],private=PRIVATE)
    if projections==1:result.update(bad)
    return result

def native_module(prepare_failure=False):
    def prepare(d,usage):
        if prepare_failure:raise ValueError(PRIVATE)
        p=d/'native-interval-preflight';p.mkdir()
        built=p/'prediction.instrdst';built.write_bytes(b'local synthetic package fixture')
        return dict(state='BUILT',record_args=['--package',str(built),'--instrument',dp.TITLE],private=PRIVATE)
    def read(*args):
        return dict(state='UNBOUND_PROCESS',rows=32,matched=32,pid_bound=0,private=PRIVATE),ROSTER
    return types.SimpleNamespace(SCHEMA=dp.SCHEMA,TITLE=dp.TITLE,prepare=prepare,read_intervals=read)

def summarize(p):
    rows=len(ET.parse(p).getroot().findall('./node/row'))
    return dict(rows=rows,status='rows' if rows else 'empty')

class DualPaths(unittest.TestCase):
    def trial(self,*,typed_error=False,native_error=False,prepare_error=False,missing_schema=False,record_error=False,
              missing_receipt=False,clock_error=False,projections=1,mismatch=True):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve();(t/'compatibility-receipt').mkdir()
            d=t/'trace-calibration-private';idx=fixture(d,native=not missing_schema,projections=projections);trace=d/'activity.trace'
            sibling=t/'compatibility-receipt/dual-path-diagnostics.json'
            calls=[];typed_calls=[];clock_calls=[]
            def invoke(args,log,seconds):
                # Native branch exports only from exact saved trace; never records again.
                self.assertEqual(args[:3],['/usr/bin/xcrun','xctrace','export'])
                self.assertEqual(Path(args[args.index('--input')+1]),trace)
                calls.append(args)
                if native_error:return dict(exit=None,reason='timeout')
                output=Path(args[args.index('--output')+1])
                self.assertEqual(output.parent,d/'native-interval-export')
                if '--toc' in args:output.write_bytes((d/'toc.xml').read_bytes())
                else:
                    selector=args[args.index('--xpath')+1]
                    self.assertIn(dp.SCHEMA,selector)
                    doc=ET.Element('trace-query-result');node=ET.SubElement(doc,'node',xpath=selector)
                    ET.SubElement(node,'schema',name=dp.SCHEMA)
                    for i in range(32):ET.SubElement(node,'row')
                    ET.ElementTree(doc).write(output)
                return dict(exit=0,elapsed=1)
            def marker(*a):
                typed_calls.append(True)
                if typed_error:raise ValueError(PRIVATE)
                return explanation(projections=projections)
            def clock(*args):
                clock_calls.append(True)
                self.assertEqual(args[-1],ROSTER)
                if clock_error:raise ValueError(PRIVATE)
                return clock_fixture(projections,mismatch)
            modules={'marker_explain':types.SimpleNamespace(explain=marker),
                     'native_intervals':native_module(prepare_error),
                     'interval_clock_check':types.SimpleNamespace(compare_intervals=clock)}
            def run(root,j):
                dual=dp.DualPaths(d,sibling,j,host.sha,invoke,summarize)
                args=dual.prepare('--package --instrument')
                self.assertEqual(len(args),0 if prepare_error else 4)
                j.mark('ROW_SCREEN')
                try:
                    raise Stop('ROW_LITERAL_GAP')
                finally:
                    dual.finish(trace,dict(exit=2 if record_error else 0),1,
                                None if missing_receipt else RECEIPT,idx)
            out,log=StringIO(),StringIO()
            with patch.dict(sys.modules,modules),patch.dict(host.os.environ,{'RUNNER_TEMP':str(t)}),\
                 patch.object(sys,'argv',['hosted_trace_check.py',str(t)]),patch.object(host,'run',side_effect=run),\
                 redirect_stdout(out),redirect_stderr(log):
                self.assertEqual(host.main(),2)
            strict=host.read(t/'compatibility-receipt/recorder-summary.json')
            result=host.read(sibling)
            self.assertEqual(strict['reason'],'ROW_LITERAL_GAP')
            self.assertNotIn('typed',strict)
            self.assertNotIn('dual-path',json.dumps(strict))
            self.assertEqual(json.loads(out.getvalue())['state'],'STOPPED')
            self.assertEqual(result['placement'],'UNRESOLVED')
            self.assertEqual(result['event_loss'],'UNKNOWN')
            self.assertNotIn(PRIVATE,json.dumps(result)+log.getvalue())
            self.assertNotIn(str(t),json.dumps(result)+log.getvalue())
            self.assertNotIn(CAP,json.dumps(result)+log.getvalue())
            if not (record_error or missing_receipt):
                self.assertEqual(typed_calls,[True])
            else:self.assertEqual(typed_calls,[])
            return result,len(calls),len(clock_calls)
    def test_exact_native_schema_outside_filter_and_independent_paths(self):
        both,n,c=self.trial()
        self.assertEqual((n,c),(1,1))
        self.assertEqual(both['typed']['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
        self.assertEqual(both['native']['state'],'UNBOUND_PROCESS')
        self.assertEqual(both['comparison']['state'],'ROSTER_MATCH_PROCESS_UNBOUND')
        self.assertEqual(both['comparison']['timing_equivalence'],'NOT_ESTABLISHED')
        self.assertEqual(both['interval_clock']['state'],'RAW_NUMERIC_MISMATCH')
        self.assertEqual(both['interval_clock']['unit_equivalence'],'NOT_ESTABLISHED')
        self.assertEqual(both['interval_clock']['mismatched_interval_pairs'],3)
        typed_fail,n,c=self.trial(typed_error=True)
        self.assertEqual((n,c),(1,0))
        self.assertEqual(typed_fail['typed']['state'],'INVALID')
        self.assertEqual(typed_fail['native']['state'],'UNBOUND_PROCESS')
        native_fail,n,c=self.trial(native_error=True)
        self.assertEqual((n,c),(1,0))
        self.assertEqual(native_fail['native']['state'],'TIMEOUT')
        self.assertEqual(native_fail['typed']['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
        clock_fail,n,c=self.trial(clock_error=True)
        self.assertEqual((n,c),(1,1))
        self.assertEqual(clock_fail['interval_clock']['state'],'INVALID')
        self.assertEqual(clock_fail['comparison']['state'],'ROSTER_MATCH_PROCESS_UNBOUND')
    def test_two_independent_projections_same_roster(self):
        for mismatch in (False,True):
            data,n,c=self.trial(projections=2,mismatch=mismatch)
            self.assertEqual((n,c),(1,1))
            self.assertEqual(data['typed']['state'],'EXACT_64_TYPED_SCALARS_AGREE_ONLY')
            self.assertEqual(data['typed']['roster_relation'],'MULTIPLE_EXACT_PROJECTIONS_SAME_ROSTER')
            self.assertEqual(data['typed']['exact_table_ordinals'],[1,2])
            self.assertEqual(data['typed']['projected_endpoint_rows'],128)
            self.assertEqual(data['typed']['endpoints'],64)
            self.assertEqual(data['native']['state'],'UNBOUND_PROCESS')
            self.assertEqual(data['comparison']['state'],'ROSTER_MATCH_PROCESS_UNBOUND')
            clock=data['interval_clock']
            self.assertEqual(clock['state'],'RAW_NUMERIC_MISMATCH' if mismatch else 'RAW_NUMERIC_EQUALITY')
            self.assertEqual(len(clock['comparisons_to_native']),2)
            self.assertEqual(len(clock['comparisons_between_projections']),1)
            self.assertNotIn('equal_interval_pairs',clock)
            self.assertEqual(clock['compared_calls'],32)

    def test_extra_own_rows_vs_duplicate_exact_projections(self):
        exact=explanation(projections=2)
        table=deepcopy(exact['tables'][0])
        table['ordinal']=3
        partial=table['reference_decode']
        partial.update(state='INCOMPLETE_OR_CONFLICT',direct_agree_rows=0,reference_assisted_agree_rows=0,
                       display_rows=1,unresolved_rows=1,typed_agreement={'rows':0})
        table['row_flags']['TOKEN']=1
        exact['tables'].append(table)
        data,roster=dp.typed_roster(exact)
        self.assertEqual((data['state'],roster),('CONFLICT',()))
        self.assertEqual(data['endpoints'],0)
        self.assertEqual(data['projected_endpoint_rows'],128)
        exact['tables'][-1]['reference_decode']={'state':'UNAVAILABLE'}
        data,roster=dp.typed_roster(exact)
        self.assertEqual((data['state'],roster),('INCOMPLETE',()))
        exact['tables'][-1]=deepcopy(exact['tables'][0]) # duplicated identity, not a projection
        with self.assertRaises(dp.LaneError):dp.typed_roster(exact)

    def test_clock_matrix_coverage_and_no_pooled_counts(self):
        result=clock_fixture(2)
        for modify in (
            lambda v:v['comparisons_between_projections'].clear(),
            lambda v:v.update(state='RAW_NUMERIC_EQUALITY'),
            lambda v:v.update(equal_interval_pairs=61),
            lambda v:v['comparisons_to_native'][1].update(ordinal=1),
            lambda v:v['projection_statuses'][1].update(state='NOT_COMPARABLE',reason='TIME_TAG_UNSUPPORTED'),
            lambda v:v['comparisons_between_projections'][0].update(state='RAW_NUMERIC_EQUALITY',
                         equal_start_values=32,equal_end_values=32,equal_interval_pairs=32,mismatched_interval_pairs=0)):
            bad=deepcopy(result);modify(bad)
            with self.assertRaises(dp.LaneError):dp.clock_projection(bad,[1,2])
        fixed=clock_fixture(2)
        fixed.update(state='NOT_COMPARABLE',compared_calls=0,all_projections_compared=False,
                     comparisons_to_native=[],comparisons_between_projections=[],reason='TIME_TAG_UNSUPPORTED',
                     projection_statuses=[dict(ordinal=1,state='RAW_VALUES_READ'),
                       dict(ordinal=2,state='NOT_COMPARABLE',reason='TIME_TAG_UNSUPPORTED')])
        self.assertEqual(dp.clock_projection(fixed,[1,2])['compared_calls'],0)
        self.assertEqual(dp.clock_projection(fixed,[1,2])['projection_statuses'][1]['reason'],'TIME_TAG_UNSUPPORTED')

    def test_missing_and_failed_no_retry(self):
        for opts,state,attempt in [(dict(prepare_error=True),'NOT_REQUESTED',0),
                                    (dict(missing_schema=True),'NOT_LISTED',0),
                                    (dict(record_error=True),'RECORD_FAILED',0),
                                    (dict(missing_receipt=True),'NO_VERIFIED_RECEIPT',0)]:
            data,n,c=self.trial(**opts)
            self.assertEqual((n,c),(attempt,0))
            self.assertEqual(data['native']['state'],state)
    def test_mismatch_and_malformed_typed_locators(self):
        exact=explanation()
        data,tokens=dp.typed_roster(exact)
        self.assertEqual(tokens,dp.EXPECTED)
        native=dict(state='DIAGNOSTIC_MATCHED')
        self.assertEqual(dp.compare(data,tokens,native,tokens[:-1])['state'],'MISMATCH')
        exact['tables'][0]['reference_decode']['typed_agreement']['row_indices_per_call'][1][0]=[1]
        with self.assertRaises(dp.LaneError):dp.typed_roster(exact)
    def test_unavailable_package_or_unsafe_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp).resolve()
            with self.assertRaises(dp.LaneError):dp.checked_package_args(d,['--package','/elsewhere','--instrument',dp.TITLE])
            expected=d/'native-interval-preflight'/'prediction.instrdst'
            expected.parent.mkdir();expected.symlink_to(d)
            with self.assertRaises(dp.LaneError):
                dp.checked_package_args(d,['--package',str(expected),'--instrument',dp.TITLE])

if __name__=='__main__':unittest.main()
