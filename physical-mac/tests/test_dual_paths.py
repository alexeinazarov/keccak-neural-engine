"""One saved synthetic trace; no recorder, compiler, model, or Apple tool executed."""
from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch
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

def fixture(d,*,native=True):
    d.mkdir();(d/'activity.trace').mkdir()
    schema='os-signpost'
    toc=ET.Element('trace-toc');data=ET.SubElement(ET.SubElement(toc,'run',number='1'),'data')
    ET.SubElement(data,'table',schema=schema)
    if native:ET.SubElement(data,'table',schema=dp.SCHEMA)
    ET.ElementTree(toc).write(d/'toc.xml')
    ids=dp.identities(toc)
    xpath='/trace-toc/run[@number="1"]/data/table[@schema="os-signpost"]'
    node=ET.Element('node',xpath=xpath);ET.SubElement(node,'schema',name=schema)
    for i in range(64):ET.SubElement(node,'row')
    ET.ElementTree(node).write(d/'table-0.xml')
    table=dict(run='1',schema=schema,instance=1,matching_tables=1,**ids['1',schema,1],
               xpath=xpath,file='table-0.xml',status='rows',rows=64,
               sha256=host.sha(d/'table-0.xml'),export={'exit':0})
    tables=[table]
    if native:tables.append(dict(run='1',schema=dp.SCHEMA,instance=1,matching_tables=1,
                                  status='outside_filter',**ids['1',dp.SCHEMA,1]))
    return dict(status='enumerated',toc_sha256=host.sha(d/'toc.xml'),tables=tables)

def explanation(*args):
    agree=dict(rows=64,sequence='EXPECTED',per_call=[[1,1] for _ in range(32)],
               row_indices_per_call=[[[2*i+1],[2*i+2]] for i in range(32)],row_indices_omitted=0)
    return dict(state='STRUCTURAL_ONLY',tables=[dict(rows=64,row_flags=dict(TOKEN=64),**{
        'reference_decode':dict(state='EXACT_64_TYPED_SCALARS_AGREE_ONLY',typed_agreement=agree,
            direct_agree_rows=32,reference_assisted_agree_rows=32,contradictory_rows=0,
            unresolved_rows=0,possible_own_indirect_rows=0,display_rows=64,noncanonical_id_occurrences=0,
            shadowed_id_occurrences=0), 'private':PRIVATE})])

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
              missing_receipt=False,clock_error=False):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve();(t/'compatibility-receipt').mkdir()
            d=t/'trace-calibration-private';idx=fixture(d,native=not missing_schema);trace=d/'activity.trace'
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
                return explanation()
            def clock(*args):
                clock_calls.append(True)
                self.assertEqual(args[-1],ROSTER)
                if clock_error:raise ValueError(PRIVATE)
                return dict(state='RAW_NUMERIC_MISMATCH',basis='RAW_NUMERIC_SAME_TRACE_PROJECTIONS_ONLY',
                    unit_equivalence='NOT_ESTABLISHED',epoch_equivalence='NOT_ESTABLISHED',
                    native_provenance='CALLER_BOUND_ROSTER',placement='UNRESOLVED',request_device_link='UNVERIFIED',
                    event_loss='UNKNOWN',compared_calls=32,equal_start_values=30,equal_end_values=31,
                    equal_interval_pairs=29,mismatched_interval_pairs=3,single_run_checked=True,private=PRIVATE)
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
