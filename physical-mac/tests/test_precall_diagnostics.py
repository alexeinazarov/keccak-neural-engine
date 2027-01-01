"""Actual hosted CLI and census code with synthetic tool outputs only."""
from contextlib import redirect_stdout,redirect_stderr
from copy import deepcopy
from io import StringIO
from pathlib import Path
from unittest.mock import patch
import json
import sys
import tempfile
import types
import unittest
import xml.etree.ElementTree as ET
from test_dual_paths import host,dp,fixture,explanation,RECEIPT,CAP,PRIVATE,summarize
from test_hosted_progress import record
from telemetry_diag import Stop


class Flushed(StringIO):
    def flush(self):
        self.flushed=self.getvalue()
        super().flush()


class PreCall(unittest.TestCase):
    def cli(self,root,log,run):
        with patch.dict(host.os.environ,{'RUNNER_TEMP':str(root)}),\
             patch.object(sys,'argv',['hosted_trace_check.py',str(root)]),\
             patch.object(host,'run',side_effect=run),redirect_stderr(log),redirect_stdout(StringIO()):
            self.assertEqual(host.main(),2)
        r=host.read(root/'compatibility-receipt/recorder-summary.json')
        self.assertEqual(r['reason'],'ROW_LITERAL_GAP')
        self.assertNotIn('before_calls',r)

    def test_toc_and_export_before_any_later_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve();(t/'compatibility-receipt').mkdir()
            d=t/'trace-calibration-private';d.mkdir()
            trace=d/'activity.trace';trace.mkdir()
            sibling=t/'compatibility-receipt/dual-path-diagnostics.json'
            log=Flushed()
            toc=ET.Element('trace-toc');data=ET.SubElement(ET.SubElement(toc,'run',number='1'),'data')
            narrow={'schema':'os-signpost','subsystem':'"org.keccak.study"','category':'Permutation',
                    'signpost-name':'Prediction','target-pid':str(RECEIPT['producer_pid']),'secret':PRIVATE}
            ET.SubElement(data,'table',narrow)
            ET.SubElement(data,'table',schema='unlisted-private-schema')
            ET.SubElement(data,'table',schema='os-signpost-interval',subsystem='ALL',category='"ALL"')
            ET.SubElement(data,'table',narrow)
            ET.SubElement(data,'table',schema='os-signpost',subsystem=PRIVATE,category='?parameter')
            ET.SubElement(data,'table',schema='os-signpost-intervals')
            ET.SubElement(data,'table',schema='ossignpostintervals')
            ET.SubElement(data,'table',schema='os-signpost-arg')
            ET.SubElement(data,'table',schema=dp.SCHEMA)
            raw=ET.tostring(toc)
            seen=[]
            def invoke(args,tool_log,seconds):
                p=Path(args[args.index('--output')+1])
                if '--toc' in args:p.write_bytes(raw)
                else:
                    snap=host.read(sibling)['before_calls']
                    self.assertEqual(snap['toc']['table_count'],9)
                    self.assertIn('Before TOC validation:',log.flushed)
                    for ordinal in seen:self.assertIn(ordinal,[x['ordinal'] for x in snap['exports']])
                    selector=args[args.index('--xpath')+1]
                    schema=selector.split('[@schema="')[1].split('"')[0]
                    node=ET.Element('node',xpath=selector);ET.SubElement(node,'schema',name=schema)
                    rows=69 if schema=='os-signpost-interval' else 0
                    for _ in range(rows):ET.SubElement(node,'row',secret=PRIVATE)
                    ET.ElementTree(node).write(p)
                    if schema=='os-signpost-interval':seen.append(3)
                return dict(exit=0,elapsed=0.1)
            def run(root,j):
                dual=dp.DualPaths(d,sibling,j,host.sha,invoke,summarize)
                with patch.object(record,'invoke',side_effect=invoke),\
                     patch.object(record.shutil,'disk_usage',return_value=types.SimpleNamespace(free=2**40)):
                    idx=record.census(d,trace,journal=j,profile='primary',audit=lambda e,v:
                        dual.census_boundary(e,v,RECEIPT['producer_pid']))
                snap=host.read(sibling)['before_calls']
                self.assertEqual(next(x for x in snap['exports'] if x['ordinal']==3)['rows'],69)
                self.assertIn('schema=os-signpost-interval export=rows parsed_rows=69',log.flushed)
                self.assertEqual(idx['tables'][0]['schema'],'os-signpost')
                self.assertEqual((d/'toc.xml').read_bytes(),raw)
                raise Stop('ROW_LITERAL_GAP')
            self.cli(t,log,run)
            doc=host.read(sibling)['before_calls']
            views={x['ordinal']:x for x in doc['toc']['views']}
            self.assertEqual(set(views),{1,3,4,5,6,7,8,9})
            self.assertEqual(views[1]['attribute_set'],views[4]['attribute_set'])
            self.assertNotEqual(views[1]['attribute_set'],views[5]['attribute_set'])
            self.assertEqual(views[1]['attributes'],dict(subsystem='MATCH_QUOTED',
                category='MATCH_UNQUOTED',signpost_name='MATCH_UNQUOTED',target_pid='MATCH_UNQUOTED'))
            self.assertEqual(views[3]['attributes']['subsystem'],'ALL_UNQUOTED')
            self.assertEqual(views[3]['attributes']['category'],'ALL_QUOTED')
            self.assertEqual(views[3]['role'],'BUILTIN_INTERVAL_SINGULAR')
            self.assertFalse(views[3]['typed_message_lane'])
            self.assertEqual(views[5]['attributes']['subsystem'],'UNKNOWN')
            self.assertEqual(views[5]['attributes']['category'],'UNKNOWN')
            self.assertEqual(views[5]['attributes']['target_pid'],'ABSENT')
            self.assertFalse(views[9]['typed_message_lane'])
            for secret in ('unlisted-private-schema',PRIVATE,'secret',str(t),CAP,'org.keccak.study'):
                self.assertNotIn(secret,json.dumps(doc)+log.getvalue())

    def test_explanation_snapshot_flushed_even_if_identity_and_roster_throw(self):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve();(t/'compatibility-receipt').mkdir()
            d=t/'trace-calibration-private';idx=fixture(d,native=False,projections=2)
            sibling=t/'compatibility-receipt/dual-path-diagnostics.json'
            log=Flushed()
            e=explanation(projections=2)
            for x in e['tables']:
                a=x['reference_decode']['typed_agreement']
                x['display_fmt']=dict(state='EXACT_64_DISPLAY_TEXT_ONLY',slot=deepcopy(a),isolated=deepcopy(a))
            saved=deepcopy(e);saved_idx=deepcopy(idx)
            saw=[]
            def marker(*a):
                self.assertIn('Before explain:',log.flushed)
                self.assertEqual(len(host.read(sibling)['before_calls']['explain_inputs']),2)
                return e
            def identity(folder,index,receipt,sha,explanation_arg):
                snap=host.read(sibling)['before_calls']['typed_roster']
                self.assertFalse(snap['call_attempted'])
                self.assertIn('Before typed_roster:',log.flushed)
                self.assertEqual([x['rows'] for x in snap['views']],[64,138])
                index.clear();receipt.clear();explanation_arg.clear()
                saw.append('identity')
                raise RuntimeError(PRIVATE)
            def roster(arg):
                self.assertEqual(arg,saved)
                self.assertEqual(idx,saved_idx)
                doc=host.read(sibling)
                snap=doc['before_calls']['typed_roster']
                self.assertTrue(snap['call_attempted'])
                self.assertEqual(doc['projection_identity']['state'],'UNAVAILABLE')
                self.assertEqual([v['typed_agreement']['sequence'] for v in snap['views']],['EXPECTED']*2)
                self.assertEqual([v['display_slot']['rows'] for v in snap['views']],[64,64])
                self.assertEqual([v['count_validation'] for v in snap['views']],['CONSISTENT']*2)
                self.assertIn('Invoking typed_roster',log.flushed)
                saw.append('roster')
                raise ValueError(PRIVATE)
            def run(root,j):
                dual=dp.DualPaths(d,sibling,j,host.sha,lambda *a:None,summarize)
                with patch.dict(sys.modules,{'marker_explain':types.SimpleNamespace(explain=marker),
                     'projection_identity':types.SimpleNamespace(inspect_identity=identity)}),\
                     patch.object(dp,'typed_roster',side_effect=roster):
                    dual.finish(d/'activity.trace',dict(exit=0),1,RECEIPT,idx)
                raise Stop('ROW_LITERAL_GAP')
            self.cli(t,log,run)
            data=host.read(sibling)
            self.assertEqual(saw,['identity','roster'])
            self.assertEqual(data['typed']['state'],'INVALID')
            self.assertEqual(data['native']['state'],'NOT_REQUESTED')
            self.assertTrue(data['before_calls']['typed_roster']['call_attempted'])
            self.assertNotIn('secret',json.dumps(data)+log.getvalue())
            self.assertNotIn(CAP,json.dumps(data)+log.getvalue())
            self.assertNotIn(str(t),json.dumps(data)+log.getvalue())

    def test_shape_limits_and_bad_values(self):
        self.assertEqual(dp.audit_explanation(PRIVATE)['argument_shape'],'OTHER')
        self.assertEqual(dp.audit_explanation(dict(tables=[{}]*513))['table_shape'],'SCOPE_LIMIT')
        e=explanation()
        arg=e['tables'][0]['reference_decode']['typed_agreement']
        arg['row_indices_per_call'][0][0]=[64]
        v=dp.audit_explanation(e)['views'][0]
        self.assertEqual(v['typed_agreement']['locator_order'],'INVALID')
        self.assertEqual(v['typed_agreement']['sequence'],'UNKNOWN')
        e['tables'][0]['reference_decode']['direct_agree_rows']=True
        self.assertIsNone(dp.audit_explanation(e)['views'][0]['direct_agree_rows'])
        self.assertIsNone(dp.audit_export(dict(schema='os-signpost',toc_ordinal=1,status='rows',rows=PRIVATE))['rows'])
        self.assertIsNone(dp.audit_export(dict(schema=PRIVATE,toc_ordinal=1,status='rows',rows=1)))
        root=ET.Element('trace-toc');d=ET.SubElement(ET.SubElement(root,'run'),'data')
        for _ in range(513):ET.SubElement(d,'table',schema='os-signpost')
        self.assertEqual(dp.audit_toc(root)['state'],'SCOPE_LIMIT')
        self.assertEqual(dp.audit_toc(root)['views'],[])
        # Console and audit callback failure cannot change the census or strict call.
        dp.audit_call(lambda *a: (_ for _ in ()).throw(RuntimeError(PRIVATE)),'x',{})

    def test_identity_projection_rejects_impossible_positive_counts(self):
        e=explanation(projections=2)
        match=dict(state='MATCHED',**dict.fromkeys(dp.IDENTITY_COUNTS,64))
        for key in ('pid_mismatch_rows','pid_unresolved_rows','signpost_id_mismatch_rows','signpost_id_unresolved_rows'):
            match[key]=0
        value=dict(state='MATCHED',basis='RAW_PROCESS_IDENTITY_DIAGNOSTIC_ONLY',projection_count=2,
                   projections=[dict(match,ordinal=i,private=PRIVATE) for i in (1,2)],private=PRIVATE)
        result=dp.identity_projection(value,e)
        self.assertEqual(result['state'],'MATCHED')
        self.assertNotIn('private',json.dumps(result))
        for key in ('observed_rows','both_pid_matches','complete_identity_rows','signpost_id_matches','direct_pid_matches'):
            bad=deepcopy(value);bad['projections'][0][key]=0
            with self.subTest(key=key),self.assertRaises(dp.LaneError):dp.identity_projection(bad,e)
        for key in ('pid_unresolved_rows','signpost_id_mismatch_rows'):
            bad=deepcopy(value);bad['projections'][0][key]=1
            with self.subTest(key=key),self.assertRaises(dp.LaneError):dp.identity_projection(bad,e)
        bad=deepcopy(value);bad['projections'].pop();bad['projection_count']=1
        with self.assertRaises(dp.LaneError):dp.identity_projection(bad,e)
