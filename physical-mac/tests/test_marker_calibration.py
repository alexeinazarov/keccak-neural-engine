"""Portable marker gate, genuine local raw replay with synthetic inputs only."""
from copy import deepcopy
from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
from pathlib import Path
import json
import subprocess
import xml.etree.ElementTree as ET
import sys
import tempfile
import unittest
from unittest.mock import patch
from test_dual_paths import dp,host,explanation,clock_fixture,fixture as xml_fixture
from test_hosted_completion_frame import fixture as observer_fixture
import marker_calibration as mc

ROOT=Path(__file__).resolve().parents[1]
STAGES='VERIFY_OUTPUTS CLOCK_ANCHORS RECEIPT OBSERVER_REPLAY TOC_INSTANCES TABLE_COVERAGE PRIMARY_BIND SELECTOR_ECHO ROW_SCREEN LOCATOR_WRITE XML_BIND ROW_SCREEN'.split()


def inputs(strict_observer=False):
    e=explanation(projections=2);e['scope']='PER_TABLE_NOT_EVENT_OR_DEVICE'
    tables=[]
    for n,f,rows in ((1,'os',64),(2,'os',138),(3,'coreml',0)):
        a=dict(code='OK',echo='POSITIONAL',declaration='MATCH',rows=rows,nodes=1,outside=0,
               nested=0,wrapped=0,tail=0,conflicts=0,flat=0)
        if f=='os':a['field_hits']=0
        tables.append(dict(ordinal=n,run=1,family=f,status='rows' if rows else 'empty',rows=rows,tool_state='ok',audit=a))
    strict=dict(schema='hosted-recorder/4',scope='HOSTED_W8_CPU',record_attempts=1,record_result='ok',
        exact_cpu_calls=32,receipt_present=True,trace_present=True,placement='UNRESOLVED',transport='UNRESOLVED',
        event_loss='UNKNOWN',request_device_link='UNVERIFIED',state='STOPPED',phase='ROW_SCREEN',
        reason='ROW_LITERAL_GAP',toc_result='ok',profile='primary',coverage='SELECTED_ONLY',omissions={},
        primary_complete=True,primary_selector_echo=True,marker_table_present=True,coreml_table_present=True,
        stages=[[s,i] for i,s in enumerate(STAGES)],instances=3,tables=tables,excluded=0,
        row_counts=dict(os=202,os_args=0,coreml=0),core_export_rows=0,marker_explanation=e,
        marker_distinct=0,marker_duplicates=0,marker_tables_with_literals=0,unexpected_markers=128,ambiguous_fields=128,
        pre_ping=True,post_ping=True,pre_ping_result='observed',post_ping_result='observed',live_match=True,live_alive=True)
    if strict_observer:
        strict.update(stream='MATCHED',raw_gate='VERIFIED',stream_endpoints=64,
                      process_matches_observer=True,observer_screen=deepcopy(mc.STRICT_FRAMED_BODY))
    else:
        strict.update(stream='REPLAY_ERROR',raw_gate='ENVELOPE',
            frame_replay=dict(state='EXACT_68_CHECKS_PASSED',gate='CHECKED',event_loss='UNKNOWN'),
            observer_screen=deepcopy(mc.EXPECTED_OBSERVER))
    typed,_=dp.typed_roster(e);typed.update(message_tables=2,argument_tables_not_joined=0)
    identity=dict(state='MATCHED',**dict.fromkeys(dp.IDENTITY_COUNTS,64))
    for k in ('pid_mismatch_rows','pid_unresolved_rows','signpost_id_mismatch_rows','signpost_id_unresolved_rows'):
        identity[k]=0
    metadata=dict(state='MATCHED',expected_rows=64,observed_rows=64,**dict.fromkeys(mc.META_FIELDS,64),
                  **dict.fromkeys(mc.META_FAILURES,0),event_type_spellings=dict(BEGIN=32,END=32),scope_spellings=dict(PROCESS=64))
    dual=dict(schema='hosted-dual-path/1',scope='SAME_HOSTED_CPU_CONTROL_CAPTURE',recording='ONE_SAVED_TRACE',
        record_attempts=1,placement='UNRESOLVED',event_loss='UNKNOWN',request_device_link='UNVERIFIED',typed=typed,
        projection_identity=dict(state='MATCHED',basis='RAW_PROCESS_IDENTITY_DIAGNOSTIC_ONLY',projection_count=2,
                                 projections=[dict(identity,ordinal=i) for i in (1,2)]),
        projection_metadata=dict(state='MATCHED',basis='RAW_SIGNPOST_METADATA_DIAGNOSTIC_ONLY',projection_count=2,
                                 projections=[dict(metadata,ordinal=i) for i in (1,2)]),
        native=dict(state='UNBOUND_PROCESS',prepare='BUILT',rows=32,matched=32,pid_bound=0),
        comparison=dict(state='ROSTER_MATCH_PROCESS_UNBOUND',basis='ENDPOINT_ROSTER_ONLY',timing_equivalence='NOT_ESTABLISHED'),
        interval_clock=clock_fixture(projections=2,mismatch=False))
    return strict,dual


class MarkerCalibration(unittest.TestCase):
    def test_positive_marker_only_and_replay_never_live(self):
        for strict_observer in (False,True):
            a,b=inputs(strict_observer)
            r=mc.evaluate(a,b,live_binding='RECHECKED')
            self.assertEqual(r['state'],'MATCHED_STRUCTURED_MARKERS_ONLY')
            self.assertEqual(r['first_unfulfilled_marker_requirement'],'NONE')
            self.assertEqual(r['first_unfulfilled_strict_requirement'],'COREML_ROWS_NOT_OBSERVED')
            self.assertEqual(r['event_loss'],'UNKNOWN')
            self.assertEqual(r['native_process_binding'],'UNBOUND')
            self.assertEqual(mc.evaluate(a,b)['state'],'REPLAY_CONSISTENT_STRUCTURED_MARKERS')
            self.assertEqual(mc.evaluate(a,b,live_binding='RECHECK_FAILED')['first_unfulfilled_marker_requirement'],'PRIVATE_RECHECK')
            self.assertEqual(mc.evaluate(a,b,live_binding=True)['state'],'UNRESOLVED')

    def test_refusals(self):
        cases=[
            ('HOSTED_CPU_RECEIPT',lambda a,b:a.update(exact_cpu_calls=True)),
            ('TRACE_STRUCTURE',lambda a,b:a.update(reason='CONFLICT')),
            ('TRACE_STRUCTURE',lambda a,b:a['stages'].pop(-2)),
            ('OBSERVER_COMPLETION_BODY',lambda a,b:a['observer_screen']['frame']['shape'].update(
                known_fields=dict(finished='ONE',events='ROSTER_SIZE'))),
            ('OBSERVER_COMPLETION_BODY',lambda a,b:a['observer_screen']['groups']['predict'].update(pid_mismatch=1)),
            ('TYPED_MESSAGE_ROSTER',lambda a,b:a.update(ambiguous_fields=129)),
            ('TYPED_MESSAGE_ROSTER',lambda a,b:a.update(marker_distinct=1)),
            ('TYPED_MESSAGE_ROSTER',lambda a,b:b['typed'].update(projected_endpoint_rows=64)),
            ('PROJECTION_IDENTITY',lambda a,b:b['projection_identity']['projections'][0].update(signpost_id_matches=63)),
            ('NATIVE_INTERVAL_ROSTER',lambda a,b:b['native'].update(pid_bound=32)),
            ('RAW_INTERVAL_EQUALITY',lambda a,b:b.update(interval_clock=clock_fixture(2,True))),
            ('RAW_INTERVAL_EQUALITY',lambda a,b:b['interval_clock']['comparisons_between_projections'].clear()),
            ('ROW_METADATA',lambda a,b:b.pop('projection_metadata')),
            ('ROW_METADATA',lambda a,b:b['projection_metadata']['projections'][0].update(event_type_matches=63)),
            ('ROW_METADATA',lambda a,b:b['projection_metadata']['projections'][0].update(event_type_spellings=dict(BEGIN=64))),
            ('ROW_METADATA',lambda a,b:b['projection_metadata']['projections'].pop()),
            ('ROW_METADATA',lambda a,b:b['projection_metadata']['projections'][0].update(metadata_display_conflict_rows=1)),
        ]
        for requirement,mutate in cases:
            a,b=inputs();mutate(a,b)
            with self.subTest(requirement=requirement):
                r=mc.evaluate(a,b,live_binding='RECHECKED')
                self.assertEqual(r['state'],'UNRESOLVED')
                self.assertEqual(r['first_unfulfilled_marker_requirement'],requirement)
                self.assertEqual(r['placement'],'UNRESOLVED')
        a,b=inputs();b.pop('projection_metadata')
        old=mc.evaluate(a,b)
        self.assertEqual(old['row_metadata'],'NOT_CAPTURED')
        self.assertEqual(old['prior_marker_evidence'],'CONSISTENT_STRUCTURED_MARKERS')

    def raw_replay(self,root,strict,strict_observer=False,fault=None):
        d=root/'trace-calibration-private'
        idx=xml_fixture(d,native=False,projections=2)
        # Include the reported empty Core ML table, argument view and an
        # optional sample export, not just point messages.
        tree=ET.parse(d/'toc.xml')
        schemas=['coreml-os-signpost']
        if fault in ('table-3.xml','table-4.xml','extra','bad-ordinal','bad-exit'):
            schemas.extend(('os-signpost-arg','time-profile'))
        for i,schema in enumerate(schemas,2):
            ET.SubElement(tree.find('run/data'),'table',schema=schema)
            xpath=f'/trace-toc/run[@number="1"]/data/table[@schema="{schema}"]'
            node=ET.Element('node',xpath=xpath);ET.SubElement(node,'schema',name=schema)
            rows=0 if i==2 else 1
            if rows:ET.SubElement(node,'row')
            p=d/f'table-{i}.xml';ET.ElementTree(node).write(p)
            t=dict(run='1',schema=schema,instance=1,matching_tables=1,**dp.identities(tree.getroot())['1',schema,1],
                   xpath=xpath,file=p.name,status='rows' if rows else 'empty',rows=rows,
                   sha256=host.sha(p),export={'exit':0})
            idx['tables'].append(t)
            if i>=3:
                strict['tables'].append(dict(ordinal=i+1,run=1,family=host.family(schema),rows=1,status='rows'))
                strict['instances']+=1
        tree.write(d/'toc.xml');idx['toc_sha256']=host.sha(d/'toc.xml')
        if fault=='bad-exit':idx['tables'][-1]['export']['exit']=False
        if fault=='bad-ordinal':strict['tables'][-1]['ordinal']=3
        obs,receipt=observer_fixture(d,b'{"count":68,"dropped":0}\n' if strict_observer else b'{"finished":1,"count":68}\n')
        idx.update(obs)
        calls=d/'traced.json';host.write_once(calls,receipt);stamp=host.sha(calls)
        host.write_once(d/'index.json',idx);index_stamp=host.sha(d/'index.json')
        native=d/'native-interval-export';native.mkdir()
        (native/'toc.xml').write_bytes((d/'toc.xml').read_bytes())
        (native/'table-0.xml').write_text('<node/>')
        proof=dict(toc_sha256=host.sha(native/'toc.xml'),xml_sha256=host.sha(native/'table-0.xml'))
        if fault and fault not in ('extra','bad-exit','bad-ordinal'):
            p=d/fault;p.write_bytes(p.read_bytes()+b' ')
        return host.recheck_marker_inputs(d,d/'activity.trace',calls,stamp,receipt,idx,strict,proof,index_stamp=index_stamp)

    def test_private_recheck_changes_refuse(self):
        for strict_observer in (False,True):
            for fault in (None,'traced.json','index.json','table-0.xml','toc.xml',
                          'native-interval-export/toc.xml','native-interval-export/table-0.xml','observer-private/observer-private.ndjson'):
                with self.subTest(fault=fault,strict_observer=strict_observer),tempfile.TemporaryDirectory() as tmp:
                    a,_=inputs(strict_observer)
                    self.assertEqual(self.raw_replay(Path(tmp),a,strict_observer,fault),
                                     'RECHECKED' if fault is None else 'RECHECK_FAILED')

    def test_private_recheck_all_selected_exports(self):
        for fault in ('extra','bad-exit','bad-ordinal','table-2.xml','table-3.xml','table-4.xml'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as tmp:
                a,_=inputs()
                self.assertEqual(self.raw_replay(Path(tmp),a,fault=fault),
                                 'RECHECKED' if fault=='extra' else 'RECHECK_FAILED')

    def test_existing_entry_keeps_strict_exit_and_separate_check_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve();folder=t/'compatibility-receipt';folder.mkdir()
            a,b=inputs()
            def run(root,j):
                j.data.update(a);j.marker_dual=b
                j.marker_binding=self.raw_replay(root,a)
                self.assertEqual(j.marker_binding,'RECHECKED')
                host.write_once(folder/'dual-path-diagnostics.json',b)
                j.inner_context=() # separate audit will deliberately fail
                raise host.Stop('ROW_LITERAL_GAP')
            out=StringIO();err=StringIO()
            inner_called=[]
            def inner_failure(context):
                self.assertEqual(host.read(folder/'marker-calibration.json')['state'],'MATCHED_STRUCTURED_MARKERS_ONLY')
                inner_called.append(True)
                raise ValueError('PRIVATE /path')
            with patch.dict(host.os.environ,{'RUNNER_TEMP':str(t)}),patch.object(sys,'argv',['hosted_trace_check.py',str(t)]),\
                 patch.object(host,'run',side_effect=run),patch.object(host,'inner_point_diagnostics',side_effect=inner_failure),\
                 redirect_stdout(out),redirect_stderr(err):
                self.assertEqual(host.main(),2)
            self.assertEqual(json.loads(out.getvalue()),dict(phase='ROW_SCREEN',state='STOPPED',transport='UNRESOLVED'))
            self.assertIn('marker_calibration=MATCHED_STRUCTURED_MARKERS_ONLY',err.getvalue())
            self.assertEqual(inner_called,[True]);self.assertNotIn('PRIVATE',err.getvalue())
            self.assertNotIn('marker_calibration',host.read(folder/'recorder-summary.json'))
            self.assertEqual(mc.check_receipt(folder)['state'],'MATCHED_STRUCTURED_MARKERS_ONLY')
            check=[sys.executable,'-IB',str(ROOT/'marker_calibration.py'),'--check',str(folder)]
            result=subprocess.run(check,text=True,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads(result.stdout)['check_scope'],'RETAINED_MARKER_DECISION_CONSISTENCY_ONLY')
            notice=subprocess.run([sys.executable,'-IB',str(ROOT/'recorder_notice.py'),
                                   str(folder/'recorder-summary.json')],text=True,capture_output=True)
            self.assertEqual(notice.returncode,0,notice.stderr)
            self.assertIn('marker_calibration=MATCHED_STRUCTURED_MARKERS_ONLY',notice.stdout)
            self.assertIn('reason=ROW_LITERAL_GAP',notice.stdout)
            # Even whitespace mutation breaks exact aggregate binding.
            p=folder/'dual-path-diagnostics.json';p.write_bytes(p.read_bytes()+b' ')
            self.assertEqual(subprocess.run(check,text=True,capture_output=True).returncode,2)
            notice=subprocess.run([sys.executable,'-IB',str(ROOT/'recorder_notice.py'),
                                   str(folder/'recorder-summary.json')],text=True,capture_output=True)
            self.assertNotIn('marker_calibration=MATCHED_STRUCTURED_MARKERS_ONLY',notice.stdout)
