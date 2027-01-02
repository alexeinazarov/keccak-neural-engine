"""Non-private synthetic framing checks. No recordings or native jobs."""
import importlib.util
import json
from pathlib import Path
import tempfile
from io import StringIO
from unittest.mock import patch
from contextlib import redirect_stdout,redirect_stderr
import unittest
import sys
import types

import test_one_transport as original
import test_commissioning_v2 as single
from test_one_run import paired
import observer_census as oc
import stream_v2 as sv
import eligibility

r=original.r
BANNER=('Filtering the log data using '+sv.PRED+'\n').encode()


def frame(d,idx,size,*,footer=None,edit=lambda body:body):
    raw=d/'observer-private/observer-private.ndjson'
    body=raw.read_bytes()
    assert len(body.splitlines())==size
    if footer is None:footer=(json.dumps({'finished':1,'count':size})+'\n').encode()
    raw.write_bytes(BANNER+edit(body)+b'\n'+footer)
    idx['observer_files'][raw.name]=r.sha(raw)


class Framing(unittest.TestCase):
    def assert_private(self,doc):
        text=json.dumps(doc,sort_keys=True)
        for word in ('secret','private-host','a'*32,'b'*32,'d'*32,'v2 cap=','org.keccak.study'):
            self.assertNotIn(word,text)

    def test_paired_frame_retains_body_and_xml_without_promotion(self):
        for footer in (None,b'{"count":76,"dropped":0}\n',b'{"count":76}\n'):
            with tempfile.TemporaryDirectory() as td:
                d=Path(td)
                idx,rec=original.Transport().fixture(d)
                frame(d,idx,76,footer=footer)
                diag=oc.physical_screen(d,idx,rec,paired=True)
                self.assertEqual(diag['state'],'UNRESOLVED')
                self.assertEqual(diag['event_loss'],'UNKNOWN')
                self.assertEqual(diag['transport'],'NOT_QUALIFIED')
                self.assertEqual(diag['lines']['total'],79)
                self.assertEqual(diag['lines']['counts'],dict(FILTER_LIKE=1,BLANK=1,NO_MESSAGE=1))
                self.assertEqual(diag['lines']['locations'],[[1,'BEFORE','FILTER_LIKE'],[78,'AFTER','BLANK'],[79,'AFTER','NO_MESSAGE']])
                self.assertEqual(diag['frame']['interior'],'EXACT_76')
                self.assertEqual(diag['frame']['shape']['known_fields']['count'],'ROSTER_SIZE')
                self.assert_private(diag)
                with self.assertRaisesRegex(ValueError,'invalid observer JSON'):
                    r.screen_and_retain(d,idx,rec,True)
                self.assertEqual(r.read(d/'private-xml-screen.json')['literal_locations'],72)

    def test_valid_hosted_footer_is_not_a_physical_success(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)/'capture';d.mkdir()
            _,idx,*_=single.mock(d)
            p=d/'traced.json';receipt=r.read(p);receipt['producer_pid']=5
            p.write_text(json.dumps(receipt));idx['workload_receipt']=r.sha(p)
            frame(d,idx,68,footer=b'{"count":68,"dropped":0}\n')
            diag=oc.physical_screen(d,idx,receipt,paired=False)
            self.assertEqual(diag['frame']['shape'],oc.VALID_FRAME)
            self.assertEqual(diag['frame']['interior'],'EXACT_68')
            self.assertEqual(diag['state'],'UNRESOLVED')
            self.assertEqual(diag['event_loss'],'UNKNOWN')
            with self.assertRaisesRegex(ValueError,'invalid observer JSON'):
                eligibility.eligible(d.parent,idx,receipt,d)

    def test_paired_conflicts_remain_distinct(self):
        for fault in ('pid','duplicate','bad_footer','unbound'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as td:
                d=Path(td);idx,rec=original.Transport().fixture(d,alien=fault=='pid')
                edit=lambda body: body
                if fault=='duplicate':
                    edit=lambda body:b'\n'.join(body.splitlines()[:4]+[body.splitlines()[3]]+body.splitlines()[5:])+b'\n'
                frame(d,idx,76,edit=edit,footer=b'{"finished":1,"private-host":"secret"}\n' if fault=='bad_footer' else None)
                if fault=='unbound':idx['workload_receipt']='0'*64
                diag=oc.physical_screen(d,idx,rec,paired=True)
                if fault=='unbound':
                    self.assertEqual(diag['state'],'UNBOUND_RECEIPT')
                    self.assertNotIn('frame',diag)
                else:
                    self.assertEqual(diag['frame']['interior'],'EXACT_76' if fault=='bad_footer' else 'INVALID')
                    if fault=='pid':self.assertEqual(diag['groups']['cpu']['pid_mismatch'],4)
                    if fault=='duplicate':self.assertEqual(diag['groups']['gpu']['duplicates']+diag['groups']['cpu']['duplicates'],1)
                    if fault=='bad_footer':self.assertEqual(diag['frame']['shape']['other_keys'],1)
                self.assertEqual(diag['event_loss'],'UNKNOWN')
                self.assert_private(diag)

    def test_unpaired_modes_are_not_assumed_predict(self):
        for mode in ('cpu','gpu','predict'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as td:
                d=Path(td)/'capture';d.mkdir()
                _,idx,*_=single.mock(d)
                p=d/'traced.json';receipt=r.read(p)
                receipt.update(mode=mode,producer_pid=5)
                p.write_text(json.dumps(receipt))
                idx['workload_receipt']=r.sha(p)
                idx['mode']=mode
                obs=d/'observer-private'
                for phase in idx['observer']['phases']:phase['mode']=mode
                tokens=r.read(obs/'observer-tokens.json')
                for t in tokens:
                    if t['mode']=='cpu':t['mode']=mode
                (obs/'observer-tokens.json').write_text(json.dumps(tokens))
                raw=obs/'observer-private.ndjson'
                body=raw.read_bytes().replace(b'mode=cpu',('mode='+mode).encode())
                if mode=='predict':body=body.replace(b'KnownControl',b'Prediction')
                raw.write_bytes(body)
                idx['observer_files']=r.files(obs,obs)
                self.assertTrue(sv.verify_raw(d,idx,receipt['capture'],mode))
                frame(d,idx,68)
                # Same primary rejection in each formally eligible route.
                with self.assertRaisesRegex(ValueError,'invalid observer JSON'):
                    eligibility.eligible(d.parent,idx,receipt,d)
                doc=oc.physical_screen(d,idx,paired=False)
                self.assertEqual(doc['frame']['interior'],'EXACT_68')
                self.assertEqual(set(doc['groups']),{'pre','post',mode})
                self.assertEqual(doc['groups'][mode]['matched'],64)
                self.assertEqual(doc['event_loss'],'UNKNOWN')
                self.assertEqual(doc['state'],'UNRESOLVED')
                self.assert_private(doc)

    def test_one_run_controls_writes_both_private_screens(self):
        # Actual controls() and marker gate with inert stand-ins for native
        # build, process launch, and xctrace. Exercise the real check_pair().
        with tempfile.TemporaryDirectory() as td:
            base=Path(td);work=base/'work';work.mkdir()
            kit=base/'kit';(kit/'bin').mkdir(parents=True)
            (kit/'bin/probe').write_text('inert')
            (kit/'combined.tracetemplate').write_text('inert')
            build=dict(binary_sha256=r.sha(kit/'bin/probe'),control_template_sha256=r.sha(kit/'combined.tracetemplate'),
                       packages={'ANEControl':'package'})
            receipt,key,order,_,expected=paired()
            commission=types.ModuleType('commission')
            commission.checked_build=lambda:build
            commission.physical_preflight=lambda:{}
            commission.capability_receipt=lambda work:None
            def compile_fixture(argv,*args):
                cell=argv[-1];(cell/'vectors').mkdir()
                r.write_once(cell/'vectors/expected.json',expected)
            commission.invoke=compile_fixture
            report=types.ModuleType('report')
            report.binding=lambda cell:(dict(label='ANEControl',policy='CPU_ONLY',package_sha256='package',
                                             compiled_sha256='model'),key)
            device=types.ModuleType('device');device.tree=lambda path:('model',None)
            record=types.ModuleType('record')
            exported={}
            def capture(target,mode,launch,private,calls):
                d=calls.parent;private.rmdir()
                idx,old=original.Transport().fixture(d)
                obj=dict(receipt,producer_pid=old['producer_pid'],order_sha256=r.sha(d.parent/'order.json'))
                calls.write_text(json.dumps(obj))
                frame(d,idx,76)
                exported.update(status=idx['status'],toc_sha256=idx['toc_sha256'],tables=idx['tables'])
                (d/'activity.trace').mkdir()
                return dict(exit=0),idx['observer']
            def export(d,trace):
                self.assertEqual(r.read(d/'private-observer-screen.json')['frame']['interior'],'EXACT_76')
                return exported
            record.census=export
            modules={'commission':commission,'report':report,'record':record,'device':device}
            phase=['PREFLIGHT']
            with patch.dict(sys.modules,modules),patch.object(r,'ROOT',kit),patch.object(r,'challenge',return_value=order), \
                 patch.object(r.time,'sleep'),patch.object(sv,'run',side_effect=capture), \
                 redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:
                with self.assertRaisesRegex(ValueError,'invalid observer JSON'):
                    r.controls(work,build,traced=True,phase=phase,verbose=True)
            d=work/'diagnostic/recording'
            self.assertEqual(phase,['MARKER_CHECK'])
            self.assertEqual(r.read(d/'private-xml-screen.json')['distinct_rows'],72)
            self.assertIn('EXACT_76',err.getvalue())
            self.assertIn('event loss remains UNKNOWN',err.getvalue())
            self.assertNotIn('EXACT_76',out.getvalue())
            self.assertNotIn('a'*32,err.getvalue())

    def test_formal_recorder_retains_private_diagnostic_and_xml(self):
        fake=types.ModuleType('device')
        fake.sha=r.sha;fake.read=r.read;fake.dump=lambda p,data:p.write_text(json.dumps(data))
        fake.tree=lambda p:None
        with patch.dict(sys.modules,{'device':fake}):
            spec=importlib.util.spec_from_file_location('physical_record_frame_fixture',r.ROOT/'runtime/mac/record.py')
            record=importlib.util.module_from_spec(spec);spec.loader.exec_module(record)
        for combined in (True,False):
            with self.subTest(combined=combined),tempfile.TemporaryDirectory() as td:
                run=Path(td)
                (run/'binding.json').write_text('{}');(run/'probe').write_text('inert')
                key='CPUCombined' if combined else 'TimeProfiler'
                d=run/key
                def instantiate(target,mode,capture,private,calls):
                    # Only the native capture is simulated. Keep actual
                    # observer replay, diagnostic and recorder failure flow.
                    private.rmdir()
                    args=single.mock(d)
                    original_idx=args[1]
                    rec=r.read(calls);rec['producer_pid']=5
                    calls.write_text(json.dumps(rec))
                    frame(d,original_idx,68)
                    # Preserve mode/binding/protocol metadata expected by the
                    # recorder's current sequential route.
                    (d/'activity.trace').mkdir()
                    return dict(exit=0),original_idx['observer']
                def census(*args):
                    idx=r.read(d/'index.json')
                    # The historic recorder index has no protocol value in
                    # its initial dict. In production census supplies it.
                    retained=single.w.ET.parse(d/'toc.xml').getroot()
                    tables=[]
                    for i,(runid,name,n) in enumerate(single.w.identities(retained)):
                        rows=len(list(single.w.ET.parse(d/f'table-{i}.xml').iter('row')))
                        tables.append(dict(schema=name,status='rows',rows=rows))
                    return dict(protocol=single.w.VERSION,binding=r.read(d/'traced.json')['binding'],
                                tables=tables, families=single.w.family_table(tables),status='enumerated')
                opts={'ANE_REVIEW_OBSERVER':'1'} if not combined else {}
                with patch.object(sys,'platform','darwin'),patch.dict(record.os.environ,opts,clear=True), \
                     patch.object(eligibility,'permit'),patch.object(sv,'run',side_effect=instantiate), \
                     patch.object(record,'census',side_effect=census),redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()):
                    result=record.record(run,'cpu','unused',key)
                doc=r.read(d/'private-observer-screen.json')
                self.assertEqual(doc['frame']['interior'],'EXACT_68')
                self.assertEqual(doc['event_loss'],'UNKNOWN')
                self.assertNotIn('frame',result)
                self.assertTrue((d/'table-0.xml').is_file())
                self.assertEqual(result['valid_record'],not combined)
                if combined:self.assertEqual(result['eligibility'],'blocked')
                else:self.assertEqual(result['export_status'],'SELECTED_COMPLETE')
                self.assertNotIn('EXACT_68',out.getvalue())
