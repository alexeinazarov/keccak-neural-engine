"""Portable controls for the non-authoritative sidecars, no Apple tooling."""
import io
import json
import sys
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from contextlib import redirect_stdout,redirect_stderr
from xml.etree import ElementTree as ET

from test_native_interval_join import fixture,inspect,layout49
from test_hosted_assessment import SOURCE,cohort,host,ha
from test_projection_identity import RECEIPT,sha,PID,TOKEN,SID
from test_builtin_interval_check import column,prepare
import builtin_interval_check as bi
import dual_paths


def edit(x,case):
    layout49(x)
    c=x.find('./node/schema')[8]
    c.find('mnemonic').text='end-process'
    rows=x.findall('./node/row')
    # Replace unrelated definitions with an independent, previous raw PROCESS.
    for r in rows:r[8].clear();r[8].set('ref','50')
    p=rows[5][8]
    if case=='wrong_type':c.find('engineering-type').text='string'
    elif case=='absent_type':c.remove(c.find('engineering-type'))
    elif case=='opaque_ref':p.set('ref','99999')
    elif case=='wrong_role':p.set('ref','61')
    elif case=='invalid_ref':p.set('ref','SECRET')
    elif case=='foreign_ref':
        # Work call 5 refers to an earlier wrong-process definition.
        a=rows[-1][8];a.clear();a.set('id','60')
        ET.SubElement(a,'pid').text='1'
        b=rows[2][8];b.clear();b.set('id','63')
        ET.SubElement(b,'pid').text='1'
        p.set('ref','63')
    else:
        p.clear()
        if case=='wrong_tag':p.tag='PRIVATE'
        elif case=='attribute':p.set('PRIVATE','SECRET')
        elif case=='missing':ET.SubElement(p,'PRIVATE')
        elif case=='multiple':
            ET.SubElement(p,'pid').text=str(PID)
            ET.SubElement(p,'pid').text=str(PID)
        elif case=='nested':ET.SubElement(ET.SubElement(p,'pid'),'PRIVATE')
        else:
            pid=ET.SubElement(p,'pid')
            if case=='fmt':pid.set('fmt','SECRET')
            if case=='foreign':pid.text='1'
            if case=='invalid_pid':pid.text='SECRET'
            if case=='pid_unknown':pid.set('ref','99998')


class Details(TestCase):
    def examine(self,case):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);idx,dual,stamp=fixture(d,builtin_change=lambda x:edit(x,case),point_change=None)
            point=[];native=[]
            base=bi.inspect_builtin_intervals(d,idx,RECEIPT,sha,dual.native_proof)
            result=bi.inspect_builtin_intervals(d,idx,RECEIPT,sha,dual.native_proof,endpoint_details=point)
            self.assertEqual(base,result)
            self.assertEqual(inspect(d,idx,dual,stamp),inspect(d,idx,dual,stamp,endpoint_details=native))
            q,=native; p=point[0]
            self.assertEqual(q['failures'],p['failures'])
            self.assertEqual(q['basis'],'NATIVE_INTERVAL')
            self.assertEqual(p['basis'],'POINT_INTERVAL')
            text=json.dumps(point+native)
            for raw in ('SECRET','PRIVATE',TOKEN,str(PID),str(SID)):
                self.assertNotIn(raw,text)
            self.assertEqual(len(q['failures']),sum(q['failures'][i]['call_index']<32 for i in range(len(q['failures']))))
            return q

    def test_fault_reasons(self):
        for case,reason in (
            ('foreign','RAW_VALUE'),('foreign_ref','REFERENCE_VALUE'),('fmt','PID_DISPLAY_ONLY'),
            ('wrong_type','PROCESS_TYPE_NOT_DECLARED'),('absent_type','PROCESS_TYPE_NOT_DECLARED'),
            ('opaque_ref','REFERENCE_NOT_PREVIOUSLY_BOUND'),('wrong_role','REFERENCE_NOT_ADMISSIBLE'),
            ('invalid_ref','INVALID_REFERENCE_ID'),('wrong_tag','WRONG_TAG'),('attribute','UNSUPPORTED_ATTRIBUTES'),
            ('missing','PID_CHILD_MISSING'),('multiple','PID_CHILD_MULTIPLE'),('nested','PID_NOT_SCALAR'),
            ('invalid_pid','PID_RAW_INVALID'),('pid_unknown','REFERENCE_NOT_PREVIOUSLY_BOUND')):
            with self.subTest(case=case):
                q=self.examine(case)
                faults=q['failures']
                if case in ('wrong_type','absent_type'):self.assertEqual(len(faults),32)
                elif case=='foreign_ref':self.assertEqual(len(faults),2)
                else:self.assertEqual(len(faults),1)
                f,=[r for r in faults if r['call_index']==5]
                self.assertEqual((f['row_ordinal'],f['column'],f['role'],f['reason']),(6,9,'END_PROCESS',reason))
                self.assertEqual(f['status'],'CONFLICTING' if case.startswith('foreign') else 'UNRESOLVED')
                if case=='foreign_ref':
                    self.assertEqual((f['process_definition_row'],f['process_definition_column']),(3,9))

    def test_native_audit_fallback_without_point(self):
        def bad(x):
            column(x.find('./node/schema'),'end-process','process')
            for i,r in enumerate(x.findall('./node/row')):
                ET.SubElement(ET.SubElement(r,'process'),'pid').text='1' if i==3 else str(PID)
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);idx,dual,stamp=fixture(d,native_change=bad)
            detail=[]
            view=bi.inspect_builtin_intervals(d,idx,RECEIPT,sha,dual.native_audit_proof or dual.native_proof,
                                              endpoint_details=detail)
            self.assertEqual(view['point_state'],'UNRESOLVED')
            q=detail[-1]
            self.assertEqual(q['basis'],'OWN_CAPTURE_CALL')
            f,=q['failures'];self.assertEqual(f['call_index'],3)
            self.assertEqual(f['status'],'CONFLICTING')
            self.assertEqual(view['native']['unique_time_calls'],0) # no new gate evidence

    def test_hosted_entry_sidecar_is_separate_and_optional(self):
        for fail in (False,True):
            with self.subTest(sidecar_write_fails=fail),tempfile.TemporaryDirectory() as td:
                t=Path(td).resolve();artifact=t/'compatibility-receipt';artifact.mkdir()
                d=t/'trace-calibration-private';d.mkdir()
                idx,dual,stamp=fixture(d,builtin_change=lambda x:edit(x,'foreign_ref'),point_change=None)
                dual.path=artifact/'dual-path-diagnostics.json'
                strict,b,inner,panel=cohort()
                host.write_once(artifact/'one-hosted-cpu.json',panel)
                def record(root,j):
                    j.inner_context=(dual,d,idx,RECEIPT)
                    j.data.update(strict)
                    j.marker_dual=b
                    j.marker_binding='RECHECKED'
                    j.assessment_panel=hosted_panel
                    host.write_once(dual.path,b)
                    raise host.Stop(strict['reason'])
                hosted_panel=ha.remember_panel(artifact,SOURCE)
                original=host.write_once
                def writer(path,data):
                    if fail and path.name=='endpoint-process-details.json':raise OSError('PRIVATE')
                    return original(path,data)
                with patch.dict(host.os.environ,{'RUNNER_TEMP':str(t)}),patch.object(sys,'argv',['hosted_trace_check.py',str(t)]), \
                     patch.object(host,'run',side_effect=record),patch.object(host,'inner_point_diagnostics',return_value=inner), \
                     patch.object(host,'write_once',side_effect=writer),redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()):
                    self.assertEqual(host.main(),2)
                result=artifact/'endpoint-process-details.json'
                self.assertEqual(result.is_file(),not fail)
                if not fail:
                    data=json.loads(result.read_text())
                    self.assertEqual(data['tables'][0]['failures'][1]['call_index'],5)
                    self.assertEqual(data['reader_state'],'DESCRIPTIVE_ONLY')
                self.assertFalse((d/result.name).exists())
                summary=json.loads((artifact/'builtin-interval-diagnostics.json').read_text())
                self.assertEqual(summary['builtin'][0]['endpoint_process_calls']['END_PROCESS']['conflicting'],2)
                self.assertNotIn('failures',summary['builtin'][0])

    def test_native_join_actual_finish_writes_public_sidecar(self):
        with tempfile.TemporaryDirectory() as td:
            t=Path(td);d=t/'private';d.mkdir()
            public=t/'compatibility-receipt';public.mkdir()
            # Defer finish so the actual receipt/index stamps already exist
            # as they do in the hosted entry point.
            with patch.object(dual_paths.DualPaths,'finish') as saved:
                idx,dual=prepare(d,builtin_change=lambda x:edit(x,'foreign_ref'))
            dual.path=public/'dual-path-diagnostics.json'
            host.write_once(d/'index.json',idx);host.write_once(d/'traced.json',RECEIPT)
            dual.receipt_stamp=sha(d/'traced.json')
            dual.finish(*saved.call_args.args,**saved.call_args.kwargs)
            name='endpoint-process-native-join-details.json'
            data=json.loads((public/name).read_text())
            self.assertFalse((d/name).exists())
            view,=data['tables']
            self.assertEqual(view['basis'],'NATIVE_INTERVAL')
            self.assertEqual([f['call_index'] for f in view['failures']],[2,5])
            self.assertEqual(dual.data['native_to_builtin']['builtin'][0]['endpoint_process_calls']['END_PROCESS']['conflicting'],2)
            self.assertNotIn('failures',dual.data['native_to_builtin']['builtin'][0])
