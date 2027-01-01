"""Portable CLI/help and telemetry replay. No native calls or extra capture."""
from contextlib import ExitStack, redirect_stdout, redirect_stderr
from copy import deepcopy
from io import StringIO
from pathlib import Path
from unittest.mock import patch
import json
import os
import subprocess as sp
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import one_run as r

def sample(p,t,l,h):
    return dict(status='SAMPLED',process_ns=p,thread_ns=t,
                elapsed_lower_ns=l,elapsed_upper_ns=h)

def rows():
    return [
        dict(start_ns=100,end_ns=200,predict_ns=100,label='secret',
             prediction_cpu=sample(150,80,110,120),read_ns=5,
             after_call_ns=5,compare_ns=5,digest_ns=5),
        dict(start_ns=300,end_ns=350,predict_ns=50,gap_before_ns=100,
             prediction_cpu=sample(10,11,54,60),gap_cpu=sample(20,30,70,90),
             between_ns=10,pack_ns=30,provider_ns=20,pacing_window_ns=0,before_call_ns=20),
        dict(start_ns=400,end_ns=425,predict_ns=25,gap_before_ns=50,
             prediction_cpu=sample(12,10,26,30),gap_cpu=sample(100,30,40,49)),
    ]

def report():
    return dict(schema='hosted-panel-cpu/1',placement='UNRESOLVED',models=[
        dict(label='private-host /Users/example',binding='private-binding',calls=rows())])

def explanation(fn,*args):
    out,err=StringIO(),StringIO()
    with redirect_stdout(out),redirect_stderr(err):
        r._verbose(True,fn,*args)
    assert not out.getvalue()
    return err.getvalue()

class Verbose(unittest.TestCase):
    def shell(self,*args):
        env=dict(os.environ,KECCAK_PYTHON=sys.executable)
        return sp.run(['bash',str(ROOT/'run.sh'),'one',*args],env=env,
                      capture_output=True,text=True,timeout=45)

    def test_shell_rehearsal_identical_stdout_and_no_extra_execution(self):
        normal=self.shell('--rehearse')
        self.assertEqual(normal.returncode,0)
        self.assertEqual(normal.stderr,'')
        for args in [('--rehearse','--vvv'),('--vvv','--rehearse')]:
            verbose=self.shell(*args)
            self.assertEqual(verbose.returncode,0)
            self.assertEqual(normal.stdout,verbose.stdout)
            self.assertIn('Offline rehearsal checked 640 routes',verbose.stderr)
            self.assertIn('no compilation, prediction',verbose.stderr)
            self.assertTrue(all(x.startswith('[vvv] ') for x in verbose.stderr.splitlines()))

    def test_shell_cannot_open_live_modes_or_mix_modes(self):
        for mode in ('--hosted-cpu','--check','--record'):
            normal=self.shell(mode)
            verbose=self.shell(mode,'--vvv')
            self.assertEqual((normal.returncode,verbose.returncode),(2,2))
            self.assertEqual(normal.stdout,verbose.stdout)
            self.assertIn('sealed Mac kit required',verbose.stderr)
        self.assertEqual(self.shell('--record','--check','--vvv').returncode,2)
        self.assertEqual(self.shell('--vv').returncode,2)

    def test_main_hosted_stub_keeps_receipt_and_invocations(self):
        # Exercise main and its gate/dispatch branch using a fixture only.
        data=report()
        with tempfile.TemporaryDirectory() as td:
            kit=Path(td)
            (kit/'BUILD.json').write_text('{}')
            with ExitStack() as st:
                for obj,name,val in [(r,'ROOT',kit),(r.panel,'RELOCATED',True),
                     (r.sys,'platform','darwin'),(r.platform,'machine',lambda:'arm64'),
                     (r.os,'geteuid',lambda:1000),(r,'sha',lambda p:'hash'),
                     (r,'read',lambda p:dict(binary_sha256='hash')),
                     (r,'verify',lambda p:None),(r,'plan_panel',lambda p:({},{},[])),
                     (r,'require_vm',lambda:None)]:
                    st.enter_context(patch.object(obj,name,val))
                fake=st.enter_context(patch.object(r,'hosted',return_value=data))
                native=st.enter_context(patch.object(r.sp,'run',side_effect=AssertionError('unexpected native call')))
                outputs=[]
                errors=[]
                for flags in ([],['--vvv']):
                    out,err=StringIO(),StringIO()
                    with redirect_stdout(out),redirect_stderr(err):
                        self.assertEqual(r.main(['--hosted-cpu',*flags]),0)
                    outputs.append(out.getvalue());errors.append(err.getvalue())
                self.assertEqual(outputs[0],outputs[1])
                self.assertEqual(json.loads(outputs[1]),data)
                self.assertEqual(errors[0],'')
                self.assertIn('Those data are not exposed by this receipt, not proven impossible on the VM',errors[1])
                self.assertNotIn('private-host',errors[1])
                self.assertNotIn('private-binding',errors[1])
                self.assertEqual(fake.call_count,2)
                native.assert_not_called()

    def test_physical_record_still_requires_combined_seal_and_consent(self):
        with tempfile.TemporaryDirectory() as td:
            kit=Path(td);(kit/'BUILD.json').write_text('{}')
            with ExitStack() as st:
                st.enter_context(patch.dict(os.environ,{},clear=True))
                for obj,name,val in [(r,'ROOT',kit),(r.panel,'RELOCATED',True),
                     (r.sys,'platform','darwin'),(r.platform,'machine',lambda:'arm64'),
                     (r.os,'geteuid',lambda:1000),(r,'sha',lambda p:'hash'),
                     (r,'read',lambda p:dict(binary_sha256='hash')),(r,'verify',lambda p:None)]:
                    st.enter_context(patch.object(obj,name,val))
                ctl=st.enter_context(patch.object(r,'controls',side_effect=AssertionError('unexpected capture')))
                out,err=StringIO(),StringIO()
                with redirect_stdout(out),redirect_stderr(err):
                    with self.assertRaisesRegex(ValueError,'no sealed combined template'):
                        r.main(['--record','--vvv'])
                self.assertEqual(out.getvalue(),'')
                self.assertIn('sealed combined template',err.getvalue())
                self.assertIn('without silent fallback',err.getvalue())
                with patch.object(r,'read',return_value=dict(binary_sha256='hash',control_template_sha256='hash')), \
                     patch.object(r.sys.stdin,'isatty',return_value=False):
                    with redirect_stderr(StringIO()):
                        for mode in ('--check','--record'):
                            with self.assertRaisesRegex(ValueError,'interactive consent required'):
                                r.main([mode,'--vvv'])
                ctl.assert_not_called()

    def test_gap_bounds_and_signed_process_difference(self):
        rs=rows()
        text=explanation(r._timing_explanation,[rs])
        self.assertIn('3/3 coherent',text)
        self.assertIn('2/2 coherent',text)
        self.assertIn('Largest prediction by elapsed (zero-based model 0, call 0)',text)
        self.assertIn('wall-minus-process -50 ns',text)
        self.assertIn('elapsed not on caller bounds [20, 40] ns',text)
        self.assertIn('Largest wall-minus-process gap among coherent samples (before call) (zero-based model 0, call 1)',text)
        self.assertIn('elapsed not on caller bounds [40, 70] ns',text)
        self.assertIn('pack=30',text)

    def test_bad_clocks_are_not_sampled_or_conflated_with_missing(self):
        for key,d in [('prediction_cpu',sample(10,120,110,119)),
                      ('prediction_cpu',sample(10,20,99,110)),
                      ('prediction_cpu',sample(True,20,100,110)),
                      ('gap_cpu',sample(10,20,70,101)),
                      ('gap_cpu',sample(10,91,70,90)),
                      ('gap_cpu',sample(-1,20,70,90)),
                      ('gap_cpu',sample(100,20,90,70))]:
            self.assertEqual(r._cpu_sample({key:d},key,100),('invalid',None))
        self.assertEqual(r._cpu_sample({},'gap_cpu',100),('unavailable',None))
        self.assertEqual(r._cpu_sample({'gap_cpu':dict(status='UNKNOWN')},'gap_cpu',100),('unavailable',None))
        rs=rows();rs[1]['gap_cpu']=sample(0,1000,70,90);rs[2]['gap_cpu']=dict(status='UNKNOWN')
        text=explanation(r._timing_explanation,[rs])
        self.assertIn('0/2 coherent, 1 unavailable, 1 invalid',text)
        self.assertIn('Largest wall-minus-process gap unavailable',text)
        self.assertNotIn('1000 ns',text)

    def test_paired_raw_counters_classified_without_event_claim(self):
        rs=rows()
        for i,row in enumerate(rs):
            for j,(side,t) in enumerate((('host_before',row['start_ns']-5),('host_after',row['end_ns']+1))):
                row[side]=dict(lo_ns=t,hi_ns=t+1,rusage_ok=True,
                    voluntary_switches_raw=0,involuntary_switches_raw=-1,
                    minor_faults_raw=2*i+j,major_faults_raw=6-2*i-j,
                    user_us=10,system_us=3,
                    private_token='sensitive')
        data=dict(calls=rs,traced=False,path='private')
        text=explanation(r._paired_explanation,data)
        self.assertIn('Voluntary context switches: constant reading; support and actual event count remain unverified',text)
        self.assertIn('Involuntary context switches: unavailable/incomplete (0/6 usable snapshots)',text)
        self.assertIn('Minor faults: cumulative reported increase 5 across 6 snapshots',text)
        self.assertIn('Major faults: regressing counter',text)
        self.assertNotIn('sensitive',text)
        self.assertIn('Plain check: no trace',text)
        data['traced']=True
        for row in rs:row.update(enabled=True,enabled_end=False)
        rs[0]['enabled_end']=True
        self.assertIn('Signpost producer enabled at both endpoints: 1/3',explanation(r._paired_explanation,data))

    def test_exported_is_not_attributed_and_empty_is_not_absent(self):
        def readout(tables):
            return explanation(r._trace_explanation,dict(status='enumerated',
                tables=[dict(schema='thread-state',**t) for t in tables]))
        msg=readout([dict(status='rows',rows=11),dict(status='empty',rows=0),
              dict(status='disk_omitted'),dict(status='time_omitted'),dict(status='parse_failed'),
              dict(status='export_failed',tool_state='os_denied'),
              dict(status='export_failed',tool_state='tool_exit'),
              dict(status='export_failed',tool_state='private/path'),
              dict(status='rows',rows=False),dict(status='empty',rows=2)])
        for k in ('2 exported with recorded row counts, 11 rows','Rows present.',
                 'inconsistent=2','empty=1','disk_omitted=1','time_omitted=1',
                 'os_denied=1','tool_exit=1','parse_failed=1','export_failed=1'):
            self.assertIn(k,msg)
        self.assertNotIn('private/path',msg)
        self.assertNotIn('Rows present.',readout([dict(status='empty',rows=0)]))
        self.assertNotIn('Rows present.',readout([dict(status='export_failed')]))

    def test_capture_census_and_exception_filters(self):
        doc=dict(status='enumerated',tables=[
            dict(schema='os-signpost',status='rows',rows=72),
            dict(schema='thread-state-intervals',status='outside_filter'),
            dict(schema='private-secret-identifier',rows=3,status='rows'),
            dict(schema='time-profile',rows=0,status='empty')])
        text=explanation(r._trace_explanation,doc)
        self.assertIn('Signpost table census: 1 matching table names advertised, 1 exported',text)
        self.assertIn('Thread-state/scheduler name candidates: 1 matching table names advertised, 0 exported',text)
        self.assertIn('heuristic',text)
        self.assertNotIn('private-secret',text)
        self.assertIn('no conclusion that the device lacks',explanation(r._trace_explanation,{}))
        self.assertIn('2/4 true',explanation(r._capture_explanation,
                      dict(valid_record=False,observer=dict(ready=True,matched=True))))
        self.assertIn('Literal screen unavailable',explanation(r._marker_explanation,{}))
        def fail():raise ValueError('/private/do-not-print')
        text=explanation(fail)
        self.assertIn('original checks and evidence unchanged',text)
        self.assertNotIn('/private/',text)

if __name__=='__main__':unittest.main()
