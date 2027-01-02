"""No macOS, Core ML or actual unified-log use in these tests."""
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]/"tools"
sys.path.insert(0,str(TOOLS))
import pid_log_capture as p

# Synthetic subprocesses exercise actual pipe selector, lifecycle, readiness,
# size/timeout decisions and cleanup. The producer emits deterministic records.
HOST = r"""
import json,os,sys
def send(x): print(json.dumps(x),flush=True)
resolution=int(sys.argv[2])
series=json.loads(sys.argv[3]) if len(sys.argv)>3 else None
ready=dict(type='ready',pid=os.getpid(),timebase_numer=1,timebase_denom=1,wall_resolution_ns=resolution)
if series is not None:ready['clock_series_version']=1
send(ready)
for line in sys.stdin:
    if line.startswith('probe '):
        with open(sys.argv[1],'w') as f:f.write(line[6:].strip())
    elif line.strip()=='go':
        if series is not None:
            for a in series['anchors'][:4]:send(dict(a,type='anchor'))
            for cluster in series['clock_clusters'][:2]:send(dict(cluster,type='clock_cluster'))
            for i,c in enumerate(series['calls']):
                send(dict(c,type='call'))
                send(dict(series['clock_clusters'][i+2],type='clock_cluster'))
            for a in series['anchors'][4:]:send(dict(a,type='anchor'))
            send(dict(type='done'))
            continue
        for phase in ('before','after'):
            if phase=='after':
                for i in range(6):
                    send(dict(type='call',index=i,start_continuous=1000+i*10,end_continuous=1001+i*10,start_absolute=1000+i*10,end_absolute=1001+i*10,start_ns=1000+i*10,end_ns=1001+i*10,exact=True))
            for i in range(4):
                t=(10 if phase=='before' else 2000)+4*i
                send(dict(type='anchor',phase=phase,absolute_before=t,continuous=t+1,absolute_after=t+2,wall_ns=10**18+((t+1)//resolution)*resolution))
        send(dict(type='done'))
    elif line.strip()=='exit': break
"""
LOGGER = r"""
import json,os,sys,time,signal
path,mode,pid=sys.argv[1],sys.argv[2],int(sys.argv[3])
end=time.monotonic()+3
while not os.path.exists(path) or not open(path).read():
    if time.monotonic()>end: sys.exit(2)
    time.sleep(.005)
token=open(path).read()
if mode=='foreign':
    print(json.dumps(dict(processID=pid+1,eventMessage='PRIVATE FOREIGN')),flush=True)
if mode=='nostart':
    time.sleep(3);sys.exit()
if mode=='force': signal.signal(signal.SIGTERM,signal.SIG_IGN)
print(json.dumps(dict(processID=pid,subsystem='org.keccak.study.pid-control',category='Readiness',eventMessage='pid-control-ready '+token)),flush=True)
print(json.dumps(dict(processID=pid,eventMessage='test observation',machTimestamp=1000)),flush=True)
time.sleep(3)
"""

class PIDCaptureTests(unittest.TestCase):
    def test_pinned_model(self):
        p.verify_model()

    def test_logger_exact_pid(self):
        self.assertEqual(p.logger_command(42)[3:5],["processIdentifier == 42","--level"])
        for bad in (False,0,-1,'42'):
            with self.assertRaises(p.Stop):p.logger_command(bad)

    def test_log_lines(self):
        l=p.LogLines(42,'token')
        good=b'{"processID":42,"eventMessage":"yes"}\n'
        l.add(good[:3]);l.add(good[3:])
        l.add(b'{"processID":43,"eventMessage":"FOREIGN"}\n')
        l.add(b'{"processID":43,"processID":42,"eventMessage":"DUPLICATE"}\n')
        l.add(b'{"processID":true}\n')
        l.add(b'Filtering the log data using predicate\n')
        l.add(b'partial')
        l.finish()
        self.assertEqual(l.kept,good)
        self.assertEqual((l.foreign,l.malformed,l.other,l.truncated),(1,2,1,7))
        with patch.object(p,'CAP',8),self.assertRaises(p.Stop):l.add(b'long')

    def test_control_vectors(self):
        # Same deterministic input generator as Swift: all six differ.
        xs=[tuple(-1 if (i*17+(i//128)*13+j*3+i//11)%7<3 else 1 for i in range(16384)) for j in range(6)]
        self.assertEqual(len(set(xs)),6)
        self.assertIn('index*3',(TOOLS/'PIDControl.swift').read_text())

    def run_mock(self, mode, policy, resolution=1,series=None):
        with tempfile.TemporaryDirectory() as d:
            token=str(Path(d)/'token')
            args=[sys.executable,'-u','-c',HOST,token,str(resolution)]
            if series is not None:args.append(json.dumps(series))
            child=sp.Popen(args,stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.DEVNULL)
            try:
                def cmd(pid): return [sys.executable,'-u','-c',LOGGER,token,mode,str(pid)]
                with patch.object(p,'logger_command',cmd),patch.object(p,'HANDSHAKE',.5):
                    result=p.Capture(child,policy).run()
                self.assertIsNotNone(child.poll())
                self.assertEqual(result['requested_policy'],policy)
                import base64
                raw=base64.b64decode(result['raw_log_base64'])
                self.assertNotIn(b'PRIVATE FOREIGN',raw)
                self.assertTrue(result['logger_stopped_before_child_exit'])
                if result['sentinel_seen']:
                    self.assertIn(('pid-control-ready '+result['readiness_nonce']).encode(),raw)
                return result
            finally:
                if child.poll() is None:child.kill();child.wait()
                child.stdin.close();child.stdout.close()
    def test_synthetic_lifecycle(self):
        for policy in ('CPU_ONLY','CPU_AND_NE'):
            result=self.run_mock('ok',policy)
            self.assertTrue(result['capture_complete'])
            self.assertEqual(len(result['calls']),6)
            self.assertEqual(result['wall_resolution_ns'],1)
            self.assertEqual(result['log_loss'],'UNKNOWN')
            from pid_log_analysis import analyze
            diagnostic=analyze(result)
            self.assertEqual(diagnostic['state'],'DESCRIPTIVE_ONLY')
            self.assertNotIn(result['readiness_nonce'],json.dumps(diagnostic))
            from hosted_pid_control import project
            hosted=project(p.public_summary(result,'MEMORY_ONLY',diagnostic),0)
            self.assertEqual(hosted['state'],'PASSED_DIAGNOSTIC_ONLY' if policy=='CPU_ONLY' else 'FAILED_OR_INCOMPLETE')
            self.assertNotIn(result['readiness_nonce'],json.dumps(hosted))
        result=self.run_mock('foreign','CPU_ONLY')
        self.assertFalse(result['capture_complete'])
        self.assertEqual(result['foreign_log_lines'],1)
        result=self.run_mock('nostart','CPU_ONLY')
        self.assertFalse(result['capture_complete'])
        self.assertEqual(result['calls'],[])
        self.assertEqual(result['capture_reason'],'SENTINEL_UNOBSERVED')

    def test_coarse_clock_integrated(self):
        from pid_log_analysis import analyze
        from hosted_pid_control import project
        capture=self.run_mock("ok","CPU_ONLY",1000)
        self.assertEqual(capture["wall_resolution_ns"],1000)
        result=analyze(capture)
        self.assertEqual(result["wall_calibration"]["resolution_state"],"VALID_1US")
        self.assertEqual(result["wall_calibration"]["corrected"]["combined"]["state"],"FEASIBLE")
        self.assertEqual(result["wall_calibration"]["original"]["combined"]["state"],"WALL_ORDER_CONFLICT")
        hosted=project(p.public_summary(capture,"MEMORY_ONLY",result),0)
        self.assertEqual(hosted["state"],"PASSED_DIAGNOSTIC_ONLY")
        self.assertEqual(hosted["analysis"]["mappings"]["wall"]["policies"]["MEASURED"]["state"],"ORIGINAL_GUARD_UNAVAILABLE")

    def test_series_diagnostic_does_not_change_fixed_gate(self):
        from test_pid_clock_geometry import fixture
        from pid_log_analysis import analyze
        from hosted_pid_control import project
        for mode,state,verdict in (("up","FAILED_OR_INCOMPLETE","STEP_COMPATIBLE_ONLY_AMONG_TESTED"),
                                   ("excursion","PASSED_DIAGNOSTIC_ONLY","NEITHER_TESTED_MODEL_FEASIBLE")):
            capture=self.run_mock("ok","CPU_ONLY",series=fixture(mode))
            self.assertTrue(capture["capture_complete"])
            self.assertEqual(len(capture["anchors"]),8)
            self.assertEqual(len(capture["clock_clusters"]),8)
            diagnostic=analyze(capture)
            self.assertEqual(diagnostic["clock_series"]["sample_scope"],"INTERMEDIATE_COMPLETE")
            self.assertEqual(diagnostic["clock_series"]["verdict"],verdict)
            hosted=project(p.public_summary(capture,"MEMORY_ONLY",diagnostic),0)
            self.assertEqual(hosted["state"],state)
            self.assertEqual(hosted["analysis"]["clock_series"]["strict_gate_effect"],"NONE")
            self.assertEqual(hosted["analysis"]["clock_series"]["verdict"],verdict)
            self.assertEqual(hosted["analysis"]["clock_series"]["endpoint_vs_series"],
                             "BOTH_CONSTANT_UNQUALIFIED" if mode=="up" else "ENDPOINT_COMPATIBLE_SERIES_DISJOINT")

    def test_forced_logger_kill(self):
        result=self.run_mock('force','CPU_ONLY')
        self.assertFalse(result['capture_complete'])
        self.assertTrue(result['forced_kill'])
        self.assertEqual(result['capture_reason'],'LOGGER_FORCED_KILL')

    def test_prior_logger_exit_distinct(self):
        from unittest.mock import Mock
        runner=object.__new__(p.Capture)
        runner.logger=Mock()
        runner.logger.poll.return_value=0
        with self.assertRaisesRegex(p.Stop,'LOGGER_EXITED_BEFORE_STOP'):
            runner.stop_logger()
        runner.logger.terminate.assert_not_called()

    def test_unreapable_logger_still_signals_child(self):
        from unittest.mock import Mock
        runner=object.__new__(p.Capture)
        runner.child=Mock(pid=42)
        runner.logger=Mock()
        runner.logger.poll.return_value=None
        runner.logger.wait.side_effect=sp.TimeoutExpired("synthetic",2)
        runner.logger_stopped_live=False
        runner.stop_logger=Mock(side_effect=sp.TimeoutExpired("synthetic",2))
        runner.alive=Mock(side_effect=p.Stop("LOGGER_FAILURE"))
        runner.ready=None
        runner.sel=Mock()
        runner.lines=p.LogLines(42,"0"*32)
        runner.token="0"*32
        runner.policy="CPU_ONLY"
        runner.forced_kill=False
        runner.anchors=[]
        runner.calls=[]
        runner.err_seen=0
        with patch.object(p.os,"kill") as signal:
            result=runner.run()
        signal.assert_called_once_with(42,9)
        runner.child.poll.assert_not_called()
        runner.child.wait.assert_not_called()
        self.assertFalse(result["capture_complete"])
        self.assertTrue(result["forced_kill"])
        self.assertEqual(result["capture_reason"],"LOGGER_REAP_FAILED")

    def test_constructor_failure_reaps_child(self):
        from unittest.mock import Mock
        child=Mock()
        child.poll.return_value=None
        with patch.object(p.platform,'system',return_value='Darwin'),patch.object(p.sp,'Popen',return_value=child),patch.object(p.sp,'run',return_value=Mock(returncode=0)),patch.object(p,'Capture',side_effect=OSError):
            self.assertEqual(p.main(['--consent-pid-log']),2)
        child.kill.assert_called_once()
        child.wait.assert_called_once_with(timeout=2)
        child.stdin.close.assert_called_once()

    def test_entrypoint_preflight(self):
        with patch.object(p.platform,'system',return_value='Linux'):
            self.assertEqual(p.main(['--consent-pid-log']),2)
        with patch.object(p.platform,'system',return_value='Darwin'),patch.object(p,'encryption_preflight',side_effect=p.Stop('ENCRYPTION_UNAVAILABLE')),patch.object(p.sp,'Popen') as launch:
            self.assertEqual(p.main(['--consent-pid-log','--allow-ne-policy','--encrypt-to','age1abcd','--out','never.age']),2)
            launch.assert_not_called()
        with self.assertRaises(SystemExit):p.main([])

if __name__=='__main__':unittest.main()
