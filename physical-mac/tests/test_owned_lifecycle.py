"""Portable child lifecycle fault injection; no xctrace or system log invocation."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch,Mock
from contextlib import ExitStack
import importlib.util
import json
import os
import signal
import subprocess as sp
import sys
import time
import types

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'runtime/mac'))
import stream_v2 as sv
# Test only the owned child launcher; do not import models or native drivers.
stub=types.SimpleNamespace(sha=None,dump=None,read=None,tree=None)
with patch.dict(sys.modules,{'device':stub}):
    spec=importlib.util.spec_from_file_location('lifecycle_record',ROOT/'runtime/mac/record.py')
    record=importlib.util.module_from_spec(spec);spec.loader.exec_module(record)

PYTHON=sys.executable
TOKEN='b'*32
LOG_CHILD="""import sys,time,signal,os
# Background POSIX shells may cause Python to inherit SIGINT ignored.
# This synthetic logger implements deliberate signal-based termination.
signal.signal(signal.SIGINT, signal.SIG_DFL)
with open(sys.argv[1],'rb',buffering=0) as source:
    while True:
        chunk=source.read()
        if chunk:
            os.write(1,chunk)
        else:
            time.sleep(.005)
"""


def rows(token,mode,n):
    for i in range(n):
        for ph in 'BE':
            yield dict(subsystem='org.keccak.study',category='Permutation',processID=11,
                       eventType='signpostEvent',signpostName='Ready' if mode=='ping' else 'Prediction',
                       eventMessage=f'v2 cap={token} call={i} mode={mode} phase={ph}')


class Lifecycle(TestCase):
    def run_observer(self,folder,*,fault=None):
        queue=folder/'child-input';queue.touch();calls=folder/'calls.json'
        children=[];logs=[];pings=[];commands=[]
        real_popen=sp.Popen;real_read=os.read
        def emit(token,mode,n):
            with queue.open('ab') as out:
                out.write(''.join(json.dumps(x)+'\n' for x in rows(token,mode,n)).encode())
        def popen(argv,**kw):
            if argv[0]=='/usr/bin/log':
                proc=real_popen([PYTHON,'-u','-c',LOG_CHILD,str(queue)],**kw)
                logs.append(proc);children.append(proc)
                return proc
            self.assertEqual(argv[:2],['fixture','--signpost-ping'])
            pings.append(argv[-1])
            rc=1 if fault=='tail_error' and len(pings)>1 else 0
            if fault=='tail_error' and len(pings)>1:pass
            else:emit(argv[-1],'ping',1)
            child=Mock(returncode=rc)
            def wait(*,timeout):
                self.assertEqual(timeout,4)
                return rc
            child.wait.side_effect=wait
            return child
        def command():
            commands.append(True)
            if fault=='cancel':raise KeyboardInterrupt()
            if fault=='callback_timeout':raise sp.TimeoutExpired('fixture',1)
            if fault=='callback_permission':raise PermissionError('synthetic denied')
            if fault=='record_timeout':return dict(exit=None,reason='timeout',elapsed=1)
            if fault=='tail_error':return dict(exit=23,elapsed=1)
            emit(TOKEN,'predict',32)
            calls.write_text(json.dumps(dict(mode='predict',calls=[{}]*32,capture=TOKEN)))
            return dict(exit=0,elapsed=1)
        def read(fd,n):
            data=real_read(fd,n)
            if (fault=='drain_eof' and logs and not data and logs[0].stdout.fileno()==fd):
                # Full marker body has already been written, but EOF read fails.
                raise OSError('synthetic observer read error')
            return data
        original_write=Path.write_text;original_open=Path.open
        class CloseFault:
            def __init__(self,f):self.f=f
            def fileno(self):return self.f.fileno()
            def close(self):
                self.f.close();raise OSError('synthetic close failure')
        def opened(p,*a,**kw):
            f=original_open(p,*a,**kw)
            return CloseFault(f) if fault=='observer_log_close' and p.name=='observer-private.err' else f
        def write(p,*args,**kw):
            if fault=='token_write' and p.name=='observer-tokens.json':
                raise OSError('synthetic disk error')
            return original_write(p,*args,**kw)
        try:
            with ExitStack() as stack:
                stack.enter_context(patch.object(sv.sys,'platform','darwin'))
                stack.enter_context(patch.object(sv.sp,'Popen',side_effect=popen))
                stack.enter_context(patch.object(sv.os,'read',side_effect=read))
                stack.enter_context(patch.object(Path,'open',opened))
                stack.enter_context(patch.object(Path,'write_text',write))
                if fault=='thread_start':
                    stack.enter_context(patch.object(sv.threading.Thread,'start',side_effect=RuntimeError('synthetic start failure')))
                if fault=='cancel':
                    with self.assertRaises(KeyboardInterrupt):
                        sv.run('fixture','predict',command,folder,calls,ping_attempts=2)
                    return None,None
                rec,state=sv.run('fixture','predict',command,folder,calls,ping_attempts=2)
                if fault=='thread_start':
                    self.assertEqual(commands,[])
                else:self.assertEqual(commands,[True])
                return rec,state
        finally:
            # Owned direct child only, in case a regression causes a leak.
            for p in children:
                try:
                    self.assertIsNotNone(p.poll(),'owned observer leaked')
                finally:
                    if p.poll() is None:
                        # Bypass injected instance method, only this fixture child.
                        real_popen.send_signal(p,signal.SIGKILL);p.wait(timeout=3)
                if p.stdout and not p.stdout.closed:p.stdout.close()

    def test_normal_and_drain_eof_failure(self):
        for fault in (None,'drain_eof','token_write','observer_log_close'):
            with self.subTest(fault=fault),TemporaryDirectory() as td:
                rec,state=self.run_observer(Path(td),fault=fault)
                self.assertEqual(rec['exit'],0)
                self.assertEqual(state['matched'],fault is None)
                if fault=='drain_eof':
                    self.assertEqual(state['drain_failure'],'READ_OR_WRITE')
                    self.assertIn('DRAIN_ERROR',state['cleanup_issues'])
                if fault=='token_write':self.assertEqual(state['failure'],'observer_token_write')
                if fault=='observer_log_close':
                    self.assertIn('LOG_CLOSE_ERROR',state['cleanup_issues'])
                    self.assertEqual(state['failure'],'observer_log_close')

    def test_synthetic_logger_resets_inherited_ignored_sigint(self):
        # Set the test parent's actual signal disposition so exec inherits
        # SIG_IGN, then exercise the true direct child/observer cleanup path.
        original=signal.signal(signal.SIGINT,signal.SIG_IGN)
        try:
            with TemporaryDirectory() as td:
                rec,state=self.run_observer(Path(td))
            self.assertEqual(rec['exit'],0)
            self.assertTrue(state['matched'])
            self.assertEqual(state['observer_exit'],-signal.SIGINT)
            self.assertNotIn('cleanup_issues',state)
        finally:
            signal.signal(signal.SIGINT,original)

    def test_callback_fault_and_returned_record_exit_preserved(self):
        for fault,code,reason in [('callback_timeout',None,'timeout'),('callback_permission',None,'PermissionError'),
                                 ('record_timeout',None,'timeout'),('tail_error',23,None)]:
            with self.subTest(fault=fault),TemporaryDirectory() as td:
                rec,state=self.run_observer(Path(td),fault=fault)
                self.assertEqual(rec['exit'],code);self.assertEqual(rec.get('reason'),reason)
                self.assertTrue(state['ready'])
                self.assertFalse(state['matched'])

    def test_setup_failure_and_cancellation_reap_direct(self):
        with TemporaryDirectory() as td:
            rec,state=self.run_observer(Path(td),fault='thread_start')
            self.assertEqual(rec['reason'],'observer_not_ready')
            self.assertFalse(state['matched'])
            self.assertIn('SETUP_ERROR',state['cleanup_issues'])
        with TemporaryDirectory() as td:self.run_observer(Path(td),fault='cancel')

    def test_cleanup_error_preserves_primary_record(self):
        # Direct fake child exercises actual cleanup helper without waiting 3 s.
        child=Mock(returncode=None)
        child.poll.return_value=None
        child.send_signal.side_effect=OSError('synthetic')
        child.wait.side_effect=[sp.TimeoutExpired('fixture',3),sp.TimeoutExpired('fixture',3)]
        child.kill.side_effect=OSError('synthetic')
        self.assertEqual(sv.reap_direct(child,graceful=True),
                         ['SIGNAL_ERROR','WAIT_TIMEOUT','KILL_ERROR','REAP_TIMEOUT','EXIT_UNVERIFIED'])
        self.assertEqual([x.kwargs for x in child.wait.call_args_list],[{'timeout':3},{'timeout':3}])
        with TemporaryDirectory() as td,patch.object(record.sp,'Popen',return_value=child):
            child.wait.side_effect=[sp.TimeoutExpired('fixture',1),sp.TimeoutExpired('fixture',3)]
            result=record.invoke(['fixture'],Path(td)/'log',1)
            self.assertEqual(result['reason'],'timeout')
            self.assertIsNone(result['exit'])
            self.assertIn('REAP_TIMEOUT',result['cleanup_issues'])
            self.assertIn('KILL_ERROR',result['cleanup_issues'])

    def test_log_close_fault_cannot_mask_recording_exit_or_create_success(self):
        for rc in (0,17,None):
            with self.subTest(rc=rc):
                path=Mock();path.open.return_value.close.side_effect=OSError('synthetic close')
                child=Mock(returncode=rc)
                if rc is None:
                    child.wait.side_effect=[sp.TimeoutExpired('fixture',1),-9]
                    def reap():
                        child.returncode=-9
                    child.kill.side_effect=reap
                else:child.wait.return_value=rc
                with patch.object(record.sp,'Popen',return_value=child):
                    result=record.invoke(['fixture'],path,1)
                self.assertEqual(result['cleanup_issues'],['LOG_CLOSE_ERROR'])
                if rc==0:
                    self.assertIsNone(result['exit']);self.assertEqual(result['child_exit'],0)
                    self.assertEqual(result['reason'],'log_close_error')
                elif rc is None:self.assertEqual(result['reason'],'timeout')
                else:self.assertEqual(result['exit'],17)

    def test_actual_direct_child_timeout_and_exit(self):
        with TemporaryDirectory() as td:
            d=Path(td);pidfile=d/'pid'
            r=record.invoke([PYTHON,'-c','import os,sys,time;open(sys.argv[1],"w").write(str(os.getpid()));time.sleep(20)',
                             str(pidfile)],d/'timeout.log',1)
            self.assertEqual(r.get('reason'),'timeout');self.assertIsNone(r['exit'])
            self.assertNotIn('cleanup_issues',r)
            pid=int(pidfile.read_text())
            with self.assertRaises(ProcessLookupError):os.kill(pid,0)
            r=record.invoke([PYTHON,'-c','raise SystemExit(17)'],d/'exit.log',1)
            self.assertEqual(r['exit'],17)
            r=record.invoke([str(d/'nonexistent')],d/'spawn.log',1)
            self.assertEqual(r['reason'],'FileNotFoundError')
