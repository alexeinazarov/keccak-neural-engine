"""Hosted entry with synthetic producer/observer files; no Mac, tool or model run."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import importlib.util
import json
from pathlib import Path
import tempfile
import types
import sys
import unittest
from unittest.mock import patch, Mock

from test_hosted_exit_audit import host, hp, Journal
from test_hosted_completion_frame import fixture, CAP
import stream_v2
import hosted_timeout as ht


def make_calls(count, key, expected, traced):
    rows=[]
    for i in range(count):
        s=i*10+5
        row=dict(iteration=i,vector=i%8,start_ns=s,end_ns=s+1,predict_ns=1,
                 exact=True,input=expected[i%8]['input'],actual=expected[i%8]['expected'])
        if traced:
            row.update(enabled=True,enabled_end=True,token=CAP,signpost_id=str(1000+i),
                       outer_begin=s-1,outer_end=s+2,
                       before=dict(lo=s-3,hi=s-2,wall=s,cpu=i),
                       after=dict(lo=s+3,hi=s+4,wall=s+4,cpu=i))
        rows.append(row)
    data=dict(calls=rows,mode='predict',traced=traced,binding=key)
    if traced:
        data.update(capture=CAP,producer_pid=11,protocol='strict-witness/2.1',
                    producer_first_uptime_ns=1,producer_last_uptime_ns=1000)
    return data


class TimeoutRetained(unittest.TestCase):
    def entry(self, fault=None, observer_fault=None, teardown=False, write_fail=False, changed=False,
              parent_exit=False, late_receipt=False, late_observer=False):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve();folder=t/'compatibility-receipt';folder.mkdir()
            kit=t/'keccak-mac-kit';(kit/'bin').mkdir(parents=True);(kit/'mac').mkdir()
            src=t/'smoke-result/01-W8-CPU_ONLY';src.mkdir(parents=True)
            (src/'probe').write_bytes(b'synthetic');(kit/'bin/probe').write_bytes(b'synthetic')
            (kit/'mac/Probe.swift').write_bytes((host.ROOT/'runtime/mac/Probe.swift').read_bytes())
            commit='a'*40
            host.write_once(kit/'BUILD.json',dict(source_commit=commit,
                              binary_sha256=host.sha(src/'probe'),packages={'W8':'fixture'}))
            expected=[dict(input=str(i)*64,expected=str(i+1)*64) for i in range(8)]
            key='1'*64; (src/'vectors').mkdir()
            host.write_once(src/'vectors/expected.json',expected)
            host.write_once(src/'untraced.json',make_calls(72,key,expected,False))
            calls=t/'trace-calibration-private/traced.json'
            invokes=[];out,log=StringIO(),StringIO()
            def invoke(args,path,seconds):
                invokes.append(args)
                trace=Path(args[args.index('--output')+1]);trace.mkdir()
                # Poison trace contents: no reader/export may touch these.
                (trace/'must-not-read').symlink_to(t/'not-present')
                if fault=='missing':pass
                elif fault=='broken':calls.write_text('{"calls":[')
                elif fault=='oversize':
                    with calls.open('wb') as f:f.truncate(ht.RECEIPT_CAP+1)
                elif fault=='symlink':
                    target=t/'other-receipt';host.write_once(target,make_calls(32,key,expected,True))
                    calls.symlink_to(target)
                elif fault=='fifo':
                    host.os.mkfifo(calls)
                else:
                    value=make_calls(31 if fault=='partial' else 32,key,expected,True)
                    if fault=='hash':value['calls'][3]['actual']='0'*64
                    if fault=='pid':value['producer_pid']=True
                    if fault=='vector':value['calls'][7]['vector']=False
                    if fault=='marker':value['calls'][31]['signpost_id']=value['calls'][0]['signpost_id']
                    if fault=='clock':value['calls'][0]['enabled_end']=False
                    if fault=='policy':value['calls'][1]['policy']='ALL'
                    host.write_once(calls,value)
                return dict(exit=7,elapsed=1) if parent_exit else dict(exit=None,reason='timeout',elapsed=150)
            def observe(probe,mode,once,obsdir,calls,ping_attempts):
                rec=once()
                seed=t/'seed';seed.mkdir()
                idx,_=fixture(seed,b'{"count":68,"dropped":0}\n',fault=observer_fault)
                for p in (seed/'observer-private').iterdir():
                    (obsdir/p.name).write_bytes(p.read_bytes())
                if teardown:raise OSError('PRIVATE')
                return rec,idx['observer']
            census=Mock(side_effect=AssertionError('unexpected export'))
            # Use production check_calls, replacing build/model attestation only.
            record=types.SimpleNamespace(invoke=invoke,census=census,summarize=lambda _:None,filedigest=host.sha)
            device=types.SimpleNamespace(read=host.read,dump=host.write_once,sha=host.sha,tree=None)
            spec=importlib.util.spec_from_file_location('timeout_test_report',host.ROOT/'runtime/mac/report.py')
            report=importlib.util.module_from_spec(spec)
            with patch.dict(sys.modules,{'record':record,'device':device}):spec.loader.exec_module(report)
            n=0
            def binding(_):
                nonlocal n
                n+=1
                if changed and n==2:
                    with calls.open('ab') as f:f.write(b' ')
                return dict(label='W8',policy='CPU_ONLY',package_sha256='fixture'),key
            report.binding=binding
            modules={'verify_bundle':types.SimpleNamespace(verify=lambda _:None),'record':record,'report':report}
            write=host.write_once
            def writer(p,data):
                if write_fail and p.name=='hosted-timeout-diagnostics.json':raise OSError('PRIVATE')
                write(p,data)
            import observer_census
            real_census=observer_census.observe
            def census_fault(folder, idx, receipt, *, paired):
                val=real_census(folder,idx,receipt,paired=paired)
                if Path(folder).name!='trace-calibration-private':
                    changed_path=calls if late_receipt else calls.parent/'observer-private/observer-private.ndjson' if late_observer else None
                    if changed_path:
                        with changed_path.open('ab') as out:out.write(b' ')
                return val
            with patch.object(observer_census,'observe',side_effect=census_fault),patch.dict(sys.modules,modules),patch.dict(host.os.environ,{'RUNNER_TEMP':str(t),'GITHUB_SHA':commit,
                             'HOSTED_SPLIT':'1','GITHUB_OUTPUT':str(t/'output')}),                 patch.object(sys,'argv',['hosted_trace_check.py',str(t)]),patch.object(sys,'path',list(sys.path)),                 patch.object(host.platform,'system',return_value='Darwin'),patch.object(host.platform,'machine',return_value='arm64'),                 patch.object(host.os,'geteuid',return_value=501),patch.object(host.runner,'require_vm'),                 patch.object(host.sp,'check_output',side_effect=['Core ML\n','OS Signpost\n','--instrument\n']),                 patch.object(stream_v2,'run',side_effect=observe),patch.object(host,'write_once',side_effect=writer),                 redirect_stdout(out),redirect_stderr(log):
                self.assertEqual(host.main(),2)
            self.assertEqual(len(invokes),1);census.assert_not_called()
            self.assertNotIn('PRIVATE',log.getvalue()+out.getvalue())
            self.assertNotIn(CAP,log.getvalue()+out.getvalue())
            self.assertNotIn(str(t),log.getvalue()+out.getvalue())
            strict=host.read(folder/'recorder-summary.json')
            self.assertEqual(strict['reason'],'RECORD_FAILED' if parent_exit else 'TIMEOUT')
            self.assertNotIn('exact_cpu_calls',strict)
            self.assertNotIn('hosted_vote=',(t/'output').read_text() if (t/'output').exists() else '')
            self.assertEqual(host.read(folder/'dual-path-diagnostics.json')['recording'],'RECORD_FAILED' if parent_exit else 'TIMEOUT')
            path=folder/'hosted-timeout-diagnostics.json'
            if parent_exit or write_fail:
                self.assertFalse(path.exists())
                if write_fail:
                    d=host.read(folder/'hosted-exit-diagnostics.json')
                    self.assertIn(dict(stage='TIMEOUT_RETAINED_DIAGNOSTIC',reason='IO'),d['secondary_failures'])
                    self.assertEqual(d['primary_reason'],'TIMEOUT')
                return None
            self.assertTrue(path.is_file())
            data=host.read(path)
            self.assertNotIn(str(t),json.dumps(data));self.assertNotIn(CAP,json.dumps(data))
            self.assertEqual(data['event_loss'],'UNKNOWN')
            self.assertEqual(data['placement'],'UNRESOLVED')
            return data

    def test_completed_workload_not_completed_recording(self):
        d=self.entry();self.assertEqual(d['checked_outputs'],32)
        self.assertEqual(d['receipt'],'32_BOUND_OUTPUTS_AND_ENDPOINT_IDENTITIES')
        p=d['observer_projection']
        self.assertEqual(p['groups']['predict']['matched'],64)
        self.assertEqual(p['groups']['pre']['matched'],2)
        self.assertEqual(p['groups']['post']['matched'],2)
        self.assertEqual(p['other_capture'],0)
        self.assertEqual(p['interior'],'EXACT_68')
        d=self.entry(observer_fault='wrong_pid')
        self.assertEqual(d['checked_outputs'],32)
        self.assertEqual(d['observer_projection']['groups']['predict']['matched'],0)
        self.assertEqual(d['observer_projection']['groups']['predict']['pid_mismatch'],64)

    def test_unbound_and_partial_receipt_does_not_invent_observer_identity(self):
        for fault in ('missing','broken','oversize','symlink','fifo','partial','hash','pid','vector','marker','clock','policy'):
            with self.subTest(fault=fault):
                d=self.entry(fault)
                self.assertIsNone(d['checked_outputs'])
                self.assertEqual(d['observer'],'UNBOUND_RECEIPT_CENSUS')
                self.assertEqual(d['observer_projection']['groups']['predict'],dict(state='UNBOUND'))
                self.assertEqual(d['observer_projection']['other_capture'],64)
        d=self.entry(changed=True);self.assertEqual(d['receipt'],'CHANGED');self.assertIsNone(d['checked_outputs'])

    def test_late_bytes_are_not_promoted(self):
        d=self.entry(late_receipt=True)
        self.assertEqual(d['receipt'],'CHANGED');self.assertIsNone(d['checked_outputs'])
        self.assertEqual(d['observer'],'RECEIPT_CHANGED')
        self.assertIsNone(d['observer_projection'])
        d=self.entry(late_observer=True)
        self.assertEqual(d['checked_outputs'],32)
        self.assertEqual(d['observer'],'CHANGED')
        self.assertIsNone(d['observer_projection'])

    def test_secondary_failure_preserves_parent(self):
        d=self.entry(teardown=True)
        self.assertEqual(d['checked_outputs'],32)
        self.assertEqual(d['observer'],'NOT_MEASURED')
        self.entry(write_fail=True)
        self.entry(parent_exit=True)
