"""Actual hosted main/run with synthetic process and output faults only."""
from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
from pathlib import Path
import errno,json,subprocess,sys,tempfile,types,unittest
from unittest.mock import patch,Mock
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import hosted_trace_check as host
import hosted_progress as hp
from telemetry_diag import Journal,Stop
from recorder_notice import nominal
import stream_v2
from dual_paths import DualPaths

PRIVATE='/private/path\n::error::token'
DISK=lambda:OSError(errno.ENOSPC,PRIVATE)


def nominal_fixture():
    # Complete positive legacy schema (not a fabricated physical measurement).
    d=dict(schema='hosted-recorder/4',scope='HOSTED_W8_CPU',phase='ROW_SCREEN_ONLY',state='DIAGNOSTIC_ONLY',
        raw_gate='VERIFIED',transport='UNRESOLVED',placement='UNRESOLVED',event_loss='UNKNOWN',request_device_link='UNVERIFIED',
        record_attempts=1,record_result='ok',toc_result='ok',pre_ping_result='observed',post_ping_result='observed',
        stream='MATCHED',profile='primary',budget_ms=180000,secondary_ms=150000,toc_limit_ms=30000,
        coverage='SELECTED_ONLY',omissions={},exact_cpu_calls=32,stream_endpoints=64,marker_distinct=64,
        marker_duplicates=0,unexpected_markers=0,ambiguous_fields=0,marker_tables_with_literals=1,
        record_ms=1,toc_elapsed_ms=1,census_ms=1,instances=2,excluded=0,core_export_rows=1,added_marker_instrument=True)
    for k in ('pre_ping post_ping trace_present receipt_present live_alive live_match process_matches_observer '
              'marker_table_present coreml_table_present primary_complete primary_selector_echo observer_unchanged').split():d[k]=True
    tables=[]
    for ordinal,family,rows in ((1,'os',64),(2,'coreml',1)):
        audit=dict(code='OK',nodes=1,echo='EXACT',rows=rows,outside=0,nested=0,wrapped=0,tail=0,conflicts=0,
                   flat=64 if family=='os' else 0,declaration='MATCH')
        if family=='os':
            audit.update(field_hits=64,visible_rows=dict(token=64,prefix=64,carrier=64),
                        columns=dict(profile='MESSAGE',counts=dict(carrier=64,token=64,literal=64)))
        else:
            audit.update(visible_rows={},columns=dict(profile='COREML',counts={}),
                         direct_pid_literals=dict(same=0,different=0,unreadable=0,absent=1))
        tables.append(dict(ordinal=ordinal,instance=1,run=1,family=family,status='rows',rows=rows,
            elapsed_ms=1,bytes=100,budget_left_ms=10000,limit_ms=10000,tool_state='ok',
            low_space=False,timeout_cap='global',audit=audit))
    d['tables']=tables;d['row_counts']=dict(os=64,coreml=1,os_args=0)
    d['observer_screen']=dict(groups={k:dict(expected=n,matched=n,absent=0,duplicates=0,metadata_mismatch=0,pid_mismatch=0)
                for k,n in [('pre',2),('predict',64),('post',2)]},state='STRUCTURE_ONLY',sequence='AS_EXPECTED',
                malformed_lines=0,unexpected_own_text=0,lines=dict(total=68,bad=0,counts={},first=1,last=68,locations=[]))
    seq='''TEMPLATE LIST_TEMPLATES LIST_INSTRUMENTS HELP_RECORD OBSERVER_START RECORD OBSERVER_TAIL
        RECORD_CHECK VERIFY_OUTPUTS CLOCK_ANCHORS RECEIPT OBSERVER_INVENTORY OBSERVER_REPLAY CENSUS
        TOC_EXPORT TOC_PARSE TOC_ENUM TOC_HASH TOC_IDENTITIES'''.split()
    seq+='TABLE_ADMISSION TABLE_EXPORT TABLE_BYTES TABLE_HASH TABLE_PARSE'.split()*2
    seq+='''CENSUS_SUMMARY EXPORT_AUDIT INDEX_WRITE INDEX_READ TOC_DIGEST TOC_PARSE_RECHECK TOC_INSTANCES
        TABLE_COVERAGE PRIMARY_BIND SELECTOR_ECHO ROW_SCREEN LOCATOR_WRITE XML_BIND COREML_ROWS OBSERVER_RECHECK ROW_SCREEN_ONLY'''.split()
    d['stages']=[[k,i+1] for i,k in enumerate(seq)];d['elapsed_ms']=len(seq)
    assert nominal(d)
    return d


class Exits(unittest.TestCase):
    def entry(self,run,stop_write_fail=False,optional_write_fail=False,optional_interrupt=False):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve();folder=t/'compatibility-receipt';folder.mkdir()
            out,log=StringIO(),StringIO();flush=Journal.flush;write=host.write_once
            def journal_flush(j):
                if stop_write_fail and j.data['state']=='STOPPED':raise DISK()
                return flush(j)
            def writer(path,data):
                if optional_interrupt and path.name=='marker-calibration.json':raise KeyboardInterrupt(PRIVATE)
                if optional_write_fail and path.name in ('marker-calibration.json','hosted-assessment.json'):raise DISK()
                return write(path,data)
            with patch.dict(host.os.environ,{'RUNNER_TEMP':str(t)}),patch.object(sys,'argv',['hosted_trace_check.py',str(t)]),\
                 patch.object(host,'run',side_effect=run),patch.object(Journal,'flush',journal_flush),\
                 patch.object(host,'write_once',side_effect=writer),redirect_stdout(out),redirect_stderr(log):
                rc=host.main()
            p=folder/'hosted-exit-diagnostics.json'
            detail=host.read(p) if p.exists() else None
            receipt=host.read(folder/'recorder-summary.json')
            self.assertNotIn(PRIVATE,json.dumps(detail)+log.getvalue()+out.getvalue())
            return rc,receipt,detail,json.loads(out.getvalue()),log.getvalue()

    def test_primary_timeout_survives_failed_final_write_and_optional_writes(self):
        def run(root,j):
            j.mark('RECORD_CHECK');raise Stop('TIMEOUT')
        rc,strict,detail,out,log=self.entry(run,True,True)
        self.assertEqual(rc,2)
        self.assertEqual(out['state'],'STOPPED')
        self.assertEqual(detail['primary_reason'],'TIMEOUT')
        self.assertEqual(detail['final_recorder_receipt'],'WRITE_FAILED')
        self.assertEqual({f['stage'] for f in detail['secondary_failures']},
                         {'FINAL_RECORDER_WRITE','MARKER_RECEIPT','ASSESSMENT_RECEIPT'})
        self.assertTrue(all(f['reason']=='NO_SPACE' for f in detail['secondary_failures']))
        self.assertEqual(strict['state'],'INCOMPLETE') # last valid bytes, not falsely final
        self.assertIn('reason=TIMEOUT; final receipt WRITE_FAILED',log)
        self.assertNotIn('Detailed receipt retained',log)

    def test_nominal_disk_file_without_final_memory_never_green(self):
        def forged(root,j):j.path.write_text(json.dumps(nominal_fixture()))
        rc,strict,detail,out,_=self.entry(forged)
        self.assertEqual(rc,2)
        self.assertEqual(strict['reason'],'CONFLICT')
        self.assertEqual(out['state'],'STOPPED')
        def valid(root,j):j.data=nominal_fixture();j.flush()
        rc,strict,detail,out,_=self.entry(valid)
        self.assertEqual(rc,0)
        self.assertTrue(nominal(strict))
        self.assertEqual(out['state'],'DIAGNOSTIC_ONLY')
        self.assertIsNone(detail)

    def native_entry(self,*,tool_timeout=True,postmark=False,teardown=False,stop_fail=False,dual_interrupt=False):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve();folder=t/'compatibility-receipt';folder.mkdir()
            kit=t/'keccak-mac-kit';(kit/'bin').mkdir(parents=True);(kit/'mac').mkdir()
            src=t/'smoke-result/01-W8-CPU_ONLY';src.mkdir(parents=True)
            (src/'probe').write_bytes(b'synthetic');(kit/'bin/probe').write_bytes(b'synthetic')
            (kit/'mac/Probe.swift').write_bytes((ROOT/'runtime/mac/Probe.swift').read_bytes())
            commit='synthetic';host.write_once(kit/'BUILD.json',dict(source_commit=commit,
                              binary_sha256=host.sha(src/'probe'),packages={'W8':'fixture'}))
            invokes=[];out,log=StringIO(),StringIO()
            def invoke(args,path,seconds):
                invokes.append(args)
                return dict(exit=None,reason='timeout',elapsed=150) if tool_timeout else dict(exit=7,elapsed=1)
            def observe(probe,mode,once,obsdir,calls,ping_attempts):
                try:record=once()
                except (OSError,ValueError,subprocess.TimeoutExpired):record=dict(exit=None,reason='observer_not_ready')
                if teardown:raise OSError(errno.EIO,PRIVATE)
                return record,dict(ready=True,tail_ping=False)
            census=Mock(side_effect=AssertionError('unexpected export'))
            modules={'verify_bundle':types.SimpleNamespace(verify=lambda _:None),
                     'report':types.SimpleNamespace(binding=lambda _:(dict(label='W8',policy='CPU_ONLY',package_sha256='fixture'),'fixture'),
                         check_calls=lambda *args:[]),
                     'record':types.SimpleNamespace(invoke=invoke,census=census,summarize=lambda _:None)}
            mark=hp.HostedJournal.mark;flush=Journal.flush;finish=DualPaths.finish
            def report_mark(j,stage):
                if postmark and stage=='OBSERVER_TAIL':raise DISK()
                return mark(j,stage)
            def report_flush(j):
                if stop_fail and j.data['state']=='STOPPED':raise DISK()
                return flush(j)
            def dual_finish(dual,*args,**kwargs):
                if dual_interrupt:raise KeyboardInterrupt(PRIVATE)
                return finish(dual,*args,**kwargs)
            with patch.dict(sys.modules,modules),patch.dict(host.os.environ,{'RUNNER_TEMP':str(t),'GITHUB_SHA':commit}),\
                 patch.object(sys,'argv',['hosted_trace_check.py',str(t)]),patch.object(sys,'path',list(sys.path)),\
                 patch.object(host.platform,'system',return_value='Darwin'),patch.object(host.platform,'machine',return_value='arm64'),\
                 patch.object(host.os,'geteuid',return_value=501),patch.object(host.runner,'require_vm'),\
                 patch.object(host.sp,'check_output',side_effect=['Core ML\n','OS Signpost\n','--instrument\n']),\
                 patch.object(stream_v2,'run',side_effect=observe),patch.object(hp.HostedJournal,'mark',report_mark),\
                 patch.object(Journal,'flush',report_flush),patch.object(DualPaths,'finish',dual_finish),\
                 redirect_stdout(out),redirect_stderr(log):
                rc=host.main()
            self.assertEqual(rc,2)
            self.assertEqual(len(invokes),1);census.assert_not_called()
            self.assertNotIn(PRIVATE,log.getvalue()+out.getvalue())
            receipt=host.read(folder/'recorder-summary.json')
            detail=host.read(folder/'hosted-exit-diagnostics.json')
            return receipt,detail

    def test_post_record_mark_cannot_replace_actual_parent_timeout(self):
        strict,detail=self.native_entry(postmark=True)
        self.assertEqual(strict['reason'],'TIMEOUT')
        self.assertEqual(strict['record_result'],'timeout')
        self.assertEqual(detail['primary_reason'],'TIMEOUT')
        self.assertIn({'stage':'RECORD_CALLBACK','reason':'NO_SPACE'},detail['secondary_failures'])

    def test_teardown_alone_keeps_native_nonzero_and_timeout(self):
        for timeout in (False,True):
            with self.subTest(timeout=timeout):
                strict,detail=self.native_entry(tool_timeout=timeout,teardown=True)
                self.assertEqual(strict['reason'],'TIMEOUT' if timeout else 'RECORD_FAILED')
                self.assertEqual(detail['primary_reason'],strict['reason'])
                self.assertIn({'stage':'OBSERVER_LIFECYCLE','reason':'IO'},detail['secondary_failures'])

    def test_simultaneous_callback_teardown_dual_and_final_write_failures(self):
        strict,detail=self.native_entry(postmark=True,teardown=True,stop_fail=True,dual_interrupt=True)
        self.assertEqual(detail['primary_reason'],'TIMEOUT')
        self.assertEqual(detail['final_recorder_receipt'],'WRITE_FAILED')
        self.assertEqual({x['stage'] for x in detail['secondary_failures']},
                         {'RECORD_CALLBACK','OBSERVER_LIFECYCLE','DUAL_FINALIZATION','FINAL_RECORDER_WRITE'})

    def test_exact_workflow_shell_status_propagation(self):
        # Execute all three actual shell bodies. No PyYAML dependency in
        # the Mac kit. Fake only the recorder and diagnostic-notice commands.
        import os
        workflow=(ROOT.parent/'.github/workflows/physical-mac-kit.yml').read_text()
        self.assertEqual(workflow.count('physical-mac/hosted_trace_check.py'),1)
        self.assertNotIn('continue-on-error',workflow)
        self.assertIn('if: ${{ always() && inputs.trace_calibration }}',workflow.split('  strict-recording:',1)[1].split('  static-audit:',1)[0])
        def body(name):
            raw=workflow.split('      - name: '+name,1)[1].split('        run: |\n',1)[1]
            return '\n'.join(
                line[10:] for line in raw.split('\n      - ',1)[0].split('\n  static-audit:',1)[0].split('\n  strict-recording:',1)[0].splitlines())
        capture=body('Calibrate Instruments on a single known CPU-only control')
        hosted=body('Require hosted CPU outputs and process-linked markers')
        strict=body('Enforce original recorder exit')
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'keccak-venv/bin/python';p.parent.mkdir(parents=True)
            p.write_text('#!/bin/bash\ncase "$2" in\n*hosted_trace_check.py) exit "$REC" ;;\n*recorder_notice.py) exit "$NOTICE" ;;\nesac\nexit 99\n')
            p.chmod(0o700)
            output=Path(tmp)/'output';summary=Path(tmp)/'summary'
            env=dict(os.environ,RUNNER_TEMP=tmp,GITHUB_OUTPUT=str(output),GITHUB_STEP_SUMMARY=str(summary))
            def execute(script,**kwargs):
                return subprocess.run(['/bin/bash','-e','-o','pipefail','-c',script],env=dict(env,**kwargs)).returncode
            for rc,notice in ((2,0),(2,7),(0,7),(130,0),(1,0),(255,2)):
                output.write_text('')
                self.assertEqual(execute(capture,REC=str(rc),NOTICE=str(notice)),0)
                self.assertEqual(output.read_text(),f'strict_rc={rc}\n')
                env.update(PRIOR='success',CAPTURE='success',STRICT_RC=str(rc),NOMINAL='true' if rc==0 else '',
                           VOTE='structured_at_2' if rc==2 else '')
                self.assertEqual(execute(hosted),0 if rc==2 else 1)
                self.assertEqual(execute(strict),rc)
            env.update(CAPTURE='success',STRICT_RC='0',NOMINAL='true',VOTE='structured_at_0')
            self.assertEqual((execute(hosted),execute(strict)),(0,0))
            self.assertEqual((execute(hosted,PRIOR='cancelled'),execute(strict,PRIOR='cancelled')),(1,1))
            self.assertEqual((execute(hosted,PRIOR='failure'),execute(strict,PRIOR='failure')),(1,0))
            for rc,signal,nominal,state in (('2','','','success'),('2','structured_at_2','','skipped'),
                 ('0','','','success'),('0','','true','failure'),('0','structured_at_2','true','success'),
                 ('','','','skipped'),('256','','','success'),('00','','true','success'),('2;exit 0','','','success')):
                env.update(CAPTURE=state,STRICT_RC=rc,NOMINAL=nominal,VOTE=signal)
                self.assertNotEqual(execute(hosted),0)
                self.assertNotEqual(execute(strict),0)
            self.assertIn('Strict recording failed',summary.read_text())
            self.assertIn('Hosted VM compatibility',summary.read_text())

    def test_optional_interruption_does_not_mask_primary_or_create_green(self):
        def stopped(root,j):j.mark('RECORD_CHECK');raise Stop('TIMEOUT')
        rc,strict,detail,out,_=self.entry(stopped,optional_interrupt=True)
        self.assertEqual((rc,strict['reason'],detail['primary_reason']),(2,'TIMEOUT','TIMEOUT'))
        self.assertIn({'stage':'MARKER_RECEIPT','reason':'INTERRUPTED'},detail['secondary_failures'])
        def valid(root,j):j.data=nominal_fixture();j.flush()
        rc,strict,detail,out,_=self.entry(valid,optional_interrupt=True)
        self.assertEqual((rc,strict['reason'],detail['primary_reason']),(2,'INTERRUPTED','INTERRUPTED'))
        self.assertEqual(out['state'],'STOPPED')

    def test_observer_explicit_cleanup_fault_never_passes_replay(self):
        from test_hosted_completion_frame import fixture
        for key,value in (('cleanup_issues',['DRAIN_ERROR']),('drain_failure','READ_OR_WRITE')):
            with self.subTest(key=key),tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp);index,receipt=fixture(d,b'{"count":68,"dropped":0}\n')
                self.assertEqual(host.check_stream(d,index,receipt),64)
                # Independent failure flag, even if a buggy producer omitted
                # its primary failure string. Raw cohort bytes unchanged.
                index['observer'][key]=value
                progress={}
                with self.assertRaises(ValueError):host.check_stream(d,index,receipt,progress=progress)
                self.assertEqual(progress['raw_gate'],'LIVE_FLAGS')

    def test_initial_journal_write_failure_is_bounded_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve();(t/'compatibility-receipt').mkdir()
            out,log=StringIO(),StringIO()
            with patch.dict(host.os.environ,{'RUNNER_TEMP':str(t)}),patch.object(sys,'argv',['hosted_trace_check.py',str(t)]),\
                 patch.object(Journal,'flush',side_effect=DISK()),redirect_stdout(out),redirect_stderr(log):
                self.assertEqual(host.main(),2)
            self.assertIn('initialization failed; reason=NO_SPACE',log.getvalue())
            self.assertNotIn(PRIVATE,log.getvalue())
            self.assertFalse((t/'compatibility-receipt/recorder-summary.json').exists())
