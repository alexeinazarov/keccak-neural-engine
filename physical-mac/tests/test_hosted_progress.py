"""Actual hosted entry and census with only synthetic tool and clock doubles."""
from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import hosted_trace_check as host
import hosted_progress as hp
from telemetry_diag import Journal,Stop
# record.census itself has no model dependency. Import the exact source
# without loading the unrelated device/torch module on the portable runner.
import importlib.util
import types
spec=importlib.util.spec_from_file_location('progress_record_fixture',ROOT/'runtime/mac/record.py')
record=importlib.util.module_from_spec(spec)
with patch.dict(sys.modules,{'device':types.SimpleNamespace(
        sha=host.sha,dump=None,read=host.read,tree=None)}):
    spec.loader.exec_module(record)

class Clock:
    def __init__(self):self.value=0.0
    def __call__(self):return self.value
    def advance(self,seconds=2):self.value+=seconds

class Broken:
    def __init__(self,flush_failure=False):
        self.flush_failure=flush_failure;self.attempts=0
    def write(self,text):
        self.attempts+=1
        if not self.flush_failure:raise BrokenPipeError('PRIVATE')
        return len(text)
    def flush(self):raise ValueError('PRIVATE')

class CountingSink(StringIO):
    def __init__(self):super().__init__();self.flushes=0
    def flush(self):self.flushes+=1;super().flush()


class Console(unittest.TestCase):
    def run_entry(self,kind):
        clock=Clock();calls=[]
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve()
            (t/'compatibility-receipt').mkdir()
            d=t/'trace-calibration-private';d.mkdir()
            trace=d/'activity.trace';trace.mkdir()
            sink=CountingSink() if kind=='live' else Broken(kind=='flush')
            cls=hp.HostedJournal
            def factory(path,*,sink):
                if kind=='plain':
                    # Use the original journal; allow only the added console hook.
                    base=Journal(path,clock=clock)
                    base.finish_console=lambda _:None
                    return base
                return cls(path,sink=actual_sink,clock=clock)
            actual_sink=sink
            def invoke(args,log,limit):
                # Before the native-tool stand-in is invoked, live start must
                # already have been flushed, rather than replayed at the end.
                calls.append(args[2])
                output=Path(args[args.index('--output')+1])
                if '--toc' in args:
                    output.write_text('<trace-toc><run number="1"><data>'
                        '<table schema="os-signpost"/><table schema="PRIVATE-hidden"/>'
                        '<table schema="coreml-os-signpost"/><table schema="time-profile"/>'
                        '</data></run></trace-toc>')
                    if kind=='live':self.assertIn('TOC_EXPORT:',sink.getvalue())
                else:
                    if kind=='live':
                        self.assertIn(f'Table {len(calls)-1}/3',sink.getvalue())
                        self.assertIn('exporting;',sink.getvalue())
                    selector=args[args.index('--xpath')+1]
                    output.write_text('<node><row>PRIVATE literal and paths</row></node>'
                                      if 'os-signpost"' in selector and 'coreml' not in selector else '<node/>')
                clock.advance(2)
                return dict(exit=0,elapsed=2)
            def run(root,j):
                j.mark('OBSERVER_START');j.mark('RECORD');j.mark('OBSERVER_TAIL')
                j.mark('VERIFY_OUTPUTS');j.mark('CENSUS')
                idx=record.census(d,trace,seconds=180,journal=j,profile='primary',secondary=150)
                self.assertEqual(len(idx['tables']),4)
                self.assertEqual(sum(r['status']=='outside_filter' for r in idx['tables']),1)
                j.mark('COREML_ROWS')
                raise Stop('NO_COREML_ROWS')
            out=StringIO()
            # Native entry actions, trace bytes and monotonic clock are fixture-only;
            # actual Journal/census logic and main's error/JSON path are untouched.
            with patch.object(host,'run',side_effect=run),patch.dict(host.os.environ,{'RUNNER_TEMP':str(t)}), \
                 patch.object(sys,'argv',['hosted_trace_check.py',str(t)]),patch.object(hp,'HostedJournal',side_effect=factory), \
                 patch.object(record,'invoke',side_effect=invoke),patch.object(record.time,'monotonic',clock), \
                 patch.object(record.shutil,'disk_usage',return_value=type('Disk',(),{'free':10*1024**3})()), \
                 redirect_stdout(out),redirect_stderr(StringIO()):
                self.assertEqual(host.main(),2)
            result=host.read(t/'compatibility-receipt/recorder-summary.json')
            self.assertEqual(json.loads(out.getvalue()),dict(phase='COREML_ROWS',state='STOPPED',transport='UNRESOLVED'))
            self.assertEqual(result['reason'],'NO_COREML_ROWS')
            self.assertEqual(len(calls),4)
            self.assertFalse((t/'compatibility-receipt/recorder-summary.next').exists())
            if kind=='live':
                text=sink.getvalue()
                for expected in ('PRECHECK:', 'RECORD:', 'OBSERVER_TAIL:', 'CENSUS:',
                     '4 instances; 3 selected export candidates, 1 not selected',
                     'Table 1/3 (os): exporting;', 'Table 2/3 (coreml): outcome=empty',
                     'Table 3/3 (cpu): outcome=empty','Selected outcomes 3/3, exports parsed 3',
                     'budget at admission','tool deadline','reason=NO_COREML_ROWS'):
                    self.assertIn(expected,text)
                self.assertGreaterEqual(sink.flushes,len(text.splitlines()))
                self.assertNotIn('PRIVATE',text)
                self.assertNotIn(str(t),text)
                self.assertNotIn('::',text)
            elif kind in ('broken','flush'):
                self.assertEqual(sink.attempts,1 if kind=='broken' else 2) # print writes line and newline
            return result,out.getvalue()

    def test_actual_main_and_census_stdout_json_unchanged(self):
        baseline=self.run_entry('plain')
        self.assertEqual(self.run_entry('live'),baseline)

    def test_broken_write_and_flush_do_not_change_receipt_or_rc(self):
        baseline=self.run_entry('plain')
        for kind in ('broken','flush'):
            with self.subTest(kind=kind):
                self.assertEqual(self.run_entry(kind),baseline)

    def test_unknown_stages_and_untrusted_fields_never_print(self):
        sink=CountingSink();clock=Clock()
        j=hp.HostedJournal(None,sink=sink,clock=clock)
        hostile='PRIVATE\n::error::secret\x1b[0m'
        for stage in ('',None,hostile,'TABLE_PARSE'):j.mark(stage)
        for values in ((True,1),(513,3),(3,4),(-1,0),(0,0)):
            j.selection(*values)
        j.item(dict(schema=hostile,toc_ordinal=1,instance=1,run='1',status=hostile,
                    bytes=hostile,tool_state=hostile,elapsed_ms=hostile))
        j.stop(Stop(hostile));j.finish_console(False)
        text=sink.getvalue()
        self.assertEqual(text.count('UNKNOWN_STAGE:'),1)
        self.assertIn('0 instances; 0 selected export candidates',text)
        self.assertIn('reason=INVALID',text)
        self.assertNotIn('PRIVATE',text)
        self.assertNotIn('::',text)
        self.assertNotIn('\x1b',text)
        self.assertNotIn('TABLE_PARSE:',text)

    def test_rate_and_hard_limits_reserve_terminal(self):
        sink=CountingSink();clock=Clock()
        j=hp.HostedJournal(None,sink=sink,clock=clock)
        j.selection(512,512)
        for i in range(1,513):
            if i>=6:clock.advance()
            row=dict(schema='os-signpost',toc_ordinal=i,instance=i,run='1',status='planned')
            j.item(row)
            j.outcome(dict(row,status='running',budget_left_ms=0,limit_ms=0))
            j.outcome(dict(row,status='rows',rows=1,elapsed_ms=20))
        self.assertEqual(len(j.data['tables']),512)
        self.assertEqual(len(j._finished),512)
        self.assertEqual(j._table_lines,hp.MAX_TABLE_LINES)
        text=sink.getvalue()
        self.assertIn('Table 1/512',text)
        self.assertNotIn('Table 2/512',text) # zero elapsed at second event
        for _ in range(100):j.mark('RECEIPT')
        self.assertEqual(j._stage_lines,hp.MAX_STAGE_LINES)
        j.stop(Stop('CONFLICT'));j.finish_console(False)
        lines=sink.getvalue().splitlines()
        self.assertLessEqual(len(lines),hp.MAX_STAGE_LINES+hp.MAX_TABLE_LINES+2)
        self.assertIn('End: stopped at RECEIPT; reason=CONFLICT',lines[-1])
        self.assertGreaterEqual(sink.flushes,len(lines))

    def test_reported_terminal_success_is_diagnostic_only(self):
        sink=CountingSink();j=hp.HostedJournal(None,sink=sink,clock=Clock())
        j.finish_console(True)
        self.assertIn('diagnostic-only receipt checked; transport and placement remain unresolved',sink.getvalue())
        plain=StringIO()
        with redirect_stderr(plain):
            base=Journal(None,clock=Clock())
            base.mark('CENSUS');base.selection(3,2);base.stop(Stop('CONFLICT'))
        self.assertEqual(plain.getvalue(),'')

if __name__=='__main__':unittest.main()
