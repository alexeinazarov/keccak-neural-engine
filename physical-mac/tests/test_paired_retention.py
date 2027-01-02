"""Portable paired-control replay. No native recorder, workload or network."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_one_transport as original
import observer_census
import stream_v2
import telemetry_diag

r=original.r


class PairedRetention(unittest.TestCase):
    def fixture(self,*,framed=False,**options):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d=Path(tmp.name)
        idx,receipt=original.Transport().fixture(d,**options)
        if framed:
            raw=d/'observer-private/observer-private.ndjson'
            header=('Filtering the log data using '+stream_v2.PRED+'\n').encode()
            self.assertEqual(len(raw.read_bytes().splitlines()),76)
            raw.write_bytes(header+raw.read_bytes()+b'\n{"finished":1,"count":76}\n')
            idx['observer_files'][raw.name]=r.sha(raw)
        return d,idx,receipt

    def stop(self,args,error,reason,verbose=True):
        d,idx,rec=args
        out,err=StringIO(),StringIO()
        with redirect_stdout(out),redirect_stderr(err),self.assertRaisesRegex(error,reason):
            r.screen_and_retain(d,idx,rec,verbose)
        self.assertEqual(out.getvalue(),'')
        path=d/'private-xml-screen.json'
        self.assertEqual(path.stat().st_mode&0o077,0)
        for text in (path.read_text(),err.getvalue()):
            for secret in (str(d),rec['capture'],'a'*32,'b'*32,stream_v2.PRED,'signpostEvent','secret'):
                self.assertNotIn(secret,text)
        if not verbose:self.assertEqual(err.getvalue(),'')
        return r.read(path),err.getvalue()

    def test_frame_is_not_accepted_but_xml_survives(self):
        for verbose in (False,True):
            d,idx,rec=self.fixture(framed=True)
            census=observer_census.observe(d,idx,rec,paired=True)
            self.assertEqual(census['malformed_lines'],2)
            self.assertEqual(sum(g['matched'] for g in census['groups'].values()),76)
            self.assertEqual(census['state'],'UNRESOLVED')
            screen,text=self.stop((d,idx,rec),ValueError,'invalid observer JSON|line 1 column 1',verbose)
            self.assertEqual(screen['observer_failure'],'RAW_REPLAY')
            self.assertEqual(screen['binding'],'LITERALS_ONLY')
            self.assertEqual(screen['placement'],'UNRESOLVED')
            self.assertEqual(screen['literal_locations'],72)
            self.assertEqual({k:v['marker_distinct'] for k,v in screen['per_mode'].items()},
                             dict(cpu=4,gpu=4,predict=64))
            if verbose:
                self.assertIn('Independent XML counts cannot qualify transport',text)
                self.assertIn('72 locations, 72 distinct rows',text)

    def test_both_failures_visible_and_observer_remains_primary(self):
        args=self.fixture(alien=True,duplicate=True)
        screen,text=self.stop(args,ValueError,'observer cohort order or identity unresolved')
        self.assertEqual(screen['observer_failure'],'COHORT')
        self.assertEqual(screen['xml_status'],'LITERAL_GAP')
        self.assertEqual(screen['per_mode']['gpu']['marker_duplicates'],1)
        self.assertIn('73 locations',text)
        self.assertIn('LITERAL_GAP',text)
        d,idx,rec=self.fixture()
        idx['observer']['failure']='secret'
        screen,_=self.stop((d,idx,rec),ValueError,'observer failed')
        self.assertEqual(screen['observer_failure'],'READINESS')
        self.assertEqual(screen['distinct_rows'],72)

    def test_unbound_observer_is_independent_but_unbound_xml_stops_first(self):
        d,idx,rec=self.fixture()
        idx['observer_files']['observer-private.ndjson']='0'*64
        screen,_=self.stop((d,idx,rec),ValueError,'observer digest')
        self.assertEqual(screen['distinct_rows'],72)
        d,idx,rec=self.fixture(framed=True)
        idx['tables'][0]['sha256']='0'*64
        with patch.object(stream_v2,'verify_raw') as replay:
            screen,text=self.stop((d,idx,rec),ValueError,'xml hash')
            replay.assert_not_called()
        self.assert_unverified(screen,text)

    def assert_unverified(self,screen,text):
        self.assertEqual(screen['binding'],'UNVERIFIED')
        self.assertEqual(screen['xml_status'],'INPUT_UNVERIFIED')
        self.assertFalse(set(screen)&{'literal_locations','distinct_rows','per_mode',
                                     'marker_tables_with_literals'})
        self.assertNotIn(' locations,',text)

    def test_stale_decoded_receipt_is_not_bound_even_if_python_equal(self):
        d,idx,rec=self.fixture(framed=True)
        rec['producer_pid']=True
        self.assertEqual(rec,r.read(d/'traced.json'))
        with patch.object(telemetry_diag,'screen') as scanner:
            screen,text=self.stop((d,idx,rec),ValueError,'invalid observer JSON|line 1 column 1')
            scanner.assert_not_called()
        self.assert_unverified(screen,text)

    def test_files_changed_during_scan_invalidate_all_counts(self):
        real=telemetry_diag.screen
        for name in ('table-0.xml','toc.xml','traced.json'):
            for framed,duplicate in ((True,False),(False,False),(False,True)):
                with self.subTest(name=name,framed=framed,duplicate=duplicate):
                    d,idx,rec=self.fixture(framed=framed,duplicate=duplicate)
                    def edit(*args,**kwargs):
                        result=real(*args,**kwargs)
                        with (d/name).open('ab') as stream:stream.write(b' ')
                        return result
                    error,reason=((ValueError,'invalid observer JSON|line 1 column 1') if framed else
                                  (ValueError,'trace marker literals unresolved' if duplicate else 'changed during screen'))
                    with patch.object(telemetry_diag,'screen',side_effect=edit):
                        screen,text=self.stop((d,idx,rec),error,reason)
                    self.assert_unverified(screen,text)

    def test_reusing_diagnostic_cannot_retain_another_session(self):
        report={}
        self.assertEqual(r.inspect_transport(*self.fixture(),diagnostic=report),64)
        self.assertEqual(report['distinct_rows'],72)
        d,idx,rec=self.fixture()
        idx['toc_sha256']='a'*64
        with self.assertRaisesRegex(ValueError,'missing trace or TOC'):
            r.inspect_transport(d,idx,rec,diagnostic=report)
        self.assert_unverified(report,'')

    def test_observer_changes_during_xml_scan_do_not_discard_xml(self):
        real=telemetry_diag.screen
        for name in ('observer-private.ndjson','observer-private.err','observer-tokens.json','unexpected'):
            with self.subTest(name=name):
                d,idx,rec=self.fixture()
                def edit(*args,**kwargs):
                    result=real(*args,**kwargs)
                    with (d/'observer-private'/name).open('ab') as stream:stream.write(b' ')
                    return result
                with patch.object(telemetry_diag,'screen',side_effect=edit):
                    screen,text=self.stop((d,idx,rec),ValueError,'observer inventory changed')
                self.assertEqual(screen['observer_failure'],'FINAL_INVENTORY')
                self.assertEqual(screen['distinct_rows'],72)
                self.assertIn('FINAL_INVENTORY',text)

    def test_cancellation_and_diagnostic_faults(self):
        args=self.fixture()
        with patch.object(stream_v2,'verify_raw',side_effect=KeyboardInterrupt), \
             patch.object(telemetry_diag,'screen') as scanner:
            with self.assertRaises(KeyboardInterrupt):r.inspect_transport(*args,diagnostic={})
            scanner.assert_not_called()
        args=self.fixture(framed=True)
        with patch.object(telemetry_diag,'screen',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt) as raised:r.screen_and_retain(*args)
        self.assertIsInstance(raised.exception.__context__,ValueError)
        self.assertEqual(r.read(args[0]/'private-xml-screen.json')['xml_status'],'INTERRUPTED')
        args=self.fixture(framed=True)
        with patch.object(telemetry_diag,'screen',side_effect=OSError('secret')):
            screen,text=self.stop(args,ValueError,'invalid observer JSON|line 1 column 1')
        self.assertEqual(screen['xml_status'],'SCREEN_FAILED')
        self.assertNotIn('per_mode',screen)
        args=self.fixture(framed=True)
        with patch.object(r,'write_once',side_effect=OSError('secret')),redirect_stderr(StringIO()) as err:
            with self.assertRaises(ValueError):r.screen_and_retain(*args)
        self.assertIn('original marker failure retained',err.getvalue())
        self.assertNotIn('secret',err.getvalue())

    def test_record_main_private_only(self):
        # Replace native setup/capture only. Real argument parsing, screen,
        # exception routing and validated public stop receipt.
        args=self.fixture(framed=True)
        kit=args[0]/'kit';home=args[0]/'home';home.mkdir()
        (kit/'bin').mkdir(parents=True)
        (kit/'bin/probe').write_bytes(b'inert')
        (kit/'combined.tracetemplate').write_bytes(b'inert')
        source='f'*40
        r.write_once(kit/'BUILD.json',dict(source_commit=source,
                     binary_sha256=r.sha(kit/'bin/probe'),control_template_sha256=r.sha(kit/'combined.tracetemplate')))
        def replay(work,build,*,traced,phase,verbose):
            self.assertTrue(traced and verbose)
            phase[0]='MARKER_CHECK'
            r.screen_and_retain(*args,verbose=verbose)
            self.fail('unexpected transport success')
        old_umask=os.umask(0o077)
        self.addCleanup(os.umask,old_umask)
        out,err=StringIO(),StringIO()
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ,{},clear=True))
            for obj,name,val in [(r,'ROOT',kit),(r.panel,'RELOCATED',True),
                    (r.sys,'platform','darwin'),(r.platform,'machine',lambda:'arm64'),
                    (r.sys,'version_info',(3,12,0)),(os,'geteuid',lambda:1000),
                    (r,'verify',lambda path:None),(r.sys.stdin,'isatty',lambda:True),
                    (r,'private_base',lambda path:path.resolve()),(Path,'home',lambda:home),(r.shutil,'disk_usage',lambda p:SimpleNamespace(free=6*1024**3)),
                    (r,'plan_panel',lambda path:None),(r,'controls',replay)]:
                stack.enter_context(patch.object(obj,name,val))
            stack.enter_context(patch('builtins.input',return_value='RECORD'))
            with redirect_stdout(out),redirect_stderr(err):
                self.assertEqual(r.main(['--record','--vvv']),2)
        work,=home.iterdir()
        self.assertEqual(r.read(work/'return.json'),r.outbound(source,True,stopped='MARKER_CHECK'))
        self.assertRegex((work/'private-error.txt').read_text(),'invalid observer JSON|line 1 column 1')
        self.assertIn('72 locations',err.getvalue())
        self.assertNotIn('72 locations',out.getvalue())
        self.assertNotIn(args[2]['capture'],out.getvalue()+err.getvalue())
