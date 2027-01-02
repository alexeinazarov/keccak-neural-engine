"""Portable handoff tests; system and workload calls are inert fixtures."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'runtime/mac')]
import launch
import one_run
from commission_state import write_once


class Handoffs(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name)
        self.root=self.base/'kit'
        (self.root/'bin').mkdir(parents=True)
        (self.root/'bin/probe').write_text('inert')
        self.source='a'*40
        self.build=dict(source_commit=self.source,binary_sha256=hashlib.sha256(b'inert').hexdigest(),
                        packages={'ANEControl':'b'*64})
        (self.root/'BUILD.json').write_text(json.dumps(self.build))

    def test_legacy_exit_preserves_diagnostic_failure(self):
        for diagnostic_rc in (0,2,124,127):
            with self.subTest(diagnostic_rc=diagnostic_rc):
                out=self.base/f'legacy-{diagnostic_rc}'
                def fake(argv,log,env,*unused):
                    log.write_text('mocked subprocess')
                    return diagnostic_rc if 'record.py' in ' '.join(map(str,argv)) else 0
                with patch.object(launch,'ROOT',self.root),patch.object(launch,'invoke',side_effect=fake),patch.object(sys,'argv',['launch.py','--out',str(out),'--profile','pilot','--venv',str(self.base/'mock-venv'),'--trace-scope','pilot','--device-tag','mac-123456abcdef']),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()) as err:
                    rc=launch.main()
                run=json.loads((out/'run.json').read_text())
                values=[v for r in run['cells'] for v in r.get('diagnostics',{}).values()]
                self.assertGreater(len(values),0)
                self.assertEqual(set(values),{diagnostic_rc})
                self.assertEqual(rc,0 if diagnostic_rc==0 else 2)
                self.assertEqual('Incomplete diagnostics' in err.getvalue(),diagnostic_rc!=0)

    def test_noncombined_census_failure_blocks_recorder(self):
        fake=types.ModuleType('device')
        fake.sha=lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
        fake.dump=lambda p,obj:p.write_text(json.dumps(obj))
        fake.read=lambda p:json.loads(p.read_bytes())
        fake.tree=lambda p:None
        with patch.dict(sys.modules,{'device':fake}):
            spec=importlib.util.spec_from_file_location('record_exit_test',ROOT/'runtime/mac/record.py')
            rec=importlib.util.module_from_spec(spec);spec.loader.exec_module(rec)
        cases=[
            ('toc',dict(status='toc_failed',tables=[]),False),
            ('empty-toc',dict(status='no_tables_discovered',tables=[]),False),
            ('no-selected',dict(status='enumerated',tables=[dict(status='outside_filter')]),False),
            ('selected-failure',dict(status='enumerated',tables=[dict(status='rows'),dict(status='export_failed')]),False),
            ('time-omitted',dict(status='enumerated',tables=[dict(status='rows'),dict(status='time_omitted')]),False),
            ('partial-parse',dict(status='enumerated',tables=[dict(status='parse_failed')]),False),
            ('empty-selected',dict(status='enumerated',tables=[dict(status='empty')]),True),
            ('selected-ok',dict(status='enumerated',tables=[dict(status='rows'),dict(status='outside_filter')]),True),
            ('raised',OSError('synthetic census error'),False),
        ]
        for label,census,valid in cases:
            with self.subTest(label=label):
                cell=self.base/label;cell.mkdir()
                (cell/'binding.json').write_text('{}');(cell/'probe').write_text('inert')
                def fake_capture(args,log,seconds):
                    self.assertEqual(args[1:3],['xctrace','record'])
                    (cell/'CoreML/activity.trace').mkdir()
                    (cell/'CoreML/traced.json').write_text('{}')
                    return {'exit':0,'elapsed':0}
                options=dict(side_effect=census) if isinstance(census,Exception) else dict(return_value=census)
                with patch.object(rec,'invoke',side_effect=fake_capture),patch.object(rec,'census',**options),patch.object(sys,'platform','darwin'),patch.dict(os.environ,{'ANE_REVIEW_OBSERVER':'0'}),contextlib.redirect_stdout(io.StringIO()):
                    if isinstance(census,Exception):
                        with self.assertRaisesRegex(OSError,'synthetic census error'):
                            rec.record(cell,'predict','Core ML','CoreML')
                    else:
                        r=rec.record(cell,'predict','Core ML','CoreML')
                        self.assertIs(r['valid_record'],valid)
                index=json.loads((cell/'CoreML/index.json').read_text())
                self.assertIs(index['valid_record'],valid)
                self.assertIs(index['capture_valid'],True)
                self.assertEqual(index['export_status'],'SELECTED_COMPLETE' if valid else ('INCOMPLETE' if isinstance(census,Exception) else 'FAILED'))

    def test_screen_retention_does_not_replace_primary(self):
        def failed(d,idx,receipt,*,diagnostic):
            diagnostic['binding']='LITERALS_ONLY'
            raise ValueError('primary marker failure')
        with patch.object(one_run,'inspect_transport',side_effect=failed),patch.object(one_run,'write_once',side_effect=OSError('secondary storage error')),contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaisesRegex(ValueError,'primary marker failure'):
                one_run.screen_and_retain(self.base,{}, {})
        self.assertIn('original marker failure retained',err.getvalue())
        # Write failure without an earlier failure is still a blocker.
        def passed(d,idx,receipt,*,diagnostic):
            diagnostic['binding']='LITERALS_ONLY'
            return 64
        with patch.object(one_run,'inspect_transport',side_effect=passed),patch.object(one_run,'write_once',side_effect=OSError('required receipt write')):
            with self.assertRaisesRegex(OSError,'required receipt write'):
                one_run.screen_and_retain(self.base,{}, {})

    def test_finalization_failure_preserves_stop(self):
        home=self.base/'home';home.mkdir()
        def failed(work,build,*,traced,phase,verbose):
            phase[0]='MARKER_CHECK'
            raise ValueError('original marker failure')
        def fail_write(path,data):
            if path.name=='return.json':raise OSError('secondary return write failure')
            return write_once(path,data)
        # Native setup and home isolation are mocked; actual one_run main exception
        # and finalization paths, original private error and exit run unchanged.
        with patch.object(one_run,'ROOT',self.root),patch.object(one_run.panel,'RELOCATED',True),patch.object(sys,'platform','darwin'),patch.object(one_run.platform,'machine',return_value='arm64'),patch.object(os,'geteuid',return_value=1000),patch.object(sys,'version_info',(3,12,0)),patch.object(one_run,'verify'),patch.object(sys.stdin,'isatty',return_value=True),patch('builtins.input',return_value='CHECK'),patch.object(Path,'home',return_value=home),patch.object(one_run,'private_base',side_effect=lambda p:p.resolve()),patch.object(one_run.shutil,'disk_usage',return_value=types.SimpleNamespace(free=6*1024**3)),patch.object(one_run,'plan_panel'),patch.object(one_run,'controls',side_effect=failed),patch.object(one_run,'write_once',side_effect=fail_write),contextlib.redirect_stdout(io.StringIO()) as stdout,contextlib.redirect_stderr(io.StringIO()) as stderr:
            # Exercise the production host guard before isolating the mocked
            # physical test. Neither operation ever invokes real Mac controls.
            parent={key:os.environ.get(key) for key in ('CI','GITHUB_ACTIONS')}
            for flag in ('CI','GITHUB_ACTIONS'):
                with self.subTest(flag=flag),patch.dict(os.environ,{flag:'true'},clear=True):
                    with self.assertRaisesRegex(ValueError,'not a physical session'):
                        one_run.main(['--check'])
                    self.assertEqual(list(home.iterdir()),[])
            # Only the synthetic, already mocked unit fixture has this
            # isolated environment. The workflow and host guard are unchanged.
            with patch.dict(os.environ,{},clear=True):
                rc=one_run.main(['--check'])
            self.assertEqual(parent,{key:os.environ.get(key) for key in parent})
        self.assertEqual(rc,2)
        work,=list(home.iterdir())
        self.assertEqual((work/'private-error.txt').read_text(),'original marker failure')
        self.assertFalse((work/'return.json').exists())
        self.assertIn('STOPPED at MARKER_CHECK',stderr.getvalue())
        self.assertNotIn('secondary return write failure',stderr.getvalue())
        self.assertNotIn('Share only if approved',stdout.getvalue())


if __name__=='__main__':unittest.main()
