"""Portable adversarial tests of discovery and CPU probe routing, not Apple validation."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE/'runtime/mac'))
import native_tooling as n

class NativeToolingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
    def tearDown(self):
        self.tmp.cleanup()
    def fixture(self, **overrides):
        values = {'macos':'26.2','build':'25C56','chip':'Apple M5 Pro','model':'Mac17,2',
                  'virtual':'0','xcode':'Xcode 26.2','xctrace':'/private/alexey/xctrace',
                  'developer-dir':'/private/alexey/Xcode.app','templates':'== Templates ==\nProcessor Trace\nCore ML\nMetal System Trace\nTime Profiler',
                  'instruments':'private path: /private/alexey',
                  'record-help':'--template --output --time-limit --launch --target-stdout',
                  'export-help':'--input --output --toc',
                  'powermetrics-help':'usage'}
        values.update(overrides)
        d = self.root/('fixture-'+str(len(list(self.root.iterdir()))));d.mkdir()
        records = {}
        for key in n.COMMANDS:
            value = values.get(key)
            if value is None:
                records[key] = {'status':'nonzero'}
            else:
                p=d/(key+'.txt');p.write_text(value)
                records[key]={'status':'ok','sha256':n.sha(p)}
        return d, records
    def summary(self, **overrides):
        scope=overrides.pop('scope','physical-candidate')
        d,r=self.fixture(**overrides)
        return n.summarize(d,r,'Darwin','arm64',scope)
    def test_plausible_m5_only_advertised(self):
        s=self.summary()
        self.assertTrue(s['processor_trace']['ready_for_supervised_probe'])
        self.assertFalse(s['processor_trace']['qualified'])
        self.assertEqual(s['placement'],'NOT DEMONSTRATED')
        self.assertNotIn('alexey',json.dumps(s))
        self.assertNotIn('private path',json.dumps(s))
    def test_only_allowlisted_guest_topology(self):
        s=self.summary(**{'logical-cpus':'3','physical-cpus':'3','memory-bytes':'7516192768','virtual':'1','scope':'hosted-virtual'})
        self.assertEqual(s['exposed_topology']['logical_cpu_count'],3)
        self.assertEqual(s['exposed_topology']['physical_cpu_count_reported'],3)
        self.assertEqual(s['exposed_topology']['memory_bytes_reported'],7516192768)
        self.assertEqual(s['exposed_topology']['virtual_flag_reported'],1)
        self.assertFalse(s['processor_trace']['qualified'])
        bad=self.summary(**{'logical-cpus':'abc/private','physical-cpus':'0','memory-bytes':'99999999999999999999','virtual':None})
        self.assertIsNone(bad['exposed_topology']['logical_cpu_count'])
        self.assertIsNone(bad['exposed_topology']['physical_cpu_count_reported'])
        self.assertIsNone(bad['exposed_topology']['memory_bytes_reported'])
        self.assertIsNone(bad['exposed_topology']['virtual_flag_reported'])
        self.assertNotIn('abc/private',json.dumps(bad))
        self.assertFalse(bad['processor_trace']['ready_for_supervised_probe'])
        self.assertEqual(bad['host_classification'],'unresolved')
    def test_vm_never_ready_even_m5_and_valid_template(self):
        for fields in ({'scope':'hosted-virtual'},{'virtual':'1'},{'model':'VirtualMac2,1'},{'chip':'Apple M5 Pro (Virtual)'}):
            with self.subTest(fields=fields):
                s=self.summary(**fields)
                self.assertEqual(s['host_classification'],'hosted-or-reported-virtual')
                self.assertFalse(s['processor_trace']['ready_for_supervised_probe'])
    def test_missing_unknown_and_older_tools_refuse(self):
        for fields in ({'chip':'Apple M1'},{'chip':None},{'model':None},{'macos':'15.3'},
                       {'macos':'invalid'},{'templates':None},{'templates':'Processor Trace (custom)'},
                       {'templates':'A description of Processor Trace'},{'record-help':'--template --output'},
                       {'export-help':'--input --output --toc-other'}):
            with self.subTest(fields=fields):
                self.assertFalse(self.summary(**fields)['processor_trace']['ready_for_supervised_probe'])
    def test_modified_logged_inventory_refused(self):
        d,r=self.fixture()
        (d/'templates.txt').write_text('Processor Trace')
        s=n.summarize(d,r,'Darwin','arm64','physical-candidate')
        self.assertFalse(s['processor_trace']['ready_for_supervised_probe'])
        self.assertIsNone(s['processor_trace']['template_advertised'])
    def test_non_macos_does_not_run_tools(self):
        with patch.object(n.platform,'system',return_value='Linux'),patch.object(n,'run') as run:
            s=n.inventory(self.root/'inventory','physical-candidate')
        run.assert_not_called()
        self.assertFalse(s['processor_trace']['ready_for_supervised_probe'])
        self.assertEqual(s['host_classification'],'unresolved')
    def test_toc_reject_empty_wrong_and_entities(self):
        p=self.root/'toc.xml'
        for data in ('<trace-toc/>','<bad><run><data><table schema="x"/></data></run></bad>',
                     '<trace-toc><run><data><table/></data></run></trace-toc>',
                     '<!DOCTYPE trace-toc [<!ENTITY x "x">]><trace-toc/>','corrupt'):
            p.write_text(data)
            self.assertIsNone(n.toc_census(p))
        p.write_text('<trace-toc><run><data><table schema="synthetic"/></data></run></trace-toc>')
        self.assertEqual(n.toc_census(p)['table_count'],1)
    def test_cpu_probe_refuses_ci_and_unready(self):
        s=self.summary()
        d=self.root/'ci';d.mkdir()
        with patch.dict(os.environ,{'CI':'true'}),patch.object(n,'run') as run:
            r=n.cpu_probe(d,s)
        run.assert_not_called()
        self.assertEqual(r['status'],'prerequisite_or_context_blocked')
        d=self.root/'unready';d.mkdir()
        with patch.object(n,'run') as run:
            r=n.cpu_probe(d,self.summary(chip='Apple M1'))
        run.assert_not_called()
        self.assertFalse(r['qualified'])
    def test_probe_transport_never_equals_qualification(self):
        for fault in ('none','record','stdout','toc','substitute'):
            with self.subTest(fault=fault):
                d=self.root/('capture-'+fault);d.mkdir()
                s=self.summary();calls=[]
                def fake(argv,log,timeout=15):
                    calls.append(argv)
                    log.write_text('synthetic')
                    if log.name=='compile.txt':
                        (d/'cpu-control').write_text('synthetic binary')
                    elif log.name=='untraced.txt':
                        log.write_text(n.EXPECTED)
                    elif log.name=='record.txt':
                        if fault=='record':return {'status':'nonzero','exit':1}
                        (d/'cpu.trace').mkdir()
                        (d/'traced-stdout.txt').write_text(n.EXPECTED if fault!='stdout' else 'wrong')
                        if fault=='substitute':(d/'cpu-control').write_text('different bytes')
                    elif log.name=='export.txt':
                        (d/'toc.xml').write_text('<trace-toc><run><data><table schema="synthetic"/></data></run></trace-toc>' if fault!='toc' else '<trace-toc/>')
                    return {'status':'ok','exit':0}
                with patch.dict(os.environ,{},clear=True),patch.object(n.os,'geteuid',return_value=501),patch.object(n.shutil,'disk_usage',return_value=type('Disk',(),{'free':6*1024**3})()),patch.object(n,'run',side_effect=fake):
                    r=n.cpu_probe(d,s)
                self.assertFalse(r['qualified'])
                self.assertEqual(r['placement'],'NOT DEMONSTRATED')
                self.assertEqual(r['status'],{'none':'capture_retained_semantic_review_required','record':'record_failed_or_permission_refused','stdout':'traced_control_output_missing_or_wrong','toc':'trace_toc_unavailable','substitute':'traced_control_output_missing_or_wrong'}[fault])
                self.assertFalse(any('sudo' in a for a in calls))
    @unittest.skipUnless(shutil.which('cc'),'C compiler unavailable')
    def test_actual_portable_cpu_control_arithmetic(self):
        src=self.root/'control.c';src.write_text(n.CONTROL)
        exe=self.root/'control'
        subprocess.run(['cc','-g','-O0','-fno-inline','-std=c11',str(src),'-o',str(exe)],check=True)
        self.assertEqual(subprocess.check_output([str(exe)],text=True).strip(),n.EXPECTED)
    def test_cli_rejects_hosted_capture_before_creation(self):
        d=self.root/'refused'
        with self.assertRaises(SystemExit) as exc:
            n.main(['--out',str(d),'--scope','hosted-virtual','--capture-cpu'])
        self.assertEqual(exc.exception.code,2);self.assertFalse(d.exists())

if __name__=='__main__':unittest.main()
