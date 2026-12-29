"""Synthetic state/transaction experiments; no Apple events or physical claim."""
import json, tempfile, unittest, sys
from pathlib import Path
from unittest.mock import patch
BASE=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(BASE/'runtime/mac'),str(BASE)]
import commission_state as s
from host_fields import normalize_cpufamily

class StateTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name).resolve();r=self.root
        (r/'journal').mkdir();(r/'BUILD.json').write_text(json.dumps({'source_commit':'a'*40}));(r/'combined.tracetemplate').write_text('synthetic')
        s.write_once(r/'run.json',{'schema':s.SCHEMA,'run_id':'synthetic','source_commit':'a'*40,'tool_inventory':{'BUILD.json':s.sha(r/'BUILD.json')},'build_sha256':s.sha(r/'BUILD.json'),'template_sha256':s.sha(r/'combined.tracetemplate'),'placement':'NOT DEMONSTRATED','plan':[{'label':'ANEControl','directory':s.CONTROL,'policy':'CPU_AND_NE'},{'label':'V32','directory':s.TARGET,'policy':'CPU_AND_NE'}]})
    def tearDown(self):self.tmp.cleanup()
    def act(self,name):
        def action():
            c=self.root/(s.TARGET if name.endswith('v32') else s.CONTROL);c.mkdir(exist_ok=True)
            if name=='seal-controls':return s.files(self.root,c)
            f=c/(name+'.synthetic');f.write_text(name)
            return {f.relative_to(self.root).as_posix():s.sha(f)}
        return s.stage(self.root,name,action)
    def test_control_first(self):
        for stage in s.STAGES[1:]:
            with self.subTest(stage=stage),self.assertRaises(ValueError):self.act(stage)
        self.assertFalse((self.root/s.TARGET).exists())
    def test_complete_order_and_seal(self):
        for name in s.STAGES[:8]:self.act(name)
        self.assertEqual(s.prefix(self.root)[0],list(s.STAGES[:8]));self.assertTrue(s.controls_sealed(self.root));self.assertFalse((self.root/s.TARGET).exists())
        for name in s.STAGES[8:]:self.act(name)
        self.assertEqual(s.prefix(self.root)[0],list(s.STAGES))
        with self.assertRaises(ValueError):self.act('capture-v32')
    def test_interruption_never_replay(self):
        self.act('prepare-control')
        def fail():raise OSError('synthetic power failure')
        with self.assertRaises(OSError):s.stage(self.root,'capture-cpu',fail)
        self.assertEqual(s.prefix(self.root)[1],'capture-cpu')
        for name in ('capture-cpu','review-cpu','prepare-v32'):
            with self.assertRaises(ValueError):self.act(name)
    def test_mutated_evidence_and_template(self):
        self.act('prepare-control');p=self.root/s.CONTROL/'prepare-control.synthetic';p.write_text('mutated')
        with self.assertRaises(ValueError):self.act('capture-cpu')
        p.write_text('prepare-control');(self.root/'combined.tracetemplate').write_text('other')
        with self.assertRaises(ValueError):s.prefix(self.root)
    def test_unsealed_extra_file(self):
        for n in s.STAGES[:8]:self.act(n)
        (self.root/s.CONTROL/'extra').write_text('unknown')
        with self.assertRaises(ValueError):s.controls_sealed(self.root)
    def test_foreign_completion(self):
        self.act('prepare-control');start,done=s.paths(self.root,'prepare-control');v=s.read(done);v['session']='other';done.write_text(json.dumps(v))
        with self.assertRaises(ValueError):s.prefix(self.root)
    def test_concurrent_writer(self):
        with s.exclusive(self.root):
            with self.assertRaises(ValueError):self.act('prepare-control')
        self.act('prepare-control')
    def test_path_escape(self):
        with self.assertRaises(ValueError):s.verify_inventory(self.root,{'../outside':'0'*64})
        f=self.root/'link';f.symlink_to(self.root/'BUILD.json')
        with self.assertRaises(ValueError):s.verify_inventory(self.root,{'link':s.sha(self.root/'BUILD.json')})
    def test_file_added_before_review(self):
        c=self.root/s.CONTROL;c.mkdir();d=c/'Combined';d.mkdir();(d/'xml').write_text('capture');a=s.files(self.root,d,skip_reviews=True)
        (d/'review.json').write_text('manual');self.assertEqual(a,s.files(self.root,d,skip_reviews=True));self.assertNotEqual(a,s.files(self.root,d))
    def test_cpufamily(self):
        for a,b in [(None,None),('0','0'),('4294967295','4294967295'),('-1','4294967295'),('-2147483648','2147483648')]:self.assertEqual(normalize_cpufamily(a),b)
        for a in ('-2147483649','4294967296','x',' 1','+1',''):
            with self.subTest(a=a),self.assertRaises(ValueError):normalize_cpufamily(a)

class LauncherEntryTests(unittest.TestCase):
    def test_explicit_control_init_no_target_and_missing_ld_refusal(self):
        import commission as c
        with tempfile.TemporaryDirectory() as t:
            base=Path(t).resolve();kit=base/'kit';kit.mkdir();(kit/'bin').mkdir();(kit/'bin/probe').write_text('never execute synthetic binary')
            template=base/'selected.tracetemplate';template.write_text('synthetic')
            obs=kit/'build-observation.json';b=kit/'BUILD.json'
            (kit/'mac').mkdir();(kit/'mac/Probe.swift').write_text('source')
            def bind(exact):
                obs.write_text(json.dumps({'schema':'build-observation/2.1','source_commit':'a'*40,'probe_source':s.sha(kit/'mac/Probe.swift'),'dsym_uuid_matches':True,'actual_ld_exact':exact,'binary_sha256':s.sha(kit/'bin/probe')}));b.write_text(json.dumps({'source_commit':'a'*40,'binary_sha256':s.sha(kit/'bin/probe'),'build_observation_sha256':s.sha(obs)}))
            def capabilities(root):
                d=root/'tool-capabilities';d.mkdir();f=d/'synthetic';f.write_text('test');return s.files(root,d)
            with patch.object(c,'ROOT',kit),patch.object(c,'physical_preflight',return_value=['synthetic']),patch.object(c,'capability_receipt',side_effect=capabilities):
                bind(False);root=base/'blocked'
                with self.assertRaises(ValueError):c.fresh_session(root,template)
                self.assertFalse(root.exists())
                bind(True);root=base/'ready';c.fresh_session(root,template)
                self.assertEqual(s.prefix(root)[0],[]);self.assertFalse((root/s.CONTROL).exists());self.assertFalse((root/s.TARGET).exists())
                with self.assertRaises(ValueError):c.prepare(root,'v32')
                self.assertFalse((root/s.TARGET).exists())
                def fake(argv,log,*a):log.write_text('synthetic stage')
                with patch.object(c,'invoke',side_effect=fake):c.prepare(root,'control')
                self.assertEqual(s.prefix(root)[0],['prepare-control']);self.assertTrue((root/s.CONTROL).exists());self.assertFalse((root/s.TARGET).exists())
                with self.assertRaises(ValueError):c.capture(root,'ane')
                with self.assertRaises(ValueError):c.capture(root,'v32')
                self.assertFalse((root/s.TARGET).exists())
    def test_old_eager_strict_is_retired_for_new_build(self):
        import launch
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);kit=root/'kit';kit.mkdir();(kit/'BUILD.json').write_text(json.dumps({'packages':{'ANEControl':'f'*64}}))
            with patch.object(launch,'ROOT',kit),patch.object(sys,'argv',['launch.py','--out',str(root/'out'),'--profile','strict']):
                with self.assertRaisesRegex(ValueError,'Strict placement now uses'):launch.main()
            self.assertFalse((root/'out').exists())

if __name__=='__main__':unittest.main()
