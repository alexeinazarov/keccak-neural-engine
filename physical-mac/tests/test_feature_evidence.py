import copy, hashlib, json, os, shutil, subprocess as sp, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import numpy as np

PHYS=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(PHYS/'comparators'),str(PHYS)]
import arm_feature as af
import check_built_native as cn
import package_evidence as pe
import diagnostic_controls as dc

ARCH=b'#define __aarch64__ 1\n'
YES=ARCH+b'#define __ARM_FEATURE_SHA3 1\n'
NO=ARCH+b'#define __ARM_FEATURE_SHA3 0\n'

class FeatureGate(unittest.TestCase):
    def test_exact_conjunction(self):
        from itertools import product
        for k,c in product([(0,b'1\n'),(0,b'0\n'),(1,b'1\n'),(0,b'1\n0'),(0,b'')],[(0,YES),(0,NO),(0,ARCH),(1,YES),(0,b'#define __ARM_FEATURE_SHA3 1\n'),(0,YES+YES),(0,YES+b'#define __ARM_FEATURE_SHA3\n')]):
            v=af.verdict(af.observation(*k,af.parse_kernel),af.observation(*c,af.parse_compiler))
            self.assertEqual(v['eligible'],k==(0,b'1\n') and c==(0,YES))
    def test_independent_signal_and_privacy(self):
        def fake(argv,**kw):return sp.CompletedProcess(argv,1,b'private /Users/name\n') if argv==af.KERNEL else sp.CompletedProcess(argv,0,YES)
        with patch.object(af,'KERNEL',af.KERNEL):g=af.live(fake)
        self.assertEqual(g['kernel']['state'],'unknown');self.assertEqual(g['compiler']['state'],'supported');self.assertFalse(g['eligible']);self.assertNotIn('private',json.dumps(g))
    def test_log_evidence_and_unavailable(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            self.assertFalse(af.from_logs(root)['eligible'])
            for k,raw in [('feature-kernel',b'1\n'),('feature',YES)]:
                (root/(k+'.log')).write_bytes(raw);(root/(k+'.exit')).write_text('0\n')
            self.assertTrue(af.from_logs(root)['eligible']);(root/'feature.exit').write_text('7\n');self.assertFalse(af.from_logs(root)['eligible'])
    def test_opcode_census_excludes_unrelated_and_comment(self):
        dis='''_other:\n0000000100000000 eor3.16b v0, v1, v2, v3\n_permute_batch:\n0000000100000008 eor3.16b v0, v1, v2, v3\nLBB0_1:\n000000010000000c rax1.2d v0, v1, v2\n0000000100000010 ce800000 xar.2d v0, v1, v2, #17\n0000000100000014 bcax.16b v0, v1, v2, v3\n0000000100000018 bl _foo ; eor3\n_foo:\n0000000100000020 bcax.16b v0, v1, v2, v3\n'''
        self.assertEqual(cn.opcode_census(dis),dict.fromkeys(cn.OPCODES,1))
        self.assertEqual(cn.opcode_census('_other:\n0000000100000000 eor3.16b v0, v1, v2, v3'),dict.fromkeys(cn.OPCODES,0))

class BuiltNative(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.root=Path(cls.tmp.name);cls.c=cls.root/'corpus'
        sp.run([sys.executable,'-B',str(cn.ROOT/'corpus.py'),str(cls.c)],check=True)
        cls.info={'manifest_sha256':cn.sha(cls.c/'corpus.json'),'files':json.loads((cls.c/'corpus.json').read_text())['sha256']}
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    @unittest.skipUnless(shutil.which('cc'),'C compiler unavailable')
    def test_execute_exact_actual_portable_binaries(self):
        for macro in ([],['-DSIMULATE_SHA3']):
            exe=self.root/('native'+str(len(macro)))
            sp.run(['cc','-std=c11','-O3','-Wall','-Wextra','-Werror','-fno-lto',*macro,str(cn.ROOT/'native/native.c'),str(cn.ROOT/'native/kernel.c'),'-o',str(exe)],check=True)
            cases=cn.checked_execution(exe,cn.sha(exe),self.c,self.info);self.assertEqual(len(cases),13)
            self.assertTrue(cn.validate_case_records(cases,self.info,self.c));self.assertEqual(sum(r['exact_batches'] for r in cases),96)
            for change in ('drop','wrong_hash','wrong_order','negative_exit','bad_count'):
                rows=copy.deepcopy(cases)
                if change=='drop':rows.pop()
                if change=='wrong_hash':rows[0]['input_sha256']='f'*64
                if change=='wrong_order':rows[0],rows[1]=rows[1],rows[0]
                if change=='negative_exit':rows[-1]['exit']=0
                if change=='bad_count':rows[0]['exact_batches']=1
                with self.subTest(change=change),self.assertRaises(ValueError):cn.validate_case_records(rows,self.info,self.c)
    def test_failure_retained_not_exact(self):
        f=self.root/'fake';f.write_bytes(b'fake');rows=[]
        def fake(argv,**kwargs):return sp.CompletedProcess(argv,0,b'fake output\n',b'')
        with self.assertRaises(ValueError):cn.checked_execution(f,cn.sha(f),self.c,self.info,execute=fake,cases=rows)
        self.assertEqual(rows[0]['status'],'output_unverified');self.assertEqual(rows[0]['exit'],0)
        with self.assertRaises(ValueError):cn.checked_execution(f,'f'*64,self.c,self.info,execute=fake)
    def test_build_gate_skipped_or_substituted(self):
        for good in (True,False):
            d=self.root/('build-'+str(good));d.mkdir()
            (d/'native').write_bytes(b'portable');(d/'feature-kernel.exit').write_text('0\n');(d/'feature.exit').write_text('0\n');(d/'feature-kernel.log').write_text('1\n' if good else '0\n');(d/'feature.log').write_bytes(YES)
            (d/'arm-feature.json').write_text(json.dumps(af.from_logs(d)))
            if good:
                (d/'native-arm').write_bytes(b'arm');(d/'disasm-native-arm.exit').write_text('0\n');(d/'disasm-native-arm.log').write_text('_permute_batch:\n'+''.join(f'{0x100000000+i*4:016x} {n} v0, v1, v2\n' for i,n in enumerate(cn.OPCODES)))
            else:(d/'native-arm.status').write_text('skipped\n')
            meta={'schema':'comparators/1','sources':{k:cn.sha(cn.ROOT/k) for k in ('native/native.c','native/kernel.c','build_mac.sh','arm_feature.py','check_built_native.py','corpus.py','oracle.py')},'outputs':{f.name:cn.sha(f) for f in d.iterdir()}}
            (d/'build.json').write_text(json.dumps(meta));r=cn.binding(d);self.assertEqual('arm_sha256' in r,good)
            (d/'feature-kernel.log').write_text('999\n')
            with self.assertRaises(ValueError):cn.binding(d)
    def test_canonical_regeneration(self):
        observed=cn.canonical_corpus(self.c);self.assertEqual(observed,self.info)
    def test_non_mac_never_dispatch(self):
        with patch.object(cn.platform,'system',return_value='Linux'),patch.object(cn.sp,'run') as invoke:
            with self.assertRaises(ValueError):cn.run(self.root,self.c,self.root/'result.json','hosted-virtual')
            invoke.assert_not_called();self.assertFalse((self.root/'result.json').exists())

class Projection(unittest.TestCase):
    def model(self, rename=False, mutate=False, swap=False):
        from types import SimpleNamespace
        inp='a' if not rename else 'x'; c='c' if not rename else 'z'; y='y' if not rename else 'w'
        args={'x':[inp],'y':[c]}
        if swap:args={'x':[c],'y':[inp]}
        return SimpleNamespace(input=inp,output=y,shape=(2,),dtype=np.dtype('float16'),const={c:np.array([1,3 if mutate else 2],dtype='<f2')},ops=[('add',args,y,(2,),np.dtype('float16'),[z for v in args.values() for z in v])])
    def test_projection_renames_and_different_value_or_role(self):
        a=pe.graph_projection(self.model());self.assertEqual(a,pe.graph_projection(self.model(rename=True)))
        self.assertNotEqual(a,pe.graph_projection(self.model(mutate=True)));self.assertNotEqual(a,pe.graph_projection(self.model(swap=True)))
        self.assertEqual(pe.tensor(np.array([1,2],dtype='>i4')),pe.tensor(np.array([1,2],dtype='<i4')))
        self.assertNotEqual(pe.tensor(np.array(1,dtype='<i4')),pe.tensor(np.array([1],dtype='<i4')))
    def test_unsafe_package_and_mutation(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);p=d/'model.mlpackage';p.mkdir();(p/'model').write_bytes(b'abc');(d/'ops.json').write_text('[]');(d/'tests.json').write_text('{}')
            info=pe.files(p);digest=pe.tree_hash(info);r=pe.one(d,digest,lambda _:self.model());self.assertEqual(r['package_sha256'],digest)
            with self.assertRaises(ValueError):pe.one(d,'0'*64,lambda _:self.model())
            def mutate(_): (p/'model').write_bytes(b'changed');return self.model()
            with self.assertRaises(ValueError):pe.one(d,digest,mutate)
            (p/'linked').symlink_to(p/'model')
            with self.assertRaises(ValueError):pe.files(p)
    def test_comparison_distinguishes_bytes_projection_and_case_receipts(self):
        def fixture(raw):
            manifest={'Manifest.json':{'sha256':pe.sha_bytes(raw),'bytes':len(raw)}}
            record={'package_sha256':pe.tree_hash(manifest),'files':manifest,'decoded_mil_projection':pe.graph_projection(self.model()),'evidence_files':{'case-hashes.csv':{'sha256':'a'*64,'bytes':1}}}
            return {'schema':pe.SCHEMA,'models':{label:copy.deepcopy(record) for label in pe.LABELS}}
        a,b=fixture(b'one'),fixture(b'two');r=pe.compare(a,b)
        self.assertTrue(all(not v['byte_identical'] and v['decoded_projection_identical'] and v['case_hashes_identical'] for v in r.values()))
        b['models']['W8']['package_sha256']='0'*64
        with self.assertRaises(ValueError):pe.compare(a,b)
    def test_incomplete_dependency(self):
        m=self.model();m.ops[0][1]['x']=['missing']
        with self.assertRaises(ValueError):pe.graph_projection(m)

class ExperimentalControls(unittest.TestCase):
    def test_explicit_metal_statuses(self):
        base={'schema':'metal-integer-control/1','placement':'NOT DEMONSTRATED: standalone API control only'}
        self.assertTrue(dc.validate('metal',base|{'status':'no_default_device'}));self.assertTrue(dc.validate('metal',base|{'status':'exact_integer_api_control','device_available':True,'exact':True,'checked_words':8,'device_timestamps_available':False}))
        for fake in (base|{'status':'exact_integer_api_control'},base|{'status':'no_default_device','exact':True},base|{'status':'unknown'}):
            with self.assertRaises(ValueError):dc.validate('metal',fake)
    def test_marker_collection_never_claimed(self):
        r={'schema':'marker-control/1','expected_intervals':8,'enabled_before':0,'enabled_after':1,'sum':3199960000,'status':'exact_cpu_control; collection not observed'}
        self.assertTrue(dc.validate('marker',r))
        for k,v in [('sum',0),('enabled_before',True),('status','observed')]:
            with self.assertRaises(ValueError):dc.validate('marker',r|{k:v})

    @unittest.skipUnless(shutil.which('cc'),'C compiler unavailable')
    def test_marker_arithmetic_with_explicit_api_stub_not_apple(self):
        # Portable C arithmetic and formatting test only. The real Apple header/link
        # and actual os_signpost runtime require the hosted or physical Mac lane.
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);(d/'os').mkdir()
            (d/'os/log.h').write_text('typedef int os_log_t; static inline os_log_t os_log_create(const char *a,const char *b){(void)a;(void)b;return 1;}\n')
            (d/'os/signpost.h').write_text('typedef unsigned long os_signpost_id_t; static inline int os_signpost_enabled(os_log_t l){return l;} static inline os_signpost_id_t os_signpost_id_generate(os_log_t l){return (unsigned long)l;}\n#define os_signpost_interval_begin(l,id,name,fmt,j) ((void)(l),(void)(id),(void)(name),(void)(fmt),(void)(j))\n#define os_signpost_interval_end(l,id,name,fmt,j) os_signpost_interval_begin(l,id,name,fmt,j)\n')
            exe=d/'marker';sp.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-I',str(d),str(cn.ROOT/'diagnostics/MarkerControl.c'),'-o',str(exe)],check=True)
            self.assertTrue(dc.validate('marker',json.loads(sp.check_output([str(exe)]))))

if __name__=='__main__':unittest.main()
