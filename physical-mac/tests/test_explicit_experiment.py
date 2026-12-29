import copy,json,pathlib,subprocess as sp,sys,tempfile,unittest
from unittest.mock import patch
from types import SimpleNamespace
PHYS=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(PHYS/'comparators'),str(PHYS)]
import explicit_target_probe as e
import manifest_probe as m
import arm_feature as af

class Selection(unittest.TestCase):
    def test_select_exact_predicates(self):
        import itertools
        for k,n,a,b,x in itertools.product(('supported','unsupported','unknown'),('supported','unsupported','unknown'),('supported','unsupported','unknown'),('supported','unsupported','unknown'),(False,True)):
            modes={'native':{'state':n},'native_sha3':{'state':a},'baseline_sha3':{'state':b}}
            chosen,why=e.select({'state':k},modes,x)
            expected=('native_sha3' if a=='supported' else 'baseline_sha3' if b=='supported' else None) if k=='supported' and n=='unsupported' else None
            self.assertEqual(chosen,expected)
    def test_linux_blocks_without_invocations(self):
        with tempfile.TemporaryDirectory() as t,patch.object(e.platform,'system',return_value='Linux'),patch.object(e,'run_command') as run:
            root=pathlib.Path(t);out=root/'new'
            with self.assertRaises(ValueError):e.execute_experiment(root,root/'prior',root,out,'hosted-virtual',True)
            run.assert_not_called();self.assertFalse(out.exists())
    def test_output_path_guards_keep_rejecting_links_and_existing_paths(self):
        with tempfile.TemporaryDirectory() as t:
            root=pathlib.Path(t).resolve(strict=True); (root/'real').mkdir()
            alias=root/'alias'; alias.symlink_to(root/'real',target_is_directory=True)
            broken=root/'broken'; broken.symlink_to(root/'missing')
            with patch.object(e.platform,'system',return_value='Darwin'),patch.object(e.platform,'machine',return_value='arm64'),patch.object(e.os,'geteuid',return_value=501),patch.object(e,'run_command') as run:
                for out in (alias/'new',alias,broken,root/'real'):
                    with self.subTest(path=out.name),self.assertRaisesRegex(ValueError,'use new output directory'):
                        e.execute_experiment(root,root/'prior',root,out,'hosted-virtual',False)
                run.assert_not_called();self.assertFalse((root/'real/new').exists())
    def test_canonicalize_created_fixture_under_synthetic_alias(self):
        with tempfile.TemporaryDirectory() as t:
            root=pathlib.Path(t).resolve(strict=True);(root/'real').mkdir()
            alias=root/'alias';alias.symlink_to(root/'real',target_is_directory=True)
            with tempfile.TemporaryDirectory(dir=alias) as raw:
                lexical=pathlib.Path(raw);canonical=lexical.resolve(strict=True)
                self.assertNotEqual(lexical.absolute(),canonical)
                self.assertTrue(canonical.samefile(lexical));self.assertEqual(canonical.parent,root/'real')
                self.assertEqual((canonical/'new').resolve(),canonical/'new')
    def test_optional_extension_query_no_false_positive(self):
        # An available option query or raw output cannot rescue missing macro.
        with tempfile.TemporaryDirectory() as t:
            f=pathlib.Path(t)/'macro.log';f.write_bytes(b'#define __aarch64__ 1\n');r={'status':'completed','exit':0,'sha256':'x'}
            c=e.observe(r,f,af.parse_compiler);self.assertEqual(c['state'],'unknown')
            self.assertIsNone(e.select({'state':'supported'},{'native':c,'native_sha3':c,'baseline_sha3':c},True)[0])

    def test_explicit_run_gate_and_current_recheck(self):
        for fault in ('none','ci_block','kernel','no_execute','native_positive','explicit_unavailable','recheck','opcode_loss','sigill'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as t:
                # TemporaryDirectory created this root itself. Canonicalize it before
                # constructing security-sensitive descendants (Darwin /var alias).
                root=pathlib.Path(t).resolve(strict=True);out=root/'new';build=root/'build';build.mkdir();prior=root/'prior.json';corpus=root/'corpus';corpus.mkdir()
                bound={'build_sha256':'a'*64};corp={'manifest_sha256':'b'*64,'files':{}}
                (build/'build.json').write_text(json.dumps({'sources':{'explicit_target_probe.py':e.sha(e.ROOT/'explicit_target_probe.py')}}))
                prior.write_text(json.dumps({'schema':'built-native-oracle/1','binding':bound,'corpus':corp,'scope':'hosted-virtual','status':'exact_available_cpu_comparators; no placement claim','portable':{'status':'exact','cases':[]}}))
                calls=[];arch=b'#define __aarch64__ 1\n#define __LP64__ 1\n#define __clang__ 1\n#define __STDC__ 1\n#define __ARM_ARCH 8\n';positive=arch+b'#define __ARM_FEATURE_SHA3 1\n'
                gate=af.verdict(af.observation(0,b'1\n',af.parse_kernel),af.observation(0,arch,af.parse_compiler))
                bound['build_gate']=gate
                tmp=json.loads(prior.read_text());tmp.update(binding=bound,execution_gate=gate,arm={'status':'not_built'})
                prior.write_text(json.dumps(tmp))
                def fake(argv,d,key,timeout=30):
                    calls.append(key);rc=0;data=b''
                    if key=='kernel':data=b'0\n' if fault=='kernel' else b'1\n'
                    elif key=='kernel-recheck':data=b'0\n' if fault=='recheck' else b'1\n'
                    elif key in ('native','native-recheck'):data=positive if fault=='native_positive' else arch
                    elif key in ('native_sha3','baseline_sha3','selected-recheck'):data=arch if fault=='explicit_unavailable' else positive
                    elif key=='compile':
                        self.assertEqual(argv[-2:],['-o',str(d/'experimental-arm')])
                        pathlib.Path(argv[-1]).write_bytes(b'fake synthetic fixture')
                    elif key=='disasm':data=b'_permute_batch:\n'+b''.join(f'{0x100000000+i*4:016x} {n} v0, v1, v2\n'.encode() for i,n in enumerate(('eor3','rax1','xar','bcax') if fault!='opcode_loss' else ('eor3','rax1')))
                    q=d/(key+'.log');q.write_bytes(data);return {'argv':argv,'exit':rc,'status':'completed','sha256':e.sha(q),'bytes':len(data)}
                def fake_execute(*args,**kwargs):
                    if fault=='sigill':kwargs['cases'].append({'exit':-e.signal.SIGILL});raise ValueError('synthetic trap')
                    return []
                with patch.dict(e.os.environ,{'CI':'true' if fault=='ci_block' else ''}),patch.object(e.platform,'system',return_value='Darwin'),patch.object(e.platform,'machine',return_value='arm64'),patch.object(e.os,'geteuid',return_value=501),patch.object(e,'binding',return_value=bound),patch.object(e,'canonical_corpus',return_value=corp),patch.object(e,'validate_case_records',return_value=True),patch.object(e,'run_command',side_effect=fake),patch.object(e,'checked_execution',side_effect=fake_execute) as execution:
                    rc=e.execute_experiment(build,prior,corpus,out,'hosted-virtual',fault!='no_execute')
                result=json.loads((out/'receipt.json').read_text());self.assertEqual(result['placement'],'NOT DEMONSTRATED')
                self.assertEqual(execution.call_count,1 if fault in ('none','sigill') else 0)
                self.assertEqual('compile' in calls,fault in ('none','ci_block','no_execute','recheck','opcode_loss','sigill'))
                if fault=='none':self.assertEqual(rc,0);self.assertEqual(result['status'],'exact_explicit_target_cpu_experiment')
                elif fault=='sigill':self.assertEqual(rc,2);self.assertEqual(result['status'],'illegal_instruction')
                elif fault=='no_execute':self.assertEqual(rc,0);self.assertEqual(result['status'],'compiled_and_inspected_only')
                else:self.assertEqual(rc,2)

class Manifest(unittest.TestCase):
    def specimen(self,a='7d3fc4ca-63b6-4a40-83fc-06626449c4a9',b='f6fcbbde-5693-4696-bfc2-4301828fafa2'):
        return {'fileFormatVersion':'1.0.0','rootModelIdentifier':a,'itemInfoEntries':{a:m.KNOWN['model.mlmodel'].copy(),b:m.KNOWN['weights'].copy()}}
    def raw(self,x):return json.dumps(x).encode()
    def test_uuid_only_and_formatting(self):
        x=self.specimen();y=self.specimen('11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222');a=m.canonical(self.raw(x));b=m.canonical(self.raw(y));self.assertEqual(a['uuid_normalized_sha256'],b['uuid_normalized_sha256']);self.assertNotEqual(a['parsed_with_uuid_sha256'],b['parsed_with_uuid_sha256']);self.assertEqual(a,m.canonical(json.dumps(x,indent=2).encode()))
    def test_uuid_spelling_preserves_raw_identity_and_disallows_alias_collision(self):
        x=self.specimen();upper=self.specimen(*(k.upper() for k in x['itemInfoEntries']))
        a=m.canonical(self.raw(x));b=m.canonical(self.raw(upper))
        self.assertEqual(a['uuid_normalized_sha256'],b['uuid_normalized_sha256'])
        self.assertNotEqual(a['parsed_with_uuid_sha256'],b['parsed_with_uuid_sha256'])
        self.assertEqual({k:v.lower() for k,v in a['identifiers'].items()},{k:v.lower() for k,v in b['identifiers'].items()})
        i=next(iter(x['itemInfoEntries']));duplicate=self.specimen(i,i.upper())
        with self.assertRaisesRegex(ValueError,'duplicate uuid identity'):m.canonical(self.raw(duplicate))
        upper['rootModelIdentifier']=upper['rootModelIdentifier'].lower()
        with self.assertRaisesRegex(ValueError,'root model binding disagrees'):m.canonical(self.raw(upper))
    def test_failure_diagnostics_are_closed_vocabulary(self):
        self.assertEqual(m.schema_failure(ValueError('unexpected identifier')),'uuid_syntax')
        self.assertEqual(m.schema_failure(ValueError('private user payload')),'other_schema_failure')
        self.assertEqual(m.schema_failure(json.JSONDecodeError('private message','secret',0)),'invalid_json')
    def test_reject_unknown_and_root_binding(self):
        for fault in ('author','path','root','extra','missing','duplicate_uuid','version','oversize','duplicate_key'):
            x=self.specimen();ids=list(x['itemInfoEntries']);a=ids[0];b=ids[1]
            if fault=='author':x['itemInfoEntries'][a]['author']='private/user'
            if fault=='path':x['itemInfoEntries'][b]['path']='../../other'
            if fault=='root':x['rootModelIdentifier']=b
            if fault=='extra':x['owner']='private'
            if fault=='missing':x['itemInfoEntries'].pop(b)
            if fault=='duplicate_uuid':x['itemInfoEntries'][b]=x['itemInfoEntries'][a].copy()
            if fault=='version':x['fileFormatVersion']='2.0.0'
            raw=self.raw(x)
            if fault=='oversize':raw+=b' '*65536
            if fault=='duplicate_key':raw=raw.replace(b'{',b'{"fileFormatVersion":"1.0.0",',1)
            with self.subTest(fault=fault),self.assertRaises((ValueError,TypeError)):m.canonical(raw)
    def test_capture_only_allowlisted_raw_and_reject_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as t:
            root=pathlib.Path(t).resolve(strict=True);kit=root/'kit';kit.mkdir();out=root/'out';models={};packages={}
            for k in sorted(m.REGENERATED):
                d=kit/'artifacts'/k/'model.mlpackage';d.mkdir(parents=True);x=self.specimen()
                if k=='R32':x['private']='do not export'
                raw=self.raw(x);(d/'Manifest.json').write_bytes(raw);packages[k]=m.tree_hash(m.files(d));models[k]={'package_sha256':packages[k],'files':{'Manifest.json':{'sha256':m.sha(raw),'bytes':len(raw)}}}
            evidence=json.dumps({'models':models}).encode();(kit/'package-evidence.json').write_bytes(evidence);(kit/'BUILD.json').write_text(json.dumps({'packages':packages,'package_evidence_sha256':m.sha(evidence)}))
            m.capture(kit,out,keep_raw=True);r=json.loads((out/'receipt.json').read_text());self.assertEqual(r['models']['R32']['status'],'unrecognized_schema_raw_not_exported');self.assertFalse((out/'R32.Manifest.json').exists());self.assertNotIn('do not export',(out/'receipt.json').read_text());self.assertTrue((out/'C32.Manifest.json').is_file());self.assertEqual((out/'C32.Manifest.json').read_bytes(),(kit/'artifacts/C32/model.mlpackage/Manifest.json').read_bytes())
            (kit/'artifacts/C32/model.mlpackage/Manifest.json').write_bytes(b'bad')
            with self.assertRaises(ValueError):m.capture(kit,root/'out2')
    def test_linked_package_and_parent_still_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            root=pathlib.Path(t).resolve(strict=True);kit=root/'kit';kit.mkdir();models={};packages={}
            for k in sorted(m.REGENERATED):
                d=kit/'artifacts'/k/'model.mlpackage';d.mkdir(parents=True)
                raw=self.raw(self.specimen());(d/'Manifest.json').write_bytes(raw)
                packages[k]=m.tree_hash(m.files(d));models[k]={'package_sha256':packages[k],'files':m.files(d)}
            evidence=json.dumps({'models':models}).encode();(kit/'package-evidence.json').write_bytes(evidence);(kit/'BUILD.json').write_text(json.dumps({'packages':packages,'package_evidence_sha256':m.sha(evidence)}))
            # Same bytes behind a link must not count as an admissible package.
            k=sorted(m.REGENERATED)[0];pkg=kit/'artifacts'/k/'model.mlpackage';real=root/'moved-package'
            pkg.rename(real);pkg.symlink_to(real,target_is_directory=True)
            with self.assertRaisesRegex(ValueError,'linked package path'):m.capture(kit,root/'bad1',keep_raw=True)
            self.assertFalse(any((root/'bad1').glob('*.Manifest.json')))
            pkg.unlink();real.rename(pkg)
            parent=pkg.parent;actual=root/'moved-parent';parent.rename(actual);parent.symlink_to(actual,target_is_directory=True)
            with self.assertRaisesRegex(ValueError,'linked package path'):m.capture(kit,root/'bad2',keep_raw=True)
            self.assertFalse(any((root/'bad2').glob('*.Manifest.json')))
    def test_actual_historical_public_schema(self):
        model=PHYS.parent/'results/independent/astra-2026-12-26-61100c6-core/artifacts/W8/model.mlpackage/Manifest.json'
        self.assertIn('uuid_normalized_sha256',m.canonical(model.read_bytes()))
if __name__=='__main__':unittest.main()
