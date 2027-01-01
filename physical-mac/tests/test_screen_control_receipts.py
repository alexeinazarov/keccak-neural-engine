"""Full ordinary archive intake test, with synthetic hosts and timing only."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from launch import safe_archive
from protocol import CPU, GPU, cohort
from receipt import LABELS, hardware_provenance
from screen_result import digest,validate
from import_result import VECTOR_SHA256

# Preserve only the published deterministic vector spec; all receipt/kit metadata
# below is invented for structural testing. Never treat this as hardware evidence.
VECTORS=ROOT.parent/'results/runs/51987536319-2/results/physical-mac-kit/smoke'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()

def write(path,obj):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,sort_keys=True,allow_nan=False))

def fixture(base):
    kit=base/'kit';out=base/'result'
    (kit/'study').mkdir(parents=True)
    (kit/'study/requirements-mac.lock').write_text('fixture\n')
    package='b'*64
    build=dict(source_commit='0'*40,binary_sha256='a'*64,packages={k:package for k in LABELS})
    write(kit/'BUILD.json',build);write(out/'BUILD.json',build)
    lock=sha(kit/'study/requirements-mac.lock')
    host=dict(lock=lock,probe=build['binary_sha256'],machine='arm64',ct='9.0',numpy='2.3.5',
              torch='2.7.0',python='3.12.16',compiler='c'*64,os='26.7.3',build='26Z1',sdk='26.6',
              xcode='Xcode 26.6\nBuild version 26A1',
              swift='Apple Swift version 6.3 (swiftlang-6.3.0.1 clang-17.0.0.1)\nTarget: arm64-apple-macosx26.0',
              hardware_inventory=dict(status='unavailable',hardware=[],gpu=[]),
              all=[CPU,GPU],available=[CPU,GPU],all_device_details=[{'class':CPU},{'class':GPU}],
              available_device_details=[{'class':CPU},{'class':GPU}],**{
              'hw.model':'VirtualMac2,1','machdep.cpu.brand_string':'Apple M1 (Virtual)',
              'kern.hv_vmm_present':'1','hw.cpufamily':'4171073562'})
    rows=[];statuses=[]
    expected={}
    for i,(label,policy) in enumerate(cohort('smoke',0)):
        sub=f'{i:02d}-{label}-{policy}'
        vectors=json.loads((VECTORS/sub/'vectors/expected.json').read_text())
        assert digest(vectors)==VECTOR_SHA256[label]
        expected[label]=vectors
    corpus=[dict(x='d'*64,y='e'*64,bridge_wall_ns=1,bridge_output_dtype='float16')]
    for label in sorted(LABELS):
        d=kit/'artifacts'/label
        shape=expected[label][0]['shape'] if label in expected else [1]
        stats=dict(shape=shape,ops=1)
        write(d/'build.json',dict(stats=stats))
        write(d/'ops.json',[dict(op='identity',output='y')])
        write(d/'tests.json',dict(reference_only=True))
        if label!='Control':
            (d/'case-hashes.csv').write_text('path,tensor_in,tensor_out\nscalar_reference,'+corpus[0]['x']+','+corpus[0]['y']+'\n')
    (kit/'SHA256SUMS').write_text(''.join(f'{sha(f)}  {f.relative_to(kit).as_posix()}\n' for f in sorted(kit.rglob('*')) if f.is_file()))
    for i,(label,policy) in enumerate(cohort('smoke',0)):
        sub=f'{i:02d}-{label}-{policy}';d=out/sub;m=kit/'artifacts'/label
        vec=expected[label];ctl=label=='Control'
        comp={'model.mil':'f'*64}
        bound=dict(label=label,policy=policy,host=host,compile_ns=1,compile_target='macOS15',
                   compiler_command='xcrun coremlcompiler compile model.mlpackage OUTPUT',compiler_exit=0,
                   compiled_files=comp,compiled_sha256=hashlib.sha256(('f'*64+'  model.mil\n').encode()).hexdigest(),
                   ops_sha256=sha(m/'ops.json'),package_sha256=package,program=json.loads((m/'build.json').read_text())['stats'])
        write(d/'binding.json',bound);key=sha(d/'binding.json')
        write(d/'host.json',host);write(d/'vectors/expected.json',vec)
        exact=dict(binding=key,load_ns=1)
        if ctl:exact['scope']='validated in Swift against independent int32 vectors'
        else:exact.update(events=corpus,raw=128,mutations=8,reversal_nontrivial=True,
                          domains={str(x):dict(messages=87,filler_messages=1) for x in (1,6)})
        write(d/'exact.json',exact)
        plan=[dict(ordinal=0,op='identity',outputs=['y'],nested_blocks=0,preferred=CPU,supported=[CPU],relative_cost=1.0)]
        write(d/'plan.json',plan)
        write(d/'name-hints.json',[dict(nonconstant=0,op='identity',output='y',plan_ordinals=[0],preferred=[CPU])])
        calls=[dict(iteration=j,vector=j%8,input=vec[j%8]['input'],actual=vec[j%8]['expected'],start_ns=1+3*j,end_ns=2+3*j,
                    exact=True,predict_ns=1,load_ns=1) for j in range(72)]
        write(d/'untraced.json',dict(binding=key,calls=calls,mode='predict',traced=False))
        rep={k:bound[k] for k in ('label','policy','package_sha256','host','compiled_sha256')}
        rep.update(binding=key,placement='NOT DEMONSTRATED',plain=dict(load_ns=1,first_ns=1,verified=72,warmup_including_first=8,median_prediction_ns=1.0),
                   plain_scope='Untraced Swift predict calls. Independent of any traced verdict. Permutations only unless control.')
        write(d/'report.json',rep)
        r=dict(label=label,policy=policy,directory=sub,order=i,compile_and_exact_exit=0,prediction_exit=0,report_exit=0)
        if ctl:
            r.update(cpu_exit=0,gpu_exit=0)
            for mode in ('cpu','gpu'):
                c=[dict(iteration=j,start_ns=1+3*j,end_ns=2+3*j,exact=True,route=mode) for j in range(8)]
                write(d/(mode+'-plain.json'),dict(binding=key,mode=mode,traced=False,calls=c))
        statuses.append(dict(label=label,policy=policy,passed=True))
        rows.append(r)
    write(out/'summary.json',dict(cells=statuses,placement='NOT DEMONSTRATED'))
    write(out/'run.json',dict(schema=1,source_commit=build['source_commit'],cells=rows,
          run_id='12345678123442348234123456781234',device_tag='mac-'+'0'*12,hardware_provenance=hardware_provenance({}),
          profile='smoke',seed=0,trace_scope='none',start='2026-01-01T12:00:00+00:00',end='2026-01-01T12:00:01+00:00',
          placement='NOT DEMONSTRATED',raw_trace_sharing='Local private files excluded from default archive; independent attribution required.'))
    return kit,out

class Screen(unittest.TestCase):
    def test_exact_legacy_gpu_schema_and_new_field_quarantine(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);kit,out=fixture(p)
            a=p/'clean.zip'
            self.assertEqual(safe_archive(out,a),21)
            self.assertEqual(validate(a,kit),2)
            result=subprocess.run([sys.executable,'-B',str(ROOT/'screen_result.py'),str(a),str(kit)],
                    capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,0)
            self.assertIn('Placement NOT DEMONSTRATED',result.stdout)
            gpu=out/'00-Control-CPU_ONLY/gpu-plain.json'
            original=json.loads(gpu.read_text())
            for bad in ('completed','extended','label','mixed'):
                with self.subTest(bad=bad):
                    rows=json.loads(json.dumps(original))
                    n=8 if bad=='extended' else 1
                    for row in rows['calls'][:n]:
                        if bad=='label':row['command_label']='test-0'
                        else:row['completed']=True
                        if bad in ('extended','mixed'):
                            row.update(commit_before_ns=row['start_ns'],wait_return_ns=row['end_ns'])
                    write(gpu,rows)
                    archive=p/(bad+'.zip')
                    self.assertEqual(safe_archive(out,archive),21)
                    with self.assertRaises(ValueError):validate(archive,kit)
                    r=subprocess.run([sys.executable,'-B',str(ROOT/'screen_result.py'),str(archive),str(kit)],
                            capture_output=True,text=True,timeout=10)
                    self.assertEqual(r.returncode,2)
                    self.assertEqual(r.stdout.strip(),'QUARANTINE | No publication or placement decision')

    def test_producer_gate_is_wired_into_native_fixture(self):
        # Actual helper body is compiled by the native fixture. This only tests
        # that the fixture and both producer entry points include the gate.
        import native_contract
        app,probe=((ROOT/x).read_text() for x in native_contract.SOURCES[:2])
        helper=native_contract.fragment(probe,'func controlRow(','func knownControl(')
        generated=native_contract.harness(app,probe)
        self.assertIn(helper,generated)
        self.assertIn('rows.append(controlRow(',probe)
        self.assertIn('pairedTelemetry:Bool = false)',probe)
        self.assertIn('gpuTag:ticket?.gpuTag,pairedTelemetry:true)',probe)
        self.assertIn('results = try knownControl(args[1],trace,reps)',probe)
        self.assertIn('Set(ordinary.keys)==ordinaryKeys',generated)
        self.assertIn('Set(extended.keys)==ordinaryKeys.union(',generated)
