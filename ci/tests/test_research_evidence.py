"""Local tests of evidence/data plumbing; native execution is tested only on macOS."""
import csv
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from artifact_identity import compare, verified_package, LINUX_RUN
from host_inventory import inventory
from native_probe import summary, predict_exact, predict_variant, decode_native, encoded_input, phased_prediction
from telemetry_db import build
from trace_probe import safe_tree_summary
from publish_results import allowed


class EvidenceTests(unittest.TestCase):
    def test_artifact_identity(self):
        r = compare()
        self.assertTrue(r['normalized_protobuf_equal'])
        self.assertTrue(r['logical_package_manifest_equal'])
        self.assertTrue(r['weights_equal'])
        self.assertFalse(r['original_model_sha256_equal'])
        self.assertEqual(len(r['metadata_differences']), 2)
        self.assertEqual(len(verified_package(LINUX_RUN, 8)[1]), 4)

    def test_trace_summary_does_not_copy_paths_or_credentials(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)/'sample.xml'
            p.write_text('<root><row><duration fmt="5 ms"/><device fmt="GPU"/><path fmt="/Users/private-person/token"/><timestamp fmt="private text"/></row></root>')
            a = safe_tree_summary(p)
            self.assertEqual(a['rows'],1)
            self.assertEqual(a['retained_safe_rows'],[{'duration':'5 ms','device':'GPU'}])
            self.assertNotIn('private-person',json.dumps(a))

    def test_db(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);(d/'plan-b8-R-ALL.json').write_text(json.dumps([dict(ordinal=0,operator='gather',outputs=['x'],preferred={'class':'GPU'},supported=[],estimated_relative_weight=0.1)]))
            (d/'host-inventory.json').write_text('{"system":"fixture"}')
            (d/'native-samples.csv').write_text('batch,variant,policy,path,path_order,trial,order,wall_ns,process_cpu_ns,process_lifetime_peak_rss_bytes,process_current_rss_bytes\n8,R,ALL,prepared_predict,0,0,1,1000,500,4096,2048\n')
            (d/'native-phases.csv').write_text('batch,variant,policy,trial,order,input_sha256,output_sha256,verified,encode_wall_ns,copy_wall_ns,predict_wall_ns,decode_wall_ns,encode_cpu_ns,copy_cpu_ns,predict_cpu_ns,decode_cpu_ns,whole_instrumented_wall_ns\n8,R,ALL,0,1,aaa,bbb,True,10,20,30,40,1,2,3,4,110\n')
            build(d)
            with sqlite3.connect(d/'native-telemetry.sqlite') as c:
                self.assertEqual(c.execute('SELECT wall_ns FROM predictions').fetchone()[0],1000)
                self.assertEqual(c.execute('SELECT operator FROM compute_plan').fetchone()[0],'gather')
                self.assertEqual(c.execute('SELECT copy_wall_ns,predict_wall_ns,verified FROM phases').fetchone(),(20,30,1))
            with self.assertRaises(FileExistsError):build(d)

    def test_allowed_paths(self):
        self.assertTrue(allowed('results/native-telemetry.sqlite'))
        self.assertTrue(allowed('graphs/variant-R8/model.mlpackage/Data/com.apple.CoreML/model.mlmodel'))
        self.assertFalse(allowed('results/other.sqlite'))
        self.assertFalse(allowed('graphs/variant-X8/model.mlpackage/Data/com.apple.CoreML/model.mlmodel'))
        self.assertTrue(allowed('graphs/experimental-W8/model.mlpackage/Data/com.apple.CoreML/model.mlmodel'))
        self.assertTrue(allowed('graphs/experimental-V32/case-hashes.csv'))
        self.assertFalse(allowed('graphs/experimental-V1/anything.json'))
        self.assertFalse(allowed('graphs/experimental-W8/private.trace'))
        self.assertFalse(allowed('results/../other.log'))
        self.assertFalse(allowed('results/private.trace'))

    def test_prediction_invariant_before_cast(self):
        import torch, numpy as np
        class Fake:
            def __init__(self,v):self.v=v
            def predict(self,x):return {'out':np.full((1,1600),self.v,np.float32)}
        x=torch.zeros((1,1600),dtype=torch.float16)
        self.assertTrue(torch.equal(predict_exact(Fake(0),'in','out',x),x))
        with self.assertRaises(AssertionError):predict_exact(Fake(0.00001),'in','out',x)
        with self.assertRaises(AssertionError):predict_exact(Fake(float('nan')),'in','out',x)
        class Echo:
            def predict(self, data):return {'out': data['in'].astype(np.float32)}
        x[0,0]=1
        for k in 'BSPHRC':
            self.assertTrue(torch.equal(predict_variant(Echo(),'in','out',k,x),x))
            decoded, times=phased_prediction(Echo(),'in','out',k,x)
            self.assertTrue(torch.equal(decoded,x))
            self.assertTrue(all(v>=0 for v in times.values()))
            self.assertGreaterEqual(times['whole_instrumented_wall_ns'],sum(times[t] for t in ('encode_wall_ns','copy_wall_ns','predict_wall_ns','decode_wall_ns')))
        with self.assertRaises(AssertionError): decode_native('H',np.full((1,200),0.5,np.float32),(1,200))

    def test_summary(self):
        self.assertIsNone(summary([]));self.assertEqual(summary([4,1,2,3])['median'],2.5)
        self.assertIn('machine',inventory())


if __name__ == '__main__': unittest.main()
