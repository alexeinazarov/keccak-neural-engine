"""Portable integration at the review boundary. No decoder or Mac is simulated as real."""
from dataclasses import replace
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

RUNTIME = Path(__file__).resolve().parents[1] / 'runtime/mac'
sys.path.insert(0, str(RUNTIME))
from request_evidence import DecodedCapture, DecodedComputation, TargetCall
import stream_v2


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text())


def tree(path):
    return sha(path/'sample'), None


def load_report():
    # Keep Torch and recording out of the portable suite; execute the actual
    # report.evidence / check_calls / manual code on synthetic files.
    dev = SimpleNamespace(sha=sha, tree=tree, read=read, dump=None)
    spec = importlib.util.spec_from_file_location('offline_report', RUNTIME/'report.py')
    report = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, device=dev, record=SimpleNamespace(filedigest=sha)):
        spec.loader.exec_module(report)
    return report


class NegativeReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.report = load_report()
        d = root/'Combined'
        (d/'activity.trace').mkdir(parents=True)
        (d/'activity.trace'/'sample').write_bytes(b'synthetic raw')
        (root/'probe').write_bytes(b'synthetic probe')
        (root/'vectors').mkdir()
        (root/'vectors/expected.json').write_text(json.dumps([dict(input='x',expected='y')]*8))
        (root/'binding.json').write_text(json.dumps(dict(program=dict(ops=4),
                  compiled_sha256='program',ops_sha256='ops')))
        self.key = sha(root/'binding.json')
        tok = 'a'*32
        calls = [dict(iteration=i, start_ns=100*i+1, end_ns=100*i+90, predict_ns=89,
                      vector=i%8,input='x',actual='y',exact=True) for i in range(32)]
        (d/'traced.json').write_text(json.dumps(dict(traced=True, binding=self.key,
                               mode='predict', capture=tok, calls=calls)))
        tables=[]
        for i,(schema,n) in enumerate([('os-signpost',2),('test-map',2),('test-link',2),
                                        ('test-compute',2),('time-profile',1)]):
            path=d/f'table-{i}.xml'
            path.write_text('<trace><node>'+'<row/>'*n+'</node></trace>')
            tables.append(dict(status='rows',file=path.name,sha256=sha(path),rows=n,
                               schema=schema,run='1',matching_tables=1,export={'exit':0}))
        idx = dict(mode='predict',requested=32,binding=self.key,binary=sha(root/'probe'),
                   record=dict(exit=0),valid_record=True,status='enumerated',
                   workload_receipt=sha(d/'traced.json'), tables=tables)
        (d/'index.json').write_text(json.dumps(idx))
        mark = dict(process='test',token=tok,mode='predict',name='Prediction',
                    iteration=0,id=1,end_id=1,begin=0,end=100,
                    begin_row='table-0.xml#1',end_row='table-0.xml#2',
                    subsystem='org.keccak.study',category='Permutation')
        part = dict(basis='observed_partition',members=[0],program='program',ops='ops',
                    segment='seg',device='CPU',row='table-1.xml#1')
        self.event = DecodedComputation(tok,'test','program','ops',0,'r0',1,
            'table-3.xml#1','table-2.xml#1','seg','CPU',10,20,mark,part,'completed_computation')
        self.capture = DecodedCapture(sha(d/'index.json'),tree(d/'activity.trace')[0],
            'test',tuple(TargetCall(i,f'r{i}',i+1) for i in range(32)), (self.event,))

    def manual(self, decoder):
        return self.report.manual(self.root,'Combined',self.key,'predict','ANE',4,
                                  target=True,decoder=decoder)

    def test_partial_target_precedes_missing_review(self):
        # Only one of four operations observed on one of 32 calls. No complete CSV.
        for device in ('CPU','GPU'):
            r = replace(self.event,device=device,mapping=dict(self.event.mapping,device=device))
            obs = replace(self.capture,rows=(r,))
            with self.assertRaisesRegex(self.report.ObservedTargetFallback, device+' at call 0'):
                self.manual(lambda *_:obs)

    def test_no_promotion_from_untrusted_or_unrelated_work(self):
        d = self.root/'Combined'
        (d/'decoded-v2.json').write_text('{"device":"CPU"}')
        for change in (dict(kind='host_dispatch'),dict(kind='scheduled'),
                       dict(request='warmup'),dict(process='different'),
                       dict(capture='different'),dict(program='different')):
            with self.subTest(change=change), self.assertRaises(FileNotFoundError):
                self.manual(lambda *_: replace(self.capture,rows=(replace(self.event,**change),)))
        with self.assertRaises(FileNotFoundError):
            self.manual(None)
        for obj in ({'device':'CPU'}, replace(self.capture,trace_digest='other'),
                    replace(self.capture,index_digest='other'),replace(self.capture,roster=())):
            with self.assertRaises(ValueError):
                self.manual(lambda *_:obj)

    def test_one_cpu_event_survives_partial_mixed_observation(self):
        other = replace(self.event,device='ANE',row='table-3.xml#2',join_row='table-2.xml#2',
                        segment='other',mapping=dict(self.event.mapping,device='ANE',
                        members=[1],segment='other',row='table-1.xml#2'))
        for rows in [(other,self.event),(self.event,other)]:
            obs=replace(self.capture,rows=rows)
            with self.assertRaises(self.report.ObservedTargetFallback):
                self.manual(lambda *_:obs)
        with self.assertRaises(FileNotFoundError):
            self.manual(lambda *_:replace(obs,rows=(other,)))

    def test_sample_and_out_of_bounds_row_refused(self):
        for row in ('table-4.xml#1','table-3.xml#3','unknown#1'):
            obs=replace(self.capture,rows=(replace(self.event,row=row),))
            with self.assertRaises(ValueError):
                self.manual(lambda *_:obs)

    def test_mutation_while_decoding(self):
        def changed(trace, index):
            (trace/'sample').write_bytes(b'changed')
            return self.capture
        with self.assertRaisesRegex(ValueError,'changed during decode'):
            self.manual(changed)


class DisabledEmitter(unittest.TestCase):
    def test_disabled_is_not_lost(self):
        for rc,reason in [(78,'sentinel_disabled_pre_token'),(0,'readiness_or_ndjson_schema')]:
            with self.subTest(rc=rc),tempfile.TemporaryDirectory() as td:
                # A real EOF pipe matches the cancel-aware drain's input.
                reader,writer=os.pipe();os.close(writer)
                observer=Mock(stdout=os.fdopen(reader,'rb'),returncode=0)
                observer.poll.return_value=None;observer.wait.return_value=0
                ping=Mock(returncode=rc);ping.wait.return_value=rc
                command=Mock()
                def popen(argv,**kwargs):
                    return observer if argv[0]=='/usr/bin/log' else ping
                with patch.object(stream_v2.sys,'platform','darwin'), \
                     patch.object(stream_v2.sp,'Popen',side_effect=popen), \
                     patch.object(stream_v2.time,'sleep'):
                    rec, state = stream_v2.run('fixture','predict',command,Path(td),Path(td)/'none')
                command.assert_not_called()
                self.assertIsNone(rec['exit'])
                self.assertFalse(state['ready'])
                self.assertEqual(state['failure'],reason)
                self.assertEqual(len(state['sentinel_attempts']['pre_token']),7)


if __name__ == '__main__':
    unittest.main()
