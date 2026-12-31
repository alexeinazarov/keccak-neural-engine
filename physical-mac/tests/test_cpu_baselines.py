"""CPU policy, replay and real driver tests. No fixed-target binary is run on CI."""
import collections
import json
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'comparators'))
import cpu_baselines as cpu


def sample(n, batch=32):
    return ('iteration,batch,ns\n'+''.join(f'{i},{batch},{i+1}\n' for i in range(n))).encode()


class CPUComparison(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.labels = ['negative','auto-positive','intrinsic-positive','host','host-scalar','host-arm']

    def test_default_does_not_execute(self):
        p = sp.run([sys.executable,'-B',cpu.__file__,'--out',str(self.tmp/'untouched')],
                   capture_output=True,timeout=10)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn(b'Plan only',p.stdout)
        self.assertFalse((self.tmp/'untouched').exists())

    def test_ci_and_non_darwin_fail_before_writing(self):
        with mock.patch.object(cpu.platform,'system',return_value='Linux'):
            with self.assertRaises(ValueError):
                cpu.run(self.tmp/'wrong-os')
        with mock.patch.object(cpu.platform,'system',return_value='Darwin'), \
             mock.patch.object(cpu.platform,'machine',return_value='arm64'), \
             mock.patch.object(cpu.os,'geteuid',return_value=501), \
             mock.patch.dict(cpu.os.environ,{'CI':'true'}):
            with self.assertRaises(ValueError):
                cpu.run(self.tmp/'ci')
        self.assertEqual(list(self.tmp.iterdir()),[])

    def test_no_negative_kernel_or_unknown_macro(self):
        for kernel,compiler in [('unsupported','supported'),('unknown','supported'),('supported','unknown')]:
            g={'kernel':{'state':kernel},'compiler':{'state':compiler}}
            with mock.patch.object(cpu,'live',return_value=g),self.assertRaises(ValueError):
                cpu.gate()

    def test_native_macro_not_silently_overridden(self):
        for eligible in [True,False]:
            g={'eligible':eligible,'compiler':{'state':'supported' if eligible else 'unsupported'}}
            self.assertEqual('host-arm' in [arm[0] for arm in cpu.flags_for(g)],eligible)

    def test_only_one_intended_difference(self):
        off,on,intr=[cpu.commands(k,f,i,'out') for k,f,i,_ in cpu.ARMS]
        self.assertEqual([x.replace('+nosha3','+sha3') for x in off],on)
        self.assertEqual([x for x in intr if x!='-DUSE_ARM_SHA3'],on)
        self.assertNotIn('-DUSE_ARM_SHA3',cpu.commands('host','-mcpu=native',False,'out'))

    def test_balanced_reproducible_complete_blocks(self):
        for n in (5,6):
            arms=self.labels[:n]
            for shards,reps in [([0,0],2),(list(range(8)),1)]:
                blocks=cpu.schedule(arms,23,shards)
                self.assertEqual(blocks,cpu.schedule(arms[::-1],23,shards))
                self.assertEqual(len(blocks),n*len(shards))
                for shard in set(shards):
                    orders=[b['order'] for b in blocks if b['shard']==shard]
                    for order in orders:
                        self.assertEqual(sorted(order),sorted(arms))
                    for pos in zip(*orders):
                        self.assertEqual(collections.Counter(pos),dict.fromkeys(arms,reps))

    def test_strict_csv(self):
        raw=sample(cpu.CALLS)
        self.assertEqual(cpu.parse_times(raw),(cpu.CALLS+1)/2)
        for bad in (raw.replace(b',32,1\n',b',32,0\n'), raw+raw, raw[:-8],
                    sample(cpu.CALLS,31), raw.replace(b'1,32,2\n',b'0,32,2\n'),
                    raw.replace(b',ns\n',b',ns,ns\n'),raw.replace(b',32,2\n',b',32,NaN\n')):
            with self.assertRaises(ValueError):
                cpu.parse_times(bad)

    def test_frozen_selection_may_lose(self):
        screen=dict(zip(self.labels,[40,20,30,44,55,33]))
        scores=dict(zip(self.labels,[34,30,15,28,58,14]))
        chosen=cpu.choose(screen)
        result=cpu.report(screen,chosen,scores,[scores,scores])
        self.assertEqual(chosen,'auto-positive')
        self.assertEqual(result['confirmation_ns_per_B32'],30)
        self.assertEqual(result['confirmation_rank'],4)
        self.assertEqual(result['feature_off_over_on']['median'],34/30)
        with self.assertRaises(ValueError):
            cpu.report(screen,cpu.choose(scores),scores,[scores])
        self.assertEqual(cpu.choose({'z':1,'a':1}),'a')

    def test_wrong_order_incomplete_and_invalid_blocks_rejected(self):
        design=[{'order':['x','y'],'shard':0}]
        for bad in ([],[{'x':1}],[{'y':2,'x':1}],[{'x':1,'y':True}],
                    [{'x':1,'y':0}],[{'x':1,'y':float('nan')}] ):
            with self.assertRaises(ValueError):
                cpu.summary(design,bad,['x','y'])

    def test_changed_binary_or_input_prevents_launch(self):
        p=self.tmp/'b'
        p.write_bytes(b'old')
        old=cpu.sha(p)
        with mock.patch.object(cpu.sp,'run') as proc:
            for h,hx in [('0'*64,old),(old,'0'*64)]:
                with self.assertRaises(ValueError):
                    cpu.timed(p,h,'pair',(p,p,hx,old),self.tmp/'block.csv')
            proc.assert_not_called()

    def test_holdout_overlap_refused(self):
        plan=cpu.panel.preflight('expanded-10/1')
        p=self.tmp/'screen.x'
        p.write_bytes((cpu.panel.PANEL/'panel.x').read_bytes()[:cpu.CHUNK])
        with self.assertRaisesRegex(ValueError,'overlapping'):
            cpu.split_panel(self.tmp,plan,p)

    def test_incomplete_receipt_on_error(self):
        with mock.patch.object(cpu.platform,'system',return_value='Darwin'), \
             mock.patch.object(cpu.platform,'machine',return_value='arm64'), \
             mock.patch.object(cpu.os,'geteuid',return_value=501), \
             mock.patch.dict(cpu.os.environ,{'CI':'','GITHUB_ACTIONS':'','RUNNER_ENVIRONMENT':''}), \
             mock.patch.object(cpu,'experiment',side_effect=ValueError('bad')):
            out=self.tmp/'failure'
            with self.assertRaisesRegex(ValueError,'bad'):
                cpu.run(out)
            self.assertEqual(json.loads((out/'receipt.json').read_text())['status'],'INCOMPLETE')
            with self.assertRaises(ValueError):
                cpu.run(out)

    def test_complete_replay_and_selection_tamper(self):
        for eligible in (False,True):
            with self.subTest(native=eligible):
                out=self.tmp/str(eligible)
                out.mkdir()
                g={'eligible':eligible,'compiler':{'state':'supported' if eligible else 'unsupported'}}
                def fake_build(root,*args):
                    result={}
                    for key,*_ in cpu.flags_for(g):
                        (root/key).write_bytes(key.encode())
                        result[key]=cpu.sha(root/key)
                    return result
                def simulate(exe,digest,backend,xy,file):
                    # Make the discovery winner lose on unseen measurements.
                    screen=file.parent.name=='screen'
                    win='negative' if screen else 'auto-positive'
                    value=1 if exe.name==win else 3
                    file.write_text('iteration,batch,ns\n'+''.join(
                        f'{i},32,{value}\n' for i in range(cpu.CALLS)))
                    return value
                with mock.patch.object(cpu,'gate',return_value=g), \
                     mock.patch.object(cpu,'build_local',side_effect=fake_build), \
                     mock.patch.object(cpu,'power_context',return_value={}), \
                     mock.patch.object(cpu,'timed',side_effect=simulate):
                    record={}
                    cpu.experiment(out,record)
                self.assertEqual(record['selected'],'negative')
                self.assertTrue(record['raw_timing_replay'])
                self.assertEqual(record['confirmation_rank'],2)
                self.assertEqual(cpu.replay(out)['selected'],'negative')
                for file,wrong in [('confirm/001-host.csv',b'fake'),
                                   ('confirm-7.y',bytes(cpu.CHUNK)),
                                   ('selection.json',b'{}'),
                                   ('screen/blocks.json',b'[]'),
                                   ('host',b'other binary')]:
                    p=out/file
                    old=p.read_bytes()
                    p.write_bytes(wrong)
                    with self.assertRaises(ValueError):
                        cpu.replay(out)
                    p.write_bytes(old)
                (out/'confirm'/'extra.csv').write_text('0,32,1\n')
                with self.assertRaisesRegex(ValueError,'inventory'):
                    cpu.replay(out)

    @unittest.skipUnless(shutil.which('cc') and sys.platform=='linux','Linux driver rehearsal')
    def test_real_c_latency_and_last_byte_corruption(self):
        c=cpu.ROOT/'native'
        exe=self.tmp/'fallback'
        sp.run(['cc','-O3','-std=c11','-fno-lto',str(c/'native.c'),str(c/'kernel.c'),
                '-o',str(exe)],check=True,timeout=40)
        plan=cpu.panel.preflight('expanded-10/1')
        raw=self.tmp/'train'
        sp.run([sys.executable,'-B',str(cpu.ROOT/'corpus.py'),str(raw),'--batches','32'],
               check=True,timeout=60)
        chunks=cpu.split_panel(self.tmp,plan,raw/'B32.x.bin')
        for k,r in chunks.items():
            value=cpu.timed(exe,cpu.sha(exe),'pair',r,self.tmp/f'sample{k}.csv')
            self.assertGreater(value,0)
        x,y,hx,hy=chunks[7]
        corrupt=bytearray(y.read_bytes())
        corrupt[-1]^=1
        y.write_bytes(corrupt)
        with self.assertRaisesRegex(ValueError,'driver failure'):
            cpu.timed(exe,cpu.sha(exe),'pair',(x,y,hx,cpu.sha(y)),self.tmp/'reject.csv')
        self.assertEqual((self.tmp/'reject.err').read_bytes(),b'preflight mismatch\n')


if __name__=='__main__':
    unittest.main()
