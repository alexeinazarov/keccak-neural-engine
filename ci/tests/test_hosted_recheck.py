"""Portable schedule, workflow guard and timing tests; no Apple execution."""
import collections
import itertools
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import hosted_recheck as h


def trace(first=3,last=3):
    header = ('first_encode_ns=1 first_provider_ns=1 first_predict_ns=3 first_read_decode_ns=1 '
              'first_verify_ns=1 policy=cpu layout=W B=32 calls=32 load_ns=8 wall_ns=3200 '
              'process_ns=450 exact=yes placement=unknown')
    rows = [f'{i},{i*100},2,3,{first if i<24 else last},5,7' for i in range(32)]
    return ('\n'.join([header,h.HEADER,*rows])+'\n').encode()


def observations():
    rows = []
    for b,order in enumerate(h.design()):
        for slot,k in enumerate(order):
            start=len(rows)*4000
            rows.append(dict(block=b,position=slot,label=k,start_ns=start,end_ns=start+3500,
                             metrics=h.metrics(trace(10+slot,10+slot))))
    return rows


class Recheck(unittest.TestCase):
    def test_orders(self):
        blocks=h.design()
        self.assertEqual(blocks,h.design())
        self.assertEqual(len(blocks),12)
        for group in (blocks[:6],blocks[6:]):
            self.assertCountEqual([tuple(row) for row in group],itertools.permutations(h.LABELS))
        for col in zip(*blocks):
            self.assertEqual(collections.Counter(col),dict.fromkeys(h.LABELS,4))

    def test_boundary_and_same_input_cycles(self):
        m=h.metrics(trace(4,8))
        self.assertEqual(m['eight_call_medians_ns'],[4,4,4,8])
        self.assertEqual(m['last_over_first_eight'],2)
        self.assertEqual(m['service_ns'],14)
        self.assertEqual(m['verify_ns'],7)
        for raw in (trace()[:-8],trace().replace(b'cpu',b'ne'),trace().replace(b'exact=yes',b'exact=no')):
            with self.assertRaises(ValueError):
                h.metrics(raw)

    def test_order_effect_without_model_effect(self):
        result=h.summary(observations())
        for p in result['pairwise']['predict_ns']:
            self.assertTrue(p['order_sign_reversal'])
            self.assertEqual(p['numerator_faster_blocks'],6)
        self.assertEqual(result['measured_calls'],1152)
        self.assertEqual(result['unique_input_states'],256)

    def test_exact_matching_and_ties(self):
        rows = observations()
        tied = h.summary(rows)['phase_drift']
        self.assertEqual(tied['aligned_pairs'],0)
        self.assertEqual(tied['changed_winner_pairs'],0)
        for row in rows:
            if row['label'] == h.H:
                m=row['metrics']
                m.update(predict_ns=20 if row['block']<6 else 3,
                         encode_and_provider_ns=1 if row['block']>=6 else 7,
                         read_decode_ns=1 if row['block']>=6 else 7)
        drift=h.summary(rows)['phase_drift']
        self.assertEqual(drift['aligned_pairs'],6)
        self.assertEqual(drift['changed_winner_pairs'],6)
        for pair in drift['pairs']:
            self.assertEqual(h.design()[pair['first_block']-1],h.design()[pair['repeat_block']-1])
        x=next(r['metrics'] for r in rows if r['label']==h.H and r['block']==0)
        x['encode_and_provider_ns']=0
        x['eight_call_medians_ns']=[1,1,44,44]
        drift=h.summary(rows)['phase_drift']
        self.assertEqual(drift['aligned_pairs'],5)
        self.assertEqual(drift['blocks_with_both_octet_winners'],[1])

    def test_constant_effect_not_reversed(self):
        rows=observations()
        for row in rows:
            row['metrics']=h.metrics(trace(3,3) if row['label']==h.H else trace(6,6))
        first=h.summary(rows)['pairwise']['predict_ns'][0]
        self.assertEqual(first['median_ratio'],0.5)
        self.assertFalse(first['order_sign_reversal'])

    def test_incomplete_or_reordered_rejected(self):
        rows=observations()
        for bad in (rows[:-1],rows[::-1],[rows[0]]*36,
                    [dict(rows[0],end_ns=10),*rows[1:]], [dict(rows[0],end_ns=5000),*rows[1:]]):
            with self.assertRaises(ValueError):
                h.summary(bad)

    def test_no_launch_outside_hosted_macos(self):
        with patch.dict(os.environ,{'GITHUB_ACTIONS':'false'}),patch.object(h.subprocess,'run') as proc:
            with self.assertRaises(ValueError):
                h.run(Path('source'),Path('dest'))
            proc.assert_not_called()

    def test_complete_replay_and_refusals(self):
        for fault in ('ok','child','mutation'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve()
                base=root/'shortlist-evidence'
                out=root/'shortlist-bootstrap'/'hosted-recheck'
                out.parent.mkdir()
                (base/'corpus').mkdir(parents=True)
                for k in ('x','y'):
                    (base/f'corpus/0.{k}').write_text(k)
                (base/'corebench').write_bytes(b'placeholder')
                for k in h.LABELS:
                    d=base/'compiled'/k/'model.mlmodelc'
                    d.mkdir(parents=True)
                    (d/'weights').write_bytes(k.encode())
                frozen=dict(orders=h.design(),inputs={k:h.sha(base/f'corpus/0.{k}') for k in 'xy'},
                            driver_sha256=h.sha(base/'corebench'),
                            models={k:h.seal(base/'compiled'/k/'model.mlmodelc') for k in h.LABELS})
                def invoke(cmd,stdout,**kw):
                    self.assertEqual(cmd[-2:],['cpu','32'])
                    self.assertEqual(cmd[2:4],['W','32'])
                    stdout.write(trace())
                    if fault=='mutation':
                        (base/'corebench').write_bytes(b'changed')
                    return SimpleNamespace(returncode=2 if fault=='child' else 0)
                with patch.object(h.platform,'system',return_value='Darwin'), \
                     patch.object(h.platform,'machine',return_value='arm64'), \
                     patch.object(h.os,'geteuid',return_value=501), \
                     patch.dict(os.environ,{'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_TEMP':str(root)}), \
                     patch.object(h,'qualify',return_value=frozen), \
                     patch.object(h.time,'monotonic_ns',side_effect=itertools.count(0,100000)), \
                     patch.object(h.subprocess,'run',side_effect=invoke):
                    if fault!='ok':
                        with self.assertRaises(ValueError):
                            h.run(base,out)
                        self.assertTrue((out/'incomplete.json').exists())
                        self.assertFalse((out/'summary.json').exists())
                        continue
                    h.run(base,out)
                    self.assertEqual(h.replay(base,out),json.loads((out/'summary.json').read_text()))
                    for file in ('35.txt','design.json','windows.jsonl'):
                        p=out/file;before=p.read_bytes()
                        p.write_bytes(b'{}')
                        with self.assertRaises(ValueError):
                            h.replay(base,out)
                        p.write_bytes(before)


if __name__=='__main__':
    unittest.main()
