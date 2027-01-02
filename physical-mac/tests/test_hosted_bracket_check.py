"""Portable deterministic test for hosted-only equal-unit geometry."""
from pathlib import Path
import copy
import json
import sys
import unittest
from unittest.mock import Mock
sys.path[:0]=[str(Path(__file__).resolve().parents[1])]
from hosted_bracket_check import calculate,inspect

class Bracket(unittest.TestCase):
    def setUp(self):
        self.rows=[]
        self.roster={}
        for i in range(32):
            a=1000+i*100
            self.rows.append(dict(iteration=i,exact=True,enabled=True,enabled_end=True,
                                  outer_begin=a,start_ns=a+10,end_ns=a+30,outer_end=a+40))
            self.roster[i]=(a-500+5,a-500+35)
    def test_exact_fit(self):
        out=calculate(self.rows,self.roster)
        self.assertEqual(out['state'],'FEASIBLE')
        self.assertEqual(out['all_endpoints'],dict(endpoints=64,feasible=True,width=10,mismatch=0))
        self.assertTrue(out['train_holdout_intersection'])
        # No absolute values appear in output. Translate either clock epoch.
        self.assertNotIn('500',json.dumps(out))
        shifted={i:(a+1234567,b+1234567) for i,(a,b) in self.roster.items()}
        self.assertEqual(out,calculate(self.rows,shifted))
    def test_disjoint_holdout(self):
        for i in range(16,32):
            a,b=self.roster[i]
            self.roster[i]=(a+11,b+11)
        out=calculate(self.rows,self.roster)
        self.assertEqual(out['state'],'INFEASIBLE')
        self.assertTrue(out['train']['feasible'])
        self.assertTrue(out['holdout']['feasible'])
        self.assertEqual(out['train_holdout_mismatch'],1)
        self.assertEqual(out['all_endpoints']['mismatch'],1)
    def test_closed_edge(self):
        for i in range(16,32):
            a,b=self.roster[i];self.roster[i]=(a+10,b+10)
        out=calculate(self.rows,self.roster)
        self.assertEqual(out['state'],'FEASIBLE')
        self.assertEqual(out['all_endpoints']['width'],0)
    def test_wrong_units(self):
        self.roster={i:(a*2,b*2) for i,(a,b) in self.roster.items()}
        self.assertEqual(calculate(self.rows,self.roster)['state'],'INFEASIBLE')
    def test_one_outlier(self):
        a,b=self.roster[15]
        self.roster[15]=(a,b+15)
        out=calculate(self.rows,self.roster)
        self.assertEqual(out['state'],'INFEASIBLE')
        self.assertEqual(out['all_endpoints']['mismatch'],5)
        self.assertIsNone(out['train_holdout_mismatch'])
        self.assertEqual(out['minimum_symmetric_integer_pad'],3)
        self.assertEqual(out['single_call_removals_restoring_fit'],1)
        self.assertEqual(out['begin']['mismatch'],0)
        self.assertEqual(out['end']['mismatch'],5)
        self.assertIsNone(out['all_train_offsets_survive_holdout'])
    def test_partial_and_full_holdout(self):
        from hosted_bracket_check import console
        base=calculate(self.rows,self.roster)
        self.assertTrue(base['all_train_offsets_survive_holdout'])
        self.assertIsNone(base['single_call_removals_restoring_fit'])
        a,b=self.roster[31]; self.roster[31]=a+1,b+1
        narrowed=calculate(self.rows,self.roster)
        self.assertTrue(narrowed['train_holdout_intersection'])
        self.assertFalse(narrowed['all_train_offsets_survive_holdout'])
        self.assertEqual(narrowed['all_endpoints']['width'],9)
        self.assertIn('all train offsets survive=False',console(narrowed))
        self.assertEqual(narrowed['placement'],'UNRESOLVED')
    def test_failure_across_phases_only(self):
        # Begin and end groups each fit; the two groups are incompatible.
        self.roster={i:(a,b+13) for i,(a,b) in self.roster.items()}
        out=calculate(self.rows,self.roster)
        self.assertTrue(out['begin']['feasible'] and out['end']['feasible'])
        self.assertEqual(out['all_endpoints']['mismatch'],3)
        self.assertEqual(out['single_call_removals_restoring_fit'],0)
        self.assertEqual(out['minimum_symmetric_integer_pad'],2)
    def test_bad_rows(self):
        changes=[lambda x:x.pop(),lambda x:x.reverse(),lambda x:x[1].update(iteration=0),
                 lambda x:x[1].update(enabled=False),lambda x:x[1].update(exact=False),
                 lambda x:x[0].update(start_ns=True),lambda x:x[0].update(start_ns=999),
                 lambda x:x[0].update(outer_end=1200),lambda x:x[0].update(outer_end=2**64)]
        for change in changes:
            rows=copy.deepcopy(self.rows);change(rows)
            with self.subTest(change=change),self.assertRaises(ValueError):
                calculate(rows,self.roster)
    def test_bad_rosters(self):
        changes=[lambda x:x.pop(1),lambda x:x.update({1:x[0]}),
                 lambda x:x.update({0:(1,1)}),lambda x:x.update({0:(-1,2)}),
                 lambda x:x.update({0:(True,2)})]
        for change in changes:
            roster=self.roster.copy();change(roster)
            with self.subTest(change=change),self.assertRaises(ValueError):
                calculate(self.rows,roster)
    def test_refused_recheck(self):
        dual=Mock();dual.data={}
        out=inspect((dual,'.',{},{}),lambda:'RECHECK_FAILED',Mock())
        self.assertEqual(out['state'],'UNAVAILABLE')
        self.assertNotIn('all_endpoints',out)
        self.assertEqual(out['stage'],'INPUT_RECHECK')
        dual._bound_source.assert_not_called()

    def test_existing_real_xml_replay_and_late_refusal(self):
        # Actual existing point + native XML parser, mocked recheck callback
        # (full observer proof belongs to existing marker tests).
        from tempfile import TemporaryDirectory
        from test_builtin_interval_check import prepare
        from test_projection_identity import RECEIPT,sha
        from test_projection_metadata import START
        with TemporaryDirectory() as td:
            d=Path(td);idx,dual=prepare(d)
            receipt=copy.deepcopy(RECEIPT)
            receipt.update(protocol='strict-witness/2.1',producer_first_uptime_ns=START,
                           producer_last_uptime_ns=START+5000)
            for i,c in enumerate(receipt['calls']):
                a=START+1000+i*20
                c.update(exact=True,enabled=True,enabled_end=True,token=receipt['capture'],
                         outer_begin=a-2,start_ns=a+2,end_ns=a+8,outer_end=a+12,
                         before=dict(lo=a-4,hi=a-3,wall=a-3+10000000,cpu=0),
                         after=dict(lo=a+13,hi=a+14,wall=a+14+10000000,cpu=0))
            before=copy.deepcopy(dual.data)
            recheck=Mock(return_value='RECHECKED')
            r=inspect((dual,d,idx,receipt),recheck,sha)
            self.assertEqual(r['state'],'FEASIBLE')
            self.assertEqual(r['all_endpoints']['width'],4)
            self.assertEqual(recheck.call_count,2)
            self.assertEqual(dual.data,before)
            r=inspect((dual,d,idx,receipt),Mock(side_effect=['RECHECKED','RECHECK_FAILED']),sha)
            self.assertEqual(r['state'],'UNAVAILABLE')
            self.assertEqual(r['stage'],'FINAL_RECHECK')
            # Proof callback deliberately lies here; changed XML still refused.
            with (d/'native-interval-export/table-0.xml').open('ab') as out:out.write(b' ')
            r=inspect((dual,d,idx,receipt),Mock(return_value='RECHECKED'),sha)
            self.assertEqual(r['state'],'UNAVAILABLE')
            self.assertEqual(r['stage'],'NATIVE_BIND')

if __name__=='__main__':unittest.main()
