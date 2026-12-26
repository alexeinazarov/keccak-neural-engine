import collections
import random
import unittest
from benchmark_sessions import balanced_orders,session_order,MODES

class BenchmarkDesignTests(unittest.TestCase):
    def test_position_balance_within_each_block(self):
        schedule=list(balanced_orders(MODES,30,random.Random(20261225)))
        self.assertEqual(len(schedule),30)
        for start in range(0,30,6):
            for i in range(6):self.assertEqual(collections.Counter(row[i] for row in schedule[start:start+6]),collections.Counter(MODES))
    def test_order_factorial(self):
        self.assertEqual(len({session_order(i) for i in range(4)}),4)
    def test_invalid_length(self):
        with self.assertRaises(ValueError):list(balanced_orders(MODES,31,random.Random(1)))

if __name__=='__main__':unittest.main()
