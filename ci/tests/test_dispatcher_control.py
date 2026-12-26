import unittest
from dispatcher_cpu_probe import exercise
import hashlib

class DispatcherControlTests(unittest.TestCase):
    def test_matched_schedule_and_exact_completion(self):
        def fn(ms):return [hashlib.sha3_256(m).digest() for m in ms]
        work=[([bytes([i])],fn([bytes([i])])) for i in range(3)]
        a=exercise(fn,work,100,2,'serial');b=exercise(fn,work,100,2,'bounded_async')
        self.assertEqual([r['offered_offset_ns'] for r in a],[r['offered_offset_ns'] for r in b])
        self.assertEqual([r['result_sha256'] for r in a],[r['result_sha256'] for r in b]);self.assertTrue(all(r['verified'] for r in a+b))
    def test_wrong_output_fails(self):
        with self.assertRaises(AssertionError):exercise(lambda ms:[b'bad'],[([b'abc'],[b'good'])],100,2,'serial')

if __name__=='__main__':unittest.main()
