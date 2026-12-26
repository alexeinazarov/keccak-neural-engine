import hashlib
import queue
import threading
import unittest
from unittest.mock import patch

from dispatcher_cpu_probe import exercise


class DispatcherControlTests(unittest.TestCase):
    @staticmethod
    def fn(messages):
        return [hashlib.sha3_256(m).digest() for m in messages]

    def workload(self, count):
        return [([bytes([i])], self.fn([bytes([i])])) for i in range(count)]

    def assert_completed_exactly(self, rows, workload):
        for row in rows:
            self.assertEqual(row['status'], 'completed')
            self.assertTrue(row['verified'])
            want = workload[row['batch_id']][1]
            self.assertEqual(row['result_sha256'], hashlib.sha256(b''.join(want)).hexdigest())

    def test_matched_schedule_and_exact_completion(self):
        work = self.workload(3)
        # Capacity >= offered workload makes completion independent of whether
        # the worker is scheduled between admissions. This is not a load test.
        a = exercise(self.fn, work, 100, len(work), 'serial')
        b = exercise(self.fn, work, 100, len(work), 'bounded_async')
        self.assertEqual([r['batch_id'] for r in a], list(range(len(work))))
        self.assertEqual([r['batch_id'] for r in b], list(range(len(work))))
        self.assertEqual([r['offered_offset_ns'] for r in a],
                         [r['offered_offset_ns'] for r in b])
        self.assert_completed_exactly(a + b, work)

    def test_queue_full_is_accounted_for_without_digest(self):
        work = self.workload(4)
        capacity = 2
        real_queue = queue.Queue

        class AdmissionGatedQueue(real_queue):
            """Keep the consumer behind an explicit barrier until all offers."""
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.attempts = 0
                self.offers_done = threading.Event()
                self.gate_timed_out = False

            def get(self, *args, **kwargs):
                # Release even if the barrier times out, avoiding a hung test.
                if not self.offers_done.wait(timeout=10):
                    self.gate_timed_out = True
                return super().get(*args, **kwargs)

            def put_nowait(self, item):
                try:
                    return super().put_nowait(item)
                finally:
                    self.attempts += 1
                    if self.attempts == len(work):
                        self.offers_done.set()

            def put(self, item, *args, **kwargs):
                if item is None:  # Cleanup cannot strand the worker.
                    self.offers_done.set()
                return super().put(item, *args, **kwargs)

        controlled = AdmissionGatedQueue(maxsize=capacity)
        with patch('dispatcher_cpu_probe.queue.Queue', return_value=controlled):
            rows = exercise(self.fn, work, 100, capacity, 'bounded_async')
        self.assertFalse(controlled.gate_timed_out)
        self.assertEqual(controlled.attempts, len(work))
        self.assertEqual([r['batch_id'] for r in rows], list(range(len(work))))
        self.assertEqual([r['offered_offset_ns'] for r in rows],
                         [i * 10_000_000 for i in range(len(work))])
        self.assertEqual([r['status'] for r in rows],
                         ['completed'] * capacity + ['rejected_full'] * (len(work) - capacity))
        self.assert_completed_exactly(rows[:capacity], work)
        for row in rows[capacity:]:
            self.assertFalse(row['verified'])
            self.assertNotIn('result_sha256', row)
            self.assertNotIn('completion_offset_ns', row)
            self.assertEqual(row['queue_depth_at_admit'], capacity)

    def test_wrong_output_fails(self):
        for mode in ('serial', 'bounded_async'):
            with self.subTest(mode=mode), self.assertRaises(AssertionError):
                exercise(lambda ms: [b'bad'], [([b'abc'], [b'good'])], 100, 2, mode)


if __name__ == '__main__':
    unittest.main()
