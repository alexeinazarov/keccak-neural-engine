"""Specification-derived tests independent of Apple's trace format.
Model counts are finite logical coverage only; actual filesystem tests use fixtures.
"""
import itertools
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "runtime/mac"), str(ROOT / "comparators"), str(ROOT)]
from assurance_model import DEVICES, Verdict, classify, journal_shape
import commission_state as journal
import test_staged_commissioning as fixtures

class EvidenceModelTests(unittest.TestCase):
    def test_exhaustive_four_operation_model(self):
        subsets = [frozenset(c) for n in range(1, 4)
                   for c in itertools.combinations(sorted(DEVICES), n)]
        counts = {v: 0 for v in Verdict}
        for obs in itertools.product(subsets, repeat=4):
            worlds = [all(d == "ANE" for d in world) for world in itertools.product(*obs)]
            expected = Verdict.PASS if all(worlds) else Verdict.FAIL if not any(worlds) else Verdict.INCONCLUSIVE
            result = classify(obs)
            self.assertEqual(result, expected, obs)
            counts[result] += 1
        self.assertEqual(sum(counts.values()), 2401)
        self.assertEqual(counts[Verdict.PASS], 1)
        self.assertEqual(counts[Verdict.FAIL], 2145)
        self.assertEqual(counts[Verdict.INCONCLUSIVE], 255)
    def test_unknowns_never_pass(self):
        for obs in [[], [frozenset()], [frozenset({"NE?"})]]:
            with self.assertRaises(ValueError):
                classify(obs)
        self.assertIs(classify([frozenset({"ANE"}), DEVICES]), Verdict.INCONCLUSIVE)
    def test_refinement_cannot_reverse_decisive_result(self):
        subsets = [frozenset(c) for n in range(1, 4)
                   for c in itertools.combinations(sorted(DEVICES), n)]
        for obs in itertools.product(subsets, repeat=2):
            verdict = classify(obs)
            for refinement in itertools.product(*[[s for s in subsets if s <= p] for p in obs]):
                if verdict is not Verdict.INCONCLUSIVE:
                    self.assertIs(classify(refinement), verdict)

class JournalContractTests(unittest.TestCase):
    def test_exact_abstract_grammar(self):
        legal = 0
        for states in itertools.product("DSA", repeat=len(journal.STAGES)):
            want = re.fullmatch("D*S?A*", "".join(states)) is not None
            try:
                j, interrupted = journal_shape(states)
            except ValueError:
                self.assertFalse(want, states)
            else:
                self.assertTrue(want, states)
                self.assertEqual(j, states.count("D"))
                self.assertEqual(interrupted, "S" in states)
                legal += 1
        self.assertEqual(legal, 2 * len(journal.STAGES) + 1)
    def test_actual_prefix_wrong_stage_nonmutating(self):
        for k in range(len(journal.STAGES)+1):
            t = fixtures.StateTests()
            t.setUp()
            try:
                for name in journal.STAGES[:k]:
                    t.act(name)
                for i, name in enumerate(journal.STAGES):
                    if i == k:
                        continue
                    before = journal.prefix(t.root)
                    with self.assertRaises(ValueError):
                        journal.stage(t.root, name, lambda: self.fail("unexpected action"))
                    self.assertEqual(journal.prefix(t.root), before)
            finally:
                t.tearDown()
    def test_interruption_each_stage_blocks_all_retries(self):
        for k, stage in enumerate(journal.STAGES):
            t = fixtures.StateTests()
            t.setUp()
            try:
                for name in journal.STAGES[:k]:
                    t.act(name)
                def interrupted():
                    raise OSError("injected crash")
                with self.assertRaises(OSError):
                    journal.stage(t.root, stage, interrupted)
                self.assertEqual(journal.prefix(t.root)[1], stage)
                for name in journal.STAGES:
                    with self.assertRaises(ValueError):
                        journal.stage(t.root, name, lambda: self.fail("unexpected action"))
            finally:
                t.tearDown()

class ReleaseHoldTests(unittest.TestCase):
    def test_target_prepare_and_capture_refuse_without_mutation(self):
        import commission
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with patch.object(commission, "stage") as stage:
                for action in (commission.prepare, commission.capture):
                    with self.assertRaisesRegex(ValueError, "target withheld"):
                        action(root, "v32")
                stage.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])
    def test_ne_benchmark_refuses_before_input_reads(self):
        import measure
        with patch.object(measure, "read") as read:
            with self.assertRaisesRegex(ValueError, "benchmarking withheld"):
                measure.command(SimpleNamespace(backend="coreml", policy="ne"))
            read.assert_not_called()
    def test_target_recorder_refuses_before_mkdir_or_dispatch(self):
        import importlib.util
        # The recorder imports the Apple model module, which is not present in
        # portable CI. Only mock those unused file services; actual record() runs.
        spec = importlib.util.spec_from_file_location("record_hold_fixture", ROOT/"runtime/mac/record.py")
        record = importlib.util.module_from_spec(spec)
        services = SimpleNamespace(sha=None, dump=None, read=None, tree=None)
        with patch.dict(sys.modules, {"device": services}):
            spec.loader.exec_module(record)
        with tempfile.TemporaryDirectory() as td:
            run=Path(td)/journal.TARGET
            with patch.object(record.sys,"platform","darwin"), patch.object(record,"invoke") as invoke:
                with self.assertRaisesRegex(ValueError,"target withheld"):
                    record.record(run,"predict","unused","Combined")
                invoke.assert_not_called()
            self.assertFalse(run.exists())

if __name__ == "__main__":
    unittest.main()
