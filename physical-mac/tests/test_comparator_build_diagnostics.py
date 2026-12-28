import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "comparators"
sys.path.insert(0, str(ROOT))
from ci_diagnostics import MAX_READ, annotations, collect

class BuildDiagnostics(unittest.TestCase):
    def test_command_exit_and_stage_receipt(self):
        for rc in (0, 1, 17, 127):
            with self.subTest(rc=rc), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                script = 'set -euo pipefail; source "$1"; record_build_stage "$2" native bash -c \'printf "private log\\n" >&2; exit "$1"\' _ "$3"; echo next'
                proc = subprocess.run(["bash", "-c", script, "_", str(ROOT / "build_stage.sh"), tmp, str(rc)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, rc)
                self.assertEqual((out / "native.exit").read_text(), f"{rc}\n")
                self.assertEqual((out / "native.log").read_text(), "private log\n")
                self.assertIn("bash", (out / "native.argv").read_text())
                self.assertNotIn("private log", proc.stderr)
                if rc:
                    self.assertIn(f"native (exit {rc})", proc.stderr)
                    self.assertNotIn("next", proc.stdout)
                else:
                    self.assertIn("next", proc.stdout)

    def test_bounded_redaction_and_injection_safe_annotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out/"native.exit").write_text("1\n")
            (out/"native.log").write_bytes((tmp + "\n::warning:: fake%0D\r\n" + "x" * MAX_READ).encode())
            (out/"gpu.exit").write_text("0\n")
            (out/"gpu.log").write_text("should not be exported")
            (out/"corebench.log").write_text("interrupted")
            (out/"other.log").write_text("unallowlisted")
            (out/"native-arm.status").write_text("skip\n")
            report = collect(out, {tmp: "<TEST_ROOT>"})
            self.assertTrue(report["native_arm_skipped"])
            rows = {r["stage"]: r for r in report["stages"]}
            self.assertEqual(set(rows), {"native", "gpu", "corebench"})
            self.assertEqual(rows["native"]["exit"], 1)
            self.assertTrue(rows["native"]["truncated"])
            self.assertNotIn(tmp, rows["native"]["diagnostic"])
            self.assertIn("<TEST_ROOT>", rows["native"]["diagnostic"])
            self.assertNotIn("diagnostic", rows["gpu"])
            self.assertEqual(rows["corebench"]["status"], "incomplete")
            messages = annotations(report)
            self.assertEqual(len(messages), 2)
            self.assertTrue(messages[0].startswith("::error title=Comparator build stage::"))
            self.assertNotIn("\n", messages[0])
            self.assertNotIn("\r", messages[0])
            self.assertIn("%0A::warning:: fake%250D%0D%0A", messages[0])

    def test_absent_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(collect(Path(tmp)/"missing", {})["stages"], [])
            self.assertFalse(collect(Path(tmp)/"missing", {})["build_directory_present"])

if __name__ == "__main__":
    unittest.main()
