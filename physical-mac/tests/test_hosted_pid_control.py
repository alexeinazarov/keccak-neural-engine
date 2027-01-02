"""Portable workflow and hosted PID-diagnostic adapter checks."""
import copy
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

ROOT=Path(__file__).resolve().parents[2]
TOOLS=ROOT/"physical-mac/tools"
sys.path.insert(0,str(TOOLS))
import hosted_pid_control as h
import pid_log_capture as capture


def valid():
    return dict(capture="COMPLETE",reason="COMPLETED",requested_policy="CPU_ONLY",preservation="MEMORY_ONLY",placement="UNRESOLVED",
                control=dict(call_count=6,exact_call_count=6,anchor_count=8,wall_resolution_ns=1,capture_complete=True,logger_started=True,
                             logger_stopped_before_child_exit=True,sentinel_seen=True,forced_kill=False),
                analysis=dict(state="DESCRIPTIVE_ONLY",capture_complete=True,observed_coverage=True,
                    observed_nonreadiness_message_rows=1,clock_comparability="BOTH",readiness=dict(state="RECHECKED",matched_rows=1,conflicting_rows=0),
                    placement="UNRESOLVED",log_loss="UNKNOWN",status_counts={"OTHER":1},
                    wall_calibration=dict(resolution_state="VALID_1NS",wall_resolution_ns=1,selected_model="ORIGINAL_ZERO_PAD",
                        before_anchors=4,after_anchors=4,original={phase:dict(state="FEASIBLE",width_ns=2,separation_ns=0)
                             for phase in ("before","after","combined")},corrected=None),
                    mappings={clock:dict(measured_width_ns=2,policies={"ZERO":dict(state="DESCRIPTIVE_ONLY",guard_ns=0),"MEASURED":dict(state="DESCRIPTIVE_ONLY",guard_ns=3)})
                              for clock in ("mach","wall")},
                    inventory=dict(distinct_identity_values={"processID":1},collector_exclusions={"foreign_log_lines":0})))


class HostedPID(unittest.TestCase):
    def test_requirements(self):
        self.assertEqual(h.project(valid(),0)["state"],"PASSED_DIAGNOSTIC_ONLY")
        for path,bad in (("capture","INCOMPLETE"),("reason","INCOMPLETE"),("control.anchor_count",7),("placement","CONFIRMED"),("requested_policy","CPU_AND_NE"),("preservation","ENCRYPTED"),
                        ("control.call_count",5),("control.exact_call_count",5),("control.forced_kill",True),
                        ("control.logger_started",False),("control.logger_stopped_before_child_exit",False),
                        ("control.sentinel_seen",False),("analysis.readiness.state","MISSING"),
                        ("analysis.state","UNAVAILABLE"),("analysis.capture_complete",False),("analysis.inventory.distinct_identity_values.processID",2),
                        ("analysis.observed_coverage",False),("analysis.observed_nonreadiness_message_rows",0),
                        ("analysis.clock_comparability","PARTIAL_OR_UNAVAILABLE"),
                        ("control.wall_resolution_ns",1000),("analysis.wall_calibration.resolution_state","ANCHOR_GRID_MISMATCH"),
                        ("analysis.wall_calibration.before_anchors",3),("analysis.wall_calibration.original.combined.state","DISJOINT"),
                        ("analysis.mappings.wall.measured_width_ns",100001),
                        ("analysis.mappings.wall.policies.ZERO.state","CLOCK_DISCONTINUITY"),("analysis.mappings.wall.policies.ZERO.guard_ns",1)):
            d=valid();parent=d
            names=path.split(".")
            for key in names[:-1]:parent=parent[key]
            parent[names[-1]]=bad
            self.assertEqual(h.project(d,0)["state"],"FAILED_OR_INCOMPLETE",path)
        self.assertEqual(h.project(valid(),2)["state"],"FAILED_OR_INCOMPLETE")
        missing=h.project({},2)
        self.assertIsNone(missing["analysis"]["status_counts"]["PID_MALFORMED"])
        self.assertIsNone(missing["analysis"]["inventory"]["raw_lines"])
        self.assertIsNone(missing["analysis"]["inventory"]["key_type_counts"]["eventMessage"]["STRING"])

    def test_resolution_bounded_hypothesis(self):
        d=valid()
        d["control"]["wall_resolution_ns"]=1000
        wall=d["analysis"]["wall_calibration"]
        wall.update(resolution_state="VALID_1US",wall_resolution_ns=1000,selected_model="MICROSECOND_TRUNCATION_HYPOTHESIS",
                    corrected=copy.deepcopy(wall["original"]))
        wall["original"]["combined"].update(state="DISJOINT",width_ns=None,separation_ns=510)
        wall["corrected"]["combined"]["width_ns"]=489
        d["analysis"]["mappings"]["wall"]["measured_width_ns"]=489
        d["analysis"]["mappings"]["wall"]["policies"]["MEASURED"]["state"]="ORIGINAL_GUARD_UNAVAILABLE"
        result=h.project(d,0)
        self.assertEqual(result["state"],"PASSED_DIAGNOSTIC_ONLY")
        w=result["analysis"]["wall_calibration"]
        self.assertEqual(w["original"]["combined"]["separation_ns"],510)
        self.assertEqual(w["corrected"]["combined"]["width_ns"],489)
        wide=copy.deepcopy(d)
        wide["analysis"]["mappings"]["wall"]["measured_width_ns"]=100001
        wide["analysis"]["wall_calibration"]["corrected"]["combined"]["width_ns"]=100001
        self.assertEqual(h.project(wide,0)["state"],"FAILED_OR_INCOMPLETE")
        d["analysis"]["wall_calibration"]["corrected"]["combined"]["state"]="DISJOINT"
        self.assertEqual(h.project(d,0)["state"],"FAILED_OR_INCOMPLETE")

    def test_projection_no_raw(self):
        d=valid();secret="DO_NOT_PUBLISH_RAW_VALUE"
        d.update(raw_log_base64=secret,readiness_nonce=secret,pid=12345678,reason=secret)
        d["control"]["file_path"]=secret
        d["analysis"]["inventory"]={"raw_lines":22,"key_type_counts":{secret:{"STRING":4},"eventMessage":{"STRING":22,secret:23}},
                                   "distinct_identity_values":{"processImagePath":7,secret:9}}
        d["analysis"]["status_counts"]={"OTHER":20,secret:22}
        d["analysis"]["mappings"]={"mach":{"measured_width_ns":35,"policies":{secret:{"state":secret}}}}
        d["analysis"]["wall_calibration"]["original"]["combined"].update(offset=12345678,raw=secret)
        d["analysis"]["wall_calibration"][secret]=secret
        d["compiler_diagnostics"]={"truncated":False,"locations":[{"line":4,"column":3,"kind":"ERROR","category":secret,"path":secret}]}
        r=h.project(d,0)
        text=json.dumps(r)
        self.assertNotIn(secret,text)
        self.assertNotIn("12345678",text)
        self.assertEqual(r["analysis"]["inventory"]["raw_lines"],22)
        self.assertEqual(r["analysis"]["inventory"]["key_type_counts"]["eventMessage"]["STRING"],22)
        self.assertEqual(r["analysis"]["mappings"]["mach"]["measured_width_ns"],35)
        self.assertEqual(r["compiler_diagnostics"]["locations"][0]["line"],4)

    def test_compiler_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"diagnostic"
            f.write_bytes(b"/secret/path/PIDControl.swift:19:2: error: cannot find 'secret' in scope\n"
                          b"private raw data\n/secret/PIDControl.swift:22:6: warning: secret text\n")
            result=capture.compiler_diagnostics(f)
            self.assertEqual(result["locations"],[dict(line=19,column=2,kind="ERROR",category="SYMBOL_NOT_FOUND"),
                dict(line=22,column=6,kind="WARNING",category="OTHER")])
            self.assertNotIn("secret",json.dumps(result))

    def test_cli_adapter_entry(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/"receipt.json"
            with patch.object(h.platform,"system",return_value="Darwin"),patch.object(h.platform,"machine",return_value="arm64"),patch.object(h.sp,"run",return_value=Mock(stdout=json.dumps(valid()).encode(),returncode=0)) as run:
                self.assertEqual(h.run(target),0)
                self.assertEqual(run.call_args.args[0][-1],"--consent-pid-log")
                self.assertNotIn("--allow-ne-policy",run.call_args.args[0])
            self.assertEqual(json.loads(target.read_text())["state"],"PASSED_DIAGNOSTIC_ONLY")
            target.unlink()
            with patch.object(h.platform,"system",return_value="Darwin"),patch.object(h.platform,"machine",return_value="arm64"),patch.object(h.sp,"run",return_value=Mock(stdout=b"PRIVATE MALFORMED",returncode=1)):
                self.assertEqual(h.run(target),2)
            self.assertNotIn("PRIVATE",target.read_text())

    def test_exact_workflow_entrypoint_linux_refuses_and_saves_receipt(self):
        workflow=(ROOT/".github/workflows/physical-mac-kit.yml").read_text()
        self.assertIn("pid_control_diagnostic:",workflow)
        self.assertIn("if: ${{ inputs.trace_calibration && inputs.pid_control_diagnostic }}",workflow)
        self.assertIn("if: ${{ !inputs.pid_control_diagnostic }}",workflow)
        job=workflow.split("  pid-control:",1)[1].split("# No public push",1)[0]
        self.assertIn("if: ${{ inputs.pid_control_diagnostic && !inputs.trace_calibration }}",job)
        self.assertIn("runs-on: ${{ inputs.macos_runner }}",job)
        self.assertNotIn("--allow-ne-policy",job)
        self.assertNotIn("continue-on-error",job)
        raw=job.split("        run: |\n",1)[1].split("\n      - ",1)[0]
        script="\n".join(line[10:] for line in raw.splitlines())
        if sys.platform=="darwin":self.skipTest("Linux-only refusal path")
        with tempfile.TemporaryDirectory() as d:
            proc=sp.run(["bash","-c",script],cwd=ROOT,env=dict(os.environ,RUNNER_TEMP=d),
                        stdout=sp.PIPE,stderr=sp.PIPE)
            self.assertEqual(proc.returncode,2)
            r=json.loads((Path(d)/"pid-control-receipt/diagnostic.json").read_text())
            self.assertEqual(r["state"],"FAILED_OR_INCOMPLETE")
            self.assertEqual(r["reason"],"MACOS_REQUIRED")

if __name__=="__main__":unittest.main()
