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
            with patch('clock_os_snapshot.IS_DARWIN',False),patch.object(h.platform,"system",return_value="Darwin"),patch.object(h.platform,"machine",return_value="arm64"),patch.object(h.sp,"run",return_value=Mock(stdout=json.dumps(valid()).encode(),returncode=0)) as run:
                self.assertEqual(h.run(target),0)
                self.assertEqual(run.call_args.args[0][-1],"--consent-pid-log")
                self.assertNotIn("--allow-ne-policy",run.call_args.args[0])
            self.assertEqual(json.loads(target.read_text())["state"],"PASSED_DIAGNOSTIC_ONLY")
            target.unlink()
            with patch('clock_os_snapshot.IS_DARWIN',False),patch.object(h.platform,"system",return_value="Darwin"),patch.object(h.platform,"machine",return_value="arm64"),patch.object(h.sp,"run",return_value=Mock(stdout=b"PRIVATE MALFORMED",returncode=1)):
                self.assertEqual(h.run(target),2)
            self.assertNotIn("PRIVATE",target.read_text())

    def _workflow_blocks(self):
        workflow=(ROOT/".github/workflows/physical-mac-kit.yml").read_text()
        import re
        header,body=workflow.split("jobs:\n",1)
        blocks=re.split(r"^  ([a-z0-9-]+):\s*\n",body,flags=re.MULTILINE)
        self.assertEqual(blocks[0],"")
        self.assertEqual(blocks[1::2],["build","publish-evidence","pid-control"])
        return header,dict(zip(blocks[1::2],blocks[2::2],strict=True))

    def _job_script(self,job,name):
        step=job.split("      - name: "+name+"\n",1)[1]
        raw=step.split("        run: |\n",1)[1].split("\n      - ",1)[0]
        return "\n".join(line[10:] for line in raw.splitlines())

    def test_manual_diagnostic_excludes_all_repository_write_jobs(self):
        header,jobs=self._workflow_blocks()
        # Main has no trace_calibration input. The boolean diagnostic mode
        # replaces, rather than combines with, the existing ordinary path.
        self.assertIn("      pid_control_diagnostic:\n",header)
        input_block=header.split("      pid_control_diagnostic:\n",1)[1].split("permissions:",1)[0]
        self.assertIn("        type: boolean\n",input_block)
        self.assertIn("        default: false\n",input_block)
        self.assertIn("permissions:\n  contents: read\n",header)
        build,publish,job=(jobs[n] for n in ("build","publish-evidence","pid-control"))
        self.assertIn("    if: ${{ !inputs.pid_control_diagnostic }}\n",build)
        original_guard="!cancelled() && github.ref == 'refs/heads/main' && github.actor == github.repository_owner && (needs.build.result == 'success' || needs.build.result == 'failure')"
        self.assertIn("    if: ${{ always() && !inputs.pid_control_diagnostic && "+original_guard+" }}\n",publish)
        self.assertIn("    needs: build\n",publish)
        self.assertIn("    permissions:\n      contents: write\n",publish)
        self.assertIn("    if: ${{ inputs.pid_control_diagnostic }}\n",job)
        self.assertIn("    runs-on: ${{ inputs.macos_runner }}\n",job)
        self.assertIn("    permissions:\n      contents: read\n",job)
        self.assertIn("          persist-credentials: false\n",job)
        self.assertNotIn("contents: write",job)
        self.assertNotIn("persist-credentials: true",job)
        self.assertNotIn("git push",job)
        self.assertNotIn("git commit",job)
        self.assertNotIn("publish_results",job)
        self.assertNotIn("--allow-ne-policy",job)
        self.assertNotIn("continue-on-error",job)
        self.assertNotIn("needs:",job)
        # Only the two bounded receipts, not an entire directory or raw trace.
        upload=job.split("      - uses: actions/upload-artifact@",1)[1]
        self.assertIn("        if: always()\n",upload)
        self.assertIn("          if-no-files-found: error\n",upload)
        paths=upload.split("          path: |\n",1)[1].split("          if-no-files-found",1)[0].splitlines()
        self.assertEqual([x.strip() for x in paths],["${{ runner.temp }}/pid-control-receipt/diagnostic.json","${{ runner.temp }}/pid-control-receipt/strict-clock-series.json"])
        strict=job.split("      - name: Require complete and consistent clock-series control evidence\n",1)[1].split("      - uses:",1)[0]
        self.assertIn("        if: ${{ always() && !cancelled() }}\n",strict)
        self.assertIn("physical-mac/tools/strict_pid_clock_series.py",strict)
        self.assertIn('test -s "$RUNNER_TEMP/pid-control-receipt/diagnostic.json"',strict)
        self.assertIn('test -s "$RUNNER_TEMP/pid-control-receipt/strict-clock-series.json"',strict)
        self.assertIn('tests.countTestCases() == 0',job)
        self.assertIn('result.testsRun > 0',job)
        self.assertLess(job.index("Observe six exact CPU-only controls"),job.index("Require complete and consistent clock-series control evidence"))

    def test_exact_workflow_entrypoint_linux_refuses_and_saves_receipt(self):
        _,jobs=self._workflow_blocks()
        job=jobs["pid-control"]
        script=self._job_script(job,"Observe six exact CPU-only controls without persisting raw events")
        if sys.platform!="linux":self.skipTest("Linux-only refusal path")
        strict=self._job_script(job,"Require complete and consistent clock-series control evidence")
        with tempfile.TemporaryDirectory() as d:
            env=dict(os.environ,RUNNER_TEMP=d)
            proc=sp.run(["bash","-c",script],cwd=ROOT,env=env,stdout=sp.PIPE,stderr=sp.PIPE)
            self.assertEqual(proc.returncode,2)
            r=json.loads((Path(d)/"pid-control-receipt/diagnostic.json").read_text())
            self.assertEqual(r["state"],"FAILED_OR_INCOMPLETE")
            self.assertEqual(r["reason"],"MACOS_REQUIRED")
            # Run the strict check after the baseline refusal as always()/!cancelled()
            # does, never convert a failed baseline or missing receipt to green.
            q=sp.run(["bash","-c",strict],cwd=ROOT,env=env,stdout=sp.PIPE,stderr=sp.PIPE)
            self.assertNotEqual(q.returncode,0)
            out=Path(d)/"pid-control-receipt/strict-clock-series.json"
            self.assertTrue(out.is_file())
            self.assertIsInstance(json.loads(out.read_text()),dict)
        with tempfile.TemporaryDirectory() as d:
            q=sp.run(["bash","-c",strict],cwd=ROOT,env=dict(os.environ,RUNNER_TEMP=d),stdout=sp.PIPE,stderr=sp.PIPE)
            self.assertNotEqual(q.returncode,0)
            self.assertTrue((Path(d)/"pid-control-receipt/strict-clock-series.json").is_file())

    def test_local_combined_cli_requires_consent_and_fresh_private_folder(self):
        cli=[sys.executable,"-B",str(TOOLS/"strict_pid_clock_series.py")]
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"private"
            refused=sp.run(cli+["--local-out",str(out)],capture_output=True,timeout=10)
            self.assertNotEqual(refused.returncode,0)
            self.assertFalse(out.exists())
            if sys.platform!="linux":return  # never launch actual native logging during tests
            refusal=sp.run(cli+["--consent-pid-log","--local-out",str(out)],capture_output=True,timeout=10)
            self.assertNotEqual(refusal.returncode,0)
            self.assertIn(b"instruments=NOT_TESTED ane=NOT_TESTED release=NOT_TESTED",refusal.stdout)
            self.assertEqual(out.stat().st_mode&0o777,0o700)
            files=sorted(out.iterdir())
            self.assertEqual([x.name for x in files],["diagnostic.json","strict-clock-series.json"])
            self.assertTrue(all(x.stat().st_mode&0o777==0o600 for x in files))
            baseline=json.loads(files[0].read_text())
            self.assertEqual(baseline["state"],"FAILED_OR_INCOMPLETE")
            self.assertEqual(baseline["reason"],"MACOS_REQUIRED")
            before={x.name:x.read_bytes() for x in files}
            again=sp.run(cli+["--consent-pid-log","--local-out",str(out)],capture_output=True,timeout=10)
            self.assertNotEqual(again.returncode,0)
            self.assertEqual(before,{x.name:x.read_bytes() for x in files})

    def test_local_combined_runs_one_baseline_and_checks_same_receipt(self):
        import strict_pid_clock_series as strict
        from test_strict_pid_clock_series import receipt,full_capture
        for mode,expected_rc in (("constant",0),("excursion",2)):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                root=Path(d)/"private"
                def write_one(path,*,scope):
                    self.assertEqual(scope,"LOCAL_CPU_COMPATIBILITY_DIAGNOSTIC_ONLY")
                    self.assertEqual(path,root/"diagnostic.json")
                    result=receipt(full_capture(mode));result["scope"]=scope
                    path.write_text(json.dumps(result))
                    return 0
                with patch.object(h,"run",side_effect=write_one) as baseline:
                    rc=strict.main(["--consent-pid-log","--local-out",str(root)])
                baseline.assert_called_once_with(root/"diagnostic.json",scope="LOCAL_CPU_COMPATIBILITY_DIAGNOSTIC_ONLY")
                self.assertEqual(rc,expected_rc)
                data=json.loads((root/"strict-clock-series.json").read_text())
                import hashlib
                self.assertEqual(data["input_receipt_sha256"],hashlib.sha256((root/"diagnostic.json").read_bytes()).hexdigest())
                self.assertEqual(data["state"],"PASSED_STRICT_CPU_CLOCK_CONSISTENCY_ONLY" if expected_rc==0 else "FAILED_OR_INCOMPLETE")

if __name__=="__main__":unittest.main()
