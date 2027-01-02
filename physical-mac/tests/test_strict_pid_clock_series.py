"""Portable adversarial tests of mandatory, fixed CPU host-clock consistency."""
import copy
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS=Path(__file__).resolve().parents[1]/"tools"
sys.path.insert(0,str(TOOLS))
import strict_pid_clock_series as s
import pid_clock_geometry as g
import pid_log_analysis as a
import pid_log_capture as capture
import hosted_pid_control as h
from test_pid_clock_geometry import fixture
from test_pid_log_analysis import envelope,row


def full_capture(mode="constant",q=1):
    raw=envelope([row(1000000,message="synthetic control observation")])
    raw.update(fixture(mode),capture_reason="COMPLETED",requested_policy="CPU_ONLY",forced_kill=False,logger_stderr_bytes=0)
    if q==1000:
        raw["wall_resolution_ns"]=q
        for anchor in raw["anchors"]+[x for c in raw["clock_clusters"] for x in c["samples"]]:
            anchor["wall_ns"]=(anchor["wall_ns"]//q)*q
    return raw


def receipt(raw):
    return h.project(capture.public_summary(raw,"MEMORY_ONLY",a.analyze(raw)),0)


class Strict(unittest.TestCase):
    def test_both_resolutions(self):
        for q in (1,1000):
            r=receipt(full_capture(q=q));out=s.audit(r)
            self.assertEqual(r["state"],"PASSED_DIAGNOSTIC_ONLY")
            self.assertEqual(out["state"],"PASSED_STRICT_CPU_CLOCK_CONSISTENCY_ONLY",out)
            self.assertEqual(out["placement"],"UNRESOLVED")
            self.assertEqual(out["instruments"],out["ane"],out["release"])
            self.assertEqual(out["instruments"],"NOT_TESTED")

    def test_nonunit_timebase_quantized_clock(self):
        f=full_capture(q=1000);f["timebase_numer"]=125;f["timebase_denom"]=3
        for anchor in f["anchors"]+[x for c in f["clock_clusters"] for x in c["samples"]]:
            anchor["wall_ns"]=(10**18+(anchor["continuous"]*125//3))//1000*1000
        r=receipt(f);out=s.audit(r)
        self.assertEqual(out["state"],"PASSED_STRICT_CPU_CLOCK_CONSISTENCY_ONLY",out)
        meta=r["analysis"]["clock_series"]["strict_consistency"]
        self.assertLessEqual(meta["series_elapsed_ns"]-meta["endpoint_elapsed_ns"],meta["elapsed_rounding_bound_ns"])

    def test_middle_excursion_old_green_strict_red(self):
        r=receipt(full_capture("excursion"))
        self.assertEqual(r["state"],"PASSED_DIAGNOSTIC_ONLY")
        out=s.audit(r)
        self.assertEqual(out["original_endpoint_state"],"PASSED_DIAGNOSTIC_ONLY")
        self.assertEqual(out["state"],"FAILED_OR_INCOMPLETE")
        self.assertFalse(out["checks"]["middle_agrees_fixed_constant"])

    def test_old_red_never_promoted(self):
        for mode in ("up","down","gradual"):
            r=receipt(full_capture(mode))
            self.assertEqual(r["state"],"FAILED_OR_INCOMPLETE")
            self.assertFalse(s.audit(r)["checks"]["original_endpoint_pass"])

    def test_bad_continuous_sideband_and_cycle(self):
        f=full_capture();f["clock_clusters"][2]["samples"][1]["continuous"]+=1
        # First 40-sample contradiction can be more than the endpoint band;
        # choose adjustment large enough with room for sample chronology.
        f["clock_clusters"][2]["samples"][1]["continuous"]+=1
        r=receipt(f)
        self.assertEqual(r["state"],"PASSED_DIAGNOSTIC_ONLY")
        self.assertEqual(s.audit(r)["state"],"FAILED_OR_INCOMPLETE")
        f=full_capture();f["calls"][0]["end_continuous"]+=1
        r=receipt(f)
        self.assertEqual(s.audit(r)["state"],"FAILED_OR_INCOMPLETE")

    def test_bad_phase_missing_sample_or_width(self):
        for mutate in (lambda f:f["clock_clusters"].pop(),
                       lambda f:f["clock_clusters"][0]["samples"].pop(),
                       lambda f:f["clock_clusters"][0].update(phase="after_load"),
                       lambda f:f["clock_clusters"][0]["samples"][0].update(phase="idle_0"),
                       lambda f:f["clock_clusters"][0]["samples"][0].update(absolute_before=1000000+100000)):
            f=full_capture();mutate(f)
            self.assertEqual(s.audit(receipt(f))["state"],"FAILED_OR_INCOMPLETE")
        # A broad sample cannot be hidden by intersections of narrower samples.
        f=full_capture();r=f["clock_clusters"][0]["samples"][0];r["absolute_before"]-=100001
        projected=receipt(f)
        self.assertEqual(projected["state"],"PASSED_DIAGNOSTIC_ONLY")
        self.assertFalse(s.audit(projected)["checks"]["no_wide_sample_or_call_bracket"])

    def test_adversarial_aggregate_mutation(self):
        r=receipt(full_capture())
        paths=(("checks.original_endpoint_pass",True),("state","FAILED_OR_INCOMPLETE"),
               ("control.exact_call_count",True),("control.call_count",5),("reason","INCOMPLETE"),
               ("requested_policy","CPU_AND_NE"),("log_loss","ZERO"),("analysis.clock_series.samples",39),
               ("analysis.clock_series.strict_consistency.checked_calls",5),
               ("analysis.clock_series.strict_consistency.samples_per_phase.idle_2.samples",3),
               ("analysis.clock_series.strict_consistency.continuous_cycle_valid",False),
               ("analysis.clock_series.elapsed_ns",0),("analysis.clock_series.strict_consistency.endpoint_elapsed_ns",None),
               ("analysis.inventory.malformed_lines",1),
               ("analysis.clock_series.strict_consistency.wall_order_valid",False),
               ("analysis.clock_series.strict_consistency.continuous_with_calls.state","DISJOINT"),
               ("analysis.clock_series.strict_consistency.wall.width_ns",100001),
               ("analysis.clock_series.strict_consistency.wall.width_ns",3),
               ("analysis.clock_series.strict_consistency.max_wall_sample_width_ns",None),
               ("analysis.clock_series.strict_consistency.max_continuous_call_width_ns",100001),
               ("analysis.clock_series.strict_consistency.samples_per_phase.before.wall.width_ns",100001),
               ("analysis.clock_series.strict_consistency.samples_per_phase.before.continuous.separation_ns",1),
               ("analysis.clock_series.endpoint_vs_series","ENDPOINT_COMPATIBLE_SERIES_DISJOINT"),
               ("analysis.mappings.wall.policies.ZERO.guard_ns",1),
               ("analysis.inventory.collector_exclusions.foreign_log_lines",None))
        for path,val in paths:
            m=copy.deepcopy(r);parent=m
            names=path.split(".")
            for key in names[:-1]:parent=parent[key]
            parent[names[-1]]=val
            self.assertEqual(s.audit(m)["state"],"FAILED_OR_INCOMPLETE",path)

    def test_no_new_metadata_retrospective(self):
        r=receipt(full_capture())
        del r["analysis"]["clock_series"]["strict_consistency"]
        out=s.audit(r)
        self.assertEqual(out["original_endpoint_state"],"PASSED_DIAGNOSTIC_ONLY")
        self.assertEqual(out["retrospective_limit"],"STRICT_SERIES_METADATA_NOT_AVAILABLE")
        self.assertEqual(out["state"],"FAILED_OR_INCOMPLETE")

    def test_cli_writes_fresh_failure_and_pass(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"old.json";dest=Path(td)/"strict.json"
            cmd=[sys.executable,"-B",str(TOOLS/"strict_pid_clock_series.py"),str(p),str(dest)]
            bad=sp.run(cmd,capture_output=True)
            self.assertEqual(bad.returncode,2)
            self.assertEqual(json.loads(dest.read_text())["input_receipt_state"],"RECEIPT_UNAVAILABLE_OR_INVALID")
            p.write_text(json.dumps(receipt(full_capture())))
            self.assertEqual(sp.run(cmd,capture_output=True).returncode,2) # never overwrite
            dest.unlink()
            self.assertEqual(sp.run(cmd,capture_output=True).returncode,0)
            out=json.loads(dest.read_text());self.assertEqual(out["state"],"PASSED_STRICT_CPU_CLOCK_CONSISTENCY_ONLY")
            self.assertEqual(dest.stat().st_mode&0o777,0o600)
            p.write_text('{"duplicate":1,"duplicate":2}')
            dest.unlink();self.assertEqual(sp.run(cmd,capture_output=True).returncode,2)

    def test_local_explicit_consent_linux_refusal(self):
        if sys.platform=="darwin":self.skipTest("No Mac workload in portable tests")
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"private"
            script=[sys.executable,"-B",str(TOOLS/"strict_pid_clock_series.py")]
            self.assertNotEqual(sp.run(script+["--local-out",str(path)],capture_output=True).returncode,0)
            self.assertFalse(path.exists())
            local=sp.run(script+["--consent-pid-log","--local-out",str(path)],capture_output=True)
            self.assertEqual(local.returncode,2)
            self.assertEqual(path.stat().st_mode&0o777,0o700)
            for name in ("diagnostic.json","strict-clock-series.json"):
                self.assertEqual((path/name).stat().st_mode&0o777,0o600)
                self.assertEqual(json.loads((path/name).read_text())["state"],"FAILED_OR_INCOMPLETE")
            self.assertEqual(json.loads((path/"diagnostic.json").read_text())["scope"],"LOCAL_CPU_COMPATIBILITY_DIAGNOSTIC_ONLY")

if __name__=="__main__":unittest.main()
