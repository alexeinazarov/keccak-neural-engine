"""Portable fixed-rate endpoint/holdout cross-validation; no Mac or raw traces."""
import copy
from fractions import Fraction
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest

TOOLS=Path(__file__).resolve().parents[1]/"tools"
sys.path.insert(0,str(TOOLS))
import pid_clock_geometry as g
import hosted_pid_control as h
import strict_pid_clock_series as s
from test_strict_pid_clock_series import full_capture,receipt


def rate_capture(ppm,q=1):
    f=full_capture(q=q)
    raw=f["anchors"]+[r for c in f["clock_clusters"] for r in c["samples"]]
    for r in raw:
        t=r["continuous"]
        # Exact predeclared rate with a signed integer wall-clock grid.
        r["wall_ns"]=(10**18+t*(1_000_000+ppm)//1_000_000)//q*q
    return f


class FixedRates(unittest.TestCase):
    def test_forward_reverse_flat_and_other(self):
        for ppm,label in ((500,"POSITIVE_500_PPM_COMPATIBLE"),(-500,"NEGATIVE_500_PPM_COMPATIBLE"),
                          (0,"FLAT_COMPATIBLE"),(250,"UNRESOLVED")):
            for q in (1,1000):
                r=g.inspect(rate_capture(ppm,q))["rate_holdout"]
                self.assertEqual(r["calibration_samples"],8)
                self.assertEqual(r["heldout_samples"],32)
                self.assertEqual(r["hypothesis"],label)
                self.assertEqual(r["cause"],"UNRESOLVED")
                self.assertEqual(r["strict_gate_effect"],"NONE")
                self.assertEqual(r["heldout_compatible_rates"],int(ppm!=250))
                if ppm!=250:
                    self.assertEqual(r["calibration_compatible_rates"],1)
                    self.assertEqual(r["verdict"],"ONE_CALIBRATED_RATE_CONSISTENT_WITH_HELDOUT")

    def test_middle_contradiction_cannot_rescue(self):
        f=rate_capture(500)
        f["clock_clusters"][4]["samples"][0]["wall_ns"]+=2000
        out=g.inspect(f)["rate_holdout"]
        r=out["rates"]["POS_500_PPM"]
        self.assertEqual(r["calibration"]["state"],"FEASIBLE")
        self.assertEqual(r["combined"]["state"],"DISJOINT")
        self.assertEqual(r["heldout_validation"],"HELDOUT_CONTRADICTION")
        self.assertGreater(r["individual_conflicts"],0)
        self.assertEqual(out["verdict"],"NO_HELDOUT_GENERALIZATION")
        self.assertEqual(out["hypothesis"],"UNRESOLVED")

    def test_individual_overlap_not_common_intercept(self):
        labels=[p for p in g.ALL_PHASES for _ in range(4)]
        rectangles=[]
        for i in range(40):
            # x chosen so +500ppm exactly integer, y interval chosen
            # to realize explicit scaled intercept constraints.
            x=2000*i;center=2001*i+10**12
            lower,upper=(0,10) if i<4 or i>=36 else (0,4) if i<20 else (6,10)
            rectangles.append((x,x,center+lower,center+upper))
        r=g.rate_holdout(rectangles,labels)["rates"]["POS_500_PPM"]
        self.assertEqual(r["calibration"]["state"],"FEASIBLE")
        self.assertEqual(r["individually_compatible"],32)
        self.assertEqual(r["individual_conflicts"],0)
        self.assertEqual(r["combined"]["state"],"DISJOINT")
        self.assertEqual(r["heldout_validation"],"HELDOUT_CONTRADICTION")

    def test_frozen_intercept_full_or_partial(self):
        labels=[p for p in g.ALL_PHASES for _ in range(4)]
        for middle,expected in (((-2,12),"ALL_CALIBRATED_INTERCEPTS_RETAINED"),
                                 ((3,7),"COMMON_INTERCEPT_SUBSET")):
            rectangles=[]
            for i in range(40):
                x=2000*i;center=2001*i+10**12
                l,u=(0,10) if i<4 or i>=36 else middle
                rectangles.append((x,x,center+l,center+u))
            r=g.rate_holdout(rectangles,labels)["rates"]["POS_500_PPM"]
            self.assertEqual(r["heldout_validation"],expected)
            self.assertEqual(r["calibration"]["width_ns_ceil"],10)
            self.assertEqual(r["combined"]["width_ns_ceil"],10 if middle[0]<0 else 4)

    def test_missing_invalid_endpoint_only(self):
        f=rate_capture(500)
        f["clock_clusters"].pop()
        r=g.inspect(f)["rate_holdout"]
        self.assertEqual(r["state"],"INSUFFICIENT_OR_INVALID_SERIES")
        self.assertNotIn("hypothesis",r)
        f=rate_capture(500);f["clock_series_version"]=None;f["clock_clusters"]=[]
        r=g.inspect(f)["rate_holdout"]
        self.assertEqual(r["state"],"ENDPOINT_ONLY")
        self.assertEqual(r["calibration_compatible_rates"],1)
        self.assertIsNone(r["heldout_compatible_rates"])
        self.assertEqual(r["hypothesis"],"UNRESOLVED")
        f=rate_capture(500);f["wall_resolution_ns"]=None
        self.assertEqual(g.inspect(f)["rate_holdout"]["state"],"INVALID_OR_UNQUALIFIED_CLOCK")
        f=rate_capture(500,q=1000);f["clock_clusters"][2]["samples"][0]["wall_ns"]+=1
        self.assertEqual(g.inspect(f)["rate_holdout"]["state"],"INVALID_OR_UNQUALIFIED_CLOCK")

    def test_ambiguity_and_no_promotion(self):
        # Wide y rectangles make all predeclared rates consistent.
        labels=[p for p in g.ALL_PHASES for _ in range(4)]
        r=g.rate_holdout([(i*1000,i*1000,10**12+i*1000-1000,10**12+i*1000+1000) for i in range(40)],labels)
        self.assertEqual(r["verdict"],"MULTIPLE_COMPATIBLE_RATES")
        self.assertEqual(r["hypothesis"],"UNRESOLVED")
        for ppm in (500,-500):
            projected=receipt(rate_capture(ppm))
            self.assertEqual(projected["state"],"FAILED_OR_INCOMPLETE")
            strict=s.audit(projected)
            self.assertEqual(strict["state"],"FAILED_OR_INCOMPLETE")
            self.assertEqual(strict["rate_holdout"]["heldout_compatible_rates"],1)
            self.assertFalse(strict["checks"]["original_endpoint_pass"])
        projected=receipt(rate_capture(0))
        self.assertEqual(s.audit(projected)["state"],"PASSED_STRICT_CPU_CLOCK_CONSISTENCY_ONLY")

    def test_exact_fraction_oracle(self):
        # Deliberately awkward x/w values (not multiples of 2000);
        # cross-check integer arithmetic against independent Fraction.
        labels=[p for p in g.ALL_PHASES for _ in range(4)]
        rectangles=[(i*100037,i*100037+7,10**12+i*100037+499*i//10,10**12+i*100037+499*i//10+8)
                    for i in range(40)]
        out=g.rate_holdout(rectangles,labels)
        for key,ppm in g.RATE_PPM:
            k=Fraction(1_000_000+ppm,1_000_000)
            bounds=[(Fraction(w)-k*h,Fraction(v)-k*l) for l,h,w,v in rectangles]
            expected=[]
            for subset in (bounds[:4]+bounds[-4:],bounds[4:-4],bounds):
                lo=max(l for l,_ in subset);hi=min(h for _,h in subset)
                expected.append("FEASIBLE" if lo<=hi else "DISJOINT")
            self.assertEqual([out["rates"][key][phase]["state"] for phase in ("calibration","holdout","combined")],expected)

    def test_aggregate_projection_and_cli(self):
        r=receipt(rate_capture(500))
        rate=r["analysis"]["clock_series"]["rate_holdout"]
        rate["offset"]="PRIVATE_SENTINEL";rate["rates"]["POS_500_PPM"]["intercept"]=12345678987654
        rate["rates"]["arbitrary-key"]={"ppm":123,"intercept":"PRIVATE_SENTINEL"}
        safe=h.rate_holdout_summary(rate)
        self.assertNotIn("PRIVATE_SENTINEL",json.dumps(safe))
        self.assertNotIn("12345678987654",json.dumps(safe))
        self.assertNotIn("arbitrary-key",json.dumps(safe))
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"diagnostic.json";dest=Path(d)/"strict.json"
            p.write_text(json.dumps(r))
            cmd=[sys.executable,"-B",str(TOOLS/"strict_pid_clock_series.py"),str(p),str(dest)]
            proc=sp.run(cmd,capture_output=True,text=True)
            self.assertEqual(proc.returncode,2)
            self.assertIn("POSITIVE_500_PPM_COMPATIBLE",proc.stdout)
            self.assertNotIn("PRIVATE_SENTINEL",proc.stdout+dest.read_text())
            self.assertEqual(json.loads(dest.read_text())["rate_holdout"]["heldout_compatible_rates"],1)
            # Old receipt field absent, no fabricated compatibility metadata.
            del r["analysis"]["clock_series"]["rate_holdout"]
            p.write_text(json.dumps(r));dest.unlink()
            proc=sp.run(cmd,capture_output=True,text=True)
            self.assertEqual(proc.returncode,2)
            self.assertIn("rate_holdout=NOT_RECORDED",proc.stdout)
            self.assertNotIn("rate_holdout",json.loads(dest.read_text()))

if __name__=="__main__":unittest.main()
