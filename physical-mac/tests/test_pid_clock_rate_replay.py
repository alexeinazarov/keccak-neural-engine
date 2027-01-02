"""Public aggregate only; synthetic relative rectangles and offline CLI."""
import copy
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest

from test_pid_clock_rates import rate_capture, receipt, TOOLS
import pid_clock_geometry as g
import hosted_pid_control as h
import replay_pid_clock_rates as r


class RelativeReplay(unittest.TestCase):
    def test_exact_translations_and_rate_replay(self):
        for ppm in (-500,0,500,250):
            for q in (1,1000):
                f=rate_capture(ppm,q)
                first=f["anchors"][0]
                bounds=g.inspect(f)["relative_bounds"]
                rows=bounds["rectangles"]
                self.assertEqual(len(rows),40)
                self.assertEqual(rows[0][0],0)
                self.assertEqual(rows[0][2],0)
                self.assertLess(max(v for row in rows for v in row),g.RELATIVE_SPAN_NS)
                # Independent reconstruction of the unshifted rectangles.
                raw=f["anchors"][:4]+[v for c in f["clock_clusters"] for v in c["samples"]]+f["anchors"][4:]
                n,d=f["timebase_numer"],f["timebase_denom"]
                x0=first["absolute_before"]*n//d;y0=first["wall_ns"]
                expected=[[a["absolute_before"]*n//d-x0,
                           -(-((a["absolute_after"]+(q==1000))*n)//d)-x0,
                           a["wall_ns"]-y0,a["wall_ns"]+q-1-y0] for a in raw]
                self.assertEqual(rows,expected)
                out=r.replay(receipt(f))
                self.assertEqual(out["state"],"RELATIVE_REPLAY_CONSISTENT")
                self.assertEqual(out["strict_gate_effect"],"NONE")
                self.assertEqual(out["hypothesized_relative_offset_change_ns"]["ZERO_PPM"],[0,0])

    def test_tampering_summary_and_bounds(self):
        original=receipt(rate_capture(500,1000))
        for key in ("constant","rate_holdout","samples","clusters_by_phase","elapsed_ns"):
            bad=copy.deepcopy(original)
            bad["analysis"]["clock_series"][key]=None
            out=r.replay(bad)
            self.assertEqual(out["state"],"SUMMARY_MISMATCH")
            self.assertIn(key,out["mismatches"])
        for mutation in (
                lambda b:b["rectangles"].pop(),
                lambda b:b["rectangles"][0].__setitem__(0,10**18),
                lambda b:b["rectangles"][0].__setitem__(2,1000),
                lambda b:b["rectangles"][1].__setitem__(0,-1),
                lambda b:b["rectangles"][1].__setitem__(2,True),
                lambda b:b["rectangles"][2].__setitem__(3,10**18),
                lambda b:b.__setitem__("epoch",123),
                lambda b:b.__setitem__("wall_resolution_ns",True),
                lambda b:b["rectangles"][2].__setitem__(1,g.RELATIVE_BRACKET_NS+10000000),
                lambda b:b["rectangles"][2].__setitem__(0,g.RELATIVE_SPAN_NS+1)):
            bad=copy.deepcopy(original)
            mutation(bad["analysis"]["clock_series"]["relative_bounds"])
            self.assertEqual(r.replay(bad)["state"],"INVALID_BOUNDS")
        # Alter a valid middle wall reading: old fitted summaries cannot match.
        bad=copy.deepcopy(original)
        row=bad["analysis"]["clock_series"]["relative_bounds"]["rectangles"][20]
        row[2]+=100000;row[3]+=100000
        self.assertEqual(r.replay(bad)["state"],"SUMMARY_MISMATCH")

    def test_missing_and_projection(self):
        f=rate_capture(500)
        v=receipt(f)
        series=v["analysis"]["clock_series"]
        series.pop("relative_bounds")
        self.assertEqual(r.replay(v)["state"],"NOT_RECORDED")
        series["relative_bounds"]=None
        self.assertEqual(r.replay(v)["state"],"INVALID_BOUNDS")
        internal=g.inspect(f)
        internal["relative_bounds"]["unrelated"]="PRIVATE_SENTINEL"
        self.assertIsNone(h.clock_series_summary(internal)["relative_bounds"])
        self.assertNotIn("PRIVATE_SENTINEL",json.dumps(h.clock_series_summary(internal)))

    def test_cli_and_no_change(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"diagnostic.json"
            cmd=[sys.executable,"-B",str(TOOLS/"replay_pid_clock_rates.py"),str(p)]
            raw=json.dumps(receipt(rate_capture(-500))).encode()
            p.write_bytes(raw)
            proc=sp.run(cmd,capture_output=True,text=True)
            self.assertEqual(proc.returncode,0,proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["state"],"RELATIVE_REPLAY_CONSISTENT")
            self.assertEqual(p.read_bytes(),raw)
            p.write_text('{"analysis":{},"analysis":{}}')
            proc=sp.run(cmd,capture_output=True,text=True)
            self.assertEqual(proc.returncode,2)
            self.assertEqual(json.loads(proc.stdout)["state"],"INVALID_RECEIPT")


if __name__=="__main__":unittest.main()
