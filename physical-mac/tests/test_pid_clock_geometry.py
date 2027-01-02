"""Portable interval-geometry tests; no Apple APIs or stored raw logs."""
import copy
import json
from pathlib import Path
import sys
import unittest
TOOLS=Path(__file__).resolve().parents[1]/"tools"
sys.path.insert(0,str(TOOLS))
import pid_clock_geometry as g
import pid_log_analysis as a
import hosted_pid_control as h

EPOCH=10**18

def cluster(t,offset=0,q=1):
    rows=[]
    for j in range(4):
        x=t+4*j
        shift=offset(x) if callable(offset) else offset
        w=EPOCH+x+1+shift
        rows.append(dict(absolute_before=x,absolute_after=x+2,continuous=x+1,wall_ns=(w//q)*q))
    return rows

def fixture(mode):
    phases=["before",*g.PHASES,"after"]
    def offset(i):
        if mode=="constant":return 0
        if mode=="gradual":return lambda t:t//1000
        if mode=="up":return 600000 if i>=6 else 0
        if mode=="down":return -600000 if i>=6 else 0
        if mode=="excursion":return 600000 if 3<=i<=5 else 0
        raise AssertionError()
    gen=[(p,cluster((i+1)*1000000,offset(i))) for i,p in enumerate(phases)]
    calls=[]
    for j in range(6):
        t=(j+4)*1000000-10000
        calls.append(dict(index=j,exact=True,start_absolute=t,end_absolute=t+5000,start_continuous=t,end_continuous=t+5000))
    return dict(timebase_numer=1,timebase_denom=1,wall_resolution_ns=1,
                clock_series_version=1,calls=calls,
                anchors=[dict(r,phase=p) for p,rows in (gen[0],gen[-1]) for r in rows],
                clock_clusters=[dict(phase=p,status="COLLECTED",samples=rows) for p,rows in gen[1:-1]])

def equivalent_72():
    """Synthetic endpoints reproduce only published aggregate widths/gap/span.
    No individual original timestamps were available or reconstructed.
    """
    t0=1000000;w0=EPOCH;delta=1189916250
    t1=t0+delta;w1=w0+1190511000
    before=[dict(phase="before",absolute_before=t0+x,absolute_after=t0+x,continuous=t0+x,wall_ns=w0)
            for x in (0,100,200,292)]
    after=[dict(phase="after",absolute_before=t1+x,absolute_after=t1+x+(124 if x==250 else 0),continuous=t1+x,wall_ns=w1)
           for x in (0,80,160,250)]
    calls=[dict(index=i,exact=True,start_absolute=t0+10000+i*10000,end_absolute=t0+10001+i*10000,
                start_continuous=t0+10000+i*10000,end_continuous=t0+10001+i*10000) for i in range(6)]
    return dict(timebase_numer=1,timebase_denom=1,wall_resolution_ns=1000,anchors=before+after,calls=calls)

class Geometry(unittest.TestCase):
    def test_constant(self):
        r=g.inspect(fixture("constant"))
        self.assertEqual(r["verdict"],"CONSTANT_COMPATIBLE")
        self.assertEqual(r["clusters"],10)
        self.assertEqual(r["samples"],40)
        self.assertEqual(r["strict_gate_effect"],"NONE")

    def test_gradual(self):
        r=g.inspect(fixture("gradual"))
        self.assertEqual(r["verdict"],"AFFINE_COMPATIBLE_ONLY_AMONG_TESTED")
        self.assertLessEqual(r["affine"]["rate_delta_ppb_lower"],1_000_000)
        self.assertGreaterEqual(r["affine"]["rate_delta_ppb_upper"],1_000_000)

    def test_steps_both_signs(self):
        for mode,sign in (("up","positive"),("down","negative")):
            r=g.inspect(fixture(mode))
            self.assertEqual(r["verdict"],"STEP_COMPATIBLE_ONLY_AMONG_TESTED")
            self.assertGreater(r["step"][sign+"_compatible_gaps"],0)
            self.assertEqual(r["step"]["between_cluster_gaps"],1)
            self.assertEqual(r["step"]["within_cluster_gaps"],0)

    def test_excursion_endpoint_can_pass(self):
        f=fixture("excursion")
        _,_,wall,_=a.clocks(f)
        self.assertEqual(wall["original"]["combined"]["state"],"FEASIBLE")
        r=g.inspect(f)
        self.assertEqual(r["verdict"],"NEITHER_TESTED_MODEL_FEASIBLE")
        self.assertEqual(r["constant"]["state"],"DISJOINT")
        self.assertEqual(r["strict_gate_effect"],"NONE")

    def test_equivalent_72_endpoints_ambiguous(self):
        f=equivalent_72()
        _,mappings,wall,_=a.clocks(f)
        self.assertEqual(wall["corrected"]["before"]["width_ns"],708)
        self.assertEqual(wall["corrected"]["after"]["width_ns"],750)
        self.assertEqual(wall["corrected"]["combined"]["separation_ns"],594042)
        self.assertEqual(wall["elapsed_ns"],1189916624)  # legacy elapsed excludes final tick bin
        self.assertIsNone(mappings["wall"][1])
        r=g.inspect(f)
        self.assertEqual(r["sample_scope"],"ENDPOINT_ONLY")
        self.assertEqual(r["verdict"],"AFFINE_AND_STEP_AMBIGUOUS")
        self.assertEqual(r["constant"]["separation_ns"],594042)
        self.assertEqual(r["step"]["between_cluster_gaps"],1)
        self.assertEqual(r["elapsed_ns"],1189916625)

    def test_invalid_or_partial(self):
        f=fixture("constant")
        f["clock_clusters"][2]["status"]="UNAVAILABLE"
        self.assertEqual(g.inspect(f)["state"],"SERIES_INCOMPLETE")
        f=fixture("constant");f["clock_clusters"][2]["samples"][0]["absolute_after"]=f["calls"][0]["start_absolute"]+1
        self.assertEqual(g.inspect(f)["state"],"SERIES_INVALID")
        f=fixture("constant");f["wall_resolution_ns"]=3
        self.assertEqual(g.inspect(f)["state"],"SERIES_INVALID")

    def test_step_unresolved_and_zero_only(self):
        r=g.step([(0,2,100,100),(2,4,102,102)],["a","b"])
        self.assertEqual(r["state"],"NO_RESOLVED_GAP")
        self.assertEqual(r["skipped_unresolved_gaps"],1)
        r=g.step([(0,0,100,100),(10,10,110,110)],["a","b"])
        self.assertEqual(r["state"],"ZERO_ONLY")
        self.assertEqual(r["nonzero_compatible_gaps"],0)
        self.assertEqual(r["zero_only_gaps"],1)
        f=fixture("constant");f["clock_clusters"][2]["samples"][0]["phase"]="after_load"
        self.assertEqual(g.inspect(f)["state"],"SERIES_INVALID")

    def test_exact_affine_pairs(self):
        # Overlap may change rate bounds, never infer an intercept.
        r=g.affine([(0,2,100,100),(10,12,120,120)])
        self.assertEqual(r["state"],"FEASIBLE")
        self.assertGreaterEqual(r["rate_delta_ppb_upper"],1_000_000_000)
        self.assertEqual(g.affine([(0,0,100,100),(10,10,120,120),(20,20,110,110)])["state"],"INFEASIBLE")

    def test_projection_privacy(self):
        r=g.inspect(equivalent_72())
        r["unknown"]="PRIVATE_SAMPLE";r["affine"]["intercept"]=123456789987
        r["clusters_by_phase"]["before"]["raw"]=123456789987
        safe=h.clock_series_summary(r);serialized=json.dumps(safe)
        self.assertNotIn("PRIVATE_SAMPLE",serialized)
        self.assertNotIn("123456789987",serialized)
        self.assertEqual(safe["verdict"],"AFFINE_AND_STEP_AMBIGUOUS")
        self.assertEqual(safe["strict_gate_effect"],"NONE")

if __name__=="__main__":unittest.main()
