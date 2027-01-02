"""Read-only replay of translated wall-clock rectangles, not raw capture."""
import json
from pathlib import Path
import sys
import stat

from pid_clock_geometry import (
    validate_relative_bounds, rate_holdout, band_result, ALL_PHASES,
    RATE_SCALE, RATE_PPM, ceil,
)
from hosted_pid_control import rate_holdout_summary

MAX_RECEIPT_BYTES=2_000_000


def replay(receipt):
    base=dict(strict_gate_effect="NONE",cause="UNRESOLVED",placement="UNRESOLVED")
    if type(receipt) is not dict or type(receipt.get("analysis")) is not dict:
        return dict(base,state="INVALID_RECEIPT")
    series=receipt["analysis"].get("clock_series")
    if type(series) is not dict:return dict(base,state="INVALID_RECEIPT")
    if "relative_bounds" not in series:return dict(base,state="NOT_RECORDED")
    bounds=validate_relative_bounds(series["relative_bounds"])
    if bounds is None:return dict(base,state="INVALID_BOUNDS")
    q=bounds["wall_resolution_ns"];rows=bounds["rectangles"]
    labels=[phase for phase in ALL_PHASES for _ in range(4)]
    bands=[(w-h,v-l) for l,h,w,v in rows]
    constant=band_result(bands)
    per={phase:band_result(bands[i:i+4]) for i,phase in zip(range(0,40,4),ALL_PHASES)}
    rates=rate_holdout_summary(rate_holdout(rows,labels))
    # Compare complete typed summaries, not only surviving rate or verdicted
    # state. JSON serialization avoids bool == int aliases.
    def same(a,b):
        return json.dumps(a,sort_keys=True)==json.dumps(b,sort_keys=True)
    expected=dict(state="DESCRIPTIVE_ONLY",sample_scope="INTERMEDIATE_COMPLETE",
                  samples=40,clusters=10,elapsed_ns=rows[-1][1],wall_resolution_ns=q,
                  constant=constant,clusters_by_phase=per,rate_holdout=rates)
    mismatches=[k for k,v in expected.items() if not same(series.get(k),v)]
    # For the last rectangle, possible y-x in the relative axes minus the
    # corresponding first rectangle band. This is a conservative change
    # interval, not a reconstruction of UTC or boot-time offset.
    a,b=bands[0];c,d=bands[-1]
    change=[c-b,d-a]
    # Signed elapsed-clock correction under each predeclared hypothesis,
    # from first to last bracket. Exact arithmetic rounded outward; the
    # interval is not a correction applied to events or strict evidence.
    dt_min=rows[-1][0]-rows[0][1]
    dt_max=rows[-1][1]-rows[0][0]
    if dt_min<0:return dict(base,state="INVALID_BOUNDS")
    corrections={}
    for name,ppm in RATE_PPM:
        low,high=sorted((dt_min*ppm,dt_max*ppm))
        corrections[name]=[low//RATE_SCALE,ceil(high,1,RATE_SCALE)]
    return dict(base,state="SUMMARY_MISMATCH" if mismatches else "RELATIVE_REPLAY_CONSISTENT",
                mismatches=mismatches,constant=constant,rate_holdout=rates,
                observed_relative_offset_change_ns=change,
                hypothesized_relative_offset_change_ns=corrections,
                verification_scope="STORED_RELATIVE_RECTANGLES_ONLY")


def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError("duplicate key")
        out[k]=v
    return out


def main():
    if len(sys.argv)!=2:
        print(json.dumps(dict(state="USAGE_ERROR")));return 2
    try:
        p=Path(sys.argv[1])
        if not stat.S_ISREG(p.stat().st_mode):raise ValueError("not a file")
        with p.open("rb") as f:raw=f.read(MAX_RECEIPT_BYTES+1)
        if len(raw)>MAX_RECEIPT_BYTES:raise ValueError("receipt too large")
        result=replay(json.loads(raw,object_pairs_hook=unique))
    except (OSError,ValueError,TypeError,RecursionError):
        result=dict(state="INVALID_RECEIPT",strict_gate_effect="NONE")
    print(json.dumps(result,sort_keys=True))
    return 0 if result["state"]=="RELATIVE_REPLAY_CONSISTENT" else 2


if __name__=="__main__":sys.exit(main())
