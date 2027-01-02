"""Mandatory host-clock consistency diagnostic, separate from old endpoint gate.
No Instruments, ANE execution, placement or release evidence.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from hosted_pid_control import rate_holdout_summary, rate_holdout_console

PHASES=("before","after_compile","after_load",*(f"idle_{i}" for i in range(6)),"after")
CAP=100000
MAX_RECEIPT=1024*1024
ORIGINAL_CHECKS=frozenset("""command_exit_zero completed_reason requested_cpu_only memory_only unresolved_placement
capture_complete exact_six eight_anchors logger_live rechecked_sentinel pid_inventory analysis_completed
nonreadiness_observed both_clock_brackets wall_resolution_qualified selected_wall_brackets
zero_extra_guard_feasible clock_widths_bounded""".split())


def obj(v):
    return v if type(v) is dict else {}


def integer(x,min_value=0,max_value=2**64-1):
    return type(x) is int and min_value<=x<=max_value


def bounded_geometry(v):
    v=obj(v)
    return v.get("state")=="FEASIBLE" and integer(v.get("width_ns"),0,CAP) and type(v.get("separation_ns")) is int and v["separation_ns"]==0


def equal_geometry(a,b):
    return bounded_geometry(a) and bounded_geometry(b) and all(a[k]==b[k] for k in ("state","width_ns","separation_ns"))


def audit(receipt):
    r=obj(receipt);a=obj(r.get("analysis"));c=obj(r.get("control"));old=obj(r.get("checks"))
    series=obj(a.get("clock_series"));strict=obj(series.get("strict_consistency"))
    wall=obj(a.get("wall_calibration"));resolution=c.get("wall_resolution_ns")
    chosen=obj(wall.get("original" if resolution==1 else "corrected"))
    mapped=obj(a.get("mappings"));m=obj(mapped.get("mach"));w=obj(mapped.get("wall"))
    mw=m.get("measured_width_ns");ww=w.get("measured_width_ns")
    ready=obj(a.get("readiness"));inventory=obj(a.get("inventory"));status=obj(a.get("status_counts"))
    phases=obj(strict.get("samples_per_phase"));old_phases=obj(series.get("clusters_by_phase"))
    def geometry(name):
        return obj(strict.get(name))
    robust_old=(r.get("state")=="PASSED_DIAGNOSTIC_ONLY" and set(old)==ORIGINAL_CHECKS and all(v is True for v in old.values()))
    q_ok=(type(resolution) is int and resolution in (1,1000)
          and type(wall.get("wall_resolution_ns")) is int and wall.get("wall_resolution_ns")==resolution
          and type(series.get("wall_resolution_ns")) is int and series.get("wall_resolution_ns")==resolution
          and type(strict.get("wall_resolution_ns")) is int and strict.get("wall_resolution_ns")==resolution
          and (wall.get("selected_model"),wall.get("resolution_state"))==(
              ("ORIGINAL_ZERO_PAD","VALID_1NS") if resolution==1 else ("MICROSECOND_TRUNCATION_HYPOTHESIS","VALID_1US")))
    per_phase=(set(phases)==set(old_phases)==set(PHASES) and all(
        type(obj(phases[p]).get("samples")) is int and phases[p]["samples"]==4 and
        equal_geometry(phases[p].get("wall"),old_phases[p]) and bounded_geometry(phases[p].get("continuous"))
        for p in PHASES))
    global_geometry=all(bounded_geometry(geometry(k)) for k in ("wall","continuous_samples","continuous_with_calls"))
    max_names=("max_wall_sample_width_ns","max_continuous_sample_width_ns","max_continuous_call_width_ns")
    individual=all(integer(strict.get(k),0,CAP) for k in max_names)
    # Derivative cross-checks: intersection cannot be wider than any member
    # or parent interval. Retained summaries alone cannot reconstruct raw clocks.
    relations=False
    if per_phase and global_geometry and individual and integer(mw,0,CAP) and integer(ww,0,CAP):
        wall_width=strict["wall"]["width_ns"];cont_width=strict["continuous_samples"]["width_ns"]
        both_width=strict["continuous_with_calls"]["width_ns"]
        relations=(wall_width<=ww and cont_width<=mw and both_width<=cont_width
                   and both_width<=strict["max_continuous_call_width_ns"]
                   and all(wall_width<=phases[p]["wall"]["width_ns"]<=strict["max_wall_sample_width_ns"]
                           and cont_width<=phases[p]["continuous"]["width_ns"]<=strict["max_continuous_sample_width_ns"]
                           for p in PHASES)
                   and equal_geometry(phases["before"]["wall"],chosen.get("before"))
                   and equal_geometry(phases["after"]["wall"],chosen.get("after"))
                   and equal_geometry(strict["wall"],series.get("constant"))
                   and series.get("continuous_state")=="FEASIBLE"
                   and bounded_geometry(chosen.get("combined")) and chosen["combined"]["width_ns"]==ww)
    elapsed=(strict.get("endpoint_elapsed_ns"),strict.get("series_elapsed_ns"),strict.get("elapsed_rounding_bound_ns"))
    elapsed_ok=all(integer(x,1) for x in elapsed) and type(wall.get("elapsed_ns")) is int and wall["elapsed_ns"]==elapsed[0] and (
        type(series.get("elapsed_ns")) is int and series["elapsed_ns"]==elapsed[1] and 0<=elapsed[1]-elapsed[0]<=elapsed[2])
    checks={
        "known_receipt_scope":r.get("schema")=="hosted-pid-control/1" and r.get("scope") in ("HOSTED_COMPATIBILITY_DIAGNOSTIC_ONLY","LOCAL_CPU_COMPATIBILITY_DIAGNOSTIC_ONLY"),
        "original_endpoint_pass":robust_old,
        "cpu_memory_only":r.get("requested_policy")=="CPU_ONLY" and r.get("preservation")=="MEMORY_ONLY"
            and r.get("placement")=="UNRESOLVED" and r.get("log_loss")=="UNKNOWN",
        "six_exact_old_and_series":type(c.get("exact_call_count")) is int and c["exact_call_count"]==6
            and type(c.get("call_count")) is int and c["call_count"]==6
            and type(c.get("anchor_count")) is int and c["anchor_count"]==8
            and type(strict.get("checked_calls")) is int and strict["checked_calls"]==6
            and type(strict.get("call_bracket_count")) is int and strict["call_bracket_count"]==6,
        "verified_process_observation":r.get("capture")=="COMPLETE" and r.get("reason")=="COMPLETED"
            and type(r.get("command_exit")) is int and r["command_exit"]==0
            and all(c.get(k) is True for k in ("logger_started","sentinel_seen","logger_stopped_before_child_exit","capture_complete"))
            and c.get("forced_kill") is False
            and a.get("capture_complete") is True and a.get("state")=="DESCRIPTIVE_ONLY"
            and a.get("observed_coverage") is True and integer(a.get("observed_nonreadiness_message_rows"),1)
            and all(type(inventory.get(k)) is int and inventory[k]==0 for k in ("malformed_lines","blank_lines"))
            and inventory.get("unterminated_final_line") is False
            and integer(inventory.get("decoded_objects"),1) and inventory["decoded_objects"]==inventory.get("raw_lines")
            and ready.get("state")=="RECHECKED" and integer(ready.get("matched_rows"),1)
            and type(ready.get("conflicting_rows")) is int and ready["conflicting_rows"]==0
            and type(obj(inventory.get("distinct_identity_values")).get("processID")) is int and inventory["distinct_identity_values"]["processID"]==1
            and all(type(status.get(k)) is int and status[k]==0 for k in ("PID_FOREIGN","PID_MALFORMED"))
            and all(type(obj(inventory.get("collector_exclusions")).get(k)) is int and inventory["collector_exclusions"][k]==0
                    for k in ("foreign_log_lines","malformed_log_lines","rejected_log_lines","truncated_log_bytes")),
        "original_both_zero_clocks":a.get("clock_comparability")=="BOTH"
            and integer(mw,0,CAP) and integer(ww,0,CAP)
            and all(obj(obj(x.get("policies")).get("ZERO")).get("state")=="DESCRIPTIVE_ONLY"
                    and type(obj(obj(x.get("policies")).get("ZERO")).get("guard_ns")) is int
                    and x["policies"]["ZERO"]["guard_ns"]==0 for x in (m,w)),
        "new_metadata_present":strict.get("schema")=="pid-fixed-series-v1",
        "complete_ten_forty":series.get("sample_scope")=="INTERMEDIATE_COMPLETE"
            and series.get("state")=="DESCRIPTIVE_ONLY"
            and type(series.get("clusters")) is int and series["clusters"]==10
            and type(series.get("samples")) is int and series["samples"]==40,
        "resolution_and_grid":q_ok and strict.get("wall_grid_valid") is True
            and type(wall.get("before_anchors")) is int and wall["before_anchors"]==4
            and type(wall.get("after_anchors")) is int and wall["after_anchors"]==4,
        "cycle_and_time_order":all(strict.get(k) is True for k in ("phase_order_valid","absolute_order_valid",
            "continuous_order_valid","continuous_cycle_valid","wall_order_valid")) and elapsed_ok,
        "ten_qualified_clusters":per_phase,
        "both_complete_fixed_bridges":global_geometry,
        "no_wide_sample_or_call_bracket":individual,
        "consistent_derived_widths":relations,
        "middle_agrees_fixed_constant":series.get("endpoint_vs_series")=="BOTH_CONSTANT_COMPATIBLE"
            and series.get("verdict")=="CONSTANT_COMPATIBLE",
    }
    # The affine and step descriptions are never admission evidence.
    result={"schema":"strict-pid-clock-series/1","scope":"CPU_HOST_CLOCK_CONSISTENCY_ONLY",
            "instruments":"NOT_TESTED","ane":"NOT_TESTED","release":"NOT_TESTED","placement":"UNRESOLVED","log_loss":"UNKNOWN",
            "original_endpoint_state":r.get("state") if r.get("state") in ("PASSED_DIAGNOSTIC_ONLY","FAILED_OR_INCOMPLETE") else "UNAVAILABLE",
            "retrospective_limit":"NONE" if checks["new_metadata_present"] else "STRICT_SERIES_METADATA_NOT_AVAILABLE",
            "checks":{k:bool(v) for k,v in checks.items()}}
    result["failed_checks"]=[k for k,v in result["checks"].items() if not v]
    result["state"]="PASSED_STRICT_CPU_CLOCK_CONSISTENCY_ONLY" if not result["failed_checks"] else "FAILED_OR_INCOMPLETE"
    # Optional descriptive information only. Historical receipts without
    # this report retain their exact prior JSON content.
    if type(series.get("rate_holdout")) is dict:
        result["rate_holdout"]=rate_holdout_summary(series["rate_holdout"])
    return result


def read_receipt(path):
    def pairs(xs):
        d={}
        for k,v in xs:
            if k in d:raise ValueError("duplicate key")
            d[k]=v
        return d
    def invalid(_):raise ValueError("nonfinite")
    try:
        with path.open("rb") as f:raw=f.read(MAX_RECEIPT+1)
        if len(raw)>MAX_RECEIPT:return None,None,"RECEIPT_SIZE_LIMIT"
        data=json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
        if type(data) is not dict:return None,None,"RECEIPT_INVALID"
        return data,hashlib.sha256(raw).hexdigest(),"READ"
    except (OSError,ValueError,TypeError,UnicodeError,RecursionError):
        return None,None,"RECEIPT_UNAVAILABLE_OR_INVALID"


def check_file(source,destination):
    data,digest,read_state=read_receipt(source)
    result=audit(data)
    result["input_receipt_state"]=read_state
    result["input_receipt_sha256"]=digest
    with destination.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(result["state"]+" original_endpoint="+result["original_endpoint_state"]+
          " failed_checks="+(",".join(result["failed_checks"]) or "none")+
          " instruments=NOT_TESTED ane=NOT_TESTED release=NOT_TESTED placement=UNRESOLVED "+
          rate_holdout_console(result.get("rate_holdout")))
    return 0 if result["state"]=="PASSED_STRICT_CPU_CLOCK_CONSISTENCY_ONLY" else 2


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("receipt",nargs="?",type=Path)
    p.add_argument("out",nargs="?",type=Path)
    p.add_argument("--consent-pid-log",action="store_true",help="authorize CPU-only control-child logs (memory only) on this Mac")
    p.add_argument("--local-out",type=Path,help="new private directory for two aggregate receipts; requires explicit consent")
    a=p.parse_args(argv)
    if a.consent_pid_log or a.local_out:
        if not (a.consent_pid_log and a.local_out is not None and a.receipt is None and a.out is None):
            p.error("local mode requires explicit consent and a new output directory only")
        old_umask=os.umask(0o077)
        try:
            a.local_out.mkdir(mode=0o700,parents=False,exist_ok=False)
            source=a.local_out/"diagnostic.json";dest=a.local_out/"strict-clock-series.json"
            from hosted_pid_control import run
            try:baseline=run(source,scope="LOCAL_CPU_COMPATIBILITY_DIAGNOSTIC_ONLY")
            except (OSError,ValueError):baseline=2
            result=check_file(source,dest)
            return 0 if baseline==0 and result==0 else 2
        except OSError:
            print("FAILED_OR_INCOMPLETE local_output_unavailable")
            return 2
        finally:os.umask(old_umask)
    if a.receipt is None or a.out is None:p.error("provide input and new output receipt paths")
    old_umask=os.umask(0o077)
    try:return check_file(a.receipt,a.out)
    except OSError:
        print("FAILED_OR_INCOMPLETE output_unavailable")
        return 2
    finally:os.umask(old_umask)

if __name__=="__main__":sys.exit(main())
