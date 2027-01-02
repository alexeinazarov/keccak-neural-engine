"""Hosted CPU-only adapter. Only explicitly projected diagnostic data is emitted."""
import json
from pathlib import Path
import platform
import subprocess as sp
import sys
from pid_clock_geometry import validate_relative_bounds

from clock_os_snapshot import ClockOS, combined as clock_os_combined, console as clock_os_console

TOOLS=Path(__file__).resolve().parent
REASONS=set("""COMPLETED INCOMPLETE MODEL_UNAVAILABLE MODEL_UNVERIFIED PID_INVALID
LOG_SIZE_LIMIT CHILD_EXITED HOST_SIZE_LIMIT HOST_PROTOCOL HOST_FAILURE LOGGER_STDERR_LIMIT
LOGGER_EXITED CAPTURE_TIME_LIMIT LOGGER_EXITED_BEFORE_STOP LOGGER_FORCED_KILL LOGGER_DRAIN_INCOMPLETE
SENTINEL_UNOBSERVED CONTROL_UNVERIFIED IO_OR_TIMEOUT LOGGER_REAP_FAILED CHILD_REAP_FAILED
BUILD_FAILED PREFLIGHT_IO_OR_TIMEOUT MACOS_REQUIRED""".split())
STATUS="""PID_MALFORMED PID_FOREIGN MALFORMED_MESSAGE READINESS_SENTINEL MALFORMED_SENTINEL
AMBIGUOUS_STATUS MALFORMED_STATUS STATUS_NONZERO_CANDIDATE CONFLICTING_ZERO_STATUS_TEXT
STATUS_ZERO_CANDIDATE REDACTED_HINT FAILURE_HINT OTHER""".split()
COLS="""processID machTimestamp timestamp eventMessage messageType eventType subsystem category
processImagePath senderImagePath threadID activityIdentifier OTHER_KEY""".split()
KINDS="STRING INTEGER BOOLEAN FLOAT ARRAY OBJECT NULL OTHER".split()
POLICIES=("ZERO","XU_FIXED","MEASURED")
CLOCK_STATE="DESCRIPTIVE_ONLY CLOCK_DISCONTINUITY MEASURED_UNCERTAINTY_OVER_CAP ORIGINAL_GUARD_UNAVAILABLE CLOCK_RESOLUTION_UNQUALIFIED".split()


def obj(value):
    return value if type(value) is dict else {}


def enum(value, allowed):
    return value if type(value) is str and value in allowed else None


def count(value):
    return value if type(value) is int and 0<=value<2**64 else None


def boolean(value):
    return value if type(value) is bool else None


def select_counts(data, keys):
    return {k:count(obj(data).get(k)) for k in keys}


def select_flags(data, keys):
    return {k:boolean(obj(data).get(k)) for k in keys}


def compile_summary(value):
    d=obj(value)
    locations=[]
    if type(d.get("locations")) is list:
        for location in d["locations"][:16]:
            v=obj(location)
            locations.append(dict(line=count(v.get("line")),column=count(v.get("column")),
                kind=enum(v.get("kind"),("ERROR","WARNING")),
                category=enum(v.get("category"),("OTHER","EXPRESSION_TYPECHECK_COMPLEXITY",
                    "SYMBOL_NOT_FOUND","MODULE_UNAVAILABLE","TYPE_CONVERSION","AMBIGUOUS_USE"))))
    return dict(truncated=boolean(d.get("truncated")),locations=locations)


RESOLUTION_STATES=("VALID_1NS","VALID_1US","MISSING","UNSUPPORTED","INVALID","ANCHOR_COUNT_MISMATCH","ANCHOR_GRID_MISMATCH")
WALL_MODELS=("ORIGINAL_ZERO_PAD","MICROSECOND_TRUNCATION_HYPOTHESIS","NONE")
WALL_FEASIBILITY=("FEASIBLE","DISJOINT","WALL_ORDER_CONFLICT")


def policy_summary(value):
    p=obj(value)
    return dict(state=enum(p.get("state"),CLOCK_STATE),
        **select_counts(p,("guard_ns","call_count","missing_calls","single_calls","multiple_calls","unique_assignments")),
        events=select_counts(p.get("events"),("AMBIGUOUS","OUTSIDE","PARTIAL","UNIQUE","MALFORMED_CLOCK")))


def wall_calibration_summary(value):
    d=obj(value)
    def phases(value):
        if type(value) is not dict:return None
        return dict(**{phase:dict(state=enum(obj(value.get(phase)).get("state"),WALL_FEASIBILITY),
                        **select_counts(value.get(phase),("width_ns","separation_ns")))
                      for phase in ("before","after","combined")},
                    phase_separation_direction=enum(value.get("phase_separation_direction"),
                        ("BEFORE_BELOW_AFTER","AFTER_BELOW_BEFORE","OVERLAP","UNRESOLVED")))
    return dict(resolution_state=enum(d.get("resolution_state"),RESOLUTION_STATES),
                selected_model=enum(d.get("selected_model"),WALL_MODELS),
                **select_counts(d,("wall_resolution_ns","before_anchors","after_anchors","elapsed_ns")),
                original=phases(d.get("original")),corrected=phases(d.get("corrected")),
                original_policies={policy:policy_summary(obj(d.get("original_policies")).get(policy))
                                   for policy in POLICIES})


def strict_series_summary(value):
    # Allowlisted derivative metadata only; never timestamps or offsets.
    if type(value) is not dict:return None
    d=value
    phases=("before","after_compile","after_load",*(f"idle_{i}" for i in range(6)),"after")
    def geometry(v):
        return dict(state=enum(obj(v).get("state"),("FEASIBLE","DISJOINT","UNAVAILABLE")),
                    **select_counts(v,("width_ns","separation_ns")))
    per=obj(d.get("samples_per_phase"))
    return dict(schema=enum(d.get("schema"),("pid-fixed-series-v1",)),
                **select_counts(d,("wall_resolution_ns","checked_calls","call_bracket_count",
                                   "max_wall_sample_width_ns","max_continuous_sample_width_ns","max_continuous_call_width_ns",
                                   "endpoint_elapsed_ns","series_elapsed_ns","elapsed_rounding_bound_ns")),
                **select_flags(d,("phase_order_valid","absolute_order_valid","continuous_order_valid",
                                 "continuous_cycle_valid","wall_order_valid","wall_grid_valid")),
                samples_per_phase={p:dict(samples=count(obj(per.get(p)).get("samples")),
                                         wall=geometry(obj(per.get(p)).get("wall")),
                                         continuous=geometry(obj(per.get(p)).get("continuous"))) for p in phases},
                wall=geometry(d.get("wall")),continuous_samples=geometry(d.get("continuous_samples")),
                continuous_with_calls=geometry(d.get("continuous_with_calls")))


def rate_holdout_summary(value):
    """Project exact-rate descriptive evidence; never export intercepts."""
    if type(value) is not dict:return None
    d=value
    def geometry(v):
        if type(v) is not dict:return None
        return dict(state=enum(v.get("state"),("FEASIBLE","DISJOINT")),
                    **select_counts(v,("width_ns_ceil","separation_ns_ceil")))
    rates={}
    for key,ppm in (("ZERO_PPM",0),("POS_500_PPM",500),("NEG_500_PPM",-500)):
        r=obj(obj(d.get("rates")).get(key))
        if not r:continue
        rates[key]=dict(ppm=ppm if type(r.get("ppm")) is int and r["ppm"]==ppm else None,
                        calibration=geometry(r.get("calibration")),holdout=geometry(r.get("holdout")),
                        combined=geometry(r.get("combined")),
                        heldout_validation=enum(r.get("heldout_validation"),(
                            "NOT_TESTED_MISSING_MIDDLE","NOT_TESTED_CALIBRATION_FAILED",
                            "HELDOUT_CONTRADICTION","ALL_CALIBRATED_INTERCEPTS_RETAINED","COMMON_INTERCEPT_SUBSET")),
                        **select_counts(r,("individually_compatible","individual_conflicts")),
                        all_calibration_intercepts_retained=boolean(r.get("all_calibration_intercepts_retained")))
    return dict(state=enum(d.get("state"),("FULL_SERIES_EVALUATED","ENDPOINT_ONLY",
                    "INSUFFICIENT_OR_INVALID_SERIES","INVALID_OR_UNQUALIFIED_CLOCK","UNSUPPORTED_SERIES")),
                strict_gate_effect="NONE",cause="UNRESOLVED",
                hypothesis=enum(d.get("hypothesis"),("UNRESOLVED","FLAT_COMPATIBLE","POSITIVE_500_PPM_COMPATIBLE","NEGATIVE_500_PPM_COMPATIBLE")),
                verdict=enum(d.get("verdict"),("INSUFFICIENT_HELDOUT","NO_CALIBRATION_CANDIDATE","NO_HELDOUT_GENERALIZATION",
                    "MULTIPLE_COMPATIBLE_RATES","ONE_CALIBRATED_RATE_CONSISTENT_WITH_HELDOUT","ONE_TRANSFERABLE_AMONG_MULTIPLE_CALIBRATION_CANDIDATES")),
                **select_counts(d,("calibration_samples","heldout_samples","calibration_compatible_rates","heldout_compatible_rates")),
                rates=rates)


def rate_holdout_console(value):
    # Safe fixed tokens and integer counts only.
    d=rate_holdout_summary(value)
    keys=("ZERO_PPM","POS_500_PPM","NEG_500_PPM")
    if d is None:
        return "rate_holdout=NOT_RECORDED rate_candidates="+",".join(k+":NOT_RECORDED/NOT_TESTED" for k in keys)
    labels=[]
    for key in keys:
        row=obj(d["rates"].get(key))
        calibration=obj(row.get("calibration")).get("state") or "NOT_EVALUATED"
        validation=row.get("heldout_validation") or "NOT_TESTED"
        labels.append(f"{key}:{calibration}/{validation}")
    labels=",".join(labels)
    return (f'rate_holdout={d["state"]}/{d["verdict"]} '
            f'rate_hypothesis={d["hypothesis"]} rate_calibrated={d["calibration_compatible_rates"]} '
            f'rate_heldout_compatible={d["heldout_compatible_rates"]} '
            f'rate_samples={d["calibration_samples"]}/{d["heldout_samples"]} rate_candidates={labels}')


def clock_series_summary(value):
    d=obj(value)
    phases=("before","after_compile","after_load",*(f"idle_{i}" for i in range(6)),"after")
    def geometry(v):
        return dict(state=enum(obj(v).get("state"),("FEASIBLE","DISJOINT")),
                    **select_counts(v,("width_ns","separation_ns")))
    def rate(v):
        # Signed, bounded, scale-only values; never absolute clock readings.
        return v if type(v) is int and -(2**63)<=v<2**63 else None
    aff=obj(d.get("affine"));step=obj(d.get("step"))
    summary=dict(state=enum(d.get("state"),("DESCRIPTIVE_ONLY","SERIES_INCOMPLETE","SERIES_UNSUPPORTED","SERIES_INVALID")),
                sample_scope=enum(d.get("sample_scope"),("ENDPOINT_ONLY","INTERMEDIATE_INCOMPLETE","INTERMEDIATE_COMPLETE")),
                strict_gate_effect="NONE",cause="UNRESOLVED",
                strict_consistency=strict_series_summary(d.get("strict_consistency")),
                **select_counts(d,("wall_resolution_ns","clusters","samples","elapsed_ns","clusters_received")),
                continuous_state=enum(d.get("continuous_state"),("FEASIBLE","DISJOINT")),
                clusters_by_phase={p:geometry(obj(d.get("clusters_by_phase")).get(p)) for p in phases},
                constant=geometry(d.get("constant")),
                affine=dict(state=enum(aff.get("state"),("FEASIBLE","INFEASIBLE")),
                            rate_delta_ppb_lower=rate(aff.get("rate_delta_ppb_lower")),
                            rate_delta_ppb_upper=rate(aff.get("rate_delta_ppb_upper")),
                            rate_lower_open=boolean(aff.get("rate_lower_open"))),
                step=dict(state=enum(step.get("state"),("FEASIBLE","INFEASIBLE","ZERO_ONLY","NO_RESOLVED_GAP")),
                          **select_counts(step,("resolved_gaps","skipped_unresolved_gaps","feasible_gaps","nonzero_compatible_gaps","zero_only_gaps","between_cluster_gaps","within_cluster_gaps",
                                               "minimum_abs_jump_ns","maximum_abs_jump_ns","positive_compatible_gaps",
                                               "negative_compatible_gaps","zero_compatible_gaps"))),
                verdict=enum(d.get("verdict"),("CONSTANT_COMPATIBLE","AFFINE_AND_STEP_AMBIGUOUS",
                    "AFFINE_COMPATIBLE_ONLY_AMONG_TESTED","STEP_COMPATIBLE_ONLY_AMONG_TESTED",
                    "NEITHER_TESTED_MODEL_FEASIBLE","STEP_UNRESOLVED_AMONG_TESTED")))


    if type(d.get("rate_holdout")) is dict:
        summary["rate_holdout"]=rate_holdout_summary(d["rate_holdout"])
    if "relative_bounds" in d:
        summary["relative_bounds"]=validate_relative_bounds(d["relative_bounds"])
    return summary


def analysis_summary(value):
    d=obj(value)
    inventory=obj(d.get("inventory"))
    readiness=obj(d.get("readiness"))
    ks=obj(inventory.get("key_type_counts"))
    a=dict(state=enum(d.get("state"),("DESCRIPTIVE_ONLY","INCOMPLETE_DIAGNOSTIC_ONLY","UNAVAILABLE")),
           stage=enum(d.get("stage"),("ENVELOPE","INVENTORY","READINESS","CLASSIFICATION","CLOCKS")),
           **select_flags(d,("capture_complete","observed_coverage")),
           observed_nonreadiness_message_rows=count(d.get("observed_nonreadiness_message_rows")),
           clock_comparability=enum(d.get("clock_comparability"),("BOTH","PARTIAL_OR_UNAVAILABLE")),
           readiness=dict(state=enum(readiness.get("state"),("RECHECKED","INVALID_EXPECTED_NONCE","CONFLICT","MISSING")),
                          **select_counts(readiness,("matched_rows","conflicting_rows"))),
           status_counts={k:count(d["status_counts"].get(k,0)) if type(d.get("status_counts")) is dict else None for k in STATUS},
           duplicates=select_counts(d.get("duplicates"),("duplicate_signature_groups","rows_in_duplicate_groups")),
           inventory=dict(**select_counts(inventory,("raw_lines","decoded_objects","malformed_lines","blank_lines","distinct_unknown_keys")),
                          **select_flags(inventory,("unterminated_final_line",)),
                          collector_exclusions=select_counts(inventory.get("collector_exclusions"),
                              ("rejected_log_lines","foreign_log_lines","malformed_log_lines","truncated_log_bytes","non_event_log_lines")),
                          key_type_counts={k:{kind:count(ks[k].get(kind,0)) if type(ks.get(k)) is dict else None for kind in KINDS} for k in COLS},
                          distinct_identity_values=select_counts(inventory.get("distinct_identity_values"),
                              ("processID","subsystem","category","processImagePath","senderImagePath","threadID","activityIdentifier"))),
           wall_calibration=wall_calibration_summary(d.get("wall_calibration")),
           clock_series=clock_series_summary(d.get("clock_series")),
           mappings={},cross_clock={})
    for clock in ("mach","wall"):
        c=obj(obj(d.get("mappings")).get(clock))
        policies={}
        for policy in POLICIES:
            policies[policy]=policy_summary(obj(c.get("policies")).get(policy))
        a["mappings"][clock]=dict(measured_width_ns=count(c.get("measured_width_ns")),policies=policies)
    for policy in POLICIES:
        cross=obj(obj(d.get("cross_clock")).get(policy))
        a["cross_clock"][policy]=dict(state=enum(cross.get("state"),("ROW_LEVEL_COUNTS_ONLY","NOT_COMPARABLE")),
            events=count(cross.get("events")),outcomes=select_counts(cross.get("outcomes"),
                ("SAME_CALL","DIFFERENT_CALL","SAME_NONUNIQUE_CLASS","MACH_ONLY_UNIQUE","WALL_ONLY_UNIQUE","DIFFERENT_NONUNIQUE_CLASSES")))
    return a


def project(value,rc):
    d=obj(value)
    c=obj(d.get("control"))
    a=analysis_summary(d.get("analysis"))
    r=dict(schema="hosted-pid-control/1",scope="HOSTED_COMPATIBILITY_DIAGNOSTIC_ONLY",
           placement="UNRESOLVED",log_loss="UNKNOWN",
           requested_policy="CPU_ONLY",preservation="MEMORY_ONLY",
           capture=enum(d.get("capture",d.get("state")),("COMPLETE","INCOMPLETE","UNAVAILABLE")),
           reason=enum(d.get("reason"),REASONS),command_exit=count(rc),
           control=dict(**select_counts(c,("call_count","exact_call_count","anchor_count","logger_stderr_bytes","wall_resolution_ns")),
                         **select_flags(c,("logger_started","sentinel_seen","logger_stopped_before_child_exit","forced_kill","capture_complete"))),
           analysis=a)
    if "compiler_diagnostics" in d:
        r["compiler_diagnostics"]=compile_summary(d["compiler_diagnostics"])
    # Calibration is a diagnostic gate, not evidence of device use.
    # Require validated resolution metadata, all eight phase samples and
    # a feasible selected model. Retained original results alone do not pass.
    wall=a["wall_calibration"]
    resolution=r["control"]["wall_resolution_ns"]
    model_ok=(resolution==1 and wall["resolution_state"]=="VALID_1NS" and
              wall["selected_model"]=="ORIGINAL_ZERO_PAD") or (
              resolution==1000 and wall["resolution_state"]=="VALID_1US" and
              wall["selected_model"]=="MICROSECOND_TRUNCATION_HYPOTHESIS")
    selected=wall["original"] if resolution==1 else wall["corrected"]
    phases_ok=type(selected) is dict and all(
        obj(selected.get(phase)).get("state")=="FEASIBLE" and
        count(obj(selected.get(phase)).get("width_ns")) is not None
        for phase in ("before","after","combined"))
    # Explicitly expose the diagnostic conflict without changing acceptance.
    series=a["clock_series"]
    if series["state"] is None:relation="SERIES_NOT_REPORTED"
    elif series["sample_scope"]=="ENDPOINT_ONLY":relation="ENDPOINT_ONLY"
    elif series["state"]!="DESCRIPTIVE_ONLY" or series["sample_scope"]!="INTERMEDIATE_COMPLETE":
        relation="SERIES_INCOMPLETE_OR_UNQUALIFIED"
    elif phases_ok and series["constant"]["state"]=="DISJOINT":relation="ENDPOINT_COMPATIBLE_SERIES_DISJOINT"
    elif not phases_ok and series["constant"]["state"]=="FEASIBLE":relation="ENDPOINT_UNQUALIFIED_SERIES_COMPATIBLE"
    elif phases_ok:relation="BOTH_CONSTANT_COMPATIBLE"
    else:relation="BOTH_CONSTANT_UNQUALIFIED"
    series["endpoint_vs_series"]=relation
    # ZERO is the unchanged no-extra-guard comparator. MEASURED is a
    # separate sensitivity exercise and may be unavailable when the
    # original wall bracket was disjoint.
    zero_ok=all(a["mappings"][clock]["policies"]["ZERO"]["state"]=="DESCRIPTIVE_ONLY" and
                a["mappings"][clock]["policies"]["ZERO"]["guard_ns"]==0
                for clock in ("mach","wall"))
    widths_ok=all(a["mappings"][clock]["measured_width_ns"] is not None and
                  a["mappings"][clock]["measured_width_ns"]<=100000
                  for clock in ("mach","wall"))
    widths_ok=widths_ok and phases_ok and selected["combined"]["width_ns"]==a["mappings"]["wall"]["measured_width_ns"]
    checks=dict(command_exit_zero=rc==0,completed_reason=r["reason"]=="COMPLETED",requested_cpu_only=d.get("requested_policy")=="CPU_ONLY",
                memory_only=d.get("preservation")=="MEMORY_ONLY",
                unresolved_placement=d.get("placement")=="UNRESOLVED" and obj(d.get("analysis")).get("placement")=="UNRESOLVED"
                    and obj(d.get("analysis")).get("log_loss")=="UNKNOWN",
                capture_complete=r["capture"]=="COMPLETE" and c.get("capture_complete") is True
                    and a["capture_complete"] is True,
                exact_six=r["control"]["call_count"]==r["control"]["exact_call_count"]==6,
                eight_anchors=r["control"]["anchor_count"]==8,
                logger_live=c.get("logger_started") is True and c.get("logger_stopped_before_child_exit") is True
                    and c.get("forced_kill") is False,
                rechecked_sentinel=c.get("sentinel_seen") is True and a["readiness"]["state"]=="RECHECKED"
                    and (a["readiness"]["matched_rows"] or 0)>0 and a["readiness"]["conflicting_rows"]==0,
                pid_inventory=a["inventory"]["distinct_identity_values"]["processID"]==1
                    and a["status_counts"]["PID_MALFORMED"]==a["status_counts"]["PID_FOREIGN"]==0
                    and a["inventory"]["collector_exclusions"]["foreign_log_lines"]==0,
                analysis_completed=a["state"]=="DESCRIPTIVE_ONLY",
                nonreadiness_observed=a["observed_coverage"] is True and (a["observed_nonreadiness_message_rows"] or 0)>0,
                both_clock_brackets=a["clock_comparability"]=="BOTH",
                wall_resolution_qualified=model_ok and wall["wall_resolution_ns"]==resolution and
                    wall["before_anchors"]==wall["after_anchors"]==4,
                selected_wall_brackets=phases_ok,
                zero_extra_guard_feasible=zero_ok,clock_widths_bounded=widths_ok)
    r["checks"]=checks
    r["state"]="PASSED_DIAGNOSTIC_ONLY" if all(checks.values()) else "FAILED_OR_INCOMPLETE"
    return r


def _baseline():
    # No arbitrary process/PID, policy or artifact location can be passed
    # to the child CLI. Only the exact CPU-only memory-mode command is run.
    if platform.system()!="Darwin" or platform.machine()!="arm64":
        receipt=project({"state":"UNAVAILABLE","reason":"MACOS_REQUIRED"},2)
    else:
        try:
            proc=sp.run([sys.executable,"-B",str(TOOLS/"pid_log_capture.py"),"--consent-pid-log"],
                         stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=195,check=False)
            if len(proc.stdout)>1024*1024:
                receipt=project({},proc.returncode)
                receipt["adapter_reason"]="RECEIPT_SIZE_LIMIT"
            else:
                try:raw=json.loads(proc.stdout)
                except (ValueError,UnicodeError,RecursionError):raw=None
                receipt=project(raw,proc.returncode)
                if type(raw) is not dict:receipt["adapter_reason"]="RECEIPT_INVALID"
        except (OSError,sp.TimeoutExpired):
            receipt=project({},2)
            receipt["adapter_reason"]="COMMAND_IO_OR_TIMEOUT"
    return receipt


def run(out,scope="HOSTED_COMPATIBILITY_DIAGNOSTIC_ONLY"):
    if scope not in ("HOSTED_COMPATIBILITY_DIAGNOSTIC_ONLY","LOCAL_CPU_COMPATIBILITY_DIAGNOSTIC_ONLY"):
        raise ValueError("invalid scope")
    # The read-only SDK probes compile and query outside the single measured
    # CPU-control process. Optional observations never alter its acceptance.
    with ClockOS() as os_clock:
        before=os_clock.sample()
        receipt=_baseline()
        after=os_clock.sample()
    receipt["clock_os_snapshot"]=clock_os_combined(before,after)
    receipt["scope"]=scope
    # Artifact/console receive only the projection, never the child output.
    with out.open("x",encoding="utf-8") as f:json.dump(receipt,f,sort_keys=True,indent=2);f.write("\n")
    failures=",".join(k for k,v in receipt["checks"].items() if not v) or "none"
    wall=receipt["analysis"]["wall_calibration"]
    series=receipt["analysis"]["clock_series"]
    original=obj(obj(wall["original"]).get("combined"))
    corrected=obj(obj(wall["corrected"]).get("combined"))
    def split_phase(model):
        return ",".join(f'{phase}:{obj(obj(wall[model]).get(phase)).get("state")}/'
                        f'{obj(obj(wall[model]).get(phase)).get("width_ns")}/'
                        f'{obj(obj(wall[model]).get(phase)).get("separation_ns")}'
                        for phase in ("before","after"))
    print(f'{receipt["state"]} capture={receipt["capture"]} reason={receipt["reason"]} '
          f'exact={receipt["control"]["exact_call_count"]}/6 '
          f'nonreadiness_rows={receipt["analysis"]["observed_nonreadiness_message_rows"]} '
          f'clocks={receipt["analysis"]["clock_comparability"]} '
          f'wall_resolution_ns={wall["wall_resolution_ns"]} wall_model={wall["selected_model"]} '
          f'wall_original_width_ns={original.get("width_ns")} wall_original_separation_ns={original.get("separation_ns")} '
          f'wall_corrected_width_ns={corrected.get("width_ns")} wall_corrected_separation_ns={corrected.get("separation_ns")} '
          f'wall_original_phases={split_phase("original")} wall_corrected_phases={split_phase("corrected")} '
          f'clock_series={series["state"]}/{series["sample_scope"]}/{series["verdict"]} '
          f'endpoint_vs_series={series["endpoint_vs_series"]} '
          f'affine_rate_delta_ppb={series["affine"]["rate_delta_ppb_lower"]}:{series["affine"]["rate_delta_ppb_upper"]} '
          f'step_feasible_gaps={series["step"]["feasible_gaps"]}/{series["step"]["resolved_gaps"]} '
          f'step_nonzero_gaps={series["step"]["nonzero_compatible_gaps"]} '
          f'failing_checks={failures} '+rate_holdout_console(series.get("rate_holdout")))
    print(clock_os_console(receipt["clock_os_snapshot"]))
    return 0 if receipt["state"]=="PASSED_DIAGNOSTIC_ONLY" else 2


if __name__=="__main__":
    if len(sys.argv)!=2:sys.exit(2)
    sys.exit(run(Path(sys.argv[1])))
