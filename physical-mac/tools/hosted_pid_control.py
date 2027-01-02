"""Hosted CPU-only adapter. Only explicitly projected diagnostic data is emitted."""
import json
from pathlib import Path
import platform
import subprocess as sp
import sys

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
CLOCK_STATE="DESCRIPTIVE_ONLY CLOCK_DISCONTINUITY MEASURED_UNCERTAINTY_OVER_CAP".split()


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
           mappings={},cross_clock={})
    for clock in ("mach","wall"):
        c=obj(obj(d.get("mappings")).get(clock))
        policies={}
        for policy in POLICIES:
            p=obj(obj(c.get("policies")).get(policy))
            policies[policy]=dict(state=enum(p.get("state"),CLOCK_STATE),
                **select_counts(p,("guard_ns","call_count","missing_calls","single_calls","multiple_calls","unique_assignments")),
                events=select_counts(p.get("events"),("AMBIGUOUS","OUTSIDE","PARTIAL","UNIQUE","MALFORMED_CLOCK")))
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
           control=dict(**select_counts(c,("call_count","exact_call_count","anchor_count","logger_stderr_bytes")),
                         **select_flags(c,("logger_started","sentinel_seen","logger_stopped_before_child_exit","forced_kill","capture_complete"))),
           analysis=a)
    if "compiler_diagnostics" in d:
        r["compiler_diagnostics"]=compile_summary(d["compiler_diagnostics"])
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
                both_clock_brackets=a["clock_comparability"]=="BOTH")
    r["checks"]=checks
    r["state"]="PASSED_DIAGNOSTIC_ONLY" if all(checks.values()) else "FAILED_OR_INCOMPLETE"
    return r


def run(out):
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
    # Artifact/console receive only the projection, never the child output.
    with out.open("x",encoding="utf-8") as f:json.dump(receipt,f,sort_keys=True,indent=2);f.write("\n")
    failures=",".join(k for k,v in receipt["checks"].items() if not v) or "none"
    print(f'{receipt["state"]} capture={receipt["capture"]} reason={receipt["reason"]} '
          f'exact={receipt["control"]["exact_call_count"]}/6 '
          f'nonreadiness_rows={receipt["analysis"]["observed_nonreadiness_message_rows"]} '
          f'clocks={receipt["analysis"]["clock_comparability"]} failing_checks={failures}')
    return 0 if receipt["state"]=="PASSED_DIAGNOSTIC_ONLY" else 2


if __name__=="__main__":
    if len(sys.argv)!=2:sys.exit(2)
    sys.exit(run(Path(sys.argv[1])))
