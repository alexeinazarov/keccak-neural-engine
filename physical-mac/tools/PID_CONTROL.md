# Private PID-scoped control diagnostic (separate tool)

## Combined strict clock-series check (local and hosted)

On a supervised Apple Silicon Mac with macOS 15+, Python 3.10+ (Python 3.12
matches CI), and Xcode command-line tools,
use the **same fixed CPU-only, memory-only diagnostic and strict clock check**
as the manual `pid_control_diagnostic` workflow with explicit consent:

    python3 -B physical-mac/tools/strict_pid_clock_series.py --consent-pid-log --local-out "$HOME/pid-clock-review-01"

Choose a fresh private destination. This command launches only the pinned benign
control, with no arbitrary PID, no target model or accelerator policy override,
no raw-log retention, and no publication. It retains `diagnostic.json` (the
original aggregate) and `strict-clock-series.json` (the additional verdict).
A failed or unavailable check exits nonzero and keeps the available aggregate
failure receipts when its new output directory can be created. A cancelled
workflow can stop before it writes a receipt; cancellation is not a pass. A green result requires the unchanged endpoint checks plus a
complete, qualified ten-cluster/four-samples-per-cluster series with compatible
constant-offset geometry and the validated continuous bridge. Neither an affine
fit nor a possible step repairs missing or contradictory middle evidence.
Probe Instruments recording, physical ANE placement and release are **NOT TESTED**.

The commands below are the original lower-level opt-in collector and optional
encrypted archive path; their diagnostic-only acceptance semantics are unchanged.

This is not the regular recorder, release, or strict placement test. On a
supervised Apple Silicon Mac with macOS 15+, Python 3.10+ and Xcode command-line tools, from
the reviewed source checkout, explicitly consent:

    python3 -B physical-mac/tools/pid_log_capture.py --consent-pid-log

CPU_ONLY is the requested policy. To request CPU_AND_NE for exactly the same
noncryptographic, hash-pinned Conv/ReLU/skip stack, separately select:

    python3 -B physical-mac/tools/pid_log_capture.py --consent-pid-log --allow-ne-policy

No arbitrary PID, workload or policy is accepted. The launched child waits
for a private parent gate; the parent asks the system `log stream` for debug
level messages from its PID, with an exact predicate and no message filter.
A random readiness notice must be observed before any model compile/load or
prediction. Missing readiness prevents workload execution. Six deterministic
distinct input arrays are checked independently against the integer recurrence.
The child is held alive until the logger has exited; on a failure the logger
is terminated/reaped before the child. The stream is limited to 4 MiB and the
capture phase to 45 seconds (plus bounded reaping/drain). Build timeout is 120
seconds. Non-PID, malformed, duplicate-key and truncated records are not
retained. Logger stderr is counted, never saved. Fixed startup notice is
counted separately. A short tail collects possible delayed messages; loss is
always UNKNOWN. An unexpected logger exit or forced kill is incomplete. A requested policy is not proof of actual device use.

Clock calibration records the actual `mach_timebase_info` and the
`clock_getres(CLOCK_REALTIME)` resolution before readiness. Each phase has
four separate absolute–continuous–wall–absolute samples. A coarse wall
reading is not an exact nanosecond timestamp. Apple's open-source
[Libc clock implementation](https://github.com/apple-oss-distributions/Libc/blob/71bbe350ab79eef58113991d817ccc6165061a64/gen/clock_gettime.c#L133-L138)
implements this clock with a timeval conversion; source precedent is not
proof that a given host uses that implementation. The analyzer retains
original bracket results and separately evaluates a resolution-bounded
hypothesis only when live metadata and all samples support it. Unknown or
unsupported resolution, a nonaligned lattice, a discontinuity or a
selected bracket width above 100,000 ns cannot qualify the hosted diagnostic.
The no-extra-guard (ZERO) comparator and fixed sensitivity guard are unchanged.
The MEASURED sensitivity retains the original guard or reports unavailable
if the original bracket was disjoint; this is not a condition for the selected
ZERO comparator. Neither absolute
clock values nor fitted offsets are uploaded. Both clock hypotheses may
be feasible without establishing the timestamp semantics of unified-log
records, event loss, request completion or device assignment.

## Supplemental clock series (diagnostic only)

The original four before and four after anchors, resolution qualification,
ZERO comparison, hosted gate and classification are unchanged. The child
also emits eight bounded private sideband clusters, four samples each:
after compile, after load, and midway through each of the six intended
60 ms idle periods. No sideband sample is taken inside a measured
prediction. Blocking compile/load spans are bracketed only, not sampled
concurrently (avoid additional polling thread interference); abrupt shifts
inside them remain unsampled. The old 60 ms sleep is now split with a
monotonic remaining-budget calculation, so scheduling may differ and
these runs should not be used as identical timing benchmarks. The
child records the sideband version and fixed phase labels. Missing or
unqualified sideband observations do not change the original endpoint
decision. Older private captures can be analyzed as ENDPOINT_ONLY.

Geometry uses the existing outward absolute-time conversion and declared
wall quantization model, without increasing its margin. Each observed
absolute bracket and wall reading defines a rectangle [l,h] × [w,v] in
nanoseconds. For constant offset, intersect [w−h,v−l]. For a positive
affine rate k, the allowable intercept for each rectangle is
[w−kh,v−kl]. Pairwise comparisons of every lower and upper intercept bound
give exact rational inequalities in k; the analyzer eliminates the
intercept. Only outward-rounded candidate relative rate bounds (ppb) are
reported, never a point estimate, fitted timestamp, or intercept. A
one-step alternative checks each resolved unsampled gap: the prefix and
suffix must each admit a constant offset. The sign of a possible jump
can be positive or negative; zero-only fits are reported separately.
Overlapping bracket boundaries cannot localize a step. No claim is made
about changes inside a sample rectangle or arbitrary clock dynamics.
The discrete gap counts are candidate intervals, not observed jumps.
An infeasible hypothesis is refuted only within this model and input
precision; a compatible hypothesis is not evidence that the actual OS
uses that model. A compatible affine line and step yield an explicitly
ambiguous result. An endpoint-compatible constant with a contradictory
intermediate series remains a warning for the original endpoint diagnostic,
which is unchanged. It is an explicit failure of the separate combined strict
clock-series check above.

Only bounded aggregate geometry leaves the process: resolution, elapsed
duration, counts, per-cluster widths/separations, affine rate bounds and
candidate step magnitudes/counts. Raw clock samples follow exactly the
existing in-memory/optional encrypted evidence workflow. No new
timestamp conversion of a unified-log row, no tolerance widening, and
no device or cause claim.

The default raw envelope stays in memory; no raw output is printed or stored
by this script. If retaining raw logs, use an existing trusted local Age install
at /opt/homebrew/bin/age or /usr/local/bin/age, an approved public recipient,
and a new private destination:

    python3 -B physical-mac/tools/pid_log_capture.py --consent-pid-log --encrypt-to AGE_PUBLIC_RECIPIENT --out private-capture.age

Encryption/recipient preflight is required before capture. The command writes
only authenticated Age ciphertext (0600, exclusive create), never a plaintext
temporary raw log. If encryption later fails, the result records the failure
and exits nonzero; do not assume the capture was saved. Raw records may contain
test-process identifiers, timestamps and model/runtime details; keep the
encrypted file private. The source checkout, compiler temporary directory and
model compilation artifacts do not contain this tool's raw log stream.

To replay with authorized access, use a pipe without writing a plaintext file:

    age --decrypt -i PRIVATE_AGE_IDENTITY private-capture.age | python3 -B physical-mac/tools/pid_log_analysis.py -

The output is aggregate diagnostic-only, with clock bounds and classifications.
No raw message, path, process identifier or readiness token is printed by the
capture/analyzer. An exit code zero indicates bounded collector and analysis
completion, not proof of loss-free logging, successful hardware requests or
exclusive placement. A nonzero result does not imply the hardware was idle.
The regular marker stream and strict gates are untouched. Do not start a target
run or publish receipts on the basis of this tool.

Portable test:

    python3 -B -m unittest discover -s physical-mac/tests -p test_pid_log_capture.py -v

These tests use simulated subprocesses and never invoke macOS logging or
Core ML. The native Swift compiler, Core ML execution and actual log dialect
require separate authorized physical commissioning.
