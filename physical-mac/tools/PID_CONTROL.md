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
bounded diagnostic receipt, including optional relative clock intervals and
read-only clock metadata) and `strict-clock-series.json` (the additional verdict).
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
ZERO comparator. Absolute clock values and fitted clock-bridge intercepts are
not uploaded; the optional translated interval and metadata fields are described below. Both clock hypotheses may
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

Only bounded diagnostic data leaves the process: resolution, elapsed
duration, counts, per-cluster widths/separations, affine rate bounds and
candidate step magnitudes/counts, plus the independently translated relative
rectangles and the read-only host clock metadata described below. Absolute wall
epochs, boot-time origins, raw clock samples and process/log identities remain
in the existing in-memory/optional encrypted evidence workflow. No new
timestamp conversion of a unified-log row, no tolerance widening, and
no device or cause claim.

### Prospective fixed-rate holdout diagnostic

The three candidate wall rates are predeclared for future runs:
0, +500, and −500 ppm relative to the absolute clock. The selection
follows run #76's observed all-sample affine range, but no rate is
retroactively adjudicated for that run without its raw bracket data.
Apple's public [XNU clock adjustment implementation](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/kern/kern_ntptime.c#L531-L576)
includes a 500 ppm term under certain conditions, alongside other terms.
This is motivation to test fixed rate hypotheses, not proof of an
`adjtime` call, NTP behavior, or any particular cause in a guest or Mac.

For each exact rate r, let k=(1,000,000+r)/1,000,000. The allowable
scaled intercept for a sample rectangle is
[1,000,000w−(1,000,000+r)h, 1,000,000v−(1,000,000+r)l].
The **eight endpoint samples** alone define a frozen common intercept
interval. The **32 middle samples** (eight clusters) are held out
from calibration. Each middle sample's constraint is compared to the
frozen endpoint interval, and then their **joint** intersection is
checked. Even 32 individually compatible samples may lack a single
common intercept, in which case the held-out test is contradictory.
No independent midpoint intercept is chosen and no candidate rate is
fit to held-out data. Comparisons are exact integer/rational operations;
reported widths and separations alone are rounded upward to ns.

Results distinguish missing/invalid coverage, no endpoint candidate,
endpoint-only compatibility, no held-out generalization, multiple
transferable rates, or one transferable fixed-rate hypothesis. A
held-out subset of the calibration interval is weaker than all endpoint
intercepts surviving: it establishes existence of a common interval
solution, not a preselected point prediction. A unique candidate here
means unique among these three fixed rates only, not among arbitrary
affine or nonlinear clocks. No inference about unsampled intervals,
clock origin, or physical device follows. Neither this feature, an
affine fit nor a step changes the original endpoint or combined strict
clock-series gates, event conversion, collection behavior or retry policy.

The fixed-rate summary contains only fixed vocabulary, counts, rounded widths and
separations. The separate replay and OS snapshot fields are bounded diagnostic
data described below. Raw absolute readings, intercepts and fitted timestamps
remain private. Old aggregate receipts lacking
this optional report retain the same strict JSON and verdict; the
console states `rate_holdout=NOT_RECORDED`
rather than inventing a calibration. The consented local CPU path and
hosted path use the identical analysis. No Instruments, ANE, or release
validation is added by this diagnostic.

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

### Offline replay of stored relative bounds

New complete qualified clock series can include `analysis.clock_series.relative_bounds`
in the projected receipt (version 1). The 40 ordered records are
`[absolute_lower_relative_ns, absolute_upper_relative_ns, wall_lower_relative_ns,
wall_upper_relative_ns]`. Before export, subtract the **first lower bound on
each axis separately**; both first lower bounds are zero. Neither origin,
their difference, UTC, boot time, raw ticks, event messages, nor identities
are retained. Wall values may be signed to preserve backward changes.
The fixed export limits are ±120 s per coordinate, ≤1 s per absolute
bracket, 40 exact records, and the original 1 ns or 1 µs wall grid. Out-of-cap
or invalid data is unavailable for relative replay, never clipped.

```sh
python3 -B physical-mac/tools/replay_pid_clock_rates.py diagnostic.json
```

Exit 0 means the stored flat full/phase bands and all three fixed-rate
calibration/held-out/combined summaries agree exactly with the saved relative
rectangles and metadata. Exit 2 means NOT_RECORDED (older receipts), invalid
bounds/receipt, or a summary mismatch. A matching replay does not authenticate
the source receipt, establish live coverage, reconstruct the individual origins,
or detect all coordinated changes to both bounds and summaries. It cannot
recheck continuous-clock or prediction/event placement from these rectangles.
The observed relative offset change compares first and last y−x bands;
hypothesized relative changes are the outward-rounded fixed rate times the
possible elapsed interval. These are conservative relative differences,
not absolute offsets or corrected event times. Replay never edits the receipt,
changes an existing gate, or promotes a previously failed fixed-clock control.

### Read-only system clock metadata (verbose, outside measured control)

The combined hosted/local adapter now attempts two independent, tiny native
feature probes from **public SDK headers and linker declarations**. It compiles
once per available route before the CPU-control process starts, and samples each
route before and after that one process. No sample is taken inside predictions
or the child process's measurement interval. Unsupported platforms, unavailable
compiler/SDK/header/linker symbols, query timeouts, denied access, unexposed
settings, unreadable queries and unrecognized values are distinct fixed states;
no missing state is zero. No compiler error text, arbitrary output, absolute
clock origin, PID, log message, file path or other process's data is retained.

- `ntp_adjtime` is **a query with a zero-initialized public `struct timex` and
  `modes=0` only**. No private declaration, symbol lookup, fallback to
  `adjtime`, entitlement or privilege is used. If the public SDK cannot
  compile and link this exact query, that route is unavailable. The observed
  nonnegative return state, status flags, raw kernel offset (units determined
  from SDK `STA_NANO` if present), raw scaled frequency (2^-16 ppm), and
  `STA_UNSYNC` / `STA_CLOCKERR` flags when the SDK defines them are bounded
  numeric or boolean metadata. An unset flag does not independently prove
  synchronization. The returned NTP state is a host-global kernel discipline
  snapshot, **not** the event timestamp correction or the absolute-to-wall
  bridge intercept. The pinned [XNU source](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/kern/kern_ntptime.c#L350-L365)
  gates writes behind nonzero modes; the [copyout logic](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/kern/kern_ntptime.c#L450-L469)
  supplies the returned offset units and frequency. These source facts do not
  prove the API is exposed in any particular installed SDK or kernel.
- `sysctlbyname("kern.log_clock_adjustments", ..., NULL, 0)` queries only that
  one fixed host-global setting, without writing or probing write access.
  The [pinned XNU source](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/kern/kern_ntptime.c#L217-L222)
  declares the setting for development/debug builds; an ordinary kernel may
  not expose it. Report observed enabled/disabled, denied, not exposed or
  unavailable explicitly. The tool never enables the setting or reads a
  system log; it cannot tell which process adjusted time or when.

`diagnostic.json` records both snapshots under `clock_os_snapshot`, and the
console displays the availability and bounded values. These are descriptive
only: no actual correction, clock change, logging configuration change,
clock-fit selection, event reclassification, threshold change, or strict
exit policy change. The three fixed-rate comparisons (0, +500, −500 ppm)
and relative offline replay remain separate hypotheses. The two snapshots
cannot establish that an offset/rate was active throughout a prediction or
identify a cause. Real Apple SDK execution remains to be commissioned.
