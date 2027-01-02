# Physical Apple Silicon Keccak research kit — staged evidence candidate

**Research status:** exact permutation implementation, the pilot investigator reported evidence consistent with ANE involvement, exclusive execution of all 24 rounds not demonstrated. This version is a candidate for independent review and Mac commissioning, not a released or physically validated product. The frozen [original kit and instructions](https://github.com/alexeinazarov/keccak-neural-engine/tree/b72f882dfd875270ce420f200226b3d70ffa4e7d/physical-mac) remain citable; their eager strict cohort is retired in this candidate.

**[Supervised calibration procedure](../docs/recorder-calibration.md).** One launcher can gather evidence; no file certifies an unfamiliar setup. Establish coverage with known controls, then stop for review before testing a target.

## Optional duration-only shadow replay

After the existing workflow finishes, the separate local diagnostic can replay
an independently checked hosted CPU panel or untraced cell receipt. Kalman is
primary; the fixed stochastic reset and rolling-four predictors are logged
beside it for backtesting. No live measurement or acceptance gate is changed.
See [the duration-shadow instructions](tools/DURATION_SHADOW.md).

## One-time table inventory (standalone RECORD app only)

Tick **Once per setup** when approving the first recording. This is separate
from Very verbose and off by default. After the ordinary result is written,
the app can inventory the same trace even if strict screening stopped.
No second recording, model run, elevation or upload. A missing or inconsistent
table index, cancellation, insufficient space or unreaped process prevents admission.

The app reserves one attempt per local user profile, template bytes, macOS build
and Xcode version using an exclusive ControlSurvey-v1 marker in Application Support.
It does not fingerprint a device: a migrated home can carry the marker to another
Mac. An interrupted or partial reservation is not repeated automatically.
Keep the raw trace, ordinary XML and tables.json private and intact. Read
private-survey.json by one-based TOC ordinal. RETAINED_* references ordinary
exports without validating them anew. PRIOR_NO_FILE_* preserves an earlier
attempt with no regular output. Only unattempted safe selectors (including duplicates)
are exported one at a time; only counts, fixed hints and outcomes survive normal
cleanup. No evidence is promoted. EMPTY differs from skipped, failed or unbound.

The additional admission budget is 360 seconds, at most 30 seconds per export.
The app checks for >2 GiB free, monitors scratch XML and log sizes at 200 ms
intervals during export and refuses to parse XML above 64 MiB. These are not
filesystem quotas: bursts, blocking I/O and process shutdown can overshoot.
A crash or cleanup failure can leave private scratch files. The original
strict receipt, error and exit do not depend on these diagnostics.

## Optional detailed evidence (`--vvv`)

For a supervised control check, use the same launcher:
`bash "physical-mac/Start Research.command" --vvv`. In the standalone app, tick
**Very verbose** in the existing confirmation dialog. There is no separate trace operation.
To rehearse without contacting a device, run
`bash "physical-mac/Start Research.command" --rehearse --vvv`.
A sealed Python kit also accepts `bash run.sh one --check --vvv`. That command does not record.
The flag is optional. It never grants permission to bypass a missing recording template.

* **Package check or rehearsal:** no scheduler recording was requested. A VM flag says
  nothing about whether a particular counter works. The inventory looks for the exact
  System Trace template and Thread State Trace instrument names, not a substring like
  Metal System Trace. A listing is not a successful capture.
* **Untraced physical controls:** review clock coverage, counter samples and pacing before
  interpreting delays. Process CPU includes the caller; never add them. A constant
  switch count may mean a counter is not implemented. Subtracting CPU time from elapsed
  time does not identify a blocker.
* **Recording build only:** a reviewed combined template must be present and sealed at build
  time, and the operator must approve the recording. The native app inspects the same
  control trace for thread state, wait, backtrace and process fields. Optional exports
  share the existing deadline. A name match, exported file, verified table identity,
  nonempty rows and attribution to a specific call are five different observations.
  Look at the actual coverage, not just at the template name. Missing rows do not imply
  an idle device. An actual scheduler diagnosis still needs a validated event-to-thread
  join, an aligned clock and loss checks.
* **Output:** the native diagnostic is local `verbose.json`. The shell's extra explanations
  go to stderr, not the machine-readable receipt. Never send or commit the raw folder.
  This remains a controls-only preview; no target or exclusive placement claim follows.

On the paired Python recording path, an observer failure no longer discards an
independently readable XML screen. Check the private `private-xml-screen.json`
for `observer_failure` and `xml_status`. The XML screen looks for 72 workload
endpoints (64 prediction, four CPU, four GPU); the observer also expects four
sentinel endpoints. Counts are withheld if the receipt or selected exports
cannot be rechecked. The original observer failure still stops the run, even
when all 72 XML literals are present. This is separate from the hosted CPU
calibration below and does not change the standalone Swift reader.

For observer mismatches, the Python recorder saves a private
`private-observer-screen.json`. Look at the first flagged line and the
footer separately. A text banner can break strict JSON replay even when
all 76 expected paired events (68 for a single control) are present. A
completion count alone says nothing about drops. The Swift app attempts to save
`observer-failure.json` on replay failure with line positions and bounded
categories; its Foundation parser is not a duplicate-key audit. If that
write also fails, the original stop remains primary. Look for an
**Incomplete local diagnostics** warning in the app and, when available,
`diagnostic_write_failures` in the private error report. A pre-existing file
is not overwritten or evidence of a successful write. The app attempts
the independent export even after a replay error; cancellation or an
unreaped child process takes priority. A missing final receipt is a stop.

The live readiness ping only checks the observed marker pair. During
strict replay each ping's begin and end must identify one positive integer
process ID. Different pings may use different processes. Workload events
must identify the producer. Neither a Boolean nor a floating-point
Foundation number counts as an integer PID, even if it converts to one.
The native synthetic fixture exercises the same replay and error handoff
with local files and a simulated export, not live device attribution.

## Single entry point (local review build)

**Development preview, not a distribution release.** From Git, the launcher builds a native
`Mac Control.app` and runs the relocated copy after a CPU-only package check. The packaged
app itself calls neither Git nor Python. A build with no sealed template explicitly offers
only an untraced control check. A full recording requires full Xcode, the exact approved
template and consent on the Mac. No target models are inside the app. A local test signature
is not Developer ID signing or notarization. Respect Gatekeeper. Never disable a platform check.

The optional hosted workflow input `trace_calibration` also exercises the relocated app
with eight CPU-only control calls and attempts one short W8 CPU-only trace in a separate process.
The branch tests actual installed template names and CLI support, bracketing the workload
with independent observer pings. The workflow retains fixed aggregate receipts, not the VM trace.

**One capture, two GitHub checks.** Dispatch `physical-mac-kit.yml` with
`trace_calibration=true`. The default smoke-only run does not produce either
recording verdict.

* **Hosted VM compatibility** requires the normal build and smoke checks, all
  640 CPU panel outputs checked against the frozen source vectors, 32 verified
  recorded outputs, 64 structured endpoints per complete projection and the
  68-record observer body. Both the point and native comparisons must agree
  with the same built-in intervals on all 32 IDs, raw times, process IDs and
  both endpoint threads. The live recorder must have rechecked its private
  inputs. Missing or changed receipts, secondary failures, timeouts and
  conflicting or incomplete joins do not pass.
* **Strict recording (hosted CPU)** enforces the recorder's own exit on Linux,
  without a second capture. Exit 2 stays 2 and keeps the workflow red. Missing
  or malformed handoff data cannot produce a pass. A green compatibility check
  alone never clears the release hold. There is no publication step.

Only a nominal recorder result or the specific `ROW_LITERAL_GAP` stop
can qualify for hosted compatibility. Both require the typed roster, metadata
and process checks. For a nominal result, the typed reader's input is checked
in memory because the flat success receipt does not contain a marker
explanation. Flat success alone cannot turn both checks green.

**Why zero and 64 can both be correct.** `marker_distinct=0` counts only
complete literal markers in supported XML leaf fields. The structured reader
also checks nested typed values and resolves references within that table.
For example, one direct endpoint plus 63 reference-assisted endpoints gives
64 in one view. A second view of those events still describes 32 calls, not
64 calls. The notice reports this split only when all checked views agree.
`NESTED_CANONICAL_FMT` and `NESTED_PADDED_FMT` describe the display format,
not independent proof of an event.

An empty Core ML Activity export, a count-only completion footer and the
absence of a native PID column remain visible limitations. They are not
required for compatibility, nor are they repaired by built-in PID matches.
Populated Activity rows, verified framing and complete native PID matches
are accepted too. Neither job establishes physical device placement.

**Read the two decisions separately.** The original recorder still exits nonzero when a
strict recording requirement fails. On the structured XML path, `ROW_LITERAL_GAP` describes
the old plain-text test. Read `marker_calibration` in the same CI notice to see whether
the structured messages passed their own test, and `marker_next` to see what was missing.
If that test passes but `marker_coreml=EMPTY`, the trace has verified application markers
but no exported Core ML rows. Do not retry the same job just to obtain a green check.

The hosted runner also emits a single `Hosted assessment:` console summary and
`hosted-assessment.json` after the legacy, marker and independent diagnostics.
It compares the current invocation's in-memory results to the exact local aggregate
files, evaluates all decision dimensions without stopping at the first unmet one,
and separates legacy representation/footer incompatibility from measured missing
Core ML rows or native PID binding, unavailable measurements, and inconsistent claims.
In this assessment alone, the earlier panel receipt is optional and its counts are
source-matched reports. The separate CI compatibility gate requires this receipt,
recomputes the frozen input/expected digests and checks all ten model bindings.
The panel and traced control are distinct runs, not linked by a session nonce. No ZIP, new recording, export,
model run or retry is needed for this assessment. The legacy JSON and exit status
remain unchanged, and no global event-loss or device-placement claim is made.

Read `builtin-interval-diagnostics.json` for the column layout of each available
interval view. The built-in `os-signpost-interval` table is separate from the
custom native table and the point events. A matching row count alone cannot
link them. Unknown layouts stay unresolved. The diagnostic compares raw
start/end values, distinguishing absent, unique and ambiguous matches, then
checks the available identifiers. The native reader rejects a conflicting
typed thread-to-process PID even if the direct process matches. A matching
thread never fills in a missing direct PID.

The separate versioned
`marker-calibration.json` is only a hosted CPU marker check: it requires the complete filtered
68-record observer body (including the two sentinel pairs), the exact `finished=1,count=68` footer
or an independently verified existing strict observer frame,
64 ordered markers in each complete XML message projection, matching raw process/thread PID and
receipt signpost IDs, exact event phase/type, scope, name, category and subsystem, and equality of all
32 raw numeric interval endpoint pairs across every complete XML view and the custom native view.
It rechecks already saved private inputs, never starts a second recording. Unknown metadata,
missing evidence, conflicting projections or changed private bytes keep this decision unresolved.
`python3 -IB physical-mac/marker_calibration.py --check <compatibility-receipt-dir>` independently
recomputes the retained marker decision and checks the exact aggregate file bindings; exit 0 means
a documented matching marker-only result, not a fresh raw examination or archive authentication.
Use `--replay` instead of `--check` to examine older aggregate pairs without a recorded marker result.
Replay checks retained counts, ordering, row indices and declared column roles
for contradictions. It cannot recover omitted fields. The observer separately
requires exact integer call numbers in the saved tokens and phases. A Boolean,
a float or a duplicate JSON key is not equivalent to the recorded integer.
No recorder exit, legacy strict qualification, or physical eligibility is overridden.
The observed footer does not report event loss; numeric equality does not establish clock units,
epoch or alignment to the host clock; native PID may remain unbound. Even complete markers and
Core ML rows do not establish device placement or request attribution.

The optional `inner-point-diagnostics.json` counts rows between each pair of prediction
markers, separately for each XML table. For exactly two intervening rows it reports how
often both PID paths match the producer, the two inner IDs agree, the times are strictly
inside the outer pair and ordered, and the event types read as begin and end. Use
`joint_pid_time_id_begin_end_pairs` for the count meeting **all** these conditions.
`joint_coreml_subsystem_hint_pairs` also requires a known Core ML subsystem spelling on
both rows. That is a label, not evidence that a specific device executed the prediction.
This optional check uses the same exports and cannot affect either decision.
The extended counts also compare the inner labels without publishing their
text. For eligible pairs, four bins report the inner duration as a fraction
of the outer duration: below 25%, 25% to below 50%, 50% to below 75%, and
75% to below 100%. These are ratios within one XML table, not a measure of
how much work ran on any given device.

**Which process field?** For the built-in interval table, inspect
`direct_pid_id_time_calls` first: each match has a unique start/end pair,
the producer's signpost ID and its direct process ID. If this table declares
`start-thread` and `end-thread`, the additional
`direct_and_both_endpoint_thread_pid_id_time_calls` count also requires the
nested process IDs from both endpoints. These are PID comparisons, not a
claim that the two threads have the same thread ID. A contradictory PID
disqualifies the match. The older `both_pid_id_time_calls` field requires
a single `thread` column; its zero does not mean the separate endpoint
threads disagreed. Do not copy any of these results into the custom table.
Older archives without endpoint counters cannot supply them retrospectively.
The GitHub notice now reports `builtin_direct_pid_id_time_calls` and
`builtin_direct_and_endpoint_pid_id_time_calls` on a single, rechecked view.
The second value requires matching direct, start-thread and end-thread process
IDs along with the same signpost ID and times. UNMEASURED is not a mismatch.
For multiple views, read each projection in the JSON file instead of summing.

The additional `endpoint_process_calls` map reports `START_PROCESS` and
`END_PROCESS` separately when declared. Each role partitions the **uniquely
timed calls** into matched, conflicting and unresolved, not every row in the
table. If a role is present, all 32 calls must match for hosted compatibility.
One disagreement or unreadable value is enough to withhold the pass. These
roles cannot supply a missing `process` or thread identity. In the CI notice,
`NOT_LISTED` means the decoded table has neither role; `NOT_MEASURED` includes
archives from before this check. A saved column name alone cannot tell us
which process it identified.

**Diagnosing a mismatch.** The final hosted notice compares expected and
observed counts when it can reproduce the saved assessment. Use these
optional files in the compatibility artifact for follow-up:

* `endpoint-process-details.json` compares the point roster to interval
  rows. `endpoint-process-native-join-details.json` uses the independently
  decoded native roster. Call indices start at zero; XML row and column
  positions start at one. Compare the two views, do not add them. A zero
  failure count without comparable calls is not a match.
* `inner-point-details.json` requires eligible nested pairs. It shows
  relative timing quartiles, thread comparisons and fixed framework hints.
  A label match or a time interval inside a prediction does not demonstrate
  device use or establish that a particular API emitted those events.

The additional files are diagnostic only. They are not inputs to either
verdict. Missing diagnostics mean unavailable, not zero. Raw XML, logs,
identifiers, free text and output paths do not belong in public artifacts.

**When a formatter changes.** On macOS 26, #49 showed a gap between the
capture prefix and the token, but the original XML was not retained. The
13-column reader tests a bounded form of horizontal argument padding as
a separate hypothesis. It requires an exact whole-field display, the declared
engineering type, and all five original typed text values to agree, including
the source of every interned reference. Format-only leaves, mixed canonical
and padded rosters, duplicate endpoints and contradictory metadata do not
qualify. The legacy flat-literal result and strict exit remain independent.

`native_to_builtin` in `dual-path-diagnostics.json` is a second test on the
same recording. It rechecks the verified call receipt, index, native roster
and built-in XML without needing to decode the point display. It compares
raw start and end values, signpost ID, process ID, and start and end thread
owners. Use `joint_known_metadata_id_time_calls` for the additional name,
category and subsystem check, not scope or physical execution. A repeated
time is ambiguous. If any row lacks readable time the comparison is
unmeasured. Neither this path nor the point path can repair missing data
in the other; the two counts must not be added.

**What the workflow failed.** Start with `hosted-checks.json` and the
first part of the final notice. Read `marker_check`, `activity`, `observer`
and `process_crosscheck` separately. The part following `legacy_recorder:`
records the older raw reader. Matching the application markers does not
make an empty Core ML table or an unverified observer complete. A secondary
write, observer drain or cleanup error may also be reported in
`hosted-exit-diagnostics.json`. A successful upload is not a successful capture.

**While the hosted recorder is running.** A parent-side observer checks the
CPU receipt's file metadata every ten seconds. It logs the first nonempty
regular file and gives progress about every thirty seconds. The final
`CPU receipt visibility` line compares that sample with the return of
the recording command using one monotonic clock. The gap is not model
latency or proof of a stalled exporter. A file can be incomplete, replaced
or written between polls. This observer never opens the file or the trace,
does not change the 45-second recording or 150-second tool limit, and has
no vote in either result.

**If the recording command times out.** Both checks fail. A separate
`hosted-timeout-diagnostics.json` reports whether a retained CPU receipt
survived the output, binding, clock and identity checks. The timeout
diagnostic reads a bounded snapshot, never the incomplete trace. Read its
observer census in the context of that receipt. If the receipt is unbound,
`OTHER_CAPTURE` is not proof of unrelated activity. The strict recorder
does not borrow calls or endpoints from this file. No diagnostic here
retries a recording or establishes device use.

**Check the evidence behind the counts.** The final hosted recheck now verifies
the full selected table inventory, selector echoes, row counts and file digests,
including empty exports, rather than only the point views. It refuses a changed
file even if no marker came from that table. The hosted observer checks command,
integer exit status, empty stderr, exact body and file identities even without
a banner. A completion count without a dropped-event field is not a report of
zero lost events. A table with unavailable data does not contradict a positive
result unless both assertions concern the same observable fields.

For a structured message, `reference_decode.row_flags` counts agreeing rows whose
five values all came from text (`ALL_FIVE_TEXT_BACKED`) separately from those
requiring at least one display-only leaf (`DEPENDS_ON_LEAF_FMT`). An interned
reference inherits its definition's channel. `declaration.declared_roles` lists
recognized field names and engineering types only. Unknown columns stay OTHER;
a shifted value column does not authorize an argument join.

**CPU samples are independent of Core ML Activity.** Inspect
`dual-path-diagnostics.json` → `coreml_cpu_samples`. For each bound Time Profiler
view, first check its status, layout and the number of rows for which direct and
thread PIDs both match. Only those rows can contribute a confirmed CoreML image
in a sampled stack (exact framework name and system path). A name-only hint, a
matching public selector spelling, the first frame and a raw timestamp inside
a marker window are different counts. Do not sum overlapping views. When
`raw_time_relation` is NOT_COMPARABLE, all window counts are unavailable, not
evidence of zero. Samples cannot establish the fraction of time spent computing,
which device executed a model, or that a missing Activity event never occurred.
If all matching stacks have unresolved image paths, the notice says
`cpu_samples_with_coreml_image=UNMEASURED`, not zero. To tell absent image
paths from unsupported nesting, see `raw_stack_shape` and
`decoded_stack_shape.unresolved`. The latter partitions the unresolved
same-process rows. A single tagged wrapper can enclose a backtrace; an
empty marker never inherits a preceding stack. An image path is not a
proof of complete symbolization or exclusive execution.
The supplemental `additional_frames` projection checks for one explicit
backtrace next to additional children within a tagged stack. It rejects
competing frame sources, unsupported identity context and references without
an approved source. Its counts describe literal framework paths and selector
spellings only. Unknown sibling names are never copied. Neither projection
can promote the other, and no supplemental count changes the exit code.
This uses existing XML; no new tracing permission or raw upload is requested.
See Apple's [Core ML instrument overview](https://developer.apple.com/videos/play/wwdc2022/10027/)
and [sample-based CPU profiling](https://developer.apple.com/videos/play/wwdc2025/308/).
The XML reader is a local interpretation of observed layouts, not an Apple API guarantee.

The workflow retains a synthetic review app for seven days, not a public release.

From a clean checkout: `bash "physical-mac/Start Research.command"`. From a sealed kit:
`bash "Start Research.command"`. The same launcher handles the build, preparation, controls and
return file. From either location, append `--rehearse` to exercise routing and FP16 packing only
(Python 3.11+, no installs, model calls or trace). This is not permission to run on a volunteer's Mac.

The source build uses a fresh directory outside Git and prompts before downloading pinned wheels.
A sealed kit can reuse its locked environment. The Mac owner separately confirms CHECK (plain)
or RECORD (one private trace) before the live controls. These are consent prompts, not analysis steps.
With no tracked, pre-reviewed `physical-mac/combined.tracetemplate`, the build is untraced only.
A recording build binds the template into BUILD and the inventory. No runtime template substitution.
An error during recording stops the run, never silently downgrades it to a plain check.

The diagnostic process executes two CPU and two Metal checks outside model predictions, then
16 matched pairs of the same compiled ANEControl graph. Each of eight inputs is run twice
under each policy, with the opposite order on its second pair. The private key is hashed
before launch; keep it and the policy-labelled receipt away from the reviewer until scoring.
CPU_ONLY is a controlled CPU prediction. CPU_AND_NE is a *policy*, not a positive example of
ANE use, CPU fallback, or a genuine split. Two predictions do not form one mixed request.
The plain path checks outputs, not placement. The traced path also checks the observer, clocks,
TOC, XML identity and the presence of marker text. None of those identifies all operation owners.
The two idle intervals are controls, not timing samples. A reviewed real mixed request and
independently validated decoder remain necessary. No control seals, target or release transitions.

Only the paired Python recording diagnostic (`run.sh one --record` or the default in
a recording kit) opts in to a second XML echo spelling. In addition to the exact
requested predicate it recognizes `//trace-toc[1]/run[1]/data[1]/table[N]` for
a single node with a matching direct schema declaration before any rows. N is
the one-based TOC table position **including** unselected siblings, not the
same-schema rank, file number or export order. The full index must still match
the retained single-run TOC, including attributes, rank and multiplicity. A
changed digest, grouped export, quote variant or missing marker is not repaired.
This is table identity only. It does not upgrade historical evidence or change
commissioning, placement, release, or the standalone Swift reader. Rebuild a
fresh kit from reviewed, committed source; never modify a sealed kit in place.

The local folder contains private records. Only the generated `return.json` is intended for
owner-approved sharing. It has a closed schema with fixed status codes, source identity and counts.
No shell transcript, filenames, logs, trace contents, process names, credentials or uploads.
After a successful control check, `private-review-table.json` contains 32 indexed policy and
duration rows bound to the private call file. Keep that key private until blind review ends;
it is not a speed comparison. The hosted job separately publishes a W8 CPU smoke extract in its
compatibility artifact. These samples do not identify device placement or OS effects.
If startup fails before creating a result, report the short stage, not the log.

For maintainers only, the manual hosted workflow uses `bash run.sh one --hosted-cpu` from
the mounted kit. This route requires the GitHub-hosted VM signal. It compiles each of ten frozen
packages and checks 64 distinct signed FP16 inputs against independent expected bytes per model.
Inputs and results are bound to their ordered hashes. The native panel mode only accepts CPU_ONLY,
plain mode, 64 calls and the reviewed [1,25,32,64] layout. It is not a physical ANE run.

## Build and compatibility vs physical experiment

Use a trusted clean source revision (verify the full commit SHA), macOS 15+ on native arm64, trusted Python 3.12 and full Xcode for diagnostics. No administrator privileges are required for normal runs. Build outside the checkout:

```sh
bash physical-mac/build_local.sh "$HOME/keccak-kit-v2"
export KIT="$HOME/keccak-kit-v2"
export PYTHONDONTWRITEBYTECODE=1  # keep the sealed inventory unchanged, including in later shells
export KECCAK_PYTHON="$HOME/keccak-kit-v2.env/bin/python"
"$KECCAK_PYTHON" "$KIT/verify_bundle.py" "$KIT"
```

The local build installs the pinned, hash-verified Python wheels, preserves the original CPU-oriented Control and W/V packages byte-for-byte, and separately creates `ANEControl` (P32-v2 spatial candidate). The latter must not be called a positive ANE control until measured and reviewed. All eight synthetic input/output pairs are compared against an independent integer oracle before and after Core ML conversion, using the independent saved-package evaluator. The native executable is built from a separate Swift object; build observations bind the source, object, actual binary, actual compiler/linker evidence, link map, symbols, disassembly, dSYM UUID and regenerated SIL/LLVM/assembly. The latter are distinct compiler invocations, not a reconstruction of actual linked instructions. If the true final linker invocation is not available, compatibility can be tested but physical commissioning is blocked. Raw build records reside locally beside, not inside, the distribution.

The existing manually dispatched GitHub workflow (`physical-mac-kit.yml`) runs a Linux structural/native test job and a standard hosted arm64 macOS build/CPU-only smoke job. The latter verifies ZIP relocation, read-only DMG, independent trusted-kit screen, launcher preflight, standalone comparator compilation, actual built CPU-binary exactness checks, and a CPU-only raw-state comparison. The optional tiny public Metal and marker probes are separate controls; their absence or unavailability never counts as physical evidence. It has read-only repository permissions and never publishes, pushes or runs a physical strict experiment. A VM cannot establish ANE placement.

The ordinary launcher defaults to compatibility smoke. For separately authorized non-placement experiments only, the verified kit still accepts `--profile smoke`, `pilot`, `full`, or `adaptive`; their policy choices do not establish device execution. For example:

```sh
bash "$KIT/run.sh" --out "$HOME/keccak-ordinary-01" --profile smoke \
  --venv "$HOME/keccak-kit-v2.env" --trace-scope none
```

`--profile strict` and combined-template capture through the old eager launcher are disabled in this candidate. The single-entry diagnostic cannot advance the separate formal commissioning journal. An unsupported Mac or rejected security prompt is a compatibility result; do not bypass OS protections.

## Offline rehearsal and evidence limits

From the repository root, run:

```sh
python3 -B physical-mac/shortlist_preflight.py --subset expanded-10/1 --rehearse
```

In a verified relocated kit use `python3 -B "$KIT/shortlist_preflight.py" --subset expanded-10/1 --rehearse`.
This hashes each actual package's model and weights, walks the 64 ordered raw input and expected-output
batches per label and reconciles each request with the independently verified plan. Expect 640 routes,
zero predictions, `authorized=false` and `placement=UNRESOLVED`. This is not a recording or a release.
The old launcher remains separate. Never feed these labels into its eight-fixture loop.

A completed CPU or GPU computation on a measured request is sufficient to reject exclusivity even
when some other operations remain opaque. A warm-up, sample, dispatch, device preference or overlapping
interval is not. The independent evidence path in `request_evidence.py` requires a separately established
request roster, producer instance, execution row, causal link, interval and observed partition.
It cannot issue a positive placement verdict. Only synthetic tests currently provide a decoder.
Without a qualified decoder, the standard CLI does **not** infer a negative from a proposed witness,
and no claim of ANE-only execution follows. Do not construct decoder inputs from review annotations.

The Swift readiness probe now distinguishes disabled emission (exit 78) from a sent ping with no
matching observed pair. Both prevent progression if readiness cannot be established. A positive
ping is not proof of trace retention. Before target use, validate the Swift build on macOS, qualify
the decoder with real exports and matched CPU-only, mixed, and unrelated-work controls, and review
a separate ten-model native executor. The physical hold remains in force.

## Native tool qualification before commissioning

Prefer supported Apple tools. The independent [ANEForge paper](https://doi.org/10.1002/spe.70124) and
[Orion preprint](https://arxiv.org/abs/2603.06728) are sources of **hardware hypotheses**, not execution
backends for this project: keep the current Core ML path, test exact arithmetic and layout eligibility,
measure small versus fused workloads and distinguish per-dispatch overhead from computation or buffer
transfer. Their native/private interfaces are not called. Reported constraints and numerical behavior
from another chip, compiler build or model are not established facts for the current model.

The new inventory stage records chip/model, macOS build, full Xcode and selected developer directory,
actual installed instrument/template names, supported local xctrace record/export options and
powermetrics help. It creates private raw command receipts and a path-free conservative summary.
Hosted CI runs **inventory only**, copies just this summary into its compatibility artifact, and cannot
qualify hardware. The private physical commissioning session also binds this inventory to its tool
manifest. A listed template or option is advertised, not proven usable; a missing/failed probe is not
a negative measurement. Processor Trace's documented hardware/OS minima are M4 or later and
macOS 15.4 or later, Instruments 16.3 or later; exact installed behavior and permissions are decisive
([Apple documentation](https://developer.apple.com/documentation/xcode/analyzing-cpu-usage-with-processor-trace),
[WWDC25](https://developer.apple.com/videos/play/wwdc2025/308/), and
[Apple engineer discussion with contradictory user observation](https://developer.apple.com/forums/thread/791270)).
Full Xcode is required for xctrace ([toolchain documentation](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/)).

Before any physical control capture, run inventory on the actual device in a fresh private directory:

```sh
bash "$KIT/run.sh" native-tools --scope physical-candidate --out "$HOME/keccak-native-inventory-01"
```

Only after inspecting the inventory and the owner's express approval for this specific diagnostic,
use a **separate** new directory to request one short Processor Trace capture of a small,
unoptimized C CPU-only control. The control checks the exact sum of 0 through 1,999,999,
retains its source and compiled binary hashes, verifies the same output both untraced and traced,
records with a 5-second time limit and exports the trace TOC. It neither imports Core ML nor computes
Keccak or executes a target model. It refuses reported VMs, CI, root, missing prerequisites, and low
free disk. Tool/permission failure is retained, no automatic retry or privilege modification.

```sh
bash "$KIT/run.sh" native-tools --scope physical-candidate \
  --capture-cpu --out "$HOME/keccak-native-cpu-trace-01"
```

A successful command reports only `capture_retained_semantic_review_required`. Independently verify
the actual function symbol `keccak_trace_cpu_control`, process instance, instruction coverage and loss
in the raw trace; nonempty TOC or correct arithmetic alone does not qualify the instrument. Keep raw
data private. Separate recordings cannot prove exclusive placement in another run. The IOReport
memory-traffic methodology ([Shahir, §3.4](https://arxiv.org/html/2608.22110v2)) motivates synchronized
idle/negative/positive-control measurements; its undocumented counter access is not implemented here.
Do not mistake unsupported counters for zero activity. No security settings, private API or SUDO
commands are changed or invoked by this tool. No release gate is relaxed.

## Maintainer reference only: sequential control-first state machine

Select a real custom combined Instruments template on the actual Mac. Inspect installed Xcode instruments and help: Core ML, Neural Engine hardware, Metal/GPU, Time Profiler, application signposts/Points of Interest, process/request identity and available event-loss tracking. No template label alone guarantees any of those data. Save the actual template file locally. If required tracks cannot coexist or cannot be decoded, report the limitation; separate recordings have diagnostic value but cannot establish same-run placement. The kit records the installed tool help and template inventory in the private session.

```sh
export SESSION="$HOME/keccak-commission-01"
bash "$KIT/run.sh" commission init --session "$SESSION" --template "$HOME/your-combined.tracetemplate"
bash "$KIT/run.sh" commission prepare-control --session "$SESSION"
bash "$KIT/run.sh" commission capture --kind cpu --session "$SESSION"
```

Each step verifies exact kit, template, session, prerequisites and prior evidence. `init` positively queries CPU/GPU/ANE device classes and rejects a reported virtual host or unresolved linker receipt; these are eligibility checks, not physical attestations. No target runs during init, control preparation, or control capture. The candidate uses one control model cell for known host CPU and explicit Metal GPU computations plus a separate Core ML prediction candidate. The original CPU-oriented Control remains in the kit for ordinary comparisons.

**Stop at every capture.** Independently inspect its `.trace`, raw XML, table/node identity, raw filtered log stream, exact workload receipt, process and request joins, event loss, clock semantics and observed partition mapping. Keep everything local by default. `record.py` only uses a narrow filtered second log consumer, a before/after ping and workload tokens, never global logging changes. `witness_v2.py` replays the raw observer bytes and binds every selected XML export to the actual TOC. A missing event, ambiguous node, unexpected schema or unknown loss is not evidence that a device performed no computation. The full actual Apple semantic decoder is still unestablished; do not invent schema facts.

To prepare a reviewed normalized witness (one human-established object in `decoded-v2.json`):

```sh
F="$SESSION/00-ANEControl-CPU_AND_NE/CPUCombined"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$KIT:$KIT/mac:$KIT/study:$KIT/ci"
"$KECCAK_PYTHON" "$KIT/mac/review_inputs.py" "$F"  # blank CSV header
# Independently inspect actual source rows; create decoded-v2.json as described below.
"$KECCAK_PYTHON" "$KIT/mac/encode_annotations.py" "$KIT" "$F"
"$KECCAK_PYTHON" "$KIT/mac/review_inputs.py" "$F"  # blank review bound to exact bytes
# Complete review.json only with independently verified facts, otherwise leave false.
bash "$KIT/run.sh" commission review --kind cpu --session "$SESSION"
bash "$KIT/run.sh" commission capture --kind gpu --session "$SESSION"
```

Only following independent acceptance and operator authorization for the next control, repeat the review on `GPUCombined`, then run `commission review --kind gpu`. Capture `--kind ane`, independently review the `Combined` folder for genuine ANE-positive computation, and run `commission review --kind ane`. Only once all three reviews are accepted:

```sh
bash "$KIT/run.sh" commission seal-controls --session "$SESSION"
# STOP: target preparation and capture are deliberately disabled in this revision.
bash "$KIT/run.sh" commission status --session "$SESSION"
```

The journal is append-only with exclusive stage starts/completions, a hash chain, exact manifests and a single-writer lock. Each successful stage can be resumed in a later invocation. An interrupted or failed stage is never automatically repeated; preserve its original local evidence and start a fresh session if necessary. Reviewed control-tree content is sealed. This diagnostic-only revision refuses staged V32 preparation/capture and standalone NE-policy benchmarks, even with a complete structural journal. A separately reviewed new revision is required to enable target execution. Source and model binding, template, actual trace and review hashes are verified again. A structural acceptance is not a trusted signature or automated certification of an ANE-only result. The public result remains NOT DEMONSTRATED until independent semantic attribution supports an actual verdict. W8 is not automatically run in this first sequence; reconsider it from the V32 evidence. `commission status` is read-only. No diagnostic is uploaded by any of these commands.

### Normalized witness contract

The reviewer, not the software, establishes actual semantics from the exact raw Apple data. Read `mac/witness_v2.py` for the enforceable schema and the synthetic fixture in `physical-mac/tests/test_commissioning_v2.py` in the source checkout. A witness has protocol `strict-witness/2.1`, capture nonce, verified process instance, binding/index/raw trace hashes, exact compiled/model/operation IDs, mode, complete inventory and explicit loss evidence. `marks[]` identifies both app signpost endpoints with exact interval IDs, mode/subsystem/category, iteration and source rows. `mapping[]` identifies genuine observed partition membership of zero-based nonconstant operations, including fused or omitted work, with device and unique mapping row. `executions[]` identifies each completed computation, request linkage, process and capture, signpost ID, segment/device, start/end and separate execution and causal-join rows. Locators are `table-N.xml#K` with 1-based canonical row numbers from exact hashed instance exports. A plan's preferred device, matching times, a stack sample or a model-labelled hardware interval alone is not a causal mapping. Never fabricate missing endpoints, loss data or partition membership to satisfy a validator. Ambiguous submissions require a revised tested protocol or an inconclusive result.

`calibrate.py` can check the clock constraints for independently decoded markers without claiming placement. The host samples bracket wall/monotonic values and process CPU readings; wall offset screening is not clock accuracy certification. The independent stream is a second consumer of the signpost producer, not an independent hardware counter. Collect real loss/process/request evidence in the combined trace, and document conflicts between GUI, raw exports, stream, and application receipt. Supplemental Instruments runs with separate templates can diagnose a missing field but must not be combined into a same-run proof by coincidence.

## Standalone native CPU, Metal GPU and Core ML comparison

Use a separate, local directory and the same exact synthetic corpus across backends. These comparators are not linked to the placement probe. Their sources, compilation flags, actual executables, disassembly and output digests can be bound with a standalone build. The optional Arm SHA-3 instruction path is built only when both the operating system's exposed CPU feature and clang's actual native target macro independently indicate FEAT_SHA3. `arm-feature.json` records both return codes, states, reasons and raw-log digests; a missing/failed probe is unknown, not false. A hosted VM's exposed feature is not a physical chip identification. Static disassembly must show the four expected mnemonics (EOR3, RAX1, XAR, BCAX) in the pair kernel. The simulation tests are not ARM execution. The separate built-native validator exercises each actual compiler-emitted CPU comparator binary against independently regenerated canonical inputs, including odd-size tail handling and an intentionally corrupted expected result. The ARM benchmark requires this receipt, exact binary/corpus binding and a fresh positive feature gate.

```sh
export PYTHONDONTWRITEBYTECODE=1
export COMP="$HOME/keccak-comparators-01"
export RAW="$HOME/keccak-raw-01"
bash "$KIT/comparators/build_mac.sh" "$COMP"
"$KECCAK_PYTHON" "$KIT/comparators/corpus.py" "$RAW" --batches 1 3 8 32 64 128
"$KECCAK_PYTHON" "$KIT/comparators/check_built_native.py" --build "$COMP" --corpus "$RAW" \
  --out "$HOME/keccak-built-native-01.json" --scope physical-candidate
"$KECCAK_PYTHON" "$KIT/comparators/diagnostic_controls.py" --build "$COMP" \
  --out "$HOME/keccak-experimental-controls-01.json" --scope physical-candidate
"$KECCAK_PYTHON" "$KIT/comparators/measure.py" --build "$COMP" --corpus "$RAW" \
  --backend pair --batch 32 --calls 4096 --out "$HOME/keccak-pair-01"
```

Use `--backend scalar`, `pair`, `arm` (if built and validated; pass `--native-check "$HOME/keccak-built-native-01.json"`), `metal`, or `coreml`. For Core ML add `--model` pointing to the matching compiled cell's `model.mlmodelc`, `--layout W|V`, `--policy cpu|gpu|ne`. ANE-policy performance comparison is disabled in this diagnostic-only revision. A structural review alone cannot authorize it; policy is not proof of exclusivity. The drivers validate outputs, record the exact timed boundary, and distinguish pack/provider/predict/decode or copy-in/submit-and-wait/copy-out durations. `--mode clean` is the primary latency run; `--mode time` makes a separate `/usr/bin/time -l` process-level diagnostic and `--mode sample` samples only the newly launched, still-owned child process for a bounded duration. Retain the private sample and report unavailable/incomplete on short workloads, access refusal or tool errors. Never mix diagnostic timing with clean timing. No tool automatically elevates privileges or attaches to other processes. If separately authorized and supported, the operator may inspect `powermetrics --help` and collect independent sustained power windows with appropriate idle baselines; otherwise energy is unavailable, rather than zero. No forced saturation workload.

Use randomized paired blocks across independent sessions, predeclare boundaries and thermal/AC conditions, keep failed runs, and compare the same raw corpus, batch and scope. Use the `comparators/paired.py` helper on a completed `windows.csv` with at least 12 independently paired complete blocks (prefer 20). It produces block-resampled uncertainty; it does not turn repeated calls into independent replicates or infer energy from hardware intervals.

## Experimental controls and cross-build reproducibility (separate from target)

- **Metal availability control:** a separate executable uses `MTLCreateSystemDefaultDevice`, a tiny eight-word integer kernel, command completion and CPU-known exact output. It does not execute Keccak or infer physical GPU/ANE placement. Reports explicitly distinguish no device, unavailable resource/pipeline, command failure, mismatched output and an exact API result, including whether device timing fields were populated. Timeout or absent compiler is unqualified, not a pass. These experimental results never relax the release hold.
- **Marker control:** a standalone C executable uses public `os_signpost_interval_begin/end` with eight static synthetic sequence IDs and a known integer sum. It records enabled-before/after but does NOT prove marker delivery, collection, time-domain alignment or trace coverage. It can later be the positive control for a separately authorized Points of Interest/signpost trace on a physical Mac. The hosted task does not capture traces. This is separate from the named-function Processor Trace CPU calibration above. If the virtual-machine flag is unavailable, physical readiness remains unresolved rather than interpreting missing evidence as a negative. The expanded inventory reports allowlisted OS-exposed CPU counts, memory and VM flag, never underlying physical hardware attestation.
- **Build comparison:** `package-evidence.json`, bound by `BUILD.json`, includes exact per-file inventories, sizes and SHA-256, raw package digests, conversion tool versions, raw case/structure/test file digests, decoded straight-line MIL projection including ordered operation roles, shape, dtype, constant tensor content and output dependencies. It distinguishes newly regenerated (`ANEControl`, `C32`, `R32`) from copied historical packages. The parser projection normalizes graph names and constant content rather than comparing serialization names. It is not complete protobuf semantics, general equivalence proof, or placement evidence. Use `python package_evidence.py LEFT.json RIGHT.json` on exact receipt files. A matching projection and oracle corpus with differing raw packages justify a focused metadata/weight diff, not declaring bitwise reproducibility. Preserve raw hashes and bind every physical trial to its actual binary/package/compiler. CI exports only synthetic public-source comparator binaries, static disassembly and bounded diagnostics; never physical raw data.

### Optional next discriminating experiment (not a default fallback)

The hosted OS flag reported SHA-3 support on both OS versions; only clang's native macro was absent on the macOS 26 run. The separate `explicit_target_probe.py` samples the normal native target and two fixed narrowly requested SHA-3 target modifiers (`-mcpu=native+sha3` and `-march=armv8-a+sha3`), plus the optional upstream clang `--print-enabled-extensions` query. Apple clang may reject these options; record the actual status. See LLVM’s [AArch64 extension definitions](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Target/AArch64/AArch64Features.td#L2385) and [Clang command guide](https://clang.llvm.org/docs/CommandGuide/clang.html#target-selection-options); these are upstream documentation, not proof for the installed Apple toolchain. Only a positive kernel observation, a well-formed negative native macro observation, a positive explicit macro, verified prior CPU comparator and `--execute` permit one bounded synthetic CPU experiment with the actual explicit-target binary; disassembly and repeated capability checks precede execution, and exact independent corpus plus corrupt-reference rejection must pass. If any gate is unknown or execution traps, stop, retain the result, never substitute a normal benchmark backend or relax the ANE hold. This is a separate hypothesis test, not a way to force an accelerator or infer host silicon.

For synthetic CI packages, `manifest_probe.py` preserves exact regenerated `Manifest.json` bytes only when their two-entry Core ML schema is recognized, item content matches the explicit public-source allowlist and root UUID binding is valid. It records both raw and UUID-normalized content digests; unfamiliar schemas remain unknown and raw contents stay local. The original packages are never altered. This addresses the observed manifest-only differences while distinguishing UUIDs/formatting from other fields. It is not a claim that different arbitrary manifests are semantically identical.

## Private evidence and public reporting

The staged control/target folders, normalized reviews, raw trace exports, logs, compiled cache, templates, executable, dSYM and private build materials are local-only. There is deliberately **no automatic archive of a commissioning session**. Do not copy any of those raw or derived records to someone else's account or a public fork. For ordinary non-staged receipts the legacy bounded ZIP verifier still accepts the original v1 labels only (the new control is private). Technical inventory and optional manufacturing metadata are handled by the old allowlisted schema; no serial, account, hostname or unrelated process details are needed. A public release should contain the selected source SHA, agreed technical evidence, result/negative limitations and checksums, after explicit contributor approval. The previous pilot's public report is based solely on its deliberately unencrypted files; original private evidence remains under contributor control.

### Independent machine-word audit and fixed-target CPU research

Alexey proposed checking the emitted machine code, rather than treating compiler flags as proof. The independent `comparators/sha3_macho_audit.py` scanner binds an exact SHA-256 to a thin ARM64 Mach-O and independently decodes EOR3, BCAX, RAX1 and XAR from instruction-marked sections; primary-text site addresses and mnemonics must match Apple otool when supplied. The scan is static, may include embedded data, and excludes dynamic dependencies and generated code. It establishes neither instruction retirement nor ANE placement.

The optional `comparators/fixed_target_probe.py` study separates compiler targeting from intrinsic selection on the same host/compiler: A = generic/no SHA3 + portable source; B = generic/SHA3 + identical portable source; C = generic/SHA3 + explicit intrinsic source. A vs B isolates the requested compiler feature; B vs C isolates source strategy. Unqualified target macros or unsupported compiler options remain explicit missing arms, not substituted baselines. This edition compiles and inspects only; it does not execute or time any experimental arm, change the normal native comparator, or relax physical target admission. Run on a non-root ARM64 Mac after building the normal comparator directory, with a new canonical output path:

```bash
python3 comparators/fixed_target_probe.py --build /absolute/path/to/comparators --out /absolute/path/to/new-static-study --scope physical-candidate
```

The standard hosted workflow separately preserves exact synthetic binaries and original static disassembly for these arms (when qualified), including the explicit-target binary that previously had only a digest and opcode summary. These are public-source synthetic artifacts; no physical user traces are exported automatically. The next controlled comparison can use the identical held-out raw-state corpus only once runtime eligibility is positively qualified. See the [Arm A64 cryptographic instruction reference](https://support.arm.com/documentation/100076/0100/A64-Instruction-Set-Reference/A64-Cryptographic-Algorithms/A64-Cryptographic-instructions) and [LLVM encoding definitions](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Target/AArch64/AArch64InstrFormats.td).

### CPU comparisons on the physical candidate (local opt-in only)

Two questions require different baselines. **Does enabling the SHA-3 compiler
feature help?** Compare the same ordinary pair implementation at
`-mcpu=generic+nosha3` (A) and `-mcpu=generic+sha3` (B). B must contain SHA-3
instructions in the kernel; A must contain none in the scanned code. Compare B
with the same enabled target and explicit intrinsics (C) to assess the source
strategy separately. This measures a compiler-target change, including any
scheduling and register-allocation changes, not a pure per-instruction cost.
No static scan establishes dynamic instruction retirement.

**What CPU result must the accelerator beat?** Screen A/B/C, the host-targeted
ordinary scalar and pair modes, and the host-targeted intrinsics pair if its
own native feature checks pass. Use the fastest correct *tested* CPU mode,
not CPU-only Core ML, as the practical baseline. Report its held-out result
even if another mode wins on confirmation. These are whole synchronous
permutation calls on raw states. A future comparison needs the same input and
output boundary, including required layout conversion on the other side.
Neither a physical target nor a hardware placement claim is enabled here.

From a new trusted checkout or rebuilt, verified kit with Python 3.12 and
Xcode on a non-root native arm64 Mac, review the plan first. The second command
is for a separately approved quiet, AC-powered CPU session only. It never
starts automatically, and is not part of the volunteer instructions.

```bash
python3 -B comparators/cpu_baselines.py
# Only with operator approval, using a fresh absolute private path:
python3 -B comparators/cpu_baselines.py --execute-cpu --out "$HOME/cpu-b32-01"
```

The runner compiles fresh local C binaries, not the binaries from GitHub
artifacts or a previous static study. It checks the OS feature, target macros,
raw code and disassembly, records binary and primary text digests, requires
the canonical six-size correctness checks and corrupt-output rejections,
and stops on an unresolved required arm. No CI, elevated execution, download,
upload, accelerator call or fallback. The physical label is an operator
condition, not something inferred from the CPU feature bit.

* B32 means 32 raw 200-byte states per call. Each fresh driver process warms
  up 64 times and records 256 serial calls, checking output outside the timed
  interval. Every block includes every eligible mode. Randomized rotations
  balance order within each stage and confirmation shard; seed 20261231.
* Screen on the 256 synthetic B32 states with two balanced cycles. Freeze
  the minimum median of block medians (nanoseconds per batch; ties by label)
  and its binary digest in `selection.json`. Then confirm all modes on the
  disjoint 2,048-state panel, eight shards of eight batches. There are five
  or six eligible modes, hence 10 or 12 screening blocks and 40 or 48
  confirmation blocks. Different calls on the same inputs are not independent
  samples. These are descriptive estimates within one session, not a confidence
  interval or a universal ranking.
* `receipt.json` reports the frozen mode's confirmation time and rank, and
  paired median time ratios A/B and B/C. A ratio above 1 favors the denominator.
  Read the private power records before interpreting the numbers. Missing
  power or thermal data are not certification. Repeat independently before
  drawing a hardware conclusion. Reject interrupted folders. A complete
  session includes raw CSVs, block schedules, rechecked summaries and an
  unsigned SHA-256 inventory. Keep local compiler paths and logs private.

### Frozen ten-model shortlist: offline preflight

The physical kit currently has **no ten-model execution route**. Its probe's
historical eight-fixture loop is not a valid runner for the 64 distinct B32
shortlist calls. The separate version-1 adapter reads the exact frozen public
shortlist package inventory and canonical raw oracle corpus, checks all 64
ordered input/output hashes without modulo reuse, and records the signed W
tensor boundary. It launches nothing and can run on Linux:

```sh
python -B physical-mac/shortlist_preflight.py --subset expanded-10/1 > shortlist-plan.json
python -B physical-mac/shortlist_preflight.py --subset expanded-10/1 --check shortlist-plan.json
```

The optional `core-7/1` is a distinct subset, not a substitute for
`expanded-10/1`. Every plan explicitly leaves authorization false and placement
unresolved. Neither this tool nor a matching offline plan
provides a commissioning receipt, V32 release, native execution or placement
evidence. The historical launcher remains unchanged.

The sealed kit contains a separate exact manifest-bound shortlist payload; in a relocated kit run `python -B shortlist_preflight.py --subset expanded-10/1`. Its output must match the checkout plan byte-for-byte. The existing kit inventory is checked first.

### Hosted CPU timing recheck

The manual `native-shortlist` job still validates all ten models first. Its new,
separate timing check reuses the same compiled models, driver and first corpus
shard in that job. It tests Y-H, Y-W and H25 in all six orders twice (two shuffled
cycles; seed 20261231). The three were selected after the earlier results, so
this is a targeted follow-up, not a population-wide ranking. Each model
appears in each position four times; each pair runs in each relative order
six times. A block comprises three consecutive, not simultaneous, launches.

Each launch gives 32 measured B32 calls after the driver's 72 pre-timing
calls. Each group of eight sees the same inputs. That makes 1,152 timed calls,
but only 256 distinct states, 12 blocks and one host session per workflow.
The summary keeps four eight-call medians per launch, paired time ratios by
relative order, and position-specific medians. A ratio above one means the
numerator took longer. A sign reversal is a sensitivity flag, not a statistical
test of causation. The prediction clock covers the Core ML call. Service
time also includes encoding, provider creation and output reading/decoding;
verification, initial load and process startup are excluded and not silently
folded into inference. The phase medians are not added to each other.

Check the raw windows under `shortlist-bootstrap/hosted-recheck`. The stage
fails on an incomplete or inconsistent record rather than filling gaps or
substituting prior timing. An earlier correctness receipt remains distinct.
Use a trusted checkout of the exact source revision and unpack the artifact
into a new directory. The offline check reads files only, not executable code
from the artifact:

```bash
python3 -B ci/hosted_recheck.py --replay "$ART/shortlist-evidence" "$ART/shortlist-bootstrap/hosted-recheck"
```

This does not run the local CPU target experiment, authorize a physical
trial or demonstrate ANE placement.

### One-off hosted inventory

The normal pass deliberately selects table names before export. A name outside
that list says nothing about a table's contents. An explicitly reserved,
first-attempt manual hosted run may inventory **all** directory entries on the
same CPU control trace after both decisions. The reservation is a single
workflow run number in `physical-mac/hosted-survey-once.txt`; absent by default.
The guard excludes physical computers, forks, other branches and later attempts.
This is not a request for a second recording or elevated access.

Read `table-survey-details.json` in the compatibility artifact. Verify
`bound == total` before saying the inventory is complete. Ordinals and schema
group numbers are local to this directory. The survey reuses original and native
exports with digest and selector checks. Only previously unrequested entries or
ones not admitted for time or disk use the extra export allowance (360 s,
40 s per process, 1 GiB free-space floor). No retries of failed exports.
Unbound, timed-out, changed, unreadable and oversized results are not zeros.
A fixed vocabulary labels recognized column types after export. Unrecognized
ones still have positions and counts. PID and token counts are literal sightings,
not resolved references, workload attribution or proof of coverage. No XML,
raw names, identifiers, paths, stack contents or private labels are uploaded.

The traced W8 CPU-only control waits two seconds before loading Core ML, outside
the timed calls. This tests the missing-prefix hypothesis from run 61. No calls
are discarded. A complete later run would not establish causation on its own.

### Post-verdict diagnostic: can one clock translation fit the markers?

The hosted diagnostic does not change either decision. When the original marker inputs
can be rechecked, it rereads the private tables after the handoff and checks the same
32 calls. It does not record again. The producer took host readings immediately around
the begin and end markers. For host brackets [a, s] and [e, b], and a trace pair x, y,
an equal-unit constant offset would have to belong to both [a−x, s−x] and [e−y, b−y].

`hosted-bracket-check.json` reports the intersection width across all 64 endpoints
and separately across the first and last 16 calls and the begin and end groups.
A zero width can be a single feasible value; check `feasible`. A positive mismatch
is the amount by which the largest lower bound exceeds the smallest upper bound.
The first-half range may intersect the second-half range without every first-half
choice surviving. The smallest symmetric integer expansion is half the mismatch,
rounded up. The exclusion count asks how many individual calls, if omitted one
at a time, would remove a contradiction. No omission or expansion is applied.

`FEASIBLE` is consistency only, not a proof of clock units, calibration, marker
ownership, Core ML activity, event completeness or device placement. `INFEASIBLE`
rejects the joint assumptions, not a specific component. `UNAVAILABLE` gives a stage
only. A missing file means no usable result. No offsets, paths, identifiers or raw
times are exported by this diagnostic.

### Bounded diagnostic: export a populated control and the empty table by position

Research-branch hosted captures #66 and #67 only, after both handoffs. The normal
export selects a schema name and, where needed, an instance within that schema.
The alternate export addresses the same table's absolute position in the one-run
directory. This is a separate retrieval from the **same saved recording**, not
a second prediction or a second recording. Total extra requests: at most two,
each capped at 30 s. No raw material or selectors leave the disposable VM.

First require a populated, typed application-marker control. Both exports must
bind to its own directory entry and agree on the parsed node, apart from the
independently checked XPath. Byte equality is a separate observation. Only then
try the position of the sole originally empty Core ML table, with the same
schema declaration. The optional report is `selector-pair-details.json`.

* `BOTH_EMPTY`: neither retrieval yielded Core ML rows. This tests those two
  selectors on this saved recording, not which observations Instruments made.
* `POSITIONAL_HAS_ROWS`: a second retrieval returned rows, not necessarily
  predictions. Order, timing and exporter repeatability remain confounders.
* `UNAVAILABLE` or no report: no comparison. Look for failure of the control,
  unsupported query form, disk or tool limits, changed files, or failed binding.
  Never count an unavailable comparison as two zeros.

Neither result can change a recording failure, establish device placement or
authorize a physical run. The two exports are not independent samples.

See [ANE interval candidates](../docs/ane-interval-detection.md) for the distinction
between a retained hardware table, recognized records and attribution to a model.
