# Detecting an ANE interval table without claiming ownership

The Python collector already selects names containing `ane-`. The previous summary
could nevertheless report the ANE family absent when the only matching name was
`ane-hw-intervals-internal`. The classifier now reports that name separately. Do
not drop the suffix from arbitrary schemas or infer meaning from a table number.

## Reading the result

- A directory entry alone gives a candidate, not an interval. In the Python
  family inventory, `candidate_only` is never `present_rows`. The existing
  `observed_rows` is the canonical count. `candidate_export_rows` is a separate
  count of raw row elements, or null if incomplete. Do not add these counts.
- After the original decisions, Python can inspect a retained, digest-bound
  export. Read `private-ane-candidate.json` in the capture directory, or the
  optional `ane-candidate-details.json` on a verified hosted capture. Absence of
  a report is not evidence that the hardware was idle.
- `INTERVALS_PRESENT_OWNER_UNKNOWN` requires one table, a matching selector
  and declaration, valid typed references within the export, positive durations
  and recognized channel and state values. `generic_prediction_rows` counts
  only the specific typed label from the two examples below. Other labels are
  **not** predictions by default. `RECOGNIZED_EMPTY` means that the declared
  table has zero rows. `UNRECOGNIZED_LAYOUT`, `MULTIPLE_CANDIDATES`,
  `NOT_EXPORTED`, `NOT_LISTED` and `UNAVAILABLE` are distinct. Payloads over
  8 MiB or 32,768 rows are not decoded by this bounded diagnostic.
- On the standalone Mac, enable verbose diagnostics. In the private
  `private-verbose-trace.json`, `ane_interval_candidate` checks declaration
  and slot shape only. It reports recognized rows, empty, unrecognized or
  unavailable per-table counts. It does not interpret typed values or decide
  that an interval is a prediction. Repeated tables may describe the same work.
- No new capture, permission, third-party library or additional export is
  required. These observations cannot satisfy the strict mapping, joining,
  execution, loss or control requirements. Re-evaluating an old family summary
  that used to say absent may lead to a stale-summary refusal. Preserve the
  original and its software version. Never rewrite a historical index.

## Why this rule

[Microsoft's importer](https://github.com/microsoft/Microsoft-Performance-Tools-Apple/blob/312a5106069bc5a49a60b3a35f5bd32e66268a61/InstrumentsProcessor/Parsing/TraceBundle/TraceBundleEventFactory.cs#L37)
recognizes the spelling. The application's own [earlier directory](https://github.com/alexeinazarov/keccak-neural-engine/blob/c762467aaf9678b7ed9e036c9e14319fc0cddb3e/results/runs/51848090773-1/results/instruments-summary.json#L108-L113)
listed it. Neither source defines a universal contract.

Two public examples from [butteraugli-ane, 512](https://github.com/yunho-c/butteraugli-ane/blob/f65c5e15e8d3888b11590bc9b8f37dd953fb71ab/results/final-62326e4/metric-512-ane.xml)
and [1080](https://github.com/yunho-c/butteraugli-ane/blob/f65c5e15e8d3888b11590bc9b8f37dd953fb71ab/results/final-62326e4/metric-1080-ane.xml)
have seven columns: start, duration, channel, depth, label, state and color.
Resolving the typed XML gives 84 and 168 generic prediction labels respectively,
each accompanied by a compile and a cached load. No process or request field
appears in that declaration. Do not transfer a model name from a load to later
intervals. A label shown in the UI is not a join key.

The public files are individual exports without the original trace directory.
Replay used a synthetic directory to exercise selector handling, so these checks
verify the parser only. They are not measurements of the target workload.
A controlled positive identification needs a run-specific join, independently
validated clocks, evidence of coverage and a check for competing work.
