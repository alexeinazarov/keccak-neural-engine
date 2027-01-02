# Calibrating the recorder on the target Mac

**Use one repeatable procedure, not one universal trace file.** A template describes what to ask Instruments to record. It does not certify what a particular Mac captured, what the exporter retained or which device executed a model. A script can gather and check evidence; a reviewer must decide what that evidence supports.

**Scope: supervised controls only.** This research branch is not a release. No volunteer run, target-model run or public upload is authorized by this document. The [operator guide](m5-volunteer.md) is the short handoff for a future approved session. The rest of this page is for the researcher.

## 1. Freeze the question and the setup

Write down the question before collecting data. “Did the 32 calls return exact outputs?”, “Can I identify their threads?” and “Did every computational operation run on the ANE?” require different evidence. Do not change the acceptance rule after seeing an inconvenient result.

Keep a private record of the source revision, build and model digests, operating-system build, hardware class, Xcode and Instruments versions, template digest, capture scope, power and thermal conditions and input order. Give each run a distinct identity. Do not publish machine identifiers, user paths or unrelated process data. Preserve failures and label a retry as a new attempt.

Use a quiet, powered Mac with the owner's consent. Do not suspend system services or force placement by loading the CPU or GPU. Keep a plain baseline separate from traced measurements. A control on another machine is a comparison, never a calibration of this one.

## 2. Run the same control protocol on macOS 15 and 26

Use the **same commit** for a matched pair. For the hosted test use the [manual workflow](../.github/workflows/physical-mac-kit.yml) with trace calibration enabled, once per OS. Record both run and attempt IDs. If no host was assigned, classify it as infrastructure, not an experiment. A retry of that case must rebuild all jobs so their artifacts have the same attempt number.

| Check | What to verify | What it cannot establish |
| --- | --- | --- |
| Portable checks | Same source, direct and aliased temporary directories; corruption cases rejected | Apple runtime behavior |
| Native fixture | App and helper type checks, Metal build, synthetic replay and failure cases | Live delivery of physical events |
| Plain hosted panel | 10 CPU-only models × 64 distinct batches. Recompute ordered input/output digests from the frozen vectors | Speed or placement on an ANE |
| Packaged control | Eight exact CPU predictions after relocation | A live recording inside the app |
| Hosted trace | 32 W8 CPU-only predictions; compare 64 endpoints per projection and a separate observer body of 68 including four sentinels | Operation-by-operation device placement |
| Static audit | Inspect the binary tied to this run's digest | Which path executed on physical hardware |

The recorder step can finish successfully while carrying a failure code to later jobs. Read **Hosted VM compatibility** and **Strict recording (hosted CPU)** separately. A verified structured vote at exit 2 permits compatibility only; the strict result remains red. A missing vote never means success. Preserve the logs, original artifact digests and both decisions.

## 3. Discover tables before choosing them

On the first authorized control recording for a setup, inventory every safe table in the saved trace **once**, not once per candidate. This is post-processing of that recording, not another model run. Keep primary checks within their normal budgets and give discovery its own time and disk limits.

- Enumerate the table directory before exporting. Identify the run, schema, same-schema occurrence and absolute one-based position. Match the returned selector and schema to that directory. A positional response is not a name mismatch if it identifies the same unique instance.
- Reuse already exported data. Request missing entries sequentially. Record success, verified empty, unsupported selector, declined or unrequested, deadline, space limit, tool error, missing file and failed binding separately. Never turn an omission into a zero.
- For each usable table inspect the actual column roles, types, row counts, references, timing fields and identity evidence. Treat unknown layouts as unclassified, not useless. A recognized name is a clue, not proof.
- Compare three numbers: listed, inspected and usable for the question. State which exports were reused, how much processing time and storage were required, and which questions remain unobservable. A complete directory survey is not proof of complete event coverage.

The hosted diagnostic records bounded counts in `table-survey-details.json`; raw XML stays on the runner. Its one-run reservation does not carry over to another configuration. The native RECORD app's **Once per setup** option is separate. Its private index refers back to ordinary exports, and temporary additional exports are removed after inspection. Keep the original trace: a compact inventory is not a substitute for raw rows. A local attempt marker prevents automatic repetition, not a certificate of success. Recheck the machine explicitly after a home-directory migration.

## 4. Require a supervised physical control before interpreting a target

A reviewed source checkout can build the app. A separately reviewed compiled app can run without Git. Neither carries a guarantee of trace compatibility. CHECK and the package test do not record. RECORD requires a compatible, approved template, full local tools and consent. Stop if the offered mode differs. Do not improvise a replacement template on the volunteer's machine.

Compare plain and recorded control outputs. In the paired control expect 32 predictions, two CPU and two GPU control intervals: **72 workload endpoints plus four observer sentinels**. The pre- and post-ping may come from different helper processes. Each individual pair must be consistent. A CPU loop or Metal control proves visibility of that control only. To validate detection of fallback inside Core ML, test a separately approved known mixed-device case with independently established placement. Policy settings or a model name alone are not positive controls. If that case is unavailable, state that fallback sensitivity is uncalibrated.

Before any placement claim, a reviewer must:

1. Reconcile capture IDs, call indices, marker order, process identity, start and end threads, and raw timestamps. Resolve valid references within each export. Reject ambiguous identities, stale files, contradictory rows and cross-run substitutions. Do not pool repeated views as independent events.
2. Establish clock units, origin and uncertainty. For each pause, separate packing, prediction and readback. Match state intervals to the same process, thread and time window. A sample is not a duration. Without scheduler evidence, a gap is not proof of preemption or blocking.
3. Check observer framing and loss reporting. A completion count says how many records were reported, not how many were lost. A missing prefix in one reader while another has every event is a disagreement to investigate, not permission to drop early calls.
4. Distinguish ANE involvement from exclusivity, and active intervals from saturation. Report only identified operations. CPU/GPU computational fallback disqualifies an ANE-only claim. Missing operation coverage, an opaque fused region or unknown loss leaves exclusivity unresolved.

**Stop and review.** Archive the control evidence privately. Submit only the agreed minimal receipt; use a separately authorized encrypted transfer for private traces. Do not put originals in Git. For reproducible publication, make a distinct redacted extract, document the selection and checksums, and verify that the reported statistics can be regenerated from it.

## 5. Recalibrate when the setup changes

Repeat discovery and controls when the Mac, OS build, Xcode/Instruments, template, recorder, decoder or relevant layout changes. A different target also needs its own correctness and coverage checks. Never transplant table ordinals from another run. A failed or partial inventory requires a deliberate review before another attempt. Reuse an existing trace for analysis first.

**Example, not a platform guarantee.** On [run 61](https://github.com/alexeinazarov/keccak-neural-engine/actions/runs/53289190069), both typed views retained calls 17–31 only. [Run 63](https://github.com/alexeinazarov/keccak-neural-engine/actions/runs/53291753906) included a two-second pre-load delay and recovered 32 pairs in each view. These were different revisions and hosts were not controlled; the delay is not proven causal. The survey accounted for 96 entries: 57 ordinary, one native and 38 additional exports. Twelve additional tables contained rows. Eight had thread-state columns, with 10,140 rows across them, not necessarily unique events. The structured check passed; the empty Core ML table, observer framing and missing independent native process binding still limited the result.
