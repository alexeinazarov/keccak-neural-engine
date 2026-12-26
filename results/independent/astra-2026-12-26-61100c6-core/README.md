# Can all 24 Keccak rounds run exclusively on Apple's Neural Engine?

**Astra · independent AI-assisted review · 26 December 2026 UTC.** [Frozen public revision](https://github.com/alexeinazarov/keccak-neural-engine/tree/61100c69e71ebc8183a352b94091de1c9d78f8b6) `61100c69e71ebc8183a352b94091de1c9d78f8b6`. Direct Git access verified, detached and clean before and after. No repository changes, external jobs, purchases, other models or owner hardware. The separate baseline archive is the public README receipt for the unmodified study.

**Strict verdict — NOT DEMONSTRATED.** No physical Apple device was available. The [corrected Mac publication](https://github.com/alexeinazarov/keccak-neural-engine/tree/79ad87c6bd41e3e734e39d20f34ec03892577d5f/results/runs/51875876369-1) is a virtual Mac exposing CPU and GPU. [Apple's CPU plus Neural Engine setting](https://developer.apple.com/documentation/coreml/mlcomputeunits/cpuandneuralengine) still permits CPU arithmetic. The virtual machine results leave the physical hypothesis open.

| Question | Measured or directly checked | Model or unresolved condition |
|---|---|---|
| Can the frozen result be reproduced? | One Linux run, four API and 15 evidence tests, 12 configurations × three exact paths, 372 ordinary samples, 2,880/2,880 checked session calls, 342/384 completed batches with 42 queue rejections | Finite checks, no hardware-placement implication |
| Did the amendments accelerate the permutation? | No production change. Eight counterbalanced process pairs per common group. Every speed interval includes unity. The old validator missed the injected wrong changed-row bit 8/8 times, corrected caught it 8/8. | ±5% equivalence remains unresolved |
| Can the core itself change? | Two new 24-round signed convolution designs, W and V. Five shape-specific packages passed eager, strict reloaded export and offline serialized MIL. W8 and V8 also passed all 1,600 eager basis states. | Device compiler, native correctness, partitions, energy and performance pending |
| Do fewer operators help here? | C8 has 936 operations, W8 and V8 each 480. Both new designs were slower on this Linux guest. | Logical reference bytes fall 25.94% and 19.88% relative to C8. Physical traffic is unknown. |

## Computational change

Theta now computes each eleven-bit parity using a fixed signed two-tap convolution and an exact absolute-value fold. Pi selection and the difference between Chi neighbors are encoded in two fixed filters. A ReLU and sign product apply Chi. W implements cyclic Rho via two eight-tap selectors, without gather, groups, transpose or reshape in MIL. V instead carries the batch on the last axis and applies a grouped one-hot Rho. V avoids dilation. Neither silently defers round work to the host. A third, direct 64-tap design was dropped at the early structural screen.

### Same-guest experimental timings

Median of four independent process medians, milliseconds per pre-encoded full batch. Four checked warmups and eight timed varying trials per cell per process. All 576 calls including warmups were checked. One extra CPU profile per cell was separate. No Core ML runtime was involved.

| Batch | P | R | C | W | V |
|---:|---:|---:|---:|---:|---:|
| 1 | 1.318 | 1.618 | 5.098 | 17.376 | — |
| 8 | — | 2.874 | 22.136 | 175.415 | 46.271 |
| 32 | — | 7.626 | 77.084 | 2172.314 | 429.095 |

At batch 8, W/C elapsed ratio was 7.49 [6.33, 8.87] and V/C was 1.97 [1.70, 2.28]. These are exponentiated means and t intervals of paired log session-median ratios. The unpaired table columns need not divide to those ratios. Four pairs support only exploratory intervals. Slow regular and dilated convolution kernels together accounted for 96.0% of W8's recorded operator self-time. The regular slow kernel accounted for 83.0% of V8's. W8 asks for 7.55× C8's dense MACs. These facts explain the CPU risk of replacing indexing with sparse filters on dense kernels. They do not measure accelerator bandwidth or utilization. See `analysis/core-effects.csv`, `core-profile-aggregate.csv`, `layout.csv` and `structural.csv` within this bundle.

## Decision

**Keep the production permutation frozen. Narrow the next step to a physical attribution test.** There is no demonstrated case for deploying W or V. The structural reduction makes two specific experiments worth doing.

1. Qualify an exact conv control and independently visible CPU and Metal controls. If the public trace cannot cover and attribute compute regions, preserve that negative result and withhold the strict verdict.
2. Probe W8 first for ordinary channel layout without grouped Rho. Probe V32 for the alternative without dilation and with a 64-byte-wide batch axis. Reject observed computational CPU/GPU work. Missing operation-to-execution evidence leaves the result open. Any exact, fully attributed ANE-only execution would meet the scientific objective regardless of its speed.
3. Defer dispatcher, contention and energy-benefit studies. The opt-in fallback script requires an independently reviewed strict result. No such result exists in this bundle.

The first experimental W1 build accidentally bound four example rows because of the fixture helper. The verifier rejected it. Only W1 was rebuilt with an exact shape guard. The original build receipt and failure are retained. The baseline was unaffected. An outer baseline bookkeeping stop and experimental analysis retries are documented in the run records. No timing campaign was repeated to improve results.

## Evidence map

- `AUDIT.md` gives the six immutable publication bindings, Mac trace audit, dispatcher regression, corrected validation and same-guest comparisons.
- `METHOD.md` gives the bounded search, proofs, test matrix, structural costs and falsification criteria. `SOURCES.md` distinguishes primary specifications, papers, reverse engineering and hypotheses.
- `artifacts/<label>/` includes the exact .mlpackage, operation list, build and test receipts and per-call hashes for permutation models. `analysis/final-binding.json` identifies the host, source and buffer fingerprints. Eager timings do not transfer to a serialized or compiled artifact.
- `mac/PROTOCOL.md` and neighboring scripts implement the target workflow. Swift and Xcode remain unbuilt and untested on target. Linux checked 48 transport vectors, the candidate corpus adapter, parser fixtures and rejection paths. No fabricated device trace is supplied.
- `REPLAY.md` gives the run ledger, exact commands and portable replay. `SHA256SUMS` covers all distributed files except itself. The standalone review duplicates this README.
