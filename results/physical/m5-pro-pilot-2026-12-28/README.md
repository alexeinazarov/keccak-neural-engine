# M5 Pro physical-device strict-placement pilot — 28 December 2026

**Status: correct outputs observed; ANE involvement supported; exclusive execution not demonstrated.**

## Contribution and provenance

The project acknowledges the substantial independent physical-device investigation by [@pirajoke](https://github.com/pirajoke/keccak-neural-engine), who made an Apple M5 Pro available, reproduced the kit on real hardware, worked through a hardware-identification issue, captured multiple diagnostic recordings and preserved the original run evidence. This study would not exist in its current form without that contribution. The original source is [b72f882d](https://github.com/alexeinazarov/keccak-neural-engine/tree/b72f882dfd875270ce420f200226b3d70ffa4e7d); see the contributor's [hardware-identification correction](https://github.com/pirajoke/keccak-neural-engine/commit/1bf573dc) and [strict-run contribution 48e2aa5](https://github.com/pirajoke/keccak-neural-engine/commit/48e2aa5a9ac11901d461530416dcada90c9050fc).

The original report is the primary source. The calculations accompanying this report use only deliberately unencrypted files from that contribution. They do not use or disclose the encrypted raw traces. The author of the original report retains the original contribution and access decisions. We do not duplicate host-identifying metadata or the encrypted container. The present analysis is AI-assisted, not a peer-reviewed or independently replicated physical experiment.

## Research objective and scope

Determine whether all 24 rounds of exact Keccak-f[1600] can be executed on a physical Apple Neural Engine, permitting host framing, dispatch and verification but excluding CPU or GPU computation of the permutation itself. Mathematical correctness and execution placement are separate hypotheses. A successful numerical run does not establish hardware exclusivity.

The original experiment used the physical M5 Pro, on battery with low-power mode disabled and ordinary desktop activity. It used the strict `CPU_AND_NE` policy for Control, W8 and V32; that policy permits CPU computation. All three cells recorded successful exactness checks and 72/72 exact prediction flags. Eight diagnostic recordings exited successfully. These facts do not guarantee that every necessary trace event was captured. The published W8 and V32 exactness receipts each report 128 raw-state checks and 87 messages in each of two hash domains, with 8 and 32 deliberate mutations respectively. Counts describe the recorded procedure, not statistically independent replications.

## Public-receipt recalculation

The accompanying `analyze_public_pilot.py` checks matching binding identifiers, prediction policy, placement status, call counts, exact flags, ordering and per-call durations against the separately published summary. It recalculates the reported warm medians and adds nearest-rank p95 and two useful-state rates. These are arithmetic checks of unencrypted receipts, not an independent hardware run or a fresh cryptographic oracle replay. The first eight of the 72 recorded calls (including initial cold prediction) are excluded exactly as in the original report. The remaining 64 calls are one sequence per cell.

| Cell | Warm n | Median prediction (µs/batch) | p95 (µs/batch) | Useful states/s, summed prediction durations | Useful states/s, elapsed call span |
|---|---:|---:|---:|---:|---:|
| Control | 64 | 56.833 | 62.167 | N/A | N/A |
| W8 | 64 | 240.1045 | 257.542 | 33,327.55 | 24,286.84 |
| V32 | 64 | 308.6875 | 340.208 | 103,150.19 | 57,801.74 |

Summed prediction rate = (batch size × number of warm calls) / sum of prediction durations. Elapsed call span has the same numerator divided by the last warm call's end minus the first warm call's start. Neither denominator is end-to-end SHA-3 message service time. Control is not Keccak; assigning it a useful-state throughput would be misleading. V32/W8 rate ratios are approximately 3.10× by summed prediction duration and 2.38× by elapsed span. Both batch size and graph layout change, so the ratios are descriptive, not isolated architecture effects. No controlled claim about CPU superiority, energy efficiency, internal accelerator utilization or true physical ANE ISA throughput follows.

## Placement evidence and scientific limitations

The contributor's public report describes 32 model-labelled ANE intervals for each of W8 and V32, median durations of approximately 133 and 194 µs respectively, and no probe-attributed GPU intervals in the recorded target traces. Both plans preferred the ANE for all 480 computational operations. The timing association fits an estimated clock offset for the reported ordered trace; the offset was not independently measured. The underlying ANE segment is opaque. [Apple's documented compute-plan API](https://developer.apple.com/documentation/coreml/mlcomputeplandeviceusage) reports anticipated placement, not a measurement of every operation.

| Claim | Public evidence | Status |
|---|---|---|
| Reported exact outputs under CPU_AND_NE | Recorded flags and exactness receipts | Supported within tested scope |
| NE involvement | Reported labelled intervals and placement plan | Supported, attribution conditional |
| No GPU permutation compute | No reported probe GPU intervals under CPU_AND_NE | Not independently established |
| No CPU permutation compute | Sparse CPU samples, opaque segment | Not established |
| All 24 rounds on physical ANE | No per-operation runtime coverage | Not demonstrated |
| Quantitative performance advantage over optimized native CPU/GPU | No matched raw-to-raw native comparator | Not established |

These limitations are openly identified by the original investigator: process attribution, clock alignment, positive ANE control, missing combined trace template, short CPU activity and incomplete mapping to computational operations. They should not be read as evidence that the implementation is incorrect. They identify what the next experiment must be able to falsify. The physical experiment established more than the virtual Mac builds could, while displaying appropriate scientific restraint.

## Next-method requirements (not achieved by this run)

Freeze the source and report. On a separately versioned candidate, retain exact build inputs, compiler/linker evidence, actual object and executable hashes, final binary disassembly, symbol and UUID binding; distinguish regenerated compiler IR from the linked binary. Capture the application signposts, clock anchors and trace table identities at runtime with independently checked positive CPU, GPU and ANE controls. Treat missing, ambiguous or incomplete attribution as inconclusive. Keep diagnostic captures separate from clean latency measurements. Validate against native CPU and GPU implementations on the same corpus and equivalent measurement boundaries. Repeated, randomized paired trials across independent sessions are needed to quantify uncertainty. Physical-device validation cannot be replaced by hosted Mac compilation.

## Reproduction from public inputs only

Download the nine named unencrypted JSON receipts at the contributor commit, using `fetch_public_receipts.sh` or following the original commit's public result tree. Run `python3 analyze_public_pilot.py <directory>` (Python standard library only). Its output should match `public_statistics.json`; the latter records SHA-256 of every source receipt. The script does not use original raw traces, personal details, decrypted binaries, or private derived evidence. Do not fetch or distribute the encrypted archive as part of this reproduction.

**Frozen-source note:** the Git commit of the experiment is not the Git commit of this analysis. The report can be cited separately while development proceeds. Public statements here must remain traceable to the contributor's published unencrypted material.
