# Hardware-first feasible set: exact Keccak on public Core ML
30 December 2026. Alexey's correction: select and optimize **inside** a hardware envelope, not cite individual hardware properties after choosing an algebraic graph.

Let E be the evidence envelope below. A design d is admissible for an offline experiment if exactness is established, every applicable static predicate in E holds or is explicitly exposed as a test arm, and every non-static predicate has a measurement/abstention rule. An accepted offline graph is NOT an iff proof of physical feasibility: unexposed compiler transformations, scheduling and runtime internals make the sufficiency direction unidentifiable without physical evidence. The decision states are measured, statically compatible, challenged, not applicable, or unknown. Unknown remains unknown, not pass.

## Sources and scope
- Apple, [Deploying Transformers on ANE](https://machinelearning.apple.com/research/neural-engine-transformers), four principles, public Core ML, 2022.
- Bryngelson, [Apple Neural Engine](https://arxiv.org/html/2606.22283v1), especially §§2–4, 9, 12, 17–22, 2026 preprint; distinguish M1 sweeps, M5 measurements, decoded fields, and direct-path observations.
- Singh, [Inside M4 ANE, part 4](https://maderix.github.io/articles/inside-the-m4-ane-part-4/), Aug 2026; first-hand M4 experiments, not M5 validation, partly dependent on Bryngelson's interpretations.
- Kumaresan, [Orion](https://arxiv.org/html/2603.06728v1), Table 3, 2026 preprint, direct MIL/runtime on M4 Max. Use findings as hardware/compiler clues only; no private API or patched HWX.
- Bryngelson, [ANEForge](https://doi.org/10.1002/spe.70124), peer-reviewed M5 Pro direct-path dispatch observations; not public Core ML latency.
- Apple [MLComputePlan](https://developer.apple.com/documentation/coreml/mlcomputeplan-1w21n/deviceusage/preferred) and [WWDC22 Core ML performance](https://developer.apple.com/videos/play/wwdc2022/10027/) for actual public observation tools.
- Shahir [ANE byte counters](https://arxiv.org/abs/2608.22110), chip-dependent observations; discover available channels, do not impute missing counters.

## Constraint catalog and executable interpretation
| ID | Relevant property | Evaluation / implication |
|---|---|---|
| A1 | 4D channel-first; 64-byte contiguous last axis | Inspect serialized tensor rank; explicit W vs H spatial layout. Boundary tensor adapters recorded separately. B32 aligns both; B8 H may waste width. Compare C=50 vs 64 and parity 10 vs 16. |
| A2 | Small intermediates, locality, core utilization | Model per-operand aligned bytes, max simultaneously live bytes, coefficients; measure actual residency/transfer if observable. |
| A3 | Avoid layout materialization | Count reshape/transpose/slice/concat/pad and dynamic bytes, inspect actual plan. H keeps changed orientation throughout 24 rounds; two boundary transposes only. |
| A4 | Bandwidth reuse | Sweep B8/B32, compare per-state cost; do not identify memory traffic with model accounting or theoretical MAC with latency. |
| B1 | FP16 datapath and four-term partials | Integer signed alphabet and conservative partial-sum bound from actual weights; complete independent Nettle comparisons; check masks/dummy leakage, no tolerance, no implicit wide-type claims. Exactness for all bit patterns rests on local finite-domain identities plus correct wiring; sampled replays test implementation, not exhaustive 2^1600 proof. |
| B2 | Static graph, rank <=5 generic; convolution 4D; shape limit | Inspect all tensor dimensions, ranks, op vocabulary and 24 rounds. M1 conservative extent 16384, M5 upper reported fields not universal. |
| B3 | FP16 filter width measured 13 M1; later published 15/16 conflict; M1 height 29 compiled | Distinguish physical width versus dilation-effective support. Direct W28/29 is a deliberate challenge, not within envelope. F3 splits into 10/10/10 or 11; H rotates spatial axes, width 1 and height <=29. H and F are matched tests, not automatic native lowering. |
| B4 | Stride, padding, dilation, groups constraints | Actual kernel dimensions/stride/dilation/pad/groups audit; group divisibility mandatory. Dilation4 arm distinct; even though nominal 7-tap, effective width25 remains a challenge. Pad-add arm avoids explicit concat, but padding may be lowered differently. |
| B5 | Divisibility, lane packing, group-to-core ratio | Record physical and active channels, group counts. 64 and 16 vs 50 and 10; dense grouping 2 divides known core counts; depthwise groups 50/64 require independent measurement, no claim of one-to-one mapping. |
| B6 | 2 MiB operand threshold M1/M4, 4.72 MB M5 measured; 64 KiB coefficient budget reported | Log raw and conservative 64-byte-padded estimates; these are per-operand/working set hypotheses, different tiers, not additive capacity. Do not equate reported M4 SRAM cliff with resident size. |
| B7 | Fusion depends on compatible engines, tiling, dependencies and lifetime | Compare actual graph topology, fanout, reconvergences, path length; isolate pair B, chi fold C, same coordinate frame D/A. Observe compiled partitions and measured intervals when available. |
| B8 | Integer precision faults e.g. saturation on crop, reduction ordering | Values bounded far below 4094; local exhaustive signs, check saved model output; test original basis corpus and fresh lane-specific sentinel input. |
| B9 | Static weights and compression | Hash actual packages and blob weights; retain exact bodies; no compression/quantization assumptions. INT8 optional separate research regime because packed internal edges require different arithmetic and actual compiler support. |
| B10 | Dispatch/load/fusion economics | One full permutation prediction, compile/load outside timed repetitions. Log cold and warm separate; no splitting into 24 host dispatches. |
| B11 | 4-output-channel/cycle default FP16, 8 accumulator slots, 64 split granule; M4 scratchpad bank mapping | Input channel / output channel dimensions, group, patch and weight size observed; actual accumulator demand, bank addresses, tile utilization, DMA and fusion unknown without compiler/runtime evidence. Do not invent occupancy from geometry. |
| B12 | Graph branching compile cost and finite compiler/service resources | Per-cell timeout/failure, preserve successful independent cells, bounded process count; distinguish compiler rejection vs crash vs missing telemetry. |
| B13 | Native capabilities and generations | Record OS, architecture, tool versions, actual compiler outputs and device evidence. macOS 15/26 hosted virtual compatibility is not M5. |
| B14 | Thermal/energy/frequency, serial submissions | Record conditions, CPU/GPU/ANE positive controls, ABBA/BAAB paired blocks, separate timing vs instrumentation. No forced saturation, no power setting change. |
| B15 | Counter availability and exclusive computation | Require calibrated same-request evidence for all computation; if fused membership unknown report bounds/abstention, not exclusivity. |
| B16 | Static input/output precision and layout integrity | One public FP16 input/output, exact raw-state decoding, batch/lane sentinels, negative oracle and actual weight mutation. |

## Full Orion Table 3 applicability crosswalk
All twenty rows assigned a disposition; none treated as global M5 public-path laws. Row numbers identify the source, not replication.
1 concat: explicit risk; compare pad+add (same exact cyclic halo) to concat. Singh describes layout operations in hardware; this is a route-specific contradiction, not universal ban.
2,3 uniform and named output buffers: single output; exact name/shape and sentinels.
4 minimum surface: unknown public path; B8/B32 logically 25,600/102,400 bytes per FP16 state tensor respectively; B8 is a useful stress arm, compiler padding can change allocation.
5 compile limit: bounded separate process; log actual failure and do not assume same limit.
6 attention mask: irrelevant, no attention.
7 compile-bound weights: hash compiled artifact to source weights; do not mutate weights after compile.
8 blob offset: offline parser validates headers, lengths and file offsets; no manual proprietary encoding.
9 text argument bridging: not applicable (public Core ML API).
10 GELU: no GELU.
11 direct weight dictionary: not applicable.
12 matmul flags: no matmul in new variants.
13 direct conv bias signature: no conv bias necessary in construction; inspect exported nodes because converter can fuse constants.
14 output liveness: verify SSA dependencies and actual model output against independent reference.
15 restart cost: separate compile/load from execution, no direct-runtime restart scheme.
16 oversized channels: actual channel dimensions tiny vs reported failure, no general ceiling inferred.
17 conv vs matmul: prefer 1x1 conv channel maps; performance remains unmeasured.
18,19 multi-input: single input, validate bindings.
20 packed surface order: lane/batch sentinel and exact permutation; no direct surface assumption.

## Design experiments (predeclared)
At B32: P25/P32 (padding), D25/A25 and D32/A32 (identical reframe with/without groups), P32/B32 (theta), P32/C32 (chi), A25/F25 and A32/F32 (unit dilation split), A32/R32 (dilation width hypothesis), A32/H32 (height/width reorientation), H32/HF32 (split), HF32/HP32 (concat-free halo), HP32/HPC32 (combined pair & fold), HF32/T32 (parity width), T32/TB32 (pair). H moves the 32-position residue to height and the independent state axis to width. The coordinate transform commutes with the original operation when the two kernel spatial axes are transposed, and masks and halo axis follow it. H direct has no wide width but may still face height and compiler limits. HF is the conservative narrow route. Pad-add extends disjoint supports; the addition is an exact copy of the cyclic halo (no rounding error, no dynamic control). T pads parity via irrelevant copies instead of zero-fan kernels; dmap never reads the extra coordinates. All variants retain original canonical signed W input/output, 24 rounds, same raw panel, no host repair.

Physical comparisons: predefined matching, fixed corpus, randomized paired blocks; qualify native tools and controls independently. For a strict physically valid variant, every physical placement/precision predicate must pass. If placements differ, compare compatibility/coverage not speed. No target execution release based on this offline artifact.

Additional pre-comparison arms H25 (smaller grouped geometry reoriented), HA32/HA25 (height-direct with zero explicit concatenation). These were added in response to the first exact H result, not a preregistered primary contrast; they share the same inputs and retain the original arms. Compare H25/A25, HA32/H32 and HA25/H25.
