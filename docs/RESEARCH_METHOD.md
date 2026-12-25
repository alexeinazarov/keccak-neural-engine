# Reproducible accelerator characterization

## Research question and frozen baseline

The goal is to characterize exact cryptographic operations and their use of CPU, GPU and Neural Engine so that a future runtime dispatcher can choose a suitable execution path according to the workload, latency, throughput, available resources, energy and concurrent ML quality of service. An accelerator that is slower in isolation may still free resources for other work. This is not a claim that SHA-3 is faster on ANE.

The 2024 historical files and corrected `study/graph.py`, `study/rho.py`, and `study/keccak.py` are intentionally frozen. The pure vector arithmetic and host sponge can still run without telemetry. The research harnesses are separate:

- `ci/variant_study.py`: six equivalent representations, fixed seed, B1/B8, per-round known-answer checks, exact eager / reloaded strict export / offline serialized MIL and host sponge against independent SHA3-256 and legacy Keccak-256 libraries; randomized warm CPU timings and separate Torch CPU profiler.
- `ci/run_native_probe.sh`: canonical B1/B8 Core ML packages (and S/P/H/R/C from one verified Linux variant run when supplied), native compilation, four compute-unit policies, binary correctness, randomized warm predictions, per-operation compute plan, host metrics and bounded Instruments recording. A SQLite index is created alongside primary JSON/CSV/log files, not as a substitute for them.

The additional representations B (binary), S (signed), P (propagated layout), H (byte boundary), R (one gather per round), C (grouped convolution) originate from the 25 December 2026 architecture study, developed with AI assistance. `architecture_variants.py` adapts its `variants.py` only by embedding the fixed shape dictionary; `architecture_milcheck.py` adapts the independent offline interpreter only to accept an explicit package path. Original SHA-256 values: `5b52bd1b8b53d37ef34d7515ff605422f1bae070d1226e9e9e223a2bffe27035` (variants) and `73520373f5be46c3e35932100e44e41d10a6ac7b54b524420166946690dd49bb` (MIL interpreter). Archive SHA-256 `0966d44431eca8321a36dd7bfccdd29c27712a49a459344a6ca35c8861597f65`. No private historical archive material is copied here. The interpreter checks exact one-hot convolution weights before evaluating their mathematical permutation, so it checks semantics but cannot measure physical convolution execution.

## Cost interpretation

The baseline binary FP16 state is 1,600 × 2 = 3,200 bytes per row; the original packed 1,600-bit state is 200 bytes. This ratio is a representation cost, not a measured memory-controller load. The baseline serialized MIL contains 696 input-dependent operations, including 264 gathers, 216 subtracts, 192 absolute values and 24 multiplications. The 25 December architecture study found the following full-round structures (B8), and reported illustrative eager Linux CPU medians:

| representation | input-dependent MIL ops | gather ops | CPU median (ms, prior study) |
|---|---:|---:|---:|
| B | 696 | 264 | 9.93 |
| S | 504 | 264 | 7.48 |
| P | 576 | 120 | 5.04 |
| H | 591 | 120 | 6.64 |
| R | 792 | 24 | 3.80 |
| C | 936 | 0 | 23.25 |

These earlier results motivate experiments; new CI outputs separately record platform and distributions. B was chosen for simplicity and exact binary arithmetic at the earlier stage, not because it was proven fastest on hardware. R is a useful candidate, not an ANE winner. Operation counts, producer/consumer lifetime peak and logical edge bytes are model-derived, not hardware counters, physical DRAM bytes, kernel-launch counts or energy. A convolution can be a better fit for a particular accelerator despite its arithmetic cost; that is to be measured.

## Artifact identity

The historical Linux conversion run `51841335842-1` supplies canonical package bytes for both B1 and B8. The earlier macOS B1 run `51841595248-1` rebuilt its package. Its `.mlmodel` raw hash is different owing to two Torch provenance strings (`torch==2.7.0+cpu` vs `torch==2.7.0`; `2.7.0+cpu` vs `2.7.0` in buildInfo). In memory, normalize only these two values and compare the entire serialized proto deterministically. Weights and debug mappings are identical. Package manifest item UUIDs differ, but file entries and root model path agree. `ci/artifact_identity.py` checks the original per-file checksums, records both raw hashes plus the normalized hash and verifies manifest semantics; it never replaces original evidence. Native comparisons consume the exact same Linux package files on every Mac host, not separately rebuilt equivalents.

## Telemetry and hardware boundaries

GitHub's standard ARM64 macOS runner is documented as a virtual machine on M1 infrastructure, 3 CPUs and 7 GB RAM. This does not establish which physical accelerator is available to the guest. The initial macOS run observed macOS 15.8.3, Xcode 16.4 build 16F6, CPU and GPU compute-device classes, no ANE, and CPU-only exact execution; GPU execution and physical counters were not verified. Each new job records the observed image/version, architecture, processor and RAM; macOS adds selected `sysctl`, hardware and graphics fields, OS/build tools and installed profiling templates. Serial numbers, UUIDs, hostnames, unrelated processes and all-environment dumps are excluded.

| Evidence layer | Recorded in new gate | Meaning / limitations |
|---|---|---|
| Immutable package / compile | per-file SHA-256; host compile wall/CPU time and compiled-file hashes | `mlmodelc` is host-compiled Core ML model, not an independently portable ANE kernel |
| Runtime policy / devices | CPU_ONLY, CPU_AND_GPU, ALL, CPU_AND_NE, accessible device classes | permitted devices, not proof of actual placement; unsupported policies recorded explicitly |
| Native output | 128 raw states, 87 messages in each of two domains; reversal and per-row mutation; exact binary outputs before cast | correctness of this host and configuration |
| Operation plan | operator, outputs, supported/preferred device, estimated relative weight | compiler-provided estimate; not measurement of per-op duration |
| Warm runtime | 31 interleaved randomized samples per policy/variant/batch and path, wall ns, process CPU ns, current and lifetime peak process RSS, first prediction/load/compile separately | prepared predict excludes host encoding/check; separate full wrapper includes exact encoding/copy/decoding; caches may already be warm; RSS not per-device or per-operation; variant block order randomized but separate model loads |
| Instruments | attempt Core ML, Metal System Trace, CPU Counters, Time Profiler in bounded separate synthetic B8 workloads; Core ML and Metal additionally on R8/C8 if variant run supplied; exported trace table schema/count and allowlisted numerical/device fields when available | event observations, not automatically reliable physical operation attribution; capture permissions/VM support are recorded; no raw traces or incidental machine/process identifiers in public evidence |
| Power | bounded unprivileged capability check | no measured workload-attributed Joules from this check; physical hardware and synchronized controls required |
| Linux CPU | randomized eager timings by variant; Torch profiler self/cumulative CPU, operator counts, shapes and allocator-reported bytes | not device traffic; profiler separate from timing |

Local Mac use: install the pinned `study/requirements-mac.lock`, run `bash ci/run_native_probe.sh <new-output-directory>`. Pass a second argument, the exact `linux-variants` published run ID-attempt (for example `123456-1`), to also evaluate all six representations using immutable packages; omit it for the original baseline. `KECCAK_TRACES=0` disables separate recordings. `ci/trace_probe.py --output <new-dir> --local-trace-dir <private-dir>` retains native traces locally for full inspection. Direct results (JSON/CSV/log and optional SQLite) are published only by owner-triggered CI. Query the database, for example:

```sql
SELECT batch, variant, policy, path, COUNT(*), AVG(wall_ns) / 1000.0 AS mean_us
FROM predictions GROUP BY batch, variant, policy, path;
SELECT batch, variant, policy, operator, COUNT(*), SUM(relative_weight)
FROM compute_plan GROUP BY batch, variant, policy, operator;
```

The `.mlpackage` is already an exported and lowered Core ML ML Program. The native Core ML compiler produces a `.mlmodelc` which the runtime loads. It is not a guarantee of Neural Engine execution, not a standalone ANE executable, and not a substitute for placement/trace evidence on the target Mac. The next research stage will compare exact variant packages on validated hardware and develop native execution/compilation and telemetry tooling, after independent review of these cloud results.

Primary references: [GitHub-hosted runners specification](https://docs.github.com/en/actions/reference/runners/github-hosted-runners), [Apple Core ML performance analysis](https://developer.apple.com/documentation/coreml/analyzing-a-core-ml-model-s-performance-in-xcode), [Apple on-device compilation](https://developer.apple.com/documentation/coreml/downloading-and-compiling-a-model-on-the-user-s-device), [Core ML Tools model APIs](https://apple.github.io/coremltools/source/coremltools.models.html). For software correctness use [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202).
