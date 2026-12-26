# Independent replication and log audit: experimental gather-free W/V

26 December 2026. **Measured host CPU behavior; no physical Apple Neural Engine placement claim.**

GitHub Linux run [51936250389](https://github.com/alexeinazarov/keccak-neural-engine/actions/runs/51936250389) completed successfully, including evidence publication. Tested source `28f08d22daba389a3730f3b99714e517b3ebc5b0`; [immutable result commit `14c651b`](https://github.com/alexeinazarov/keccak-neural-engine/tree/14c651bf642d820a257e9b6e539d127dd28e4ff7/results/runs/51936250389-1). Astra's independent baseline source `61100c69e71ebc8183a352b94091de1c9d78f8b6`; [experimental files](../results/independent/astra-2026-12-26-61100c6-core/README.md). Apart from the documented conditional affinity guard on macOS, the candidate implementation and comparison script were preserved. The Linux guard still pins one eligible CPU.

## Exactness and evidence identity

- 64/64 manifested GitHub files independently checked against exact size and SHA-256, 5,128,509 bytes total. Job and publisher completed; 15/15 infrastructure tests passed. No source changes in the result commit.
- Five permutation configurations W1, W8, W32, V8, V32 each passed eager, strict reloaded export and serialized MIL; 128 independent raw states and both 87-message digest domains per path, every row mutation checked. The respective per-path invocation counts were 750, 207, 131, 207, 131. Ordered case-hash CSVs are byte-equivalent as parsed values across environments. All 576 benchmark rows match the same identity, input/output SHA-256, trial seed, batch, variant, warm-up flag, and position in the randomized order. 192 warm-ups and 384 timed calls. Full input-state correctness does not demonstrate placement.
- All six serialized model/weight files, including positive control, identical byte-for-byte; operation-list and static-cost receipts exactly match. Whole package SHA-256 differs because of two randomly assigned identifier keys per Manifest.json, including the root reference; normalized entries, format version and root entry are identical after key normalization. Preserve both original package identities; do not silently rewrite metadata.

## Hardware and matched timing

Astra: AMD EPYC 9V74 guest, 9 logical CPUs, guest RAM 10,451,402,752 bytes, Debian 13, Linux 6.18.64, Python 3.12.16. GitHub: AMD EPYC 9V45 96-Core Processor as reported by a Microsoft virtualized guest, 4 logical CPUs / 2 guest cores / 2 threads per core, guest RAM 16,760,320,000 bytes, Ubuntu 24, Linux 7.0.0-1020-azure, Python 3.12.16. Torch 2.7.0+cpu, NumPy 2.3.5, Core ML Tools 9.0. Neither guest inventory establishes exclusive physical resources, clock frequency or cache/memory contention. Both pinned a single eligible guest CPU.

Median of four independently started process medians, milliseconds per pre-encoded full batch, not per message or per round:

| Batch | Core | Astra EPYC 9V74 | GitHub EPYC 9V45 | Relative latency reduction on GitHub |
|---:|:---|---:|---:|---:|
| 1 | C | 5.098 | 3.492 | 31.5% |
| 1 | P | 1.318 | 0.853 | 35.3% |
| 1 | R | 1.618 | 1.104 | 31.8% |
| 1 | W | 17.376 | 11.405 | 34.4% |
| 8 | C | 22.136 | 13.760 | 37.8% |
| 8 | R | 2.874 | 1.796 | 37.5% |
| 8 | V | 46.271 | 22.923 | 50.5% |
| 8 | W | 175.415 | 125.835 | 28.3% |
| 32 | C | 77.084 | 48.030 | 37.7% |
| 32 | R | 7.626 | 3.860 | 49.4% |
| 32 | V | 429.095 | 215.882 | 49.7% |
| 32 | W | 2172.314 | 1167.524 | 46.3% |

All twelve matched configuration ranks agree; GitHub latencies are 1.39–2.02x faster. A host-level observational contrast, not a causal processor benchmark, because CPU, VM/OS, available resources and frequency can co-vary. Within-host paired geometric ratios W8/C8 7.49 [6.33,8.87] Astra vs 9.13 [9.07,9.19] GitHub; V8/C8 1.97 [1.70,2.28] vs 1.67 [1.66,1.68]. Four process-level paired repetitions make intervals exploratory, not precise population guarantees. All four Linux processes exited 0 (21.80, 22.15, 22.45 and 30.11 s; the last contains profiling). The whole GitHub experiment took 11m57s including dependency install, export and verification. The evidence publisher took 10s.

## Backend and warning analysis

- In the last profiled process (one separate profiled prediction per cell), W8's `aten::_slow_conv2d_forward` + `aten::slow_conv_dilated2d` contributed 97.95% self-time vs 96.03% on Astra. W32 99.38% vs 99.22%; V8 slow convolution 82.21% vs 82.95%, V32 97.22% vs 95.88%. C8 slow conv self-time 63.98% GitHub vs 43.29% Astra; both use the same slow backend family, not the mkldnn path seen on earlier Xeon runs. R8 indexing is 20.07% vs 24.72%; R32 indexing 45.79% vs 50.00%. This supports, but does not independently prove, the expected tradeoff between memory/indexing and dense arithmetic. Static MIL operator counts and logical reference bytes are not measured instructions, kernel launch counts, or physical traffic.
- Logs contain 64 messages about absent `coremltools.libcoremlpython` native proxy (eight in infrastructure selftest, eight export, eight verify, forty five-process comparison); expected on Linux. No Python traceback. Only offline conversion, serialized MIL and host CPU eager execution were requested on Linux. Native device API availability is not inferred.
- One warning at 10:54:01.667806427 UTC from PyTorch `CPUAllocator.cpp:245`: a block allocated before the profiling interval has unknown allocation size, so its deallocation event is omitted. Allocation analysis is incomplete for that block; this is not an output error or a change to the independently timed samples. `net_self_bytes` is allocator bookkeeping, not memory-bandwidth/traffic. The profiler measures a single separate session; do not use it as four independent profile replicates.
- Improvement for *future* telemetry revision: classify expected platform availability messages without hiding logs, separate allocation lifetime accounting from physical counters, record independently replicated profiles and supported PMU counters with explicit availability failures. Freeze the current implementation and comparison protocol for the remaining matched runs to preserve comparability. Do not repair correct code based solely on a profiler coverage warning.

Raw logs, hardware metadata, all trial rows, per-process effect estimates, operator profile, original packages and manifests are ordinary files in the result directory. This audit is reproducible with Python's stdlib by verifying the manifest, comparing all non-timing keys from the four CSVs and normalizing package manifest identifier keys separately from original SHA-256 identities.

## Additional run-stability check (raw timed rows)

For each of 12 configurations, take its four independent process medians and calculate `(max - min) / median`. Across configurations this descriptive range was 10.9–76.8% in Astra's guest, versus 0.9–5.4% on the GitHub guest. This is a within-run repeatability statistic rather than a variance estimate for either platform. Across all warm calls, median `process_cpu_ns / wall_ns` was 0.9996 and 0.9998 respectively; individual configuration medians were approximately 0.9984–0.9999. The observed elapsed differences are therefore not explained by large ordinary idle/scheduling waits *visible to the guest process clocks*. CPU clock accounting inside virtualization is itself not a physical counter, and does not exclude resource contention or differences in execution frequency, memory hierarchy or VM steal time. One guest allocation per environment precludes a platform-wide conclusion. Preserve additional runs whatever hardware is allocated, without post-hoc host selection.

## Hosted macOS allocation (not a code test)

[Experimental macOS run 51937663366](https://github.com/alexeinazarov/keccak-neural-engine/actions/runs/51937663366), attempt 1, same unchanged computational source; tested revision `14c651bf642d820a257e9b6e539d127dd28e4ff7` contains only the preceding Linux publication after `28f08d2`. GitHub reported terminal workflow failure, experiment job 160580822111 cancelled after exactly 15 minutes (10:55:59–11:10:59 UTC), empty runner name and no execution steps; publisher 160585974125 skipped. Check-run annotations: “The job was not acquired by Runner of type hosted even after multiple attempts” and “Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.” No dependency installation, test, compilation, timing or result file occurred. The publisher's skip guard avoided the earlier unrelated missing-artifact cascade. The owner-authorized retry of the same run/source, [attempt 2](https://github.com/alexeinazarov/keccak-neural-engine/actions/runs/51937663366/attempts/2), also failed to acquire a runner (job 160586474366, 11:12:25–11:27:26 UTC, 15m01s, empty runner and steps). The same failure and capacity notice were recorded, and publisher 160591590153 was skipped. No hardware allocation or implementation execution occurred in either attempt. The next acquisition attempt uses the standard `macos-26` ARM64 label after a cooldown; it is a separate OS configuration, not a paired OS experiment or a guarantee of available capacity. Queue length is not algorithm latency or macOS/ANE performance.

Automated read-only cross-check (standard library only, no Torch or Core ML runtime needed):

```sh
python docs/compare_experimental_receipts.py results/independent/astra-2026-12-26-61100c6-core results/runs/51936250389-1
```

## Independent repeat on GitHub (26 December 2026 UTC)

[Run 51941232784-1](../results/runs/51941232784-1/README.md), tested `14c651bf642d820a257e9b6e539d127dd28e4ff7` and published as `7aceb08647f30d60e5983526b708e464466d887e`. Job 160592062259 completed in 10m55s; publisher 160595765173 in 10s. No computational, benchmark, historical or workflow changes relative to `28f08d2`; exact source-hash list, dependency inventory and hardware inventory byte-identical to the first GitHub experiment. Same guest-reported AMD EPYC 9V45, 4 logical CPUs, 16,760,320,000 B, Ubuntu 24, Linux 7.0.0-1020-azure, runner image 20261129.29.1. This does not establish that the physical host is identical.

64/64 evidence files passed size and SHA-256 checks (5,127,745 B); 15/15 infrastructure tests passed. All 576 trial rows, including 192 warmups, match both previous experiments in session, trial, seed, order, exact state hashes and verification. Five candidate correctness CSVs match all three environments; all six package spec/weight/debug files and operation lists agree with Astra, and normalized manifest identity and static counts agree. Only randomly assigned package manifest IDs differ. No new correctness or model discrepancy.

Median of four independent process medians, milliseconds per pre-encoded full 24-round permutation batch; comparison includes all configurations and both runs, unchanged protocol:

| Batch | Core | Astra EPYC 9V74 | First CI EPYC 9V45 | Repeat CI EPYC 9V45 | Repeat latency reduction |
|---:|:---|---:|---:|---:|---:|
| 1 | C | 5.098 | 3.492 | 3.222 | 7.8% |
| 1 | P | 1.318 | 0.853 | 0.776 | 9.0% |
| 1 | R | 1.618 | 1.104 | 1.012 | 8.3% |
| 1 | W | 17.376 | 11.405 | 10.499 | 7.9% |
| 8 | C | 22.136 | 13.760 | 12.577 | 8.6% |
| 8 | R | 2.874 | 1.796 | 1.608 | 10.5% |
| 8 | V | 46.271 | 22.923 | 21.068 | 8.1% |
| 8 | W | 175.415 | 125.835 | 116.493 | 7.4% |
| 32 | C | 77.084 | 48.030 | 43.879 | 8.6% |
| 32 | R | 7.626 | 3.860 | 3.453 | 10.5% |
| 32 | V | 429.095 | 215.882 | 198.148 | 8.2% |
| 32 | W | 2172.314 | 1167.524 | 1079.471 | 7.5% |

All within-batch ranks agree. Repeat is 7.4–10.5% lower latency than first CI, despite byte-identical reported inventory and unchanged computational software. This is a useful direct illustration of run-to-run environmental variability; no attribution to CPU model, software optimization, host clock rate, or VM conditions is made. Eleven of twelve configurations have within-run ranges of 0.19–4.58% of their medians. W32 is the exception: session medians 1059.15, 1085.68, 1073.27 and 1415.18 ms, a relative range of 32.98%. All eight warm timings in session 3 are elevated, with individual process CPU/wall ratios 0.99939–0.99997. The median for all warm calls is 0.999868, not evidence for a particular microarchitectural explanation.

The session 3 process also profiles each batch after its uninstrumented trials: B8 precedes B32, so the W32 timing is outside an active profiler but follows earlier profiling. Other B32 variants in that same process are not comparably elevated; the preceding first-CI W32 session 3 was only 1188.61 ms. This is a potential instrumentation carryover confound, not a demonstrated cause. Retain all samples and original protocol. In the next protocol revision, place profiles in independent processes, counterbalance profiling versus no profiling, and capture available hardware counters/frequency with explicit availability to separate effects.

The repeated last-process operator profile again showed W8 98.32% combined slow convolution self-time (first CI 97.95%), W32 99.70% (99.38%), V8 82.56% (82.21%), V32 97.51% (97.22%). C8 slow convolution 64.88% (63.98%); R32 index_select 47.55% (45.79%). Single profiled prediction per cell, not a replicated hardware counter measurement. All four comparison processes exited 0 (20.08, 20.31, 20.13, 30.05 s). The 64 missing Linux native Core ML proxy messages and one CPUAllocator.cpp:245 at 11:39:20.655100273 UTC recur; the latter leaves a pre-profile allocation's deallocation unaccounted for. No traceback or correctness failure.

Reproduce the read-only evidence comparison:

```sh
python docs/compare_experimental_receipts.py results/independent/astra-2026-12-26-61100c6-core results/runs/51941232784-1
```
