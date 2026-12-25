# Independent reproduction of keccak-neural-engine

**Astra · AI-assisted review · 25 December 2026 UTC** (26 December in Paris)  
**Frozen Git commit** `0e5ea248bae044f908c6766dff07fa61cade7152`

## Independent reproduction receipt

Astra independently ran the unmodified revision on a hosted AMD EPYC 9V74 Linux guest, 23:19:21–23:24:26 UTC. No owner hardware was used. All 4 hash API tests, 6 evidence tests, baseline validation and 12 variant/batch combinations passed. Each combination passed the original 128 raw states and 87 messages in **each** of SHA3-256 and legacy Keccak-256 on three paths — eager PyTorch, strict export after save/reload and offline interpretation of the saved Core ML program. The fresh run produced 372 timed CPU calls with the original seed and 31 trials per combination. The checkout remained clean.

**R had the lowest batch-8 median in both Linux runs**, 2.758 ms here and 2.035 ms in GitHub CI. Batch 1 was less stable. These are warm, pre-encoded, 24-round permutation batch times. Hashing was tested separately for correctness. The audited Mac VM passed all 48 model/batch/policy configurations. It exposed CPU and GPU, with CPU alone listed for every nonconstant operation in its plans. Its published traces cannot establish execution on a particular device. No physical ANE performance, GPU acceleration, energy advantage or dispatcher benefit has been demonstrated.

## Review decision

**Accept this revision as a correctness and reproducibility baseline. Keep device routing experimental.** The two published jobs tested earlier source commits. Their relevant code and package relationships are checked below. Linux was executed here. The Mac evidence was audited from the committed files.

### Priorities before selecting a backend

1. **Verify outputs and device attribution.** Preserve both historical and corrected code. The receipt counts include hardcoded fields, corroborated here by the actual corpus and logs. Derive counts from executed checks, verify mutated rows against the scalar oracle and retain output checksums outside timing. Bind input, model, compiled build, OS and policy to each run. Select trace schemas by purpose, stream large tables and correlate inference boundaries with device activity on physical hardware. Keep diagnostic and untraced runs separate.
2. **Control order and input reuse.** Counterbalance variant, batch and path positions across independent process starts and seeds. Alternate fixed and varying inputs. Time preparation, copies, bridge, synchronization and decoding at their actual boundaries. Publish paired within-block differences, tails and uncertainty across sessions. Include optimized native CPU and verified GPU paths on identical messages, rate-block counts and batch fill.
3. **Test a dispatcher on held-out workloads.** Start with R8 and keep C as a backend-sensitive control. Compare whole permutations, primitives and fused groups for resident and host inputs. Measure queue wait, conversion, transfer and dispatch along the critical path, allowing for overlap and changed fusion. Compare synchronous calls with bounded async queues at equal arrival rates. Track errors, queue depth, tail latency, occupancy where observable and joules per correct hash. Use only verified routes, with a CPU fallback.
4. **Require a system-level benefit.** Randomize ML alone, hash alone, ML plus CPU hashing, and ML plus each verified offload. Match hash demand, thermal state and power mode. Report correct hashes, ML throughput and tail latency, available CPU capacity, gross and idle-adjusted energy. Check whether offload improves ML service at matched hash completion and acceptable energy.

These are proposed experiments. No changes were made to either implementation. No dispatcher or native compiler work was started.

## Measurements and interpretation

### Linux CPU across two independent executions

Each entry is **median [Q1–Q3] in ms per batch**. GitHub CI ran on a KVM Xeon 6975P-C guest with 4 logical CPUs. Both Linux environments had the same dependency freeze. Per-state normalization divides the batch time by its batch size. Rates in the CSV are states per second at the median, with no claim of sustained digest throughput.

| Batch | Variant | Astra · EPYC | GitHub · Xeon |
|---:|:---:|---:|---:|
| 1 | B | 2.067 [1.736–3.026] | 1.265 [1.254–1.277] |
| 1 | S | 1.544 [1.426–1.964] | 1.038 [1.026–1.055] |
| 1 | P | 1.631 [1.396–2.313] | 0.981 [0.970–0.989] |
| 1 | H | 1.613 [1.417–2.037] | 1.040 [1.024–1.059] |
| 1 | R | 1.659 [1.476–2.309] | 1.274 [1.254–1.283] |
| 1 | C | 7.108 [5.772–7.894] | 3.858 [3.775–3.898] |
| 8 | B | 5.938 [5.669–6.204] | 3.727 [3.716–3.748] |
| 8 | S | 5.695 [5.472–5.983] | 3.430 [3.407–3.450] |
| 8 | P | 4.114 [3.877–4.379] | 2.565 [2.556–2.594] |
| 8 | H | 4.338 [4.054–4.899] | 2.692 [2.677–2.708] |
| 8 | R | 2.758 [2.488–2.886] | 2.035 [2.023–2.045] |
| 8 | C | 20.464 [19.547–22.510] | 5.443 [5.425–5.459] |

B uses binary FP16. S uses signs with the same flat indexing. P uses broadcast parity correction and composed permutation indices. H adds packed byte-valued FP16 I/O around P. R uses slices and concatenation with one Rho/Pi gather per round. C substitutes one-hot convolutions for this gather. H includes its internal unpack/repack in the timed call. Host preparation before the call differs across representations and is excluded.

* **Batch 8.** R beat P in 30/31 within-trial comparisons here and 31/31 in CI. The median paired R minus P differences were −1.351 and −0.537 ms. On this guest R's median corresponds to 344.8 µs per state. R merits testing first for this particular prepared workload.
* **Batch 1.** S had the lowest marginal median here, yet P beat S in 17/31 paired trials and 31/31 in CI. P's median here fell from 2.108 to 1.459 ms comparing trials 0–14 and 16–30. The same split in CI was 0.981 and 0.984 ms. This retrospective check shows instability. It cannot identify the cause.
* **Scope of randomization.** Each process built variants in shuffled order, warmed each three times, then shuffled all six within every trial. Batch 1 always preceded 8. Each cell reused one encoded input from `states(8)[:batch]`. The clock surrounds only `m(x)` in eager inference mode. This includes framework dispatch, scheduling delays, kernels and temporary management. It excludes conversion, host encoding, the sponge and digest verification. The timed Linux loop discards its result after separate correctness gates. Neither exported PyTorch nor offline MIL was timed here.

Both 372-row orders were regenerated exactly. Matching schedules do not create pairs across machines. Within one run there is position imbalance, shared cache state and possible temporal dependence. Quartiles describe these calls in one process. They give no independent-session confidence interval. The observed affinity spans the guest CPUs. Host exclusivity is unknown. Separate inventory and audit work overlapped the overall execution.

**Check** `local/variant-samples.csv` and `audit/linux-{checks.json,matched-schedule.csv,distributions.csv,pairs.csv,positions.csv}`, plus `audit/within-session.csv`. Sort samples and linearly interpolate at zero-based index `(n−1)p`. Pair by batch and trial within run. In `linux-pairs.csv` the second candidate minus the first defines the sign. Sorted bounds are order statistics 10 and 22, without coverage claims.

### What the profiles measure

| Variant at batch 8 | Operations | Gathers | Logical B | Leading eager operator · self % |
|:---:|---:|---:|---:|---|
| B | 696 | 264 | 23,841,144 | `index_select` · 77.8% |
| S | 504 | 264 | 18,925,944 | `index_select` · 87.3% |
| P | 576 | 120 | 20,496,840 | `index_select` · 50.6% |
| H | 591 | 120 | 21,200,929 | `index_select` · 74.7% |
| R | 792 | 24 | 24,866,880 | `index_select` · 38.5% |
| C | 936 | 0 | 37,111,176 | `_slow_conv2d_forward` · 66.5% |

The first three numeric columns are **static counts from the serialized MIL**. Logical bytes count every referenced tensor, repeated constants and one output per nonconstant operation, including whole slice inputs and potential views. Temporary liveness assumes sequential release at last use, excluding external I/O, constants and backend workspaces. Its estimate is 12,800 B at batch 1 and 102,400 B at batch 8 for all variants. Neither number measures resident memory or transfers.

The final column comes from **three additional profiled eager calls** on this Linux guest, grouped by shape, then summed by operator. Percentages use the sum of recorded self CPU times, excluding child operators. These are separate from the timing distribution. Inclusive times overlap. Allocation deltas, RSS and logical edge size cannot identify cache misses or DRAM bandwidth.

R8 runs faster than S8 despite more MIL operations and logical bytes. Gather represents only 5.25% of R8 logical bytes while `index_select` accounts for 38.5% of recorded self time. The S8 self share is 87.3%. C8's leading operation changes from `mkldnn_convolution` in CI (50.0%) to `_slow_conv2d_forward` here (66.5%). Indexing dominates S8 under profiling. The C8 slowdown coincides with a different convolution backend. The two hosts differ in more than that one variable. They cannot separate arithmetic, physical traffic and dispatch, or predict Core ML fusion.

**Check** `local/variant-{validation,torch-profiler}.json`, `audit/mil-logical-by-operation.csv`, `audit/linux-operators.csv` and `audit/linux-profiler-summary.csv`. All serialized nonconstant nodes were input-dependent by dataflow. I reopened the saved packages, checked the reported costs and summed logical bytes by operation.

### Mac VM evidence audit

The published machine was `VirtualMac2,1`, M1 (Virtual), arm64, 3 virtual CPUs, 7 GiB, macOS 15.8.3, Xcode 16.4, Python 3.12.10. I checked the committed data on Linux. No Mac run was repeated here. All 2,976 sample rows agreed with SQLite, as did 53 embedded JSON documents and 86,240 plan rows. Database integrity passed. I reproduced the randomized order and checked the 48 exactness log blocks, receipts and reported warm summaries against the raw rows.

| Variant | 1 prepared | 1 wrapper | 8 prepared | 8 wrapper |
|:---:|---:|---:|---:|---:|
| B | 1.448 | 1.634 | 11.470 | 12.523 |
| S | 1.269 | 1.451 | 8.584 | 9.250 |
| P | 0.962 | 1.080 | 7.835 | 6.966 |
| H | 0.912 | 1.021 | 7.729 | 7.846 |
| R | 0.451 | 0.537 | 2.598 | 2.836 |
| C | 0.407 | 0.535 | 2.826 | 3.179 |

Times are **CPU_ONLY medians, ms per batch**. Separately recorded first calls included the wrapper and followed loading. Compiler and shared caches may already have been warm. After validation and five warmups, each representation/batch occupied one sequential block. Policy order was shuffled within trial across CPU_ONLY, CPU_AND_GPU, CPU_AND_NE and ALL. Each policy had 31 adjacent path pairs, order shuffled. Batch 1 preceded 8. There is no cross-variant pairing. Linux eager and Mac compiled Python calls differ in execution stack, host, timing boundary and block design. Comparing their ratios would confound these factors.

Prepared prediction times synchronous `predict` with prebuilt input, Python/bridge dispatch and output retrieval. Full wrapper includes encoding, a NumPy copy, output invariant checks and decoding. Both compare to the expected state outside the clock. Process CPU time can span threads, and RSS is process-wide. Multiple models remained loaded in a block. Lifetime peak RSS cannot price one graph.

At batch 1, C placed last on both Linux hosts and first by prepared median under CPU_ONLY on the Mac VM. Its wrapper median was only about 2.5 µs below R’s there. The change in ordering is a reason to measure each backend. It cannot establish an accelerator advantage.

**Subtraction is unreliable.** The wrapper was faster in 344 of 1,488 pairs. It ran first in 10–23 of 31 pairs per cell. P8 CPU_ONLY gave −0.8685 ms by subtracting marginal medians, yet +0.242125 ms by taking the median paired difference. Across cells the pooled paired median was +218 µs wrapper-first and +94 µs wrapper-second. Order, cache effects and jitter remain plausible explanations. Neither statistic isolates packing.

**Check** `audit/mac-checks.json`, `mac-configurations.csv`, `mac-distributions.csv`, `mac-summary-ns.csv`, `mac-paired-wall.csv`, `mac-paired-wrapper.csv` and `mac-order-and-traces.json`, all under `audit/`.

### Placement and instrumentation

| Evidence level | What the committed data establishes |
|---|---|
| Enumeration | Both device lists contain CPU and GPU. No Neural Engine appears. A successful CPU_AND_NE call permits CPU execution. |
| Compiler plan | Across four policies, 32,760 nonconstant records, including gathers and convolutions, have CPU as the sole supported and preferred device. All 53,480 unknowns are constants with null preference, empty support and no weight. Zero unassigned nonconstants. Relative weights are compiler estimates. |
| Trace contents | Separate B8/R8/C8 ALL synthetic probes. Seven of eight recordings exited zero. Of 37 selected exports, 27 had zero rows, including every selected Core ML signpost table. Nine contained only device or performance-state information. The Time Profiler export was 12,732,144 B, beyond the 12,000,000 B summary limit. Zero retained event rows. |
| Missing evidence | CPU Counters exited 2 despite a trace path being present. The unprivileged power probe exited 1. No conclusive reason for either failure is recorded. No attributed GPU or ANE activity, per-operation measured placement, occupancy, power or energy. |

`ci/trace_probe.py` sorts matching schema names and takes the first six. This drops Metal GPU intervals and command-buffer submissions among 40 or 49 matches. Their contents remain unknown. The public summaries also filter field values. Empty, excluded and oversized tables have different meanings. The evidence supports a CPU plan and successful predictions. It cannot prove where each operation ran or that an omitted device was idle.

**Check** `audit/mac-plans.csv`, `mac-plan-operators.csv`, `mac-trace-coverage.json` and `mac-trace-tables.csv`, with the aggregate Mac checks above. The public data contains summaries and hashes. The raw Instruments recordings and compiled model directories were unavailable.

## Reproduction appendix

### Source and run binding

I read the public repository directly over HTTPS, checked out the requested SHA detached and verified tree `097e620d0ad8a4c8a1335a89910090f83528ea7e` against the GitHub commit record and a fresh source archive by recomputing Git blobs and trees with file modes. Default Git CA discovery initially failed (exit 128). Pointing Git at the existing platform CA file allowed verified access without a global change. Remote listing, clone and checkout then exited 0. Branch status was `## HEAD (no branch)` with empty porcelain before and after.

I used `checkout-index` to run the exact files outside the checkout. All 250 tracked files matched before and after. The aggregate hashes in `inventory/execution.json` cover sorted relative path bytes, NUL and raw SHA-256 digest per file. No tracked file or implementation was changed. The frozen tree already included the two public result directories. I checked them there to avoid drift of `main`.

| GitHub Actions attempt | Actual tested source SHA | Verified declared payloads |
|---|---|---:|
| Linux `51847411597-1` | `d568e31ca08a7f443cdfb162bcef426180947e23` | 91/91 |
| Mac `51848090773-1` | `0c5ba5c0089e4cb664c66144ed27d6157782e60c` | 60/60 |

Both earlier job SHAs differ from the frozen head. Source trees, Actions attempts and jobs, `run.json`, payload sizes and SHA-256 entries in both manifests agree. Per directory, I also hashed the README, run description and hash manifest separately. Linux study code, dependency lock, variant driver and workflow's variants job match the freeze. Other workflow text and six helper/test files differ. All 31 compared Mac source paths match, and that source included the Linux run unchanged. The Mac freeze had one extra package, `certifi==2026.11.20`. No locked dependency was missing. This verifies consistency, without providing a signed execution attestation.

**Check** `inventory/source.json` and `audit/{run-binding.json,source-comparison.csv,public-hashes.csv,dependencies.json}`.

### Artifact identity

* Fresh `variant-validation.json` is byte-identical to Linux CI. All 12 new model files have different raw hashes. For each, the deterministic `mlProgram` bytes, weights, debug map and MIL text match CI. The entire deterministic protobuf matched after changing **only** the conversion-date field in memory from 26 to 25 December. The executor used UTC+08 for the local calendar. Package manifests agree modulo generated identifiers.
* The raw PyTorch archives differ. Four of five members match per archive. Replacing just the absolute study directory prefix made the remaining export JSON and ATen text match. All comparisons leave raw files intact. The date test is an additional audit check, outside the repository's two-tag identity rule.
* The Mac benchmark consumed B1/B8 from `51841335842-1` and the other ten packages from `51847411597-1`. I verified the recorded package files. Both canonical B models and weights also match the newer Linux B payloads byte for byte. The older B1 Mac comparison against `51841595248-1` matches after normalizing two PyTorch version tags. It has narrower scope than the 12-package audit. Compiled file hashes remain receipts only.

**Check** `audit/artifact-digests.csv`, `artifact-comparisons.csv`, `serialization-checks.csv`, `date-scope.json` and `mac-package-identity.json` under `audit/`. In the comparison CSV, equality of raw SHA-256 values and equality after each named normalization are distinct columns.

### Linux inventory and correctness boundaries

| Item | Direct observation |
|---|---|
| Guest | Debian GNU/Linux 13, kernel 6.18.64, x86_64 little-endian, glibc 2.41. Container detected, KVM VM and hypervisor flag. |
| CPU | AMD EPYC 9V74 80-Core Processor brand. One guest socket, 9 logical CPUs, 9 distinct guest core IDs. Companion inventory affinity 0–8. No per-trial affinity trace or evidence of dedicated physical cores. `lscpu` lacked a sysfs file, so topology came from `/proc/cpuinfo`. |
| Memory | Guest total 10,451,402,752 B. MemAvailable 9,439,363,072 B during the command and 9,725,054,976 B later. No swap. AS, DATA and RSS process limits unlimited. MEMLOCK 8 MiB. Cgroup CPU and memory limit files returned ENOENT. Enforced host caps unknown. |
| Tools | Git 2.56.1, CPython 3.12.16, pip 26.3, PyTorch 2.7.0+cpu, coremltools 9.0, NumPy 2.3.5, PyCryptodome 3.23.0. All 21 locked entries were already installed. Install and pip check succeeded, freeze matched byte for byte. Fresh execution in an existing environment. |
| Counters | No `perf` executable. Disabled user-only event opens on the probing thread returned ENOENT for cycles, instructions, cache references and misses. No privileged probes. |
| Whole command | `variant_study.py` elapsed 288.799 s, peak child RSS 661,468 KiB by `wait4`. Includes graph builds, validation, timing and profiling. |

`test_keccak` compared both API domains to external libraries. `validate.py` checked five steps per round for 1, 3, 8 and 32 rows, reversed ordering, the raw and digest corpora, injected faults, invalid values and row independence. Variant raw outputs used the repository's separate scalar forward-scatter oracle. Domain 0x06 used `hashlib.sha3_256` and 0x01 used PyCryptodome Keccak. The message and raw seeds were 20240205 and 20240206, with schedule seed 20261225. The final batch of eight includes one extra empty filler message. The host handles padding, absorption and completed rows.

The source digests and line ranges are in `audit/method-index.json`. I counted 36 complete raw/two-domain log sequences. Variant eager round-end checkpoints cover the first batch only. The batch-1 reversal and unaffected-row check are vacuous. Encoded outputs were checked at model boundaries. The Linux MIL interpreter validates one-hot convolution structure and uses indexing to evaluate it. Conversion used FP16 ML Program targeting macOS 15 with model loading skipped. Missing `libcoremlpython` messages in the full logs are consistent with this Linux-only scope.

**Check** `receipt.json`, `inventory/guest-{during,after}.json`, `inventory/execution.json`, `audit/corpus.json` and `local/`. The audit reran the repository's tests and inspected their evidence. It introduced no alternative hash implementation.

### Commands and verification

The following shell sequence expresses the recorded commands and working directories. `URL` denotes the public HTTPS clone URL supplied for this repository. The shallow clone contained the requested commit at fetch. The example includes a conditional fetch for later readers if the branch advances. Use a new work directory. The actual launcher captured combined output directly and recorded each child exit separately. The workflow reference is `.github/workflows/research-ci.yml`, job `variants`. All ten recorded Python commands exited 0. The API tests and baseline validation were added to the invocation sequence from the other study gates.

```bash
set -euo pipefail
REV=0e5ea248bae044f908c6766dff07fa61cade7152
if [[ -n "${SSL_CERT_FILE:-}" ]]; then export GIT_SSL_CAINFO="$SSL_CERT_FILE"; fi
git ls-remote "$URL" HEAD refs/heads/main
git -c protocol.version=0 clone --no-checkout --depth 1 --single-branch "$URL" repo
git -C repo cat-file -e "$REV^{commit}" 2>/dev/null || git -C repo fetch --depth 1 origin "$REV"
git -C repo checkout --detach "$REV"
test "$(git -C repo rev-parse HEAD)" = "$REV"
git -C repo status --porcelain=v1 -b
git -C repo checkout-index --all --prefix="$PWD/work/"
export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
export PYTHONHASHSEED=0 PYTHONOPTIMIZE= PYTHONDONTWRITEBYTECODE=1
export PIP_DISABLE_PIP_VERSION_CHECK=1
unset PYTHONPATH
cd work
mkdir -p study/results
(
  cd study
  python -m pip install --only-binary=:all: --extra-index-url https://download.pytorch.org/whl/cpu -r requirements-linux.lock
  python -m pip check
  python -m pip --version
)
python -m pip freeze > study/results/dependencies.txt
python ci/host_inventory.py --output study/results/host-inventory.json
(cd study && python -m unittest -v test_keccak && python validate.py)
PYTHONPATH=ci:study python -m unittest discover -s ci/tests -v > study/results/evidence-selftest.log 2>&1
PYTHONPATH=study python -u ci/variant_study.py --output study/results --graphs study/graphs > study/results/variant-study.log 2>&1
printf 'keccak-evidence-v1\n' > study/evidence-root.txt
python ci/hash_artifacts.py
git -C ../repo status --porcelain=v1 -b
```

Run `sha256sum -c SHA256SUMS` from the extracted evidence directory. This covers every bundled file except the list itself. `local/artifact_sha256.json` is the separate repository-generated manifest for all 91 original outputs, rechecked before packaging. Graph binaries and text, source history, SQLite and private traces are excluded. `local/dependencies.log` retains the freeze bytes. Only the local environment prefix in pip logs was replaced by `<venv>`. `inventory/execution.json` preserves the original byte counts and public log digests. The ZIP contains generated evidence and this README only.
