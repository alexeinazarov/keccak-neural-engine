# Independent reproduction receipt · 26 December 2026 UTC

Astra, AI-assisted independent run on a hosted Linux guest. No owner hardware and no GitHub job. [Frozen public source](https://github.com/alexeinazarov/keccak-neural-engine/tree/61100c69e71ebc8183a352b94091de1c9d78f8b6) at `61100c69e71ebc8183a352b94091de1c9d78f8b6`, Git tree `d34b74247a75e7e2520439f9e45f7fd57c777744`. Direct Git access, detached HEAD and empty porcelain before and after. The tracked byte aggregate matched for all 419 files in the original and the separate working materialization before and after. No implementation edits. Recorded 04:07:14.707–04:13:11.676 UTC. See `receipt.json` and `inventory/{git,execution}.json`.

**Result.** Four pure API tests, the structural and fault gate, and 15 evidence tests passed. All B/S/P/H/R/C at batches 1 and 8 passed on eager PyTorch, reloaded strict export and the serialized offline MIL evaluator. Each of the 36 paths checked 128 raw states, 87 distinct messages per domain (SHA3-256 suffix 0x06 and legacy Keccak-256 suffix 0x01), reversal and a changed first row against the scalar output. One filler per domain at batch 8. Reversal and unchanged-neighbor checks are vacuous at batch 1. The eager variants have 24 round checkpoints on the example rows. The separate binary graph has five step checks per round at 1/3/8/32, four injected faults and an invalid half-bit. See `local/{hash-api,permutation-validation,evidence-selftest,variant-study}.log`, `local/variant-validation.json` and `corpus.json`. The latter binds the ordered corpus and NIST fixture. This establishes finite functional agreement. Core ML execution and physical ANE placement remain **NOT DEMONSTRATED**.

## Comparable legacy result

Elapsed milliseconds per pre-encoded batch of full permutations, median [Q1, Q3] of 31 warm eager calls per cell. Fixed shapes, three warmups, within-batch shuffled variant order. Quartiles interpolate at (n−1)p. See `local/variant-samples.csv` and `legacy-ns.csv` for ns, tails and counts.

| Variant | Batch 1 | Batch 8 |
|---|---:|---:|
| B | 2.023 [1.853, 2.223] | 7.398 [7.024, 7.725] |
| S | 1.555 [1.426, 1.600] | 6.731 [6.215, 7.178] |
| P | 1.422 [1.299, 1.490] | 4.845 [4.376, 5.225] |
| H | 1.521 [1.368, 1.690] | 4.968 [4.754, 5.748] |
| R | 1.554 [1.462, 1.839] | 3.350 [3.118, 3.557] |
| C | 5.659 [5.261, 5.881] | 25.260 [23.891, 26.048] |

The 372 legacy calls discard their timed result. The above separate correctness gates cover the implementation. PyTorch profiler diagnostics were separate from these intervals. Wall time includes Python, eager operator dispatch, kernels, allocations, output release and scheduling. Padding, packing, oracle, export, Core ML and device activity are outside it.

## Process sessions and queue control

Four new Python processes ran 10 checked warmups and 30 timed trials per variant, batch and input regime. All 2,880 timed calls passed a post-clock exact comparison and digest check. Each six-trial block balanced all six positions. Fixed reuses a tensor, varying preconstructs inputs. Wall surrounds process CPU clock reads. CPU time measures process work, including overhead. Neither measures arithmetic alone. R won all eight batch-8 cells. P won six of eight at batch 1. R8 varying session medians were 3.525, 3.278, 2.922 and 3.119 ms. See `local/benchmark-session-*.json`, `local/benchmark-sessions.csv`, `sessions-ns.csv` and `rank.csv`. Session is the replication unit.

The single-server CPU queue control offered 384 batches of eight across three routes, two modes and two rates. 342 completed exactly (2,736 digests), 42 queue-full without digest. All rejections were bounded asynchronous, C at 100/s had 24, C at 20/s had 9 and R at 100/s had 9. Responses span scheduled offer through service completion. Verification follows service. Queue depth is a pre-insertion snapshot. See `local/dispatcher-cpu-*` and `dispatcher-ns.csv`. This is a fixed workload with offered dates, no adaptive scheduling or energy experiment.

## Environment

Debian 13, Linux 6.18.64 x86-64, AMD EPYC 9V74 guest identification, KVM and container indicators. One guest socket, nine visible core IDs and nine logical CPUs. Initial affinity 0–8, session workers restricted to vCPU 0. No exclusive allocation established. Guest RAM 10,451,402,752 B, initially available 9,741,815,808 B, swap zero. AS, DATA and RSS process limits unlimited, locked memory 8,388,608 B. Cgroup CPU and memory limit files inaccessible (ENOENT), actual effective limits unknown. `lscpu` failed due to missing sysfs topology, so the topology is from procfs. No perf executable. Unprivileged PMU events returned ENOENT for cycles, instructions, cache references and misses, including 192 session diagnostics. No physical traffic, energy or frequency claims. See `inventory/guest-*.json`, `local/host-inventory.json` and session metadata.

Python 3.12.16, Torch 2.7.0+cpu, coremltools 9.0, NumPy 2.3.5, pycryptodome 3.23.0. All pinned packages already present, no lock discrepancies. Full freeze in `local/dependencies.log`. CT native proxy warnings are expected here. See `inventory/execution.json` for every command, time, return code, output digest and individual process measurements.

## Replay in a fresh directory

Use CPython 3.12 and a fresh virtual environment. The recipe works on a new copy. Keep the Git tree pristine. Paths are relative to the shell's working directory. The supplied receipt is already complete.

```bash
set -euo pipefail
git clone --no-checkout https://github.com/alexeinazarov/keccak-neural-engine.git repo
git -C repo checkout --detach 61100c69e71ebc8183a352b94091de1c9d78f8b6
git -C repo status --porcelain=v1 -b
mkdir work
git -C repo checkout-index --all --prefix="$PWD/work/"
python3.12 -m venv venv
source venv/bin/activate
cd work
export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 PYTHONHASHSEED=0
export PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE=
mkdir -p study/results
(cd study && python -m pip install --only-binary=:all: --extra-index-url https://download.pytorch.org/whl/cpu -r requirements-linux.lock && python -m pip check && python -m pip --version)
python -m pip freeze >study/results/dependencies.txt
python ci/host_inventory.py --output study/results/host-inventory.json
(cd study && python -m unittest -v test_keccak && python validate.py)
PYTHONPATH=ci:study python -m unittest discover -s ci/tests -v
PYTHONPATH=study python -u ci/variant_study.py --output study/results --graphs study/graphs
PYTHONPATH=study python -u ci/benchmark_sessions.py --output study/results --sessions 4 --trials 30 --warmup 10
PYTHONPATH=study python -u ci/dispatcher_cpu_probe.py --output study/results --count 32 --rates 20 100 --capacity 4
python ci/hash_artifacts.py
git -C ../repo status --porcelain=v1 -b
```

All 13 logged commands exited 0. The independent wrapper also called the repository hash helper once before the sessions. A tuple versus JSON list check in that wrapper stopped it at this boundary, exit 1. The type check was fixed outside the repository. Only the remaining stages were started, and the final hash helper ran after them. No timed workload was repeated. This recipe omits the interim hash and wrapper interruption. Logs were captured separately. Virtual-environment prefixes in pip logs were replaced with `<venv>`. The generated benchmark artifacts are indexed in `local/artifact_sha256.json`, including the graph files which are deliberately outside this compact receipt. Hashes of locally generated packages can differ across builds due to package identifiers and metadata. No private histories or Git history included.

Verify from this directory with `sha256sum -c SHA256SUMS` and `sha256sum -c FROZEN.sha256`. The latter identifies the original evidence snapshot sealed before the experiments. The former also covers derived tables and this README. The companion experiment bundle contains the independent audit code and cross-run comparisons.
