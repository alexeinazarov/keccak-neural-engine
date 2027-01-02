# Keccak Neural Engine

**One repeatable procedure, not a universal recording file.** This is supervised research. Calibrate on the actual Mac and toolchain with known controls, then review the evidence before testing any target. A successful build, a recording template or a hosted pass cannot establish ANE-only execution. [Read the calibration procedure and stop conditions](docs/recorder-calibration.md).

### Helping with an M5 Pro?

[Start here: one short guide for the volunteer and their AI](docs/m5-volunteer.md). **Preparation only** until the project owner supplies the reviewed commit on `main` and the Mac owner agrees. The intended single entry point after checkout is `bash "physical-mac/Start Research.command"`. The operator need not run individual stages or interpret traces. No results go to Git.

### Physical M5 Pro strict-placement pilot (28 December 2026)

Many thanks to [@pirajoke](https://github.com/pirajoke/keccak-neural-engine) for the substantial physical-device testing, hardware-identification correction, and careful preservation of experimental results on an M5 Pro. The [original strict-run contribution](https://github.com/pirajoke/keccak-neural-engine/commit/48e2aa5a9ac11901d461530416dcada90c9050fc) used the [frozen source `b72f882d`](https://github.com/alexeinazarov/keccak-neural-engine/tree/b72f882dfd875270ce420f200226b3d70ffa4e7d). Control, W8 and V32 each reported 72/72 exact native predictions. Warm untraced median prediction durations for W8 and V32 were 240.1045 and 308.6875 µs per batch, respectively. The contributor reported model-labelled Neural Engine intervals in all 32 traced calls for each target; exclusive execution of all 24 Keccak-f[1600] rounds on the ANE remains **not demonstrated**. The report below distinguishes observed correctness, conditional attribution and experimental limitations.

[Scientific pilot report and public-receipt recalculation](results/physical/m5-pro-pilot-2026-12-28/README.md).

This project began in January 2024 in response to an Apple internship proposal, "Implementation of cryptographic primitives on ML dedicated computational units." The research question was whether cryptographic primitives could be executed on dedicated computational units, such as the Apple Neural Engine or GPU, instead of the main CPU.

The approach explored here is to express Keccak/SHA-3 as neural-network-compatible vector arithmetic. The initial experiments developed a NumPy Keccak-f permutation. On 1 February 2024, Alexey Nazarov proposed encoding each bit as a separate 0/1 tensor element and replacing Boolean operations with tensor arithmetic for JIT/Core ML. Subsequent byte-based experiments encountered a PyTorch limitation in per-lane rotation on 5 February 2024.

This historical snapshot preserves three source excerpts recovered from six dated posts. The complete final 2024 PyTorch file has not been recovered; these are the surviving experiments, including the final documented Rho obstacle. The code is retained unchanged, with the original dates and SHA-256 hashes in `historical/manifest.json`. Development has included AI assistance.

The work resumed in December 2026 to resolve the outstanding implementation obstacle, reproduce the results and explore execution of cryptographic primitives on dedicated accelerator hardware.

## Corrected tensor implementation (December 2026)

The revived implementation resolves the Rho obstacle with fixed index selection fused with Pi, replacing the unsupported per-lane tensor shift passed to `torch.roll`. Keccak-f[1600] runs through 24 rounds of exact binary-valued FP16 arithmetic: XOR is `abs(a-b)`, AND is multiplication, and NOT is `1-a`.

The main files are:

- `study/graph.py`: the vector-arithmetic permutation.
- `study/rho.py`: the fixed Rho mapping.
- `study/keccak.py`: standalone SHA3-256 and legacy Keccak-256 CPU entry points. Message framing is performed on the host; bit packing, absorption and digest unpacking use Torch tensor arithmetic.

The implementation is a 2026 reconstruction of the earlier approach, preserving the surviving historical source unchanged.

## Reproduce the results

With Python 3.12 and the pinned CPU dependencies from the workflow installed:

```sh
cd study
python -c "from keccak import sha3_256; print(sha3_256(b'abc').hex())"
python -m unittest -v test_keccak
python validate.py
```

The independent test suite covers intermediate round states, both hash domains, boundary and multi-block messages, and deliberate fault rejection. The raw permutation also supports strict PyTorch export and Core ML conversion. GitHub Actions provides manually selected historical replay, Linux, Windows, conversion and macOS runtime checks. The historical replay executes the unchanged 5 February 2024 Rho excerpt against [PyTorch 2.2.0](https://dev-discuss.pytorch.org/t/pytorch-2-2-0-general-availability/1851), a contemporaneous release; the exact original environment is unknown. The reproduced exception is an expected result, checked alongside a successful scalar-shift control.

## Baseline reproduction evidence

The [research results](results/README.md), beginning with the [25 December 2026 baseline](results/baseline-2026-12-25/README.md), include all three GitHub Actions job logs, a structured results file, SHA-256 checksums and links to the exact jobs. The historical replay and corrected Linux/Windows tests ran on the tagged source commit; the evidence was subsequently committed as ordinary files without changing the historical or implementation source. Subsequent owner-triggered CI runs create their own Git-tracked result directory and commit.

## Independent Linux reproduction (25 December 2026 UTC)

Astra, an AI-assisted independent reviewer, reproduced the unmodified [frozen revision `0e5ea248`](https://github.com/alexeinazarov/keccak-neural-engine/tree/0e5ea248bae044f908c6766dff07fa61cade7152) on a hosted AMD EPYC 9V74 guest (9 visible logical CPUs, 10,451,402,752 B guest-reported RAM; host allocation unknown). This was not the owner's physical hardware. All four hash API tests, six evidence tests and twelve variant/batch correctness configurations passed, including strict reloaded PyTorch export and offline serialized Core ML checks. The independent run produced 372 randomized, pre-encoded eager CPU measurements using the existing workflow and locked dependencies.

The [complete dated review and reproduction receipt](results/independent/astra-2026-12-25-0e5ea248/README.md), [raw timings](results/independent/astra-2026-12-25-0e5ea248/local/variant-samples.csv), [hardware inventory](results/independent/astra-2026-12-25-0e5ea248/inventory/guest-during.json), [profiler data](results/independent/astra-2026-12-25-0e5ea248/local/variant-torch-profiler.json) and [52-file SHA-256 manifest](results/independent/astra-2026-12-25-0e5ea248/SHA256SUMS) are retained as ordinary files, separately from [GitHub Linux CI run 51847411597](results/runs/51847411597-1/README.md) and [native macOS VM run 51848090773](results/runs/51848090773-1/README.md).

Median warm, pre-encoded eager CPU latency (ms per 24-round permutation batch; 31 trials per cell):

| Variant | Astra EPYC B1 | CI Xeon B1 | Astra EPYC B8 | CI Xeon B8 |
|:---:|---:|---:|---:|---:|
| B | 2.067 | 1.265 | 5.938 | 3.727 |
| S | 1.544 | 1.038 | 5.695 | 3.430 |
| P | 1.631 | 0.981 | 4.114 | 2.565 |
| H | 1.613 | 1.040 | 4.338 | 2.692 |
| R | 1.659 | 1.274 | 2.758 | 2.035 |
| C | 7.108 | 3.858 | 20.464 | 5.443 |

R led at B8 on both hosts for this prepared workload. Batch-1 rankings varied, and different convolution kernels were observed. These timings do not establish hardware-instruction counts, digest throughput, physical GPU/ANE placement or a chip-to-chip comparison with native Core ML. The review identifies further measurement work: independent sessions and temporal/order controls, better trace coverage, matched dispatcher routes, and co-execution experiments. The independent evidence is published **before** any benchmark or instrumentation corrections, so later runs can be compared explicitly with this baseline. The new generated model binaries are not included; their recorded digests and audit receipts are retained.

## Independent Linux replication (26 December 2026 UTC)

Astra independently reproduced the corrected measurement revision [`61100c6`](https://github.com/alexeinazarov/keccak-neural-engine/tree/61100c69e71ebc8183a352b94091de1c9d78f8b6) on a hosted AMD EPYC 9V74 guest (9 visible logical CPUs, 10,451,402,752 B guest RAM, Debian 13, Linux 6.18.64, Python 3.12.16, Torch 2.7.0+cpu). This is an AI-assisted reproduction, not the owner's physical machine. All 12 variant/batch correctness configurations and 2,880/2,880 session calls passed; 342/384 dispatcher batches completed exactly and 42 were explicitly rejected because the queue was full. The 372 ordinary timings use the same 31-trial protocol as the earlier runs.

| Variant | Astra EPYC B1 | CI EPYC B1 | CI Xeon B1 | Astra EPYC B8 | CI EPYC B8 | CI Xeon B8 |
|:---:|---:|---:|---:|---:|---:|---:|
| B | 2.023 | 1.673 | 1.363 | 7.398 | 6.050 | 3.884 |
| S | 1.555 | 1.384 | 1.149 | 6.731 | 5.674 | 3.523 |
| P | 1.422 | 1.235 | 1.045 | 4.845 | 4.056 | 2.608 |
| H | 1.521 | 1.307 | 1.119 | 4.968 | 4.190 | 2.745 |
| R | 1.554 | 1.507 | 1.272 | 3.350 | 2.658 | 2.083 |
| C | 5.659 | 4.439 | 3.754 | 25.260 | 18.044 | 5.503 |

Median warm pre-encoded eager CPU latency, ms per 24-round permutation batch; not digest throughput or native accelerator latency. CI EPYC: [51868244695-1](results/runs/51868244695-1/README.md), source `8ac9cac`. CI Xeon: [51878001130-1](results/runs/51878001130-1/README.md), source `79ad87c`, computational and benchmark source identical to `61100c6`. The two independent hosts and virtualization environments differ; the timings are not controlled hardware comparisons. Each of the 2,880 input/output hash pairs agrees with both published CI runs. The production permutation was unchanged.

[Complete dated baseline receipt](results/independent/astra-2026-12-26-61100c6/README.md), [raw legacy timings](results/independent/astra-2026-12-26-61100c6/local/variant-samples.csv), [session timings and digests](results/independent/astra-2026-12-26-61100c6/local/benchmark-sessions.csv), [hardware inventory](results/independent/astra-2026-12-26-61100c6/inventory/guest-complete.json) and [checksums](results/independent/astra-2026-12-26-61100c6/SHA256SUMS). The [separate Dot verification receipt](results/independent/astra-2026-12-26-61100c6-dot-audit.md) records independent reconciliation of raw rows and frozen source identity. The corrected [Mac VM run](results/runs/51875876369-1/README.md) verified native Core ML correctness and telemetry on an Apple M1 Virtual guest; no ANE was exposed. Physical ANE-exclusive execution remains unverified.

## Research direction

The aim is to characterize execution of exact cryptographic operations on available compute units and establish when offloading is useful, including in combination with other workloads. Accelerator-specific representations, placement, profiling and physical-device measurements are the next experimental stage. Neural Engine execution remains to be verified on Apple hardware.

## Architecture characterization and telemetry

The original binary-tensor graph remains the clean implementation; profiling and alternative representations live in separate experimental modules. See [the research method and telemetry contract](docs/RESEARCH_METHOD.md) for the six exact representation candidates, artifact identity, observed hardware limitations and the evidence required before an accelerator placement or performance claim. The manual `linux-variants` and `macos-characterization` gates commit their source-hash-linked generated files, including raw timings and operation plans where available. Run `bash ci/run_native_probe.sh <new-output-directory>` on an ARM64 Mac after installing the pinned dependencies; the primary outputs include JSON/CSV and a queryable SQLite database.

## Experimental gather-free alternatives (26 December 2026)

[Astra W/V research and replay instructions](experiments/ane-core/README.md), [raw independent evidence and exact model packages](results/independent/astra-2026-12-26-61100c6-core/README.md). W and V reduce input-dependent MIL operations from 936 (C) to 480, but lose on the measured Linux CPU. They remain experimental; the unchanged R/C controls and the physical placement question are distinct. GitHub manual experimental gates publish independent matched measurements with hardware inventories.

### Matched Linux and macOS comparison (26 December 2026)

Astra's independent W/V measurements, two GitHub Linux replications and one macOS VM replication use the same frozen numerical code, randomized trial schedule and state corpus. All 576 trial identities and exact input/output hashes agree across all four runs. Five candidate models pass eager Torch, strict reloaded export and offline serialized MIL. All six model weights, operation lists and normalized package manifests agree. Mac model protobufs differ from Linux solely through two `+cpu` Torch version metadata suffixes (8 bytes); a read-only wire-level comparison verifies exact equality after that narrowly defined normalization. Original model hashes are retained.

Median warm eager CPU latency, ms per pre-encoded 24-round permutation batch (median of four separately started process medians):

| Batch | Core | Astra EPYC 9V74 | First CI EPYC 9V45 | Repeat CI EPYC 9V45 | CI M1 Virtual |
|---:|:---|---:|---:|---:|---:|
| 1 | C | 5.098 | 3.492 | 3.222 | 3.042 |
| 1 | P | 1.318 | 0.853 | 0.776 | 1.037 |
| 1 | R | 1.618 | 1.104 | 1.012 | 1.171 |
| 1 | W | 17.376 | 11.405 | 10.499 | 9.640 |
| 8 | C | 22.136 | 13.760 | 12.577 | 11.275 |
| 8 | R | 2.874 | 1.796 | 1.608 | 1.925 |
| 8 | V | 46.271 | 22.923 | 21.068 | 19.643 |
| 8 | W | 175.415 | 125.835 | 116.493 | 96.037 |
| 32 | C | 77.084 | 48.030 | 43.879 | 44.701 |
| 32 | R | 7.626 | 3.860 | 3.453 | 5.588 |
| 32 | V | 429.095 | 215.882 | 198.148 | 118.930 |
| 32 | W | 2172.314 | 1167.524 | 1079.471 | 941.157 |

Astra uses EPYC 9V74; both GitHub guests report EPYC 9V45 with identical OS, runner image, guest resources and library versions. The repeat is 7.4–10.5% faster without changing the numerical code; W32 also has one markedly slower process. All ranks are stable within each batch, and the dense gather-free W/V implementations are slower than R/C on these guest CPUs. The macOS guest has 3 visible cores, 7 GiB RAM, macOS 15.8.3, Xcode 16.4; its W/V timings are generally lower than the Linux guests but R/P are slower than both GitHub Linux repeats. This is a separate host-and-software configuration, not controlled processor performance or native ANE timing. Full results: [first GitHub run](results/runs/51936250389-1/README.md), [repeat](results/runs/51941232784-1/README.md), [Mac attempt 3](results/runs/51937663366-3/README.md), [technical replication audit](docs/WV_LINUX_REPLICATION.md). The audit includes source identities, all timing/allocator warnings, profile limitations, normalized model comparisons and exact reproducible checks.

### Physical-device study (next stage)

The [portable Mac research kit](physical-mac/README.md) supports independently operated forks, multiple anonymously tagged devices and immutable source/model-bound result receipts. It builds an auditable native arm64 CLI and model packages, validates exact outputs, collects compute-plan and trace evidence and returns one checksummed results archive. The [versioned experimental preview](https://github.com/alexeinazarov/keccak-neural-engine/releases/tag/mac-kit-v0.1.0) is compiled and independently checksum-verified. The corrected [macOS 26 VM run](results/runs/51951344621-1/README.md) passed Control and W8 (72/72 exact native predictions each), and W8 passed 128 raw states, 87 messages in each hash domain and eight row mutations. See the [native kit validation record](docs/PHYSICAL_KIT_VALIDATION.md) for the failed initial attempt, the corrected bridge boundary, the actual timing and hardware, and the complete distribution audit. The [26 December independent release audit and replay](results/independent/astra-2026-12-26-mac-kit-audit/README.md) confirmed numerical correctness but identified important receipt, privacy, and placement-interpretation weaknesses. The [v0.2.0 supervised prerelease](https://github.com/alexeinazarov/keccak-neural-engine/releases/tag/mac-kit-v0.2.0) addresses those findings and adds a double-click DMG launcher with distinct strict and adaptive policy cohorts. Download `keccak-mac-kit.dmg` and its SHA-256 checksum from the release. Both independent native macOS 15 build attempts passed the mounted-image smoke and launcher preflight; the v0.1.0 preview is not recommended for wider unattended recruitment. The strict acceptance criteria distinguish actual ANE-exclusive computation from host-side framing and any CPU/GPU fallback. The virtual macOS CI gates verify build/runtime compatibility, not physical ANE placement.


### Native distribution replication (26 December 2026)

Both [attempt 1](results/runs/51987536319-1/README.md) and [attempt 2](results/runs/51987536319-2/README.md) tested frozen source `2efd562d2e9b63655be59d9877ad5ebb5a21d57e` with standard hosted arm64 macOS. Each reported an Apple M1 Virtual guest, 3 visible logical CPUs, 7 GiB RAM, macOS 15.8.3 (24H241), Xcode 16.4 (16F6), CPU and GPU available; no exposed ANE. Each passed all 144 exact native predictions, W8's 128 raw states, 87 messages in each hash domain, and eight row mutations, as well as relocated ZIP, read-only DMG and launcher preflight checks.

| Attempt | Control median (ms) | W8 median (ms per batch of eight) |
|---|---:|---:|
| 1 | 0.475459 | 5.104667 |
| 2 | 0.898916 | 5.624584 |

The executable, all model specifications and weights, and all numerical test fingerprints were identical between builds; Core ML generated different manifest UUIDs in the R32 and C32 packages, so complete package and distribution checksums differ. The exact artifact identities and results of each run are retained. The downloadable release uses attempt 2. These are native CPU-only VM timings, not physical ANE results or a controlled comparison with the earlier macOS 26 VM. See [validation and distribution record](docs/PHYSICAL_KIT_VALIDATION.md).

The prerelease requires native Apple Silicon macOS 15+, native Python 3.12 and developer tools; it is not Developer ID notarized. The CI launcher preflight is not a browser-download/Finder Gatekeeper test. Start with a supervised physical pilot. If a download does not open or the launcher does not produce a report, report that first step as a usability outcome, not a hardware result. No participant data are automatically uploaded.
