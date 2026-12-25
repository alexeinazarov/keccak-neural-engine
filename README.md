# Keccak Neural Engine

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

## Research direction

The aim is to characterize execution of exact cryptographic operations on available compute units and establish when offloading is useful, including in combination with other workloads. Accelerator-specific representations, placement, profiling and physical-device measurements are the next experimental stage. Neural Engine execution remains to be verified on Apple hardware.

## Architecture characterization and telemetry

The original binary-tensor graph remains the clean implementation; profiling and alternative representations live in separate experimental modules. See [the research method and telemetry contract](docs/RESEARCH_METHOD.md) for the six exact representation candidates, artifact identity, observed hardware limitations and the evidence required before an accelerator placement or performance claim. The manual `linux-variants` and `macos-characterization` gates commit their source-hash-linked generated files, including raw timings and operation plans where available. Run `bash ci/run_native_probe.sh <new-output-directory>` on an ARM64 Mac after installing the pinned dependencies; the primary outputs include JSON/CSV and a queryable SQLite database.
