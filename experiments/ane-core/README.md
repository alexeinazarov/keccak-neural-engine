# Experimental gather-free signed FP16 Keccak cores (W and V)

These are **research candidates**, not replacements for the validated R/C baseline. Astra (26 December 2026) implemented them against frozen `61100c69e71ebc8183a352b94091de1c9d78f8b6`. We preserve the original source identities in `astra-source-manifest.json`; only `compare.py` has a portability adjustment (skip unavailable CPU affinity APIs on macOS, and explicitly report that restriction). No production permutation is modified.

## What changed and why

- Theta: a fixed signed two-tap convolution gathers 11 signed values and an exact absolute-value fold computes parity. All signed intermediate integers stay exactly representable in FP16.
- Rho/Pi: W splits the fixed rotation into two 8-tap selectors, fusing Pi and Chi-neighbor difference. V uses grouped one-hot Rho with a batch-last tensor layout; no dilation.
- Chi/Iota: a signed difference, ReLU and product implement Chi, and a fixed sign multiplication implements Iota.
- Both full 24-round graphs contain 480 input-dependent MIL operations versus 936 for the old gather-free C. W8 reduces **modeled logical** bytes by 25.94%, V8 by 19.88%; neither measures physical traffic. W8 has 7.55x C8's dense MACs.

See [mathematical proof, bounded search and cost model](METHOD.md), [references](SOURCES.md) and [original raw independent evidence](../../results/independent/astra-2026-12-26-61100c6-core/README.md). Original artifact bytes and evidence files are preserved by checksum; `ASTRA-ORIGINAL-SHA256SUMS.txt` is the larger lab manifest (only selected payloads are published here); `publication-manifest.json` binds the actual published subset. No global optimum is asserted.

## Independent CPU results

Median of four session medians, milliseconds per pre-encoded full batch, not per hash. The same-host controls were randomized and all 576 calls had checked outputs. No physical ANE performance measured.

| Batch | P | R | C | W | V |
|---:|---:|---:|---:|---:|---:|
| 1 | 1.318 | 1.618 | 5.098 | 17.376 | — |
| 8 | — | 2.874 | 22.136 | 175.415 | 46.271 |
| 32 | — | 7.626 | 77.084 | 2172.314 | 429.095 |

Astra reported Debian 13, Linux 6.18.64, EPYC 9V74 guest, nine logical CPUs, 10,451,402,752 guest memory bytes, Python 3.12.16 and Torch 2.7.0+cpu. The new GitHub runner results are committed separately by run ID and linked in the repository README after verification. Never infer accelerator placement from guest CPU benchmark speed or MIL counts.

## Reproduction

Run the manual `experimental-linux` or `experimental-macos` gate in GitHub Actions. Locally with the appropriate existing lock installed and Python 3.12, `bash experiments/ane-core/reproduce.sh` creates a fresh scratch directory and writes the generated ordinary evidence into `study/results/ane-core/`, models into `study/graphs/experimental-*`. It will not overwrite previous output. Eager, strict reloaded export and serialized MIL paths use the existing independent oracle and both digest domains. Mac CPU affinity is unavailable and is reported as such. macOS compilation/inference is a separate physical-kit gate; neither Linux nor virtual Mac tests can establish ANE-only execution.
