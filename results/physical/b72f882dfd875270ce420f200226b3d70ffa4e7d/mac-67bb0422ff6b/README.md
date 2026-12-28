# Physical Apple M5 Pro, 28 December 2026

Three independent `pilot` runs of the kit on one physical MacBook Pro (Mac17,9).
**Neural Engine placement: NOT DEMONSTRATED.** No Instruments trace was recorded.
Core ML's plan and the timing differences are consistent with Neural Engine use, but are not proof of it.

## Setup

- Apple M5 Pro, 48 GB RAM, macOS 26.6.2 (25G83), Xcode 27.2 (27B52), SDK 27.2; `kern.hv_vmm_present=0`
- Core ML reports CPU, GPU and Neural Engine devices
- Kit built locally from `b72f882d` with the locked dependencies, `--trace-scope none`
- **On battery power, not AC**, and other applications were not controlled. This departs from the kit's recommended conditions.

| Run | Seed | Cells passed |
|---|---:|---:|
| [`4e499c69`](4e499c69225c417cabe59fe026808b8f/) | 20261226 | 16/16 |
| [`5dc60eb8`](5dc60eb80c584c8f842f7a660fe48d18/) | 20261228 | 16/16 |
| [`9cd83a31`](9cd83a31b8db47ac87a8d4d91a19f5b6/) | 20261229 | 16/16 |

Every cell also passed all 72 exact Swift predictions.

## Timing

Each value is the median of the three per-run medians (64 timed calls each), in microseconds.
The number in the label is the batch size. Per-permutation time is batch latency divided by batch size.
"CPU+NE" is an allowed-device policy, not a measured placement.

| Model | CPU only, batch | CPU+NE, batch | Ratio | CPU+NE, per permutation | Planned device under CPU+NE |
|---|---:|---:|---:|---:|---|
| R8 | 1149 | 510 | 2.3x | 63.7 | NeuralEngine 792/792 ops |
| C8 | 1292 | 241 | 5.4x | 30.1 | NeuralEngine 936/936 ops |
| W8 | 596 | 231 | 2.6x | 28.8 | NeuralEngine 480/480 ops |
| V8 | 1845 | 188 | 9.8x | 23.5 | NeuralEngine 480/480 ops |
| R32 | 5053 | 1569 | 3.2x | 49.0 | NeuralEngine 792/792 ops |
| C32 | 3636 | 430 | 8.5x | 13.4 | NeuralEngine 936/936 ops |
| V32 | 5250 | 304 | 17.3x | 9.5 | NeuralEngine 480/480 ops |
| Control | 56 | 56 | 1.0x | n/a | CPU 30/30 ops |

Control is a small non-Keccak graph. Core ML planned it on the CPU under both policies, and its timing did not change.

## Compared with ordinary CPU code

A separate, informal check on the same Mac used Python `hashlib.sha3_256` on one 13.6 MB message:
about 0.12 us per permutation on a single thread. It is not part of the kit's receipts.
The best CPU+NE result here (V32) is therefore roughly 80 times slower per permutation than ordinary CPU code.

## Validator change

The importer first rejected these receipts because `hw.cpufamily` is `-143893734` on this chip,
while `screen_result.py` accepted only unsigned digits. The accompanying commit allows a minus sign for that one field.
The receipts themselves are unmodified. All other checks passed.
