# Baseline reproduction: 25 December 2026

This release records the initial cross-platform reproduction of the Keccak tensor reconstruction, before accelerator-specific optimization.

| Experiment | Outcome | Evidence |
| --- | --- | --- |
| 2024-era original Rho failure (PyTorch 2.2.0) | Exact TypeError reproduced, scalar control and NIST checks passed | [Job 160260852227](https://github.com/alexeinazarov/keccak-neural-engine/actions/runs/51837653206/job/160260852227) |
| Corrected Linux implementation | All round-stage, full-state and hash API checks passed | [Job 160261339043](https://github.com/alexeinazarov/keccak-neural-engine/actions/runs/51837806370/job/160261339043) |
| Corrected Windows implementation | Equivalent independent checks passed | [Job 160261988328](https://github.com/alexeinazarov/keccak-neural-engine/actions/runs/51838008155/job/160261988328) |

The historical files match commit `a369a6fe96216368cd33b407c25c2d02badb0027` byte for byte. All three CI runs executed the reproducibility harness at `4e59337d5e7b06bcd02febca12c4251557d345d2`. The historical job ran first and reproduced the original code failure; the later jobs validate the reconstructed source. PyTorch 2.2.0 is a contemporaneous release, not a claim that the original environment was identical.

## Downloadable evidence

The archive contains unmodified GitHub Actions job logs, a structured `results.json` extracted from the logs, and a SHA-256 manifest. The test implementations and independent oracles are in the tagged source tree. No physical Neural Engine execution or performance measurements are claimed by these experiments.

The next gates are Core ML conversion and macOS runtime validation, followed by dedicated hardware profiling.
