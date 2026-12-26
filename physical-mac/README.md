# Physical Apple Silicon Keccak research kit

**Status: experimental, no demonstrated physical Neural Engine placement.** This kit binds the exact function/model packages, builds an arm64 Swift executable with public Core ML/Metal APIs, performs independent known-answer validation and records candidate timings and device plan. It does not force placement. CPU+NE is an allowed-unit policy and not an execution attestation.

## Build and run

GitHub's manual physical-kit workflow will build and smoke-test the portable kit on a standard arm64 macOS VM. The attached artifact contains ordinary source, verified models, an arm64 CLI (`bin/probe`), a source/build receipt and complete SHA-256 manifest. GitHub's virtual machine is not a physical ANE validation. Rebuild source with `python physical-mac/build_bundle.py --out NEW_DIRECTORY --source-commit <exact SHA>` from the trusted repository and the pinned macOS requirements installed. Each target Mac compiles `.mlpackage` locally and records the compiler and compiled `.mlmodelc` hashes: compiler and OS specialization matter.

On an Apple Silicon Mac with compatible macOS 15+ and Xcode/Command Line Tools that provide `coremlcompiler` (full Xcode for Instruments), install a trusted native arm64 Python 3.12. Download and unpack the verified release/CI bundle; inspect its source, run without sudo:

```sh
bash run.sh --out "$HOME/keccak-test-01"
```

This creates a private environment and installs the pinned binary-only Python dependencies from the normal package index. For a pre-provisioned locked environment, add `--venv /absolute/path`. No admin elevation, no network upload. GitHub build use `--profile smoke`; default `pilot` tests exact control, R8/C8/W8/V8/V32 on CPU-only and CPU+NE; V32 is a placement pilot, not a matched comparison to R8/C8 (different batch). Full profile adds permitted CPU+GPU/ALL cells. `--trace-template /absolute/path/combined.tracetemplate` opts into a researcher-created Instruments template; built-in diagnostic templates are attempted separately. Individual diagnostic permission prompts are optional and must be approved locally only if desired. Do not disable system security or run the entire kit as root.

## Return the result

The launcher produces one `keccak-test-01.zip` containing allowlisted JSON evidence, source/model/compiled identities, exact per-call receipts, timing rows, plan information, diagnostic index and manifest. Review the archive before sharing. Raw local traces, exported XML, tool logs and the virtual environment may contain personal information: they remain private beside the generated archive. For a strict placement audit, use the separate `mac/review_inputs.py` and `mac/report.py` on a controlled machine, with an independently reviewed, complete, same-process/time-correlated trace plus positive CPU/GPU/ANE controls. Those scripts will report NOT DEMONSTRATED if attribution/coverage is absent, or fail on observed computational fallback. Share additional raw traces only via a deliberate private exchange after inspection. The default result archive never claims that the ANE executed all operations.

Report timing after successful exactness: 72 synchronous Swift predictions (8 warmups including first, 64 timed). Corpus includes 128 raw states, both hash domains, batch-order and per-row mutation checks against the independent scalar oracle. The baseline R8/C8 models are immutable published CI packages. W/V/Control are the original independently validated model bytes; CI must verify them before compiling. The manifest is integrity evidence, not an external signature. For a publishable physical result, independent reviewers should record real hardware/OS/SDK, compare against the pinned model digest, review attribution and repeat on independent device/process sessions; a virtual host or static plan alone cannot qualify.

## Implementation provenance and audit boundaries

The Swift probe and original trace/review concepts come from Astra's 26 December 2026 experimental lab. We adapt the Python device/receipt layer for R/C controls, keep the same exact native prediction semantics, replace the external frozen-checkout setup with a manifest-bound relocatable bundle, automatically create a locked unprivileged venv, and preserve exact safe receipt bytes in the result archive. The scalar-only baseline reference corpus is labeled `scalar_reference`, not a newly executed eager model. A standard-library test exercises rejection of tampered/extra/symlink files and checks that archives exclude private material and preserve byte-level binding. Review the build/source commit and actual distribution bytes before execution. If macOS security policy rejects the unsigned CLI, use a locally reviewed source build rather than disabling the protection. No installation of a privileged service or kernel extension, and no administrator access to this kit's normal execution is requested.
