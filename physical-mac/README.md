# Physical Apple Silicon Keccak research kit

## Optional, separate diagnostics (not placement evidence)

- [PID-scoped CPU control and wall/monotonic clock geometry](tools/PID_CONTROL.md):
  a manually selected `pid_control_diagnostic` mode in **Build and verify physical
  Mac research kit (manual)** runs only this hosted CPU-only control. The ordinary
  build and repository publication jobs are disabled in this mode on every ref,
  including main. Only bounded diagnostic JSON is retained as a workflow artifact:
  aggregate counts, translated relative clock intervals (no epoch or boot-time
  origins), and two optional read-only system clock metadata snapshots, not raw
  unified logs or PID strings. The system reads never modify clocks or enable
  logging; they cannot identify cause or correct event timestamps. A green
  diagnostic additionally requires all ten clock
  clusters (forty validated samples), the unchanged endpoint checks, and the
  constant-offset wall/continuous consistency checks. Missing or contradictory
  middle evidence is a failure, even if the original endpoint diagnostic passed.
  With the mode unchecked, the existing workflow is unchanged.
  The same memory-only CPU control and strict check can run on a supervised Apple
  Silicon Mac (macOS 15+, Python 3.10+; Python 3.12 matches CI, Xcode command-line
  tools), with explicit consent and a new private output folder:

  ```sh
  python3 -B physical-mac/tools/strict_pid_clock_series.py --consent-pid-log --local-out "$HOME/pid-clock-review-01"
  ```

  This command does not run Instruments, the target model, or a release check.
  Do not mistake a green CPU control for a physical ANE result.
- [Duration-only forecast replay](tools/DURATION_SHADOW.md): a standalone offline
  command for existing verified receipts or a supplied duration stream. It neither
  records nor launches predictions and cannot alter the strict placement gate.

**Validation scope:** the two diagnostics do not establish Neural Engine ownership,
exclusive placement, raw-event completeness or operation mapping. Portable tests
validate parsing, numerical logic, simulated lifecycle and workflow refusal
contracts; hosted/native Apple execution must be commissioned separately.

**Status: experimental, no demonstrated physical Neural Engine placement.** This kit binds the exact function/model packages, builds an arm64 Swift executable with public Core ML/Metal APIs, performs independent known-answer validation and records candidate timings and device plan. It does not force placement. CPU+NE is an allowed-unit policy and not an execution attestation.

## Build and run

GitHub's manual physical-kit workflow will build and smoke-test the portable kit on a standard arm64 macOS VM. Select `macos-15` or `macos-26` as the standard runner label. The native CLI and newly exported models keep a macOS 15 minimum deployment target; the newer build host does not change it. This does not substitute for testing the distribution on the supported physical Macs. The attached artifact contains ordinary source, verified models, an arm64 CLI (`bin/probe`), a source/build receipt and complete SHA-256 manifest. GitHub's virtual machine is not a physical ANE validation. Rebuild source with `python physical-mac/build_bundle.py --out NEW_DIRECTORY --source-commit <exact SHA>` from the trusted repository and the pinned macOS requirements installed. Each target Mac compiles `.mlpackage` locally and records the compiler and compiled `.mlmodelc` hashes: compiler and OS specialization matter.

On an Apple Silicon Mac with compatible macOS 15+ and Xcode/Command Line Tools that provide `coremlcompiler` (full Xcode for Instruments), install a trusted native arm64 Python 3.12. Download and unpack the [verified experimental preview v0.1.0](https://github.com/alexeinazarov/keccak-neural-engine/releases/tag/mac-kit-v0.1.0) (or a separately verified CI bundle); compare the ZIP SHA-256 with the accompanying checksum and published [build receipt](../results/runs/51951344621-1/README.md). Inspect its source, run without sudo:

```sh
bash run.sh --out "$HOME/keccak-test-01"
```

This creates a private environment and installs the pinned binary-only Python dependencies from the normal package index. For a pre-provisioned locked environment, add `--venv /absolute/path`. No admin elevation, no network upload. GitHub build use `--profile smoke`; default `pilot` tests exact control and R8/C8/W8/V8 plus R32/C32/V32 on CPU-only and CPU+NE, allowing matched same-batch comparisons. Full profile adds W1/W32 and permitted CPU+GPU/ALL cells. `--trace-template /absolute/path/combined.tracetemplate` opts into a researcher-created Instruments template; built-in diagnostic templates are attempted separately for Control, R8, C8, W8 and V32 by default (CPU+NE). `--trace-scope all` requests diagnostics for every CPU+NE cell; `--trace-scope none` isolates untraced timing. Individual diagnostic permission prompts are optional and must be approved locally only if desired. Do not disable system security or run the entire kit as root.

## Return the result

The launcher produces one `keccak-test-01.zip` containing allowlisted JSON evidence, source/model/compiled identities, exact per-call receipts, timing rows, plan information, diagnostic index and manifest. Review the archive before sharing. Raw local traces, exported XML, tool logs and the virtual environment may contain personal information: they remain private beside the generated archive. For a strict placement audit, use the separate `mac/review_inputs.py` and `mac/report.py` on a controlled machine, with an independently reviewed, complete, same-process/time-correlated trace plus positive CPU/GPU/ANE controls. Those scripts will report NOT DEMONSTRATED if attribution/coverage is absent, or fail on observed computational fallback. Share additional raw traces only via a deliberate private exchange after inspection. The default result archive never claims that the ANE executed all operations.

Report timing after successful exactness: 72 synchronous Swift predictions (8 warmups including first, 64 timed). Corpus includes 128 raw states, both hash domains, batch-order and per-row mutation checks against the independent scalar oracle. The baseline R8/C8 models are immutable published CI packages. R32/C32 are freshly exported from the unchanged baseline source and must match the independent scalar corpus through eager, reloaded export and offline MIL before bundling. W/V/Control are the original independently validated model bytes; CI must verify them before compiling. The manifest is integrity evidence, not an external signature. For a publishable physical result, independent reviewers should record real hardware/OS/SDK, compare against the pinned model digest, review attribution and repeat on independent device/process sessions; a virtual host or static plan alone cannot qualify.

## Implementation provenance and audit boundaries

The Swift probe and original trace/review concepts come from Astra's 26 December 2026 experimental lab. We adapt the Python device/receipt layer for R/C controls, keep the same exact native prediction semantics, replace the external frozen-checkout setup with a manifest-bound relocatable bundle, automatically create a locked unprivileged venv, and preserve exact safe receipt bytes in the result archive. The scalar-only baseline reference corpus is labeled `scalar_reference`, not a newly executed eager model. A standard-library test exercises rejection of tampered/extra/symlink files and checks that archives exclude private material and preserve byte-level binding. Review the build/source commit and actual distribution bytes before execution. If macOS security policy rejects the unsigned CLI, use a locally reviewed source build rather than disabling the protection. No installation of a privileged service or kernel extension, and no administrator access to this kit's normal execution is requested.

## Controlled physical repetition and additional diagnostics

Record the exact Mac chip, OS build, compiler/SDK and available Core ML devices reported by the kit. Use a fresh directory and a different predeclared seed for each independent process/host repetition, e.g. `bash run.sh --out "$HOME/keccak-test-02" --seed 20261227 --trace-scope none`. Keep ordinary AC-powered foreground conditions and note low-power mode, thermal state, OS updates, external activity or interruption. Do not select or exclude hosts after seeing performance except for a predeclared failed exactness/runtime gate; preserve negative results. Report latency per full pre-encoded batch, throughput only with its batch size and exact call scope, and compare within matched host first.

For energy research, use the installed macOS `powermetrics --help` and Xcode Instruments template inventory to establish supported sampling on that particular chip/OS. Only an explicitly consenting operator should run a permitted diagnostic requiring administrator privileges, separate from the unprivileged model process. Record synchronized idle and workload windows, candidate and device controls, sampling interval and missing counters; do not infer per-operation or per-hash Joules from one whole-machine sample. Raw system-wide trace/power outputs may contain unrelated process names and must be reviewed before sharing. Missing counters or trace attribution are reported as unavailable; they must never be treated as zero activity. The current pilot does not estimate energy or claim full physical hardware counter access.

## Independent laboratory and multi-Mac participation

Choose either a locally built kit (preferred for auditability) or the checksum-identified compiled bundle from a successful GitHub kit gate/release. Neither route requires a paid Github runner or administrator privileges for ordinary computation. The bundle contains the native executable, models and pinned host-side Python launcher; it is not a single dependency-free executable. The native CLI is built for arm64/macOS 15+ and each physical Mac compiles its own Core ML packages.

1. Fork `alexeinazarov/keccak-neural-engine` into your own GitHub account and clone your fork. Checkout the exact source revision named by the verified kit build or release, not an arbitrary changing `main` branch.
2. Install trusted native arm64 Python 3.12 and Xcode or appropriate command-line developer tools. To build from the clean clone, run `bash physical-mac/build_local.sh "$HOME/keccak-kit-01"`. This installs pinned binary packages in a separate local environment and produces a checksummed kit outside the repository. A downloaded kit instead requires verifying the published ZIP checksum and its internal manifest before running.
3. The launcher automatically creates a random anonymous local installation tag, e.g. `mac-0123456789ab`, and stores it in a private local configuration file to group repeats. It does not derive the tag from any device identifier. Use a new output directory for each run. A separate random run ID is always generated. Example using the locally built environment:

```sh
bash "$HOME/keccak-kit-01/run.sh" --out "$HOME/keccak-run-01" \
    --venv "$HOME/keccak-kit-01.env"
bash "$HOME/keccak-kit-01/run.sh" --out "$HOME/keccak-run-02" \
    --venv "$HOME/keccak-kit-01.env" --seed 20261227
```

A different Mac automatically generates a different tag; if you copy a local configuration to another machine, generate a fresh random tag or use `--device-tag` with a different random twelve-hex-digit value. Keep the same tag for repeated measurements of one device, and a different predeclared seed for intended independent process repetitions. The tool does not generate tags from a hardware fingerprint or inspect an account identifier.

4. Keep incoming ZIPs private. Stage in a disposable local clone with the independently authenticated matching kit. Matching hashes do not authenticate the submitter or prove device execution. Check every field and the complete schedule before considering publication. Import it from your clone with the standard-library verifier; it checks every manifest digest, safe path, source identity, model/CLI/host bindings and exact timing-vector receipts before writing ordinary files. It does **not** make a network request or commit/push for you.

```sh
python3 physical-mac/import_result.py "$HOME/keccak-run-01.zip" --repo . --trusted-kit "$HOME/keccak-kit-01"
# Use the exact path printed by the importer, then review and publish deliberately:
git add results/physical/<source-commit>/<device-tag>/<run-id>
git commit -m "Record physical Mac research run"
git push origin HEAD
```

Every result directory uses the full tested source SHA, anonymous device tag and random run ID. There is no shared mutable index, no overwriting, and no need to change the upstream/main implementation merely to add results. A participant can share their fork's result-directory link or return the original archive privately; multiple devices and repeated measurements remain separate. A failed gate is also retained with its exact status. For cross-fork comparison, use the same release/source and compare matching model hashes, batch, policy, seed, exactness and uninstrumented timing scope. A local Git source object is not proof of hardware identity or externally authenticated attestation. Do not equate reported compute policy, static plan, or this public receipt with physical ANE-exclusive execution; that still requires independent raw trace review.

### Technical inventory and manufacturing provenance

The default requests all supported allowlisted fields, without prompting participants to choose the technical inventory: chip and machine model, logical/physical cores, performance levels and available cache/page sizes, RAM, reported GPU capabilities, Core ML device classes and [reported Neural Engine core count](https://developer.apple.com/documentation/coreml/mlneuralenginecomputedevice/totalcorecount) when exposed (absence is not zero physical cores), OS/build, Xcode/Swift/SDK, pinned runtime dependencies, compile/model hashes, exactness and timing. It uses public [`sysctl` capability selectors](https://developer.apple.com/documentation/kernel/1387446-sysctlbyname/determining_system_capabilities) and a strictly filtered [System Information report](https://support.apple.com/guide/system-information/welcome/mac). Apple's system report also contains information unrelated to this research, including device identifiers. The hardware/display categories are filtered in memory, and unfiltered output is neither saved nor uploaded by the launcher; never upload the complete report. No username, hostname, serial number, device UUID, network addresses, home-directory path, connected peripheral names or arbitrary raw logs are requested for publication.

Device-specific wafer fabrication date/location, packaging and Mac assembly details are **not inferred** from model name or serial number. Where reliably known, supply a small JSON file with documented or participant-reported nonidentifying manufacturing fields; every field is present in `run.json`, with unknowns as JSON `null`. Example template (fill known fields only):

```json
{
  "model_introduction_year": null,
  "chip_fabrication_month": null,
  "chip_fabrication_country": null,
  "chip_process_designation": null,
  "chip_packaging_country": null,
  "mac_assembly_month": null,
  "mac_assembly_country": null,
  "source": null
}
```

Pass `--hardware-provenance /path/to/provenance.json` if you have reliable information. Dates are `YYYY-MM`, countries ISO two-letter codes, source either `participant-reported` or `public-documentation`. For example a documented chip process-node designation is not a measured physical transistor dimension; do not impute factory location, date or node from an undocumented guess. The path to this local file is not recorded. Review JSON before sharing; optional raw trace exports and unfiltered tool logs are retained locally and excluded from the standard public receipt. A public fork's account attribution is inherently visible on GitHub; participants who prefer not to publish their account can return the anonymous archive privately instead.


## Volunteer distribution (v0.2 candidate)

**Download the versioned DMG once the native build has passed and its release checksum is published.** The current v0.1.0 ZIP is the historical experimental preview and should not be used for broad recruitment. The DMG packages the native probe, verified model packages and host launcher, not a stand-alone binary without dependencies. It is not a notarized Developer ID application; do not circumvent macOS security or install a privileged service. If Gatekeeper rejects the download, stop and use the independently reviewed source-build route with a competent researcher.

1. On a Mac, download the verified DMG and checksum. Compare the SHA-256 through the release page or another trusted channel before opening the image. Double-click **Start Research.command** in Finder, then follow the simple local prompt. No GitHub account or programming is necessary. A Terminal window displays progress. If setup is missing, the launcher returns a compatibility report rather than silently pretending to run. The current native kit requires arm64 macOS 15+ and developer tools with `coremlcompiler`; install trusted native [Python 3.12](https://www.python.org/downloads/macos/) and, for full Instruments diagnostics, [Xcode](https://developer.apple.com/xcode/) from the official sources. The launcher asks for consent to download and install ~100 MB of hash-pinned Python wheels into a private venv; no hidden network upload or elevation. This version does not bundle Python or Xcode. If a last-mile limitation prevents launch, a researcher can run the compatibility command locally from trusted source; the OS may block a downloaded executable before any report can be produced.
2. The launcher chooses a fresh output directory under Downloads and queries the actual Core ML device classes, never a chip-model whitelist. Two clearly separated run IDs/profiles use the same validated Keccak arithmetic. **Strict** requests `CPU_AND_NE` only if ANE is exposed, with W8 and V32 and controls; diagnostic capture is separate from timings and optional permissions may be required. ANE absence produces an explicit non-run compatibility status. **Adaptive** requests ALL if ANE is exposed, then CPU_AND_GPU if GPU is exposed, then CPU_ONLY, each in its own measured cell; bounded Core ML and Metal diagnostics on W8 are separate from timing. These are allowed-device policies, not guaranteed route priorities. Plan and actual execution are different, and no policy is treated as an ANE attestation; actual placement remains unknown until independently correlated runtime evidence exists. No unsupported chipset guessing, CPU/GPU saturation or Docker/VM substitution. Intel/unsupported OS yields a compatibility report; the current arm64 binary cannot run Intel adaptive predictions. GPU control unavailability is recorded, not silently counted as success.
3. Return only the produced `*-results.zip` for private researcher review. It contains a compatibility JSON, SHA-256 manifest and at most two independently screened ordinary result ZIPs. If a run fails or the closed consistency/privacy screen rejects it, the raw local data are preserved but **not** included automatically. The compatibility report marks this condition; do not send private logs, diagnostic XML, raw traces, compiled caches or arbitrary personal metadata without individual inspection and separate consent. Only approved technical fields are included, and unsupported values are unknown. Potentially identifying manufacturing/provenance information requires manual review; never infer it from serial numbers. Receipt consistency is not device or submitter attestation. Do not publish unreviewed contributions even if the screen passes.
4. Reviewers independently acquire the exact kit, verify the outer digest and the internal manifest, then run `python3.12 physical-mac/screen_result.py <ordinary-run.zip> <trusted-kit-folder>` or `python3.12 physical-mac/import_result.py <ordinary-run.zip> --repo <local-private-fork-clone> --trusted-kit <trusted-kit-folder>`. The importer now requires the strict cross-check for the CLI path, stages only complete ordinary receipts for private review, and rejects duplicate imports. Extract the volunteer outer ZIP using a safe bounded file reader, verify its manifest first, and never execute attached files. Partial and trace evidence go to a separate private review path. The current public archive intentionally cannot certify an ANE-only result. A supervised researcher can use the existing combined trace review protocol, but a structurally consistent annotation is not automatically a factual causal trace. Record actual observed target fallback as failure only on validated attribution; unestablished interpretation is NOT DEMONSTRATED.

For technical operators, `bash run.sh --out NEW_DIR --profile strict` or `--profile adaptive --trace-scope none` run separate cohorts. The physical kit build CI uses an immutable source commit, requires the pinned wheel hashes, creates an HFS+ compressed read-only DMG, verifies the mounted image and independently unpacked ZIP in paths containing spaces, and runs an ordinary CPU-only smoke, trusted-kit screen and a launcher preflight from the mounted image. That CI result validates the distribution in a virtual macOS guest, not physical runtime compatibility or ANE execution.
