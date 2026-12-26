# Release audit of the physical Mac Keccak kit

**26 December 2026 UTC · Astra, independent AI-assisted review · mac-kit-v0.1.0**

**Hold broader recruitment.** The preview is suitable for a supervised feasibility check on one consenting physical Mac after local trust review. The published CPU-only VM result is internally convincing for its tested inputs. The kit can accept seriously inconsistent submissions and can report success after an interrupted run. Its strict review depends on evidence an ordinary return ZIP does not contain. **Exclusive physical ANE execution of all 24 rounds remains NOT DEMONSTRATED.** This result says nothing about impossibility or relative speed.

| Decision | Independently observed | Limit |
|---|---|---|
| Numerical correctness | 120 NIST intermediate states, both hash domains, both published vector sets and all 207 W8 bridge hash pairs matched. The actual released W8 ML Program passed independent expected outputs through the offline evaluator. | No independent native execution. Native claim rests on the identified VM receipts. |
| Release integrity | Exact tag, clean checkout, two release digests, 117 internal entries, 10 package trees and 30 executable page hashes verified. | Ad hoc signed, no developer identity in that signature. No reproducible rebuild or independent proof of source-to-binary equivalence. |
| Portability | Relocated Python and model data worked offline. CLI is arm64 macOS 15.0+, SDK 26.5. | Fresh downloaded launch, local build, Gatekeeper, Instruments and actual Mac compatibility remain untested. |
| Contributions | A local fork imported the published bytes and refused duplicates. **30 of 49** deliberately altered cases passed the original structural checks. | The cases target specific failure modes. No general error rate can be estimated from these selected cases. |
| Placement and performance | W8 VM CPU_ONLY prediction median **1.030479 ms per batch of eight**, one process. No ANE exposed. | No physical placement, throughput of a hash service, energy, co-execution benefit or ANE speedup established. |

The companion `keccak-kit-audit.zip` contains the evidence named below under `out/`. Source references use the [frozen tree](https://github.com/alexeinazarov/keccak-neural-engine/tree/e551ea803aaf0ca9c938b4675d857e4a3181973e). Below, `PM` means `physical-mac/` and `MAC` means `physical-mac/runtime/mac/`. Line numbers refer to the unpatched source. Observations and tests describe this release. Actions and release conditions are proposals.

## Priority findings

### 1 · Blocker for distributed evidence — the importer trusts submitted expectations

**Observed.** `PM/import_result.py:9–47,50–67` compares claims mainly to other claims in the same archive. The local Git check establishes that a commit exists. `PM/publish_smoke.py:8–13` checks the container and copies files. Neither establishes that the expected vectors came from a trusted oracle. By contrast, the on-device `MAC/report.py:9–28` regenerates them and compares an ordered corpus. This difference matters after files leave the lab.

**Reproduced.** Recalculate the manifest after each isolated change in `challenge.py`. The original validator accepted an empty cohort, missing events, wrong bridge output hash or dtype, a fake median, a claimed ANE result inside a cell report, and paired replacement of an expected digest with all its corresponding calls. It accepted a new package or CLI identity after consistent rebinding, an empty compiled-file map, and a different existing Git revision. A single wrong actual output, invalid duration, absent vector, mismatched binding or unilateral package change was refused. The genuine success receipt passed the independent checks.

**Release condition.** Require the independently authenticated build, a fresh oracle fingerprint, a complete scheduled cohort with explicit failures, recomputation of compiled-list digests, corpus events, controls and statistics. Keep failures privately even when they cannot qualify. Refuse to pool locally rebuilt and released binaries by label. The public-safe `screen.py` verifies the original release against `anchors.json` without importing anything. It accepted the genuine re-enveloped bytes and rejected all 49 cases. It deliberately sends diagnostics, supplied manufacturing data, incomplete results, and non-release builds to manual review. A fabricated but consistent recording can still pass. No receipt proves a device was used.

### 2 · Blocker for run accounting — a partial run can exit zero

**Observed with mocked subprocesses.** `PM/launch.py:67–97` catches an exception and decides success from completed rows alone. An injected copy failure before creating the second row of smoke left one passing cell, `run.error` and exit 0. A failed GPU control also returned 0. A failed trace wrapper can coexist with successful numerical checks. The workflow at `.github/workflows/physical-mac-kit.yml:46–87` relies on that exit. The actual VM smoke had both rows and both controls.

**Release condition.** Match exact ordered cells and reject interruption, missing stages or failed controls for a complete-run designation. Show diagnostic status separately from numeric results. Preserve every partial run. The patch changes both erroneous success exits to 2. A trace failure remains a separate warning and cannot satisfy the placement gate. See `original-checks.json` and `candidate-checks.json`.

### 3 · Blocker for strict attribution — review checks are weaker than the stated scientific criterion

**Observed.** `MAC/report.py:48–109,113–119` checks hashes, call intervals, ordinal coverage and human assertions. The coverage routine accepted 32 abstract annotations each using the very same row for signpost, execution and mapping, assigning all 480 operations in one range. It never interprets the event payload. A lone CPU label without a valid locator raises the exception mapped to FAIL. A mixed *control* can be misclassified as a target failure. With binding and manual review stubbed, separate sessions with different probe digests passed the identity comparison. These isolated tests exercise validation logic only.

**Action.** Validate event meaning, process, clock, model instance, call and compiled partition before classification. Distinguish reliable target fallback from failed calibration. Require a common run, probe, authenticated kit and template. In the successful VM plan every W8 output name had a unique hit, yet **0/480** exact type comparisons matched. The same occurred for Control **0/30**. `MAC/device.py:112–139` compares `ios18.conv` to `conv` literally. A separately recorded namespace-aware comparison recovered **480/480** and **30/30** hints. Neither comparison proves execution. See `vm.json`, `integration.json` and `diagnostics.json`.

### 4 · Blocker for automatic sharing — pseudonymity and free-form fields

**Observed.** `PM/receipt.py:14–69,72–85` and `PM/launch.py:7–24` constrain filenames and reject several obvious identifiers. Unknown keys and strings survive. An inert token field, a note containing a test network address and a disguised node name passed. Duplicate JSON keys, a nonfinite value, a future month and a two-letter non-country also passed. ZIP members marked as FIFO or character device were read as ordinary bytes. No special file was created. Symlinks, traversal, absolute paths, duplicate entries or manifest names, altered bytes, unexpected XML and mismatched inventory were rejected.

**Action.** Use closed per-file schemas with typed technical fields, constrained error values, explicit nulls, bounded metadata and a separate reviewed export. Never auto-publish the received ZIP. Retain the original privately. If redacting, link a new derivative to its source digest and state exactly what changed. The included candidate improves format checks but does not close every free-text channel. `diagnostics.json` and both `*-fixtures.csv` files show why manual review remains essential.

### 5 · High priority for public distribution — provenance and launch

**Observed.** `PM/build_bundle.py:13–49,55–97`, `PM/verify_bundle.py:5–17` and `PM/run.sh:5–12`. A missing manifested source file and a source symlink passed the original copy helper in isolated fixtures. A Git-ignored test ZIP in the study tree would enter the broad copy. The verifier accepted the real files relocated without executable bits. The shipped ZIP itself has correct modes and no such extra. The Python verifier is inside the distribution. Check an independently pinned outer digest before invoking any included code.

**Action.** Build from a fresh tracked inventory, validate sets before copying, test the exact compressed artifact after unpacking into a different path, and use an ordinary clean user with the intended quarantine and security policy. Pin wheel hashes and record obtained wheels. For broader binary distribution provide verified publisher provenance, Developer ID signing and notarization where appropriate. Preserve a reviewed source-build route. These controls are independent of cryptographic exactness.

## Instructions for a supervised first run

Use an existing physical Apple Silicon Mac with a supported OS and full Xcode, a regular user and trusted native Python 3.12. Reserve one quiet session. Do not copy someone else's tag. Do not disable protections. If local trust review is incomplete, stop before executing the kit. The commands below are for an authorized lab operator. No Mac command was executed by this review.

1. Obtain the [preview ZIP](https://github.com/alexeinazarov/keccak-neural-engine/releases/download/mac-kit-v0.1.0/keccak-mac-kit.zip) and its [published checksum](https://github.com/alexeinazarov/keccak-neural-engine/releases/download/mac-kit-v0.1.0/keccak-mac-kit.zip.sha256). Compare against the digest below through a trusted channel. Run these commands from the separately inspected audit bundle, with the original ZIP in Downloads. The helper is read-only and uses only the Python standard library.

```bash
set -e
umask 077
Z="$HOME/Downloads/keccak-mac-kit.zip"
shasum -a 256 "$Z"
python3.12 -I out/preflight.py "$Z"
python3.12 -I out/preflight.py --mac
BASE="$(mktemp -d "$HOME/keccak-lab.XXXXXX")"
ditto -x -k "$Z" "$BASE"
KIT="$BASE/keccak-mac-kit"
python3.12 -I out/preflight.py "$Z" "$KIT"
```

2. Review the launcher and model sources. If policy blocks the downloaded application, stop that route. Never remove quarantine, bypass Gatekeeper or run as root. An alternative for a trusted researcher is to review [the source](https://github.com/alexeinazarov/keccak-neural-engine), detach at `e551ea803aaf0ca9c938b4675d857e4a3181973e`, check a clean status and run `bash physical-mac/build_local.sh "$BASE/local-kit"` outside the output tree. Set `KIT="$BASE/local-kit"`. Record that distinct build's hashes. The local route also requires the pinned dependencies.

3. When approved for local execution, run one untraced smoke. The default installation uses pip and needs access to a trusted package source. To avoid installation, add `--venv` with the absolute path of a previously checked native environment. Reuse that environment for the pilot.

```bash
bash "$KIT/run.sh" --out "$BASE/smoke" --profile smoke --trace-scope none
cat "$BASE/smoke/summary.json"
python3.12 -I out/screen.py "$BASE/smoke.zip"
```

The last command targets only the released build. A local rebuild needs separate authentication and corpus checks. Require two complete CPU_ONLY cells and successful CPU and Metal controls. Inspect `run.json`, the two hosts and exactness receipts privately. No ANE listed as available, a VM, a failed exact check, mismatched artifacts or an unexplained error stops the strict pilot. A rejected or unknown result is worth keeping. Do not quietly rerun it as a pass.

4. Only with permission for local diagnostics, check `xcrun xctrace list templates` and configure the combined Instruments template in Appendix C. Use a readable template **file** accepted by this Xcode and launcher. Store its absolute path in `TEMPLATE`. On the released default smoke path the newly created environment is `$BASE/smoke/venv`.

```bash
test -f "$TEMPLATE"
bash "$KIT/run.sh" --out "$BASE/pilot" --profile pilot \
  --trace-template "$TEMPLATE" --venv "$BASE/smoke/venv"
```

5. Keep the whole directory private. Check the planned cells and trace results before drawing conclusions. The release screen intentionally quarantines diagnostic pilots for manual review. With explicit consent and after field review, the only ordinary return is `pilot.zip`. It cannot certify placement. No upload or fork is required. Any raw trace exchange is a separate, controlled opt-in. Hold full recruitment until the blockers above are addressed.


## Appendix A · What was retrieved and checked

I retrieved the public Git repository, detached HEAD at the tag, ran Git object checks and read the actual release and immutable evidence paths. The original checkout remained clean. Changes were confined to another local clone and audit files. No push, job, PR, external message, paid resource, additional model or private conversation was used. I did not execute the downloaded probe or deserialize a downloaded Torch export.

| Public record | Independent check |
|---|---|
| [Tested revision](https://github.com/alexeinazarov/keccak-neural-engine/tree/e551ea803aaf0ca9c938b4675d857e4a3181973e) | `mac-kit-v0.1.0` resolved directly to commit `e551ea803aaf0ca9c938b4675d857e4a3181973e`, tree `ad89e65268cd3c16a26c10ffe28193bb8459a876`. Lightweight tag, no signed tag object. |
| [Success job](https://github.com/alexeinazarov/keccak-neural-engine/actions/runs/51951344621) and [ordinary receipt](https://github.com/alexeinazarov/keccak-neural-engine/tree/280f4685ff08c9a9b7fb61dc19e16f1c728b5074/results/runs/51951344621-1) | Both build and publisher succeeded. Evidence commit `280f4685ff08c9a9b7fb61dc19e16f1c728b5074` has the tested source as parent. |
| [Documentation](https://github.com/alexeinazarov/keccak-neural-engine/tree/946217acdd940f46a6f3f8a237cc46caf0481169) | `946217acdd940f46a6f3f8a237cc46caf0481169` follows the publisher. Only root README, `docs/PHYSICAL_KIT_VALIDATION.md` and `PM/README.md` changed in that step. The kit contains the tested README. |
| [Earlier failure](https://github.com/alexeinazarov/keccak-neural-engine/tree/9ad645a4e11b6319aab828971321bb4546326bb1/results/runs/51947340323-1) | `51947340323-1` tested `8c9b60b72a001870bfaf67451fdb2c249a9a809d`. Build failed and publication succeeded. The earlier `51945156576` was cancelled with no listed build steps, publisher skipped. |
| [Durable preview](https://github.com/alexeinazarov/keccak-neural-engine/releases/tag/mac-kit-v0.1.0) | Both assets downloaded. API returned `prerelease=true` and `immutable=false`. Treat the observed digest as the pin. |
| Temporary Actions artifacts | Anonymous metadata read for IDs `17913118096` and `17913456963`. Both [kit wrapper](https://api.github.com/repos/alexeinazarov/keccak-neural-engine/actions/artifacts/17913118096/zip) and [evidence wrapper](https://api.github.com/repos/alexeinazarov/keccak-neural-engine/actions/artifacts/17913456963/zip) downloads returned HTTP 401. No independent wrapper comparison. No original smoke ZIP metadata. |

The project root and all public links supplied for this release audit were accessible. The two 401s were on additional API links. I verified the [repository root](https://github.com/alexeinazarov/keccak-neural-engine) separately. Automated step outcomes come from the public job API. I did not rely on authenticated build console logs. `integrity.json` records the URLs by key in `fetch.sh`, timestamps, HTTP status, release IDs, Git trees and job steps.

### Exact asset identities

| Item | SHA-256 |
|---|---|
| ZIP, 1,245,799 bytes | `2697347bc5c2b371a3c4f2364a17865a05560307f940179f7f9c09c4d065467d` |
| Checksum text, 85 bytes | `e38bedb524acd33aa2b492464edcb767ff1fc16516b743067fec4f0f0da4826e` |
| `bin/probe`, 121,000 bytes | `2e17cc71de0f94bf4b22d5ed6f6ad1ddb08d20b480e41db1cb0f0fb28ed001c3` |
| Locked Mac dependencies | `7265dc9e833d5025ce34284d42669c61299cfe0d2ef76b03bcf2e99761b7601d` |

**Archive.** First pinned the ZIP SHA-256, then validated entries, compression bounds, path normalization, file types, case collisions, CRCs, inventory and hashes in memory. `assets.csv` lists all 118 regular files, including `SHA256SUMS`, totalling 12,756,486 uncompressed bytes. Of those, 114 have mode 0644. Only `bin/probe` and `run.sh` are 0755. The R32/C32 model protobufs are 0600. Of 57 directories, 55 are 0755 and two weights folders 0700. Install per user. Do not copy one restricted extracted directory across accounts.

**Source.** All 34 non-artifact tracked files matched exact Git blobs, including Swift, launcher, lock and helpers. Another 55 files matched Git and prior manifests. The other 29 are generated or distribution files, itemized in `assets.csv`. All 40 files across ten ML packages entered the recomputed per-package hashes. Each tree digest hashes sorted lines of the form `hex + two spaces + relative POSIX name + LF`. The W1/W8/W32/V8/V32 and Control bytes come from the committed independent study. R8/C8 packages come from run `51868244695-1`. CI generates R32/C32 with the existing permutation, strict export, reload and offline checks. The R/C case lists use the scalar route. Additional B32 portable paths are explicitly recorded. This audit used the released protobufs and weights. Training/export files are unnecessary at prediction time. The two B32 export JSON members contain repeated standard CI home-path strings, quantified in `delta.json`. No such path token occurred in the public smoke payload. Exclude unused `.pt2` files from future runtime distributions and retain them separately as provenance.

**Binary.** `integrity.py` decodes Mach-O headers and the embedded signature directly. Thin arm64 MH_EXECUTE, LC_BUILD_VERSION macOS 15.0.0, SDK 26.5.0. System libraries and Swift system rpath, listed in `integrity.json`. CodeDirectory flags `0x20002` denote ad hoc and linker signed. All 30 SHA-256 code slots of up to 4,096 bytes match the 119,920 covered bytes. The SuperBlob has one CodeDirectory, no CMS identity or entitlement slot. It does not authenticate the publisher, prove a notarization ticket, predict Gatekeeper, or establish which Swift source generated the bytes. No native codesign or trust-policy test ran here.

**Build and publication chain.** `PM/build_bundle.py:93–97` invokes `xcrun --sdk macosx swiftc -O -swift-version 5 -target arm64-apple-macos15.0` with CoreML, Metal and CryptoKit. The Swift version banner's 26.0 default target does not override the load command. Each participant compiles a fresh local `.mlmodelc` via `xcrun coremlcompiler compile`. The probe alone lacks the binding, model, input vectors, expected output and host driver. Raw compiled file lists are hashes of on-disk files, distinct from hardware programs or caches created at load time.

The manual workflow pins action revisions, accepts two runner labels, selects Python 3.12, builds before smoke and creates the ZIP with ditto. The smoke executes in the original build directory with a pre-provisioned environment. It never tests a browser-downloaded, quarantined ZIP or the default fresh pip path. Both artifact uploads can run after failure. The seven-day, outer Actions artifact digest covers a different container from the release. The privileged publishing job is scoped to the owner on main, success or failure, and uses the tested validator before appending to current main. `ci/publish_results.py:15–65` checks names, files, no links, sizes and digests before staging. It allows up to 40,000,000 bytes per file and 80,000,000 total. Publication does not validate scientific claims. No release-signing or release-upload step appears in this workflow. I reproduced the ordinary 28-file success directory exactly from existing payloads in temporary storage. Reusing the destination and an altered payload were both rejected. See `integration.json`.

**Dependencies.** Twenty-one exact package versions, binary wheels required, `pip check`, subsequent installed-version checks. The Python patch, installer, OS image and wheel bytes are not locked. The read-only PyPI check in `wheels.py` found an eligible non-yanked file for each pin using CPython 3.12.10, arm64, macOS 15 platform tags. No missing or conflicting applicable requirements appeared in project-level metadata. `wheel-metadata.json` contains candidates and hashes. This is neither a fresh resolver run nor a wheel attestation. Validate wheel-specific metadata and hashes on target, use an approved wheelhouse, and test the exact download on a separate clean account. Version strings alone allow different artifacts.

## Appendix B · Correctness and VM evidence

**Independent reproduction environment.** Debian GNU/Linux 13, kernel 6.18.64, x86_64, CPython 3.12.16, NumPy 2.3.5, PyCryptodome 3.23.0, Torch 2.7.0+cpu, Core ML Tools 9.0. All Linux pins matched. `integrity.json` and `delta.json` record versions. No Swift compiler, codesign, xcrun, xctrace or native Core ML bridge here. Expected proxy import warnings appear verbatim. No Mach-O execution. I repeated the portable audit in fresh scratch space. Both replays produced identical numerical, identity and fixture results. The only report differences were timestamps, suite elapsed times and a newly recorded repository-root HTTP response. See `repeatability.json`. The original portable suite passed 8 tests, gate suite 7, and frozen pure hash API suite 4. Patched portable and gate suites passed 8 and 7. These counts come from Linux. The GitHub API exposes step outcomes only.

### Independent checks and their scope

1. `reference.py` uses fixed constants, little-endian lanes `x+5y`, bit zero least significant, inverse Pi addressing and an algebraically different Chi. I extracted 200 bytes after each of five steps in all 24 rounds of NIST's zero-length SHA3-256 example from the NIST PDF. All 120 states matched the scalar calculation and the 24,000-byte repository fixture. The extracted states hash to `151d92fc705aca0546a17fa1712a46e9221eba5ddcf459a787737ca3dfdab3a5`. The PDF hash is in `vm.json`.
2. With rate 136 bytes I applied domain `06` for FIPS SHA3-256 and `01` for legacy Keccak-256 and the final high bit. I checked 87 messages in each domain using hashlib and PyCryptodome respectively. This includes boundary and multiblock cases. `domains.csv` has every message length, input hash and digest. Incomplete batches include empty fillers. Finished sponge rows are held on the host and zero-state slots are discarded. These are full-state permutations plus host sponge processing.
3. For W8, the ordered sequence is 16 raw calls covering 128 states, 91 calls per domain, one nontrivial reversal and eight row-specific one-bit mutations. All **207** input/output hash pairs matched both the CI event list and independent reference. All recorded bridge returns were `float32`. `MAC/native_boundary.py:12–27` checks exact shape, native float16/32/64, finiteness and exact ±1 before casting. Near units that round to one in FP16, zeros, nonfinite values, wrong types and shapes were rejected. A valid-sign wrong row or sign flip passes the value alphabet and fails the subsequent oracle. Raw bridge arrays were not published. The retained hashes and validator logic were verified. Pre-cast values cannot be recovered from hashes.
4. `models.py` parsed each released specification v9, CoreML8 program and weights using the inspected project readers. All nonconstant operations were input-dependent and on an output path. R has 792, C 936, W and V 480 each, Control 30. Eight separate expected batches per package matched bytewise in the offline evaluator. I also compared the complete W8 corpus against that evaluator and checked the ordered reference hash sequences for all nine permutations. Other model corpora were not fully rerun through MIL. The project interpreter is shared with the kit. The expected-value implementation is independent.
5. The Swift stream is a different check. `MAC/Probe.swift:18–27,82–149` handles strides, requires Float16 and exact packed output bytes. I regenerated eight vectors per cell. For Control I recomputed the ten integer difference, residual and ReLU steps independently using widened integers. For W8 I used the independent permutation. The Swift records cycle the same eight batches nine times. The 72 rows represent **eight distinct input batches**. All iteration, vector, input, actual, exact, binding, monotonic timestamp, duration, load and summary checks passed.

### Check of the W arithmetic actually shipped

`wiring.py` checks every operand and constant over all 480 nonconstant operations for each of W1, W8 and W32. It rejected five independent in-memory coefficient/mask changes in W8. It never wrote a modified model. See `wiring.json` and `experiments/ane-core/core_candidates.py:17–70`.

- Encode each bit as `s = 1 − 2b` in shape `[1,25,B,64]`. Theta picks the bit and two five-lane column parities, including the cyclic previous bit of the next column. With j ones, the signed sum plus one equals `12 − 2j`. The fold `1 − abs(abs(abs(abs(v) − 6) − 4) − 2)` gives `(−1)^j` for every j from 0 to 11. The script exhausts those twelve values.
- Rho prepends positions 1 through 63 before the full row. For rotation `r = 8q + t`, the high and low cross-correlation taps shift by `8(7−q)` and `7−t`. The source index is `z − 63 + 8(7−q) + (7−t) = z−r` modulo 64. For Pi output `(u,v)`, the input is `(3(v−3u) mod 5,u)` since 3 is the inverse of 2 modulo 5.
- The neighbor difference is +2 exactly when the next bit is zero and the following bit one. Multiplying by `1−ReLU(difference)` performs precisely the required Chi toggle. Multiplication by the round-sign tensor performs Iota on lane zero. The other lanes have sign +1. The check covers all eight Chi input triples, all convolution weights, pads, strides, dilations, connections and 24 masks.
- In this operator model nonzero coefficients have magnitude one. Every expected partial sum is a small representable integer, including the Theta bias, with absolute value at most 12. Products at Boolean boundaries remain ±1. The exactness argument assumes the serialized real operations and correctly represented small integers. A different lowering, accumulation, reassociation introducing noninteger temporaries or wrong indexing still needs native validation. The argument covers function semantics only.


### Native receipts

| Run and CPU_ONLY cell | Outer payload / inner entries | Verified Swift predictions | Load / first / timed median, ms |
|---|---|---:|---|
| 51947340323-1 Control | 22 files, 453,278 B / 18 | 72 | 49.566208 / 9.226584 / 0.0851875 |
| Same prior run, W8 | Same run totals | None retained | Compilation binding exists. Compile/exact subprocess exited 1. |
| 51951344621-1 Control | 25 files, 534,798 B / 21 | 72 | 37.624458 / 4.624083 / 0.066771 |
| Same success, W8 | Same run totals | 72 | 174.148958 / 3.020375 / **1.030479** |

I recomputed all lengths and SHA-256 values against both outer inventories, then both inner manifests. See `ci_lengths_and_hashes.csv`. The earlier W8 process wrote no retained exception, exact result or Swift prediction. Its validator required NumPy FP16. Feeding it the later observed FP32 dtype would fail. That is a plausible explanation only. The comparison spans multiple changes, including error reporting. The two jobs both reported macOS 26.7.3 and Xcode 26.6. They did not reuse one compiled tree.

**Successful binding.** VirtualMac2,1, Apple M1 (Virtual), hypervisor flag 1, three guest CPUs, 7,516,192,768 bytes RAM, macOS 26.7.3 build 25G342, Xcode 26.6 build 17F113, Swift 6.3.3, SDK 26.5, Python 3.12.10, Core ML Tools 9.0, Torch 2.7.0. Core ML reported CPU and GPU classes only. The filtered profiler GPU inventory was empty. Compiler file SHA-256 `2026aa25897772b5e637b93d79ce9e63ed4db8b01fbbc8a31b3435f36a841114`. The probe digest is the released CLI above.

| Artifact | Package tree SHA-256 | VM compiled file-list SHA-256 |
|---|---|---|
| W8 | `044e37ffbb7ead58b514eb0c45c19d8fbf2b80ac953d3b77488aea75649755cf` | `8a27cf4b1f5e6bb7c1ddc6d4bb61c41cc12ee39041ad275c7bfc49c77807db5a` |
| Control | `e23f362c1df9ab3ef9abcd1f3bb17f258c59fc5ee5313fa03efb5848a5e7cfd5` | `c3b0562f65005e60b5d549a63a4b9a6d8f210a5f36ccf620b4175ccc2014531e` |

The released `BUILD.json` exactly matches both copies from the success evidence. Each compiled digest was recomputed from five reported member hashes. Compiled bytes were unavailable. Only root `coremldata.bin` changed among those five for both cells across runs. Eight source packages matched between builds. R32 and C32 differed. Do not infer why from the digests. Both runs' compiler, OS, probe and model bindings are in `vm.json` and `delta.json`.

**Timing.** Swift loads the compiled model once per probe process. The direct clock spans synchronous `model.prediction(from:)` only. It excludes input packing, feed creation, output copying, SHA-256 verification, host sponge, prior Python checks, compilation and setup. Native framework work inside the call remains inseparable. The eight warmups include the first. The next 64 W8 durations had linear p05–p95 **0.970977–1.549156 ms**, range 0.962333–2.318709 ms. First/last 32 medians were 1.0839375/1.0048755 ms. The latter difference describes one ordered session. There is no independent-session uncertainty estimate. First Swift call follows earlier bridge activity and is not a clean OS-cache cold start. W8 compile took 341.466959 ms and bridge load 185.318750 ms, separately. Event wall times in `bridge.csv` wrap bridge invocation, not Swift or CPU arithmetic. See `predictions.csv` and `vm.py`.

**Placement.** The CPU_ONLY W8 plan has 480 CPU-preferred nonconstants and 867 unknown constants. Control has 30 and 60 respectively. The CPU and Metal known-answer paths each reported eight good untraced calls. Neither state nor timing rows can identify actual round devices. There is no physical trace in either smoke job.

## Appendix C · Physical acceptance protocol

### Machine eligibility and permission boundaries

These are candidate combinations from Apple's [Xcode requirements](https://developer.apple.com/xcode/system-requirements) and [Mac compatibility list](https://support.apple.com/en-us/122867). Use only an OS actually supported on the specific model. No physical combination is certified by this review. A deployment target and a compatible development host answer different questions.

| Intended stratum | Host and developer tools | Evidence boundary |
|---|---|---|
| M1 or M2 early baseline | Physical Mac supporting Sequoia 15.3–15.x, full Xcode 16.4, SDK 15.5 | Native build and launch require confirmation, especially the downloaded CLI built with newer tools. Xcode 16.4 also lists Tahoe through 26.1.x. |
| Closest to the VM software | Supported M1–M5 family Mac running Tahoe 26.2–26.x, full Xcode 26.6, SDK 26.5 | Prioritize a physical machine already on 26.7.3/25G342 and 17F113 if available. Only the VM is evidenced. |
| New compiler comparison | Supported Apple Silicon Mac on 26.6+ or 27, full Xcode 27, SDK 27 | New compiler stratum. On M6 or M5 Ultra verify shipping OS, actual device list, loader, pinned bridge and tools locally. Do not impute VM behavior. |
| Ineligible for strict acceptance | Virtual Mac, Intel or Rosetta process, missing available ANE, OS below deployment target, unverified machine | Record reason. An available virtual GPU, an ANE core count or a policy cannot promote these results. |

Full Xcode is the practical requirement for this protocol. Apple states that `xcodebuild` and `xctrace` do not ship with the standalone command-line tools. The launcher additionally needs `coremlcompiler` and for building `swiftc`. The source does not establish a working CLT-only combination. Check `xcode-select -p`, `xcodebuild -version`, `xcrun --find coremlcompiler`, `xcrun --sdk macosx --show-sdk-version`, `xcrun swiftc --version` and `xcrun xctrace list templates` locally. Paths and inventories stay private.

| Capability | Permission and availability test | Missing or denied |
|---|---|---|
| Host inventory, package compilation, model load, vectors, plans | Normal user, configured tools, native environment. Inspect all/available, plan query errors and host fields. | Record deployment or query failure. With missing required identity, stop strict acceptance. |
| Core ML, Neural Engine, signposts, Time Profiler and Metal System Trace | Selected full Xcode. Use the template list and a real short recording of the operator's own process. Local privacy, profiling authorization or organizational policy may intervene. | Keep refused, empty and missing distinct. Never disable a protection. |
| CPU counters, GPU counters, VM Tracker and allocations | Separate diagnostic captures only after instrument discovery and a successful positive workload under local permissions. | CPU sampling cannot exclude a short fallback. Empty or unsupported counters stay unknown. |
| Energy, ANE power/residency or memory | Check local `powermetrics --help` and Instruments inventory. Any privileged sampler requires separate explicit operator consent and permission. The kit should remain unprivileged. | No estimate from absent counters. Aggregate samples do not locate operations, and unified memory size is not transfer traffic. |

Apple's public [compute units](https://developer.apple.com/documentation/coreml/mlcomputeunits) allow CPU with Neural Engine. There is no exclusive ANE option in this interface. The [compute plan](https://developer.apple.com/documentation/coreml/mlcomputeplan-85vdw) and its [preferred](https://developer.apple.com/documentation/coreml/mlcomputeplan-1w21n/deviceusage/preferred) and [supported](https://developer.apple.com/documentation/coreml/mlcomputeplan-1w21n/deviceusage/supported) devices give compiler information. The [Xcode report](https://developer.apple.com/documentation/coreml/analyzing-a-core-ml-model-s-performance-in-xcode) provides separate model analysis. Apple's [WWDC22 session 10027](https://developer.apple.com/videos/play/wwdc2022/10027/) demonstrates Core ML, GPU and Neural Engine lanes and asynchronous requests. It does not promise a complete, stable operation-to-device export for every Mac.

### Order, controls and attribution

**Current kit.** `PM/launch.py:55–88`. Smoke is two CPU_ONLY model cells plus direct CPU and Metal controls. Pilot starts with Control on CPU_AND_NE and CPU_ONLY, then a seeded shuffle of R8, C8, W8, V8, R32, C32 and V32 on those policies, 16 cells total. Full adds W32 and W1 in fixed pairs, then all nine permutation labels on CPU_AND_GPU and ALL, 38 total. These are not balanced across all positions. The seed changes schedule, not vectors. Repeated cells compile and load independently. Compare only under matched conditions.

**What is traced.** Default pilot diagnostics cover Control, R8, C8, W8 and V32 on CPU_AND_NE. There are 12 diagnostic invocations without a custom template. Even `--trace-scope all` selects CPU_AND_NE only. The simulated full profile with a supplied template had 34 diagnostic invocations. ALL is eligible for the strict checker but not automatically recorded. The plain CPU_ONLY model cell is not a traced negative. The two direct finite workloads in `MAC/Probe.swift:28–80` compute and check 1,048,576 integers each, using a CPU loop or an explicitly submitted and completed Metal kernel. They establish instrument sensitivity only when those workloads can actually be identified. No saturation or unrelated concurrent workload should run.

**Suggested minimum.** Predeclare W8 as the first target and retain failed outcomes. After smoke, validate recording capability before spending time on the full profile. Control is a convolution workload intended to favor ANE placement. Its actual placement requires independent confirmation. First identify CPU loop execution, Metal submission and completed execution, and a model CPU_ONLY negative under the same template. Then establish Control's computational mapping on ANE. An unusable control ends attempted certification. It does not disprove W8. A single hand-curated customer machine cannot establish portability.

Use a combined Instruments template containing Points of Interest/signposts, Core ML activity and compute, Neural Engine activity, CPU visibility and GPU/Metal execution. Confirm that the actual schema exports the necessary identities. In this version the strict code needs a custom template hash and matching `Combined`, `CPUCombined` and `GPUCombined` evidence. Separate default recordings cannot establish simultaneity. Give each program one run directory and retain raw traces securely. To record the missing same-model negative, after pilot and before review, use an unused diagnostic subdirectory. This example assumes the default smoke environment and a previously approved regular template file.

```bash
PY="$BASE/smoke/venv/bin/python"
export PYTHONPATH="$KIT:$KIT/study:$KIT/ci:$KIT/mac"
export KREPO="$KIT" PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE=
export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
P="$BASE/pilot"
CONTROL="$P/00-Control-CPU_AND_NE"
TARGET="$(find "$P" -maxdepth 1 -type d -name '??-W8-CPU_AND_NE')"
NEG="$(find "$P" -maxdepth 1 -type d -name '??-W8-CPU_ONLY')"
test -d "$TARGET" && test -d "$NEG"
test ! -e "$NEG/Combined"
"$PY" "$KIT/mac/record.py" "$NEG" predict "$TEMPLATE" Combined
```

The additional recording is private supplemental evidence. It does not retroactively enter the already-frozen ZIP. The launcher itself does not demand this negative. Confirm the same-model CPU_ONLY compute can actually be detected. Trace the GPU policy separately only if relevant. Running a Metal control alone cannot show where Core ML placed a round.

**Review procedure.** For the target and Control Combined traces, plus Control CPUCombined and GPUCombined, run `"$PY" "$KIT/mac/review_inputs.py" "$DIR"` once per corresponding directory to create the header. Inspect the actual trace before filling any interval. Repeat that command only after annotating to bind the CSV and trace. Complete the private review with supported findings, leaving uncertain flags false. Use `"$PY" "$KIT/mac/report.py" "$TARGET" strict "$CONTROL"` to check consistency. In the released version, exit 0 only records supplied review and mechanical coverage, 2 means unestablished, and 3 is an alleged fallback requiring corroboration because of finding 3. The adaptive option just reports with fallback permitted. It is not a measured dispatcher.

For each of 32 traced calls, join the traced binary, launch/process identity, model load, compiled digest, policy, signpost ID and iteration to the runtime prediction. Correlate service processes using a documented request identifier or a demonstrably unique causal link. Align the Instruments clock with Swift uptime using multiple anchors bracketing the region. Save residual bounds, timebase, sleep discontinuities, dropped events and recording start/end. The Swift signpost surrounds the inner timed interval. A signpost is not a compute event. If realistic clock uncertainty could change attribution, stop.

Map **every** original computational operation to one or more executed partitions or a justified compiler elimination. For fusion and noncontiguous partitions retain the explicit sets of ordinals. Check that the mapped operations implement all 24 rounds in order, including folded permutations. Demand execution events with unit identity and loss-bounded coverage, separately classify host allocation, copies, scheduling and verification. Inspect competing jobs and CPU/GPU runtime work within the same intervals. Never infer absence of computation from silence. Recheck the CLI, vectors, binding, compiled tree and model-specific plan before and after each trace. `MAC/device.py:167–195` brackets the Python run, `MAC/report.py:9–28` rechecks during review, and Swift hashes the binding after calls. A stronger recorder would also bind start/end hashes, launch nonce and actual loaded instance. These checks establish local consistency only.

| Criterion | Scientific outcome |
|---|---|
| Incorrect output, rejected bridge or mismatched model | Correctness or identity gate failed for that cell. Do not time as correct. |
| Independently established target round arithmetic or indexing on CPU/GPU | **FAIL** for that artifact, configuration and observed call, even if other portions use ANE. |
| Ambiguous row, missing clock or control, unknown device, omitted partition, no assignable trace, VM or unverified provenance | **NOT DEMONSTRATED**. Do not infer fallback or impossibility. |
| Exact outputs on verified physical hardware, positively correlated ANE execution covering all round work, complete exclusion of CPU/GPU computational fallback | Strict pass limited to those traced calls, that compiled object, OS, SDK, compiler and chip. A broader statement needs replication. |

**Telemetry limits.** `MAC/record.py:7–21,29–82` records 32 calls, a 60-second trace limit and 100-second wrapper timeout. Table census has a 180-second budget, up to 30 seconds for TOC and 40 per table, with a 360-second enclosing launcher limit. The 1 GiB free-space test is advisory. The 256 MiB XML parser threshold is applied after export. TOC, trace and concurrent writes can still consume disk. Equal run/schema entries are grouped. A name match or row count cannot demonstrate coverage. In `diagnostics.py` the synthetic census returned `enumerated` despite a mixture of empty, failed, unrecognized, unselected, malformed and populated tables. Other fixtures reproduced time and disk omissions. The actual `valid_record` flag only requires a successful record process and the presence of trace and call files. Predeclare required tables by measured schemas and stop if relevant evidence was dropped.

**Measurement discipline.** Report compile, process start, load, first, warmed call, encode/copy/readback and verification separately. Use untraced repetitions for performance and separately identified diagnostic repetitions for placement. No transfer or performance estimate should be borrowed across those binaries or processes. Repeat across independently started sessions and machines, counterbalance order, summarize per-session medians and dispersion, and retain every error. Measure thermal state and power mode around sessions. Only after strict placement, consider matched idle, hash-only, ML-only and simultaneous runs with total work, ML tail latency, CPU availability and whole-system energy per correct hash under a specified accounting boundary. This release has no such evidence.


## Appendix D · Anonymous participation and inventory

**Pseudonyms.** `PM/launch.py:33–54` creates a random `mac-` prefix plus 12 hexadecimal digits and stores it in the user's configuration directory. It identifies a configuration. It cannot authenticate a physical Mac. The random UUIDv4 per run is distinct from a hardware UUID. One user moving a home directory can link machines. Multiple users on one Mac can generate multiple tags. Simultaneous first starts could read an unfinished tag file. The examples at `PM/README.md:39–48` provide a literal tag that anyone could reuse. Remove the override in copyable commands. Use a separate random tag for each lab installation, keep it stable for repeats, and use one new output directory per run. Do not count tags as verified independent machines.

**Import.** I re-enveloped the published inner files without modifying their bytes, restoring `SHA256SUMS.txt` to the ZIP member name `SHA256SUMS`. The original importer wrote every payload and manifest byte identically into a disposable local clone under `results/physical/<source>/<tag>/<run-id>`. It refused a duplicate and a symlinked destination parent. One simulated repeat and a simulated different installation succeeded. No real additional Mac was involved. These paths make one fork usable for many installations. Directory reservation prevents ordinary overwrite. Git history, local filesystem races, hard links and a malicious administrator are outside that guarantee. Use an owned private directory, not a shared writable tree. The original reopens the input to hash it after parsing. The candidate binds the hash to the same bytes. Old runs without generated IDs need separate legacy intake.

The importer checks at most 500 entries, 40,000,000 bytes per member and 128 MiB of declared uncompressed payload. These are separate from CI budgets. A ZIP parser can allocate for the central directory before the count check. Use a bounded offline process and avoid extracting untrusted submissions. Case and normalized-name checks in the independent **release** preflight do not automatically apply to arbitrary **results**. The included release screen emits only a cell count and status. Neither it nor a participant-written manifest certifies anonymity.

### Technical fields reviewed

Source of the actual requests is `MAC/device.py:74–111,159–170`. For every run, collect the approved technical categories automatically and record unavailable or unsupported values as null **with a reason**. The current implementation leaves some fields blank or absent. Inventory commands run per cell and may fail before host JSON is written.

| Group | Code requests and interpretation |
|---|---|
| CPU, SoC, guest | `hw.model`, `machdep.cpu.brand_string`, `hw.cpufamily`, `hw.cputype`, `hw.cpusubtype`, `hw.byteorder`, `hw.logicalcpu`, `hw.physicalcpu`, `hw.ncpu`, `hw.nperflevels`, `kern.hv_vmm_present`. These properties are host reports. Absence of the hypervisor flag alone does not establish a physical Mac. |
| Memory, caches and features | `hw.memsize`, `hw.cachelinesize`, `hw.pagesize`, `hw.l1dcachesize`, `hw.l1icachesize`, `hw.l2cachesize`, `hw.l3cachesize`, `hw.optional.neon`, `hw.optional.arm.FEAT_SHA3` and `FEAT_SHA256`. Coverage is limited to these flags. Per-performance-level information matters more than a single system cache scalar. |
| CPU levels | Initially level 0 and 1 logical/physical counts, then up to 16 reported levels. Each requests `physicalcpu`, `logicalcpu`, `l1dcachesize`, `l1icachesize`, `l2cachesize`, `l3cachesize`, `cpusperl2` and `cpusperl3`. Preserve level numbering and grouping. Do not invent core types from an assumed two-cluster topology. Some successful VM queries returned empty strings. |
| System Profiler hardware | `chip_type`, `machine_model`, `number_processors`, `physical_memory`, `processor_name`, `processor_speed`, `cores` only, when present and scalar. Prefer byte RAM from sysctl. |
| GPU | `sppci_model`, `sppci_cores`, `sppci_vendor`, `sppci_bus`, `spdisplays_metal`, `spdisplays_vram` and `spdisplays_vram_shared`. Keys vary. A GPU class can exist with no profiler rows, as observed. Separate GPU neural accelerators from the Neural Engine. |
| ANE and available devices | Core ML Tools `MLComputeDevice.get_all_compute_devices()` and `MLModel.get_available_compute_devices()` with class names and details. CT 9's `models/compute_device.py:105–135` exposes `total_core_count` on MLNeuralEngineComputeDevice. Preserve every device as reported. No ANE row in this VM, no zero-core inference. Physical count, utilization, silicon revision and execution are different facts. |
| OS and toolchain | `sw_vers` product/build, platform architecture, Xcode, SDK, Swift, SHA-256 of located coremlcompiler, Python, CT, Torch, NumPy, lock and copied probe. No automatic thermal, power mode, per-process RSS, cache misses, ANE memory volume, Instruments template inventory or energy record. Record only approved summaries separately. |
| Optional provenance | `model_introduction_year`, `chip_fabrication_month`, `chip_fabrication_country`, `chip_process_designation`, `chip_packaging_country`, `mac_assembly_month`, `mac_assembly_country`, `source`. All null in the successful smoke. No available public API reviewed establishes per-unit fab site, wafer lot, die build date or assembly history. Do not infer from a serial, identifier or release month. |

**Privacy boundary.** The current `system_profiler` request includes full hardware and display sections in process memory before projecting selected fields. It is not input-minimizing. I saw no persistence of the raw sections in the returned smoke payload. For a strict no-private-inventory requirement, avoid broad sections by default until a local, consented filter is approved. Prefer narrow sysctls and public Core ML/Metal properties. Preserve useful approved fields where technically available. Explicitly record gaps instead of promising complete coverage. A disappearing custom template at `MAC/record.py:69–70` can also cause an unmasked string to enter an index. A nonstandard filesystem path may evade or trigger the existing filter. The patch masks unrecognized templates.

Process node and introduction year can be model-level documentation. Store a source, scope, precision and citation per field. Fabrication and assembly are different events. A single record-level enum cannot responsibly mix documentation and participant claims. Mark a participant's own evidence as such. Avoid publishing narrow intersections of month, small fabrication group, unusual chip/GPU configuration, exact timestamps and stable tag. Keep the approved high-resolution facts in the controlled record when justified. Aggregate rare groups, withhold only identifying fields from public derivatives and document the rule before collection. Public GitHub activity identifies the account regardless of the archive. There is no automatic upload or push in the participant path. Dependencies may contact the configured package source. Only the separate owner CI publisher writes to GitHub.

## Appendix E · Candidate changes, residual limits and decision

`out/hardening.patch` applies to a separate copy at the tested SHA. The original checkout stayed clean. The patch touches kit scripts, reporting, checks and documentation only. **It changes no Keccak calculation, model bytes, Swift prediction code or benchmark timer.** It remains an unbuilt proposal. Any new publication needs a new build identity and validation receipt.

| Tested intervention | Result and residual limit |
|---|---|
| Preflight and launcher | Inert missing execute bit, source symlink and incomplete inventory now refused. Version/architecture guard, supplied environment check and completion conditions tightened. Diagnostic warnings remain distinct. File ownership and trusted installation still matter. |
| Import | Strict JSON numbers/keys and ZIP types, missing cohort and control checks, digest-map and summary recomputation, pinned deterministic vector hashes, operator-supplied `--trusted-kit` on CLI. The authenticated reference must be obtained independently, never bundled by the submitter. |
| Trace checks | Adds same-session/build/CLI comparisons, distinct canonical locators, recorder mode/count, and validated target-only fallback classification. Synthetic control mismatch and invalid target locators remain unestablished. A consistent but semantically false annotation can still fool a structural gate. |
| Evidence and privacy | Empty fields normalized in more cases, raw plan strings retained, separate qualified-name hints. No universal privacy schema, device attestation, trace-loss detector or automatic event interpretation added. |

`candidate-fixtures.csv` tests the **structural function alone**. It still admitted 7 of the 49 challenge cases. The additional trusted-kit path rejected the wrong event sequence and four identity substitutions, as well as a paired vector substitution. It used the real package bytes with owner execute permissions simulated from the validated ZIP. An intentionally absent execution permission was tested separately. The two optional provenance cases still require controlled review. The separate release screen quarantined all 49. Negative fixtures are artificial and carry no evidence of misconduct. Passing every fixture does not establish resistance to all possible inputs. Any local commit of the patch changes repository identity, so use fresh receipts and retain the original evidence separately.

**Decision to revisit.** First require an authenticated and freshly unpacked launch, fail-closed cohort accounting, trustworthy vector and package comparisons and a reviewed privacy export. Then use a small controlled physical recording to establish whether public tooling actually provides sufficient causal attribution. If that recording cannot map all work, retain an exactness and instrumentation pilot with placement explicitly unresolved. If it can, replicate on the exact build and a second independent machine before generalizing. Broad performance recruitment and adaptive dispatch remain outside this acceptance step.

## Sources and evidence guide

Reviewed 26 December 2026. All project-specific quantities come from the frozen files and generated evidence, not from platform marketing or literature. The public links in Appendix A identify the exact code and receipt versions. The following references establish narrower external facts.

- **Normative.** NIST, [FIPS 202, SHA-3 Standard](https://csrc.nist.gov/pubs/fips/202/final), August 2015, [DOI 10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202), and [SHA3-256 zero-length worked example](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA3-256_Msg0.pdf). Domain 01 is the separate legacy check.
- **Apple primary documentation.** See the live API, Instruments and version references in Appendix C, [installing developer tools](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools), [Determining system capabilities](https://developer.apple.com/documentation/kernel/1387446-sysctlbyname/determining_system_capabilities), [totalCoreCount](https://developer.apple.com/documentation/coreml/mlneuralenginecomputedevice/totalcorecount), [CPU Counters](https://developer.apple.com/documentation/xcode/addressing-cpu-bottlenecks) and [Apple Core ML Tools 9.0](https://github.com/apple/coremltools/releases/tag/9.0). Apple's [M6 and M5 Ultra announcement](https://www.apple.com/newsroom/2026/08/apple-introduces-m6-and-m5-ultra-for-a-big-leap-in-performance-and-ai-compute/) distinguishes GPU accelerators and the Neural Engine and describes a process generation. These facts apply at the model level.
- **Trust chain.** Apple [TN3126](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes), [XNU signature flags](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h), [Gatekeeper](https://support.apple.com/en-us/102445), [notarization](https://developer.apple.com/documentation/xcode/notarizing-macos-software-before-distribution). GitHub [immutable releases](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases) and [build attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations). pip [secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/). Individual PyPI queries are listed in `wheel-metadata.json`.
- **Peer-reviewed architecture research.** Spencer H. Bryngelson, “ANEForge: Python for Direct Computation on the Apple Neural Engine,” *Software: Practice and Experience*, 2026, [DOI 10.1002/spe.70124](https://doi.org/10.1002/spe.70124), [author PDF](https://comp-physics.group/papers/bryngelson-SPE-26.pdf). It uses private interfaces. Its dispatch path does not validate public Core ML placement. The same author's [Apple Neural Engine: Architecture, Programming, and Performance](https://arxiv.org/abs/2606.22283), arXiv:2606.22283 v1, 21 June 2026, is related reverse-engineering work from the same research program.
- **Peer-reviewed measurement methodology.** Tomas Kalibera and Richard Jones, “Rigorous Benchmarking in Reasonable Time,” ACM ISMM 2013, [DOI 10.1145/2464157.2464160](https://doi.org/10.1145/2464157.2464160). It motivates separating levels of repetition. This review makes no cross-host causal inference.
- **Privacy context.** Yves-Alexandre de Montjoye, César A. Hidalgo, Michel Verleysen and Vincent D. Blondel, “Unique in the Crowd: The privacy bounds of human mobility,” *Scientific Reports* 3, 1376 (2013), [DOI 10.1038/srep01376](https://doi.org/10.1038/srep01376). The linkage principle motivates caution about sparse combinations. No mobility-derived reidentification rate is applied to Macs.

