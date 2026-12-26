# Reproducing the release review

The verdict and first-run instructions are in `review.md`. `out/` holds the reviewer's programs, results, redacted logs and proposed diff. There is no release binary, model, Git history, original chat, native trace or participant archive here. Nothing in this bundle proves physical placement. No script pushes data to GitHub. All network access in the supplied workflow is public read-only retrieval.

## Verify the audit bundle

From the unpacked audit directory, use `sha256sum -c SHA256SUMS` on Linux or `shasum -a 256 -c SHA256SUMS` on Mac. Check the digest list against a copy you trust. Review all scripts first. Use a disposable working directory separate from the retained results. Never run these scripts under Python optimization. Use only a trusted Python environment.

## Repeat the Linux checks

Use Git, curl, a current Poppler `pdftotext`, coreutils and CPython 3.12.16 on Linux x86_64. This review used an existing private environment matching `study/requirements-linux.lock` including Torch 2.7.0+cpu. Check `integrity.json` for versions. Supply the same environment or provision it separately from independently verified binary wheels. No installation is performed by these audit scripts. The target Mac lock is a different file.

```bash
set -e
umask 077
WORK="$(mktemp -d)"
cp -R out "$WORK/"
cd "$WORK"
bash out/fetch.sh
# Inspect the detached sources, libraries, archive hash and scripts before continuing.
git -C repo status --porcelain
git -C repo rev-parse HEAD
bash out/replay.sh
# Optional time-sensitive metadata refresh, no installation.
python out/wheels.py
```

`fetch.sh` consolidates the public URLs and checks used during the audit. It requires the tag and committed evidence to remain reachable. Actions metadata can expire. Anonymous wrapper access was denied during review. A later API outage, stale response, moved tag or different release should be investigated and recorded separately. Do not silently substitute files. Local public retrieval files and Git clone are private scratch, excluded here. The replay uses only source and data previously inspected in this review. A fresh copy of the exact source receives the candidate diff. There is no in-place change to the original checkout. Replays overwrite results in the working copy only. Use a fresh directory for each replay.

`replay.sh` records commands, UTC intervals and statuses in `out/commands.tsv`. Local warnings about unavailable Core ML proxy libraries are expected. Source mode checks use non-executable files. A separate inert placeholder tests permission handling. Native compilation, native launch and trace evidence remain outside the scope of Linux verification. No code path loads a downloaded Torch export.

## Files and scope

| Files under out/ | Purpose |
|---|---|
| `auditlib.py`, `integrity.py`, `integrity.json`, `assets.csv` | Git and release identities, bounded archive reads, Mach-O page checks, package and source matching. |
| `reference.py`, `vm.py`, `vm.json`, `ci_lengths_and_hashes.csv`, `predictions.csv`, `bridge.csv`, `domains.csv` | Independent reference, CI check, recomputed timing and oracle evidence. The 216 prediction rows include 72 from the failed job's completed Control. No prior W8 success is inferred. |
| `models.py`, `mil.json`, `wiring.py`, `wiring.json` | Serialized offline checks, negative controls and independent connection/weight specification for W graphs. |
| `wheels.py`, `wheel-metadata.json` | Separate public metadata check. Hashes describe candidates, not an installed Mac. |
| `suites.py`, `suites.log` | Original project portable and gate tests, pure API tests and candidate regressions. |
| `challenge.py`, `original-*`, `candidate-*` | Temporary fork, real inner receipt, inert malformed fixtures, synthetic scheduling and coverage checks. “Accepted” means that function returned without raising. The structural column checks `read_archive` and `inspect`. It excludes later CLI trust checks. |
| `integration.py`, `integration.json` | Local publisher replay, operator-kit comparison and mock annotation classification. The private-control tests never certify placement. |
| `diagnostics.py`, `diagnostics.json`, `differences.py`, `delta.json` | Synthetic trace census, privacy sentinels, local OS, source status, differences between the builds. |
| `preflight.py` | Standalone, before launching on Mac. Validates the pinned release ZIP, checks a supplied unpacked folder or checks basic tool presence with `--mac`. It never runs the kit. |
| `screen.py` and `anchors.json` | Standalone read-only pre-screen for this released build. Keep together. It checks all required no-trace timing and corpus fields using the externally regenerated reference fingerprints. It emits no identifiers. |
| `hardening.patch` | Local candidate only. Apply with `git apply --check` then `git apply` in a separate clean copy of e551ea8. The kit builder requires a clean commit. Do not label a modified build e551ea8. No rebuilding was attempted. |

For a private return from the **original** release, run `python3.12 -I out/screen.py /path/to/receipt.zip`. It expects a complete smoke or an otherwise complete pilot/full with diagnostics disabled, no manufacturing annotations and the exact original build. Exit 2 means quarantine for manual review. Its compressed input cap of 32 MiB is a local screening choice. It does not import, publish, discard, certify, anonymize or validate the truth of an event. Review optional fields, claims and raw traces separately under consent. A successful screen still requires manual review. Do not run any code supplied by a participant.

## Audit execution notes

- The frozen source remained clean. Temporary staged code was run with single-thread environment settings and `PYTHONHASHSEED=0`. All timings in the conclusions are calculated from original public recording rows. Wall times for the Linux checks have no benchmarking meaning.
- Early development runs exposed reviewer harness errors. An original-export hash field was mistaken for a bundled archive member, a fixture shared an output name with a mocked run, a module name collided with a project module, a Python bool compared equal to zero in fixture generation, and a negative staging test initially selected the wrong argument. I corrected the harness and repeated the affected checks. These are not failures of the audited kit. The final commands and raw results supersede preliminary audit debugging only.
- No credentials or real identifiers were used for negative tests. The sample tag in deleted patch lines is the published documentation placeholder. Address and email literals in fixtures are reserved examples. Generated tags, run UUIDs, host paths and arbitrary environment data were excluded. The first public download URLs and repository identity are retained for reproducibility.


The second replay used a fresh working directory with the same inspected public downloads and a new clone for the diff. The two runs agree bytewise on the files indexed by `repeatability.json`. Earlier command times, suite durations and initial HTTP metadata are in `first-*`. The last replay includes the direct project-root HTTP check. The PyPI metadata acquisition was a separate `python out/wheels.py` run, exit 0. No physical tests were simulated as real results.
