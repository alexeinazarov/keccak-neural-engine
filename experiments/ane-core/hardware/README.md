# Hardware-constrained Keccak exact experiment
Research-only overlay on pinned source 1d2f17575ba3ea6fb391c49b5bdc7f950f34278e, tree af3aed2965c1a16084462015c2ccd9bcaaa80c83. No changes to the physical strict admission gate or existing repository branches. It never asserts physical placement from hosted results.

## Reproduce offline
- Linux x86_64, CPython 3.12, libnettle with nettle_sha3_permute, wheel lock below.
- Extract the exact original commit into a separate clean directory (do not put the overlay inside the copy being hashed).
- Create venv; pip install --only-binary=:all: --require-hashes -r requirements-linux.lock. Run pip check.
- PYTHONDONTWRITEBYTECODE=1 python -B hosted_matrix.py /path/to/pinned /path/to/new-output
- For single cell: PYTHONPATH=/path/to/pinned/study PYTHONDONTWRITEBYTECODE=1 python -B code/qualify_hardware.py /path/to/pinned /path/to/new-model-dir --batch 32 H25
- Re-read all model bytes and compare 1,600 basis, 3 special cases and 197 SHAKE states: PYTHONPATH=/path/to/pinned/study PYTHONDONTWRITEBYTECODE=1 python -B code/recheck.py /path/to/pinned /path/to/output/models /path/to/recheck.json
- PYTHONDONTWRITEBYTECODE=1 python -B transfer.py verify /path/to/output /path/to/pinned
- PYTHONDONTWRITEBYTECODE=1 python -B test_transfer.py /path/to/output /path/to/pinned /path/to/negatives.json
- Fresh build must match original trusted model body, weight blob, ledger and convolution inventory hashes; package manifest UUIDs may change, and exact new manifest is independently checked and sealed. A mismatch stops the transfer, and comparison of both original bodies is required. Do not normalize the raw hash away.

## Hosted research-branch gate
The existing experimental-ci.yml workflow is extended on research/strict-ane-v2 only with the hardware-geometry dispatch choice, preserving the previous gates. This uses a workflow already present on the default branch (GitHub requires this for manual dispatch). The hardware jobs are restricted to this research branch, with a read-only workflow token, standard Ubuntu and selected macos-15 or macos-26. Linux builds the 28 packages and transfers actual verified package bodies; the Mac test compiles all and runs a separate CPU_ONLY corpus and deliberately changed expected output. Each cell has explicit failure receipts; no physical target execution. Mac driver disassembly, symbol and dylib lists plus opaque compiled package hashes are retained. The physical kit gate and main branch are untouched.

## Evidence interpretation
The reference panel and independently generated held-out corpus are synthetic raw Keccak permutation inputs. Not a password cracking benchmark. Model replay is an exact CPU arithmetic interpreter, not Apple's compiler or silicon. CONSTRAINTS.md distinguishes source-level hypotheses from physical admission. Actual compiled or timed physical runs only after explicit review and owner agreement. No private API, runtime/firmware patch, saturation or device-setting changes.
