"""Validate generated CI evidence and stage it as ordinary Git-tracked files.

The publisher never executes files downloaded from a build job.
"""
import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path, PurePosixPath

GATES = {"historical-replay", "linux-cpu", "windows-cpu", "linux-conversion", "macos-runtime", "linux-variants", "macos-characterization", "experimental-linux", "experimental-macos", "physical-mac-kit"}


def allowed(path):
    p = PurePosixPath(path)
    if p.is_absolute() or any(x in (".", "..") or x.startswith(".") for x in p.parts):
        return False
    if len(p.parts) >= 2 and p.parts[0] == "results":
        return p.suffix in {".log", ".json", ".csv", ".txt"} or p.as_posix() == "results/native-telemetry.sqlite"
    if len(p.parts) >= 3 and p.parts[0] == "graphs" and (p.parts[1] in {"f1", "f8"} or re.fullmatch(r"variant-[BSPHRC][18]", p.parts[1]) or re.fullmatch(r"experimental-(?:W(?:1|8|32)|V(?:8|32)|Control)", p.parts[1])):
        return p.suffix in {".log", ".json", ".csv", ".txt", ".pt2", ".mlmodel", ".bin"}
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--incoming", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--gate", choices=sorted(GATES), required=True)
    parser.add_argument("--tested-commit", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--attempt", type=int, required=True)
    parser.add_argument("--status", choices=["success", "failure"], required=True)
    args = parser.parse_args()
    assert re.fullmatch(r"[a-f0-9]{40}", args.tested_commit)
    assert args.run_id > 0 and args.attempt > 0
    source = args.incoming.resolve()
    target = args.destination
    expected_name = f"{args.run_id}-{args.attempt}"
    assert target == Path("results") / "runs" / expected_name, target
    assert not target.exists(), "Never overwrite evidence from an existing run"
    assert not any(p.is_symlink() for p in source.rglob("*")), "No symlinks in result payload"
    rows = json.loads((source / "results/artifact_sha256.json").read_text())
    actual = {p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_file()}
    expected = {r["path"] for r in rows}
    assert len(expected) == len(rows)
    assert actual == expected | {"results/artifact_sha256.json"}, "Manifest and payload differ"
    total = 0
    for row in rows:
        rel = row["path"]
        assert allowed(rel), f"Unexpected evidence path: {rel}"
        p = source / rel
        assert p.is_file() and p.stat().st_size <= 40_000_000
        total += p.stat().st_size
        assert hashlib.sha256(p.read_bytes()).hexdigest() == row["sha256"]
        assert p.stat().st_size == row["bytes"]
    assert total <= 80_000_000, "Evidence exceeds configured Git file budget"
    # No result is published until the entire input manifest has been verified.
    target.mkdir(parents=True)
    for rel in sorted(actual):
        out = target / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / rel, out)
    meta = {
        "gate": args.gate, "run_id": args.run_id, "run_attempt": args.attempt,
        "tested_commit": args.tested_commit, "job_result": args.status,
        "source_url": f"https://github.com/alexeinazarov/keccak-neural-engine/commit/{args.tested_commit}",
        "run_url": f"https://github.com/alexeinazarov/keccak-neural-engine/actions/runs/{args.run_id}",
        "file_count": len(rows), "total_bytes": total,
    }
    meta["results_path"] = target.as_posix()
    meta["outputs"] = rows
    (target / "run.json").write_text(json.dumps(meta, indent=2) + "\n")
    (target / "README.md").write_text(
        f"# {args.gate} — run {args.run_id}, attempt {args.attempt}\n\n"
        f"Build result: **{args.status}**. Tested [source commit]({meta['source_url']}). "
        f"[GitHub Actions run]({meta['run_url']}).\n\n"
        "The generated files and [SHA-256 manifest](results/artifact_sha256.json) "
        "are committed unchanged; this is build evidence, not physical ANE telemetry.\n"
    )
    latest = Path("results") / "latest.json"
    latest.write_text(json.dumps(meta, indent=2) + "\n")
    latest_md = Path("results") / "latest.md"
    latest_md.write_text(
        f"# Latest CI result: {args.gate}\n\n"
        f"Build outcome: **{args.status}**. Tested [source commit]({meta['source_url']}). "
        f"[Actions run]({meta['run_url']}).\n\n"
        f"[Browse the {len(rows)} generated evidence files](runs/{expected_name}/README.md); "
        f"[SHA-256 manifest](runs/{expected_name}/results/artifact_sha256.json).\n"
    )
    print(f"Verified and staged {len(rows)} files under {target}, refreshed latest.json and latest.md")


if __name__ == "__main__":
    main()
