"""Hash only explicitly selected generated research evidence files."""
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
study = root / "study"
paths = []
for directory in (study / "graphs" / "f1", study / "graphs" / "f8", study / "results"):
    if directory.is_dir():
        paths.extend(p for p in directory.rglob("*")
                     if p.is_file() and not p.is_symlink() and p.name != "artifact_sha256.json")
rows = [{"path": p.relative_to(study).as_posix(), "bytes": p.stat().st_size,
         "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
        for p in sorted(paths)]
out = study / "results" / "artifact_sha256.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(rows, indent=2) + "\n")
print(f"Recorded {len(rows)} evidence file hashes")
