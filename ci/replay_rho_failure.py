"""Reproduce the exact historical file's failure without modifying it."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import torch

root = Path(__file__).resolve().parents[1]
file = root / "historical/2024-02-05_pytorch_rho_failure_excerpt.py"
manifest = json.loads((file.parent / "manifest.json").read_text())
record = next(row for row in manifest if row["file"] == file.name)
assert hashlib.sha256(file.read_bytes()).hexdigest() == record["sha256"]
print("Python", sys.version, "PyTorch", torch.__version__, flush=True)
print("Archived SHA256", record["sha256"], flush=True)
result = subprocess.run([sys.executable, str(file)], capture_output=True, text=True, timeout=30)
print(result.stdout, end="")
print(result.stderr, end="")
expected = "TypeError: roll(): argument 'shifts' (position 2) must be tuple of ints, not Tensor"
assert result.returncode != 0, "Original unexpectedly ran; inspect API behavior"
assert expected in result.stderr, "Different error; not the historical reproduction"
assert "rotated_bytes = torch.roll(lanes, -byte_shifts, dims=2)" in result.stderr
lanes = torch.arange(8).reshape(1, 1, 8)
assert torch.equal(torch.roll(lanes, 1, dims=2), torch.cat((lanes[..., -1:], lanes[..., :-1]), 2))
print("EXPECTED historical exception reproduced from original source; scalar control passed.")
