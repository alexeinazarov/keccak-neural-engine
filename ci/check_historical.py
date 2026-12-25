"""Preserve original 2024 behavior, compare with modern independent oracle."""
import hashlib
import json
import random
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "study"))
from oracle import permutation, expected, sponge, blocks, absorb, cases, SEED

if not __debug__:
    raise RuntimeError("Run with assertions enabled")
history = ROOT / "historical"
manifest = json.loads((history / "manifest.json").read_text())
for row in manifest:
    data = (history / row["file"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == row["sha256"]
    assert len(data.decode().splitlines()) == row["physical_lines"]
assert len(manifest) == 3
h = runpy.run_path(str(history / "2024-01-31_numpy_keccak_192.py"))
other = runpy.run_path(str(history / "2024-01-31_numpy_keccak_197.py"))
perm = h["Keccak_subfuncs_F_order"]
trace = []
def hook(frame, event, arg):
    if frame.f_code is perm.__code__ and event == "line":
        if frame.f_lineno in [123, 126, 133, 139] or (
            frame.f_lineno == 117 and "round" in frame.f_locals
        ):
            trace.append(frame.f_locals["state_arr"].tobytes(order="F"))
    return hook

start = absorb(bytes(200), blocks(b"")[0])
sys.settrace(hook)
try:
    out = perm(bytearray(start))
finally:
    sys.settrace(None)
assert len(trace) == 120
assert b"".join(trace) == (ROOT / "study/tests/nist0.bin").read_bytes()
assert bytes(out)[:32] == expected(b"")
rng = random.Random(SEED)
for data in [bytes(200), b"\xff" * 200] + [rng.randbytes(200) for _ in range(128)]:
    assert perm(bytearray(data)) == permutation(data)
    assert other["Keccak_subfuncs_F_order"](bytearray(data)) == permutation(data)
print("History: 3 SHA-256 verified; 120 NIST checkpoints; 130 raw states, both variants")
n = 0
for msg in cases().values():
    observed = h["Keccak_256"](msg)
    assert observed == other["Keccak_256"](msg)
    correct = expected(msg)
    should_match = len(msg) <= 64 or (len(msg) <= 134 and not any(msg[64:]))
    assert (observed == correct) == should_match
    assert sponge(msg, 6, perm) == correct
    assert sponge(msg, 1, perm) == expected(msg, 1)
    n += 1
print(f"Historical wrapper expected failures preserved; corrected wrapper {n} cases x 2 domains")
