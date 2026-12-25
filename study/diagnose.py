"""Minimal reproducer of the exact expression and historical dimensions."""

import sys
import traceback

import torch

print(sys.version, torch.__version__, flush=True)
torch.manual_seed(20240205)
lanes = torch.randint(0, 256, (5, 5, 8), dtype=torch.uint8)
shift_amounts = torch.tensor(
    [
        [0, 36, 3, 41, 18],
        [1, 44, 10, 45, 2],
        [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56],
        [27, 20, 39, 8, 14],
    ],
    dtype=torch.int64,
)
byte_shifts = (shift_amounts // 8).view(5, 5, 1).expand(-1, -1, 8)
try:
    rotated_bytes = torch.roll(lanes, -byte_shifts, dims=2)
except TypeError as exc:
    traceback.print_exc()
    assert "shift" in str(exc) and "Tensor" in str(exc)
else:
    raise AssertionError("API changed, inspect tensor shifts before interpreting")
assert torch.roll(lanes, 1, dims=2).equal(torch.cat([lanes[:, :, -1:], lanes[:, :, :-1]], 2))
print("Scalar-shift positive control passed")
