"""Public CPU reference entry point for the reconstructed tensor Keccak.

The exact 24-round vector-arithmetic permutation is in graph.Keccak.
Message framing is ordinary host code; packing, absorbing and digest
unpacking use Torch tensor arithmetic. This is not a single exported
variable-length Core ML graph or proof of Apple accelerator execution.
"""

import torch

from graph import Keccak, xor

RATE = 136
STATE = 200
DIGEST = 32


def _pad(message: bytes, domain: int) -> bytes:
    if domain not in (0x06, 0x01):
        raise ValueError("use SHA3-256 (0x06) or Keccak-256 (0x01)")
    missing = RATE - len(message) % RATE
    if missing == 1:
        return message + bytes([domain + 128])
    return message + bytes([domain]) + bytes(missing - 2) + b"\x80"


def _pack(data: bytes) -> torch.Tensor:
    """Little-endian bits of each byte in FP16; no NumPy or scalar oracle."""
    values = torch.tensor(list(data), dtype=torch.int32)
    weights = torch.tensor([1, 2, 4, 8, 16, 32, 64, 128], dtype=torch.int32)
    bits = torch.remainder(torch.div(values[:, None], weights, rounding_mode="floor"), 2)
    return bits.to(torch.float16).reshape(1, -1)


def _digest(state: torch.Tensor) -> bytes:
    bits = state[0, :DIGEST * 8].to(dtype=torch.int32).reshape(DIGEST, 8)
    weights = torch.tensor([1, 2, 4, 8, 16, 32, 64, 128], dtype=torch.int32)
    return bytes(torch.sum(bits * weights, dim=1).tolist())


@torch.inference_mode()
def digest(message: bytes, domain: int = 0x06, *, model: Keccak | None = None) -> bytes:
    """Calculate a SHA3-256 or legacy Keccak-256 digest on the CPU."""
    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")
    framed = _pad(message, domain)
    if model is None:
        model = Keccak().eval()
    state = torch.zeros((1, STATE * 8), dtype=torch.float16)
    for start in range(0, len(framed), RATE):
        block = _pack(framed[start:start + RATE] + bytes(STATE - RATE))
        state = model(xor(state, block))
    return _digest(state)


def sha3_256(message: bytes, *, model: Keccak | None = None) -> bytes:
    return digest(message, 0x06, model=model)


def keccak_256(message: bytes, *, model: Keccak | None = None) -> bytes:
    return digest(message, 0x01, model=model)
