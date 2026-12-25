"""Common byte string test corpus, scalar rotation oracle, no graph constants."""

import hashlib
import struct

import numpy as np
import torch

SEED = 20240205
MASK = (1 << 64) - 1


def rotations():
    x, y = 1, 0
    table = {0: 0}
    for t in range(24):
        table[5 * y + x] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return tuple(table[i] for i in range(25))


def rotate(lane, r):
    return ((lane << r) & MASK) | (lane >> (64 - r))


def rho_oracle(b):
    return struct.pack(
        "<25Q", *(rotate(v, r) for v, r in zip(struct.unpack("<25Q", b), rotations()))
    )


def corpus():
    basis = b"".join((1 << i).to_bytes(200, "little") for i in range(1600))
    raw = basis + np.random.Generator(np.random.PCG64(SEED)).bytes(200000)
    out = b"".join(rho_oracle(raw[i : i + 200]) for i in range(0, len(raw), 200))
    print(
        "rho seed",
        SEED,
        "sha256 inputs",
        hashlib.sha256(raw).hexdigest(),
        "outputs",
        hashlib.sha256(out).hexdigest(),
    )
    return raw, out


def pack(b, k=1):
    a = np.frombuffer(b, np.uint8).reshape(-1, 200)
    z = np.stack([(a >> j) & ((1 << k) - 1) for j in range(0, 8, k)], axis=-1)
    return torch.from_numpy(z.reshape(len(a), -1).astype(np.float16))


def unpack(x, k=1):
    a = x.detach().numpy()
    assert (
        a.dtype == np.float16
        and np.isfinite(a).all()
        and (a == np.floor(a)).all()
        and a.min() >= 0
        and a.max() < 2**k
    )
    a = a.astype(np.uint8).reshape(-1, 200, 8 // k)
    return np.bitwise_or.reduce(a << np.arange(0, 8, k, dtype=np.uint8), axis=-1).tobytes()


def eq(x, y):
    assert x.shape == y.shape and x.dtype == y.dtype == torch.float16 and torch.equal(x, y)
