"""Separate, scalar, forward-scatter, little-endian implementation of FIPS 202."""

import hashlib
import random
import struct

from Crypto.Hash import keccak

from probes import SEED, rotate, rotations


def lfsr_constants():
    v = 1
    for _ in range(24):
        c = 0
        for j in range(7):
            c |= (v & 1) << ((1 << j) - 1)
            v = ((v << 1) ^ (0x71 if v & 0x80 else 0)) & 255
        yield c


def permutation(data, trace=None):
    a = list(struct.unpack("<25Q", data))

    def step():
        if trace is not None:
            trace.append(struct.pack("<25Q", *a))

    for rc in lfsr_constants():
        c = [a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20] for i in range(5)]
        for i in range(25):
            a[i] ^= c[(i - 1) % 5] ^ rotate(c[(i + 1) % 5], 1)
        step()
        a = [rotate(lane, r) for lane, r in zip(a, rotations())]
        step()
        t = a.copy()
        for y in range(5):
            for x in range(5):
                a[y + 5 * ((2 * x + 3 * y) % 5)] = t[x + 5 * y]
        step()
        for i in range(0, 25, 5):
            w = a[i : i + 5]
            for j in range(5):
                a[i + j] = w[j] ^ ((~w[(j + 1) % 5]) & w[(j + 2) % 5])
        step()
        a[0] ^= rc
        step()
    return struct.pack("<25Q", *a)


def blocks(msg, domain=6):
    assert domain in (1, 6)
    buf = bytearray(msg) + bytearray(136 - len(msg) % 136)
    buf[len(msg)] = domain
    buf[-1] |= 128
    return [bytes(buf[i : i + 136]) for i in range(0, len(buf), 136)]


def absorb(state, block):
    assert len(state) == 200 and len(block) == 136
    return bytes(a ^ b for a, b in zip(state, block)) + state[136:]


def sponge(msg, domain=6, perm=permutation):
    state = bytes(200)
    for blk in blocks(msg, domain):
        state = bytes(perm(bytearray(absorb(state, blk))))
    return state[:32]


def expected(m, domain=6):
    if domain == 6:
        return hashlib.sha3_256(m).digest()
    assert domain == 1
    return keccak.new(data=m, digest_bits=256).digest()


def cases():
    rng = random.Random(SEED)
    d = {"empty": b"", "abc": b"abc"}
    for n in [1, 31, 32, 63, 64, 65, 127, 134, 135, 136, 137, 200, 271, 272, 273, 4096]:
        d["ramp_" + str(n)] = bytes(i % 256 for i in range(n))
    for n in [65, 134, 135, 136, 137]:
        d["zero_" + str(n)] = bytes(n)
    for i in range(64):
        d["seed_" + str(i)] = rng.randbytes(rng.randrange(1025))
    return d
