"""Exercise the exact permutation, sponge outside, and deliberate faults."""

import random

import torch

from graph import RC, Keccak, ix, pi_index, select
from oracle import absorb, blocks, cases, expected, lfsr_constants, permutation
from probes import SEED, eq, pack, unpack
from rho import Flat


def states(n=32):
    rng = random.Random(SEED + 1)
    return (
        [absorb(bytes(200), blocks(m)[0]) for m in (b"", b"abc")]
        + [bytes(200), b"\xff" * 200]
        + [rng.randbytes(200) for i in range(n - 4)]
    )


def stage_check(model, inputs):
    traces = []
    for s in inputs:
        z = []
        permutation(s, z)
        traces.append(z)
    a = pack(b"".join(inputs))
    rho = Flat()
    for i in range(24):
        t, b, h, a = model.steps(a, i)
        r = rho(t)
        eq(select(r, ix(pi_index())), b)
        for j, w in enumerate([t, r, b, h, a]):
            assert torch.all((w == 0) | (w == 1))
            eq(w, pack(b"".join(v[5 * i + j] for v in traces)))
    eq(model(pack(b"".join(inputs))), a)
    return a


def hash_batch(messages, apply, domain=6):
    # Finished rows are held on host. Device work on inactive slots is discarded.
    chunks = [blocks(m, domain) for m in messages]
    current = [bytes(200)] * len(messages)
    for j in range(max(map(len, chunks))):
        raw = b"".join(
            absorb(old, c[j]) if j < len(c) else bytes(200) for old, c in zip(current, chunks)
        )
        y = apply(pack(raw))
        data = unpack(y)
        for i, c in enumerate(chunks):
            if j < len(c):
                current[i] = data[i * 200 : i * 200 + 200]
    return [s[:32] for s in current]


def verify_sponge(f, b, domains=(6, 1)):
    data = list(cases().values())
    receipts = {}
    for d in domains:
        checked = 0; filler = 0
        for i in range(0, len(data), b):
            m = data[i : i + b]
            actual = len(m); filler += b - actual
            m += [b""] * (b - actual)
            out = hash_batch(m, f, d)
            assert out == [expected(x, d) for x in m], (i, d)
            checked += actual
        receipts[str(d)] = {"messages": checked, "filler_messages": filler}
        print("sponge domain", d, checked, "passed", flush=True)
    return receipts


def verify_raw(f, b, count=128):
    src = states(count)
    checked = 0
    for i in range(0, count, b):
        a = src[i : i + b]
        y = f(pack(b"".join(a)))
        eq(y, pack(b"".join(permutation(x) for x in a)))
        checked += len(a)
    print(checked, "raw full states passed", flush=True)
    return checked


def negative():
    a = states(8)
    x = pack(b"".join(a))
    good = pack(b"".join(map(permutation, a)))
    for name in ["theta", "rho_pi", "chi", "iota"]:
        m = Keccak()
        if name == "theta":
            m.right.copy_(m.left)
        if name == "rho_pi":
            m.rp.copy_(m.rp.roll(1))
        if name == "chi":
            m.n1.copy_(m.n2)
        if name == "iota":
            m.rc23[0, 0] = 1 - m.rc23[0, 0]
        errors = (m(x) != good).sum(1)
        assert torch.all(errors > 0)
        print("rejected", name, errors.tolist())
    try:
        unpack(torch.full_like(x, 0.5))
    except AssertionError:
        print("invalid 0.5 rejected")
    else:
        raise AssertionError
    assert expected(b"", 6) != expected(b"", 1)
    one = x.clone()
    one[0, 0] = 1 - one[0, 0]
    out = Keccak()(one)
    assert torch.equal(out[1:], good[1:]) and not torch.equal(out[0], good[0])
    print("batch independence single-row mutation passed")


def test_model():
    assert RC == tuple(lfsr_constants())
    m = Keccak().eval()
    for n in [1, 3, 8, 32]:
        data = states(32)[:n]
        y = stage_check(m, data)
        eq(m(pack(b"".join(reversed(data)))), y.flip(0))
        print(n, "rows x 24 rounds x 5 steps and reversal exact")
    verify_raw(m, 8)
    verify_sponge(m, 8)
    negative()


if __name__ == "__main__":
    torch.set_num_threads(1)
    with torch.inference_mode():
        test_model()
