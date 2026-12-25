"""One binary FP16 Keccak-f[1600]. No sponge, host callbacks or parameterized shifts."""

import torch
from torch import nn

from rho import bit_index, ix, select

# FIPS 202 round constants. The independent oracle generates these by LFSR.
RC = (
    0x1,
    0x8082,
    0x800000000000808A,
    0x8000000080008000,
    0x808B,
    0x80000001,
    0x8000000080008081,
    0x8000000000008009,
    0x8A,
    0x88,
    0x80008009,
    0x8000000A,
    0x8000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x80000001,
    0x8000000080008008,
)


def pi_index():
    return [
        64 * (5 * x + (x + 3 * y) % 5) + z for y in range(5) for x in range(5) for z in range(64)
    ]


def xor(a, b):
    return torch.abs(a - b)


class Keccak(nn.Module):
    def __init__(self):
        super().__init__()
        for i in range(5):
            self.register_buffer("row" + str(i), ix(list(range(320 * i, 320 * (i + 1)))))
        self.register_buffer(
            "left", ix([64 * ((x - 1) % 5) + z for x in range(5) for z in range(64)])
        )
        self.register_buffer(
            "right", ix([64 * ((x + 1) % 5) + (z - 1) % 64 for x in range(5) for z in range(64)])
        )
        self.register_buffer("repeat_d", ix(list(range(320)) * 5))
        r = bit_index()
        self.register_buffer("rp", ix([r[j] for j in pi_index()]))
        for d in (1, 2):
            self.register_buffer(
                "n" + str(d),
                ix(
                    [
                        320 * y + 64 * ((x + d) % 5) + z
                        for y in range(5)
                        for x in range(5)
                        for z in range(64)
                    ]
                ),
            )
        self.register_buffer("one", torch.ones((1, 1), dtype=torch.float16))
        for i, c in enumerate(RC):
            self.register_buffer(
                "rc" + str(i),
                torch.tensor(
                    [[(c >> k) & 1 for k in range(64)] + [0] * 1536], dtype=torch.float16
                ),
            )

    def theta(self, a):
        c = xor(
            xor(select(a, self.row0), select(a, self.row1)),
            xor(select(a, self.row2), select(a, self.row3)),
        )
        c = xor(c, select(a, self.row4))
        d = xor(select(c, self.left), select(c, self.right))
        return xor(a, select(d, self.repeat_d))

    def chi(self, b):
        return xor(b, (self.one - select(b, self.n1)) * select(b, self.n2))

    def steps(self, a, i):
        t = self.theta(a)
        b = select(t, self.rp)
        h = self.chi(b)
        return t, b, h, xor(h, getattr(self, "rc" + str(i)))

    def forward(self, x):
        for i in range(24):
            x = self.steps(x, i)[-1]
        return x
