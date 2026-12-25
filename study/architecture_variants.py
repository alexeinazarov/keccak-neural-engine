"""Only fixed loops and schedule choices. No branch reads a tensor value."""

import torch
from torch.nn.functional import conv2d
from graph import Keccak, select, pi_index
from rho import R
SPEC = {"S": "B,1600", "B": "B,1600", "P": "B,5,1,320", "R": "B,5,5,64", "C": "B,5,5,64", "H": "B,200"}


def shape(k, b):
    return tuple(int(i) for i in SPEC[k].replace("B", str(b)).split(","))


def cyclic(x, dim, n, cut):
    return torch.cat((torch.narrow(x, dim, cut, n - cut), torch.narrow(x, dim, 0, cut)), dim=dim)


def parity(a):
    w = [torch.narrow(a, 1, j, 1) for j in range(5)]
    return ((w[0] * w[1]) * (w[2] * w[3])) * w[4]


def arithmetic(b, b1, b2):
    return b * torch.maximum(-b1, b2)


class Perm(Keccak):
    def __init__(self, k, b, depth=24):
        super().__init__()
        self.k, self.b, self.depth = k, b, depth
        for j in range(24):
            name = "rc" + str(j)
            v = getattr(self, name)
            if k != "B":
                v = 1 - 2 * v
            setattr(self, name, v.reshape(shape("P" if k == "H" else k, 1)))
        if k in ("P", "H"):
            for j in (1, 2):
                v = self.rp[getattr(self, "n" + str(j)).long()]
                self.register_buffer("pn" + str(j), v)
        if k == "C":
            # 25 disjoint groups of 64. No 1600-square matrix.
            w = torch.zeros(1600, 64, 1, 1, dtype=torch.float16)
            for l, r in enumerate(R):
                for z in range(64):
                    w[64 * l + z, (z - r) % 64] = 1
            self.register_buffer("w", w)
            p = torch.zeros(25, 25, 1, 1, dtype=torch.float16)
            for j, o in enumerate(pi_index()[::64]):
                p[j, o // 64] = 1
            self.register_buffer("pi", p)
        if k == "H":
            for n, power in (("down", -1), ("up", 1)):
                self.register_buffer(
                    n, torch.tensor([2.0 ** (power * i) for i in range(8)], dtype=torch.float16)
                )

    def grouped(self, t):
        u = t.reshape(self.b, 1600).transpose(0, 1).reshape(1, 1600, 1, self.b)
        v = conv2d(u, self.w, groups=25)
        v = v.reshape(1600, self.b).transpose(0, 1).reshape(self.b, 25, 1, 64)
        return conv2d(v, self.pi).reshape(self.b, 5, 5, 64)

    def step(self, a, i):
        k = self.k
        if k == "B":
            return self.steps(a, i)[-1]
        if k == "S":
            c = (
                (select(a, self.row0) * select(a, self.row1))
                * (select(a, self.row2) * select(a, self.row3))
            ) * select(a, self.row4)
            d = select(c, self.left) * select(c, self.right)
            b = select(a * select(d, self.repeat_d), self.rp)
            h = arithmetic(b, select(b, self.n1), select(b, self.n2))
        elif k in ("P", "H"):
            c = parity(a).reshape(self.b, 320)
            d = select(c, self.left) * select(c, self.right)
            t = (a * d.reshape(self.b, 1, 1, 320)).reshape(self.b, 1600)
            h = arithmetic(select(t, self.rp), select(t, self.pn1), select(t, self.pn2)).reshape(
                self.b, 5, 1, 320
            )
        else:
            c = parity(a)
            d = cyclic(c, 2, 5, 4) * cyclic(cyclic(c, 2, 5, 1), 3, 64, 63)
            t = a * d
            if k == "R":
                b = select(t.reshape(self.b, 1600), self.rp).reshape(self.b, 5, 5, 64)
            else:
                b = self.grouped(t)
            h = arithmetic(b, cyclic(b, 2, 5, 1), cyclic(b, 2, 5, 2))
        return h * getattr(self, "rc" + str(i))

    def start(self, x):
        if self.k != "H":
            return x
        q = torch.floor(x.reshape(self.b, 200, 1) * self.down)
        return (1.0 - 2.0 * (q - 2.0 * torch.floor(q * 0.5))).reshape(self.b, 5, 1, 320)

    def finish(self, a):
        if self.k != "H":
            return a
        return torch.sum((1.0 - a.reshape(self.b, 200, 8)) * 0.5 * self.up, dim=2)

    def forward(self, x):
        a = self.start(x)
        for i in range(self.depth):
            a = self.step(a, i)
        return self.finish(a)
