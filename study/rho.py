"""Fixed Rho bit permutation. Columns increase from LSB to MSB within each lane."""

import torch
from torch import nn

R = (0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14)


def ix(a):
    return torch.tensor(a, dtype=torch.int32)


def bit_index():
    return [64 * lane + (z - r) % 64 for lane, r in enumerate(R) for z in range(64)]


def select(a, idx):
    return torch.index_select(a, 1, idx)


class Flat(nn.Module):
    def __init__(self):
        super().__init__()
        self.register_buffer("perm", ix(bit_index()))

    def forward(self, x):
        return select(x, self.perm)
