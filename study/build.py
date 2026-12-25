import sys
import time

import coremltools as ct
import torch

from convert import lower, save_ep
from validate import Keccak, pack, states, verify_raw, verify_sponge


def build(b):
    torch.set_num_threads(1)
    print(sys.version, torch.__version__, ct.__version__, b, flush=True)
    x = pack(b"".join(states(8)[:b])).clone()
    name = "f" + str(b)
    t = time.perf_counter()
    ep = save_ep(Keccak(), x, name)
    print("loaded strict export", name, time.perf_counter() - t, flush=True)
    f = ep.module()
    with torch.no_grad():
        verify_raw(f, b)
        verify_sponge(f, b)
    lower(ep, name)


if __name__ == "__main__":
    build(int(sys.argv[1]))
