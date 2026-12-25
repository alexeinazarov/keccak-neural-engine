"""Audit physical .mlpackage files. Map each arithmetic operation to a round."""

import csv
import json
from pathlib import Path

import numpy as np
import torch

from milcheck import Saved
from validate import pack, permutation, states, verify_raw, verify_sponge


def audit(b):
    name = "f" + str(b)
    model = Saved(name)
    print("serialized", name, model.stats, flush=True)
    assert model.stats["types"] == dict(gather=264, sub=216, abs=192, mul=24)
    assert model.stats["input_dependent"] == model.stats["ops"] == 696
    assert model.shape == (b, 1600)
    plan = []
    for j, (typ, args, n, s, dt, refs) in enumerate(model.ops):
        r, p = divmod(j, 29)
        phase = "theta" if p <= 19 else "rho_pi" if p == 20 else "chi" if p <= 26 else "iota"
        if typ == "gather":
            assert model.const[args["indices"][0]].dtype == np.uint16
        plan.append([r, phase, n, typ])
    with open("results/" + name + "_operations.csv", "w") as out:
        w = csv.writer(out)
        w.writerow(["round", "phase", "output", "op"])
        w.writerows(plan)
    src = states(32)
    for i in range(0, len(src), b):
        tr = []
        for x in src[i : i + b]:
            t = []
            permutation(x, t)
            tr.append(t)
        checkpoints = {
            29 * r + p: pack(b"".join(z[5 * r + a] for z in tr)).numpy()
            for r in range(24)
            for p, a in [(19, 0), (20, 2), (26, 3), (28, 4)]
        }
        counter = iter(range(696))

        def watch(typ, n, v):
            j = next(counter)
            if j in checkpoints:
                np.testing.assert_array_equal(v, checkpoints.pop(j))
            if j % 29 == 22:
                assert ((v == 0) | (v == 1)).all()

        model(pack(b"".join(src[i : i + b])).numpy(), True, watch)
        assert not checkpoints
    print("32 x 96 observable checkpoints exact", flush=True)

    def offline(t):
        return torch.from_numpy(model(t.numpy(), binary=True))

    verify_raw(offline, b)
    verify_sponge(offline, b)
    print("saved package offline evaluation passed", name, flush=True)
    return model.stats


if __name__ == "__main__":
    Path("results/full.json").write_text(json.dumps({str(b): audit(b) for b in [8, 1]}, indent=2))
