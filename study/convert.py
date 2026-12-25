import collections
import time
from pathlib import Path

import coremltools as ct
import torch


def save_ep(m, example, name):
    d = Path("graphs", name)
    d.mkdir(parents=True, exist_ok=True)
    ep = torch.export.export(m.eval(), (example,), strict=True)
    (d / "export.txt").write_text(str(ep))
    torch.export.save(ep, d / "graph.pt2")
    return torch.export.load(d / "graph.pt2")


def lower(ep, name):
    d = Path("graphs", name)
    t = time.monotonic()
    ep = ep.run_decompositions({})
    assert ep.dialect == "ATEN"
    (d / "aten.txt").write_text(str(ep))
    ml = ct.convert(
        ep,
        source="pytorch",
        convert_to="mlprogram",
        minimum_deployment_target=ct.target.macOS15,
        compute_precision=ct.precision.FLOAT16,
        skip_model_load=True,
    )
    print("Conversion seconds", time.monotonic() - t, flush=True)
    ml.save(str(d / "model.mlpackage"))
    spec = ml.get_spec()
    p = spec.mlProgram.functions["main"]
    block = p.block_specializations[p.opset]
    (d / "mil.txt").write_text(str(ml._mil_program))
    (d / "description.txt").write_text(str(spec.description))
    print(
        "Packaged",
        name,
        p.opset,
        collections.Counter(op.type for op in block.operations),
        flush=True,
    )
    return ml
