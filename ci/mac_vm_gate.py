"""Native Core ML CPU-only correctness plus capability enumeration; no ANE performance claim."""
import platform
import sys
import json
import subprocess
from pathlib import Path

import coremltools as ct
import numpy as np
import torch

from coremltools.models.compute_device import MLComputeDevice
from coremltools.models.compute_plan import MLComputePlan
from validate import verify_raw, verify_sponge

if not __debug__:
    raise RuntimeError("Run with assertions enabled")
assert sys.platform == "darwin" and platform.machine() == "arm64"
print("VM/host platform:", platform.platform())
print(subprocess.run(["xcodebuild", "-version"], check=True, capture_output=True, text=True).stdout)
def describe(device):
    return {"class": type(device).__name__, "cores": getattr(device, "total_core_count", None)}
devices = {}
for key, fn in [
    ("all", MLComputeDevice.get_all_compute_devices),
    ("available", ct.models.MLModel.get_available_compute_devices)
]:
    try:
        devices[key] = [describe(d) for d in fn()]
    except Exception as exc:
        devices[key] = {"unavailable": str(exc)}
print(json.dumps(devices, indent=2))
# No inference of physical pass-through from reported device classes or CPU_AND_NE.
p = Path("graphs/f1/model.mlpackage")
model = ct.models.MLModel(str(p), compute_units=ct.ComputeUnit.CPU_ONLY)
sp = model.get_spec()
inp, out = sp.description.input[0].name, sp.description.output[0].name
def predict(x):
    v = model.predict({inp: x.numpy().copy()})[out]
    assert v.shape == tuple(x.shape) and np.all((v == 0) | (v == 1))
    return torch.from_numpy(v.astype(np.float16))

verify_raw(predict, 1)
verify_sponge(predict, 1)
print("Native Core ML CPU-only exactness verified")
try:
    cp = MLComputePlan.load_from_path(model.get_compiled_model_path(), compute_units=ct.ComputeUnit.CPU_ONLY)
    types = {}
    for op in cp.model_structure.program.functions["main"].block.operations:
        use = cp.get_compute_device_usage_for_mlprogram_operation(op)
        if use:
            v = type(use.preferred_compute_device).__name__
            types[v] = types.get(v, 0) + 1
    print("Preferred CPU-only plan devices (not actual telemetry):", types)
except Exception as exc:
    print("Compute plan unavailable:", repr(exc))
print("ANE physical execution, energy and hardware counters: NOT TESTED")
