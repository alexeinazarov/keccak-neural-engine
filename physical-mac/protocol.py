"""Deterministic requested policy cohorts; never infer execution from eligibility."""
import random

DEVICES={'MLCPUComputeDevice','MLGPUComputeDevice','MLNeuralEngineComputeDevice'}
ANE='MLNeuralEngineComputeDevice'
GPU='MLGPUComputeDevice'
CPU='MLCPUComputeDevice'

def cohort(profile,seed,devices=()):
    if profile=='smoke':return [('Control','CPU_ONLY'),('W8','CPU_ONLY')]
    if profile=='strict':
        if ANE not in devices:return []
        return [('Control','CPU_AND_NE'),('W8','CPU_AND_NE'),('V32','CPU_AND_NE')]
    if profile=='adaptive':
        # Try the preferred eligible policy, then separate GPU and CPU reference
        # policies. MLComputeUnits specifies allowed devices, not execution order.
        policies=(['ALL'] if ANE in devices else [])+(['CPU_AND_GPU'] if GPU in devices else [])+['CPU_ONLY']
        return [('Control','CPU_ONLY')]+[(k,p) for p in policies for k in ('W8','V32')]
    if profile not in ('pilot','full'):raise ValueError('Unknown profile')
    base=['R8','C8','W8','V8','R32','C32','V32'];pairs=lambda xs:[(k,p) for k in xs for p in ('CPU_ONLY','CPU_AND_NE')]
    matched=pairs(base);random.Random(seed).shuffle(matched);cells=[('Control','CPU_AND_NE'),('Control','CPU_ONLY')]+matched
    if profile=='full':
        rest=[(k,p) for k in base+['W32','W1'] for p in ('CPU_AND_GPU','ALL')];random.Random(seed+1).shuffle(rest);cells+=pairs(['W32','W1'])+rest
    return cells
