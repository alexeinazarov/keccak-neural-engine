"""Query actual public Core ML runtime device classes, without running a graph."""
import json,sys
from pathlib import Path

def main(path):
    result={'status':'unavailable','devices':[]}
    try:
        import coremltools as ct
        from coremltools.models.compute_device import MLNeuralEngineComputeDevice,MLGPUComputeDevice,MLCPUComputeDevice
        allowed=(MLCPUComputeDevice,MLGPUComputeDevice,MLNeuralEngineComputeDevice)
        objects=ct.models.MLModel.get_available_compute_devices()
        result={'status':'queried','devices':sorted({type(x).__name__ for x in objects if isinstance(x,allowed)})}
    except Exception:
        pass
    Path(path).write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return 0 if result['status']=='queried' else 2
if __name__=='__main__':sys.exit(main(sys.argv[1]))
