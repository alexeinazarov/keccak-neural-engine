"""Optional offline conversion and saved-graph test. Never loads Apple runtime.
Usage: python -B export_fused_linear.py fresh_output_directory --banks 1 --batch 8
Requires the existing pinned Torch/Core ML Tools env; no install or CI action.
"""
import argparse,hashlib,json,sys
from pathlib import Path
import numpy as np
from fused_linear import torch_model,signs,raw,evaluate


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('out',type=Path);p.add_argument('--banks',type=int,choices=(1,3),default=1);p.add_argument('--batch',type=int,choices=(1,8,32),default=8);p.add_argument('--oracle',choices=('nettle','scalar'),default='nettle');a=p.parse_args()
    import torch,coremltools as ct
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'study'))
    from offline import Offline
    from test_fused_linear import nettle
    torch.set_num_threads(1);a.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    if a.oracle=='nettle':f=nettle()
    else:
        import importlib.util
        spec=importlib.util.spec_from_file_location('frozen_comparator_oracle',Path(__file__).resolve().parents[2]/'physical-mac/comparators/oracle.py');ref=importlib.util.module_from_spec(spec);spec.loader.exec_module(ref);f=ref.py_f
    cases=[]
    for i in range(8):
        x=hashlib.shake_256(b'fused-export-v1\0'+bytes([i])).digest(a.batch*200)
        z=signs(x);y=b''.join(f(x[j:j+200]) for j in range(0,len(x),200));assert raw(evaluate(z,a.banks))==y
        cases.append((torch.from_numpy(z.transpose(1,0,2)[None].astype(np.float16).copy()),y))
    with torch.inference_mode():
        m=torch_model(a.banks);ep=torch.export.export(m,(cases[0][0],),strict=True)
        torch.export.save(ep,a.out/'model.pt2');e=torch.export.load(a.out/'model.pt2');m2=e.module()
        for x,y in cases:
            for pred in (m(x),m2(x)):
                assert pred.dtype==torch.float16 and tuple(pred.shape)==tuple(x.shape)
                assert raw(pred.detach().numpy()[0].transpose(1,0,2))==y
        ml=ct.convert(e.run_decompositions({}),source='pytorch',compute_precision=ct.precision.FLOAT16,minimum_deployment_target=ct.target.macOS15,convert_to='mlprogram',skip_model_load=True)
        pkg=a.out/'model.mlpackage';ml.save(str(pkg));offline=Offline(pkg)
        for x,y in cases:assert raw(offline(x.numpy())[0].transpose(1,0,2))==y
    rec={'scope':'offline-eager-export-saved-MIL-no-Apple-runtime','banks':a.banks,'batch':a.batch,'oracle':a.oracle,'groups_per_path':8,'distinct_states':8*a.batch,'torch':torch.__version__,'coremltools':ct.__version__,'stats':offline.stats,'files':{f.relative_to(a.out).as_posix():hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(a.out.rglob('*')) if f.is_file()}}
    (a.out/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
