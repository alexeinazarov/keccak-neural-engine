"""Independent known-answer CPU/Metal (MPS) workload for trace capture controls."""
import argparse
import json
import time
from pathlib import Path


def main():
    p=argparse.ArgumentParser();p.add_argument('--device',choices=('cpu','mps'),required=True);p.add_argument('--receipt',type=Path,required=True);p.add_argument('--seconds',type=int,default=5);a=p.parse_args()
    import torch
    torch.set_num_threads(1)
    if not 1<=a.seconds<=8:raise ValueError('bounded control duration required')
    if a.device=='mps' and not torch.backends.mps.is_available():
        a.receipt.write_text(json.dumps({'status':'unavailable','requested_device':'mps'})+'\n');return
    x=torch.ones((256,256),dtype=torch.float32,device=a.device);expected=torch.full((256,256),256.,device='cpu')
    n=0;start=time.monotonic();y=None
    with torch.inference_mode():
        while time.monotonic()-start<a.seconds:
            y=x@x
            if a.device=='mps':torch.mps.synchronize()
            n+=1
        exact= n>0 and torch.equal(y.cpu(),expected)
    a.receipt.write_text(json.dumps({'status':'exact' if exact else 'incorrect','requested_device':a.device,'tensor_device':y.device.type if n else None,'iterations':n,'elapsed_s':time.monotonic()-start,'scope':'Positive-control workload, not Keccak placement evidence'},indent=2)+'\n')
    if not exact:raise AssertionError('trace-control output mismatch')

if __name__=='__main__':main()
