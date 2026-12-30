"""Re-read stored model packages against Nettle on independent full basis and random states."""
from pathlib import Path
import sys, json, argparse, hashlib
import numpy as np
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'astra'))
from qualify_hardware import source,nettle,many,encode,decode,replay,Saved,need,sha,stats,audit,dump
from arithmetic import raw_states
from ledger import vector
def main():
 p=argparse.ArgumentParser();p.add_argument('source',type=Path);p.add_argument('results',type=Path);p.add_argument('out',type=Path);p.add_argument('--labels',nargs='*');a=p.parse_args()
 source(a.source);data=raw_states();want=many(nettle(),data)
 rows=[]
 for q in sorted(a.results.glob('*/receipt.json')):
  rec=json.loads(q.read_text());d=q.parent
  if a.labels is not None and d.name not in a.labels:continue
  b=rec['batch'];step=b*200
  need({x.relative_to(d).as_posix():sha(x) for x in d.rglob('*') if x.is_file() and x!=q}==rec['files'],'inventory')
  net=Saved(d/'model.mlpackage');st,ops=stats(net);need(st==rec['stats'] and ops==json.loads((d/'ops.json').read_text()),'graph stats')
  for i in range(0,len(data),step):
   part=data[i:i+step];x=encode('W',part.ljust(step,b'\0'));y=decode('W',replay(net,x));need(y[:len(part)]==want[i:i+len(part)],f'{d.name} {i}')
  cv=audit(net);need(cv==json.loads((d/'convolutions.json').read_text()),'convolution inventory')
  need(all(r['groups']>0 and r['weight_shape'][0]%r['groups']==0 for r in cv),'group')
  kinds={};shapes=[net.shape]
  for typ,_,_,s,_,_ in net.ops:kinds[typ]=kinds.get(typ,0)+1;shapes.append(s)
  max_w=max(r['weight_shape'][3] for r in cv);max_h=max(r['weight_shape'][2] for r in cv)
  max_ew=max(r['effective_width'] for r in cv);max_weights=max(r['weight_bytes'] for r in cv)
  memory=rec['cost']['max_padded_activation_B']
  row=dict(label=d.name,model_sha256=rec['files']['model.mlpackage/Data/com.apple.CoreML/model.mlmodel'],states=len(data)//200,input_sha256=sha(data),output_sha256=sha(want),max_rank=max(map(len,shapes)),max_extent=max(max(s) for s in shapes),max_kernel_w=max_w,max_kernel_h=max_h,max_effective_w=max_ew,max_conv_weight_B=max_weights,max_conv_l1=max(r['coeff_l1_max'] for r in cv),max_modeled_operand_B=memory,concat=kinds.get('concat',0),pad=kinds.get('pad',0),op_types=kinds,static_width13=max_w<=13,static_effective_width13=max_ew<=13,static_height29=max_h<=29,static_coeff64KiB=max_weights<=65536,static_modeled_operand2MiB=memory<=2097152,static_rank5=max(map(len,shapes))<=5,physical='unknown')
  rows.append(row);print(d.name,row['states'],max_w,max_h,row['concat'],flush=True)
 dump(a.out,rows)
if __name__=='__main__':main()
