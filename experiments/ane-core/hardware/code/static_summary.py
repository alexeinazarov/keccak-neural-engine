"""Static metrics and challenge classification from the stored exact graph receipts."""
import json, csv, sys, collections
from pathlib import Path
def main():
 root=Path(sys.argv[1]);out=Path(sys.argv[2]);rows=[]
 for f in sorted(root.glob('*/receipt.json')):
  r=json.loads(f.read_text());c=r['cost'];ops=json.loads(f.with_name('ops.json').read_text());v=json.loads(f.with_name('convolutions.json').read_text());types=collections.Counter(o[0] for o in ops)
  w=max(x['weight_shape'][3] for x in v);h=max(x['weight_shape'][2] for x in v);ew=max(x['effective_width'] for x in v)
  rows.append(dict(label=r['label'],batch=r['batch'],exact_states=r['saved_states'],mutants_rejected=r['mutated_states_rejected'],mac_per_state=c['dense_per_state'],nonzero_mac_per_state=c['nonzero_per_state'],modeled_padded_rw_B=c['padded_activation_RW_B'],max_modeled_operand_B=c['max_padded_activation_B'],max_modeled_live_B=c['padded_temp_peak_B'],max_conv_coeff_B=max(x['weight_bytes'] for x in v),max_coeff_L1=max(x['coeff_l1_max'] for x in v),kernel_W=w,kernel_H=h,effective_W=ew,concat=types['concat'],pad=types['pad'],forks=c['forked_producers'],path=c['depth'],ops=r['stats']['ops'],layout_ops=c['layout_ops'],conservative_width='pass' if ew<=13 else 'challenge',height_29='pass' if h<=29 else 'challenge',concat_direct_path='challenge' if types['concat'] else 'absent',physical='unknown'))
 with out.open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
if __name__=='__main__':main()
