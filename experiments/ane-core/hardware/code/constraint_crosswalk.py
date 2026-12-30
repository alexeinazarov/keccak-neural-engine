"""Generate one disposition per candidate for the entire versioned catalog."""
import csv,sys,json
from pathlib import Path
src=Path(sys.argv[1]);out=Path(sys.argv[2]);rows=[]
for r in csv.DictReader(src.open()):
 k=r['label'];b=int(r['batch']);n=int(r['concat']);h=int(r['kernel_H']);w=int(r['kernel_W']);ew=int(r['effective_W']);l1=float(r['max_coeff_L1']);m=int(r['max_modeled_operand_B']);coeff=int(r['max_conv_coeff_B'])
 def add(i,state,ev,test):rows.append(dict(candidate=k,constraint_id=i,disposition=state,observed_or_modeled=ev,remaining_evidence=test))
 for i,state,ev,test in [
 ('A1','challenge' if k.startswith(('H','T')) and b==8 else 'static',f'batch {b}; canonical W endpoints, explicit static NCHW internal geometry','native tensor layout/actual stride'),
 ('A2','static' if m<=2097152 else 'challenge',f'{m} max modeled operand bytes','actual residency, channel/tile packing'),
 ('A3','challenge' if int(r['layout_ops']) else 'static',f"{r['layout_ops']} layout nodes; {n} concat, {r['pad']} pad",'compiled copy/alias inventory'),
 ('A4','hypothesis',f"{r['modeled_padded_rw_B']} modeled bytes/call, {r['mac_per_state']} dense MAC/state",'matched B8/B32 physical bandwidth/time'),
 ('B1','static',f"max coefficient L1 {l1}; {r['exact_states']} exact sample outputs, {r['mutants_rejected']} rejected",'real compiler/device exactness, activation lowering'),
 ('B2','static','static unrolled FP16 model; 24 rounds; defined scope','target compiler accepts rank/shape/op graph'),
 ('B3','static' if ew<=13 and h<=29 else 'challenge',f'kernel width {w}, effective {ew}, height {h}','exact native lowering on target; width/height fields not universal'),
 ('B4','static' if ew<=13 else 'challenge','unit stride and exact group divisibility, dilation recorded','actual supported mode and padding'),
 ('B5','hypothesis','50/64 active/padded channels; 10/16 parity; group 1/2 or depthwise','tile utilization and group-to-core assignment'),
 ('B6','static' if m<=2097152 and coeff<=65536 else 'challenge',f'{m} modeled operand; {coeff} max raw coefficient bytes','actual working set and coefficient residency'),
 ('B7','hypothesis',f"{r['forks']} forks; path {r['path']}",'actual partition/fusion/DMA'),
 ('B8','static',f'bounded integer signs, coefficient L1 {l1}','native replay and intermediate traces'),
 ('B9','static','immutable hashed FP16 weights; compression/INT8 not used','native weight loading and compiled package binding'),
 ('B10','static','single static prediction, no host intermediate repair','actual dispatch/cold/warm overhead'),
 ('B11','unknown','output shape/group recorded; not decoded hardware mode','native exposed tile/accumulator/bank evidence'),
 ('B12','static','bounded per-cell timeout in workflow; local strict export receipts','native compiler failure modes and time'),
 ('B13','unknown','Linux export/replay only, hosted jobs not yet run','macOS15/26 compiler and physical M5 actual capability'),
 ('B14','unknown','paired physical design, no thermal setting changes','matched traces, timings, energy and thermals'),
 ('B15','unknown','no native device counter or placement data','same-request complete coverage; unknown abstains'),
 ('B16','static',f"{r['exact_states']} exact independent states + {r['mutants_rejected']} rejected",'native binding, lane/batch sentinel and trace'),
 ('O01','challenge' if n else 'static',f'{n} explicit concat nodes; raw runtime vs compiler route conflict','actual lowering; pad alternative costs/availability'),
 ('O02','not applicable','one output','check public interface'),
 ('O03','not applicable','one output','check public interface'),
 ('O04','challenge' if b==8 else 'unknown',f'{3200*b} logical FP16 input bytes; actual IOSurface not known','public path buffer allocation'),
 ('O05','hypothesis','one compilation per process in prepared workflow','platform compile failures'),
 ('O06','not applicable','no SDPA','none'),
 ('O07','static','immutable weights and hash binding','compiled artifact equality'),
 ('O08','static','MIL blob parser verifies header and offset','native output exactness'),
 ('O09','not applicable','no direct text API','none'),
 ('O10','not applicable','no GELU','none'),
 ('O11','not applicable','no private weight dictionary','none'),
 ('O12','not applicable','no matmul','none'),
 ('O13','hypothesis','public Core ML; conv constants can fuse','native compiler lowering, not direct MIL syntax'),
 ('O14','static','SSA liveness + exact output validation','native compiler liveness'),
 ('O15','not applicable','no direct runtime restart approach','native load/dispatch time separately'),
 ('O16','static','channel count far below reported 32K case','native compiler'),
 ('O17','hypothesis','1x1 conv maps used where applicable','native comparative timing'),
 ('O18','not applicable','one input','check public interface'),
 ('O19','not applicable','one input','check public interface'),
 ('O20','static','canonical independent lane/batch sentinels in exact tests','native input/output packing')
 ]:add(i,state,ev,test)
assert len(rows)==len(set((r['candidate'],r['constraint_id']) for r in rows))==28*40
with out.open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
