"""Public compute plans, not proof of actual placement. No model predictions."""
from pathlib import Path
import argparse, json, math, sys
from verify_panel import sha,need
from mil_audit import ordered_pairs
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('model',type=Path);p.add_argument('output',type=Path);p.add_argument('semantic',type=Path);a=p.parse_args()
 result={'schema':'shortlist-plan/1','placement':'not evaluated','policies':{},'device_inventory':{},'errors':[]}
 def dump():
  q=a.output.with_suffix('.next.json');q.write_text(json.dumps(result,indent=2,allow_nan=False)+'\n');q.replace(a.output)
 try:
  import coremltools as ct
  from coremltools.models.compute_plan import MLComputePlan
  from coremltools.models.compute_device import MLComputeDevice
  need(ct.__version__=='9.0','unexpected Core ML Tools version')
  result['coremltools']=ct.__version__
  for title,fn in [('all',MLComputeDevice.get_all_compute_devices),('available',ct.models.MLModel.get_available_compute_devices)]:
   try:result['device_inventory'][title]=[type(x).__name__ for x in fn()]
   except Exception as e:result['device_inventory'][title]={'status':'unavailable','error':type(e).__name__}
 except Exception as e:
  result['errors'].append({'stage':'import','type':type(e).__name__});dump();return 2
 mil=a.model/'model.mil'
 semantic=json.loads(a.semantic.read_text());result['source_semantic_sha256']=sha(a.semantic);result['source_model_sha256']=semantic['model_sha256']
 for policy in ('CPU_ONLY','CPU_AND_NE','CPU_AND_GPU','ALL'):
  entry={'status':'unresolved','operations':[]};result['policies'][policy]=entry
  try:
   plan=MLComputePlan.load_from_path(str(a.model),compute_units=getattr(ct.ComputeUnit,policy))
   ops=plan.model_structure.program.functions['main'].block.operations
   for i,op in enumerate(ops):
    row=dict(ordinal=i,op=op.operator_name,outputs=[v.name for v in op.outputs],nested_blocks=len(getattr(op,'blocks',[]) or []))
    try:
     u=plan.get_compute_device_usage_for_mlprogram_operation(op)
     row['preferred']=type(u.preferred_compute_device).__name__ if u else None
     row['supported']=[type(v).__name__ for v in u.supported_compute_devices] if u else []
     w=plan.get_estimated_cost_for_mlprogram_operation(op)
     weight=float(w.weight) if w else None
     row['relative_cost']=weight if weight is None or math.isfinite(weight) else None
    except Exception as e:row['query_error']=type(e).__name__
    entry['operations'].append(row)
   by_name={}
   for row in entry['operations']:
    for name in row['outputs']:by_name.setdefault(name,[]).append(row)
   entry['source_crosswalk']=[]
   for op in semantic['operations']:
    hits=by_name.get(op['output'],[])
    entry['source_crosswalk'].append({'source_ordinal':op['ordinal'],'source_operator':op['operator'],'output':op['output'],'plan_ordinals':[h['ordinal'] for h in hits],'unique_base_type_match':len(hits)==1 and hits[0]['op'].removeprefix('ios18.')==op['operator']})
   entry['status']='complete' if ops and all('query_error' not in x for x in entry['operations']) else 'partial'
   if mil.is_file():
    entry['mil_sha256']=sha(mil)
    try:entry['mil_ordered_match']=len(ordered_pairs(mil.read_text(),entry['operations']))
    except Exception as e:entry['mil_ordered_match']=None;entry['mil_error']=type(e).__name__
  except Exception as e:entry['error']=type(e).__name__
  dump()
 return 0
if __name__=='__main__':sys.exit(main())
