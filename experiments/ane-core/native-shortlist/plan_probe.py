"""Public compute plans, not proof of actual placement. No model predictions."""
from pathlib import Path
import argparse, json, math, re, sys
from verify_panel import sha,need
from mil_audit import ordered_pairs
def audit_policy(entry, semantic, mil_text):
 """Do not confuse API completion with matching the program or running it."""
 rows = entry['operations']
 entry.update(status='partial', query_status='partial', static_correspondence='unresolved',
              runtime_coverage='not measured', mil_ordered_match=None, return_match=False,
              device_preferences='unresolved')
 entry.pop('mil_error', None)
 if not rows:
  return
 if not any('query_error' in r for r in rows):
  entry['query_status']='complete'
 active = [r for r in rows if r['op'].removeprefix('ios18.')!='const']
 if active and all(r.get('preferred') in ('MLCPUComputeDevice','MLGPUComputeDevice',
                  'MLNeuralEngineComputeDevice') and r['preferred'] in (r.get('supported') or [])
                  and type(r.get('supported')) is list for r in active):
  entry['device_preferences']='available'
 if mil_text is None:
  entry['mil_error']='absent'
  return
 try:
  pairs = ordered_pairs(mil_text,rows)
  entry['mil_ordered_match']=len(pairs)
  # Restrict to the observed single-function, flat, single-return grammar.
  returns = re.findall(r'(?m)^\s*\}\s*->\s*\(\s*([A-Za-z_]\w*)\s*\)\s*;\s*$',mil_text)
  expected = semantic['output']
  entry['return_match']=(returns==[expected] and mil_text.count('->')==1
                          and not re.search(r'(?m)^\s*return\b',mil_text)
                          and pairs[-1][1]==expected)
  nonconstant = [(op,name) for op,name in pairs if op!='const']
  src = semantic['operations']
  need(src and type(semantic['semantic_operation_count']) is int
       and len(src)==semantic['semantic_operation_count']
       and all(type(op['ordinal']) is int and op['ordinal']==i for i,op in enumerate(src)),
       'source inventory')
  need(all(type(r['ordinal']) is int and type(r['nested_blocks']) is int for r in rows)
       and len({name for _,name in pairs})==len(pairs),'ambiguous plan')
  need(nonconstant==[(op['operator'],op['output']) for op in src] and entry['return_match'],
       'operation signatures or return differ')
  entry['static_correspondence']='ordered operators, outputs and return match'
  if entry['query_status']=='complete' and entry['device_preferences']=='available':
   entry['status']='complete'
 except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
  entry['mil_error']=type(exc).__name__


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('model',type=Path);p.add_argument('output',type=Path);p.add_argument('semantic',type=Path);a=p.parse_args()
 result={'schema':'shortlist-plan/2','placement':'not evaluated','policies':{},'device_inventory':{},'errors':[]}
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
  entry={'status':'unresolved','operations':[],'query_status':'unresolved',
         'static_correspondence':'unresolved','runtime_coverage':'not measured'};result['policies'][policy]=entry
  try:
   plan=MLComputePlan.load_from_path(str(a.model),compute_units=getattr(ct.ComputeUnit,policy))
   ops=plan.model_structure.program.functions['main'].block.operations
   for i,op in enumerate(ops):
    row=dict(ordinal=i,op=op.operator_name,outputs=[v.name for v in op.outputs],nested_blocks=len(getattr(op,'blocks',[]) or []))
    try:
     u=plan.get_compute_device_usage_for_mlprogram_operation(op)
     row['preferred']=type(u.preferred_compute_device).__name__ if u and u.preferred_compute_device is not None else None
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
   if mil.is_file():
    entry['mil_sha256']=sha(mil)
   audit_policy(entry,semantic,mil.read_text() if mil.is_file() else None)
  except Exception as e:entry['error']=type(e).__name__
  dump()
 return 0
if __name__=='__main__':sys.exit(main())
