"""Private local preflight. Usage: python3 calibrate.py traced.json marks.json
marks.json = ordered JSON array, one decoded interval per call. Inspect endpoints,
including their subsystem, mode, token, process instance and ID, in the raw trace.
This clock diagnostic confers no placement status."""
import sys,json
from pathlib import Path
from witness_v2 import calibration,VERSION,need
if __name__=='__main__':
    r,m=[json.loads(Path(x).read_text()) for x in sys.argv[1:]]
    need(r['traced'] is True and r['protocol']==VERSION and len(r['calls'])==32,'not a v2 diagnostic')
    need(len({x['process'] for x in m})==1 and all(x['process'] and x['subsystem']=='org.keccak.study' and x['category']=='Permutation' for x in m),'mixed source')
    need(len({x[k] for x in m for k in ('begin_row','end_row')})==64,'duplicate endpoints')
    from eligibility import anchors
    anchors(r["calls"])
    lo,hi=calibration(r['calls'],m,r['capture'],r['mode'])
    print(json.dumps(dict(clock='trace_ns + O = host_ns',even_offset=[lo,hi],width=hi-lo,
                          odd_joint_consistent=True,placement='NOT DEMONSTRATED')))
