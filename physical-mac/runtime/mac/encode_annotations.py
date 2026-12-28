"""Translate a reviewed, normalized witness into the prior CSV format.
Never derives facts from time fits. Creates no review or PASS. Local Mac session only.
Run review_inputs.py once before and once after, as documented in EvidenceContract.md."""
from pathlib import Path
import sys,json,csv,io,os
def main():
    build,folder=map(lambda x:Path(x).resolve(),sys.argv[1:])
    sys.path.insert(0,str(build/'mac'))
    from witness_v2 import validate,xml_bind,verify_instances,need,ET
    from eligibility import eligible
    from device import sha,tree
    read=lambda p:json.loads(p.read_text())
    res=folder/'review.json';p=folder/'intervals.csv'
    idx=read(folder/'index.json');c=read(folder/'traced.json');doc=read(folder/'decoded-v2.json')
    b=read(folder.parent/'binding.json');mode=idx['mode'];target=b['label'] not in ('Control','ANEControl')
    need(not res.exists() and not p.is_symlink(),'review already present or invalid output')
    need(doc['raw_trace']==tree(folder/'activity.trace')[0] and doc['index']==sha(folder/'index.json')
        and doc['binding']==idx['binding']==sha(folder.parent/'binding.json') and doc['capture']==c['capture'],'foreign data')
    need(idx['toc_sha256']==sha(folder/'toc.xml') and idx['workload_receipt']==sha(folder/'traced.json'),'input changed')
    eligible(folder.parent,idx,c,folder)
    verify_instances(ET.parse(folder/'toc.xml').getroot(),idx['tables'])
    n=b['program']['ops'] if mode=='predict' else 1
    need(doc['compiled']==(b['compiled_sha256'] if mode=='predict' else idx['binary']),'program')
    need(doc['ops']==(b['ops_sha256'] if mode=='predict' else 'known-'+mode+'-1'),'operations')
    offset,fallback,rows=validate(c['calls'],mode,doc,xml_bind(folder,idx),n,{'predict':'ANE','cpu':'CPU','gpu':'GPU'}[mode],target)
    if fallback:raise ValueError('candidate mixed execution, adjudicate independently before any verdict')
    header='iteration,device,first_op,last_op,signpost,execution,mapping,start_ns,end_ns\n'
    need(p.read_text()==header,'need untouched header only')
    tmp=p.with_name('intervals.csv.new')
    with tmp.open('x',newline='') as h:
        h.write(header)
        csv.writer(h,lineterminator='\n').writerows(rows)
    os.replace(tmp,p)
    print('Structural conversion only',len(rows),'rows','offset bounds',offset)
if __name__=='__main__':main()
