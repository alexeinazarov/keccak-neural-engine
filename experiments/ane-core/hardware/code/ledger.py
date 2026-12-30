"""Static cost vectors from ledgers, not device traffic. No inference and no downloads."""
from context import need,digest,dump,Path
import json,csv,math,argparse,collections,zipfile,io

def read(p):
    return json.loads(p.read_bytes())
def inspect(net):
    rec=read(net/'receipt.json')
    for n,h in rec['files'].items():
        if n.endswith('pt2'):
            continue
        need(digest((net/n).read_bytes())==h,'file hash '+n)
    st=rec['stats']
    ops=read(net/'ops.json')
    need(len(ops)==st['ops'] and sum(o[5] for o in ops)==st['mac'] and sum(o[6] for o in ops)==st['nonzero_mac'],'ledger checks')
    return rec,ops
def vector(label,r,ops):
    st=r['stats']
    b=r['batch']
    def pad(s):
        return math.prod(s[:-1])*64*((s[-1]*2+63)//64)
    size={st['input']:pad(st['shape'])}
    edges=collections.defaultdict(set)
    kinds={}
    mac=layouts=traffic=0
    prev=None
    changes=0
    idx={st['input']:-1}
    topology=[]
    for i,(typ,n,shp,d,parents,m,z) in enumerate(ops):
        need(n not in idx and all(j in idx for j in parents),'non-SSA')
        topology.append((typ,shp,sorted(idx[j] for j in parents)))
        idx[n]=i
        size[n]=pad(shp)
        kinds[n]=typ
        for p in parents:
            edges[p].add(i)
        traffic+=size[n]+sum(size[p] for p in parents)
        if typ in ('transpose','reshape','slice_by_index','concat','gather'):
            layouts+=1
        if typ=='conv':
            sig=(tuple(shp),m//math.prod(shp))
            changes+=int(prev is not None and sig!=prev)
            prev=sig
    # Logical temporaries live from production through the last nonconstant consumer.
    live=peak=interior_peak=0
    for i,(_,n,_,_,parents,_,_) in enumerate(ops):
        if n!=st['output']:
            live+=size[n]
            peak=max(peak,live)
            if 5<=i<len(ops)-5:
                interior_peak=max(interior_peak,live)
        for p in set(parents):
            if p!=st['input'] and i==max(edges[p]):
                live-=size[p]
    need(live==0,'unreleased output')
    pairs=[(i,next(iter(edges[n]))) for i,(_,n,*_) in enumerate(ops) if len(edges[n])==1]
    near=[i for i,j in pairs if j==i+1 and ops[i][2]==ops[j][2]]
    return dict(graph=label,batch=b,ops=len(ops),depth=st['critical_path'],
                dense_per_state=st['mac']//b,nonzero_per_state=st['nonzero_mac']//b,
                logical_B=st['logical_io_B'],temp_peak_B=st['peak_temp_B'],constant_B=st['constants_B'],
                padded_activation_RW_B=traffic,padded_temp_peak_B=peak,trim_5_ends_peak_B=interior_peak,max_padded_activation_B=max(size.values()),
                layout_ops=layouts,layout_outputs_B=st['layout_output_B'],
                forked_producers=sum(len(edges[n])>1 for n in kinds),
                single_adjacent_equal_shape=len(near),
                single_adjacent_equal_shape_conv_pairs=sum(ops[i][0]==ops[i+1][0]=='conv' for i in near),
                conv_signature_changes=changes,
                topology_sha256=digest(json.dumps(topology,separators=(',',':')).encode()))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('bundle','prior_zip','model','out'):
        p.add_argument(n,type=Path)
    a=p.parse_args()
    need(digest(a.prior_zip)=='aa0231071ebefb7e517786d9d6788b900c8f578c470d282302da875c8b1432fa','prior kit')
    root=a.bundle
    need(digest(root/'SHA256SUMS')=='8aae4b9e57a5f1e41dbecc16479acd227be94593a5b2b1b41f19de92d6ec98d8','manifest')
    for l in (root/'SHA256SUMS').read_text().splitlines():
        h,s=l.split('  ',1)
        need(digest(root/s)==h,'bundle entry')
    e=root/'evidence'
    with zipfile.ZipFile(e/'ANE_affine_frames_20261229.zip') as f:
        need(f.testzip() is None,'embedded CRC')
        nested=[v.split('  ',1) for v in f.read('SHA256SUMS').decode().splitlines()]
        need(sorted(nested)==sorted([[digest(f.read(n)),n] for n in f.namelist() if n!='SHA256SUMS']),'embedded manifest')
    newer=[v for q in ('check-all','block-check') for v in read(e/(q+'.json'))]
    older={v['graph']+'-B'+str(v['batch']):v for p in e.glob('shortlist-astra*.json') for v in read(p)}
    need(len(newer)==len(older)==10,'ten per origin')
    checked={v['label']:v for v in newer}
    need(digest(e/'independent-schedule.json')=='aa49e90a26c2604ac3b9cc8208320c649be3534746060d54a2d61a08a0837f71','schedule')
    w=root/'workflow-rehearsal'
    manifest={n:h for h,n in (s.split('  ',1) for s in (w/'SHA256SUMS').read_text().splitlines())}
    present=[n for n in manifest if (w/n).exists()]
    need(all(digest(w/n)==manifest[n] for n in present),'rehearsal subset')
    targets={v['label']:v for v in read(w/'index.json')['models']}
    selected=['model.mlpackage/Data/com.apple.CoreML/model.mlmodel','model.mlpackage/Data/com.apple.CoreML/weights/weight.bin','ops.json']
    results=[]
    gate={}
    evidence=[]
    with zipfile.ZipFile(a.prior_zip) as arc:
        prior=zipfile.Path(arc,'ANE_1d2f175_Experiment_Kit/graphs/')
        for v in csv.DictReader((e/'comparison.csv').open()):
            k=v['label']
            original=v['origin']=='Astra'
            d=(prior if original else root/'models')/k
            r,ops=inspect(d)
            ref=older[k] if original else r
            if original:
                need(ref['record']==digest((d/'receipt.json').read_bytes()),'prior replay')
            else:
                need(checked[k]['model_sha256']==v['serialized_model_sha256'],'structural identity')
            evidence.append((ref['input_sha256'],ref['output_sha256'],ref.get('states',ref.get('saved_states'))))
            vals=vector(k,r,ops)
            for x,y in [('batch','batch'),('ops','ops'),('depth','critical_path'),('dense_per_state','conv_MAC_per_state'),
                        ('logical_B','logical_B'),('temp_peak_B','peak_B')]:
                need(vals[x]==int(v[y]),k+' '+x)
            need(r['files'][selected[0]]==v['serialized_model_sha256'],'source digest')
            results.append(vals)
            if k in targets:
                path=targets[k]['path'].split('/model.')[0]+'/'
                need(manifest[path+'receipt.json']==targets[k]['receipt_sha256'],'seal')
                gate[k]={n.split('/')[-1]:manifest[path+n]==r['files'][n] for n in selected}
    need(len(evidence)==20 and len(set(evidence))==1 and evidence[0][2]==1800,'comparable panel')
    cost=vector('A32-B32',*inspect(a.model))
    parent=next(r for r in results if r['graph']=='P32-phase-B32')
    need(parent['topology_sha256']==cost['topology_sha256'],'changed dynamic topology')
    results.append(cost)
    a.out.mkdir()
    with (a.out/'costs.csv').open('x',newline='') as f:
        w=csv.DictWriter(f,fieldnames=results[0].keys())
        w.writeheader()
        w.writerows(results)
    dump(a.out/'evidence.json',dict(scope='hash joins and static ledgers only',joined=len(evidence),
        shared_panel=evidence[0],listed_comparisons=sum(v[-1] for v in evidence),
        mutation_rejections=sum(i['mutated_states_rejected'] for i in newer),
        embedded_manifest_entries=len(nested),rehearsal_files_listed=len(manifest),
        rehearsal_available=sorted(present),rehearsal_matches_by_digest=gate))
if __name__=='__main__':
    main()
