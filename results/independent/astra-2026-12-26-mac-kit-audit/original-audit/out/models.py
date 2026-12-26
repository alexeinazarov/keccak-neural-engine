from reference import *
def main():
    check()
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        root=local_kit(tmp).resolve()
        sys.path[:0]=[str(root/i) for i in ('','study','ci','mac')]
        from architecture_milcheck import Saved
        from offline import Offline
        from export_models import structure
        import coremltools as ct
        import torch
        import verify_bundle,device
        assert verify_bundle.verify(root)==117
        results={};expected={};tests=[]
        for label in ('W8','Control','R8','C8','W1','W32','V8','V32','R32','C32'):
            d=root/'artifacts'/label;pkg=d/'model.mlpackage'
            spec=ct.utils.load_spec(str(pkg/'Data/com.apple.CoreML/model.mlmodel'))
            net=(Saved if label[0] in 'RC' and label!='Control' else Offline)(pkg)
            m=structure(net);ops=m.pop('sequence')
            cfg=get(d/'build.json');assert cfg['stats']==m
            old=get(d/'ops.json');assert len(old)==len(ops)
            for x,y in zip(ops,old):
                for k,v in x.items():assert (sorted(v)==sorted(y[k]) if k=='activation_inputs' else v==y[k]),(label,k)
            active={net.output}
            for o in ops[::-1]:
                if o['output'] in active:active.update(o['activation_inputs'])
            assert net.input in active and len(active)-1==m['ops']==m['input_dependent']
            vv=vectors(label,net)
            with tempfile.TemporaryDirectory(dir=tmp) as t:
                device.vectors(label,Path(t))
                assert vv==get(Path(t)/'vectors/expected.json')
            rules={'ops':m['ops'],'types':m['types'],'shape':m['shape'],'opset':spec.mlProgram.functions['main'].opset,'spec_version':spec.specificationVersion,'on_output_path':len(active)-1,'oracle_vector_pairs':len(vv),'independent_shape_dtype_IO':'FP16','package_sha256':cfg['package_sha256']}
            expected[label]=dict(vectors_sha256=sha(json.dumps(vv,sort_keys=True,separators=(',',':')).encode()),ops_sha256=sha(d/'ops.json'),program_sha256=sha(json.dumps(m,sort_keys=True,separators=(',',':')).encode()))
            if label!='Control':
                tt=get(d/'tests.json')
                ref='scalar_reference' if tt.get('reference_only') else 'eager'
                cells=[(r['tensor_in'],r['tensor_out']) for r in csv.DictReader(open(d/'case-hashes.csv')) if r['path']==ref]
                ev,dig=corpus(net if label=='W8' else None,label)
                assert [(r['x'],r['y']) for r in ev]==cells
                expected[label].update(events_sha256=sha(json.dumps(cells,separators=(',',':')).encode()),event_count=len(ev))
                rules.update(reference_hash_pairs_checked=len(cells),extra_MIL_replays=len(ev) if label=='W8' else 0)
            results[label]=rules;print(label,rules['ops'],rules['shape'],rules['opset'],'PASS',flush=True)
        for tag in ['row-swap','one-sign','nan','near','int','wrong-shape','ok']:
            def fault(x):
                # Correct first block when the negative control needs a valid signed tensor.
                y=pair('W8',0)[1].astype('f4')
                if tag=='row-swap':return y[:,:,::-1,:].copy()
                if tag=='one-sign':y.flat[0]*=-1
                if tag=='int':return y.astype('i2')
                if tag=='near':y.flat[0]+=2**-20
                if tag=='nan':y.flat[0]=np.nan
                if tag=='wrong-shape':return y[0]
                return y
            if tag=='ok':continue
            try:device.exact('W8',fault)
            except Exception as e:tests.append([tag,type(e).__name__,getattr(e,'code','reference mismatch')])
            else:raise AssertionError(tag)
        from native_boundary import signed_bits,BoundaryError
        for dt in ('float16','float32','float64','int8','bool','complex64','>f4'):
            try:signed_bits(np.array([1,-1],dtype=dt),(2,))
            except BoundaryError as e:
                assert dt not in ('float16','float32','float64');tests.append([dt,'reject',e.code])
            else:assert dt in ('float16','float32','float64');tests.append([dt,'accept','unit'])
        for val in [0.,float('inf'),float('-inf'),1+2**-20,-1+2**-20]:
            try:signed_bits(np.array([val],'f4'),(1,))
            except BoundaryError as e:tests.append([str(val),'reject',e.code])
            else:raise AssertionError()
        put('mil.json',dict(models=results,boundary=tests,ct=ct.__version__,torch=torch.__version__,numpy=np.__version__,method='Source evaluator on released ML Program protobuf+weights. No .pt2 execution.'))
        put('anchors.json',dict(models=expected,build_sha256=sha(root/'BUILD.json'),lock_sha256=sha(root/'study/requirements-mac.lock')))
        print('all serialized package checks complete')
if __name__=='__main__':main()
