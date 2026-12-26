from reference import *
def main():
    check();f,_=kit();res={'nist':nist()};calls=[];files=[];ev,dig=corpus();table('domains.csv',dig)
    for pub in (FAIL,PUB):
        payload=receipt(pub);meta=get(payload['run.json']);rid=str(meta['run_id']);ent=meta['outputs'];s=smoke(pub)
        assert meta['tested_commit']==gs('rev-parse',pub+'^')
        assert get(payload['results/artifact_sha256.json'])==ent
        assert {o['path'] for o in ent}==set(payload)-{'README.md','results/artifact_sha256.json','run.json'}
        assert len(ent)==meta['file_count'] and meta['total_bytes']==sum(x['bytes'] for x in ent)
        for o in ent:
            b=payload[o['path']];assert len(b)==o['bytes'] and sha(b)==o['sha256']
            files.append(dict(run=rid,**o))
        m=manifest(s['SHA256SUMS.txt']);assert m=={k:sha(v) for k,v in s.items() if k!='SHA256SUMS.txt'}
        assert s['BUILD.json']==payload['results/physical-mac-kit/BUILD.json']
        build=get(s['BUILD.json']);run=get(s['run.json']);summary=get(s['summary.json'])
        assert build['source_commit']==meta['tested_commit']==run['source_commit']
        assert summary['placement']==run['placement']=='NOT DEMONSTRATED'
        dist=payload['results/physical-mac-kit/distribution-sha256.txt']
        if pub==PUB:
            assert f['BUILD.json']==s['BUILD.json'] and dist==(data/'keccak-mac-kit.zip.sha256').read_bytes()
        z=res[rid]=dict(commit=pub,tested=meta['tested_commit'],job=meta['job_result'],n_outer=len(ent),outer_B=meta['total_bytes'],inner=len(m),inner_B=sum(len(s[k]) for k in m),zip_manifest_value=manifest(dist),build_cli=build['binary_sha256'],cells=run['cells'])
        assert [(a['label'],a['policy']) for a in run['cells']]==[('Control','CPU_ONLY'),('W8','CPU_ONLY')]
        for c in run['cells']:
            lab=c['label'];pr=c['directory']+'/';folder='artifacts/'+lab+'/'
            def obj(k):return get(s[pr+k+'.json'])
            v=obj('binding');host=obj('host');key=sha(s[pr+'binding.json']);assert v['host']==host
            assert host['probe']==build['binary_sha256'] and v['package_sha256']==build['packages'][lab]
            assert v['compiled_sha256']==tree(v['compiled_files'])
            assert v['label']==lab and v['policy']=='CPU_ONLY' and v['compiler_exit']==0
            assert v['ops_sha256']==sha(f[folder+'ops.json']) and v['program']==get(f[folder+'build.json'])['stats']
            assert v['package_sha256']==get(f[folder+'build.json'])['package_sha256']
            assert host['lock']==sha(f['study/requirements-mac.lock'])
            vec=vectors(lab);assert vec==obj('vectors/expected')
            plan=obj('plan');hints=obj('name-hints');ops=get(f[folder+'ops.json'])
            assert all(i==o['ordinal'] for i,o in enumerate(plan))
            for i,(op,q) in enumerate(zip(ops,hints,strict=True)):
                matching=[a for a in plan if op['output'] in a['outputs']]
                assert q==dict(nonconstant=i,op=op['op'],output=op['output'],plan_ordinals=[a['ordinal'] for a in matching],preferred=[a.get('preferred') for a in matching],name_unique_type_equal=len(matching)==1 and matching[0]['op']==op['op'])
            info=z[lab]=dict(host=host,binding_sha256=key,package=v['package_sha256'],compiled_list_digest=v['compiled_sha256'],compiled_file_count=len(v['compiled_files']),compile_ns=v['compile_ns'],scope='compiled bytes unavailable',vectors=vec,plan_rows=len(plan),preferred=collections.Counter(o.get('preferred') or 'unknown' for o in plan),nonconst_preferred=collections.Counter(o.get('preferred') or 'unknown' for o in plan if o['op']!='const'),supported=collections.Counter(','.join(o['supported']) or 'none' for o in plan),hints=len(hints),unique_name_and_type=sum(x['name_unique_type_equal'] for x in hints))
            info.update(unique_name=sum(len(q['plan_ordinals'])==1 for q in hints),
                 unique_ios_base_type=sum(len(q['plan_ordinals'])==1 and re.sub(r'^ios[0-9]+\.', '', plan[q['plan_ordinals'][0]]['op'])==q['op'] for q in hints),
                 plan_types=collections.Counter(o['op'] for o in plan))
            if c['compile_and_exact_exit']!=0:
                assert lab=='W8' and pub==FAIL and all(pr+k+'.json' not in s for k in ['failure','exact','untraced','report'])
                info['timing']='absent';continue
            assert c['report_exit']==c['prediction_exit']==0
            exact,plain,report=[obj(k) for k in ('exact','untraced','report')]
            assert key==exact['binding']==plain['binding']==report['binding']
            assert all(v[k]==report[k] for k in ['host','label','policy','package_sha256','compiled_sha256']) and report['placement']=='NOT DEMONSTRATED'
            info['bridge_load_ns']=exact['load_ns']
            if lab=='Control':
                for mode in ('cpu','gpu'):
                    a=obj(mode+'-plain')
                    assert c[mode+'_exit']==0 and a['binding']==key and len(a['calls'])==8 and a['mode']==mode and a['traced'] is False
                    prev=0
                    for i,r in enumerate(a['calls']):
                        assert r['iteration']==i and r['exact'] is True and r['route']==mode and prev<=r['start_ns']<r['end_ns'];prev=r['end_ns']
                    info[mode+'_plain_checks']=len(a['calls'])
            else:
                assert pub==PUB and exact['mutations']==8 and exact['reversal_nontrivial'] is True and exact['raw']==128
                assert exact['domains']=={k:dict(filler_messages=1,messages=87) for k in ['1','6']}
                for a,b in zip(ev,exact['events'],strict=True):
                    assert (a['x'],a['y'])==(b['x'],b['y']) and b['bridge_wall_ns']>0
                    a.update(dtype=b['bridge_output_dtype'],bridge_ns=b['bridge_wall_ns'])
                table('bridge.csv',ev);info.update(bridge_types=collections.Counter(a['dtype'] for a in ev),oracle_calls=collections.Counter(a['phase'] for a in ev),domains=exact['domains'],mutations=exact['mutations'],raw=exact['raw'],reversal=exact['reversal_nontrivial'])
            assert plain['traced'] is False and plain['mode']=='predict' and len(plain['calls'])==72
            prev=0;lat=[];load=plain['calls'][0]['load_ns']
            for i,r in enumerate(plain['calls']):
                j=i%8;assert r['iteration']==i and r['vector']==j and r['input']==vec[j]['input'] and r['actual']==vec[j]['expected'] and r['exact'] is True
                assert prev<=r['start_ns']<r['end_ns'] and r['predict_ns']==r['end_ns']-r['start_ns'] and r['load_ns']==load
                prev=r['end_ns'];lat.append(r['predict_ns'])
                calls.append(dict(run=rid,label=lab,warmup=i<8,**r))
            a=lat[8:];metrics=dict(first_ns=lat[0],median_prediction_ns=statistics.median(a),load_ns=load,verified=72,warmup_including_first=8)
            assert metrics==report['plain']
            info['timing']={**metrics,'timed_n':len(a),'min_ns':min(a),'max_ns':max(a),'p05_p95_linear_ns':np.quantile(a,[.05,.95]).tolist(),'median_first32_ns':statistics.median(a[:32]),'median_last32_ns':statistics.median(a[32:])}
            print(rid,lab,len(m),info['timing'],info['preferred'],info['unique_name_and_type'])
    table('ci_lengths_and_hashes.csv',files);table('predictions.csv',calls);put('vm.json',res)
if __name__=='__main__':main()
