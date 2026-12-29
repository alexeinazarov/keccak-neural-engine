"""Synthetic tests of the complete witness.check interface. No Apple events."""
import json,sys,tempfile,struct,unittest,copy
from pathlib import Path
base=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(base/'runtime'/'mac'),str(base/'tools')]
import witness_v2 as w,static_macho as st
def put(f,x):
    f.write_text(json.dumps(x,sort_keys=True));return w.fingerprint(f)
def mock(d):
    run=d.parent
    h=put(run/'binding.json',dict(host='synthetic'))
    tok='a'*32
    calls=[];marks=[];execs=[];phases=[]
    for i in range(32):
        t=i*1000
        calls.append(dict(iteration=i,token=tok,exact=True,enabled=True,enabled_end=True,
                         outer_begin=t+98,start_ns=t+102,end_ns=t+398,outer_end=t+402,
                         before=dict(lo=t+70,hi=t+80,wall=1000000+t+75,cpu=t+80),
                         after=dict(lo=t+415,hi=t+425,wall=1000000+t+420,cpu=t+425)))
        marks.append(dict(iteration=i,token=tok,name='KnownControl',mode='cpu',id=i+1,end_id=i+1,
            begin=t,end=t+300,process='p',subsystem='org.keccak.study',category='Permutation',
            begin_row=f'table-0.xml#{2*i+1}',end_row=f'table-0.xml#{2*i+2}'))
        execs.append(dict(iteration=i,process='p',capture=tok,program='probe',request=f'r{i}',sign_id=i+1,
                kind='completed_computation',segment='s',device='CPU',row=f'table-1.xml#{i+1}',
                join_row=f'table-4.xml#{i+1}',start=t+10,end=t+250))
        phases.extend(dict(token=tok,i=i,mode='cpu',phase=p) for p in 'BE')
    put(d/'traced.json',dict(mode='cpu',traced=True,capture=tok,protocol=w.VERSION,binding=h,calls=calls))
    tables=[('os-signpost',64),('synthetic-compute',32),('synthetic-partition',1),('synthetic-loss',1),
            ('synthetic-request',32),('time-profile',1)]
    toc=d/'toc.xml'
    toc.write_text('<trace-toc><run number="1"><data>'+''.join('<table schema="'+s+'"/>' for s,n in tables)+'</data></run></trace-toc>')
    ids=w.identities(w.ET.parse(toc).getroot())
    tt=[]
    for i,(name,count) in enumerate(tables):
        p=d/f'table-{i}.xml';p.write_text('<trace><node>'+'<row/>'*count+'</node></trace>')
        tt.append(dict(schema=name,run='1',instance=1,matching_tables=1,status='rows',file=p.name,
             sha256=w.fingerprint(p),rows=count,export={'exit':0},**ids['1',name,1],
             xpath=f'/trace-toc/run[@number="1"]/data/table[@schema="{name}"]'))
    idx=dict(tables=tt,toc_instances=len(tt),families=w.family_table(tt),toc_sha256=w.fingerprint(toc),
            protocol=w.VERSION,valid_record=True,mode='cpu',binary='probe',binding=h,
            observer=dict(pre_token='b'*32,post_token='c'*32,observer_exit=0,ready=True,matched=True,alive_after=True,tail_ping=True,count=64,phases=phases))
    # Synthetic observer payloads: independent replay tests exact raw bytes and sentinels.
    raw=d/'observer-private';raw.mkdir();tokens=[]
    for token,items in [('b'*32,[dict(token='b'*32,i=0,mode='ping',phase=p) for p in 'BE']),
                        (tok,phases),('c'*32,[dict(token='c'*32,i=0,mode='ping',phase=p) for p in 'BE'])]:tokens.extend(items)
    (raw/'observer-private.ndjson').write_text(''.join(json.dumps(dict(eventType='signpostEvent',signpostName=('Ready' if r['mode']=='ping' else 'KnownControl'),processID=5,subsystem='org.keccak.study',category='Permutation',eventMessage=f"v2 cap={r['token']} call={r['i']} mode={r['mode']} phase={r['phase']}"))+'\n' for r in tokens))
    (raw/'observer-private.err').write_text('');put(raw/'observer-tokens.json',tokens)
    idx['observer_files']={p.name:w.fingerprint(p) for p in raw.iterdir()}
    doc=dict(schema=w.VERSION,process='p',capture=tok,binding=h,compiled='probe',ops='known-cpu-1',mode='cpu',
        index=put(d/'index.json',idx),raw_trace='synthetic',complete_inventory=True,loss='checked_zero',
        loss_locators=['table-3.xml#1'],marks=marks,executions=execs,
        mapping=[dict(segment='s',members=[0],device='CPU',program='probe',ops='known-cpu-1',
                      basis='observed_partition',row='table-2.xml#1')])
    flags={k:True for k in ('payloads_verified','causal_links_verified','no_unresolved_partitions','no_event_loss','complete_computational_coverage')}
    review=dict(protocol=w.VERSION,decoded_sha256=put(d/'decoded-v2.json',doc),
                index=doc['index'],raw_trace='synthetic',**flags)
    _,_,records=w.validate(calls,'cpu',doc,w.xml_bind(d,idx),1,'CPU')
    fields='iteration device first_op last_op signpost execution mapping start_ns end_ns'.split()
    raw=[dict(zip(fields,map(str,z))) for z in records]
    return [d,idx,calls,review,1,'CPU',False,raw]
class Test(unittest.TestCase):
    def test_control_structural_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)/'CPUCombined';d.mkdir()
            args=mock(d)
            self.assertEqual(w.check(*args),(98,102))
            for key in ('missing observer data','wrong ordinal','bad csv','no review','foreign trace','wrong digest'):
                bad=copy.deepcopy(args)
                if key=='missing observer data':bad[1]['observer']['phases'].pop()
                if key=='wrong ordinal':bad[1]['tables'][0]['toc_ordinal']=2
                if key=='bad csv':bad[-1][0]['start_ns']='0'
                if key=='no review':bad[3]['payloads_verified']=False
                if key=='foreign trace':bad[3]['raw_trace']='x'
                if key=='wrong digest':bad[3]['decoded_sha256']='x'
                with self.subTest(case=key),self.assertRaises(ValueError):w.check(*bad)
            (d/'table-2.xml').write_text('<trace/>')
            with self.assertRaises(ValueError):w.check(*args)
    def test_raw_observer_digest_and_missing_tail(self):
        from stream_v2 import verify_raw
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)/'CPUCombined';d.mkdir();args=mock(d);idx=args[1];r=d/'observer-private';f=r/'observer-private.ndjson';old=f.read_bytes()
            self.assertTrue(verify_raw(d,idx,'a'*32,'cpu'))
            f.write_bytes(old+b'{}\n')
            with self.assertRaises(ValueError):verify_raw(d,idx,'a'*32,'cpu')
            # Even a rewritten hash and token list cannot compensate for missing tail sentinel.
            f.write_bytes(b'\n'.join(old.splitlines()[:-2])+b'\n');q=r/'observer-tokens.json';tokens=json.loads(q.read_text())[:-2];put(q,tokens)
            idx['observer_files']={p.name:w.fingerprint(p) for p in r.iterdir()}
            with self.assertRaisesRegex(ValueError,'sentinel'):verify_raw(d,idx,'a'*32,'cpu')
    def test_headers_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'synthetic'
            for cpu,size in [(0x100000c,8),(0x1000007,8),(0x100000c,16)]:
                p.write_bytes(struct.pack('<10I',0xfeedfacf,cpu,0,2,1,8,0,0,27,size))
                if (cpu,size)==(0x100000c,8):st.verify(p,st.digest(p))
                else:
                    with self.assertRaises(ValueError):st.verify(p,st.digest(p))
                with self.assertRaises(ValueError):st.verify(p,'0'*64)
if __name__=='__main__':unittest.main()
