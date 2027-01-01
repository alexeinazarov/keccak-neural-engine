"""Local verification of the launcher. No Mac hardware inference from doubles."""
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
import hashlib
import json
import os
import subprocess as sp
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import one_run as r
import evidence_extract as extracts


def event(i, clock, x, y, vector, policy, token):
    row=dict(iteration=i,start_ns=clock+2,end_ns=clock+5,predict_ns=3,
             vector=vector,input=x,actual=y,exact=True,policy=policy)
    if token:
        row.update(outer_begin=clock+1,outer_end=clock+6,enabled=True,enabled_end=True,token=token,
                   before=dict(lo=clock,hi=clock,wall=clock+200,cpu=clock),
                   after=dict(lo=clock+7,hi=clock+7,wall=clock+207,cpu=clock+7))
    return row


def paired(traced=True):
    order=[1,0]*4+[0,1]*4
    expected=[dict(input='x'+str(i),expected='y'+str(i)) for i in range(8)]
    receipt=dict(mode='predict',binding='key',traced=traced,schema='paired-calibration/1',
                 order_sha256='digest',controls={},calls=[])
    if traced: receipt['capture']='d'*32
    for j,mode in enumerate(('cpu','gpu')):
        receipt['controls'][mode]=[
            dict(event(i,10*(2*j+i),None,None,0,None,'ab'[j]*32 if traced else None),
                 route=mode) for i in range(2)]
    for j,bit in enumerate(order):
        policies=['CPU_ONLY','CPU_AND_NE']
        if not bit:policies.reverse()
        for policy in policies:
            i=len(receipt['calls'])
            f=j%8
            receipt['calls'].append(event(i,40+i*10,'x'+str(f),'y'+str(f),f,policy,receipt.get('capture')))
    return receipt,'key',order,'digest',expected


class Controls(unittest.TestCase):
    def test_control_projection_removes_metadata_and_refuses_bad_roles(self):
        for traced in (True,False):
            receipt=paired(traced)[0]
            receipt['process']='/Users/sample/private'
            receipt['calls'][3]['host']='privatehost'
            safe=extracts.control(json.dumps(receipt).encode(),traced=traced)
            self.assertNotIn('private',json.dumps(safe))
            self.assertEqual('within_run_only' in safe,not traced)
            self.assertEqual(len(safe['rows']),32)
            self.assertEqual(safe['placement'],'UNRESOLVED')
            receipt['calls'][1]['policy']='CPU_ONLY'
            with self.assertRaises(ValueError):extracts.control(json.dumps(receipt).encode(),traced=traced)

    def test_numeric_csv_and_metadata_only(self):
        raw=(extracts.HEADER+'\n'+''.join(f'{i},{20*i},1,2,{3+i},1,1\n' for i in range(8))).encode()
        line=b'policy=cpu layout=W B=8 calls=8 load_ns=12 wall_ns=160 process_ns=99 exact=yes placement=unknown\n'
        self.assertEqual(extracts.hosted(raw,line)['predictions']['median_ns'],6.5)
        for x,y in [(raw,line+b'/Users/example'),(raw+b',1',line),(raw,line.replace(b'yes',b'no')),
                    (raw.replace(b'1,20,',b'1,1,'),line),(raw.replace(b'2,40,',b'7,40,'),line),
                    (raw,line.replace(b'cpu ',b'gpu '))]:
            with self.assertRaises(ValueError):extracts.hosted(x,y)

    def test_paired_accepted_for_transport_only(self):
        for on in (True,False):
            self.assertIsNone(r.check_pair(*paired(on),traced=on))

    def test_false_pair_nondistinct_key_and_clock(self):
        for mutation in ('policy','actual','token','iteration','vector','enabled_end','outer_begin'):
            params=paired()
            params[0]['calls'][1][mutation]={'policy':'CPU_ONLY','actual':'x0','token':'e'*32,
                   'iteration':True,'vector':True,'enabled_end':False,'outer_begin':0}[mutation]
            with self.assertRaises(ValueError,msg=mutation):r.check_pair(*params)
        params=paired()
        params[2][8]=1
        with self.assertRaises(ValueError):r.check_pair(*params)

    def test_control_token_swapped_or_missing(self):
        for op in ('reused','lost','mixed'):
            params=paired()
            controls=params[0]['controls']
            if op=='reused':
                for row in controls['gpu']:row['token']='a'*32
            elif op=='lost':controls['gpu'].pop()
            else:controls['gpu'][0]['route']='cpu'
            with self.assertRaises(ValueError):r.check_pair(*params)

    def test_unknown_remains_unknown(self):
        for mode in (True,False):
            out=r.outbound('b'*40,mode)
            self.assertEqual(out['placement'],'UNRESOLVED')
            self.assertEqual(out['target_calls'],0)
            if mode:self.assertEqual(out['mixed_request'],'NOT ESTABLISHED')
            else:self.assertEqual(out['recording'],'NONE')

    def test_private_data_not_allowed(self):
        for mode in (True,False):
            for stop in (None,'COMPILE_CONTROL'):
                obj=r.outbound('b'*40,mode,stopped=stop)
                self.assertEqual(obj,r.validate_return(obj,'b'*40,mode))
                for k,v in [('path','/Users/sample'),('serial','device'),('status','user@example.invalid'),
                            ('target_calls',False),('source','a'*40),('stage','secret'),
                            ('project',{'note':'x'}),('placement','ANE_ONLY')]:
                    with self.assertRaises(ValueError,msg=k):
                        r.validate_return(dict(obj,**{k:v}),'b'*40,mode)
        with self.assertRaises(ValueError):r.outbound('not-a-commit',True)

    def test_external_only(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td).resolve()
            # TMPDIR may be under a checkout (or a protected .git sentinel).
            if any((par/'.git').exists() for par in p.parents):
                with self.assertRaises(ValueError):r.private_base(p)
            else:
                self.assertEqual(r.private_base(p),p)
            q=p/'work';q.mkdir()
            (p/'.git').write_text('gitdir: redirected')
            with self.assertRaises(ValueError):r.private_base(q)
        with self.assertRaises(ValueError):r.private_base(ROOT)

    def test_hosted_refusal(self):
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(ValueError):r.require_vm()
        with patch.dict(os.environ,{'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted'}):
            with patch.object(r,'sysctl',return_value='0'):
                with self.assertRaises(ValueError):r.require_vm()

    def test_no_live_mode_from_source(self):
        for args in [[],['--check'],['--hosted-cpu']]:
            with self.assertRaisesRegex(ValueError,'sealed Mac kit'):r.main(args)

    def test_no_custom_or_target_mode(self):
        for args in [['--target'],['--rehearse','--check'],['--check','--hosted-cpu']]:
            res=sp.run([sys.executable,'-B',str(ROOT/'one_run.py'),*args],capture_output=True)
            self.assertEqual(res.returncode,2)

    def test_shell_entry(self):
        env=dict(os.environ,KECCAK_PYTHON=sys.executable)
        res=sp.run(['bash',str(ROOT/'Start Research.command'),'--rehearse'],env=env,
                   capture_output=True,text=True,timeout=45,check=True)
        self.assertEqual(json.loads(res.stdout),dict(mode='offline',models=10,ordered_batches=64,
                         routes=640,model_calls_executed=0,placement='UNRESOLVED'))


class Panel(unittest.TestCase):
    def test_all_raw_to_signed_values_against_independent_bits(self):
        # A distinct implementation: integer lane -> bit string, compare both FP16 bytes.
        from array import array
        for i,x,y in r.panel.ordered_batches(r.panel.preflight(r.SUBSET)):
            for raw in (x,y):
                packed=r.packed(raw)
                words=array('H');words.frombytes(packed)
                if sys.byteorder=='big':words.byteswap()
                self.assertEqual(len(words),51200)
                self.assertLessEqual(set(words),{0x3c00,0xbc00})
                back=bytearray()
                for slot in range(32):
                    for lane in range(25):
                        start=(lane*32+slot)*64
                        signs=''.join('1' if v==0xbc00 else '0' for v in words[start:start+64])
                        back.extend(int(signs[::-1],2).to_bytes(8,'little'))
                self.assertEqual(back,raw,msg=i)

    def test_all_ten_executor_routes_and_bad_eight_cycle(self):
        with tempfile.TemporaryDirectory() as td:
            w=Path(td);plan,vectors,_=r.plan_panel(w)
            fake=w/'bin';fake.mkdir();(fake/'probe').write_bytes(b'not executable')
            observed=[]
            def run(args,**kwargs):
                if args[0]=='/usr/bin/xcrun':
                    path=Path(args[-1])/'model.mlmodelc';path.mkdir()
                    (path/'test').write_text(str(args[3]))
                    return
                self.assertEqual(args[1],'panel-cpu')
                self.assertEqual(args[-2:],['plain','64'])
                cell=Path(args[2])
                key=r.sha(cell/'binding.json')
                label=r.read(cell/'binding.json')['label']
                observed.append(label)
                rows=[]
                for i in range(64):
                    dig=lambda a:hashlib.sha256((cell/'vectors'/f'{a}{i}.bin').read_bytes()).hexdigest()
                    # Synthetic host timeline: prediction=3 ns, gap=17 ns.
                    # Post-call phases sum to 8, subsequent pre-call phases to 9.
                    # These are chosen fixtures, not a reconstruction of actual hardware timings.
                    row=event(i,20*i,dig('x'),dig('y'),i,'CPU_ONLY',None)
                    row.update(cell_binding=key,after_call_ns=1,read_ns=3,compare_ns=1,
                               digest_ns=3,pack_ns=3,provider_ns=2,
                               pacing_window_ns=0,pacing_request_ns=0,before_call_ns=1)
                    if i:
                        row.update(between_ns=3,gap_before_ns=17)
                    rows.append(row)
                data=dict(calls=rows,mode='panel-cpu',traced=False,binding=key)
                r.write_once(Path(args[3]),data)
            with patch.object(r,'ROOT',w),patch.object(r,'require_vm'),patch.object(r.sp,'run',side_effect=run):
                out=r.hosted(w,plan,vectors,dict(binary_sha256=r.sha(fake/'probe'),source_commit='a'*40))
            self.assertEqual(observed,[m['label'] for m in plan['models']])
            self.assertEqual(sum(len(m['calls']) for m in out['models']),640)
            data=r.read(w/'model-00/calls.json')
            for problem in ['mod8','ordering','input','output','missing','policy','binding']:
                bad=deepcopy(data)
                rows=bad['calls']
                if problem=='mod8':
                    for i,row in enumerate(rows):
                        row.update(vector=i%8,input=rows[i%8]['input'],actual=rows[i%8]['actual'])
                elif problem=='ordering':rows.reverse()
                elif problem=='input':rows[4]['input']=rows[3]['input']
                elif problem=='output':rows[-1]['actual']='bad'
                elif problem=='missing':rows.pop()
                elif problem=='policy':rows[0]['policy']='CPU_AND_NE'
                elif problem=='binding':bad['binding']='unbound'
                with self.assertRaises(ValueError,msg=problem):
                    r.verify_64(bad,data['binding'],vectors)

            # The input/output checks alone cannot distinguish timing series for
            # different models that process the same vectors.
            other=r.read(w/'model-01/calls.json')
            self.assertNotEqual(data['binding'],other['binding'])
            r.verify_timing_cell(data,data['binding'])
            r.verify_timing_cell(other,other['binding'])
            swapped=deepcopy(data)
            swapped['calls']=deepcopy(other['calls'])
            r.verify_64(swapped,data['binding'],vectors)
            with self.assertRaisesRegex(ValueError,'wrong timing series'):
                r.verify_timing_cell(swapped,data['binding'])

            # Keep all prediction timestamps and digests exact. Only attack the
            # adjacent phase reconciliation, including its nonnegative type gate.
            for field,value,reason in (
                    ('digest_ns',4,'unreconciled gap'),
                    ('gap_before_ns',18,'unreconciled gap'),
                    ('read_ns',True,'invalid phase'),
                    ('between_ns',-1,'invalid phase')):
                with self.subTest(field=field,value=value):
                    broken=deepcopy(data)
                    broken['calls'][1][field]=value
                    r.verify_64(broken,data['binding'],vectors)
                    with self.assertRaisesRegex(ValueError,reason):
                        r.verify_timing_cell(broken,data['binding'])
            first=deepcopy(data)
            first['calls'][0]['gap_before_ns']=17
            r.verify_64(first,data['binding'],vectors)
            with self.assertRaisesRegex(ValueError,'foreign first gap'):
                r.verify_timing_cell(first,data['binding'])


if __name__=='__main__':unittest.main()
