"""Portable actual-entrypoint tests for the optional duration diagnostic."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import statistics as st
import math
import sys
import tempfile
import unittest

TOOLS=Path(__file__).resolve().parents[1]/'tools'
sys.path.insert(0,str(TOOLS))
import duration_shadow as s

def sha(text):return hashlib.sha256(text).hexdigest()
def write(path,obj):
    data=json.dumps(obj,sort_keys=True).encode()+b'\n';path.write_bytes(data);return sha(data)
def durations(n):return [231000+(i*i%31)*1000 for i in range(n)]
def rows(n,policy,bind,phase):
    out=[];t=10000
    for i,d in enumerate(durations(n)):
        vector=i%phase
        out.append(dict(iteration=i,vector=vector,exact=True,start_ns=t,end_ns=t+d,predict_ns=d,
                        policy=policy,cell_binding=bind,input=sha(f'input{vector}'.encode()),
                        actual=sha(f'result{vector}'.encode())))
        t+=d+123
    return out

class DurationShadow(unittest.TestCase):
    def cli(self,*args,raw=None):
        if '--recording-id' not in args:args=(*args,'--recording-id',{'panel':'H023','untraced':'P004','stream':'S020'}[args[0]])
        if args[0]=='panel' and '--build-sha256' not in args:
            p=Path(args[args.index('--receipt')+1]);args=(*args,'--build-sha256',sha((p.parent/'BUILD.json').read_bytes()))
        return subprocess.run([sys.executable,'-B',str(TOOLS/'duration_shadow.py'),*map(str,args)],
                              input=raw,capture_output=True,timeout=30)
    def panel(self,d):
        source='a'*40
        doc=dict(schema='hosted-panel-cpu/1',source=source,calls=640,states=20480,policy='CPU_ONLY',placement='UNRESOLVED',
                 private='/Users/never-disclosed',models=[])
        for i,m in enumerate(s.PANEL_LABELS):
            bind=sha(f'binding{i}'.encode())
            doc['models'].append(dict(label=m,binding=bind,receipt_sha256='b'*64,
                                    compiled_sha256='c'*64,calls=rows(64,'CPU_ONLY',bind,64)))
        p=d/'one-hosted-cpu.json';digest=write(p,doc)
        write(d/'BUILD.json',dict(source_commit=source,build_host='26.7.3',private='/Users/private'))
        return p,digest,doc
    def cell(self,d):
        (d/'vectors').mkdir()
        key=write(d/'binding.json',dict(label='W8',policy='CPU_AND_NE',host={'private':'/Users/hidden'}))
        expected=[dict(index=i,input=sha(f'input{i}'.encode()),expected=sha(f'result{i}'.encode())) for i in range(8)]
        write(d/'vectors'/'expected.json',expected)
        calls=rows(72,'CPU_AND_NE',key,8)
        return write(d/'untraced.json',dict(binding=key,mode='predict',traced=False,calls=calls))
    def logs(self,out):
        a=[json.loads(line) for line in (out/'predictions.jsonl').read_text().splitlines()]
        b=[json.loads(line) for line in (out/'truth.jsonl').read_text().splitlines()]
        key=lambda r:(r['recording_id'],r['os'],r['model'],r['index'])
        self.assertEqual(list(map(key,a)),list(map(key,b)))
        self.assertEqual(len(set(map(key,a))),len(a))
        self.assertTrue(all('duration_ns' not in r and 'start_ns' not in r for r in a))
        return a,b
    def assert_median(self,a,b,result,group,train):
        fixed=st.median(n/1000 for n in train)
        self.assertTrue(all(x['fixed_median_us']==fixed for x in a))
        errors=[abs(x['duration_ns']/1000-fixed) for x in b]
        self.assertEqual([x['absolute_error_us']['fixed_median'] for x in b],errors)
        score=result['groups'][group]['scores']['fixed_median']
        self.assertEqual(score,dict(mae_us=st.mean(errors),rmse_us=math.sqrt(st.mean(e*e for e in errors))))
        self.assertTrue(all('fixed_median' not in x['negative_log_score_nats'] for x in b))
    def test_median_even_training_and_frozen_after_extreme(self):
        # Distinguish the median from a mean; even-count midpoint is required.
        train=[1000+(i*i%31)*1000 for i in range(39)]+[1000000]
        p=s.Shadow(train);m=st.median(x/1000 for x in train)
        self.assertNotEqual(m,st.mean(x/1000 for x in train))
        a=p.next();self.assertEqual(a['fixed_median_us'],m)
        t=p.observe(40,1000000000);self.assertEqual(t['absolute_error_us']['fixed_median'],abs(1000000000/1000-m))
        self.assertEqual(p.next()['fixed_median_us'],m)
    def test_panel_cli_and_reproduce(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);p,digest,doc=self.panel(d)
            outs=[d/'out',d/'repeat']
            for out in outs:
                r=self.cli('panel','--receipt',p,'--sha256',digest,'--out',out)
                self.assertEqual(r.returncode,0,r.stderr)
                result=json.loads(r.stdout);self.assertEqual(result['series'],10)
                self.assertEqual(result['groups']['26']['calls'],240)
                self.assertEqual(result['placement'],'UNRESOLVED')
                self.assertEqual(result['requested_policy'],'CPU_ONLY')
                a,b=self.logs(out);self.assertEqual(len(a),240)
                self.assertEqual(b[0]['duration_ns'],durations(64)[40])
                self.assert_median(a,b,result,'26',durations(64)[:40])
                for name in ('predictions.jsonl','truth.jsonl','summary.json'):
                    text=(out/name).read_text()
                    self.assertNotIn('/Users/',text);self.assertNotIn(doc['models'][0]['binding'],text)
                    self.assertEqual((out/name).stat().st_mode&0o777,0o600)
            for name in ('predictions.jsonl','truth.jsonl','summary.json'):
                self.assertEqual((outs[0]/name).read_bytes(),(outs[1]/name).read_bytes())
            self.assertEqual(sha(p.read_bytes()),digest)
            # Refuse reuse; no append or overwrite.
            self.assertEqual(self.cli('panel','--receipt',p,'--sha256',digest,'--out',outs[0]).returncode,2)
    def test_untraced_warmup_and_expected(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);digest=self.cell(d);out=d/'out'
            r=self.cli('untraced','--cell',d,'--sha256',digest,'--out',out)
            self.assertEqual(r.returncode,0,r.stderr)
            a,b=self.logs(out);self.assertEqual(len(a),24)
            self.assertEqual(b[0]['duration_ns'],durations(72)[48])
            self.assertEqual(a[0]['index'],40)
            self.assertEqual(a[0]['os'],'UNTRACED_CELL')
            self.assertEqual(a[0]['recording_id'],'P004')
            q=json.loads(r.stdout);self.assertEqual(q['requested_policy'],'CPU_AND_NE')
            self.assert_median(a,b,q,'UNTRACED_CELL_W8',durations(72)[8:48])
            expected=json.loads((d/'vectors'/'expected.json').read_text())
            expected[0]['expected']='d'*64;write(d/'vectors'/'expected.json',expected)
            bad=d/'bad';r=self.cli('untraced','--cell',d,'--sha256',digest,'--out',bad)
            self.assertEqual(r.returncode,2);self.assertFalse((bad/'summary.json').exists())
    def test_pin_and_malformed_receipts(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);p,digest,doc=self.panel(d)
            bad=d/'bad';r=self.cli('panel','--receipt',p,'--sha256','0'*64,'--out',bad)
            self.assertEqual(r.returncode,2);self.assertFalse(bad.exists())
            r=self.cli('panel','--receipt',p,'--sha256',digest,'--build-sha256','0'*64,'--out',bad)
            self.assertEqual(r.returncode,2);self.assertFalse(bad.exists())
            # Late malformed observation cannot influence earlier forecasts;
            # it leaves a missing truth row and no successful summary.
            doc['models'][0]['calls'][41]['predict_ns']+=1
            q=write(p,doc);r=self.cli('panel','--receipt',p,'--sha256',q,'--out',bad)
            self.assertEqual(r.returncode,2);self.assertFalse((bad/'summary.json').exists())
            self.assertEqual(len((bad/'predictions.jsonl').read_text().splitlines()),2)
            self.assertEqual(len((bad/'truth.jsonl').read_text().splitlines()),1)
    def test_state_prefix_and_write_before_read(self):
        train=durations(40);a=s.Shadow(train);b=s.Shadow(train)
        self.assertEqual(a.next(),b.next())
        with self.assertRaises(ValueError):a.next()
        with self.assertRaises(ValueError):a.observe(41,10000)
        with self.assertRaises(ValueError):a.observe(40,False)
        a.observe(40,231000);b.observe(40,999999)
        pa,pb=a.next(),b.next()
        self.assertNotEqual(pa,pb)
        self.assertEqual(pa['fixed_median_us'],pb['fixed_median_us'])
        self.assertEqual(pa['fixed_median_us'],st.median(n/1000 for n in train))
        pred=io.StringIO();truth=io.StringIO();seen=set();summary=s.Summary()
        ident=s.identity('S001','USER_STREAM','W8')
        def source():
            for i,n in enumerate(durations(42)):
                if i>=40:
                    self.assertEqual(len(pred.getvalue().splitlines()),i-39)
                    self.assertEqual(len(truth.getvalue().splitlines()),i-40)
                yield dict(index=i,duration_ns=n)
        s.series(ident,source(),2,pred,truth,seen,summary)
        with self.assertRaises(ValueError):s.series(ident,source(),2,pred,truth,seen,summary)
    def test_stream_cli_invalid_missing_duplicate(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            raw=[dict(index=i,duration_ns=n) for i,n in enumerate(durations(44))]
            def invoke(folder,records):
                data=''.join(s.line(r) for r in records).encode()
                return self.cli('stream','--model','W8','--count','4','--out',d/folder,raw=data)
            good=invoke('good',raw);self.assertEqual(good.returncode,0)
            a,b=self.logs(d/'good');self.assert_median(a,b,json.loads(good.stdout),'USER_STREAM',durations(44)[:40])
            for i,rec in enumerate((raw[:-1],raw[:41]+[raw[40]]+raw[42:],raw+[raw[-1]],raw+[None,raw[-1]],
                                    raw[:41]+[dict(raw[41],duration_ns=True)]+raw[42:])):
                out=f'bad{i}';r=invoke(out,rec);self.assertEqual(r.returncode,2)
                self.assertFalse((d/out/'summary.json').exists())
            self.assertEqual(self.cli('stream','--recording-id','H001','--model','W8','--count','4','--out',d/'wrongprefix',raw=b'').returncode,2)
            self.assertEqual(self.cli('stream','--recording-id','private-user','--model','W8','--count','4','--out',d/'wrongid',raw=b'').returncode,2)
            self.assertEqual(self.cli('stream','--model','private-user','--count','4','--out',d/'private',
                                      raw=b'').returncode,2)
if __name__=='__main__':unittest.main()
