"""One disposable directory, including tables with no recognizable names."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'runtime/mac')]
import hosted_table_survey as h
import witness_v2 as w

class Survey(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.d=Path(temp.name)
        (self.d/'activity.trace').mkdir()
        self.names=['os-signpost','PRIVATE-x','PRIVATE-x',h.CUSTOM,'new-table']
        raw=('<trace-toc><run number="1"><data>'+''.join(
            f'<table schema="{s}" owner="PRIVATE"/>' for s in self.names)+'</data></run></trace-toc>').encode()
        (self.d/'toc.xml').write_bytes(raw)
        ids=w.identities(ET.fromstring(raw))
        self.idx={'toc_sha256':h.digest(raw),'tables':[]}
        for num,s in enumerate(self.names,1):
            rank=self.names[:num].count(s)
            self.idx['tables'].append(dict(schema=s,matching_tables=self.names.count(s),instance=rank,run='1',
                status='outside_filter',**ids['1',s,rank]))
        self.idx['tables'][0].update(file='table-0.xml',status='rows',rows=1,sha256=h.digest(self.xml(1)),
            xpath='/trace-toc/run[@number="1"]/data/table[@schema="os-signpost"]')
        (self.d/'table-0.xml').write_bytes(self.xml(1))
        nat=self.d/'native-interval-export'
        nat.mkdir();(nat/'toc.xml').write_bytes(raw);(nat/'table-0.xml').write_bytes(self.xml(4))
        self.proof=dict(toc_sha256=self.idx['toc_sha256'],xml_sha256=h.digest(self.xml(4)))
        self.commands=[];self.logs=[];self.now=0
    def xml(self,o,echo=None):
        data='' if o==2 else '<row><process><pid>7654321</pid></process><string fmt="PRIVATE">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</string><thread ref="1"/></row>'
        return (f'<trace-query-result><node xpath="//trace-toc[1]/run[1]/data[1]/table[{echo or o}]">'
                f'<schema name="{self.names[o-1]}"><col><mnemonic>process</mnemonic></col>'
                '<col><mnemonic>PRIVATE-HEADER</mnemonic></col><col><mnemonic>thread</mnemonic></col>'
                '</schema>'+data+'</node></trace-query-result>').encode()
    def invoke(self,args,log,limit):
        self.commands.append(args)
        self.assertEqual(args[:3],['xcrun','xctrace','export'])
        self.assertGreater(limit,0);self.assertLessEqual(limit,40)
        path=Path(args[-1])
        o=int(path.stem.split('-')[1])
        path.write_bytes(self.xml(o))
        return dict(exit=0)
    def survey(self,fn=None,space=lambda d:SimpleNamespace(free=2**31)):
        return h.survey(self.d,self.idx,dict(producer_pid=7654321,capture='a'*32),self.proof,
                        fn or self.invoke,self.logs.append,clock=lambda:self.now,space=space)
    def test_all_ordinals_no_raw_values_and_no_second_export(self):
        old=copy.deepcopy(self.idx)
        r=self.survey()
        self.assertEqual(self.idx,old)
        self.assertEqual([r[k] for k in ('bound','total','additional_exports','empty','populated')],[5,5,3,1,4])
        self.assertEqual([a[-3].split(']')[-2] for a in self.commands[:2]],['[1','[2'])
        self.assertEqual([v['source'] for v in r['tables']],['STANDARD','EXTRA','EXTRA','NATIVE','EXTRA'])
        self.assertEqual([v['ordinal'] for v in r['tables']],[1,2,3,4,5])
        self.assertEqual(r['tables'][2]['schema_id'],r['tables'][1]['schema_id'])
        for key in ('pid_literal_rows','thread_tag_rows','token_rows','references'):
            self.assertEqual(r['tables'][2][key],1)
        s=json.dumps([r,self.logs])
        for private in ('PRIVATE','7654321','aaaa','new-table',str(self.d),'xpath'):self.assertNotIn(private,s)
    def test_do_not_retry_an_earlier_failure_or_trust_changed_input(self):
        self.idx['tables'][0]['sha256']='0'*64
        self.idx['tables'][1].update(status='export_failed',
            xpath='/trace-toc/run[@number="1"]/data/table[@schema="PRIVATE-x"][1]')
        r=self.survey()
        self.assertEqual([i['state'] for i in r['tables'][:2]],['CHANGED','PRIOR_EXPORT_NOT_USABLE'])
        self.assertEqual(len(self.commands),2)
    def test_wrong_ordinal_and_multiple_nodes_rejected(self):
        def wrong(args,log,limit):
            self.commands.append(args)
            dest=Path(args[-1])
            dest.write_bytes(self.xml(2,3) if dest.name=='ordinal-2.xml' else self.xml(3).replace(
                b'</trace-query-result>',b'<node/></trace-query-result>'))
            return dict(exit=0)
        r=self.survey(wrong)
        self.assertEqual(r['outcomes']['UNBOUND_XML'],3)
        self.assertEqual(r['bound'],2)
    def test_reuse_native_rejected_but_bound_no_second_capture(self):
        from unittest.mock import patch
        j=SimpleNamespace(inner_context=(SimpleNamespace(native_proof={},native_audit_proof=self.proof),
              self.d,self.idx,dict(producer_pid=7654321,capture='a'*32)))
        result={}
        def store(p,data):result[p.name]=data
        with patch.object(h,'enabled',return_value=True),patch.dict(sys.modules,{'record':SimpleNamespace(invoke=self.invoke)}):
            h.run_once(ROOT,j,self.d,store,self.logs.append)
        item=result['table-survey-details.json']
        self.assertEqual(item['bound'],5)
        self.assertEqual(item['additional_exports'],3)
        self.assertEqual(item['tables'][3]['source'],'NATIVE')
    def test_no_retry_native_attempt(self):
        (self.d/'native-interval-export'/'export.log').write_text('PRIVATE')
        self.proof={}
        r=self.survey()
        self.assertEqual(r['tables'][3]['state'],'PRIOR_EXPORT_NOT_USABLE')
        self.assertEqual(r['additional_exports'],3)
    def test_toc_changed(self):
        (self.d/'toc.xml').write_bytes(b'<trace-toc/>')
        with self.assertRaises(ValueError):self.survey()
        self.assertFalse(self.commands)
    def test_budget_not_zero_rows(self):
        def tick(*a):
            self.now=361
            return self.invoke(*a)
        r=self.survey(tick)
        self.assertEqual(len(self.commands),1)
        self.assertEqual(r['outcomes']['TIME_LIMIT'],3)
        self.assertNotIn('rows',r['tables'][-1])
    def test_disk(self):
        r=self.survey(space=lambda d:SimpleNamespace(free=0))
        self.assertEqual(r['outcomes']['DISK_LIMIT'],3);self.assertFalse(self.commands)
    def test_failed_cleanup(self):
        def stuck(*a):
            self.commands.append(a)
            return dict(exit=None,cleanup_issues=['PRIVATE'])
        r=self.survey(stuck)
        self.assertEqual(r['outcomes']['CLEANUP_STOP'],3);self.assertEqual(len(self.commands),1)
    def test_only_reserved_dispatch(self):
        e={'GITHUB_ACTIONS':'true','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_REPOSITORY':'alexeinazarov/keccak-neural-engine',
           'GITHUB_REF':'refs/heads/research/strict-ane-v2','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'macOS',
           'GITHUB_RUN_ATTEMPT':'1','GITHUB_RUN_NUMBER':'7','HOSTED_SPLIT':'1'}
        self.assertFalse(h.enabled(self.d,e))
        (self.d/'hosted-survey-once.txt').write_text('7\n')
        self.assertTrue(h.enabled(self.d,e))
        for k in e:self.assertFalse(h.enabled(self.d,{**e,k:'8'}))
    def test_suffix(self):
        table={'ordinal':71,'reference_decode':{'typed_agreement':{'per_call':[[0,0]]*17+[[1,1]]*15}}}
        line,=h.projection_summary({'marker_explanation':{'tables':[table]}})
        self.assertIn('[-----------------+++++++++++++++]',line)
        table['ordinal']='PRIVATE'
        with self.assertRaises(ValueError):list(h.projection_summary({'marker_explanation':{'tables':[table]}}))
    def test_budget_summary(self):
        line,=h.export_summary({'tables':[dict(status='empty',elapsed_ms=1200),dict(status='rows',elapsed_ms=990),
                                           dict(status='outside_filter'),dict(status='time_omitted')]})
        self.assertIn('1.200s of 2.190s',line);self.assertIn('1 outside',line)
