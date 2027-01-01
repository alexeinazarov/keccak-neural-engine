"""Offline-only recorder regression: never invokes log, xctrace, or a model."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from xml.etree import ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import hosted_trace_check as host
import hosted_echo as echo
import hosted_fields as fields
import observer_census
import stream_v2
import telemetry_diag as diag
from witness_v2 import identities, verify_instances, xml_bind

TOKEN='b'*32
MESSAGE='v2 cap='+TOKEN+' call=0 mode=predict phase=B'
POSITION='//trace-toc[1]/run[1]/data[1]/table[{}]'


def fixture(schema='os-signpost'):
    toc=ET.fromstring('<trace-toc><run number="1"><data/></run></trace-toc>')
    data=toc.find('run/data')
    items=[]
    for n,name in enumerate(('omitted',schema,'not-selected',schema),1):
        ET.SubElement(data,'table',schema=name)
        rank=n//2 if name==schema else 1
        t=dict(schema=name,run='1',instance=rank,matching_tables=2 if name==schema else 1,
               status='outside_filter',**identities(toc)['1',name,rank])
        if name==schema:
            t.update(status='empty',rows=0,file=f'table-{rank}.xml',export={'exit':0},
                     xpath=f'/trace-toc/run[@number="1"]/data/table[@schema="{name}"][{rank}]')
        items.append(t)
    verify_instances(toc,items)
    return toc,items


def xml(t):
    node=ET.Element('node',xpath=POSITION.format(t['toc_ordinal']))
    declaration=ET.SubElement(node,'schema',name=t['schema'])
    for name in fields.PROFILES[t['schema']][2].split():
        ET.SubElement(ET.SubElement(declaration,'col'),'mnemonic').text=name
    return node


def write(folder,t,node):
    result=ET.Element('trace-query-result')
    result.append(node)
    path=folder/t['file']
    ET.ElementTree(result).write(path)
    n=len(node.findall('row'))
    t.update(sha256=host.sha(path),rows=n,status='rows' if n else 'empty')


class HostedTables(unittest.TestCase):
    def test_selectors(self):
        toc,items=fixture()
        t=items[3]
        x=t['xpath']
        for selector,code in [(x,'EXACT'),(x.replace('"',"'"),'QUOTE_ONLY'),
                              (x.replace('=', ' = '),'LEXICAL'),(POSITION.format(4),'POSITIONAL')]:
            self.assertEqual(echo.classify(selector,t,toc),code)
        for selector in (None,x[:-3],x[:-3]+'[1]',x.replace('1','2'),x.replace('os-signpost','OS-signpost'),
                         x+' | //*',x+'[1]',x.replace('os-signpost','os- signpost'),POSITION.format(2),
                         POSITION.format('04'),POSITION.format(4)[1:],POSITION.format(4)+' ',
                         POSITION.format(4).replace('run[1]','run[2]'),POSITION.format(0),'x'*2049):
            self.assertNotIn(echo.classify(selector,t,toc),echo.ACCEPT)
        for tag in ('data','trace-toc','run','{other}table'):
            bad=ET.fromstring(ET.tostring(toc))
            ET.SubElement(bad.find('run'),tag)
            self.assertNotIn(echo.classify(POSITION.format(4),t,bad),echo.ACCEPT)
        self.assertNotIn(echo.classify(POSITION.format(4),dict(t,instance=1),toc),echo.ACCEPT)

    def test_binding_and_unchanged_physical_gate(self):
        toc,items=fixture()
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            for t in items[1::2]:write(d,t,xml(t))
            def bind(**kw):
                return xml_bind(d,dict(tables=items),require_selector_echo=True,**kw)
            self.assertEqual(len(bind(hosted_toc=toc)),2)
            with self.assertRaises(ValueError):bind()
            t=items[1]
            for fault in ('missing','swapped','duplicate','shift','namespace','namespaced_attr','wrapper','two','bare','late'):
                with self.subTest(fault=fault):
                    node=xml(t)
                    if fault=='missing':node.remove(node[0])
                    if fault=='swapped':node[0].set('name','other')
                    if fault=='duplicate':node.append(xml(t)[0])
                    if fault=='shift':node.set('xpath',POSITION.format(4))
                    if fault=='namespace':node[0].tag='{other}schema'
                    if fault=='namespaced_attr':node.set('{other}xpath','hidden')
                    if fault=='late':node.insert(0,ET.Element('row'))
                    if fault=='wrapper':
                        outer=ET.Element('unexpected');outer.append(node);node=outer
                    if fault=='two':node.append(xml(t))
                    write(d,t,node)
                    if fault=='bare':
                        ET.ElementTree(node).write(d/t['file'])
                        t['sha256']=host.sha(d/t['file'])
                    with self.assertRaises(ValueError):bind(hosted_toc=toc)

    def test_message_fmt_is_not_a_qualified_literal(self):
        toc,items=fixture()
        t=items[1];node=xml(t)
        for i in range(2):
            row=ET.SubElement(node,'row')
            for n in range(1,14):
                if n!=12:ET.SubElement(row,'string').text='PRIVATE'
                elif i:ET.SubElement(row,'os-log-metadata',ref='8')
                else:
                    value=ET.SubElement(row,'os-log-metadata',id='8',fmt=MESSAGE)
                    for tag in ['string']*4+['uint64']*4:
                        ET.SubElement(value,'narrative-text').text='PRIVATE'
                        ET.SubElement(value,tag).text='PRIVATE'
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);write(d,t,node)
            a=diag.inspect_primary(d,t,TOKEN,11,host.sha,toc)
            self.assertEqual(a['columns']['profile'],'MESSAGE')
            self.assertEqual(a['columns']['counts']['typed_payload'],1)
            self.assertEqual(a['columns']['counts']['prior_literal'],1)
            self.assertEqual(a['columns']['counts']['literal'],1)
            self.assertEqual(a['field_hits'],0)
            self.assertNotIn('PRIVATE',json.dumps(a))
            self.assertNotIn(TOKEN,json.dumps(a))
            node.set('xpath','PRIVATE')
            write(d,t,node)
            rejected=diag.inspect_primary(d,t,TOKEN,11,host.sha,toc)
            self.assertEqual(rejected['code'],'ECHO')
            self.assertEqual(rejected['columns'],a['columns'])
            self.assertNotIn('PRIVATE',json.dumps(rejected))

    def test_value_not_name_or_dangling_ref(self):
        toc,items=fixture('os-signpost-arg')
        t=items[3];node=xml(t)
        for i in range(3):
            row=ET.SubElement(node,'row')
            for n in range(1,10):
                value=ET.SubElement(row,'string')
                if n==5 and not i:value.set('id','90');value.text=MESSAGE
            if i==0:ET.SubElement(row,'uint64',id='2',fmt='42').text='42'
            if i==1:ET.SubElement(row,'string',ref='90')
            if i==2:ET.SubElement(row,'string',ref='200')
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);write(d,t,node)
            a=diag.inspect_primary(d,t,TOKEN,11,host.sha,toc)
            self.assertEqual(a['columns'],dict(profile='VALUE',counts=dict(
                carrier=3,other_column_ref=1,unknown_ref=1,fmt=1,text=1)))
            self.assertEqual(a['field_hits'],0)
            node[0][9][0].text='name'
            write(d,t,node)
            a=diag.inspect_primary(d,t,TOKEN,11,host.sha,toc)
            self.assertEqual(a['columns']['profile'],'UNRECOGNIZED')

    def test_empty_coreml_stays_empty(self):
        toc,items=fixture('coreml-os-signpost')
        t=items[1]
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);write(d,t,xml(t))
            a=diag.inspect_primary(d,t,TOKEN,11,host.sha,toc)
            self.assertEqual(a['columns'],dict(profile='COREML',counts={}))
            self.assertEqual(a['rows'],0)


class HostedFrames(unittest.TestCase):
    def replay(self,fault):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);obs=d/'observer-private';obs.mkdir()
            rows=[]
            for tok,n,pid in [('a'*32,1,7),(TOKEN,32,11),('c'*32,1,13)]:
                mode='predict' if n==32 else 'ping'
                for i in range(n):
                    for phase in 'BE':
                        rows.append(dict(subsystem='org.keccak.study',category='Permutation',processID=pid,
                            eventType='signpostEvent',signpostName='Ready' if n==1 else 'Prediction',
                            eventMessage=f'v2 cap={tok} call={i} mode={mode} phase={phase}'))
            lines=[json.dumps(r)+'\n' for r in rows]
            phases=[stream_v2.normalized(line) for line in lines]
            banner='Filtering the log data using '+stream_v2.PRED+'\n'
            footer='{"count":68,"dropped":0}\n'
            if fault=='predicate':banner=banner.replace('Permutation','PRIVATE')
            if fault=='extra':footer='{"count":68,"dropped":0,"PRIVATE":"PRIVATE"}\n'
            if fault=='loss':footer='{"count":68,"dropped":1}\n'
            if fault=='boolean':footer='{"count":68,"dropped":false}\n'
            if fault=='duplicate':footer='{"count":69,"count":68,"dropped":0}\n'
            if fault=='truncated':footer=footer[:-1]
            if fault=='insert':lines.insert(4,'\n')
            if fault=='foreign':lines[4]=lines[4].replace(TOKEN,'d'*32)
            if fault=='tail':footer+='\n'
            if fault=='pid':lines[20]=lines[20].replace('"processID": 11','"processID": 12')
            (obs/'observer-private.ndjson').write_text(banner+''.join(lines)+'\n'+footer)
            (obs/'observer-private.err').write_text('PRIVATE' if fault=='stderr' else '')
            host.write_once(obs/'observer-tokens.json',phases)
            observer=dict(ready=True,matched=True,alive_after=True,tail_ping=True,
                argv=['/usr/bin/log','stream','--signpost','--style','ndjson','--predicate',stream_v2.PRED],
                pre_token='a'*32,post_token='c'*32,observer_exit=0,phases=phases[2:-2])
            idx=dict(observer=observer,observer_files=host.files(obs,obs))
            receipt=dict(capture=TOKEN,producer_pid=11)
            screen=observer_census.observe(d,idx,receipt,paired=False)
            self.assertNotIn('PRIVATE',json.dumps(screen))
            if fault=='loss':self.assertEqual(screen['frame']['shape']['loss_hint'],'ONE')
            if fault in ('loss','extra','predicate'):
                self.assertEqual(screen['frame']['interior'],'EXACT_68')
                self.assertEqual(screen['state'],'UNRESOLVED')
            with self.assertRaises(ValueError):stream_v2.verify_raw(d,idx,TOKEN,'predict')
            if fault:
                with self.assertRaises(ValueError):host.check_stream(d,idx,receipt)
            else:
                self.assertEqual(screen['state'],'STRUCTURE_ONLY')
                self.assertEqual(host.check_stream(d,idx,receipt),64)

    def test_narrow_frame(self):
        self.replay(None)

    def test_no_arbitrary_skipping_or_ignored_loss(self):
        for fault in ('predicate','extra','loss','boolean','duplicate','truncated',
                      'insert','foreign','tail','pid','stderr'):
            with self.subTest(fault=fault):self.replay(fault)
