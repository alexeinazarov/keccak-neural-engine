"""Portable synthetic tests of the optional sample reader, not Apple execution."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree as ET
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'runtime/mac'))
import coreml_cpu_samples as c
from witness_v2 import identities

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
CLOCK=dict(state='RAW_NUMERIC_EQUALITY',all_projections_compared=True)
ROSTER={i:(100*i,100*i+50) for i in range(32)}
PID=42
PATH='/System/Library/Frameworks/CoreML.framework/Versions/A/CoreML'

def fixture(folder,*,fault=None,schema='time-profile',thread_only=False):
    toc=ET.fromstring(f'<trace-toc><run number="1"><data><table schema="{schema}"/></data></run></trace-toc>')
    ET.ElementTree(toc).write(folder/'toc.xml')
    x=ET.fromstring(f'<trace-query-result><node xpath="//trace-toc[1]/run[1]/data[1]/table[1]"><schema name="{schema}"/></node></trace-query-result>')
    node=x[0];cols=[('time','sample-time'),('thread','thread')]
    if not thread_only:cols+= [('process','process')]
    cols += [('core','core'),('thread-state','thread-state'),('weight','weight'),('stack','tagged-backtrace')]
    for name,tag in cols:
        col=ET.SubElement(node[0],'col')
        ET.SubElement(col,'mnemonic').text=name
        ET.SubElement(col,'engineering-type').text=tag
    for i in range(5):
        row=ET.SubElement(node,'row')
        ET.SubElement(row,'sample-time').text=str(100*i+20 if i<4 else 490)
        if i in (0,2,4):
            t=ET.SubElement(row,'thread',id=str(100+i))
            ET.SubElement(t,'tid').text='123'
            p=ET.SubElement(t,'process',id=str(200+i))
            ET.SubElement(p,'pid',id=str(300+i)).text='99' if i==2 else str(PID)
        else:
            ET.SubElement(row,'thread',ref='100')
        if not thread_only:
            ET.SubElement(row,'process',ref=str(200+i) if i in (0,2,4) else '200')
        ET.SubElement(row,'core').text='1'
        ET.SubElement(row,'thread-state').text='Running'
        ET.SubElement(row,'weight').text='1000'
        if i in (0,2,3,4):
            bt=ET.SubElement(row,'tagged-backtrace',id=str(400+i))
            f=ET.SubElement(bt,'frame',id=str(500+i),name='-[MLModel predictionFromFeatures:error:]')
            b=ET.SubElement(f,'binary',id=str(600+i),name='CoreML')
            if i==3: pass # name-only hint
            elif i==4:b.set('path','/tmp/CoreML.framework/CoreML') # adversarial lookalike
            else:b.set('path',PATH)
        else:
            ET.SubElement(row,'tagged-backtrace',ref='400')
    if fault=='pid-conflict' and not thread_only:node[3][2].set('ref','200') # thread foreign but direct same
    if fault=='forward-ref':node[1][-1].clear();node[1][-1].set('ref','402')
    if fault=='foreign-binary-role':
        # A same-tag binary value defined outside the declared backtrace is
        # not a legitimate source for positive stack attribution.
        cell=node[1][-4]  # core column
        cell.tag='binary';cell.text=None
        cell.set('id','900');cell.set('name','CoreML');cell.set('path',PATH)
        old=node[1][-1][0][0]
        old.clear();old.set('ref','900')
    if fault=='foreign-process-role':
        cell=node[1][-4];cell.clear();cell.tag='process';cell.set('id','901')
        ET.SubElement(cell,'pid').text=str(PID)
        node[2][2].set('ref','901')
    if fault in ('wrapped','wrapped-ref','mixed-wrapper','unknown-wrapper','hidden-wrapper-ref'):
        for i in (0,2,3,4):
            stack=node[i+1][-1]
            frames=list(stack)
            for f in frames:stack.remove(f)
            wrapper=ET.SubElement(stack,'backtrace',id=str(700+i))
            wrapper.extend(frames)
        if fault=='wrapped-ref':
            stack=node[2][-1]
            stack.clear()
            ET.SubElement(stack,'backtrace',ref='700')
        if fault=='mixed-wrapper':
            ET.SubElement(node[1][-1],'frame',name='PRIVATE_FRAME')
        if fault in ('unknown-wrapper','hidden-wrapper-ref'):
            node[1][-1][0].tag='PRIVATE_WRAPPER'
            if fault=='hidden-wrapper-ref':
                frame=node[4][-1][0][0];frame.clear();frame.set('ref','500')
    if fault=='sentinel':
        node[2][-1].clear();node[2][-1].tag='sentinel'
    if fault in ('empty-stack','missing-binary','empty-image-path'):
        stack=node[1][-1]
        if fault=='empty-stack':
            for e in list(stack):stack.remove(e)
        if fault=='missing-binary':stack[0].remove(stack[0][0])
        if fault=='empty-image-path':stack[0][0].set('path','')
    if fault=='truncated':node[1][-1].set('truncated','YES')
    if fault=='unknown-type':node[0][0].find('engineering-type').text='other'
    if fault=='bad-symbol':node[1][-1][0].set('name','-[MLModel notPrediction:]')
    if fault=='missing-time':node[2][0].text=None
    if fault=='fake-path':node[1][-1][0][0].set('path',PATH+'.evil')
    if fault=='unknown-stack':node[1][-1].clear();node[1][-1].set('id','400');ET.SubElement(node[1][-1],'text-addresses').text='1'
    if fault=='empty':
        for row in node[1:]:node.remove(row)
    path=folder/'table-0.xml';ET.ElementTree(x).write(path)
    count=len(node)-1
    item=dict(run='1',schema=schema,instance=1,matching_tables=1,rows=count,status='rows' if count else 'empty',
              file=path.name,sha256=sha(path),export={'exit':0},xpath=f'/trace-toc/run[@number="1"]/data/table[@schema="{schema}"]',
              **identities(toc)[('1',schema,1)])
    return dict(status='enumerated',toc_sha256=sha(folder/'toc.xml'),tables=[item])

class SampleReader(unittest.TestCase):
    def run_case(self,root,idx,clock=CLOCK):
        return c.inspect_cpu_samples(root,idx,{'producer_pid':PID},sha,ROSTER,clock)

    def test_exact_ref_same_pid_separate_time(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);idx=fixture(root)
            a=self.run_case(root,idx);p=a['projections'][0]
            self.assertEqual(p['state'],'SAMPLE_COUNTS_ONLY')
            self.assertEqual((p['rows_checked'],p['pid_both_match'],p['pid_other'],p['same_pid_coreml_image'],
                    p['same_pid_prediction_selector'],p['same_pid_coreml_name_only']), (5,4,1,2,2,1))
            self.assertEqual((p['raw_inside_samples_all_pid_states'],p['same_pid_raw_inside'],
                    p['same_pid_coreml_image_raw_inside'],p['raw_inside_calls_with_coreml_image']), (4,3,2,2))
            self.assertEqual(p['same_pid_coreml_image_running_spelling'],2)
            self.assertEqual(a['event_loss'],'UNKNOWN')
            b=self.run_case(root,idx,{'state':'NOT_COMPARABLE'})
            q=b['projections'][0]
            self.assertEqual(q['same_pid_coreml_image'],2)
            self.assertEqual(q['same_pid_coreml_image_raw_inside'],0)
            self.assertEqual(b['raw_time_relation'],'NOT_COMPARABLE')
            # No PID, path, selector string, interval values or raw XML returned.
            self.assertNotIn(PATH,str(a))
            self.assertNotIn('predictionFromFeatures',str(a))

    def test_wrong_owner_and_thread_only(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            p=self.run_case(root,fixture(root,fault='pid-conflict'))['projections'][0]
            self.assertEqual(p['pid_conflict'],1)
            self.assertEqual(p['same_pid_coreml_image'],2)
            p=self.run_case(root,fixture(root,thread_only=True))['projections'][0]
            self.assertEqual(p['thread_only_pid_match'],4)
            self.assertEqual(p['same_pid_coreml_image'],0)
            self.assertEqual(p['raw_inside_samples_all_pid_states'],4)

    def test_change_digest_selector_and_layout(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);idx=fixture(root)
            path=root/'table-0.xml';path.write_bytes(path.read_bytes()+b'\n')
            self.assertEqual(self.run_case(root,idx)['projections'][0]['state'],'UNBOUND_COHORT')
            for fault in ('forward-ref','unknown-type','foreign-binary-role','foreign-process-role'):
                p=self.run_case(root,fixture(root,fault=fault))['projections'][0]
                self.assertEqual(p['state'],'UNSUPPORTED_OR_INVALID')
            p=self.run_case(root,fixture(root,fault='empty'))['projections'][0]
            self.assertEqual(p['state'],'EMPTY')

    def test_rejects_are_localized_without_echoing_raw_columns(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);idx=fixture(root)
            path=root/'table-0.xml'
            tree=ET.parse(path)
            tree.find('.//mnemonic').text='PRIVATE_USER_INPUT'
            tree.write(path);idx['tables'][0]['sha256']=sha(path)
            p=self.run_case(root,idx)['projections'][0]
            self.assertEqual(p['stage'],'COLUMNS')
            self.assertEqual(p['layout'][0],['OTHER','SAMPLE_TIME'])
            self.assertNotIn('PRIVATE_USER_INPUT',str(p))
            q=self.run_case(root,fixture(root,fault='forward-ref'))['projections'][0]
            self.assertEqual(q['stage'],'FIELDS_AND_REFERENCES')
            self.assertNotIn('rows_checked',q)
            self.assertNotIn(PATH,str(q))

    def test_exact_backtrace_wrapper_and_refs(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for fault,raw_refs in [('wrapped',{'REFERENCE':1,'WRAPPED_FRAMES':4}),
                                   ('wrapped-ref',{'WRAPPED_REFERENCE':1,'WRAPPED_FRAMES':4})]:
                p=self.run_case(root,fixture(root,fault=fault))['projections'][0]
                self.assertEqual(p['state'],'SAMPLE_COUNTS_ONLY')
                self.assertEqual(p['same_pid_coreml_image'],2)
                self.assertEqual(p['raw_stack_shape']['forms'],raw_refs)
                self.assertEqual(p['decoded_stack_shape']['forms'],{'WRAPPED_FRAMES':4})
                self.assertEqual(p['decoded_stack_shape']['unresolved'],{'NO_NONEMPTY_IMAGE_PATH':1})
                self.assertEqual(p['raw_stack_shape']['rows_with_ref']['BACKTRACE' if fault=='wrapped-ref' else 'TAGGED_BACKTRACE'],1)
                self.assertNotIn(PATH,str(p))
            for fault in ('mixed-wrapper','unknown-wrapper'):
                p=self.run_case(root,fixture(root,fault=fault))['projections'][0]
                self.assertEqual(p['same_pid_coreml_image'],0)
                self.assertEqual(p['same_pid_stack_unresolved'],3)
                want='DIRECT_MIXED_OR_OTHER_CHILDREN'
                self.assertEqual(p['decoded_stack_shape']['unresolved'],{want:2,'NO_NONEMPTY_IMAGE_PATH':1})
                self.assertNotIn('PRIVATE_WRAPPER',str(p))
                self.assertNotIn('PRIVATE_FRAME',str(p))
            p=self.run_case(root,fixture(root,fault='hidden-wrapper-ref'))['projections'][0]
            self.assertEqual(p['state'],'UNSUPPORTED_OR_INVALID')
            self.assertEqual(p['stage'],'FIELDS_AND_REFERENCES')
            self.assertEqual(p['raw_stack_shape']['rows'],5)

    def test_unresolved_reasons_and_literal_shapes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for fault,reason,number in (
                    ('sentinel','SENTINEL',1),('empty-stack','EMPTY',2),
                    ('missing-binary','NO_SINGLE_DIRECT_BINARY',2),('empty-image-path','NO_NONEMPTY_IMAGE_PATH',3),
                    ('unknown-stack','DIRECT_RAW_ADDRESS_LAYOUT',2)):
                with self.subTest(fault=fault):
                    p=self.run_case(root,fixture(root,fault=fault))['projections'][0]
                    self.assertEqual(p['decoded_stack_shape']['unresolved'][reason],number)
                    self.assertEqual(sum(p['decoded_stack_shape']['unresolved'].values()),p['same_pid_stack_unresolved'])
                    self.assertEqual(sum(p['decoded_stack_shape']['forms'].values()),p['pid_both_match'])
                    self.assertEqual(sum(p['raw_stack_shape']['forms'].values()),p['rows'])
            p=self.run_case(root,fixture(root,fault='truncated'))['projections'][0]
            self.assertEqual(p['raw_stack_shape']['rows_with_truncated_yes'],1)
            self.assertEqual(p['decoded_stack_shape']['detail_rows']['TRUNCATED_YES'],2)
            self.assertEqual(p['same_pid_coreml_image'],2)
            p=self.run_case(root,fixture(root,fault='forward-ref'))['projections'][0]
            self.assertEqual(p['state'],'UNSUPPORTED_OR_INVALID')
            self.assertEqual(p['raw_stack_shape']['forms']['REFERENCE'],2)
            self.assertEqual(p['raw_stack_shape']['rows'],5)

    def test_narrow_symbol_and_path_and_missing_time(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for fault,want in [('bad-symbol',(2,0,2)),('fake-path',(0,0,0)),('missing-time',(2,2,1)),
                               ('unknown-stack',(0,0,0))]:
                p=self.run_case(root,fixture(root,fault=fault))['projections'][0]
                self.assertEqual((p['same_pid_coreml_image'],p['same_pid_prediction_selector'],
                                  p['same_pid_coreml_image_raw_inside']),want)
if __name__=='__main__':unittest.main()
