"""Read-only synthetic hosted recorder replay, no log, Instruments or model calls."""
import contextlib
from io import StringIO
import json
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import hosted_trace_check as host
import stream_v2 as sv
import observer_census as oc
import telemetry_diag as td

CAP='b'*32
BEFORE='a'*32
AFTER='c'*32
BANNER=('Filtering the log data using '+sv.PRED+'\n').encode()
TRAILER=b'{"finished":1,"events":68}\n'

def fixture(d,footer=TRAILER,fault=None):
    obs=d/'observer-private';obs.mkdir()
    rows=[]
    for token,count,pid,mode,name in ((BEFORE,1,7,'ping','Ready'),(CAP,32,11,'predict','Prediction'),
                                      (AFTER,1,13,'ping','Ready')):
        for i in range(count):
            for phase in 'BE':
                rows.append(dict(subsystem='org.keccak.study',category='Permutation',processID=pid,
                                 eventType='signpostEvent',signpostName=name,
                                 eventMessage=f'v2 cap={token} call={i} mode={mode} phase={phase}'))
    phases=[sv.normalized(json.dumps(r)) for r in rows]
    if fault=='reorder':
        rows[3],rows[4]=rows[4],rows[3]
    if fault=='pid_set':rows[20]['processID']=12
    if fault=='wrong_pid':
        for row in rows[2:-2]:row['processID']=12
    if fault=='ping_pid':rows[1]['processID']=8
    if fault=='metadata':rows[8]['eventType']='traceEvent'
    if fault=='foreign':rows[4]['eventMessage']=rows[4]['eventMessage'].replace(CAP,'d'*32)
    if fault=='sentinel':
        for row in rows[-2:]:row['eventMessage']=row['eventMessage'].replace(AFTER,'d'*32)
    if fault in ('reorder','foreign','sentinel'):phases=[sv.normalized(json.dumps(r)) for r in rows]
    records=b''.join((json.dumps(r)+'\n').encode() for r in rows)
    if fault=='record_count':records+=b'\n'
    if fault=='body_duplicate_key':records=records.replace(b'"processID": 11',b'"processID": 11, "processID": 11',1)
    banner=BANNER.replace(b'Permutation',b'PRIVATE') if fault=='banner' else BANNER
    if fault=='tail':footer+=b'\n'
    (obs/'observer-private.ndjson').write_bytes(banner+records+b'\n'+footer)
    (obs/'observer-private.err').write_text('PRIVATE /path' if fault=='stderr' else '')
    observer=dict(ready=True,matched=True,alive_after=True,tail_ping=True,
                argv=['/usr/bin/log','stream','--signpost','--style','ndjson','--predicate',sv.PRED],
                pre_token=BEFORE,post_token=AFTER,observer_exit=0,phases=phases[2:-2])
    if fault=='argv':observer['argv'].append('PRIVATE')
    if fault=='exit':observer['observer_exit']=1
    if fault=='exit_bool':observer['observer_exit']=False
    if fault=='live':observer['matched']=False
    if fault=='phase':observer['phases']=phases[3:-2]
    host.write_once(obs/'observer-tokens.json',phases[:-1] if fault=='tokens' else phases)
    index=dict(observer=observer,observer_files=host.files(obs,obs))
    if fault=='hash':index['observer_files']['observer-private.ndjson']='PRIVATE'
    return index,dict(capture=CAP,producer_pid=11)

class CompletionFrame(unittest.TestCase):
    def assert_private(self,data):
        text=json.dumps(data,sort_keys=True)
        for word in ('PRIVATE','/path',CAP,BEFORE,AFTER):
            self.assertNotIn(word,text)

    def rejected(self,folder,index,receipt):
        progress={}
        with self.assertRaises((ValueError,TypeError)):
            host.check_stream(folder,index,receipt,progress=progress)
        self.assert_private(progress)
        return progress

    def test_all_known_completion_volume_keys_without_promotion(self):
        for key in oc.VOLUME_KEYS:
            footer=(json.dumps({'finished':1,key:68})+'\n').encode()
            with self.subTest(key=key),tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp);index,receipt=fixture(d,footer)
                screen=oc.observe(d,index,receipt,paired=False)
                shape=screen['frame']['shape']
                self.assertEqual(shape['known_fields'],{'finished':'ONE',key:'ROSTER_SIZE'})
                self.assertEqual(shape['loss_scope'],'NOT_REPORTED')
                self.assertEqual(shape['other_keys'],0)
                self.assertEqual(screen['frame']['interior'],'EXACT_68')
                self.assertEqual(screen['state'],'UNRESOLVED')
                progress=self.rejected(d,index,receipt)
                self.assertEqual(progress,dict(raw_gate='ENVELOPE',frame_replay=dict(
                    state='EXACT_68_CHECKS_PASSED',gate='CHECKED',event_loss='UNKNOWN')))
                self.assert_private(screen)
                with self.assertRaises(ValueError):sv.verify_raw(d,index,CAP,'predict',hosted=True)
                with self.assertRaises(ValueError):sv.verify_raw(d,index,CAP,'predict') # physical unchanged

    def test_strict_success_shape_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);index,receipt=fixture(d,b'{"count":68,"dropped":0}\n')
            screen=oc.observe(d,index,receipt,paired=False)
            self.assertEqual(screen['frame'],dict(interior='EXACT_68',shape=oc.VALID_FRAME))
            self.assertEqual(screen['state'],'STRUCTURE_ONLY')
            progress={}
            self.assertEqual(host.check_stream(d,index,receipt,progress=progress),64)
            self.assertEqual(progress,dict(raw_gate='VERIFIED'))

    def test_unknown_keys_values_and_loss_are_never_admitted(self):
        variants=[b'{"finished":true,"events":68}\n',
                  b'{"finished":1,"events":68.0}\n',
                  b'{"finished":1,"events":68,"dropped":0}\n',
                  b'{"finished":1,"events":68,"dropped":1}\n',
                  b'{"finished":1,"events":68,"PRIVATE":"PRIVATE /path"}\n',
                  b'{"finished":1,"events":68,"subsystem":"PRIVATE"}\n',
                  b'{"finished":1,"events":68,"events":69}\n',
                  b'{"finished":1,"events":NaN}\n',
                  b'{"finished":1,"events":"PRIVATE"}\n',
                  b'{"finished":1,"events":67}\n',
                  b'{"finished":1,"PRIVATE":68}\n',
                  b'[]\n',b'PRIVATE\n',TRAILER[:-1]]
        for footer in variants:
            with self.subTest(footer=footer),tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp);index,receipt=fixture(d,footer)
                shape=oc.frame_shape(BANNER,b'\n',footer)
                self.assert_private(shape)
                self.assertFalse(oc.completion_candidate(shape))
                progress=self.rejected(d,index,receipt)
                self.assertEqual(progress['raw_gate'],'ENVELOPE')
                self.assertEqual(progress['frame_replay'],dict(state='REJECTED',gate='ENVELOPE',event_loss='UNKNOWN'))

    def test_strict_faults_not_hidden_inside_diagnostic(self):
        early={'argv':'FILTER','stderr':'STDERR','exit':'EXIT','exit_bool':'EXIT','hash':'INVENTORY',
               'banner':'ENVELOPE_HEADER','metadata':'RECORDS','body_duplicate_key':'RECORDS'}
        # Helper PID conflicts now fail within replay, before the independent census.
        late={'pid_set':'PID_SET','wrong_pid':'WORKLOAD_PID','ping_pid':'SENTINELS','tokens':'DERIVATION',
              'phase':'PHASES','reorder':'PHASES','foreign':'PHASES','sentinel':'SENTINELS',
              'live':'LIVE_FLAGS','tail':'ENVELOPE_TAIL','record_count':'ENVELOPE'}
        for fault,gate in {**early,**late}.items():
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp);index,receipt=fixture(d,fault=fault)
                progress=self.rejected(d,index,receipt)
                if fault in early:
                    self.assertEqual(progress,dict(raw_gate=gate))
                else:
                    self.assertEqual(progress['raw_gate'],'ENVELOPE')
                    self.assertEqual(progress['frame_replay'],dict(state='REJECTED',gate=gate,event_loss='UNKNOWN'))

    def test_hosted_strict_envelope_and_unframed_require_same_context(self):
        # The old strict branch accepted boolean exit status even when framed.
        # With unframed NDJSON it skipped argv/filter and stderr verification.
        # Verify the actual host.check_stream entry, not injected gate results.
        for framed in (False,True):
            for fault,gate in ((None,'VERIFIED'),('argv','FILTER'),('stderr','STDERR'),
                               ('exit_bool','EXIT'),('exit_float','EXIT')):
                with self.subTest(framed=framed,fault=fault),tempfile.TemporaryDirectory() as tmp:
                    d=Path(tmp);index,receipt=fixture(d,b'{"count":68,"dropped":0}\n',fault=fault)
                    if fault=='exit_float':index['observer']['observer_exit']=0.0
                    obs=d/'observer-private';raw=obs/'observer-private.ndjson'
                    if not framed:raw.write_bytes(b''.join(raw.read_bytes().splitlines(keepends=True)[1:69]))
                    index['observer_files']=host.files(obs,obs)
                    if fault is None:
                        progress={}
                        self.assertEqual(host.check_stream(d,index,receipt,progress=progress),64)
                    else:progress=self.rejected(d,index,receipt)
                    self.assertEqual(progress,dict(raw_gate=gate))

    def test_unframed_hosted_body_byte_and_record_shape(self):
        for fault,gate in (('duplicate','RECORDS'),('nonfinite','RECORDS'),('oversize','RECORDS'),
                           ('foreign','RECORDS'),('short','RECORDS'),('no_final_lf','RECORDS'),
                           ('extra_blank','ENVELOPE_TAIL'),('extra_record','ENVELOPE_TAIL'),
                           ('token_bytes','INVENTORY')):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp);index,receipt=fixture(d,b'{"count":68,"dropped":0}\n')
                obs=d/'observer-private';raw=obs/'observer-private.ndjson'
                rows=raw.read_bytes().splitlines(keepends=True)[1:69]
                if fault=='duplicate':rows[2]=rows[2].replace(b'"processID": 11',b'"processID": 11, "processID": 11')
                if fault=='nonfinite':rows[2]=rows[2].replace(b'}',b', "unused": NaN}')
                if fault=='oversize':rows[2]=rows[2].replace(b'}',b', "unused": "'+b'x'*(1024**2)+b'"}')
                if fault=='foreign':rows[2]=rows[2].replace(b'Permutation',b'Other')
                if fault=='short':rows.pop()
                if fault=='no_final_lf':rows[-1]=rows[-1].rstrip(b'\n')
                if fault=='extra_blank':rows.append(b'\n')
                if fault=='extra_record':rows.append(rows[-1])
                if fault=='token_bytes':(obs/'observer-tokens.json').write_bytes(b' '*(1024**2+1))
                raw.write_bytes(b''.join(rows))
                index['observer_files']=host.files(obs,obs)
                self.assertEqual(self.rejected(d,index,receipt),dict(raw_gate=gate))

    def test_hosted_inventory_rechecked_after_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);index,receipt=fixture(d,b'{"count":68,"dropped":0}\n')
            token_file=d/'observer-private/observer-tokens.json'
            normalize=sv.normalized
            changed=False
            def change_after_read(line):
                nonlocal changed
                row=normalize(line)
                if row and row['token']==AFTER and row['phase']=='E':
                    token_file.write_bytes(token_file.read_bytes()+b' ')
                    changed=True
                return row
            with patch.object(sv,'normalized',side_effect=change_after_read):
                self.assertEqual(self.rejected(d,index,receipt),dict(raw_gate='INVENTORY'))
            self.assertTrue(changed)

    def test_final_inventory_recheck(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);index,receipt=fixture(d)
            with patch.object(host,'files',return_value={}):
                progress=self.rejected(d,index,receipt)
            self.assertEqual(progress['frame_replay'],dict(
                state='REJECTED',gate='INVENTORY_RECHECK',event_loss='UNKNOWN'))

    def test_actual_main_and_independent_xml_lane(self):
        # The real main and diagnose/check_stream entry chain, substituting
        # only native capture/build and the independent census. No model/tool.
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp).resolve();(t/'compatibility-receipt').mkdir()
            d=t/'trace-calibration-private';d.mkdir()
            trace=d/'activity.trace';trace.mkdir()
            index,receipt=fixture(d)
            called=[]
            def census(*a,**kw):
                called.append(True)
                raise td.Stop('NO_TOC')
            def replay(root,j):
                self.assertEqual(root,t)
                td.diagnose(d,trace,receipt,index['observer'],j,census,host.files,host.write_once,
                    lambda p,i,r:host.check_stream(p,i,r,progress=j.data),host.sha)
            out=StringIO()
            with patch.dict(host.os.environ,{'RUNNER_TEMP':str(t)}),patch.object(sys,'argv',['hosted_trace_check.py',str(t)]), \
                 patch.object(host,'run',side_effect=replay),contextlib.redirect_stdout(out):
                self.assertEqual(host.main(),2)
            doc=host.read(t/'compatibility-receipt/recorder-summary.json')
            self.assertEqual(called,[True])
            self.assertEqual(doc['stream'],'REPLAY_ERROR')
            self.assertEqual(doc['raw_gate'],'ENVELOPE')
            self.assertEqual(doc['frame_replay'],dict(state='EXACT_68_CHECKS_PASSED',gate='CHECKED',event_loss='UNKNOWN'))
            self.assertEqual(doc['reason'],'NO_TOC')
            self.assertEqual(doc['state'],'STOPPED')
            self.assertEqual(doc['placement'],'UNRESOLVED')
            self.assertEqual(doc['event_loss'],'UNKNOWN')
            self.assert_private(doc)

if __name__=='__main__':unittest.main()
