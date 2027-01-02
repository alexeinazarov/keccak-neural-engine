"""Portable controlled PID analysis tests: synthetic capture, no macOS needed."""
import base64
import copy
import datetime as dt
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS=Path(__file__).resolve().parents[1]/'tools'
sys.path.insert(0,str(TOOLS))
import pid_log_analysis as a

EPOCH=1_700_000_000_000_000_000
PID=74621
NONCE="b"*32
def make_stamp(ns):
    s,n=divmod(ns,10**9)
    return dt.datetime.fromtimestamp(s,dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')+f'.{n:09d}+0000'
def row(absolute,pid=PID,message='ANEProgramProcessRequestDirect() status=0x0',**kwargs):
    return dict(processID=pid,machTimestamp=absolute+500,
                timestamp=make_stamp(EPOCH+absolute*2),eventMessage=message,**kwargs)
def sentinel():
    return row(800000,message='pid-control-ready '+NONCE,subsystem='org.keccak.study.pid-control',category='Readiness')
def envelope(rows,*,include_readiness=True):
    rows=([sentinel()] if include_readiness else [])+rows
    anchors=[]
    for phase,x in [('before',900000),('before',910000),('after',4000000),('after',4010000)]:
        anchors.append(dict(phase=phase,absolute_before=x-10,continuous=x+500,
                            absolute_after=x+10,wall_ns=EPOCH+x*2))
    calls=[]
    for i in range(6):
        x=1000000+400000*i;y=x+50000
        calls.append(dict(index=i,start_absolute=x,end_absolute=y,
                          start_continuous=x+500,end_continuous=y+500,start_ns=x*2,end_ns=y*2,exact=True))
    return dict(schema='pid-control-capture/1',pid=PID,readiness_nonce=NONCE,timebase_numer=2,timebase_denom=1,
                anchors=anchors,calls=calls,logger_started=True,sentinel_seen=True,
                logger_stopped_before_child_exit=True,capture_state='COMPLETE',capture_complete=True,
                rejected_log_lines=0,foreign_log_lines=0,malformed_log_lines=0,truncated_log_bytes=0,
                raw_log_base64=base64.b64encode(b''.join(json.dumps(r).encode()+b'\n' for r in rows)).decode())
def successes():
    return [row(1000000+400000*i+25000) for i in range(6)]

class PIDTests(unittest.TestCase):
    def test_exact_timebase_and_cli(self):
        cap=envelope(successes())
        out=a.analyze(cap)
        self.assertEqual(out['state'],'DESCRIPTIVE_ONLY')
        self.assertEqual(out['mappings']['mach']['measured_width_ns'],40)
        for mapping in out['mappings'].values():
            for policy in mapping['policies'].values():
                self.assertEqual(policy['single_calls'],6)
                self.assertEqual(policy['events'],{'UNIQUE':6})
        self.assertNotIn(str(PID),json.dumps(out))
        self.assertNotIn('ANEProgramProcessRequestDirect',json.dumps(out))
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'capture';p.write_text(json.dumps(cap))
            self.assertEqual(json.loads(subprocess.check_output([sys.executable,str(TOOLS/'pid_log_analysis.py'),str(p)])),out)
    def test_inventory_and_false_pid_status(self):
        rows=successes()+[row(1025000,pid=True),row(1025000,pid=1),
            row(1025000,message='ANEProgramProcessRequestDirect() status=0x01'),
            row(1025000,message='ANEProgramProcessRequestDirect() status=0x0oops'),
            row(1025000,message='ANEProgramProcessRequestDirect() status=0x0 ANEProgramProcessRequestDirect() status=0x1'),
            row(1025000,message='unrelated',secret='HIDDEN'),row(1025000,message='<private>')]
        out=a.analyze(envelope(rows))
        self.assertEqual(out['inventory']['decoded_objects'],14)
        self.assertEqual(out['status_counts']['STATUS_ZERO_CANDIDATE'],6)
        for k in ('PID_MALFORMED','PID_FOREIGN','STATUS_NONZERO_CANDIDATE','MALFORMED_STATUS','AMBIGUOUS_STATUS','OTHER','REDACTED_HINT'):
            self.assertEqual(out['status_counts'][k],1)
        self.assertFalse(out['capture_complete'])
        self.assertNotIn('secret',json.dumps(out));self.assertNotIn('HIDDEN',json.dumps(out))
    def test_duplicate_and_missing(self):
        rows=successes()[:-1];rows.append(dict(rows[0],threadID=55))
        out=a.analyze(envelope(rows))
        self.assertEqual(out['duplicates']['rows_in_duplicate_groups'],2)
        self.assertEqual(out['mappings']['mach']['policies']['ZERO']['missing_calls'],2)
    def test_touch_and_cross(self):
        # Even if full containment in first expanded window, another
        # possible overlap or exact boundary touch vetoes uniqueness.
        self.assertEqual(a.match((90,100),[(0,100),(200,300)],100)[0],'AMBIGUOUS')
        self.assertEqual(a.match((100,100),[(0,100),(100,200)],0)[0],'AMBIGUOUS')
        self.assertEqual(a.match((90,110),[(0,100),(100,200)],0)[0],'AMBIGUOUS')
        self.assertEqual(a.match((190,210),[(200,300)],0)[0],'PARTIAL')
    def test_discontinuous(self):
        cap=envelope(successes());cap['anchors'][-1]['continuous']+=1000
        out=a.analyze(cap)
        self.assertEqual(out['mappings']['mach']['policies']['ZERO']['state'],'CLOCK_DISCONTINUITY')
        self.assertEqual(out['mappings']['wall']['policies']['ZERO']['single_calls'],6)
        cap=envelope(successes());cap['anchors'][-1]['wall_ns']+=1000
        out=a.analyze(cap)
        self.assertEqual(out['mappings']['wall']['policies']['ZERO']['state'],'CLOCK_DISCONTINUITY')
    def test_malformed_stream(self):
        cap=envelope(successes());raw=base64.b64decode(cap['raw_log_base64'])+b'{bad}\n'
        cap['raw_log_base64']=base64.b64encode(raw).decode()
        out=a.analyze(cap)
        self.assertEqual(out['inventory']['malformed_lines'],1)
        self.assertFalse(out['capture_complete'])
    def test_bad_envelope(self):
        for mutate in (lambda c:c.update(pid=True),lambda c:c['calls'][0].update(start_ns=1),
                       lambda c:c['calls'][1].update(index=0),lambda c:c['calls'][1].update(exact=False),
                       lambda c:c['anchors'].reverse()):
            cap=envelope(successes());mutate(cap)
            self.assertEqual(a.analyze(cap)['state'],'UNAVAILABLE')
    def test_incomplete_capture_distinguishes(self):
        cap=envelope(successes());cap.update(capture_state='INCOMPLETE',capture_complete=False,truncated_log_bytes=30)
        out=a.analyze(cap)
        self.assertEqual(out['state'],'INCOMPLETE_DIAGNOSTIC_ONLY')
        self.assertEqual(out['inventory']['collector_exclusions']['truncated_log_bytes'],30)
    def test_ambiguity_vs_adaptive_sensitivity(self):
        cap=envelope([row(1050000+20)])
        out=a.analyze(cap)
        p=out['mappings']['mach']['policies']
        self.assertEqual(p['ZERO']['events'],{'OUTSIDE':1})
        self.assertEqual(p['MEASURED']['events'],{'PARTIAL':1})
        self.assertEqual(p['XU_FIXED']['events'],{'UNIQUE':1})
        self.assertEqual(out['placement'],'UNRESOLVED')
    def test_cross_clock_same_counts_different_events(self):
        rows=successes()
        rows[0]['timestamp'],rows[1]['timestamp']=rows[1]['timestamp'],rows[0]['timestamp']
        out=a.analyze(envelope(rows))
        for p in ('ZERO','XU_FIXED','MEASURED'):
            self.assertEqual(out['mappings']['mach']['policies'][p]['single_calls'],6)
            self.assertEqual(out['mappings']['wall']['policies'][p]['single_calls'],6)
            self.assertEqual(out['cross_clock'][p]['outcomes'],{'SAME_CALL':4,'DIFFERENT_CALL':2})
    def test_duplicate_envelope_key_cli(self):
        cap=json.dumps(envelope(successes()))
        cap=cap[:-1]+', "pid": 74621}'
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'capture';p.write_text(cap)
            proc=subprocess.run([sys.executable,str(TOOLS/'pid_log_analysis.py'),str(p)],capture_output=True)
            self.assertNotEqual(proc.returncode,0)
            self.assertEqual(json.loads(proc.stdout)['stage'],'INPUT_FILE')
    def test_readiness_only_not_observed_coverage(self):
        out=a.analyze(envelope([]))
        self.assertEqual(out['status_counts'],{'READINESS_SENTINEL':1})
        self.assertFalse(out['observed_coverage'])
        self.assertNotIn(NONCE,json.dumps(out))
    def test_missing_and_conflicting_readiness(self):
        for bad in (None,dict(sentinel(),eventMessage='malformed'),
                    dict(sentinel(),eventMessage='pid-control-ready '+'c'*32),
                    dict(sentinel(),processID=1),dict(sentinel(),processID=True),
                    dict(sentinel(),category='Other')):
            rows=[] if bad is None else [bad]
            out=a.analyze(envelope(rows+successes(),include_readiness=False))
            self.assertEqual(out['state'],'UNAVAILABLE')
            self.assertEqual(out['stage'],'READINESS')
            self.assertFalse(out['observed_coverage'])
            self.assertFalse(out['capture_complete'])
            self.assertNotIn(NONCE,json.dumps(out))
        cap=envelope(successes());cap.pop('readiness_nonce')
        self.assertEqual(a.analyze(cap)['readiness']['state'],'INVALID_EXPECTED_NONCE')
    def test_zero_candidate_conflicts(self):
        conflicts=['Falling back','fall-back','ERROR','ANE compilation failed','<private>','<redacted>']
        rows=[row(1025000,message='ANEProgramProcessRequestDirect() status=0x0 '+hint) for hint in conflicts]
        out=a.analyze(envelope(rows))
        self.assertEqual(out['status_counts']['CONFLICTING_ZERO_STATUS_TEXT'],len(conflicts))
        self.assertNotIn('STATUS_ZERO_CANDIDATE',out['status_counts'])
        self.assertEqual(out['emitter'],'UNVERIFIED')
        for mapping in out['mappings'].values():
            self.assertEqual(mapping['clock_semantics'],'HYPOTHETICAL_NOT_ESTABLISHED')
            self.assertEqual(mapping['policies']['ZERO']['unique_assignments'],0)
    def test_stdin(self):
        cap=json.dumps(envelope(successes())).encode()
        cli=[sys.executable,str(TOOLS/'pid_log_analysis.py'),'-']
        proc=subprocess.run(cli,input=cap,capture_output=True)
        self.assertEqual(proc.returncode,0)
        self.assertEqual(json.loads(proc.stdout),a.analyze(json.loads(cap)))
        for raw in (b'{invalid}',b'{"pid":1,"pid":2}',b'{"value":NaN}',b'{"value":1e999}'):
            proc=subprocess.run(cli,input=raw,capture_output=True)
            self.assertNotEqual(proc.returncode,0)
            self.assertEqual(json.loads(proc.stdout)['stage'],'INPUT_FILE')
if __name__=='__main__':unittest.main()
