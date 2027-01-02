"""Synthetic entry-point tests. Rehash mutations so file binding cannot mask a parser fault."""
import json
from pathlib import Path
import tempfile
import unittest

import test_hosted_completion_frame as frames
import test_one_transport as paired

STRICT=b'{"count":68,"dropped":0}\n'
HOSTED=('strict','bare','completion')
ALL=HOSTED+('paired',)


class ObserverStrictness(unittest.TestCase):
    def replay(self,profile,mutate=None,gate=None):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            if profile=='paired':
                index,receipt=paired.Transport().fixture(d)
            else:
                index,receipt=frames.fixture(d,frames.TRAILER if profile=='completion' else STRICT)
            obs=d/'observer-private'
            raw=obs/'observer-private.ndjson'
            if profile=='bare':
                raw.write_bytes(b''.join(raw.read_bytes().splitlines(keepends=True)[1:69]))
            if mutate:mutate(obs,index['observer'])
            index['observer_files']=frames.host.files(obs,obs)
            progress={}
            def run():
                if profile=='paired':
                    return paired.r.inspect_transport(d,index,receipt)
                return frames.host.check_stream(d,index,receipt,progress=progress)
            if gate is None and profile!='completion':
                self.assertEqual(run(),64)
                return
            with self.assertRaises(ValueError) as error:run()
            if profile=='paired':
                # Assert the replay gate too, not only a later census rejection.
                with self.assertRaises(ValueError):
                    frames.sv.verify_raw(d,index,receipt['capture'],'predict',progress=progress)
            if profile=='completion' and gate!='RECORDS':
                self.assertEqual(progress,dict(raw_gate='ENVELOPE',frame_replay=dict(
                    state='REJECTED' if gate else 'EXACT_68_CHECKS_PASSED',
                    gate=gate or 'CHECKED',event_loss='UNKNOWN')))
            else:
                self.assertEqual(progress,dict(raw_gate=gate))
            for private in (tmp,'PRIVATE',frames.BEFORE,frames.AFTER,receipt['capture']):
                self.assertNotIn(private,str(error.exception)+json.dumps(progress))

    def test_controls(self):
        for profile in ALL:
            with self.subTest(profile=profile):self.replay(profile)

    def test_typed_derivatives(self):
        for profile in ALL:
            for field,gate in (('tokens','DERIVATION'),('phases','PHASES')):
                for value in (False,True,0.0,1.0,31.0):
                    def change(obs,state):
                        pos=2*int(value)
                        if field=='phases':
                            state['phases'][pos]['i']=value
                        else:
                            p=obs/'observer-tokens.json'
                            rows=json.loads(p.read_bytes())
                            first=next(j for j,r in enumerate(rows) if r['mode']=='predict')
                            rows[first+pos]['i']=value
                            p.write_text(json.dumps(rows))
                    with self.subTest(profile=profile,field=field,value=value):
                        self.replay(profile,change,gate)

    def test_duplicate_keys_including_escaped_spelling(self):
        for profile in ALL:
            for raw in (False,True):
                def change(obs,state):
                    if raw:
                        p=obs/'observer-private.ndjson'
                        key=b'"processID":'
                        replacement=b'"processID": "PRIVATE", "processID":'
                    else:
                        p=obs/'observer-tokens.json'
                        key=b'"i":'
                        replacement=br'"\u0069": "PRIVATE", "i":'
                    data=p.read_bytes()
                    self.assertIn(key,data)
                    p.write_bytes(data.replace(key,replacement,1))
                with self.subTest(profile=profile,raw=raw):
                    self.replay(profile,change,'RECORDS' if raw else 'DERIVATION')

    def test_noncanonical_call_literals(self):
        for profile in ALL:
            for key in ('0 mode=ping','0 mode=predict','1 mode=predict','31 mode=predict'):
                def change(obs,state):
                    p=obs/'observer-private.ndjson'
                    data=p.read_text()
                    self.assertIn('call='+key,data)
                    p.write_text(data.replace('call='+key,'call=0'+key,1))
                with self.subTest(profile=profile,key=key):
                    self.replay(profile,change,'RECORDS')

    def test_both_helper_pairs_require_one_positive_integer_pid_each(self):
        for profile in HOSTED:
            for position in (0,-2):
                for ids in ((1,True),(1.0,1),(3,4),(0,0),(-1,-1),(None,None)):
                    def change(obs,state):
                        p=obs/'observer-private.ndjson'
                        lines=p.read_bytes().splitlines(keepends=True)
                        pings=[i for i,line in enumerate(lines) if b'mode=ping' in line]
                        self.assertEqual(len(pings),4)
                        for j,pid in enumerate(ids):
                            i=pings[position+j]
                            row=json.loads(lines[i])
                            if pid is None:del row['processID']
                            else:row['processID']=pid
                            lines[i]=(json.dumps(row)+'\n').encode()
                        p.write_bytes(b''.join(lines))
                    with self.subTest(profile=profile,position=position,ids=ids):
                        self.replay(profile,change,'SENTINELS')


if __name__=='__main__':unittest.main()
