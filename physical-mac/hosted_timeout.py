"""Non-qualifying inspection of retained files after one hosted record timeout.

No trace bundle, export, model execution or transport replay. Hashes, PIDs,
tokens, row contents and paths stay private. A complete retained CPU receipt
does not establish that the recorder finished or the trace is usable.
"""
import hashlib
import json
import os
import stat
from pathlib import Path
from tempfile import TemporaryDirectory

from commission_state import need
from eligibility import anchors
from marker_calibration import same

RECEIPT_CAP = 4*1024**2
OBSERVER_CAP = 8*1024**2

class Refusal(ValueError):
    def __init__(self, state):
        self.state = state


def snapshot(path, cap):
    """Bounded non-following regular-file read, with identity before and after."""
    if path.parent.resolve() != path.parent or path.is_symlink():
        raise Refusal('UNSAFE_FILE')
    try:
        initial = path.lstat()
    except FileNotFoundError:
        raise Refusal('MISSING') from None
    if not stat.S_ISREG(initial.st_mode):
        raise Refusal('UNSAFE_FILE')
    if initial.st_size > cap:
        raise Refusal('SCOPE_LIMIT')
    def identity(s):
        return s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_ctime_ns,s.st_mtime_ns
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        start = os.fstat(f.fileno())
        if not stat.S_ISREG(start.st_mode) or identity(initial)!=identity(start):
            raise Refusal('CHANGED')
        raw = f.read(cap+1)
        if len(raw)>cap:
            raise Refusal('SCOPE_LIMIT')
        if identity(start)!=identity(os.fstat(f.fileno())) or identity(start)!=identity(path.lstat()) or len(raw)!=start.st_size:
            raise Refusal('CHANGED')
    return raw,identity(start)


def unchanged(path, cap, first):
    if snapshot(path,cap)!=first:
        raise Refusal('CHANGED')


def check_types(rows):
    for c in rows:
        need(all(type(c[k]) is int for k in ('iteration','vector','predict_ns','start_ns','end_ns')),'integer')
        # Ordinary W8 receipts omit this field. Do not infer a readback from absence.
        need('policy' not in c or c['policy']=='CPU_ONLY','conflicting control policy')


def check_endpoint_identity(receipt, rows):
    """Identical endpoint checks to the original hosted recorder."""
    import re
    tok=receipt.get('capture')
    first,last=(receipt.get(k) for k in ('producer_first_uptime_ns','producer_last_uptime_ns'))
    need(receipt.get('protocol')=='strict-witness/2.1' and type(tok) is str and
         re.fullmatch('[a-f0-9]{32}',tok) and type(first) is type(last) is int and
         0<first<last<2**64,'producer')
    seen=set()
    for c in rows:
        if 'producer_pid' in c:
            need(type(c['producer_pid']) is int and c['producer_pid']==receipt.get('producer_pid'),'conflicting producer')
        sid=c.get('signpost_id')
        need(c.get('token')==tok and type(sid) is str and re.fullmatch('[1-9][0-9]{0,19}',sid)
             and int(sid)<2**64 and sid not in seen,'endpoint identity')
        seen.add(sid)
        a,b=c['outer_begin'],c['outer_end']
        need(type(a) is type(b) is int and first<=c['before']['lo']<=a<=c['start_ns']
             <c['end_ns']<=b<=c['after']['hi']<=last,'producer interval')


def inspect(calls, observer, src, key, env, binding, check_calls, sha):
    from observer_census import observe, unique, finite
    result=dict(schema='hosted-timeout-diagnostic/1',scope='RETAINED_CPU_AND_OBSERVER_ONLY',
                recorder='TIMEOUT',receipt='UNVERIFIED',checked_outputs=None,
                observer='NOT_MEASURED',observer_projection=None,placement='UNRESOLVED',
                event_loss='UNKNOWN',request_device_link='UNVERIFIED')
    first=None
    with TemporaryDirectory() as tmp:
        tmp=Path(tmp).resolve()
        receipt={}
        try:
            first=snapshot(calls,RECEIPT_CAP)
            p=tmp/'snapshot.json';p.write_bytes(first[0])
            receipt=json.loads(first[0],object_pairs_hook=unique,parse_constant=finite)
            meta,current=binding(src)
            need(current==key and meta['label']=='W8' and meta['policy']=='CPU_ONLY'
                 and meta['package_sha256']==env['packages']['W8'] and sha(src/'probe')==env['binary_sha256'],'binding changed')
            rows=check_calls(src,p,key,32,True,'predict')
            need(type(rows) is list and len(rows)==32 and same(rows,receipt['calls']),'receipt changed')
            check_types(rows);anchors(rows);check_endpoint_identity(receipt,rows)
            need(type(receipt.get('producer_pid')) is int and 0<receipt['producer_pid']<2**31,'producer')
            unchanged(calls,RECEIPT_CAP,first)
            result.update(receipt='32_BOUND_OUTPUTS_AND_ENDPOINT_IDENTITIES',checked_outputs=32)
        except Refusal as e:
            result['receipt']=e.state
        except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,RecursionError):
            result['receipt']='INVALID_OR_UNREADABLE'
        if result['checked_outputs']!=32:
            receipt={}
        if type(observer) is dict:
            raw=calls.parent/'observer-private'/'observer-private.ndjson'
            try:
                obs=snapshot(raw,OBSERVER_CAP)
                directory=tmp/'observer-private';directory.mkdir()
                (directory/raw.name).write_bytes(obs[0])
                screen=observe(tmp,dict(observer=observer,observer_files={raw.name:hashlib.sha256(obs[0]).hexdigest()}),
                               receipt,paired=False)
                unchanged(raw,OBSERVER_CAP,obs)
                state=screen.get('state')
                if state in ('UNRESOLVED','STRUCTURE_ONLY'):
                    groups={}
                    for role in ('pre','predict','post'):
                        g=screen['groups'][role]
                        if 'state' in g:groups[role]=dict(state='UNBOUND')
                        else:
                            groups[role]={k:g[k] for k in ('expected','matched','absent','duplicates',
                                                         'metadata_mismatch','pid_mismatch')}
                    # The count of unknown capture lines is NOT an error count
                    # against the workload if its receipt was unbound.
                    projection=dict(groups=groups,sequence=screen['sequence'],
                                    lines=screen['lines']['total'],malformed=screen['malformed_lines'],
                                    other_capture=screen['lines']['counts'].get('OTHER_CAPTURE',0))
                    interior=screen.get('frame',{}).get('interior')
                    projection['interior']=interior if interior in ('EXACT_68','INVALID') else 'NOT_OBSERVED'
                    result.update(observer='BOUND_RECEIPT_CENSUS' if receipt else 'UNBOUND_RECEIPT_CENSUS',
                                  observer_projection=projection)
                else:
                    result['observer']=state if state in ('UNAVAILABLE','UNBOUND_BYTES','SCOPE_LIMIT','AMBIGUOUS_TOKEN') else 'UNAVAILABLE'
            except Refusal as e:
                result['observer']=e.state
            except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,RecursionError):
                result['observer']='INVALID_OR_UNREADABLE'
        if receipt:
            try:unchanged(calls,RECEIPT_CAP,first)
            except (Refusal,OSError):
                result.update(receipt='CHANGED',checked_outputs=None,observer='RECEIPT_CHANGED',
                              observer_projection=None)
    return result


def line(result):
    g=(result['observer_projection'] or {}).get('groups',{}).get('predict',{})
    n=result['checked_outputs'];p=g.get('matched')
    return (f'Timeout retained-file diagnostic: receipt={result["receipt"]}; '
            f'checked_outputs={n if n is not None else "UNVERIFIED"}; observer={result["observer"]}; '
            f'matched_workload_endpoints={p if p is not None else "UNBOUND"}; no trace qualification.')
