"""Private structural census; not a decoder, loss estimate or device observation."""
import hashlib, math
import json
import re
from collections import Counter

CAP = 128 * 1024**2
LINE = 1024**2


class Duplicate(ValueError):pass
class Nonfinite(ValueError):pass
def finite(s):
    f=float(s)
    if not math.isfinite(f):raise Nonfinite()
    return f


def unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise Duplicate()
    return result


VOLUME_KEYS=('count','total','events','signposts')
LOSS_KEYS=('dropped','lost','loss','droppedEvents','lossCount')
EVENT_KEYS=('eventType','eventMessage','processID','subsystem')
FOOTER_KEYS=('finished',)+VOLUME_KEYS+LOSS_KEYS+EVENT_KEYS


def banner_ok(header):
    from stream_v2 import PRED
    return any(header == ('Filtering the log data using '+predicate+'\n').encode()
               for predicate in (PRED, '"'+PRED+'"'))


def frame_shape(header, separator, footer, *, roster_size=68):
    """Fixed typed projection; unknown object keys and values never leave local storage."""
    result = dict(banner=banner_ok(header), blank=separator==b'\n', terminated=footer.endswith(b'\n'),
                  summary='UNKNOWN')
    try:
        obj=json.loads(footer.decode('utf-8'),object_pairs_hook=unique,
                       parse_constant=finite,parse_float=finite)
    except (ValueError,RecursionError) as e:
        result['footer_parse']=('UTF8' if isinstance(e,UnicodeError) else
            'DUPLICATE_KEY' if isinstance(e,Duplicate) else 'NONFINITE' if isinstance(e,Nonfinite) else 'INVALID')
        return result
    if not isinstance(obj,dict):
        result['footer_parse']='NON_OBJECT'
        return result
    # Retain exactly the old strict success schema and conditions.
    if all(type(v) is int for v in obj.values()) and roster_size==68 and obj==dict(count=68,dropped=0):
        result['summary']='COUNT_68_DROPPED_0'
    else:
        def kind(value):
            if type(value) is not int:return 'NON_INTEGER'
            return {0:'ZERO',1:'ONE',roster_size:'ROSTER_SIZE'}.get(value,'OTHER_INTEGER')
        def typed(value):
            if type(value) is int:return kind(value)
            if value is True:return 'TRUE'
            if value is False:return 'FALSE'
            if value is None:return 'NULL'
            return {str:'STRING',float:'FLOAT',list:'ARRAY',dict:'OBJECT'}.get(type(value),'NON_INTEGER')
        def classify(names):
            found=[kind(obj[k]) for k in names if k in obj]
            return 'ABSENT' if not found else found[0] if len(found)==1 else 'MULTIPLE'
        # This is a fixed projection even for malicious keys. No raw fields, key
        # names outside the finite allowlist, values, fragments or digests.
        result.update(size=min(32,len(obj)), completion=classify(('finished',)),
                      volume=classify(VOLUME_KEYS),loss_hint=classify(LOSS_KEYS),
                      event_like=any(k in obj for k in EVENT_KEYS),
                      footer_parse='OBJECT',known_fields={k:typed(obj[k]) for k in FOOTER_KEYS if k in obj},
                      other_keys=min(32,sum(k not in FOOTER_KEYS for k in obj)),
                      loss_scope='NOT_REPORTED' if not any(k in obj for k in LOSS_KEYS) else 'UNQUALIFIED')
    return result


VALID_FRAME=dict(banner=True,blank=True,terminated=True,summary='COUNT_68_DROPPED_0')


def completion_candidate(shape):
    """Only the finite two-field family suggested by #39; not a valid strict trailer."""
    return (shape.get('banner') is True and shape.get('blank') is True and shape.get('terminated') is True
            and shape.get('footer_parse')=='OBJECT' and shape.get('summary')=='UNKNOWN'
            and shape.get('size')==2 and shape.get('other_keys')==0
            and shape.get('loss_scope')=='NOT_REPORTED' and shape.get('event_like') is False
            and any(shape.get('known_fields')=={'finished':'ONE',key:'ROSTER_SIZE'}
                    for key in VOLUME_KEYS))


def _take_line(source):
    line=source.readline(LINE+1)
    if len(line)>LINE or not line.endswith(b'\n'):raise ValueError('frame size')
    return line


def _exact_body(source,progress):
    progress['raw_gate']='RECORDS'
    for _ in range(68):
        line=_take_line(source)
        obj=json.loads(line.decode('utf-8'),object_pairs_hook=unique,
                       parse_constant=finite,parse_float=finite)
        if not isinstance(obj,dict) or not isinstance(obj.get('eventMessage'),str):
            raise ValueError('hosted record')
        yield line


def hosted_body_records(source,*,progress):
    """The already supported unframed 68-record hosted profile, not a search."""
    yield from _exact_body(source,progress)
    progress['raw_gate']='ENVELOPE_TAIL'
    if source.read(1):raise ValueError('unrecognized stream tail')


def _fixed_records(source,progress,completion):
    """Parse only the fixed frame, never search/skip arbitrary lines."""
    progress['raw_gate']='ENVELOPE_HEADER'
    header=_take_line(source)
    if not banner_ok(header):raise ValueError('unrecognized stream banner')
    yield from _exact_body(source,progress)
    progress['raw_gate']='ENVELOPE'
    shape=frame_shape(header,_take_line(source),_take_line(source))
    if not (completion_candidate(shape) if completion else shape==VALID_FRAME):
        raise ValueError('unrecognized stream envelope')
    progress['raw_gate']='ENVELOPE_TAIL'
    if source.read(1):raise ValueError('unrecognized stream tail')


def hosted_records(source,*,progress=None):
    """Strict existing frame. The unknown completion shape remains rejected."""
    yield from _fixed_records(source,{} if progress is None else progress,False)


def completion_records(source,*,progress):
    """Local hosted-only diagnostic for one bounded unknown-footer family.
    Never use this iterator to authorize strict replay or transport.
    """
    yield from _fixed_records(source,progress,True)


def census(folder, index, receipt, *, paired, physical=False):
    """Audit the one NDJSON file even if the live matcher failed.

    pings are helper processes: require their marker metadata, NOT the workload PID.
    Missing marker text means only 'not seen under this profile'. Never return source text.
    """
    obs = index['observer']
    pid = receipt.get('producer_pid')
    spec = [('pre', 'ping', 1, obs.get('pre_token'))]
    if paired:
        for mode in ('cpu', 'gpu'):
            spec.append((mode, mode, 2, receipt['controls'][mode][0]['token']))
    # Hosted callers retain their exact historical schema and prediction role.
    mode=receipt.get('mode') if physical and not paired else 'predict'
    if mode not in ('predict','cpu','gpu'):return dict(state='UNBOUND_MODE')
    spec.extend([(mode, mode, 32, receipt.get('capture')),
                 ('post', 'ping', 1, obs.get('post_token'))])
    ping_pids = {}
    roster = {}
    prefixes = set()
    groups = {}
    unknown = False
    for role, mode, count, token in spec:
        if not isinstance(token, str) or not re.fullmatch('[a-f0-9]{32}', token):
            groups[role] = dict(state='UNBOUND')
            unknown = True
            continue
        prefix = 'v2 cap=' + token
        if prefix in prefixes:
            return dict(state='AMBIGUOUS_TOKEN')
        prefixes.add(prefix)
        groups[role] = dict(expected=2*count, absent=0, matched=0, duplicates=0,
                            metadata_mismatch=0, pid_mismatch=0)
        name = {'ping':'Ready','predict':'Prediction'}.get(mode,'KnownControl')
        for i in range(count):
            for phase in 'BE':
                roster[f'{prefix} call={i} mode={mode} phase={phase}'] = (role, name)

    directory = folder/'observer-private'
    raw = directory/'observer-private.ndjson'
    if directory.is_symlink() or raw.is_symlink() or not raw.is_file():
        return dict(state='UNAVAILABLE')
    if raw.stat().st_size > CAP:
        return dict(state='SCOPE_LIMIT')
    wanted_digest = index.get('observer_files', {}).get(raw.name)
    digest = hashlib.sha256()
    seen = Counter()
    valid = set()
    malformed = unexpected = total = 0
    # Compare physical line positions to the first and last roster hits.
    line_no=first=last=0
    size=76 if paired else 68
    framed_diagnostic=physical or not paired
    reasons=Counter();examples=[];boundary=[]
    def issue(code):
        reasons[code]+=1
        if len(examples)<16:examples.append((line_no,code))
    with raw.open('rb') as stream:
        while line := stream.readline(LINE+1):
            total += len(line)
            if total > CAP or len(line) > LINE:
                return dict(state='SCOPE_LIMIT')
            digest.update(line)
            line_no+=1
            if framed_diagnostic and line_no in (1,size+2,size+3):boundary.append(line)
            if line_no>32768:return dict(state='SCOPE_LIMIT')
            try:
                obj=json.loads(line.decode('utf-8'),object_pairs_hook=unique,
                               parse_constant=finite,parse_float=finite)
            except (ValueError,RecursionError) as e:
                malformed+=1
                text=line.strip()
                if isinstance(e,UnicodeError):issue('BAD_UTF8')
                elif isinstance(e,Duplicate):issue('DUPLICATE_KEY')
                elif isinstance(e,Nonfinite):issue('NONFINITE')
                elif not text:issue('BLANK')
                elif text.startswith(b'Filtering the log data using '):issue('FILTER_LIKE')
                elif text.startswith((b'{',b'[',b'"')):issue('BROKEN_JSON')
                else:issue('OTHER_TEXT')
                continue
            if not isinstance(obj,dict):
                issue('NON_OBJECT');malformed+=1;continue
            msg=obj.get('eventMessage')
            if not isinstance(msg,str):
                issue('NO_MESSAGE' if 'eventMessage' not in obj else 'MESSAGE_TYPE');continue
            if msg not in roster:
                own=any(p in msg for p in prefixes)
                unexpected+=int(own)
                issue('OWN_OTHER' if own else 'OTHER_CAPTURE' if 'v2 cap=' in msg else 'OTHER_MESSAGE')
                continue
            first=first or line_no;last=line_no
            if not line.endswith(b'\n'):issue('NO_FINAL_LF')
            role, name = roster[msg]
            seen[msg] += 1
            g = groups[role]
            if (obj.get('subsystem') != 'org.keccak.study' or obj.get('category') != 'Permutation'
                    or obj.get('signpostName') != name or obj.get('eventType') != 'signpostEvent'):
                g['metadata_mismatch'] += 1
            elif role in ('pre','post') and (
                    type(obj.get('processID')) is not int or obj['processID'] <= 0 or
                    ping_pids.setdefault(role, obj['processID']) != obj['processID']):
                g['pid_mismatch'] += 1
            elif role not in ('pre','post') and (
                    type(pid) is not int or pid <= 0 or type(obj.get('processID')) is not int
                    or obj['processID'] != pid):
                g['pid_mismatch'] += 1
            else:
                valid.add(msg)
    if digest.hexdigest() != wanted_digest:
        return dict(state='UNBOUND_BYTES')
    for msg, (role, _) in roster.items():
        g = groups[role]
        g['absent'] += int(not seen[msg])
        g['duplicates'] += max(0, seen[msg]-1)
        g['matched'] += int(msg in valid)
    if unknown or len(seen) != len(roster) or seen.total() != len(roster):
        order = 'INDETERMINATE'
    else:
        order = 'AS_EXPECTED' if list(seen) == list(roster) else 'CONFLICT'
    clean = (not malformed and not unexpected and order == 'AS_EXPECTED'
             and len(valid) == len(roster))
    def where(n):
        if not first:return 'NO_WINDOW'
        return 'BEFORE' if n<first else 'AFTER' if n>last else 'INSIDE'
    extra={}
    if framed_diagnostic:
        extra['lines']=dict(total=line_no,bad=sum(reasons.values()),counts=dict(reasons),
            first=first,last=last,locations=[[n,where(n),k] for n,k in examples])
        clean=clean and not reasons
        if line_no==size+3 and examples[:1]==[(1,'FILTER_LIKE')]:
            shape=frame_shape(*boundary,roster_size=size)
            # Even an unknown trailer gets a separate interior diagnostic. The
            # fixed positions, exact cohort and byte inventory are all mandatory.
            interior=(first==2 and last==size+1 and order=='AS_EXPECTED'
                      and len(valid)==len(roster)==size and not unexpected and
                      not any(2<=n<=size+1 for n,_ in examples))
            extra['frame']=dict(shape=shape,interior=f'EXACT_{size}' if interior else 'INVALID')
            # Only the existing hosted census recognizes its strict frame.
            # Physical replay rejects its banner even if the body and footer match.
            if not physical and interior and shape==VALID_FRAME and reasons==Counter(FILTER_LIKE=1,BLANK=1,NO_MESSAGE=1):
                clean=True;malformed=0
                extra['lines'].update(bad=0,counts={},locations=[])
    return dict(state='STRUCTURE_ONLY' if clean else 'UNRESOLVED',**extra,
                sequence=order, malformed_lines=malformed, unexpected_own_text=unexpected,
                groups=groups)


def observe(folder, index, receipt, *, paired):
    # An unreadable optional lane must never suppress collection of the independent XML lane.
    try:
        return census(folder, index, receipt, paired=paired)
    except (OSError, KeyError, TypeError, IndexError, ValueError):
        return dict(state='UNAVAILABLE')

def physical_screen(folder,index,receipt=None,*,paired):
    """Private, non-qualifying projection of one physical Python capture.

    The caller's actual strict eligibility result is separate. Even a coherent
    envelope does not establish loss, strict replay or operation placement.
    """
    info=dict(scope='PHYSICAL_PAIRED' if paired else 'PHYSICAL_SINGLE',
              transport='NOT_QUALIFIED',event_loss='UNKNOWN',placement='UNRESOLVED')
    try:
        path=folder/'traced.json'
        if path.is_symlink() or not path.is_file() or path.stat().st_size>16*1024**2:
            return dict(info,state='UNBOUND_RECEIPT')
        raw=path.read_bytes()
        if len(raw)>16*1024**2 or hashlib.sha256(raw).hexdigest()!=index.get('workload_receipt'):
            return dict(info,state='UNBOUND_RECEIPT')
        actual=json.loads(raw,object_pairs_hook=unique,parse_constant=finite,parse_float=finite)
        if not isinstance(actual,dict):
            return dict(info,state='UNBOUND_RECEIPT')
        canonical=lambda x:json.dumps(x,sort_keys=True,allow_nan=False)
        if receipt is not None and canonical(receipt)!=canonical(actual):
            return dict(info,state='UNBOUND_RECEIPT')
        result=census(folder,index,actual,paired=paired,physical=True)
        if path.is_symlink() or not path.is_file() or path.stat().st_size!=len(raw) or path.read_bytes()!=raw:
            return dict(info,state='UNBOUND_RECEIPT')
        return dict(info,**result)
    except (OSError,ValueError,TypeError,KeyError,IndexError,RecursionError):
        return dict(info,state='UNAVAILABLE')
