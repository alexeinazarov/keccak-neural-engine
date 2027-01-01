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


def frame_shape(header, separator, footer):
    """Proposed narrow NDJSON envelope. Never infer an Apple schema from line positions."""
    from stream_v2 import PRED
    banner = any(header == ('Filtering the log data using '+predicate+'\n').encode()
                 for predicate in (PRED, '"'+PRED+'"'))
    result = dict(banner=banner, blank=separator==b'\n', terminated=footer.endswith(b'\n'),
                  summary='UNKNOWN')
    try:
        obj=json.loads(footer.decode('utf-8'),object_pairs_hook=unique,
                       parse_constant=finite,parse_float=finite)
    except (ValueError,RecursionError):
        return result
    if not isinstance(obj,dict):return result
    # Fixed typed allowlist. No unsolicited keys, values, messages or paths.
    if all(type(v) is int for v in obj.values()) and obj==dict(count=68,dropped=0):
        result['summary']='COUNT_68_DROPPED_0'
    else:
        def kind(value):
            if type(value) is not int:return 'NON_INTEGER'
            return {0:'ZERO',1:'ONE',68:'ROSTER_SIZE'}.get(value,'OTHER_INTEGER')
        def classify(names):
            found=[kind(obj[k]) for k in names if k in obj]
            return 'ABSENT' if not found else found[0] if len(found)==1 else 'MULTIPLE'
        # No raw key names, counts, values or arbitrary string fragments.
        result.update(size=min(32,len(obj)), completion=classify(('finished',)),
                      volume=classify(('count','total','events','signposts')),
                      loss_hint=classify(('dropped','lost','loss','droppedEvents','lossCount')),
                      event_like=any(k in obj for k in ('eventType','eventMessage','processID','subsystem')))
    return result


VALID_FRAME=dict(banner=True,blank=True,terminated=True,summary='COUNT_68_DROPPED_0')


def hosted_records(source):
    """Revalidate every byte of one narrow frame. No skipping to a detected event."""
    def take():
        line=source.readline(LINE+1)
        if len(line)>LINE or not line.endswith(b'\n'):raise ValueError('frame size')
        return line
    header=take()
    for _ in range(68):
        line=take()
        obj=json.loads(line.decode('utf-8'),object_pairs_hook=unique,
                       parse_constant=finite,parse_float=finite)
        if not isinstance(obj,dict) or not isinstance(obj.get('eventMessage'),str):
            raise ValueError('framed record')
        yield line
    if frame_shape(header,take(),take())!=VALID_FRAME or source.read(1):
        raise ValueError('unrecognized stream envelope')


def census(folder, index, receipt, *, paired):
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
    spec.extend([('predict', 'predict', 32, receipt.get('capture')),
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
            if not paired and line_no in (1,70,71):boundary.append(line)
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
    if not paired:
        extra['lines']=dict(total=line_no,bad=sum(reasons.values()),counts=dict(reasons),
            first=first,last=last,locations=[[n,where(n),k] for n,k in examples])
        clean=clean and not reasons
        if line_no==71 and examples[:1]==[(1,'FILTER_LIKE')]:
            shape=frame_shape(*boundary)
            # Even an unknown trailer gets a separate interior diagnostic. The
            # fixed positions, exact cohort and byte inventory are all mandatory.
            interior=(first==2 and last==69 and order=='AS_EXPECTED'
                      and len(valid)==len(roster)==68 and not unexpected and
                      not any(2<=n<=69 for n,_ in examples))
            extra['frame']=dict(shape=shape,interior='EXACT_68' if interior else 'INVALID')
            if interior and shape==VALID_FRAME and reasons==Counter(FILTER_LIKE=1,BLANK=1,NO_MESSAGE=1):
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
