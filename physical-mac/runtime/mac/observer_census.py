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
    reasons=Counter();examples=[]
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
    return dict(state='STRUCTURE_ONLY' if clean else 'UNRESOLVED',**extra,
                sequence=order, malformed_lines=malformed, unexpected_own_text=unexpected,
                groups=groups)


def observe(folder, index, receipt, *, paired):
    # An unreadable optional lane must never suppress collection of the independent XML lane.
    try:
        return census(folder, index, receipt, paired=paired)
    except (OSError, KeyError, TypeError, IndexError, ValueError):
        return dict(state='UNAVAILABLE')
