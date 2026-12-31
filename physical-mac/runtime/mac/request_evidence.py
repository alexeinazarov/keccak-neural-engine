"""One-sided evidence from independently decoded, completed computation.

This code has no JSON reader, dynamic plug-in loader, or success verdict.
The decoder (not the proposed witness) must supply the process instance,
request identities and their observed operation membership from a raw capture.
Only synthetic decoders exist in this revision.
"""
from dataclasses import dataclass
import re

from witness_v2 import FAMILIES, row_family


@dataclass(frozen=True)
class TargetCall:
    iteration: int
    request: str
    sign_id: int


@dataclass(frozen=True)
class DecodedComputation:
    capture: str
    process: str
    program: str
    ops: str
    iteration: int
    request: str
    sign_id: int
    row: str
    join_row: str
    segment: str
    device: str
    start: int
    end: int
    mark: dict
    mapping: dict
    kind: str


@dataclass(frozen=True)
class DecodedCapture:
    index_digest: str
    trace_digest: str
    process: str
    roster: tuple[TargetCall, ...]
    rows: tuple[DecodedComputation, ...]


def _text(x):
    return type(x) is str and bool(x.strip())


def _check(test, reason):
    if not test:
        raise ValueError(reason)


def _roster(entries):
    # A request may have many segments, but belongs to exactly one marked call.
    calls = {}
    signs = set()
    for i, call in enumerate(entries):
        _check(type(call) is TargetCall and type(call.iteration) is int
               and call.iteration == i and _text(call.request)
               and type(call.sign_id) is int and call.sign_id > 0,
               'invalid request roster')
        _check(call.request not in calls and call.sign_id not in signs,
               'ambiguous request roster')
        calls[call.request] = call
        signs.add(call.sign_id)
    _check(calls, 'empty request roster')
    return calls


def _validate_link(r, call, nops):
    _check(type(r.iteration) is int and type(r.sign_id) is int
           and (r.iteration, r.sign_id) == (call.iteration, call.sign_id),
           'request and marker disagree')
    m, part = r.mark, r.mapping
    _check(type(m) is dict and type(part) is dict and _text(r.segment)
           and r.device in ('CPU', 'GPU', 'ANE'), 'missing computation identity')
    _check(m.get('process') == r.process and m.get('token') == r.capture
           and m.get('name') == 'Prediction' and m.get('mode') == 'predict'
           and m.get('subsystem') == 'org.keccak.study' and m.get('category') == 'Permutation'
           and all(type(m.get(k)) is int and m[k] == v for k, v in
                   (('id', r.sign_id), ('end_id', r.sign_id), ('iteration', r.iteration))),
           'wrong producer or interval')
    _check(all(type(v) is int for v in (m.get('begin'), m.get('end'), r.start, r.end))
           and 0 <= m['begin'] <= r.start < r.end <= m['end'], 'unbound completion')
    _check(part.get('basis') == 'observed_partition'
           and all(part.get(k) == getattr(r, k) for k in ('program','ops','segment','device')),
           'unobserved or conflicting partition')
    members = part.get('members')
    _check(type(members) is list and members
           and all(type(i) is int and 0 <= i < nops for i in members)
           and len(set(members)) == len(members), 'invalid operation membership')
    refs = (r.row, r.join_row, part.get('row'), m.get('begin_row'), m.get('end_row'))
    _check(all(_text(v) and re.fullmatch(r'[^#\s/]+#[1-9][0-9]*', v) for v in refs)
           and len(set(refs)) == len(refs), 'ambiguous evidence locators')


def select(target, roster, rows, nops):
    """Select completed target events only. No completeness or loss inference."""
    _check(type(target) is tuple and len(target) == 4 and all(map(_text, target))
           and type(nops) is int and nops > 0, 'unbound observation scope')
    calls = _roster(roster)
    links, origins = {}, set()
    marks, partitions, roles, operations = {}, {}, {}, {}
    for r in rows:
        _check(type(r) is DecodedComputation, 'not a decoded computation')
        if (r.capture, r.process, r.program, r.ops) != target:
            continue
        if r.kind != 'completed_computation':
            continue
        _check(_text(r.request), 'empty request')
        if r.request not in calls:  # Includes warm-up and other prediction requests.
            continue
        _validate_link(r, calls[r.request], nops)
        _check(r.row not in origins and r.join_row not in origins, 'ambiguous source identity')
        origins.update((r.row, r.join_row))
        _check(marks.setdefault(r.request, r.mark) == r.mark, 'conflicting markers')
        _check(partitions.setdefault(r.segment, r.mapping) == r.mapping, 'conflicting segment')
        for ref, owner in ((r.row, ('event',r.request)), (r.join_row, ('link',r.request)),
                           (r.mapping['row'], ('partition',r.segment)),
                           (r.mark['begin_row'], ('begin',r.request)),
                           (r.mark['end_row'], ('end',r.request))):
            _check(roles.setdefault(ref,owner) == owner, 'reused source role')
        seen = operations.setdefault(r.request,set())
        _check(seen.isdisjoint(r.mapping['members']), 'contradictory operation ownership')
        seen.update(r.mapping['members'])
        links[r.join_row] = r
    return links


def fallback(events):
    return [(e.iteration, e.device, e.row) for e in events.values()
            if e.device in ('CPU', 'GPU')]


def target_observations(decoded, *, capture, program, ops, nops, count,
                        index_digest, trace_digest, files):
    """No route from witness CSV, review flags or preference data to this input."""
    _check(type(decoded) is DecodedCapture and type(decoded.roster) is tuple
           and len(decoded.roster) == count and type(decoded.rows) is tuple,
           'independent target roster required')
    _check(decoded.index_digest == index_digest and decoded.trace_digest == trace_digest,
           'foreign raw observation')
    events = select((capture, decoded.process, program, ops),decoded.roster,decoded.rows,nops)
    for r in events.values():
        for side in ('begin_row','end_row'):
            row_family(files,r.mark[side],'sign')
        row_family(files,r.mapping['row'],'map')
        row_family(files,r.join_row,'join')
        schema = row_family(files,r.row,'exec')
        for source,device in (('ane','ANE'),('gpu','GPU')):
            _check(schema not in FAMILIES[source] or r.device == device, 'device conflict')
    return fallback(events)
