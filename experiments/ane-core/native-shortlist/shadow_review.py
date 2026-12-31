"""Offline diagnostic only. No Apple decoder or authorization path.

The trusted side must decode independently of the proposed witness, including
the target identity, link, execution, marks and operation mapping. Never create
this evidence from the witness itself. Only synthetic tests supply it today.
"""
from dataclasses import dataclass
import json


@dataclass(frozen=True)
class DecodedComputation:
    # Construct only for actual completed computational work, never host activity.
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


def compare(doc, target, decoded=None):
    """Compare reviewed rows, independently of global coverage or loss checks.

    target is the separately established (capture, process, program, ops).
    Findings from the trusted side survive omissions in the proposed document.
    Even a complete match does not establish placement.
    """
    result = dict(placement='UNRESOLVED', findings=[], bindings='no decoder')
    if decoded is None:
        return result
    expected = {}
    events = set()
    for r in decoded:
        if type(r) is not DecodedComputation:
            raise ValueError('not a decoded computation')
        if (r.capture, r.process, r.program, r.ops) != target:
            continue
        if r.kind != 'completed_computation':
            continue
        if r.join_row in expected or r.row in events:
            raise ValueError('ambiguous source identity')
        events.add(r.row)
        expected[r.join_row] = r
        if r.device in ('CPU', 'GPU'):
            result['findings'].append((r.iteration, r.device, r.row))
    result['bindings'] = 'mismatch'
    if not expected:
        return result
    try:
        if (doc['capture'], doc['process'], doc['compiled'], doc['ops']) != target:
            return result
        maps = {m['segment']: m for m in doc['mapping']}
        if len(maps) != len(doc['mapping']):
            return result
        for e in doc['executions']:
            r = expected.pop(e['join_row'])
            if set(e) != set(vars(r)) - {'ops', 'mark', 'mapping'}:
                return result
            actual = dict(e, ops=doc["ops"], mark=doc["marks"][e["iteration"]],
                          mapping=maps[e["segment"]])
            # Compare JSON types too: Python equates True and 1.
            if json.dumps(actual, sort_keys=True) != json.dumps(vars(r), sort_keys=True):
                return result
        if not expected:
            result['bindings'] = 'compared rows agree'
    except (TypeError, KeyError, IndexError):
        pass
    return result
