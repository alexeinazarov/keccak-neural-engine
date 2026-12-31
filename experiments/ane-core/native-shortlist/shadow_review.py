"""Offline diagnostic only. No Apple decoder or authorization path.

The trusted side must decode independently of the proposed witness, including
the target identity, link, execution, marks and operation mapping. Never create
this evidence from the witness itself. Only synthetic tests supply it today.
"""
from pathlib import Path
import json
import sys

# The same filter is shipped in the Mac runtime. No second fallback policy.
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'physical-mac/runtime/mac'))
try:
    from request_evidence import DecodedComputation, TargetCall, fallback, select
finally:
    sys.path.pop(0)


def compare(doc, target, decoded=None, *, roster=None, nops=None):
    """Negative evidence is independent of the witness and of full coverage."""
    result = dict(placement='UNRESOLVED', exclusivity='UNRESOLVED',
                  findings=[], bindings='no decoder')
    if decoded is None:
        return result
    if roster is None:
        result['bindings'] = 'no independent roster'
        return result
    expected = select(target, roster, decoded, nops)
    result['findings'] = fallback(expected)
    if result['findings']:
        result['exclusivity'] = 'REJECTED'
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
