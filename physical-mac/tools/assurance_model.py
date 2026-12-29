"""Finite reference model for the *logical* evidence and journal contracts.
Never decode, authenticate or assert physical measurements. No dispatch capability.
The observation sets must already be justified by independently qualified sensors.
"""
from enum import Enum
from collections.abc import Sequence

DEVICES = frozenset({"CPU", "GPU", "ANE"})

class Verdict(Enum):
    PASS = "all compatible worlds satisfy exclusivity"
    FAIL = "no compatible world satisfies exclusivity"
    INCONCLUSIVE = "compatible worlds disagree"

def classify(possible_devices: Sequence[frozenset[str]]) -> Verdict:
    """One set per computational operation (host service work excluded).
    Empty or foreign domain is invalid, not a vacuous pass.
    An unobserved operation is represented by DEVICES, never by omission.
    The input is an independent-product relaxation of actual joint possibilities.
    Therefore conclusions are sound relative to the supplied overapproximation.
    """
    if not possible_devices or any(not isinstance(s, frozenset) or not s or not s <= DEVICES
                                   for s in possible_devices):
        raise ValueError("invalid operation possibility domain")
    if any("ANE" not in p for p in possible_devices):
        return Verdict.FAIL
    if all(p == {"ANE"} for p in possible_devices):
        return Verdict.PASS
    return Verdict.INCONCLUSIVE

def journal_shape(states: Sequence[str]) -> tuple[int, bool]:
    """Abstract journal grammar: done* started? absent*.
    Returns completed count and interruption flag. Not a hash/inventory verifier.
    """
    if not states or any(x not in {"D", "S", "A"} for x in states):
        raise ValueError("invalid state alphabet")
    completed = 0
    while completed < len(states) and states[completed] == "D":
        completed += 1
    interrupted = completed < len(states) and states[completed] == "S"
    if any(x != "A" for x in states[completed + int(interrupted):]):
        raise ValueError("not a prefix")
    return completed, interrupted
