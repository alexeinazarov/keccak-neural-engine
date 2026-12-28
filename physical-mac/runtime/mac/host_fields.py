"""Normalize signed sysctl cpufamily uint32 representation without inventing unknown values."""
import re
def normalize_cpufamily(value):
    if value is None:return None
    if not isinstance(value,str) or not re.fullmatch(r'-?[0-9]+',value):raise ValueError('invalid cpufamily token')
    n=int(value)
    if not -(1<<31)<=n<(1<<32):raise ValueError('cpufamily outside uint32 representation')
    return str(n & 0xffffffff)
