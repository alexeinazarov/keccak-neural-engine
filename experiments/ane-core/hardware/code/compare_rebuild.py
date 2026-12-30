"""Diagnostic overlay for the proposed Linux transfer gate, to run before sealing.
Compare two graph folders containing model.mlpackage and ops.json under ONE runtime.
Preserve raw hashes. No file mutation, no device access, no acceptance by normalization.
"""
from pathlib import Path
import argparse,sys
from context import need,dump,digest

def summary(model,weights,ledger):
    from coremltools.proto import Model_pb2
    from google.protobuf import __version__
    import coremltools
    q=Model_pb2.Model()
    q.ParseFromString(model)
    need(q.WhichOneof('Type')=='mlProgram','wrong model')
    ser=lambda o:digest(o.SerializeToString(deterministic=True))
    return dict(raw_model=digest(model),weight=digest(weights),ledger=digest(ledger),
                protobuf_deterministic=ser(q),mlprogram=ser(q.mlProgram),
                description=ser(q.description),protobuf_runtime=__version__,coremltools=coremltools.__version__)
def read(p):
    folder=p/'model.mlpackage/Data/com.apple.CoreML'
    return ((folder/'model.mlmodel').read_bytes(),(folder/'weights/weight.bin').read_bytes(),(p/'ops.json').read_bytes())
def diff(a,b):
    return [k for k in sorted(a) if a[k]!=b[k]]
def test(raw):
    from coremltools.proto import Model_pb2
    m,w,l=raw
    u=summary(*raw)
    q=Model_pb2.Model()
    q.ParseFromString(m)
    q.description.metadata.shortDescription+=' [synthetic change]'
    d=diff(u,summary(q.SerializeToString(),w,l))
    need(d==['description','protobuf_deterministic','raw_model'],'description control')
    c=bytearray(w)
    c[-1]^=1
    e=diff(u,summary(m,bytes(c),l))
    need(e==['weight'],'weight control')
    return dict(description_change=d,external_byte_change=e)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('left','right','out'):
        p.add_argument(n,type=Path)
    p.add_argument('--selftest',action='store_true')
    a=p.parse_args()
    raw=read(a.left)
    first,second=summary(*raw),summary(*read(a.right))
    d=diff(first,second)
    r=dict(scope='component comparison only, not a seal or equivalence proof',left=first,right=second,different=d)
    if a.selftest:
        r['controls']=test(raw)
    dump(a.out,r)
    if d:
        sys.exit('review differences before reuse')
