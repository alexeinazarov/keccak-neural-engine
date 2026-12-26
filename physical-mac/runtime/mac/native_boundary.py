"""Validate the native bridge output before any precision conversion.

Core ML's Python bridge may expose FP16 multiarrays as a wider NumPy float.
The model's exact signed-bit semantics do not depend on the bridge dtype.
"""
class BoundaryError(ValueError):
    def __init__(self, code, **details):
        super().__init__(code)
        self.code, self.details = code, details


def signed_bits(y, expected_shape):
    import numpy as np
    a=np.asarray(y)
    observed={'shape':list(a.shape),'dtype':str(a.dtype)}
    if tuple(a.shape)!=tuple(expected_shape):
        raise BoundaryError('shape_mismatch',expected_shape=list(expected_shape),**observed)
    if a.dtype not in (np.dtype('float16'),np.dtype('float32'),np.dtype('float64')):
        raise BoundaryError('unexpected_bridge_dtype',**observed)
    finite=np.isfinite(a)
    if not finite.all():
        raise BoundaryError('nonfinite_output',invalid_count=int((~finite).sum()),**observed)
    valid=(a==1)|(a==-1)
    if not valid.all():
        raise BoundaryError('nonbinary_signed_output',invalid_count=int((~valid).sum()),**observed)
    # Never cast first: e.g. 1 + 2**-20 rounds to 1 in FP16.
    return a.astype(np.float16,copy=False), observed
