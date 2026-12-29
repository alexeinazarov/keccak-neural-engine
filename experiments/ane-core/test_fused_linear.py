"""Offline exactness checks. Run with Python+NumPy and libnettle; no accelerator."""
import ctypes,ctypes.util,hashlib,sys
from pathlib import Path
import numpy as np
from fused_linear import constants,fold,kernels,indices,raw,signs,evaluate


def check(a,b,label):
    if a!=b:raise AssertionError(label)


def nettle():
    dll=ctypes.CDLL(ctypes.util.find_library('nettle'));f=dll.nettle_sha3_permute
    f.argtypes=[ctypes.POINTER(ctypes.c_uint64)];f.restype=None
    def fn(b):
        a=(ctypes.c_uint64*25).from_buffer_copy(b);f(a);return bytes(a)
    return fn


def main():
    # Verify the full odd signed-sum truth table, not a few random values.
    x=np.arange(-11,12,2,dtype=np.int16)
    assert np.array_equal(fold(x+1),np.array([(-1)**((11-int(s))//2) for s in x]))
    # Verify a dense cross-correlation matches sparse routing independently.
    a=signs(hashlib.shake_256(b'fused-kernel-dense-check').digest(400))
    padded=np.concatenate((a[:,:,1:],a),axis=2)
    windows=np.lib.stride_tricks.sliding_window_view(padded,64,axis=2)
    for banks in (1,3):
        k=kernels(banks);dense=np.einsum('bisw,oiw->bos',windows,k,dtype=np.int16)
        sparse=a.reshape(-1,1600)[:,indices(k)].sum(axis=2,dtype=np.int16)
        assert np.array_equal(dense,sparse)
    # All basis inputs, full 24 rounds, plus zero/all-ones/alternating, 192 independent states.
    # libnettle separately implements the complete raw permutation.
    corpus=b''.join((1<<i).to_bytes(200,'little') for i in range(1600))+bytes(200)+bytes([255])*200+bytes([0x55,0xaa])*100+hashlib.shake_256(b'fused-heldout-20261229').digest(192*200)
    f=nettle();want=b''.join(f(corpus[i:i+200]) for i in range(0,len(corpus),200))
    for banks in (1,3):
        out=b''.join(raw(evaluate(signs(corpus[i:i+32*200]),banks)) for i in range(0,len(corpus),32*200))
        check(out,want,f'F{banks} vs Nettle')
        print(f'F{banks}: {len(corpus)//200} states, all 24 rounds, exact against independent libnettle; SHA256 {hashlib.sha256(out).hexdigest()}')
        # Mutation: reverse the low bit of output, oracle must reject.
        bad=bytearray(out);bad[-1]^=1
        try:check(bytes(bad),want,'injected error')
        except AssertionError:pass
        else:raise AssertionError('mutant accepted')
    print('12 parity sum values, both dense sparse kernel-bank comparisons, 2 injected output errors rejected')
    # Analytic operation count for one batch element, no accelerator performance inference.
    for banks in (1,3):
        k=kernels(banks);print(f'F{banks}: {k.size} dense weights, {np.count_nonzero(k)} nonzero weights, {k.size*64*24} dense conv MAC/state, {np.count_nonzero(k)*64*24} nonzero MAC/state')
if __name__=='__main__':main()
