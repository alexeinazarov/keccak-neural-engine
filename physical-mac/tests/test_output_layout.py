"""Offline storage test only. Does not remove a conversion or invoke Core ML."""
from pathlib import Path
import struct
import unittest

PANEL = Path(__file__).resolve().parents[2]/'experiments/ane-core/native-shortlist'
COUNT = 25*32*64


def addresses(strides, nbytes):
    """H-shaped [1,25,64,32] FP16 destination, strides in elements."""
    if len(strides) != 4 or any(type(s) is not int or s <= 0 for s in strides):
        raise ValueError('bad strides')
    if type(nbytes) is not int or nbytes < 0:
        raise ValueError('bad extent')
    result = [c*strides[1] + z*strides[2] + b*strides[3]
              for c in range(25) for z in range(64) for b in range(32)]
    if len(set(result)) != COUNT or 2*(max(result)+1) > nbytes:
        raise ValueError('alias or insufficient storage')
    return result


class OutputLayout(unittest.TestCase):
    def test_strided_h_output_matches_canonical_w_bytes(self):
        # Construct coordinate labels independently of data: coincidentally
        # equal bits must not disguise a transposition or alias.
        offsets = addresses((COUNT,2048,1,64), 2*COUNT)
        self.assertEqual(sorted(offsets), list(range(COUNT)))
        packed = (PANEL/'panel.y').read_bytes()
        self.assertEqual(len(packed),64*6400)
        code = (struct.pack('<e',1),struct.pack('<e',-1))
        for batch in (0,8,63):
            src = packed[batch*6400:(batch+1)*6400]
            backing = bytearray(COUNT*2)
            for i, index in enumerate(offsets):
                col,b = divmod(i,32)
                c,z = divmod(col,64)
                self.assertEqual(index, (32*c+b)*64+z)
                bit = (src[200*b+8*c+z//8] >> (z%8)) & 1
                backing[2*index:2*index+2]=code[bit]
            decoded = bytearray(6400)
            for j,(value,) in enumerate(struct.iter_unpack('<e',backing)):
                self.assertIn(value,(-1,1))
                c,k=divmod(j,2048)
                b,z=divmod(k,64)
                decoded[200*b+8*c+z//8] |= (value < 0) << (z%8)
            self.assertEqual(decoded,src)

    def test_alias_extent_and_replacement(self):
        packed = addresses((COUNT,2048,1,64),2*COUNT)
        self.assertNotEqual(packed,addresses((COUNT,2048,32,1),2*COUNT))
        padded = (COUNT+48,2050,1,64)
        self.assertNotEqual(packed,addresses(padded,2*(COUNT+48)))
        for strides,size in [((COUNT,2048,1,64),2*COUNT-1), (padded,2*COUNT),
                             ((COUNT,2048,1,63),2*COUNT),((COUNT,2048,True,64),2*COUNT)]:
            with self.assertRaises(ValueError):
                addresses(strides,size)


if __name__ == '__main__':
    unittest.main()
