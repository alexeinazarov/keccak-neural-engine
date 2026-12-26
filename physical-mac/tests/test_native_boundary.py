import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'runtime/mac'))
from native_boundary import BoundaryError,signed_bits
import numpy as np

class NativeBoundaryTests(unittest.TestCase):
    def test_exact_floats_allow_bridge_widening(self):
        for dt in (np.float16,np.float32,np.float64):
            with self.subTest(dtype=str(dt)):
                x=np.array([[-1,1]],dtype=dt)
                y,info=signed_bits(x,(1,2))
                self.assertEqual(y.dtype,np.float16)
                self.assertEqual(info['dtype'],str(x.dtype))
                self.assertTrue(np.array_equal(x,y))
    def test_inexact_wider_float_cannot_round_into_valid_bit(self):
        x=np.array([[1+2**-20,-1]],dtype=np.float32)
        self.assertEqual(x.astype(np.float16)[0,0],1)
        with self.assertRaises(BoundaryError) as e:signed_bits(x,(1,2))
        self.assertEqual(e.exception.code,'nonbinary_signed_output')
        self.assertEqual(e.exception.details['invalid_count'],1)
    def test_reject_shape_dtype_nonfinite_and_nonbit(self):
        for x,shape,code in [(np.ones(2,dtype=np.float16),(1,2),'shape_mismatch'),(np.ones((1,2),dtype=np.int32),(1,2),'unexpected_bridge_dtype'),(np.array([[np.inf,1]],dtype=np.float32),(1,2),'nonfinite_output'),(np.array([[0,1]],dtype=np.float16),(1,2),'nonbinary_signed_output')]:
            with self.subTest(code=code):
                with self.assertRaises(BoundaryError) as e:signed_bits(x,shape)
                self.assertEqual(e.exception.code,code)
