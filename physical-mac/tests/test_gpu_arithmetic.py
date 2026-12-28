"""MSL coefficient/split-word arithmetic simulation; not GPU hardware execution."""
import re,sys,struct,unittest
from pathlib import Path
base=Path(__file__).resolve().parents[1]/'comparators';sys.path.insert(0,str(base))
from oracle import py_f
from corpus import states

def rol(v,k):
    lo=v&0xffffffff;hi=v>>32
    if k>=32:lo,hi=hi,lo;k-=32
    if k:lo,hi=((lo<<k)|(hi>>(32-k)))&0xffffffff,((hi<<k)|(lo>>(32-k)))&0xffffffff
    return lo+(hi<<32)
def sim(x,rc,r):
    a=struct.unpack('<25Q',x)
    for z in rc:
        c=[a[i]^a[i+5]^a[i+10]^a[i+15]^a[i+20] for i in range(5)];b=[None]*25
        for i in range(25):
            j=i%5;y=i//5;b[y+5*((2*j+3*y)%5)]=rol(a[i]^c[(j+4)%5]^rol(c[(j+1)%5],1),r[i])
        a=[b[i]^((~b[i-i%5+(i+1)%5])&b[i-i%5+(i+2)%5]) for i in range(25)];a[0]^=z
    return struct.pack('<25Q',*a)
class MetalArithmetic(unittest.TestCase):
    def test_synthetic_320_states(self):
        s=(base/'gpu/Permutation.metal').read_text();rc=[int(lo,0)+(int(hi,0)<<32) for lo,hi in re.findall(r'uint2\((0x[0-9a-f]+|[0-9]+)u?,(0x[0-9a-f]+|[0-9]+)u?\)',s)];r=list(map(int,re.search(r'R\[25\]=\{(.*?)\}',s)[1].split(',')))
        self.assertEqual((len(rc),len(r)),(24,25))
        for b in (8,32):
            for i in range(8):
                for x in states(b,i):self.assertEqual(sim(x,rc,r),py_f(x))
        wrong=list(rc);wrong[-1]^=1;x=states(8,0)[0];self.assertNotEqual(sim(x,wrong,r),py_f(x))
if __name__=='__main__':unittest.main()
