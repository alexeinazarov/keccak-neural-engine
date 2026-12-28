"""Generate constant rotates and fully expanded lanes for two native backends."""
from pathlib import Path
consts = [
0x01,0x8082,0x800000000000808a,0x8000000080008000,0x808b,0x80000001,
0x8000000080008081,0x8000000000008009,0x8a,0x88,0x80008009,0x8000000a,
0x8000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,
0x8000000000008002,0x8000000000000080,0x800a,0x800000008000000a,
0x8000000080008081,0x8000000000008080,0x80000001,0x8000000080008008]
rho=[0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14]
def source():
    yield '''/* Generated from generate.py. Little-endian, C11 plus GCC/Clang vector extensions.
 * Compiled separately with no LTO. No protocol framing or digest inside the kernel. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error Requires a little endian host
#endif
#if defined(USE_ARM_SHA3)
#if !defined(__aarch64__) || !defined(__ARM_FEATURE_SHA3) || defined(SIMULATE_SHA3)
#error The dedicated ARM build requires AArch64 FEAT_SHA3
#endif
#include <arm_neon.h>
typedef uint64x2_t pair;
#define E3(a,b,c) veor3q_u64((a),(b),(c))
#define R1(a,b) vrax1q_u64((a),(b))
#define XR(a,b,r) vxarq_u64((a),(b),(r))
#define BC(a,b,c) vbcaxq_u64((a),(b),(c))
#else
typedef uint64_t pair __attribute__((vector_size(16)));
#ifdef SIMULATE_SHA3
/* Test only the operand schedule on a portable vector backend. */
#define E3(a,b,c) ((a)^(b)^(c))
#define R1(a,b) ((a)^RL((b),1))
#define XR(a,b,r) RL(((a)^(b)),(64-(r)))
#define BC(a,b,c) ((a)^((b)&~(c)))
#endif
#endif
#define RL(v,k) (((v) << (k)) | ((v) >> (64-(k))))
static const uint64_t rc[24]={'''
    yield ','.join('UINT64_C(0x%x)'%x for x in consts)+'};'
    for typ,tag in [('uint64_t','one'),('pair','two')]:
        yield f'static inline void round_{tag}({typ} *a, {typ} k) {{'
        if tag=='two':
            yield '#if defined(USE_ARM_SHA3) || defined(SIMULATE_SHA3)'
            for i in range(5):yield f'  pair c{i}=E3(E3(a[{i}],a[{i+5}],a[{i+10}]),a[{i+15}],a[{i+20}]);'
            for i in range(5):yield f'  pair d{i}=R1(c{(i-1)%5},c{(i+1)%5});'
            for i,r in enumerate(rho):
                x=i%5;y=i//5;dest=y+5*((2*x+3*y)%5)
                yield f'  pair b{dest}='+(f'XR(a[{i}],d{x},{64-r});' if r else 'a[0]^d0;')
            for i in range(25):
                off=5*(i//5);yield f'  a[{i}]=BC(b{i},b{off+(i+2)%5},b{off+(i+1)%5});'
            yield '#else'
        for i in range(5):yield '  '+typ+f' c{i}='+'^'.join(f'a[{x}]' for x in range(i,25,5))+';'
        for i in range(5):yield f'  {typ} d{i}=c{(i-1)%5}^RL(c{(i+1)%5},1);'
        for i,r in enumerate(rho):
            x=i%5;y=i//5;dest=y+5*((2*x+3*y)%5);expr=f'(a[{i}]^d{x})'
            yield f'  {typ} b{dest}='+ (f'RL({expr},{r})' if r else expr)+';'
        for i in range(25):
            off=5*(i//5);yield f'  a[{i}]=b{i}^(~b{off+(i+1)%5}&b{off+(i+2)%5});'
        if tag=='two':yield '#endif'
        yield '  a[0]^=k;\n}'
    yield '''
void permute_batch(const uint8_t *restrict src,uint8_t *restrict dst,size_t b,int paired) {
    size_t i=0;
    for (;paired && i+1<b;i+=2) {
        uint64_t lo[25],hi[25]; pair a[25];
        memcpy(lo,src+i*200,200);memcpy(hi,src+(i+1)*200,200);
        for(int j=0;j<25;j++)a[j]=(pair){lo[j],hi[j]};
        for(int r=0;r<24;r++)round_two(a,(pair){rc[r],rc[r]});
        for(int j=0;j<25;j++){lo[j]=a[j][0];hi[j]=a[j][1];}
        memcpy(dst+i*200,lo,200);memcpy(dst+(i+1)*200,hi,200);
    }
    for(;i<b;i++){
        uint64_t a[25];memcpy(a,src+i*200,200);
        for(int r=0;r<24;r++)round_one(a,rc[r]);
        memcpy(dst+i*200,a,200);
    }
}'''
if __name__=='__main__':Path(__file__).with_name('kernel.c').write_text('\n'.join(source())+'\n')
