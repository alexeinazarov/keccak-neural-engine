/* Generated from generate.py. Little-endian, C11 plus GCC/Clang vector extensions.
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
static const uint64_t rc[24]={
UINT64_C(0x1),UINT64_C(0x8082),UINT64_C(0x800000000000808a),UINT64_C(0x8000000080008000),UINT64_C(0x808b),UINT64_C(0x80000001),UINT64_C(0x8000000080008081),UINT64_C(0x8000000000008009),UINT64_C(0x8a),UINT64_C(0x88),UINT64_C(0x80008009),UINT64_C(0x8000000a),UINT64_C(0x8000808b),UINT64_C(0x800000000000008b),UINT64_C(0x8000000000008089),UINT64_C(0x8000000000008003),UINT64_C(0x8000000000008002),UINT64_C(0x8000000000000080),UINT64_C(0x800a),UINT64_C(0x800000008000000a),UINT64_C(0x8000000080008081),UINT64_C(0x8000000000008080),UINT64_C(0x80000001),UINT64_C(0x8000000080008008)};
static inline void round_one(uint64_t *a, uint64_t k) {
  uint64_t c0=a[0]^a[5]^a[10]^a[15]^a[20];
  uint64_t c1=a[1]^a[6]^a[11]^a[16]^a[21];
  uint64_t c2=a[2]^a[7]^a[12]^a[17]^a[22];
  uint64_t c3=a[3]^a[8]^a[13]^a[18]^a[23];
  uint64_t c4=a[4]^a[9]^a[14]^a[19]^a[24];
  uint64_t d0=c4^RL(c1,1);
  uint64_t d1=c0^RL(c2,1);
  uint64_t d2=c1^RL(c3,1);
  uint64_t d3=c2^RL(c4,1);
  uint64_t d4=c3^RL(c0,1);
  uint64_t b0=(a[0]^d0);
  uint64_t b10=RL((a[1]^d1),1);
  uint64_t b20=RL((a[2]^d2),62);
  uint64_t b5=RL((a[3]^d3),28);
  uint64_t b15=RL((a[4]^d4),27);
  uint64_t b16=RL((a[5]^d0),36);
  uint64_t b1=RL((a[6]^d1),44);
  uint64_t b11=RL((a[7]^d2),6);
  uint64_t b21=RL((a[8]^d3),55);
  uint64_t b6=RL((a[9]^d4),20);
  uint64_t b7=RL((a[10]^d0),3);
  uint64_t b17=RL((a[11]^d1),10);
  uint64_t b2=RL((a[12]^d2),43);
  uint64_t b12=RL((a[13]^d3),25);
  uint64_t b22=RL((a[14]^d4),39);
  uint64_t b23=RL((a[15]^d0),41);
  uint64_t b8=RL((a[16]^d1),45);
  uint64_t b18=RL((a[17]^d2),15);
  uint64_t b3=RL((a[18]^d3),21);
  uint64_t b13=RL((a[19]^d4),8);
  uint64_t b14=RL((a[20]^d0),18);
  uint64_t b24=RL((a[21]^d1),2);
  uint64_t b9=RL((a[22]^d2),61);
  uint64_t b19=RL((a[23]^d3),56);
  uint64_t b4=RL((a[24]^d4),14);
  a[0]=b0^(~b1&b2);
  a[1]=b1^(~b2&b3);
  a[2]=b2^(~b3&b4);
  a[3]=b3^(~b4&b0);
  a[4]=b4^(~b0&b1);
  a[5]=b5^(~b6&b7);
  a[6]=b6^(~b7&b8);
  a[7]=b7^(~b8&b9);
  a[8]=b8^(~b9&b5);
  a[9]=b9^(~b5&b6);
  a[10]=b10^(~b11&b12);
  a[11]=b11^(~b12&b13);
  a[12]=b12^(~b13&b14);
  a[13]=b13^(~b14&b10);
  a[14]=b14^(~b10&b11);
  a[15]=b15^(~b16&b17);
  a[16]=b16^(~b17&b18);
  a[17]=b17^(~b18&b19);
  a[18]=b18^(~b19&b15);
  a[19]=b19^(~b15&b16);
  a[20]=b20^(~b21&b22);
  a[21]=b21^(~b22&b23);
  a[22]=b22^(~b23&b24);
  a[23]=b23^(~b24&b20);
  a[24]=b24^(~b20&b21);
  a[0]^=k;
}
static inline void round_two(pair *a, pair k) {
#if defined(USE_ARM_SHA3) || defined(SIMULATE_SHA3)
  pair c0=E3(E3(a[0],a[5],a[10]),a[15],a[20]);
  pair c1=E3(E3(a[1],a[6],a[11]),a[16],a[21]);
  pair c2=E3(E3(a[2],a[7],a[12]),a[17],a[22]);
  pair c3=E3(E3(a[3],a[8],a[13]),a[18],a[23]);
  pair c4=E3(E3(a[4],a[9],a[14]),a[19],a[24]);
  pair d0=R1(c4,c1);
  pair d1=R1(c0,c2);
  pair d2=R1(c1,c3);
  pair d3=R1(c2,c4);
  pair d4=R1(c3,c0);
  pair b0=a[0]^d0;
  pair b10=XR(a[1],d1,63);
  pair b20=XR(a[2],d2,2);
  pair b5=XR(a[3],d3,36);
  pair b15=XR(a[4],d4,37);
  pair b16=XR(a[5],d0,28);
  pair b1=XR(a[6],d1,20);
  pair b11=XR(a[7],d2,58);
  pair b21=XR(a[8],d3,9);
  pair b6=XR(a[9],d4,44);
  pair b7=XR(a[10],d0,61);
  pair b17=XR(a[11],d1,54);
  pair b2=XR(a[12],d2,21);
  pair b12=XR(a[13],d3,39);
  pair b22=XR(a[14],d4,25);
  pair b23=XR(a[15],d0,23);
  pair b8=XR(a[16],d1,19);
  pair b18=XR(a[17],d2,49);
  pair b3=XR(a[18],d3,43);
  pair b13=XR(a[19],d4,56);
  pair b14=XR(a[20],d0,46);
  pair b24=XR(a[21],d1,62);
  pair b9=XR(a[22],d2,3);
  pair b19=XR(a[23],d3,8);
  pair b4=XR(a[24],d4,50);
  a[0]=BC(b0,b2,b1);
  a[1]=BC(b1,b3,b2);
  a[2]=BC(b2,b4,b3);
  a[3]=BC(b3,b0,b4);
  a[4]=BC(b4,b1,b0);
  a[5]=BC(b5,b7,b6);
  a[6]=BC(b6,b8,b7);
  a[7]=BC(b7,b9,b8);
  a[8]=BC(b8,b5,b9);
  a[9]=BC(b9,b6,b5);
  a[10]=BC(b10,b12,b11);
  a[11]=BC(b11,b13,b12);
  a[12]=BC(b12,b14,b13);
  a[13]=BC(b13,b10,b14);
  a[14]=BC(b14,b11,b10);
  a[15]=BC(b15,b17,b16);
  a[16]=BC(b16,b18,b17);
  a[17]=BC(b17,b19,b18);
  a[18]=BC(b18,b15,b19);
  a[19]=BC(b19,b16,b15);
  a[20]=BC(b20,b22,b21);
  a[21]=BC(b21,b23,b22);
  a[22]=BC(b22,b24,b23);
  a[23]=BC(b23,b20,b24);
  a[24]=BC(b24,b21,b20);
#else
  pair c0=a[0]^a[5]^a[10]^a[15]^a[20];
  pair c1=a[1]^a[6]^a[11]^a[16]^a[21];
  pair c2=a[2]^a[7]^a[12]^a[17]^a[22];
  pair c3=a[3]^a[8]^a[13]^a[18]^a[23];
  pair c4=a[4]^a[9]^a[14]^a[19]^a[24];
  pair d0=c4^RL(c1,1);
  pair d1=c0^RL(c2,1);
  pair d2=c1^RL(c3,1);
  pair d3=c2^RL(c4,1);
  pair d4=c3^RL(c0,1);
  pair b0=(a[0]^d0);
  pair b10=RL((a[1]^d1),1);
  pair b20=RL((a[2]^d2),62);
  pair b5=RL((a[3]^d3),28);
  pair b15=RL((a[4]^d4),27);
  pair b16=RL((a[5]^d0),36);
  pair b1=RL((a[6]^d1),44);
  pair b11=RL((a[7]^d2),6);
  pair b21=RL((a[8]^d3),55);
  pair b6=RL((a[9]^d4),20);
  pair b7=RL((a[10]^d0),3);
  pair b17=RL((a[11]^d1),10);
  pair b2=RL((a[12]^d2),43);
  pair b12=RL((a[13]^d3),25);
  pair b22=RL((a[14]^d4),39);
  pair b23=RL((a[15]^d0),41);
  pair b8=RL((a[16]^d1),45);
  pair b18=RL((a[17]^d2),15);
  pair b3=RL((a[18]^d3),21);
  pair b13=RL((a[19]^d4),8);
  pair b14=RL((a[20]^d0),18);
  pair b24=RL((a[21]^d1),2);
  pair b9=RL((a[22]^d2),61);
  pair b19=RL((a[23]^d3),56);
  pair b4=RL((a[24]^d4),14);
  a[0]=b0^(~b1&b2);
  a[1]=b1^(~b2&b3);
  a[2]=b2^(~b3&b4);
  a[3]=b3^(~b4&b0);
  a[4]=b4^(~b0&b1);
  a[5]=b5^(~b6&b7);
  a[6]=b6^(~b7&b8);
  a[7]=b7^(~b8&b9);
  a[8]=b8^(~b9&b5);
  a[9]=b9^(~b5&b6);
  a[10]=b10^(~b11&b12);
  a[11]=b11^(~b12&b13);
  a[12]=b12^(~b13&b14);
  a[13]=b13^(~b14&b10);
  a[14]=b14^(~b10&b11);
  a[15]=b15^(~b16&b17);
  a[16]=b16^(~b17&b18);
  a[17]=b17^(~b18&b19);
  a[18]=b18^(~b19&b15);
  a[19]=b19^(~b15&b16);
  a[20]=b20^(~b21&b22);
  a[21]=b21^(~b22&b23);
  a[22]=b22^(~b23&b24);
  a[23]=b23^(~b24&b20);
  a[24]=b24^(~b20&b21);
#endif
  a[0]^=k;
}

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
}
