#include <metal_stdlib>
using namespace metal;
// Each uint2 stores (low32,high32) in one raw little-endian lane.
// One logical thread per 200-byte state. No host operations inside a round.
constant uint2 RC[24]={
 uint2(1,0),uint2(0x8082,0),uint2(0x808a,0x80000000u),uint2(0x80008000u,0x80000000u),
 uint2(0x808b,0),uint2(0x80000001u,0),uint2(0x80008081u,0x80000000u),uint2(0x8009,0x80000000u),
 uint2(0x8a,0),uint2(0x88,0),uint2(0x80008009u,0),uint2(0x8000000au,0),
 uint2(0x8000808bu,0),uint2(0x8b,0x80000000u),uint2(0x8089,0x80000000u),uint2(0x8003,0x80000000u),
 uint2(0x8002,0x80000000u),uint2(0x80,0x80000000u),uint2(0x800a,0),uint2(0x8000000au,0x80000000u),
 uint2(0x80008081u,0x80000000u),uint2(0x8080,0x80000000u),uint2(0x80000001u,0),uint2(0x80008008u,0x80000000u)};
constant uint R[25]={0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14};
inline uint2 rol64(uint2 a,uint k){
    if(k>=32u){a=a.yx;k-=32u;}
    if(k==0u)return a;
    return (a<<k)|(a.yx>>(32u-k));
}
kernel void perm24(device const uint2 *src [[buffer(0)]],device uint2 *dst [[buffer(1)]],uint id [[thread_position_in_grid]]){
    uint2 a[25],b[25],c[5];
    for(uint i=0;i<25;i++)a[i]=src[id*25+i];
    for(uint r=0;r<24;r++){
        for(uint i=0;i<5;i++)c[i]=a[i]^a[i+5]^a[i+10]^a[i+15]^a[i+20];
        for(uint i=0;i<25;i++){
            uint x=i%5,y=i/5;
            b[y+5*((2*x+3*y)%5)]=rol64(a[i]^c[(x+4)%5]^rol64(c[(x+1)%5],1),R[i]);
        }
        for(uint i=0;i<25;i++){
            uint j=i-i%5;
            a[i]=b[i]^((~b[j+(i+1)%5])&b[j+(i+2)%5]);
        }
        a[0]^=RC[r];
    }
    for(uint i=0;i<25;i++)dst[id*25+i]=a[i];
}
