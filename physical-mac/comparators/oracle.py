"""Scalar independent Keccak oracle for deterministic, public commissioning inputs."""
import struct
MASK=(1<<64)-1
def rot(x,k):return ((x<<k)|(x>>(64-k)))&MASK
def py_f(buf, steps=24):
    a=list(struct.unpack('<25Q',buf))
    l=1
    for _ in range(steps):
        c=[a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20] for x in range(5)]
        for x in range(5):
            d=c[x-1]^rot(c[(x+1)%5],1)
            for i in range(x,25,5):a[i]^=d
        x,y,v=1,0,a[1]
        for j in range(24):
            x,y=y,(2*x+3*y)%5
            v,a[x+5*y]=a[x+5*y],rot(v,(j+1)*(j+2)//2%64)
        for i in range(0,25,5):
            r=a[i:i+5]+a[i:i+2]
            for j in range(5):a[i+j]^=(~r[j+1])&r[j+2]
        for j in range(7):
            a[0]^=(l&1)<<((1<<j)-1)
            l=((l<<1)&255)^(0x71 if l&128 else 0)
    return struct.pack('<25Q',*a)
