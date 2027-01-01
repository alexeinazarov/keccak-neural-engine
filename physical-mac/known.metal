#include <metal_stdlib>
using namespace metal;
kernel void known(device uint *out [[buffer(0)]],constant uint &r [[buffer(1)]],uint i [[thread_position_in_grid]]) {
   out[i] = i*13u+r;
}
