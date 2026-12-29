#include <metal_stdlib>
using namespace metal;
vertex float4 palette_vertex(uint i [[vertex_id]]) { float2 p[3] = {float2(-1,-1),float2(3,-1),float2(-1,3)}; return float4(p[i],0,1); }
fragment float4 palette_fragment(float4 p [[position]], constant float2 &size [[buffer(0)]], constant uint &frameNumber [[buffer(1)]]) { bool left = p.x < size.x/2; bool top = p.y < size.y/2; if(frameNumber == 2) top = !top; if(top) return left ? float4(1,0,0,1) : float4(0,1,0,1); return left ? float4(0,0,1,1) : float4(1,1,0,1); }
