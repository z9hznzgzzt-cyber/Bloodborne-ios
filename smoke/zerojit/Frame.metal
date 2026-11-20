#include <metal_stdlib>
using namespace metal;

struct RasterVertex {
    float4 position [[position]];
};

struct FrameOutput {
    float4 color [[color(0)]];
    float2 motion [[color(1)]];
};

vertex RasterVertex smoke_vertex(uint vertexIndex [[vertex_id]]) {
    constexpr float2 corners[] = {{-1.0, -1.0}, {3.0, -1.0}, {-1.0, 3.0}};
    return {float4(corners[vertexIndex], 0.0, 1.0)};
}

fragment FrameOutput smoke_fragment(RasterVertex in [[stage_in]],
                                    constant float4 &frame [[buffer(0)]]) {
    float2 sample = in.position.xy - frame.xy;
    float bars = step(0.5, fract((sample.x + sample.y) / 20.0));
    float3 dark = float3(0.02, 0.12, 0.19);
    float3 light = float3(0.13, frame.z, 0.92);
    return {float4(mix(dark, light, bars), 1.0), float2(0.0)};
}
