#version 450

// The captured fullscreen draw supplies top-left, top-right, and bottom-left.
// Its pixel shader only consumes the rasterizer's fragment coordinates.
layout(triangles) in;
layout(triangle_strip, max_vertices = 4) out;

void main() {
    for (int i = 0; i < 3; ++i) {
        gl_Position = gl_in[i].gl_Position;
        EmitVertex();
    }
    gl_Position = gl_in[1].gl_Position + gl_in[2].gl_Position - gl_in[0].gl_Position;
    EmitVertex();
    EndPrimitive();
}
