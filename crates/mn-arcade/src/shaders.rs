//! GLSL ES 3.00 Alpenglow Rose lighting + X-Ray wireframe shaders.

/// Vertex shader transforming object vertices and passing world-space normal/pos.
pub const VERT_SRC: &str = r#"#version 300 es
precision highp float;
layout(location=0) in vec3 aPos;
layout(location=1) in vec3 aNorm;
uniform mat4 uVP;
uniform mat4 uModel;
out vec3 vNorm;
out vec3 vWorld;
void main() {
  vec4 w = uModel * vec4(aPos, 1.0);
  vWorld = w.xyz;
  vNorm = normalize(mat3(uModel) * aNorm);
  gl_Position = uVP * w;
}
"#;

/// Fragment shader with dual-key Alpenglow Rose rim lighting and depth fog.
pub const FRAG_SRC: &str = r#"#version 300 es
precision highp float;
in vec3 vNorm;
in vec3 vWorld;
uniform vec3 uEye;
uniform float uTime;
uniform float uPulse;
uniform vec4 uColor;
uniform vec4 uMat;
out vec4 fragColor;
void main() {
  vec3 N = normalize(vNorm);
  vec3 V = normalize(uEye - vWorld);
  vec3 L1 = normalize(vec3(0.45, 0.85, 0.55));
  vec3 L2 = normalize(vec3(-0.7, 0.35, -0.5));
  float diff = max(dot(N, L1), 0.0) * 0.72 + max(dot(N, L2), 0.0) * 0.25;
  float fres = pow(1.0 - max(dot(N, V), 0.0), 2.5);
  vec3 base = uColor.rgb * (0.28 + diff);
  vec3 rim = vec3(0.99, 0.64, 0.69) * fres * (0.45 + 0.35 * uMat.x + 0.2 * uPulse);
  vec3 emissive = uColor.rgb * uMat.y * (0.55 + 0.25 * sin(uTime * 4.0));
  float fog = clamp((length(vWorld - uEye) - 8.0) / 34.0, 0.0, 0.72);
  vec3 col = mix(base + rim + emissive, vec3(0.071, 0.078, 0.118), fog);
  fragColor = vec4(col, uColor.a);
}
"#;
