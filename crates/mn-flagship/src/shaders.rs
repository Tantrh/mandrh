//! GLSL ES 3.00 Alpenglow Rose alpine fortress shader for `Summit Bastion`.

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
  vec3 sun = normalize(vec3(0.55, 0.80, 0.45));
  vec3 fill = normalize(vec3(-0.65, 0.40, -0.50));
  float diff = max(dot(N, sun), 0.0) * 0.78 + max(dot(N, fill), 0.0) * 0.22;
  float fres = pow(1.0 - max(dot(N, V), 0.0), 2.4);
  vec3 base = uColor.rgb * (0.28 + diff);
  vec3 rim = vec3(0.99, 0.64, 0.69) * fres * (0.42 + 0.35 * uMat.x + 0.22 * uPulse);
  vec3 em = uColor.rgb * uMat.y * (0.60 + 0.25 * sin(uTime * 4.5));
  float fog = clamp((length(vWorld - uEye) - 16.0) / 42.0, 0.0, 0.62);
  vec3 col = mix(base + rim + em, vec3(0.071, 0.078, 0.118), fog);
  fragColor = vec4(col, uColor.a);
}
"#;
