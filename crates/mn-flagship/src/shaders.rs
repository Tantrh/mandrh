//! GLSL ES 3.00 PBR v2 Alpenglow Rose alpine shader for all `mn-flagship` 3D games.

pub const VERT_SRC: &str = r#"#version 300 es
precision highp float;
layout(location=0) in vec3 aPos;
layout(location=1) in vec3 aNorm;
uniform mat4 uVP;
uniform mat4 uModel;
out vec3 vNorm;
out vec3 vWorld;
out vec3 vLocal;
void main() {
  vec4 w = uModel * vec4(aPos, 1.0);
  vWorld = w.xyz;
  vLocal = aPos;
  vNorm = normalize(mat3(uModel) * aNorm);
  gl_Position = uVP * w;
}
"#;

pub const FRAG_SRC: &str = r#"#version 300 es
precision highp float;
in vec3 vNorm;
in vec3 vWorld;
in vec3 vLocal;
uniform vec3 uEye;
uniform float uTime;
uniform float uPulse;
uniform vec4 uColor;
uniform vec4 uMat;
out vec4 fragColor;

const float PI = 3.14159265;

float d_ggx(float ndh, float a) {
  float a2 = a * a;
  float d = (ndh * ndh) * (a2 - 1.0) + 1.0;
  return a2 / max(PI * d * d, 0.0001);
}

float g_schlick(float ndv, float k) {
  return ndv / max(ndv * (1.0 - k) + k, 0.0001);
}

vec3 f_schlick(float cosT, vec3 f0) {
  return f0 + (1.0 - f0) * pow(clamp(1.0 - cosT, 0.0, 1.0), 5.0);
}

vec3 aces(vec3 x) {
  return clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), 0.0, 1.0);
}

vec3 pbr_light(vec3 N, vec3 V, vec3 L, vec3 lcol, vec3 albedo, float met, float rough, float coat) {
  vec3 H = normalize(V + L);
  float ndl = max(dot(N, L), 0.0);
  float ndv = max(dot(N, V), 0.001);
  float ndh = max(dot(N, H), 0.0);
  float hdv = max(dot(H, V), 0.0);
  float a = max(rough * rough, 0.002);
  float k = (rough + 1.0) * (rough + 1.0) * 0.125;
  vec3 f0 = mix(vec3(0.04), albedo, met);
  vec3 F = f_schlick(hdv, f0);
  vec3 spec = (d_ggx(ndh, a) * g_schlick(ndv, k) * g_schlick(ndl, k) * F) / max(4.0 * ndv * ndl, 0.001);
  vec3 kd = (1.0 - F) * (1.0 - met);
  float dc = d_ggx(ndh, 0.025) * 0.25 * coat * pow(1.0 - hdv, 2.0);
  float fc = mix(0.04, 1.0, pow(clamp(1.0 - hdv, 0.0, 1.0), 5.0));
  vec3 coat_s = vec3(dc * fc);
  return (kd * albedo / PI + spec + coat_s) * lcol * ndl;
}

void main() {
  vec3 N = normalize(vNorm);
  vec3 V = normalize(uEye - vWorld);
  float met = clamp(uMat.x * 0.78, 0.04, 0.90);
  float rough = clamp(0.66 - uMat.x * 0.50, 0.10, 0.72);
  float coat = max(uMat.z, smoothstep(0.68, 0.98, uMat.x) * 0.62);

  float g1 = sin(vWorld.x * 5.2 + vLocal.y * 3.1) * cos(vWorld.z * 5.2 - vLocal.x * 2.7);
  float g2 = sin((vWorld.x + vWorld.z) * 12.0) * 0.5 + 0.5;
  float micro = mix(0.95, 1.05, 0.5 + 0.5 * g1) * mix(0.97, 1.03, g2);
  vec3 albedo = max(uColor.rgb * micro, vec3(0.01));

  vec3 sun_l = normalize(vec3(0.55, 0.80, 0.45));
  vec3 fill_l = normalize(vec3(-0.65, 0.42, -0.52));
  vec3 orb_p = vec3(sin(uTime * 0.9) * 8.0, 5.2, cos(uTime * 0.9) * 8.0);
  vec3 orb_d = orb_p - vWorld;
  float orb_dist = max(length(orb_d), 1.2);
  vec3 orb_l = orb_d / orb_dist;
  float orb_att = (18.0 / (orb_dist * orb_dist + 6.0)) * (0.45 + 0.55 * uPulse);

  vec3 lo = pbr_light(N, V, sun_l, vec3(2.35, 2.22, 2.08), albedo, met, rough, coat);
  lo += pbr_light(N, V, fill_l, vec3(0.68, 0.84, 1.18), albedo, met, rough, coat * 0.4);
  lo += pbr_light(N, V, orb_l, vec3(1.05, 0.66, 0.78) * orb_att, albedo, met, rough, coat * 0.6);

  vec3 hemi = mix(vec3(0.09, 0.08, 0.14), vec3(0.24, 0.30, 0.44), N.y * 0.5 + 0.5);
  vec3 amb = hemi * albedo * mix(1.0, 0.42, met);
  float ndv = max(dot(N, V), 0.0);
  float fres = pow(1.0 - ndv, 2.8);
  vec3 rim = vec3(0.99, 0.64, 0.69) * fres * (0.34 + 0.38 * uMat.x + 0.24 * uPulse);
  vec3 em = uColor.rgb * uMat.y * (0.72 + 0.28 * sin(uTime * 4.5));

  vec3 col = amb + lo + rim + em;
  float dist = length(vWorld - uEye);
  float fog = clamp((dist - 15.0) / 44.0, 0.0, 0.64);
  vec3 sky_fog = mix(vec3(0.055, 0.068, 0.112), vec3(0.16, 0.11, 0.18), clamp(1.0 - vWorld.y * 0.12, 0.0, 1.0));
  col = mix(col, sky_fog, fog);
  col = aces(col * 1.08);
  col = pow(col, vec3(1.0 / 2.2));
  float ign = fract(52.9829189 * fract(dot(gl_FragCoord.xy, vec2(0.06711056, 0.00583715))));
  col += (ign - 0.5) / 255.0;
  fragColor = vec4(col, uColor.a);
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbr_v2_shader_contains_ggx_clearcoat_aces_and_dither() {
        assert!(VERT_SRC.contains("vLocal"));
        assert!(FRAG_SRC.contains("d_ggx"));
        assert!(FRAG_SRC.contains("f_schlick"));
        assert!(FRAG_SRC.contains("coat_s"));
        assert!(FRAG_SRC.contains("aces("));
        assert!(FRAG_SRC.contains("52.9829189"));
    }
}
