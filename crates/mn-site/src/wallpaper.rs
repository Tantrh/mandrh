//! Deterministic pure-Rust Alpenglow Rose alpine wallpaper renderer.
//!
//! Produces clean, text-free, logo-free high-resolution PNG masters for
//! `brand/wallpapers/`. Active derived brand assets are owned by `srx-brand`.

use crate::error::SiteError;
use crate::og_card::{OgCardError, encode_rgb8_png};
use std::path::Path;

#[derive(Debug, Clone, Copy)]
enum Variant {
    AlpenglowCenter,
    ObsidianRidge,
    UltrawidePanorama,
    MobileAlpenglow,
    MobileCrescentPeak,
}

#[derive(Debug, Clone, Copy)]
struct WallpaperSpec {
    slug: &'static str,
    width: u32,
    height: u32,
    variant: Variant,
    seed: u64,
}

const SPECS: &[WallpaperSpec] = &[
    WallpaperSpec {
        slug: "desktop-mandrh-alpenglow-2560x1440",
        width: 2560,
        height: 1440,
        variant: Variant::AlpenglowCenter,
        seed: 0x004D_414E_4452_0001,
    },
    WallpaperSpec {
        slug: "desktop-mandrh-obsidian-ridge-2560x1440",
        width: 2560,
        height: 1440,
        variant: Variant::ObsidianRidge,
        seed: 0x004D_414E_4452_0002,
    },
    WallpaperSpec {
        slug: "ultrawide-mandrh-alpenglow-3440x1440",
        width: 3440,
        height: 1440,
        variant: Variant::UltrawidePanorama,
        seed: 0x004D_414E_4452_0003,
    },
    WallpaperSpec {
        slug: "mobile-mandrh-alpenglow-1290x2796",
        width: 1290,
        height: 2796,
        variant: Variant::MobileAlpenglow,
        seed: 0x004D_414E_4452_0004,
    },
    WallpaperSpec {
        slug: "mobile-mandrh-crescent-peak-1290x2796",
        width: 1290,
        height: 2796,
        variant: Variant::MobileCrescentPeak,
        seed: 0x004D_414E_4452_0005,
    },
    WallpaperSpec {
        slug: "foundry-hero",
        width: 1600,
        height: 900,
        variant: Variant::AlpenglowCenter,
        seed: 0x004D_414E_4452_0006,
    },
    WallpaperSpec {
        slug: "og-mandrh-1200x630",
        width: 1200,
        height: 630,
        variant: Variant::AlpenglowCenter,
        seed: 0x004D_414E_4452_0007,
    },
];

// Normalized linear-ish sRGB helpers anchored in `brand/tokens.toml`.
type Color = [f64; 3];

const OBSIDIAN_TOP: Color = [
    0x09 as f64 / 255.0,
    0x0B as f64 / 255.0,
    0x13 as f64 / 255.0,
];
const ALPINE_SHADOW: Color = [
    0x18 as f64 / 255.0,
    0x10 as f64 / 255.0,
    0x21 as f64 / 255.0,
];
const DUSK_PLUM: Color = [
    0x26 as f64 / 255.0,
    0x14 as f64 / 255.0,
    0x2B as f64 / 255.0,
];
const HORIZON_ROSE: Color = [
    0x4B as f64 / 255.0,
    0x1C as f64 / 255.0,
    0x3D as f64 / 255.0,
];
const ALPENGLOW: Color = [
    0xF4 as f64 / 255.0,
    0x72 as f64 / 255.0,
    0xB6 as f64 / 255.0,
];
const DAWN_GLOW: Color = [
    0xFD as f64 / 255.0,
    0xA4 as f64 / 255.0,
    0xAF as f64 / 255.0,
];
const SNOW: Color = [
    0xF8 as f64 / 255.0,
    0xFA as f64 / 255.0,
    0xFC as f64 / 255.0,
];
const FROST: Color = [
    0x7D as f64 / 255.0,
    0xD3 as f64 / 255.0,
    0xFC as f64 / 255.0,
];
const RIDGE_FAR: Color = [
    0x1C as f64 / 255.0,
    0x1B as f64 / 255.0,
    0x2E as f64 / 255.0,
];
const RIDGE_MID: Color = [
    0x14 as f64 / 255.0,
    0x14 as f64 / 255.0,
    0x24 as f64 / 255.0,
];
const PEAK_DARK: Color = [
    0x0D as f64 / 255.0,
    0x0F as f64 / 255.0,
    0x19 as f64 / 255.0,
];
const PEAK_SLATE: Color = [
    0x22 as f64 / 255.0,
    0x21 as f64 / 255.0,
    0x36 as f64 / 255.0,
];

const BAYER_4X4: [[f64; 4]; 4] = [
    [0.0 / 16.0, 8.0 / 16.0, 2.0 / 16.0, 10.0 / 16.0],
    [12.0 / 16.0, 4.0 / 16.0, 14.0 / 16.0, 6.0 / 16.0],
    [3.0 / 16.0, 11.0 / 16.0, 1.0 / 16.0, 9.0 / 16.0],
    [15.0 / 16.0, 7.0 / 16.0, 13.0 / 16.0, 5.0 / 16.0],
];

fn lerp(a: f64, b: f64, t: f64) -> f64 {
    a + (b - a) * t.clamp(0.0, 1.0)
}

fn lerp_c(a: Color, b: Color, t: f64) -> Color {
    let k = t.clamp(0.0, 1.0);
    [
        lerp(a[0], b[0], k),
        lerp(a[1], b[1], k),
        lerp(a[2], b[2], k),
    ]
}

fn add_c(a: Color, b: Color, w: f64) -> Color {
    [a[0] + b[0] * w, a[1] + b[1] * w, a[2] + b[2] * w]
}

fn smoothstep(edge0: f64, edge1: f64, x: f64) -> f64 {
    let t = ((x - edge0) / (edge1 - edge0)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn rand01(seed: u64) -> f64 {
    ((splitmix64(seed) >> 11) as f64) / ((1u64 << 53) as f64)
}

fn value_noise_1d(x: f64, seed: u64) -> f64 {
    let i = x.floor() as i64;
    let f = x - x.floor();
    let u = f * f * (3.0 - 2.0 * f);
    let a = rand01(seed ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let b = rand01(seed ^ ((i + 1) as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    lerp(a, b, u)
}

fn ridged_fbm_1d(x: f64, seed: u64, octaves: usize) -> f64 {
    let mut sum = 0.0;
    let mut amp = 0.5;
    let mut freq = 1.0;
    let mut norm = 0.0;
    for oct in 0..octaves {
        let n = value_noise_1d(x * freq, seed.wrapping_add((oct as u64) * 131));
        let ridge = 1.0 - (n * 2.0 - 1.0).abs();
        sum += ridge * ridge * amp;
        norm += amp;
        freq *= 2.13;
        amp *= 0.48;
    }
    if norm > 0.0 { sum / norm } else { 0.0 }
}

struct Star {
    x: f64,
    y: f64,
    radius: f64,
    brightness: f64,
    tint: Color,
}

fn generate_stars(width: u32, height: u32, seed: u64, count: usize, y_limit: f64) -> Vec<Star> {
    let mut stars = Vec::with_capacity(count);
    for i in 0..count {
        let base = seed.wrapping_add((i as u64).wrapping_mul(37));
        let x = rand01(base) * width as f64;
        let ry = rand01(base.wrapping_add(1));
        let y = ry * ry * (height as f64 * y_limit);
        let mag = rand01(base.wrapping_add(2));
        let radius = if mag > 0.94 {
            2.2
        } else if mag > 0.72 {
            1.45
        } else {
            0.9
        };
        let brightness = lerp(0.18, 0.92, mag * mag);
        let tint_pick = rand01(base.wrapping_add(3));
        let tint = if tint_pick > 0.80 {
            DAWN_GLOW
        } else if tint_pick > 0.58 {
            FROST
        } else {
            SNOW
        };
        stars.push(Star {
            x,
            y,
            radius,
            brightness,
            tint,
        });
    }
    stars
}

struct SceneParams {
    peak_x: f64,
    peak_y: f64,
    peak_half_w: f64,
    horizon_y: f64,
    sun_x: f64,
    sun_y: f64,
    moon_x: f64,
    moon_y: f64,
    moon_r: f64,
    frost_accent: f64,
    arete_bias: f64,
    far_base: f64,
    mid_base: f64,
    far_amp: f64,
    mid_amp: f64,
    show_horizon_bar: bool,
}

fn scene_for_variant(variant: Variant, w: f64, h: f64) -> SceneParams {
    let min_dim = w.min(h);
    match variant {
        Variant::AlpenglowCenter => SceneParams {
            peak_x: w * 0.50,
            peak_y: h * 0.36,
            peak_half_w: w * 0.34,
            horizon_y: h * 0.78,
            sun_x: w * 0.56,
            sun_y: h * 0.64,
            moon_x: w * 0.50,
            moon_y: h * 0.21,
            moon_r: min_dim * 0.044,
            frost_accent: 0.14,
            arete_bias: 0.0,
            far_base: h * 0.62,
            mid_base: h * 0.71,
            far_amp: h * 0.18,
            mid_amp: h * 0.14,
            show_horizon_bar: false,
        },
        Variant::ObsidianRidge => SceneParams {
            peak_x: w * 0.62,
            peak_y: h * 0.31,
            peak_half_w: w * 0.44,
            horizon_y: h * 0.80,
            sun_x: w * 0.74,
            sun_y: h * 0.56,
            moon_x: w * 0.24,
            moon_y: h * 0.24,
            moon_r: min_dim * 0.036,
            frost_accent: 0.52,
            arete_bias: -0.08,
            far_base: h * 0.64,
            mid_base: h * 0.73,
            far_amp: h * 0.20,
            mid_amp: h * 0.16,
            show_horizon_bar: false,
        },
        Variant::UltrawidePanorama => SceneParams {
            peak_x: w * 0.50,
            peak_y: h * 0.34,
            peak_half_w: w * 0.24,
            horizon_y: h * 0.79,
            sun_x: w * 0.54,
            sun_y: h * 0.66,
            moon_x: w * 0.50,
            moon_y: h * 0.18,
            moon_r: min_dim * 0.040,
            frost_accent: 0.18,
            arete_bias: 0.02,
            far_base: h * 0.61,
            mid_base: h * 0.71,
            far_amp: h * 0.21,
            mid_amp: h * 0.15,
            show_horizon_bar: false,
        },
        Variant::MobileAlpenglow => SceneParams {
            peak_x: w * 0.50,
            peak_y: h * 0.52,
            peak_half_w: w * 0.62,
            horizon_y: h * 0.84,
            sun_x: w * 0.58,
            sun_y: h * 0.70,
            moon_x: w * 0.50,
            moon_y: h * 0.34,
            moon_r: min_dim * 0.056,
            frost_accent: 0.16,
            arete_bias: 0.0,
            far_base: h * 0.69,
            mid_base: h * 0.77,
            far_amp: h * 0.11,
            mid_amp: h * 0.08,
            show_horizon_bar: false,
        },
        Variant::MobileCrescentPeak => SceneParams {
            peak_x: w * 0.44,
            peak_y: h * 0.49,
            peak_half_w: w * 0.72,
            horizon_y: h * 0.84,
            sun_x: w * 0.72,
            sun_y: h * 0.66,
            moon_x: w * 0.50,
            moon_y: h * 0.28,
            moon_r: min_dim * 0.062,
            frost_accent: 0.46,
            arete_bias: 0.06,
            far_base: h * 0.68,
            mid_base: h * 0.76,
            far_amp: h * 0.12,
            mid_amp: h * 0.09,
            show_horizon_bar: true,
        },
    }
}

fn eval_main_peak(x: f64, p: &SceneParams, h: f64, seed: u64) -> (f64, f64) {
    let dx = (x - p.peak_x) / p.peak_half_w;
    let adx = dx.abs();
    // Main triangular Himalayan summit + twin shoulders.
    let core = (1.0 - adx).max(0.0);
    let shoulder_l = (1.0 - ((dx + 0.48) / 0.46).abs()).max(0.0) * 0.54;
    let shoulder_r = (1.0 - ((dx - 0.50) / 0.48).abs()).max(0.0) * 0.52;
    let shape = core.powf(0.95).max(shoulder_l.max(shoulder_r));
    let crag = (ridged_fbm_1d(dx * 5.2 + 3.1, seed.wrapping_add(501), 4) - 0.42)
        * 0.085
        * shape
        * smoothstep(0.0, 0.25, adx);
    let height_t = (shape + crag).clamp(0.0, 1.0);
    let peak_y = lerp(h * 0.96, p.peak_y, height_t);

    // Base ridge anchor for the summit arete.
    let arete_x = p.peak_x + p.arete_bias * p.peak_half_w;
    (peak_y, arete_x)
}

fn render_spec(spec: &WallpaperSpec) -> Result<Vec<u8>, SiteError> {
    let w = spec.width;
    let h = spec.height;
    let wf = w as f64;
    let hf = h as f64;
    let p = scene_for_variant(spec.variant, wf, hf);
    let star_count = ((w as u64 * h as u64) / 8_500).clamp(60, 420) as usize;
    let stars = generate_stars(w, h, spec.seed, star_count, (p.horizon_y / hf).min(0.68));

    let mut rgb = vec![0u8; (w as usize) * (h as usize) * 3];

    // Precompute ridge curves per column for crisp performance.
    let mut far_y = vec![0.0f64; w as usize];
    let mut mid_y = vec![0.0f64; w as usize];
    let mut main_y = vec![0.0f64; w as usize];
    let mut main_arete = vec![0.0f64; w as usize];
    let mut fg_y = vec![0.0f64; w as usize];

    for x in 0..w {
        let xf = x as f64;
        let u = xf / wf;
        far_y[x as usize] = p.far_base
            - ridged_fbm_1d(u * 4.6 + 1.2, spec.seed.wrapping_add(11), 5) * p.far_amp
            - ((u - 0.5) * std::f64::consts::PI).cos().max(0.0) * p.far_amp * 0.25;
        mid_y[x as usize] =
            p.mid_base - ridged_fbm_1d(u * 5.8 + 4.7, spec.seed.wrapping_add(29), 5) * p.mid_amp;
        let (py, ax) = eval_main_peak(xf, &p, hf, spec.seed);
        main_y[x as usize] = py;
        main_arete[x as usize] = ax;
        fg_y[x as usize] = p.horizon_y + hf * 0.06
            - ridged_fbm_1d(u * 3.4 + 8.3, spec.seed.wrapping_add(97), 4) * hf * 0.11;
    }

    let sun_scale = wf.max(hf) * 0.62;
    let moon_outer_r = p.moon_r;
    let moon_inner_r = p.moon_r * 0.88;
    let moon_cut_y = p.moon_y - p.moon_r * 0.34;

    for y in 0..h {
        let yf = y as f64;
        let v = yf / hf;
        let sky_t = smoothstep(0.0, (p.horizon_y / hf).max(0.45), v);
        let base_sky = if sky_t < 0.62 {
            lerp_c(OBSIDIAN_TOP, ALPINE_SHADOW, sky_t / 0.62)
        } else if sky_t < 0.86 {
            lerp_c(ALPINE_SHADOW, DUSK_PLUM, (sky_t - 0.62) / 0.24)
        } else {
            lerp_c(DUSK_PLUM, HORIZON_ROSE, (sky_t - 0.86) / 0.14)
        };

        let row_off = (y as usize) * (w as usize) * 3;
        let bayer_row = &BAYER_4X4[(y as usize) & 3];

        for x in 0..w {
            let xf = x as f64;
            let xi = x as usize;

            // Atmospheric sky + sunrise Alpenglow Rose bloom.
            let dsx = (xf - p.sun_x) / sun_scale;
            let dsy = (yf - p.sun_y) / (sun_scale * 0.68);
            let sun_d2 = dsx * dsx + dsy * dsy;
            let bloom_wide = (-sun_d2 * 2.2).exp();
            let bloom_core = (-sun_d2 * 9.5).exp();
            let mut col = base_sky;
            col = add_c(col, ALPENGLOW, bloom_wide * 0.30);
            col = add_c(col, DAWN_GLOW, bloom_core * 0.28);

            // Subtle frost aurora ribbon on Obsidian Ridge / Crescent Peak variants.
            if p.frost_accent > 0.25 {
                let dfx = (xf - wf * 0.26) / (wf * 0.55);
                let dfy = (yf - hf * 0.42) / (hf * 0.30);
                let frost_glow = (-(dfx * dfx + dfy * dfy) * 2.8).exp();
                col = add_c(col, FROST, frost_glow * 0.13 * p.frost_accent);
            }

            // Upright crescent moon + soft halo.
            let mdx = xf - p.moon_x;
            let mdy = yf - p.moon_y;
            let md = (mdx * mdx + mdy * mdy).sqrt();
            if md < moon_outer_r * 5.0 {
                let halo = (-(md / (moon_outer_r * 1.9)).powi(2)).exp();
                col = add_c(col, DAWN_GLOW, halo * 0.14);
                col = add_c(col, SNOW, halo * 0.08);
            }
            if md < moon_outer_r + 1.5 {
                let outer_a = 1.0 - smoothstep(moon_outer_r - 1.2, moon_outer_r + 1.2, md);
                let cd = (mdx * mdx + (yf - moon_cut_y).powi(2)).sqrt();
                let inner_a = smoothstep(moon_inner_r - 1.2, moon_inner_r + 1.2, cd);
                let crescent = (outer_a * inner_a).clamp(0.0, 1.0);
                col = lerp_c(col, SNOW, crescent * 0.96);
            }

            // Far misty mountain range.
            let fy = far_y[xi];
            if yf >= fy {
                let depth = ((yf - fy) / (hf * 0.22)).clamp(0.0, 1.0);
                let far_col = lerp_c(
                    lerp_c(RIDGE_FAR, ALPENGLOW, bloom_wide * 0.22),
                    ALPINE_SHADOW,
                    depth,
                );
                let edge_a = smoothstep(fy - 1.0, fy + 1.2, yf);
                col = lerp_c(col, far_col, edge_a);
            }

            // Soft horizontal valley mist band between far and mid ridges.
            let mist_far = (-((yf - p.far_base) / (hf * 0.08)).powi(2)).exp();
            col = add_c(col, DAWN_GLOW, mist_far * 0.08 * (0.45 + bloom_wide));

            // Mid shadowed Himalayan ridge.
            let my = mid_y[xi];
            if yf >= my {
                let depth = ((yf - my) / (hf * 0.18)).clamp(0.0, 1.0);
                let rim = (1.0 - ((yf - my) / 4.5).clamp(0.0, 1.0)).powi(2);
                let mut mid_col = lerp_c(RIDGE_MID, PEAK_DARK, depth);
                mid_col = add_c(mid_col, ALPENGLOW, rim * 0.20 * (0.35 + bloom_wide));
                mid_col = add_c(mid_col, FROST, rim * 0.12 * p.frost_accent);
                let edge_a = smoothstep(my - 1.0, my + 1.2, yf);
                col = lerp_c(col, mid_col, edge_a);
            }

            // Central crystalline Mount Mandara peak.
            let py = main_y[xi];
            if yf >= py {
                let rel_y = ((yf - p.peak_y) / (hf * 0.68 - p.peak_y).max(1.0)).clamp(0.0, 1.0);
                let arete_wave = (value_noise_1d(rel_y * 3.6 + 1.4, spec.seed.wrapping_add(777))
                    - 0.5)
                    * p.peak_half_w
                    * 0.16
                    * smoothstep(0.0, 0.28, rel_y);
                let arete_x = main_arete[xi] + arete_wave + (yf - p.peak_y) * 0.035;
                let facet_side = xf - arete_x;
                let facet_noise = ridged_fbm_1d(
                    (xf - p.peak_x) / (p.peak_half_w * 0.34) + rel_y * 2.2,
                    spec.seed.wrapping_add(313),
                    3,
                );
                let snow_mask = smoothstep(0.66, 0.06, rel_y + (facet_noise - 0.5) * 0.26);
                let blend = smoothstep(-2.5, 2.5, facet_side);

                let shadow_face = {
                    let base = lerp_c(PEAK_SLATE, PEAK_DARK, rel_y * 0.85);
                    let frost_edge = smoothstep(p.peak_half_w * 0.22, 0.0, facet_side.abs());
                    let lit_snow = lerp_c(SNOW, FROST, 0.28 + p.frost_accent * 0.35);
                    lerp_c(
                        base,
                        lit_snow,
                        snow_mask * (0.34 + 0.44 * frost_edge) * (1.0 - rel_y * 0.45),
                    )
                };
                let lit_face = {
                    let base = lerp_c(lerp_c(DUSK_PLUM, PEAK_DARK, 0.45), PEAK_DARK, rel_y);
                    let sun_fac = smoothstep(p.peak_half_w * 0.58, 0.0, facet_side.max(0.0));
                    let rose_snow = lerp_c(ALPENGLOW, DAWN_GLOW, sun_fac * 0.65);
                    let highlight = lerp_c(rose_snow, SNOW, (1.0 - rel_y).powi(3) * 0.42);
                    lerp_c(base, highlight, snow_mask * (0.50 + 0.46 * sun_fac))
                };
                let peak_col = lerp_c(shadow_face, lit_face, blend);

                // Sharp crest rim glow fading gracefully down the flanks.
                let rim = (1.0 - ((yf - py) / 4.2).clamp(0.0, 1.0)).powi(2)
                    * smoothstep(0.95, 0.15, rel_y);
                let mut shaded = peak_col;
                if facet_side >= -2.0 {
                    shaded = add_c(shaded, DAWN_GLOW, rim * 0.46);
                } else {
                    shaded = add_c(
                        shaded,
                        lerp_c(SNOW, FROST, p.frost_accent),
                        rim * (0.26 + 0.24 * p.frost_accent),
                    );
                }

                // Mist fade at the base of the mountain.
                let base_mist = smoothstep(p.horizon_y - hf * 0.05, hf, yf);
                shaded = lerp_c(shaded, OBSIDIAN_TOP, base_mist * 0.72);
                let edge_a = smoothstep(py - 1.0, py + 1.0, yf);
                col = lerp_c(col, shaded, edge_a);
            }

            // Foreground valley dark ridge frame for depth.
            let fgy = fg_y[xi];
            if yf >= fgy {
                let d = ((yf - fgy) / (hf * 0.14)).clamp(0.0, 1.0);
                let fg_col = lerp_c(ALPINE_SHADOW, OBSIDIAN_TOP, d);
                let edge_a = smoothstep(fgy - 1.0, fgy + 1.5, yf);
                col = lerp_c(col, fg_col, edge_a * 0.92);
            }

            // Subtle plinth glow bar on the minimalist Mobile Crescent Peak variant.
            if p.show_horizon_bar {
                let bar_y = hf * 0.875;
                let bar_half_w = wf * 0.28;
                let bar_h = (hf * 0.0045).max(3.0);
                let by = (yf - bar_y).abs();
                let bx = (xf - wf * 0.5).abs();
                if bx < bar_half_w + 12.0 && by < bar_h * 4.5 {
                    let glow = (-((by / (bar_h * 2.1)).powi(2))).exp()
                        * (1.0 - smoothstep(bar_half_w - 24.0, bar_half_w + 12.0, bx));
                    col = add_c(col, ALPENGLOW, glow * 0.36);
                    if by < bar_h * 0.55 && bx < bar_half_w {
                        let a = (1.0 - smoothstep(bar_h * 0.35, bar_h * 0.55, by))
                            * (1.0 - smoothstep(bar_half_w - 4.0, bar_half_w, bx));
                        col = lerp_c(col, ALPENGLOW, a * 0.92);
                    }
                }
            }

            // Soft vignette for calm desktop/mobile framing.
            let vx = (xf / wf - 0.5) * 2.0;
            let vy = (yf / hf - 0.5) * 2.0;
            let vig = (1.0 - (vx * vx * 0.26 + vy * vy * 0.18)).clamp(0.62, 1.0);
            col = [col[0] * vig, col[1] * vig, col[2] * vig];

            // Ordered Bayer dither eliminates banding in dark gradients.
            let dither = (bayer_row[xi & 3] - 0.5) / 255.0;
            let idx = row_off + xi * 3;
            rgb[idx] = ((col[0] + dither).clamp(0.0, 1.0) * 255.0).round() as u8;
            rgb[idx + 1] = ((col[1] + dither).clamp(0.0, 1.0) * 255.0).round() as u8;
            rgb[idx + 2] = ((col[2] + dither).clamp(0.0, 1.0) * 255.0).round() as u8;
        }
    }

    // Stamp stars directly into sky pixels above the far mountain ridge.
    for star in &stars {
        let sx = star.x.round() as i32;
        let sy = star.y.round() as i32;
        let r_ceil = (star.radius * 2.2).ceil() as i32;
        if sx < 0 || sx >= w as i32 || sy < 0 || sy >= h as i32 {
            continue;
        }
        if (sy as f64) >= far_y[sx as usize] - 6.0 || (sy as f64) >= main_y[sx as usize] - 6.0 {
            continue;
        }
        let sky_fade = (1.0 - (star.y / (p.horizon_y * 0.85)).powi(2)).clamp(0.0, 1.0);
        let alpha = star.brightness * sky_fade;
        if alpha < 0.04 {
            continue;
        }
        for dy in -r_ceil..=r_ceil {
            let py = sy + dy;
            if py < 0 || py >= h as i32 {
                continue;
            }
            for dx in -r_ceil..=r_ceil {
                let px = sx + dx;
                if px < 0 || px >= w as i32 {
                    continue;
                }
                let d2 = (dx * dx + dy * dy) as f64;
                let w_f = (-d2 / (star.radius * star.radius * 0.55)).exp() * alpha;
                if w_f < 0.015 {
                    continue;
                }
                let idx = ((py as usize) * (w as usize) + (px as usize)) * 3;
                for c in 0..3 {
                    let cur = rgb[idx + c] as f64 / 255.0;
                    let next = (cur + star.tint[c] * w_f).clamp(0.0, 1.0);
                    rgb[idx + c] = (next * 255.0).round() as u8;
                }
            }
        }
    }

    encode_rgb8_png(w, h, &rgb).map_err(|e: OgCardError| SiteError::InvalidManifest(e.to_string()))
}

/// Renders all seven Alpenglow Rose wallpaper and hero PNG masters into `out_dir`.
pub fn render_all_wallpapers(out_dir: &Path) -> Result<(), SiteError> {
    crate::fsio::ensure_safe_dir_nofollow(out_dir)?;
    for spec in SPECS {
        let png = render_spec(spec)?;
        crate::fsio::write_regular_atomic_nofollow(
            &out_dir.join(format!("{}.png", spec.slug)),
            &png,
        )?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn render_all_wallpapers_rejects_symlink_out_dir() -> Result<(), SiteError> {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("mn-wp-sym-{}-{ns}", std::process::id()));
        let real = base.join("real");
        let link = base.join("link");
        fs::create_dir_all(&real)?;
        symlink(&real, &link)?;

        assert!(matches!(
            render_all_wallpapers(&link),
            Err(SiteError::SecurityViolation(_))
        ));
        assert!(fs::read_dir(&real)?.next().is_none());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
