//! Deterministic pure-Rust `1200x630` OpenGraph PNG cards for `mandrh.dev` routes.

use crate::error::SiteError;
use crate::og_card::{
    Canvas, OG_HEIGHT, OG_WIDTH, OgCardError, PNG_SIGNATURE, Rect, Rgb, sanitize_ascii_prose,
};
use std::fs;
use std::path::Path;

/// Maximum permitted size for each emitted OpenGraph PNG card (`64 KiB`).
pub const OG_CARD_HARD_CAP: usize = 65_536;

/// Canonical route OG card slugs emitted under `assets/og/<slug>.png`.
pub const ROUTE_OG_SLUGS: &[&str] = &["home", "docs", "specs", "adr", "gates", "brand"];

// Alpenglow Rose dark palette (`brand/tokens.toml`).
const BG: Rgb = [0x18, 0x10, 0x21];
const BAR: Rgb = [0x18, 0x1B, 0x28];
const PANEL: Rgb = [0x1C, 0x20, 0x30];
const BORDER: Rgb = [0x36, 0x3D, 0x56];
const INK: Rgb = [0xF8, 0xFA, 0xFC];
const MUTED: Rgb = [0x94, 0xA3, 0xB8];
const ACCENT: Rgb = [0xF4, 0x72, 0xB6];
const DAWN: Rgb = [0xFD, 0xA4, 0xAF];
const INFO: Rgb = [0x7D, 0xD3, 0xFC];

struct CardSpec {
    slug: &'static str,
    eyebrow: &'static str,
    title: &'static str,
    subtitle: &'static str,
    badges: &'static [&'static str],
    highlight: Rgb,
    route_label: &'static str,
}

const CARDS: &[CardSpec] = &[
    CardSpec {
        slug: "home",
        eyebrow: "AGENTIC OS SUBSTRATE | MANDRH",
        title: "Capability-Isolated Compartments",
        subtitle: "Zero ambient SSH, sealed speculative forks, and deterministic 12-op mn-abi-v1.",
        badges: &["Apache-2.0", "0 B WASM", "mn-abi-v1", "Pre-GA"],
        highlight: ACCENT,
        route_label: "mandrh.dev",
    },
    CardSpec {
        slug: "docs",
        eyebrow: "DESIGN HUB | MANDRH DOCS",
        title: "Architecture and Governance Docs",
        subtitle: "Master design, workflows, roadmap, business boundary, and web platform docs.",
        badges: &["Apache-2.0", "ASD-STE100", "Docs", "Pre-GA"],
        highlight: INFO,
        route_label: "mandrh.dev/docs/",
    },
    CardSpec {
        slug: "specs",
        eyebrow: "NORMATIVE CONTRACTS | MANDRH SPECS",
        title: "Frozen ABI and UKI Specifications",
        subtitle: "Two-ring mn-abi-v1, hardened zero-SSH Linux UKI, and attestation quote bindings.",
        badges: &["mn-abi-v1", "Linux UKI", "MN-ATTEST-V1"],
        highlight: ACCENT,
        route_label: "mandrh.dev/specs/",
    },
    CardSpec {
        slug: "adr",
        eyebrow: "ARCHITECTURE DECISIONS | MANDRH ADR",
        title: "Immutable Decision Records",
        subtitle: "Design trade-offs, legal posture, branching tiers, and hardware exit triggers.",
        badges: &["ADR Index", "Apache-2.0", "DCO-Only"],
        highlight: DAWN,
        route_label: "mandrh.dev/adr/",
    },
    CardSpec {
        slug: "gates",
        eyebrow: "STOP-LOSS GATES | MN-0..MN-3",
        title: "Hardware Verification Gate Ledger",
        subtitle: "Live status of primary gates and sub-gates sourced from .srx/gates.yaml.",
        badges: &["MN-0", "MN-1", "MN-2", "MN-3"],
        highlight: INFO,
        route_label: "mandrh.dev/gates/",
    },
    CardSpec {
        slug: "brand",
        eyebrow: "BRAND KIT | ALPENGLOW ROSE",
        title: "Tokens, SVG Marks, and Voice",
        subtitle: "Padmaraga 345 deg dark and light palettes, geometric masters, and guardrails.",
        badges: &["345 deg OKLCH", "Register A", "Apache-2.0"],
        highlight: ACCENT,
        route_label: "mandrh.dev/brand/",
    },
];

/// Maps a page `active_section` to its emitted OpenGraph card slug.
pub fn og_slug_for_section(section: &str) -> &'static str {
    match section {
        "docs" => "docs",
        "specs" => "specs",
        "adr" => "adr",
        "gates" => "gates",
        "brand" => "brand",
        _ => "home",
    }
}

fn map_og_err(err: OgCardError) -> SiteError {
    SiteError::InvalidManifest(err.to_string())
}

fn draw_mandrh_emblem(canvas: &mut Canvas, cx: i32, cy: i32, size: i32, accent: Rgb) {
    let half = size / 2;
    canvas.fill_rounded_rect(cx - half, cy - half, size, size, 16, BAR);
    canvas.stroke_rect(cx - half, cy - half, size, size, 2, BORDER);
    // Minimal geometric peak + horizon bar evoking Register A mark.
    let peak_top = cy - half + size / 4;
    let peak_bot = cy + half - size / 4;
    let span = peak_bot - peak_top;
    for row in 0..span {
        let half_w = (row * (size / 3)) / span.max(1);
        let y = peak_top + row;
        if row > span / 3 {
            canvas.fill_rect(cx - half_w, y, half_w * 2 + 1, 1, PANEL);
        }
        canvas.fill_rect(cx - half_w, y, 3, 1, INK);
        canvas.fill_rect(cx + half_w - 2, y, 3, 1, accent);
    }
    canvas.fill_rect(cx - size / 3, peak_bot + 6, (size * 2) / 3, 6, accent);
    canvas.fill_rect(cx - 8, peak_top - 16, 16, 4, DAWN);
}

fn render_card(spec: &CardSpec, version: &str) -> Result<Vec<u8>, SiteError> {
    let mut canvas = Canvas::new(OG_WIDTH, OG_HEIGHT, BG);

    // Subtle 48px background grid for depth without bloat.
    let grid: Rgb = [0x17, 0x1A, 0x27];
    for x in (0..OG_WIDTH as i32).step_by(48) {
        canvas.fill_rect(x, 0, 1, OG_HEIGHT as i32, grid);
    }
    for y in (0..OG_HEIGHT as i32).step_by(48) {
        canvas.fill_rect(0, y, OG_WIDTH as i32, 1, grid);
    }

    // Outer frame and top chrome bar.
    canvas.fill_rect(0, 0, OG_WIDTH as i32, 6, spec.highlight);
    canvas.fill_rect(0, 6, OG_WIDTH as i32, 64, BAR);
    canvas.fill_rect(0, 70, OG_WIDTH as i32, 2, BORDER);

    let safe_version = sanitize_ascii_prose(version);
    let top_left = format!("MANDRH | v{safe_version} | Pre-GA");
    canvas
        .draw_text_checked(56, 30, &top_left, 2, 760, INK)
        .map_err(map_og_err)?;
    canvas
        .draw_text_checked(860, 30, spec.route_label, 2, 1144, MUTED)
        .map_err(map_og_err)?;

    // Main content panel.
    canvas.fill_rounded_rect(48, 108, 1104, 412, 16, PANEL);
    canvas.stroke_rect(48, 108, 1104, 412, 2, BORDER);
    canvas.fill_rect(48, 108, 8, 412, spec.highlight);

    // Right-side Register A geometric emblem.
    draw_mandrh_emblem(&mut canvas, 988, 304, 184, spec.highlight);

    // Left-side typography.
    canvas
        .draw_text_checked(96, 152, spec.eyebrow, 2, 860, spec.highlight)
        .map_err(map_og_err)?;
    let after_title = canvas
        .draw_text_wrapped(
            Rect {
                x: 96,
                y: 196,
                w: 740,
                h: 120,
            },
            2,
            spec.title,
            4,
            INK,
        )
        .map_err(map_og_err)?;
    canvas
        .draw_text_wrapped(
            Rect {
                x: 96,
                y: after_title + 20,
                w: 740,
                h: 96,
            },
            3,
            spec.subtitle,
            2,
            MUTED,
        )
        .map_err(map_og_err)?;

    // Bottom badges inside main panel.
    let mut bx = 96;
    let by = 442;
    for &label in spec.badges {
        let w = canvas
            .draw_badge(bx, by, label, 2, BAR, INK)
            .map_err(map_og_err)?;
        canvas.stroke_rect(bx, by, w, 28, 1, BORDER);
        bx += w + 12;
    }

    // Footer strip.
    canvas.fill_rect(0, 558, OG_WIDTH as i32, 72, BAR);
    canvas.fill_rect(0, 556, OG_WIDTH as i32, 2, BORDER);
    canvas
        .draw_text_checked(
            56,
            586,
            "Sharbh Vyuha | Zero-SSH Hardened UKI | Apache-2.0",
            2,
            900,
            MUTED,
        )
        .map_err(map_og_err)?;
    canvas
        .draw_text_checked(970, 586, "mandrh.dev", 2, 1144, spec.highlight)
        .map_err(map_og_err)?;

    let png = canvas.encode_png().map_err(map_og_err)?;
    if !png.starts_with(&PNG_SIGNATURE) {
        return Err(SiteError::InvalidManifest(format!(
            "Encoded OG card '{}' missing PNG signature.",
            spec.slug
        )));
    }
    if png.is_empty() || png.len() > OG_CARD_HARD_CAP {
        return Err(SiteError::BudgetExceeded(format!(
            "OG card '{}' size {} B exceeds {OG_CARD_HARD_CAP} B cap.",
            spec.slug,
            png.len()
        )));
    }
    Ok(png)
}

/// Renders all six route OpenGraph PNG cards deterministically into `<out_dir>/assets/og/`.
pub fn write_route_og_cards(out_dir: &Path, version: &str) -> Result<(), SiteError> {
    let og_dir = out_dir.join("assets").join("og");
    fs::create_dir_all(&og_dir)?;
    for spec in CARDS {
        let bytes = render_card(spec, version)?;
        fs::write(og_dir.join(format!("{}.png", spec.slug)), bytes)?;
    }
    Ok(())
}

/// Maximum permitted size for each emitted favicon asset (`32 KiB`).
pub const FAVICON_HARD_CAP: usize = 32_768;

fn blend_px(dst: Rgb, src: Rgb, alpha: f64) -> Rgb {
    let a = alpha.clamp(0.0, 1.0);
    [
        (dst[0] as f64 * (1.0 - a) + src[0] as f64 * a).round() as u8,
        (dst[1] as f64 * (1.0 - a) + src[1] as f64 * a).round() as u8,
        (dst[2] as f64 * (1.0 - a) + src[2] as f64 * a).round() as u8,
    ]
}

fn lerp_rgb(a: Rgb, b: Rgb, t: f64) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    [
        (a[0] as f64 * (1.0 - t) + b[0] as f64 * t).round() as u8,
        (a[1] as f64 * (1.0 - t) + b[1] as f64 * t).round() as u8,
        (a[2] as f64 * (1.0 - t) + b[2] as f64 * t).round() as u8,
    ]
}

fn in_tri(px: f64, py: f64, a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> bool {
    let d1 = (px - b.0) * (a.1 - b.1) - (a.0 - b.0) * (py - b.1);
    let d2 = (px - c.0) * (b.1 - c.1) - (b.0 - c.0) * (py - c.1);
    let d3 = (px - a.0) * (c.1 - a.1) - (c.0 - a.0) * (py - a.1);
    let has_neg = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
    let has_pos = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
    !(has_neg && has_pos)
}

fn rounded_rect_sdf(x: f64, y: f64, cx: f64, cy: f64, hw: f64, hh: f64, r: f64) -> f64 {
    let qx = (x - cx).abs() - (hw - r);
    let qy = (y - cy).abs() - (hh - r);
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
}

fn sample_mandrh_mark(u: f64, v: f64) -> Rgb {
    let t = (v / 256.0).clamp(0.0, 1.0);
    let mut col = lerp_rgb([0x19, 0x1B, 0x2A], [0x0B, 0x0D, 0x14], t);
    // Subtle dawn glow behind the peak
    let dx = (u - 143.0) / 118.0;
    let dy = (v - 97.0) / 118.0;
    let dist = (dx * dx + dy * dy).sqrt();
    if dist < 1.0 {
        col = blend_px(col, [0xFD, 0xA4, 0xAF], (1.0 - dist).powi(2) * 0.36);
    }
    // Alpenglow Rose squircle border rim
    let d_rim = rounded_rect_sdf(u, v, 128.0, 128.0, 118.0, 118.0, 50.0);
    if d_rim.abs() <= 4.5 {
        let rim = lerp_rgb([0xF9, 0xA8, 0xD4], [0xAE, 0x19, 0x5B], t);
        col = blend_px(col, rim, 0.85 * (1.0 - d_rim.abs() / 4.5));
    }
    // Upright silver crescent moon centered above peak
    let outer_c = (u - 128.0).powi(2) + (v - 62.0).powi(2);
    let inner_c = (u - 128.0).powi(2) + (v - 54.0).powi(2);
    if outer_c <= 22.0 * 22.0 && inner_c >= 19.5 * 19.5 && v >= 58.0 {
        col = [0xF8, 0xFA, 0xFC];
    }
    // Mount Mandara twin-shoulder base peak
    if in_tri(u, v, (128.0, 96.0), (40.0, 194.0), (216.0, 194.0)) {
        col = lerp_rgb(
            [0x31, 0x35, 0x4F],
            [0x15, 0x17, 0x24],
            ((v - 96.0) / 98.0).clamp(0.0, 1.0),
        );
    }
    // Snow-crystal left sunlit facet
    if in_tri(u, v, (128.0, 96.0), (92.0, 146.0), (128.0, 126.0)) {
        col = [0xF8, 0xFA, 0xFC];
    }
    // Alpenglow Rose right sunlit facet
    if in_tri(u, v, (128.0, 96.0), (128.0, 126.0), (164.0, 146.0)) {
        let rt = ((v - 96.0) / 50.0).clamp(0.0, 1.0);
        col = lerp_rgb([0xFD, 0xA4, 0xAF], [0xF4, 0x72, 0xB6], rt);
    }
    // Bedrock plinth bar
    if rounded_rect_sdf(u, v, 128.0, 195.0, 76.0, 6.0, 5.0) <= 0.0 {
        col = [0xF4, 0x72, 0xB6];
    }
    col
}

fn render_favicon_rgb8_png(size: u32) -> Result<Vec<u8>, SiteError> {
    let mut rgb = vec![0u8; (size as usize) * (size as usize) * 3];
    let scale = 256.0 / (size as f64);
    for y in 0..size {
        for x in 0..size {
            let mut r = 0u32;
            let mut g = 0u32;
            let mut b = 0u32;
            for sy in 0..2 {
                for sx in 0..2 {
                    let u = (x as f64 + (sx as f64 + 0.5) * 0.5) * scale;
                    let v = (y as f64 + (sy as f64 + 0.5) * 0.5) * scale;
                    let px = sample_mandrh_mark(u, v);
                    r += px[0] as u32;
                    g += px[1] as u32;
                    b += px[2] as u32;
                }
            }
            let idx = ((y * size + x) * 3) as usize;
            rgb[idx] = (r / 4) as u8;
            rgb[idx + 1] = (g / 4) as u8;
            rgb[idx + 2] = (b / 4) as u8;
        }
    }
    crate::og_card::encode_rgb8_png(size, size, &rgb).map_err(map_og_err)
}

fn wrap_png_as_ico(png_32: &[u8]) -> Result<Vec<u8>, SiteError> {
    let png_len = u32::try_from(png_32.len())
        .map_err(|_| SiteError::InvalidManifest("favicon PNG exceeds u32::MAX.".to_owned()))?;
    let mut ico = Vec::with_capacity(22 + png_32.len());
    ico.extend_from_slice(&[
        0x00, 0x00, // reserved
        0x01, 0x00, // type = 1 (ICO)
        0x01, 0x00, // count = 1 image
        32, 32, // width, height
        0x00, 0x00, // palette, reserved
        0x01, 0x00, // color planes
        0x20, 0x00, // bits per pixel
    ]);
    ico.extend_from_slice(&png_len.to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes());
    ico.extend_from_slice(png_32);
    Ok(ico)
}

/// Renders deterministic `favicon.ico`, `assets/favicon-32x32.png`, and `assets/apple-touch-icon.png`.
pub fn write_favicons(out_dir: &Path) -> Result<(), SiteError> {
    let assets_dir = out_dir.join("assets");
    fs::create_dir_all(&assets_dir)?;
    let png_32 = render_favicon_rgb8_png(32)?;
    let png_180 = render_favicon_rgb8_png(180)?;
    let ico = wrap_png_as_ico(&png_32)?;
    if ico.len() > FAVICON_HARD_CAP
        || png_32.len() > FAVICON_HARD_CAP
        || png_180.len() > FAVICON_HARD_CAP
    {
        return Err(SiteError::BudgetExceeded(
            "Generated favicon asset exceeds 32 KiB cap.".to_owned(),
        ));
    }
    fs::write(out_dir.join("favicon.ico"), ico)?;
    fs::write(assets_dir.join("favicon-32x32.png"), png_32)?;
    fs::write(assets_dir.join("apple-touch-icon.png"), png_180)?;
    Ok(())
}

/// Copies 3D Foundry favicons from `repo_root/brand/assets/` when valid and capped; else falls back to procedural favicons.
pub fn write_favicons_from_repo(repo_root: &Path, out_dir: &Path) -> Result<(), SiteError> {
    let brand_dir = repo_root.join("brand/assets");
    let ico_src = brand_dir.join("favicon.ico");
    let png32_src = brand_dir.join("favicon-32x32.png");
    let touch_src = brand_dir.join("apple-touch-icon.png");
    let png_magic: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
    let ico_magic: [u8; 6] = [0x00, 0x00, 0x01, 0x00, 0x01, 0x00];
    if ico_src.is_file() && png32_src.is_file() && touch_src.is_file() {
        let ico = fs::read(&ico_src)?;
        let png32 = fs::read(&png32_src)?;
        let touch = fs::read(&touch_src)?;
        let sizes_ok = !ico.is_empty()
            && ico.len() <= FAVICON_HARD_CAP
            && !png32.is_empty()
            && png32.len() <= FAVICON_HARD_CAP
            && !touch.is_empty()
            && touch.len() <= FAVICON_HARD_CAP;
        let magic_ok = ico.len() >= 30
            && ico[..6] == ico_magic
            && ico[22..30] == png_magic
            && png32.starts_with(&png_magic)
            && touch.starts_with(&png_magic);
        if sizes_ok && magic_ok {
            let assets_dir = out_dir.join("assets");
            fs::create_dir_all(&assets_dir)?;
            fs::write(out_dir.join("favicon.ico"), ico)?;
            fs::write(assets_dir.join("favicon-32x32.png"), png32)?;
            fs::write(assets_dir.join("apple-touch-icon.png"), touch)?;
            return Ok(());
        }
    }
    write_favicons(out_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("mn-og-test-{tag}-{ns}"))
    }

    #[test]
    fn route_og_cards_are_deterministic_1200x630_pngs_under_64k() -> Result<(), SiteError> {
        let out_a = tmp_dir("a");
        let out_b = tmp_dir("b");
        write_route_og_cards(&out_a, "0.0.1")?;
        write_route_og_cards(&out_b, "0.0.1")?;
        assert_eq!(CARDS.len(), ROUTE_OG_SLUGS.len());
        for &slug in ROUTE_OG_SLUGS {
            let rel = format!("assets/og/{slug}.png");
            let a = fs::read(out_a.join(&rel))?;
            let b = fs::read(out_b.join(&rel))?;
            assert_eq!(a, b, "OG card {rel} must be deterministic");
            assert!(a.starts_with(&PNG_SIGNATURE), "{rel} missing PNG signature");
            assert!(
                !a.is_empty() && a.len() <= OG_CARD_HARD_CAP,
                "{rel} size {} B out of bounds",
                a.len()
            );
            assert!(a.len() >= 24, "{rel} truncated before IHDR");
            let w = u32::from_be_bytes([a[16], a[17], a[18], a[19]]);
            let h = u32::from_be_bytes([a[20], a[21], a[22], a[23]]);
            assert_eq!((w, h), (OG_WIDTH, OG_HEIGHT), "{rel} dimensions mismatch");
        }
        assert_eq!(og_slug_for_section("docs"), "docs");
        assert_eq!(og_slug_for_section("showcase"), "home");
        assert_eq!(og_slug_for_section("unknown"), "home");
        let _ = fs::remove_dir_all(&out_a);
        let _ = fs::remove_dir_all(&out_b);
        Ok(())
    }

    #[test]
    fn favicons_are_deterministic_valid_ico_and_png() -> Result<(), SiteError> {
        let out_a = tmp_dir("fav-a");
        let out_b = tmp_dir("fav-b");
        write_favicons(&out_a)?;
        write_favicons(&out_b)?;
        for rel in [
            "favicon.ico",
            "assets/favicon-32x32.png",
            "assets/apple-touch-icon.png",
        ] {
            let a = fs::read(out_a.join(rel))?;
            let b = fs::read(out_b.join(rel))?;
            assert_eq!(a, b, "{rel} must be deterministic");
            assert!(!a.is_empty() && a.len() <= FAVICON_HARD_CAP);
            if rel.ends_with(".ico") {
                assert_eq!(&a[..8], &[0, 0, 1, 0, 1, 0, 32, 32]);
                assert!(a.len() > 22 && a[22..].starts_with(&PNG_SIGNATURE));
            } else {
                assert!(a.starts_with(&PNG_SIGNATURE));
            }
        }
        let _ = fs::remove_dir_all(&out_a);
        let _ = fs::remove_dir_all(&out_b);
        Ok(())
    }
}
