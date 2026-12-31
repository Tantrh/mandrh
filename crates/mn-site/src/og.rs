//! Deterministic pure-Rust `1200x630` OpenGraph PNG cards for `mandrh.dev` routes.

use crate::error::SiteError;
use crate::og_card::{
    Canvas, OG_HEIGHT, OG_WIDTH, OgCardError, PNG_SIGNATURE, Rect, Rgb, sanitize_ascii_prose,
};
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
            "Tantrh | Zero-SSH Hardened UKI | Apache-2.0",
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
    crate::fsio::ensure_safe_dir_nofollow(&og_dir)?;
    for spec in CARDS {
        let bytes = render_card(spec, version)?;
        crate::fsio::write_regular_atomic_nofollow(
            &og_dir.join(format!("{}.png", spec.slug)),
            &bytes,
        )?;
    }
    Ok(())
}

/// Maximum permitted size for each emitted favicon asset (`32 KiB`).
pub const FAVICON_HARD_CAP: usize = 32_768;

/// Copies 3D Foundry favicons from `repo_root/brand/assets/`, failing closed when missing, oversized, or invalid.
pub fn write_favicons_from_repo(repo_root: &Path, out_dir: &Path) -> Result<(), SiteError> {
    let brand_dir = repo_root.join("brand/assets");
    let ico_src = brand_dir.join("favicon.ico");
    let png32_src = brand_dir.join("favicon-32x32.png");
    let touch_src = brand_dir.join("apple-touch-icon.png");
    let png_magic: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
    let ico_magic: [u8; 6] = [0x00, 0x00, 0x01, 0x00, 0x01, 0x00];
    let read_fav = |p: &Path| -> Result<Vec<u8>, SiteError> {
        let bytes = crate::fsio::read_regular_file_capped(p, FAVICON_HARD_CAP as u64, "Favicon")?;
        if bytes.is_empty() {
            return Err(SiteError::BudgetExceeded(format!(
                "Favicon source is empty: {}",
                crate::terminal::sanitize_terminal_text(&p.display().to_string())
            )));
        }
        Ok(bytes)
    };
    let ico = read_fav(&ico_src)?;
    let png32 = read_fav(&png32_src)?;
    let touch = read_fav(&touch_src)?;
    let magic_ok = ico.len() >= 30
        && ico[..6] == ico_magic
        && ico[22..30] == png_magic
        && png32.starts_with(&png_magic)
        && touch.starts_with(&png_magic);
    if !magic_ok {
        return Err(SiteError::InvalidManifest(
            "Invalid favicon asset in brand/assets/; run srx-brand sync --repo .".to_owned(),
        ));
    }
    let assets_dir = out_dir.join("assets");
    crate::fsio::ensure_safe_dir_nofollow(out_dir)?;
    crate::fsio::ensure_safe_dir_nofollow(&assets_dir)?;
    crate::fsio::write_regular_atomic_nofollow(&out_dir.join("favicon.ico"), &ico)?;
    crate::fsio::write_regular_atomic_nofollow(&assets_dir.join("favicon-32x32.png"), &png32)?;
    crate::fsio::write_regular_atomic_nofollow(&assets_dir.join("apple-touch-icon.png"), &touch)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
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
    fn favicons_from_repo_fails_closed_on_missing_or_oversize_and_copies_valid()
    -> Result<(), SiteError> {
        let base = tmp_dir("fav-repo");
        assert!(write_favicons_from_repo(&base, &base.join("out_missing")).is_err());

        let brand = base.join("brand/assets");
        fs::create_dir_all(&brand)?;
        fs::write(brand.join("favicon.ico"), vec![0u8; FAVICON_HARD_CAP + 1])?;
        assert!(write_favicons_from_repo(&base, &base.join("out_over")).is_err());

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let out_ok = base.join("out_ok");
        write_favicons_from_repo(&repo_root, &out_ok)?;
        for rel in [
            "favicon.ico",
            "assets/favicon-32x32.png",
            "assets/apple-touch-icon.png",
        ] {
            let bytes = fs::read(out_ok.join(rel))?;
            assert!(!bytes.is_empty() && bytes.len() <= FAVICON_HARD_CAP);
        }
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn og_and_favicons_reject_symlink_ancestors_and_sources() -> Result<(), SiteError> {
        use std::os::unix::fs::symlink;

        let base = tmp_dir("sym");
        let real = base.join("real");
        let link = base.join("link");
        fs::create_dir_all(&real)?;
        symlink(&real, &link)?;

        assert!(matches!(
            write_route_og_cards(&link.join("og_out"), "0.0.1"),
            Err(SiteError::SecurityViolation(_))
        ));
        assert!(!real.join("og_out").exists());

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert!(matches!(
            write_favicons_from_repo(&repo_root, &link.join("fav_out")),
            Err(SiteError::SecurityViolation(_))
        ));

        let fake_brand = base.join("fake_repo/brand/assets");
        fs::create_dir_all(&fake_brand)?;
        symlink(
            repo_root.join("brand/assets/favicon.ico"),
            fake_brand.join("favicon.ico"),
        )?;
        assert!(matches!(
            write_favicons_from_repo(&base.join("fake_repo"), &base.join("out_sym_src")),
            Err(SiteError::SecurityViolation(_))
        ));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
