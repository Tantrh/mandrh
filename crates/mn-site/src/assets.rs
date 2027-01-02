//! Shared limits and route mapping for generated site assets.

use crate::error::SiteError;
use std::path::Path;

/// Maximum permitted size for each emitted OpenGraph PNG card (`64 KiB`).
pub const OG_CARD_HARD_CAP: usize = 65_536;

/// Canonical route OG card slugs emitted under `assets/og/<slug>.png`.
pub const ROUTE_OG_SLUGS: &[&str] = &["home", "docs", "specs", "adr", "gates", "brand"];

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

/// Maximum permitted size for each emitted favicon asset (`32 KiB`).
pub const FAVICON_HARD_CAP: usize = 32_768;

pub const PNG_SIGNATURE: [u8; 8] = *b"\x89PNG\r\n\x1a\n";

/// Data used to render one catalog entry and validate its script route.
pub struct FlagshipMeta {
    pub id: u32,
    pub slug: &'static str,
    pub title: &'static str,
    pub genre: &'static str,
    pub eyebrow: &'static str,
    pub card_desc: &'static str,
    pub lead: &'static str,
    pub controls_hint: &'static str,
    pub hud_labels: [&'static str; 7],
    pub hud_defaults: [&'static str; 7],
    pub buttons: [(&'static str, u8); 7],
    pub drill_idx: usize,
}

/// Host operations that require compression or a live game or studio crate.
/// The renderer owns file validation, output budgets and script policy.
pub trait SiteAssets {
    fn games() -> &'static [FlagshipMeta];
    fn studio_preview() -> (String, String);
    fn studio_boot() -> &'static str;
    fn arcade_boot() -> String;
    fn flagship_boot() -> String;
    fn gzip(bytes: &[u8]) -> Result<Vec<u8>, SiteError>;
    fn write_images(repo: &Path, out: &Path, version: &str) -> Result<(), SiteError>;
    fn stage_fonts(source: &Path, assets: &Path) -> Result<String, SiteError>;
    fn verify_fonts(out: &Path, css: &str) -> Result<(), SiteError>;
}
