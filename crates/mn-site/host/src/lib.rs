//! Host adapters for the mn-site command.

pub mod cli;
pub mod http;
pub mod og;
pub mod og_card;
pub mod pages_deploy;
pub mod wallpaper;
pub mod webfont;

use error::SiteError;
use mn_site::assets::{FlagshipMeta, SiteAssets};
pub use mn_site::{BuildOptions, SiteTarget, error, fsio, sha256_digest, terminal};
use std::path::Path;

pub struct Host;

impl SiteAssets for Host {
    fn games() -> &'static [FlagshipMeta] {
        static CATALOG: std::sync::OnceLock<Vec<FlagshipMeta>> = std::sync::OnceLock::new();
        CATALOG.get_or_init(|| {
            mn_flagship::FLAGSHIP_GAMES
                .iter()
                .map(|game| FlagshipMeta {
                    id: game.id,
                    slug: game.slug,
                    title: game.title,
                    genre: game.genre,
                    eyebrow: game.eyebrow,
                    card_desc: game.card_desc,
                    lead: game.lead,
                    controls_hint: game.controls_hint,
                    hud_labels: game.hud_labels,
                    hud_defaults: game.hud_defaults,
                    buttons: game.buttons,
                    drill_idx: game.drill_idx,
                })
                .collect()
        })
    }
    fn studio_preview() -> (String, String) {
        let (_, output, status) = mn_island::CompartmentStudio::new().eval_str("", 5);
        (output, status)
    }
    fn studio_boot() -> &'static str {
        mn_island::boot::STUDIO_BOOT_JS
    }
    fn arcade_boot() -> String {
        mn_arcade::boot::render_boot_js()
    }
    fn flagship_boot() -> String {
        mn_flagship::boot::render_boot_js()
    }
    fn write_images(repo: &Path, out: &Path, version: &str) -> Result<(), SiteError> {
        og::write_route_og_cards(out, version)?;
        og::write_favicons_from_repo(repo, out)
    }
    fn stage_fonts(source: &Path, assets: &Path) -> Result<String, SiteError> {
        webfont::stage_webfonts(source, assets).map(|(_, css)| css)
    }
    fn verify_fonts(out: &Path, css: &str) -> Result<(), SiteError> {
        webfont::verify_webfonts_and_css_urls(out, css)
    }
    fn gzip(bytes: &[u8]) -> Result<Vec<u8>, SiteError> {
        let mut out = Vec::new();
        {
            use std::io::Write as _;
            let mut enc = flate2::GzBuilder::new()
                .mtime(0)
                .operating_system(0)
                .write(&mut out, flate2::Compression::best());
            enc.write_all(bytes)?;
            enc.finish()?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
