//! Declarative engineering narratives and verified references for all 49 Mandrh games.

use crate::error::SiteError;
use crate::markdown::html_escape;
use std::collections::BTreeSet;
use std::path::Path;

const MAX_REF_BYTES: u64 = 4 * 1024 * 1024;
const GITHUB_BLOB_BASE: &str = "https://github.com/Tantrh/mandrh/blob/main/";
const PRINCIPLES_URL: &str = "https://github.com/Tantrh/mandrh/blob/main/principles/README.md";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameKind {
    Flagship,
    Arcade,
}

#[derive(Debug, Clone, Copy)]
pub struct GameNarrativeRecord {
    pub slug: &'static str,
    pub kind: GameKind,
    pub domain_title: &'static str,
    pub subsystem: &'static str,
    pub summary: &'static str,
    pub principle_id: &'static str,
    pub design_slug: &'static str,
    pub spec_slug: &'static str,
    pub adr_slug: &'static str,
    pub crate_anchor: &'static str,
    pub paper_url: &'static str,
    pub paper_label: &'static str,
    pub mechanic_map: [(&'static str, &'static str); 3],
    pub studio_cta_path: &'static str,
    pub studio_cta_label: &'static str,
    pub cli_proof_cmd: &'static str,
}

macro_rules! rec {
    (
        $slug:literal, $kind:ident, $title:literal, $sub:literal, $sum:literal,
        $pid:literal, $dslug:literal, $sslug:literal, $aslug:literal, $canchor:literal,
        $url:literal, $plbl:literal,
        [($m1:literal, $i1:literal), ($m2:literal, $i2:literal), ($m3:literal, $i3:literal)],
        $cpath:literal, $clbl:literal, $cmd:literal $(,)?
    ) => {
        GameNarrativeRecord {
            slug: $slug,
            kind: GameKind::$kind,
            domain_title: $title,
            subsystem: $sub,
            summary: $sum,
            principle_id: $pid,
            design_slug: $dslug,
            spec_slug: $sslug,
            adr_slug: $aslug,
            crate_anchor: $canchor,
            paper_url: $url,
            paper_label: $plbl,
            mechanic_map: [($m1, $i1), ($m2, $i2), ($m3, $i3)],
            studio_cta_path: $cpath,
            studio_cta_label: $clbl,
            cli_proof_cmd: $cmd,
        }
    };
}

mod early;
mod recent;

pub const EXPECTED_FLAGSHIP_COUNT: usize = 54;
pub const EXPECTED_ARCADE_COUNT: usize = 6;

pub const ARCADE_NARRATIVES: &[GameNarrativeRecord] = &[
    rec!(
        "ratchet",
        Arcade,
        "TPM PCR 11 Boot Ratchet",
        "Boot and Attestation",
        "Models unconditional PCR 11 extend-and-lock discipline on both clean and fault boot paths.",
        "MN-P05",
        "mandrh",
        "uki",
        "0003-uki-hardening-and-legal",
        "crates/mn-init/src/lib.rs",
        "https://doi.org/10.1109/proc.1975.9939",
        "Saltzer & Schroeder (1975)",
        [
            ("Deny/Lock", "Lock PCR 11 on mount fault"),
            ("Allow/Bless", "Extend clean UKI measurement"),
            ("Cap/Isolate", "Limit recovery handoff requests")
        ],
        "play/studio/",
        "Inspect boot state in Studio",
        "cargo xtask learn start 01-pcr11-ratchet"
    ),
    rec!(
        "cuckoo",
        Arcade,
        "Channel-Bound Quote Gate",
        "Attestation and Mesh",
        "Models nonce, node ID, and TLS key binding that blocks relayed attestation quotes.",
        "MN-P03",
        "architecture",
        "mesh",
        "0004-attestation-and-migration",
        "crates/mn-attest/src/lib.rs",
        "https://doi.org/10.1109/proc.1975.9939",
        "Saltzer & Schroeder (1975)",
        [
            ("Deny/Lock", "Reject relayed Cuckoo quote"),
            ("Allow/Bless", "Accept bound TLS-key quote"),
            ("Cap/Isolate", "Gate hardware trust tier probe")
        ],
        "play/studio/",
        "Test quote checks in Studio",
        "cargo xtask learn start 02-quote-binding"
    ),
    rec!(
        "budget",
        Arcade,
        "16 GiB Host Cap Arbiter",
        "Resource Budgets",
        "Models hard branch count and compositor memory ceilings on 16 GiB developer hosts.",
        "MN-P02",
        "workflows",
        "hypervisor",
        "0002-fork-world-membrane",
        "crates/mn-vmm/src/lib.rs",
        "https://doi.org/10.1145/3381052.3381315",
        "Firecracker (2020)",
        [
            ("Deny/Lock", "Reject llvmpipe or OOM request"),
            ("Allow/Bless", "Admit fork within 4-branch cap"),
            ("Cap/Isolate", "Bound pixman RAM at 256 MiB")
        ],
        "play/studio/",
        "Inspect host caps in Studio",
        "cargo xtask learn start 03-branch-budget"
    ),
    rec!(
        "iommu",
        Arcade,
        "Ring-0 Disjoint DMA Guard",
        "Hardware Isolation",
        "Models non-overlapping IOMMU DMA windows that quarantine faulting unprivileged drivers.",
        "MN-P01",
        "architecture",
        "abi",
        "0001-two-ring-abi",
        "crates/mn-k/src/lib.rs",
        "https://arxiv.org/abs/2605.18991",
        "OS Containment (2026)",
        [
            ("Deny/Lock", "Block overlapping DMA window"),
            ("Allow/Bless", "Map disjoint driver memory"),
            ("Cap/Isolate", "Quarantine restarting Ring-0 driver")
        ],
        "play/studio/",
        "Inspect Ring-0 isolation in Studio",
        "cargo xtask learn start 04-ring0-iommu"
    ),
    rec!(
        "cap",
        Arcade,
        "Monotonic Capability Gate",
        "Capability ABI",
        "Models strict rights attenuation across the 12 transport-free mn-abi-v1 operations.",
        "MN-P01",
        "architecture",
        "abi",
        "0001-two-ring-abi",
        "crates/mn-abi/src/lib.rs",
        "https://doi.org/10.1145/3649835",
        "Cedar (2024)",
        [
            ("Deny/Lock", "Reject widening CapGrant call"),
            ("Allow/Bless", "Delegate strict rights subset"),
            ("Cap/Isolate", "Bound delegated handle scope")
        ],
        "play/studio/",
        "Test capability ops in Studio",
        "cargo xtask learn start 05-kv-ifc-lattice"
    ),
    rec!(
        "fork",
        Arcade,
        "Sealed Fork Reseed Gate",
        "Speculative Forks",
        "Models AirgapLocal sealing and PRNG reseed before speculative branches emit intents.",
        "MN-P02",
        "workflows",
        "hypervisor",
        "0002-fork-world-membrane",
        "crates/mn-sim/src/lib.rs",
        "https://arxiv.org/abs/2503.18813v2",
        "CaMeL (2025)",
        [
            ("Deny/Lock", "Block live egress from branch"),
            ("Allow/Bless", "Emit reseeded IntentPatch only"),
            ("Cap/Isolate", "Hold unmerged branch isolated")
        ],
        "play/studio/",
        "Preview fork state in Studio",
        "cargo xtask learn start 15-fork-rollback-quota"
    ),
];

pub fn all_narratives() -> impl Iterator<Item = &'static GameNarrativeRecord> {
    ARCADE_NARRATIVES
        .iter()
        .chain(early::FLAGSHIP_EARLY.iter())
        .chain(recent::FLAGSHIP_RECENT.iter())
}

pub fn find_game_narrative(slug: &str) -> Option<&'static GameNarrativeRecord> {
    all_narratives().find(|r| r.slug == slug)
}

pub fn render_game_brief(rec: &GameNarrativeRecord, base: &str) -> String {
    let mut rows = String::new();
    for (mech, inv) in rec.mechanic_map {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td></tr>",
            html_escape(mech),
            html_escape(inv)
        ));
    }
    let design_href = format!("{base}docs/{}/", rec.design_slug);
    let spec_href = format!("{base}specs/{}/", rec.spec_slug);
    let adr_href = format!("{base}adr/{}/", rec.adr_slug);
    let crate_url = format!("{GITHUB_BLOB_BASE}{}", rec.crate_anchor);
    let cta_href = format!("{base}{}", rec.studio_cta_path);
    format!(
        "<aside class=\"card game-brief\" aria-label=\"Engineering Brief\">\n\
<div class=\"eyebrow\">ENGINEERING BRIEF &middot; {}</div>\n\
<p><span class=\"status-pill status-pill--info\">Interactive Concept Trainer &middot; Not a Runtime Benchmark</span></p>\n\
<h2>{}</h2>\n\
<p>{}</p>\n\
<div class=\"table-scroll\"><table><thead><tr><th>Game Mechanic</th><th>Mandrh Invariant</th></tr></thead><tbody>{rows}</tbody></table></div>\n\
<p class=\"muted\">Verified references: \
<a href=\"{PRINCIPLES_URL}\" rel=\"noopener noreferrer\">{}</a> &middot; \
<a href=\"{}\"><code>design/{}.md</code></a> &middot; \
<a href=\"{}\"><code>specs/{}.md</code></a> &middot; \
<a href=\"{}\"><code>adr/{}.md</code></a> &middot; \
<a href=\"{}\" rel=\"noopener noreferrer\">{}</a> &middot; \
<a href=\"{}\" rel=\"noopener noreferrer\"><code>{}</code></a>.</p>\n\
<div class=\"btn-row\"><a class=\"btn\" href=\"{}\">{}</a><span class=\"muted\">CLI check: <code>{}</code></span></div>\n\
</aside>\n",
        html_escape(rec.subsystem),
        html_escape(rec.domain_title),
        html_escape(rec.summary),
        html_escape(rec.principle_id),
        html_escape(&design_href),
        html_escape(rec.design_slug),
        html_escape(&spec_href),
        html_escape(rec.spec_slug),
        html_escape(&adr_href),
        html_escape(rec.adr_slug),
        html_escape(rec.paper_url),
        html_escape(rec.paper_label),
        html_escape(&crate_url),
        html_escape(rec.crate_anchor),
        html_escape(&cta_href),
        html_escape(rec.studio_cta_label),
        html_escape(rec.cli_proof_cmd),
    )
}

pub fn validate_game_narratives(repo_root: &Path) -> Result<(), SiteError> {
    let principles_bytes = crate::fsio::read_regular_file_capped(
        &repo_root.join("principles/README.md"),
        MAX_REF_BYTES,
        "principles/README.md",
    )?;
    let principles_text = String::from_utf8(principles_bytes)
        .map_err(|e| SiteError::InvalidManifest(format!("principles/README.md UTF-8: {e}")))?;

    let research_bytes = crate::fsio::read_regular_file_capped(
        &repo_root.join("research/README.md"),
        MAX_REF_BYTES,
        "research/README.md",
    )?;
    let research_lower = String::from_utf8(research_bytes)
        .map_err(|e| SiteError::InvalidManifest(format!("research/README.md UTF-8: {e}")))?
        .to_ascii_lowercase();

    let mut seen = BTreeSet::new();
    let mut flagship_count = 0usize;
    let mut arcade_count = 0usize;
    for rec in all_narratives() {
        if rec.slug.is_empty() || !seen.insert(rec.slug) {
            return Err(SiteError::InvalidManifest(format!(
                "Duplicate or empty game narrative slug '{}'.",
                rec.slug
            )));
        }
        match rec.kind {
            GameKind::Flagship => flagship_count += 1,
            GameKind::Arcade => arcade_count += 1,
        }
        if rec.domain_title.trim().is_empty()
            || rec.subsystem.trim().is_empty()
            || rec.summary.trim().is_empty()
            || rec.principle_id.trim().is_empty()
            || rec.paper_label.trim().is_empty()
            || rec.studio_cta_label.trim().is_empty()
            || rec.cli_proof_cmd.trim().is_empty()
        {
            return Err(SiteError::InvalidManifest(format!(
                "Game narrative '{}' contains an empty required field.",
                rec.slug
            )));
        }
        if rec.studio_cta_path.starts_with('/')
            || !rec.studio_cta_path.ends_with('/')
            || rec.studio_cta_path.contains("..")
        {
            return Err(SiteError::InvalidManifest(format!(
                "Game narrative '{}' has invalid studio_cta_path '{}'.",
                rec.slug, rec.studio_cta_path
            )));
        }
        if !principles_text.contains(rec.principle_id) {
            return Err(SiteError::InvalidManifest(format!(
                "Game narrative '{}' principle_id '{}' not found in principles/README.md.",
                rec.slug, rec.principle_id
            )));
        }
        for rel in [
            format!("design/{}.md", rec.design_slug),
            format!("specs/{}.md", rec.spec_slug),
            format!("adr/{}.md", rec.adr_slug),
            rec.crate_anchor.to_owned(),
        ] {
            if !repo_root.join(&rel).is_file() {
                return Err(SiteError::InvalidManifest(format!(
                    "Game narrative '{}' references missing file '{rel}'.",
                    rec.slug
                )));
            }
        }
        let url_lower = rec.paper_url.to_ascii_lowercase();
        let valid_scheme = url_lower.starts_with("https://doi.org/")
            || url_lower.starts_with("https://arxiv.org/abs/");
        if !valid_scheme || !research_lower.contains(&url_lower) {
            return Err(SiteError::InvalidManifest(format!(
                "Game narrative '{}' paper_url '{}' is invalid or absent from research/README.md.",
                rec.slug, rec.paper_url
            )));
        }
    }

    if flagship_count != EXPECTED_FLAGSHIP_COUNT || arcade_count != EXPECTED_ARCADE_COUNT {
        return Err(SiteError::InvalidManifest(format!(
            "Expected {EXPECTED_FLAGSHIP_COUNT} flagship and {EXPECTED_ARCADE_COUNT} arcade narratives, found {flagship_count} and {arcade_count}."
        )));
    }
    for game in &mn_flagship::FLAGSHIP_GAMES {
        if find_game_narrative(game.slug).is_none_or(|r| r.kind != GameKind::Flagship) {
            return Err(SiteError::InvalidManifest(format!(
                "Flagship game '{}' is missing a GameKind::Flagship narrative record.",
                game.slug
            )));
        }
    }
    for slug in crate::arcade_slugs() {
        if find_game_narrative(slug).is_none_or(|r| r.kind != GameKind::Arcade) {
            return Err(SiteError::InvalidManifest(format!(
                "Arcade game '{slug}' is missing a GameKind::Arcade narrative record."
            )));
        }
    }
    Ok(())
}

/// Renders the zero-JS flagship concept-trainer hub grouped by engineering track.
pub fn render_flagship_track_hub(base: &str) -> String {
    let flagships: Vec<&'static GameNarrativeRecord> = all_narratives()
        .filter(|r| r.kind == GameKind::Flagship)
        .collect();
    let mut tracks: Vec<&'static str> = Vec::new();
    for rec in &flagships {
        if !tracks.contains(&rec.subsystem) {
            tracks.push(rec.subsystem);
        }
    }
    tracks.sort_unstable();

    let mut sections = String::new();
    for track in tracks {
        let mut buttons = String::new();
        for rec in flagships.iter().filter(|r| r.subsystem == track) {
            if !buttons.is_empty() {
                buttons.push(' ');
            }
            buttons.push_str(&format!(
                "<a class=\"btn\" href=\"{base}play/{}/\">{title}</a>",
                rec.slug,
                title = html_escape(rec.domain_title),
            ));
        }
        if !buttons.is_empty() {
            sections.push_str(&format!(
                "<h3>{}</h3>\n<p class=\"btn-row\">{buttons}</p>\n",
                html_escape(track),
            ));
        }
    }

    format!(
        "<section class=\"section\" aria-label=\"Flagship Concept Trainers by Engineering Track\">\n\
<h2>{} Flagship 3D Concept Trainers by Engineering Track</h2>\n\
<p class=\"muted\">Every route-airlocked WebGL2 trainer pairs an Engineering Brief with Mandrh specs, ADRs, principles, crates, and research papers.</p>\n\
{sections}\
</section>\n",
        flagships.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap_or_else(|_| PathBuf::from("../.."))
    }

    #[test]
    fn all_49_game_narratives_resolve_against_repo() -> Result<(), SiteError> {
        validate_game_narratives(&repo_root())
    }

    #[test]
    fn render_game_brief_emits_required_elements_and_base_prefix() -> Result<(), String> {
        for slug in ["ridge", "fort", "ratchet"] {
            let rec = find_game_narrative(slug)
                .ok_or_else(|| format!("missing narrative for '{slug}'"))?;
            let html = render_game_brief(rec, "/mandrh/");
            assert!(html.contains("class=\"card game-brief\""));
            assert!(html.contains("Interactive Concept Trainer"));
            assert!(html.contains("Not a Runtime Benchmark"));
            for (mech, inv) in rec.mechanic_map {
                assert!(html.contains(mech));
                assert!(html.contains(inv));
            }
            assert!(html.contains("href=\"/mandrh/docs/"));
            assert!(html.contains("href=\"/mandrh/specs/"));
            assert!(html.contains("href=\"/mandrh/adr/"));
            assert!(html.contains("href=\"/mandrh/play/studio/\""));
            assert!(html.contains(rec.paper_url));
            assert!(html.contains(GITHUB_BLOB_BASE));
        }
        Ok(())
    }

    #[test]
    fn render_flagship_track_hub_groups_all_flagships_by_subsystem() {
        let html = render_flagship_track_hub("/mandrh/");
        assert!(html.contains(&format!(
            "{EXPECTED_FLAGSHIP_COUNT} Flagship 3D Concept Trainers by Engineering Track"
        )));
        assert!(html.contains("<h3>"));
        for rec in all_narratives().filter(|r| r.kind == GameKind::Flagship) {
            assert!(
                html.contains(&format!("/mandrh/play/{}/", rec.slug)),
                "missing flagship slug '{}'",
                rec.slug
            );
        }
        assert!(!html.contains("<script"));
    }
}
