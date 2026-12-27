//! Repository ingestion for `mn-site`: docs, specs, ADRs, gates, brand theme, and SVGs.

use crate::error::SiteError;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct DocEntry {
    pub slug: String,
    pub section: String,
    pub title: String,
    pub summary: String,
    pub raw_md: String,
}

#[derive(Debug, Clone)]
pub struct GateEntry {
    pub id: String,
    pub title: String,
    pub status: String,
    pub evidence: String,
    pub primary: bool,
}

#[derive(Debug, Clone)]
pub struct Swatch {
    pub token: String,
    pub hex: String,
}

#[derive(Debug, Clone)]
pub struct RepoData {
    pub version: String,
    pub design_docs: Vec<DocEntry>,
    pub specs: Vec<DocEntry>,
    pub adrs: Vec<DocEntry>,
    pub gates: Vec<GateEntry>,
    pub dark_swatches: Vec<Swatch>,
    pub light_swatches: Vec<Swatch>,
}

const DESIGN_SLUGS: &[(&str, &str)] = &[
    ("mandrh", "Concept Brief & Four-Axis OS Model"),
    ("architecture", "Two-Ring ABI & System Architecture"),
    ("workflows", "Parallel Agent Workloads & Fork Flows"),
    ("roadmap", "MN-0 to MN-3 Release Roadmap"),
    ("business", "Commercial Boundary & Act-2 Stop-Loss"),
    ("gtm", "Go-to-Market & Deployment Sequence"),
    ("portal", "Zero-JS Web Platform & Redirect Rules"),
];

const SPEC_SLUGS: &[(&str, &str)] = &[
    ("abi", "12-Op Transport-Free Capability ABI"),
    ("uki", "Hardened Zero-SSH Linux UKI Boot"),
    ("mesh", "Channel-Bound MN-ATTEST-V1 Mesh"),
    ("hypervisor", "#![no_std] Stable-Rust Hypervisor"),
];

const ADR_SLUGS: &[(&str, &str)] = &[
    ("0001-two-ring-abi", "Two-Ring Capability ABI"),
    ("0002-fork-world-membrane", "Two-Tier fork_world() Membrane"),
    (
        "0003-uki-hardening-and-legal",
        "UKI Hardening & Two-Stage Legal Posture",
    ),
    (
        "0004-attestation-and-migration",
        "Channel-Bound Attestation & Migration",
    ),
    (
        "0005-vyuha-governance",
        "Sharbh Vyuha Four-Pillar Governance",
    ),
];

fn extract_h1(md: &str, fallback: &str) -> String {
    md.lines()
        .find_map(|l| l.trim().strip_prefix("# ").map(str::trim))
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_owned()
}

fn load_group(
    repo: &Path,
    dir: &str,
    section: &str,
    items: &[(&str, &str)],
) -> Result<Vec<DocEntry>, SiteError> {
    let mut out = Vec::with_capacity(items.len());
    for &(slug, summary) in items {
        let path = repo.join(dir).join(format!("{slug}.md"));
        let raw_md = fs::read_to_string(&path)?;
        let title = extract_h1(&raw_md, slug);
        out.push(DocEntry {
            slug: slug.to_owned(),
            section: section.to_owned(),
            title,
            summary: summary.to_owned(),
            raw_md,
        });
    }
    Ok(out)
}

fn unquote_yaml(raw: &str) -> String {
    let t = raw.trim();
    t.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(t)
        .to_owned()
}

fn parse_gates_yaml(raw: &str) -> Vec<GateEntry> {
    let mut gates = Vec::new();
    let mut in_primary = true;
    let mut current: Option<GateEntry> = None;

    let flush = |cur: &mut Option<GateEntry>, list: &mut Vec<GateEntry>| {
        if let Some(entry) = cur.take()
            && !entry.id.is_empty()
        {
            list.push(entry);
        }
    };

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t == "primary_gates:" {
            flush(&mut current, &mut gates);
            in_primary = true;
            continue;
        }
        if t == "sub_gates:" {
            flush(&mut current, &mut gates);
            in_primary = false;
            continue;
        }
        if let Some(rest) = t.strip_prefix("- id:") {
            flush(&mut current, &mut gates);
            current = Some(GateEntry {
                id: unquote_yaml(rest),
                title: String::new(),
                status: String::new(),
                evidence: String::new(),
                primary: in_primary,
            });
            continue;
        }
        if let Some(ref mut entry) = current {
            if let Some(v) = t.strip_prefix("title:") {
                entry.title = unquote_yaml(v);
            } else if let Some(v) = t.strip_prefix("status:") {
                entry.status = unquote_yaml(v);
            } else if let Some(v) = t.strip_prefix("evidence:") {
                entry.evidence = unquote_yaml(v);
            }
        }
    }
    flush(&mut current, &mut gates);
    gates
}

const FEATURED_TOKENS: &[&str] = &[
    "bg_canvas",
    "bg_recessed",
    "bg_elevated",
    "bg_overlay",
    "fg_primary",
    "fg_secondary",
    "fg_muted",
    "border_subtle",
    "border_default",
    "focus_ring",
    "accent_primary",
    "status_pass",
    "status_warn",
    "status_fail",
    "status_info",
    "mermaid_accent",
];

fn parse_theme_swatches(raw: &str, section_name: &str) -> Vec<Swatch> {
    let mut in_section = false;
    let mut found = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if let Some(hdr) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            in_section = hdr.trim() == section_name;
            continue;
        }
        if !in_section || t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            if FEATURED_TOKENS.contains(&key) {
                let hex = unquote_yaml(v);
                if hex.starts_with('#') {
                    found.push(Swatch {
                        token: key.to_owned(),
                        hex,
                    });
                }
            }
        }
    }
    found
}

pub fn load_repo_data(repo: &Path) -> Result<RepoData, SiteError> {
    let version = fs::read_to_string(repo.join("VERSION"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "0.0.1".to_owned());
    let design_docs = load_group(repo, "design", "docs", DESIGN_SLUGS)?;
    let specs = load_group(repo, "specs", "specs", SPEC_SLUGS)?;
    let adrs = load_group(repo, "adr", "adr", ADR_SLUGS)?;
    let gates_raw = fs::read_to_string(repo.join(".srx/gates.yaml"))?;
    let gates = parse_gates_yaml(&gates_raw);
    let theme_raw = fs::read_to_string(repo.join("brand/themes/mandrh.toml"))?;
    let dark_swatches = parse_theme_swatches(&theme_raw, "themes.mandrh-dark.chrome");
    let light_swatches = parse_theme_swatches(&theme_raw, "themes.mandrh-light.chrome");
    Ok(RepoData {
        version,
        design_docs,
        specs,
        adrs,
        gates,
        dark_swatches,
        light_swatches,
    })
}
