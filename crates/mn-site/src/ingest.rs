//! Repository ingestion for `mn-site`: docs, specs, ADRs, gates, brand theme, and SVGs.

use crate::error::SiteError;
use crate::fsio::{is_symlink_or_reparse, read_regular_file_capped};
use crate::terminal::sanitize_terminal_text;
use std::fs;
use std::path::Path;

const MAX_INGEST_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_INGEST_DIR_ENTRIES: usize = 4_096;

fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !is_symlink_or_reparse(&m) && m.file_type().is_file())
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !is_symlink_or_reparse(&m) && m.file_type().is_dir())
}

fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, SiteError> {
    let bytes = read_regular_file_capped(path, max_bytes, "source file")?;
    let safe_path = sanitize_terminal_text(&path.display().to_string());
    String::from_utf8(bytes).map_err(|e| {
        SiteError::InvalidManifest(format!("source file '{safe_path}' is not valid UTF-8: {e}"))
    })
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefCmd {
    pub bin: String,
    pub subcmd: String,
    pub id: String,
    pub flags: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefCrate {
    pub name: String,
    pub zero_dep: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefDiag {
    pub code: String,
    pub subsystem: String,
    pub kind: String,
    pub auto_fix: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefEnv {
    pub name: String,
    pub status: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReferenceFacts {
    pub cmds: Vec<RefCmd>,
    pub crates: Vec<RefCrate>,
    pub diags: Vec<RefDiag>,
    pub envs: Vec<RefEnv>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KataEntry {
    pub id: String,
    pub track: String,
    pub difficulty: String,
    pub verifier: String,
    pub entry_file: String,
    pub expected_fail_signature: String,
    pub title: String,
    pub summary: String,
    pub hint: String,
}

#[derive(Debug, Clone)]
pub struct WallpaperEntry {
    pub filename: String,
    pub label: String,
    pub device: String,
    pub resolution: String,
}

#[derive(Debug, Clone)]
pub struct RepoData {
    pub version: String,
    pub design_docs: Vec<DocEntry>,
    pub specs: Vec<DocEntry>,
    pub adrs: Vec<DocEntry>,
    pub learn_docs: Vec<DocEntry>,
    pub ref_facts: ReferenceFacts,
    pub katas: Vec<KataEntry>,
    pub gates: Vec<GateEntry>,
    pub dark_swatches: Vec<Swatch>,
    pub light_swatches: Vec<Swatch>,
    pub wallpapers: Vec<WallpaperEntry>,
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
    ("hypervisor", "Bare-Metal Native Hypervisor"),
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
        .map(|s| s.replace('`', ""))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_owned())
}

const LEARN_SLUGS: &[(&str, &str)] = &[
    (
        "quickstart",
        "Five-Minute Offline Smoke Check and AI Front-Doors",
    ),
    (
        "cookbook-mn0",
        "Step-by-Step MN-0 Status, Doctor, and Conformance Recipe",
    ),
    (
        "cookbook-mn1",
        "Step-by-Step MN-1 Boot Ratchet, UKI Plan, and VMM Recipe",
    ),
    (
        "cookbook-mn2",
        "Step-by-Step MN-2 Attestation, KV Pool, Migration, and Audit Recipe",
    ),
    (
        "cookbook-mn3",
        "Step-by-Step MN-3 Ring-0 IOMMU and Track-B Boundary Recipe",
    ),
    (
        "cookbook-pr",
        "Ship Your First Signed DCO Pull Request in 15 Minutes",
    ),
    (
        "troubleshooting",
        "Four-Part Recovery Cards for DCO, PCR 11, Flash, and Attestation",
    ),
    (
        "intern",
        "Repository Layout, Fork Setup, and First DCO Pull Request",
    ),
    (
        "developer",
        "Runtime Crates, Strict Lints, and Local Verification Commands",
    ),
    (
        "architect",
        "Two-Ring ABI, fork_world() Membrane, UKI, and Vyuha Boundaries",
    ),
    (
        "manager",
        "MN-0 to MN-3 Stop-Loss Gates and Apache-2.0 Governance",
    ),
];

fn strip_front_matter(md: &str) -> &str {
    let trimmed = md
        .strip_prefix("---\n")
        .or_else(|| md.strip_prefix("---\r\n"));
    let Some(rest) = trimmed else {
        return md;
    };
    if let Some(pos) = rest.find("\n---\n") {
        &rest[pos + 5..]
    } else if let Some(pos) = rest.find("\n---\r\n") {
        &rest[pos + 6..]
    } else {
        md
    }
}

fn has_forbidden_char(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    })
}

fn parse_reference_facts(raw: &str) -> Result<ReferenceFacts, SiteError> {
    let mut facts = ReferenceFacts::default();
    for (idx, line) in raw.lines().enumerate() {
        let lineno = idx + 1;
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if has_forbidden_char(t) {
            return Err(SiteError::SecurityViolation(format!(
                ".srx/reference-facts.yaml:{lineno}: forbidden control or BiDi character."
            )));
        }
        if let Some(rest) = t.strip_prefix("cmd:") {
            let p: Vec<&str> = rest.trim().splitn(6, '|').collect();
            if p.len() == 6 {
                facts.cmds.push(RefCmd {
                    bin: p[0].trim().to_owned(),
                    subcmd: p[1].trim().to_owned(),
                    id: p[2].trim().to_owned(),
                    flags: p[4].trim().to_owned(),
                    summary: p[5].trim().to_owned(),
                });
            }
        } else if let Some(rest) = t.strip_prefix("crate:") {
            let p: Vec<&str> = rest.trim().splitn(4, '|').collect();
            if p.len() == 4 {
                facts.crates.push(RefCrate {
                    name: p[0].trim().to_owned(),
                    zero_dep: p[1].trim().to_owned(),
                    summary: p[3].trim().to_owned(),
                });
            }
        } else if let Some(rest) = t.strip_prefix("diag:") {
            let p: Vec<&str> = rest.trim().splitn(6, '|').collect();
            if p.len() == 6 {
                facts.diags.push(RefDiag {
                    code: p[0].trim().to_owned(),
                    subsystem: p[1].trim().to_owned(),
                    kind: p[2].trim().to_owned(),
                    auto_fix: p[3].trim().to_owned(),
                    summary: p[5].trim().to_owned(),
                });
            }
        } else if let Some(rest) = t.strip_prefix("env:") {
            let p: Vec<&str> = rest.trim().splitn(3, '|').collect();
            if p.len() == 3 {
                facts.envs.push(RefEnv {
                    name: p[0].trim().to_owned(),
                    status: p[1].trim().to_owned(),
                    summary: p[2].trim().to_owned(),
                });
            }
        }
    }
    Ok(facts)
}

fn parse_katas_yaml(raw: &str) -> Result<Vec<KataEntry>, SiteError> {
    let mut katas = Vec::new();
    let mut hints = std::collections::BTreeMap::new();
    for (idx, line) in raw.lines().enumerate() {
        let lineno = idx + 1;
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if has_forbidden_char(t) {
            return Err(SiteError::SecurityViolation(format!(
                "learn/katas.yaml:{lineno}: forbidden control or BiDi character."
            )));
        }
        if let Some(rest) = t.strip_prefix("kata:") {
            let p: Vec<&str> = rest.trim().split('|').collect();
            if p.len() == 8 {
                katas.push(KataEntry {
                    id: p[0].trim().to_owned(),
                    track: p[1].trim().to_owned(),
                    difficulty: p[2].trim().to_owned(),
                    verifier: p[3].trim().to_owned(),
                    entry_file: p[4].trim().to_owned(),
                    expected_fail_signature: p[5].trim().to_owned(),
                    title: p[6].trim().to_owned(),
                    summary: p[7].trim().to_owned(),
                    hint: String::new(),
                });
            }
        } else if let Some(rest) = t.strip_prefix("hint:")
            && let Some((id, h)) = rest.trim().split_once('|')
        {
            hints.insert(id.trim().to_owned(), h.trim().to_owned());
        }
    }
    for k in &mut katas {
        if let Some(h) = hints.remove(&k.id) {
            k.hint = h;
        }
    }
    Ok(katas)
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
        let raw_file = read_regular_utf8_capped(&path, MAX_INGEST_FILE_BYTES)?;
        let raw_md = strip_front_matter(&raw_file).to_owned();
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

fn title_case_word(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::new();
            for ch in first.to_uppercase() {
                out.push(ch);
            }
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

fn parse_wallpaper_entry(filename: &str) -> Option<WallpaperEntry> {
    let stem = filename
        .strip_suffix(".jpg")
        .or_else(|| filename.strip_suffix(".png"))?;
    let parts: Vec<&str> = stem.split('-').collect();
    if parts.len() < 3 {
        return None;
    }
    let device = match parts[0] {
        "desktop" => "Desktop",
        "ultrawide" => "Ultrawide",
        "mobile" => "Mobile",
        _ => "Artwork",
    }
    .to_owned();
    let resolution = parts
        .last()
        .filter(|s| s.contains('x') && s.bytes().all(|b| b.is_ascii_digit() || b == b'x'))
        .map(|s| (*s).to_owned())
        .unwrap_or_else(|| "Custom".to_owned());
    let name_end = if resolution == "Custom" {
        parts.len()
    } else {
        parts.len() - 1
    };
    let name_parts = if parts.len() > 2 && parts[1] == "mandrh" {
        &parts[2..name_end]
    } else {
        &parts[1..name_end]
    };
    let label = if name_parts.is_empty() {
        format!("{device} Mandrh")
    } else {
        name_parts
            .iter()
            .map(|w| title_case_word(w))
            .collect::<Vec<_>>()
            .join(" ")
    };
    Some(WallpaperEntry {
        filename: filename.to_owned(),
        label,
        device,
        resolution,
    })
}

fn discover_wallpapers(repo: &Path) -> Result<Vec<WallpaperEntry>, SiteError> {
    let dir = repo.join("brand/wallpapers");
    if !is_real_dir(&dir) {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for (idx, entry) in fs::read_dir(&dir)?.enumerate() {
        if idx >= MAX_INGEST_DIR_ENTRIES {
            return Err(SiteError::BudgetExceeded(format!(
                "directory '{}' exceeded {MAX_INGEST_DIR_ENTRIES} entries.",
                sanitize_terminal_text(&dir.display().to_string())
            )));
        }
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.ends_with(".jpg") || name.ends_with(".png") {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names
        .iter()
        .filter_map(|n| parse_wallpaper_entry(n))
        .collect())
}

pub fn load_repo_data(repo: &Path) -> Result<RepoData, SiteError> {
    let root_meta = fs::symlink_metadata(repo)?;
    if is_symlink_or_reparse(&root_meta) || !root_meta.file_type().is_dir() {
        return Err(SiteError::SecurityViolation(format!(
            "repository root '{}' must be a regular non-symlink directory.",
            sanitize_terminal_text(&repo.display().to_string())
        )));
    }
    let version_path = repo.join("VERSION");
    let version = if is_real_file(&version_path) {
        read_regular_utf8_capped(&version_path, MAX_INGEST_FILE_BYTES)?
            .trim()
            .to_owned()
    } else {
        "0.0.1".to_owned()
    };
    let design_docs = load_group(repo, "design", "docs", DESIGN_SLUGS)?;
    let specs = load_group(repo, "specs", "specs", SPEC_SLUGS)?;
    let adrs = load_group(repo, "adr", "adr", ADR_SLUGS)?;
    let learn_docs = load_group(repo, "learn", "learn", LEARN_SLUGS)?;
    let facts_path = repo.join(".srx/reference-facts.yaml");
    let ref_facts = if is_real_file(&facts_path) {
        parse_reference_facts(&read_regular_utf8_capped(
            &facts_path,
            MAX_INGEST_FILE_BYTES,
        )?)?
    } else {
        ReferenceFacts::default()
    };
    let katas_path = repo.join("learn/katas.yaml");
    let katas = if is_real_file(&katas_path) {
        parse_katas_yaml(&read_regular_utf8_capped(
            &katas_path,
            MAX_INGEST_FILE_BYTES,
        )?)?
    } else {
        Vec::new()
    };
    let gates_raw = read_regular_utf8_capped(&repo.join(".srx/gates.yaml"), MAX_INGEST_FILE_BYTES)?;
    let gates = parse_gates_yaml(&gates_raw);
    let theme_raw = read_regular_utf8_capped(
        &repo.join("brand/themes/mandrh.toml"),
        MAX_INGEST_FILE_BYTES,
    )?;
    let dark_swatches = parse_theme_swatches(&theme_raw, "themes.mandrh-dark.chrome");
    let light_swatches = parse_theme_swatches(&theme_raw, "themes.mandrh-light.chrome");
    let wallpapers = discover_wallpapers(repo)?;
    Ok(RepoData {
        version,
        design_docs,
        specs,
        adrs,
        learn_docs,
        ref_facts,
        katas,
        gates,
        dark_swatches,
        light_swatches,
        wallpapers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "mn-site-ingest-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ))
    }

    #[test]
    fn extract_h1_strips_inline_code_backticks() {
        let md = "# Mandrh `Substrate-A` Zero-SSH Linux `UKI` Specification\nBody text.\n";
        assert_eq!(
            extract_h1(md, "fallback"),
            "Mandrh Substrate-A Zero-SSH Linux UKI Specification"
        );
        let md_only_ticks = "# ``\nBody.\n";
        assert_eq!(extract_h1(md_only_ticks, "fallback"), "fallback");
    }

    #[test]
    fn read_regular_utf8_capped_enforces_limit() {
        let dir = unique_temp_dir("cap");
        let _ = fs::create_dir_all(&dir);
        let doc = dir.join("doc.md");
        let _ = fs::write(&doc, "# Hello\n");
        assert!(read_regular_utf8_capped(&doc, 64).is_ok());
        assert!(matches!(
            read_regular_utf8_capped(&doc, 3),
            Err(SiteError::BudgetExceeded(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn ingest_rejects_symlink_root_and_symlink_source_file() {
        use std::os::unix::fs::symlink;

        let dir = unique_temp_dir("sym");
        let real_root = dir.join("real");
        let link_root = dir.join("link");
        let _ = fs::create_dir_all(&real_root);
        let _ = symlink(&real_root, &link_root);
        assert!(matches!(
            load_repo_data(&link_root),
            Err(SiteError::SecurityViolation(_))
        ));

        let outside = real_root.join("outside.md");
        let link_file = real_root.join("link.md");
        let _ = fs::write(&outside, "# Secret\n");
        let _ = symlink(&outside, &link_file);
        assert!(matches!(
            read_regular_utf8_capped(&link_file, 64),
            Err(SiteError::SecurityViolation(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
