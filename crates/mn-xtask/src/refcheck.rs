//! Mandrh wrapper around shared pure-`std` `refcheck_core`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::refcheck_core::{self, RefCheckConfig, RefCheckReport};

/// Locked SHA-256 of `refcheck_core.rs` (kept byte-identical with `sn-xtask` and `pn-xtask`).
#[cfg(test)]
pub const EXPECTED_REFCHECK_CORE_SHA256: &str =
    "533d49e90763fc4ccf0848960baece4e1e7dbd25246d1a2980f828894b449dd8";

const CONFIG: RefCheckConfig<'static> = RefCheckConfig {
    expected_repo: "mandrh",
    diag_prefixes: &["MN-", "MN_"],
    trika_binaries: &["mn", "srx", "srxd", "srx-sn", "srx-gui", "srx-sbc"],
};

fn parse_cargo_crate_names(toml: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut in_list = false;
    for raw in toml.lines() {
        let line = raw.trim();
        if (line.starts_with("members") || line.starts_with("exclude"))
            && let Some(after) = line.split_once('=').map(|(_, r)| r.trim())
            && after.starts_with('[')
            && !after.contains(']')
        {
            in_list = true;
            continue;
        }
        if line.starts_with("members") || line.starts_with("exclude") {
            continue;
        }
        if in_list {
            if line.contains(']') {
                in_list = false;
            }
            if let Some(start) = line.find('"') {
                let after = &line[start + 1..];
                if let Some(end) = after.find('"') {
                    let entry = &after[..end];
                    if let Some(crate_name) = entry.strip_prefix("crates/") {
                        names.insert(crate_name.to_owned());
                    }
                }
            }
        }
    }
    names
}

/// Run offline `refcheck_core` checks and cross-check `crate:` rows against root `Cargo.toml`.
pub fn check(repo_root: &Path) -> Result<RefCheckReport, Vec<String>> {
    let report = refcheck_core::check_repo(repo_root, CONFIG)?;
    let facts = refcheck_core::parse_reference_facts(repo_root, CONFIG.expected_repo)?;
    let cargo_toml_path = repo_root.join("Cargo.toml");
    let cargo_toml = fs::read_to_string(&cargo_toml_path).map_err(|e| {
        vec![format!(
            "Cargo.toml:1 [REF_BROKEN_PATH] failed reading: {e}"
        )]
    })?;
    let declared = parse_cargo_crate_names(&cargo_toml);

    let mut errors = Vec::new();
    for crate_name in facts.crates.keys() {
        if !declared.contains(crate_name) {
            errors.push(format!(
                ".srx/reference-facts.yaml:1 [REF_BROKEN_PATH] crate '{crate_name}' missing from root Cargo.toml members/exclude"
            ));
        }
        let manifest = repo_root.join("crates").join(crate_name).join("Cargo.toml");
        if !manifest.is_file() {
            errors.push(format!(
                ".srx/reference-facts.yaml:1 [REF_BROKEN_PATH] crate manifest missing: crates/{crate_name}/Cargo.toml"
            ));
        }
    }
    if !errors.is_empty() {
        errors.sort();
        return Err(errors);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::EXPECTED_REFCHECK_CORE_SHA256;

    #[test]
    fn refcheck_core_digest_matches_locked_parity_hash() {
        let actual = crate::sha256::sha256_hex(include_bytes!("refcheck_core.rs"));
        assert_eq!(
            actual, EXPECTED_REFCHECK_CORE_SHA256,
            "refcheck_core.rs SHA-256 {actual} != expected {EXPECTED_REFCHECK_CORE_SHA256}"
        );
    }
}
