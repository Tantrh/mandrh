//! Validates `.srx/gates.yaml`, `.srx/uki-recipe.yaml`, and the zero-entitlement boundary.

use std::fs;
use std::path::{Path, PathBuf};

const EXPECTED_PRIMARY_GATES: usize = 4;
const EXPECTED_SUB_GATES: usize = 8;
const MAX_WALK_DEPTH: usize = 64;

const PROHIBITED_ENTITLEMENT_TOKENS: &[&str] = &[
    "sharbh-enterprise",
    "check_entitlement",
    "license_expiry",
    "license_key_expired",
    "LicenseEnforcer",
    "MeterUsage",
    "RegisterUsage",
];

pub fn check(repo_root: &Path) -> Result<(), String> {
    let gates_raw = fs::read_to_string(repo_root.join(".srx/gates.yaml"))
        .map_err(|e| format!("Failed reading .srx/gates.yaml: {e}"))?;
    let (primary, sub) = count_gates(&gates_raw);
    if primary != EXPECTED_PRIMARY_GATES || sub != EXPECTED_SUB_GATES {
        return Err(format!(
            ".srx/gates.yaml expected {EXPECTED_PRIMARY_GATES} primary + {EXPECTED_SUB_GATES} sub-gates, got {primary} + {sub}."
        ));
    }
    for line in gates_raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("evidence:") {
            let rel = rest.trim().trim_matches('"');
            if !repo_root.join(rel).is_file() {
                return Err(format!(
                    ".srx/gates.yaml references missing evidence '{rel}'."
                ));
            }
        }
    }
    check_zero_entitlement_boundary(repo_root)?;
    println!(
        "OK: gates check passed ({primary} primary + {sub} sub-gates, zero-entitlement boundary)."
    );
    Ok(())
}

pub fn check_uki_recipe(repo_root: &Path) -> Result<(), String> {
    let raw = fs::read_to_string(repo_root.join(".srx/uki-recipe.yaml"))
        .map_err(|e| format!("Failed reading .srx/uki-recipe.yaml: {e}"))?;
    if !raw.contains("mode: \"user_side_assembly\"") {
        return Err(
            ".srx/uki-recipe.yaml must stay in user_side_assembly mode at 0.0.1.".to_owned(),
        );
    }
    if !raw.contains("proprietary_firmware_default: false") {
        return Err(".srx/uki-recipe.yaml must disable proprietary firmware defaults.".to_owned());
    }
    println!("OK: uki-check passed (user-side assembly, zero Python, zero proprietary firmware).");
    Ok(())
}

pub fn check_zero_entitlement_boundary(repo_root: &Path) -> Result<(), String> {
    let mut errors = Vec::new();
    let root_manifest = repo_root.join("Cargo.toml");
    if root_manifest.is_file()
        && let Ok(text) = fs::read_to_string(&root_manifest)
        && text.contains("sharbh-enterprise")
    {
        errors.push("Prohibited reference to 'sharbh-enterprise' in Cargo.toml.".to_owned());
    }
    let crates_dir = repo_root.join("crates");
    if crates_dir.is_dir() {
        walk_zero_entitlement_rs(repo_root, &crates_dir, 0, &mut errors);
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    Ok(())
}

fn count_gates(raw: &str) -> (usize, usize) {
    let mut section = "";
    let mut primary = 0usize;
    let mut sub = 0usize;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "primary_gates:" {
            section = "primary";
        } else if trimmed == "sub_gates:" {
            section = "sub";
        } else if trimmed.starts_with("- id:") {
            if section == "primary" {
                primary += 1;
            } else if section == "sub" {
                sub += 1;
            }
        }
    }
    (primary, sub)
}

fn walk_zero_entitlement_rs(repo_root: &Path, dir: &Path, depth: usize, errors: &mut Vec<String>) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path: PathBuf = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "target" || name == ".git" {
                continue;
            }
            walk_zero_entitlement_rs(repo_root, &path, depth + 1, errors);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if rel == "crates/mn-xtask/src/gates.rs" {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&path) {
                for token in PROHIBITED_ENTITLEMENT_TOKENS {
                    if text.contains(token) {
                        errors.push(format!(
                            "Prohibited commercial entitlement token '{token}' in {rel}."
                        ));
                    }
                }
            }
        }
    }
}
