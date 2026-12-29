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
    check_sharbh_binaries_lock(repo_root)?;
    check_allowed_signers(repo_root)?;
    check_assurance_liveness_wiring(repo_root)?;
    println!(
        "OK: gates check passed ({primary} primary + {sub} sub-gates, lockfile, allowed_signers, zero-entitlement boundary, MN-ASSURE-06 liveness wiring)."
    );
    Ok(())
}

/// Verifies `MN-ASSURE-06` liveness, `MN-ASSURE-01` TLV guard, and `MN-ASSURE-04` lockfile guard.
pub fn check_assurance_liveness_wiring(repo_root: &Path) -> Result<(), String> {
    const REQUIREMENTS: &[(&str, &[&str])] = &[
        (
            "crates/mn-attest/src/audit_chain.rs",
            &[
                "EXIT_DETECTOR_INERT",
                "SRX_ASSURE_EXT_KEY",
                "append_assurance_record",
                "run_attest_liveness_suite",
            ],
        ),
        (
            "crates/mn-attest/src/lib.rs",
            &["verify_attested_tlv_handshake"],
        ),
        (
            "crates/mn-init/src/lockfile.rs",
            &["FORBIDDEN_LIBRARY_CRATES"],
        ),
    ];

    for (rel, needles) in REQUIREMENTS {
        let path = repo_root.join(rel);
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("DetectorInert: MN-ASSURE-06 missing or unreadable {rel}: {e}"))?;
        for needle in *needles {
            if !text.contains(needle) {
                return Err(format!(
                    "DetectorInert: MN-ASSURE-06 {rel} missing required symbol {needle}."
                ));
            }
        }
    }
    Ok(())
}

pub fn check_allowed_signers(repo_root: &Path) -> Result<(), String> {
    let raw = fs::read_to_string(repo_root.join(".srx/allowed_signers"))
        .map_err(|e| format!("Failed reading .srx/allowed_signers: {e}"))?;
    validate_allowed_signers_text(&raw)
}

fn validate_allowed_signers_text(raw: &str) -> Result<(), String> {
    let mut entry_count = 0usize;
    let mut has_mandrh_principal = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.contains("PRIVATE KEY") {
            return Err(".srx/allowed_signers must not contain private keys.".to_owned());
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        if tokens.len() < 3 {
            return Err(".srx/allowed_signers contains a malformed entry.".to_owned());
        }
        let principals: Vec<&str> = tokens[0].split(',').filter(|p| !p.is_empty()).collect();
        if principals.is_empty() {
            return Err(".srx/allowed_signers entry has empty principals.".to_owned());
        }
        if principals.contains(&"sarvex@mandrh") {
            has_mandrh_principal = true;
        }
        let key_type = tokens[tokens.len() - 2];
        let key_data = tokens[tokens.len() - 1];
        if key_type != "ssh-ed25519" {
            return Err(format!(
                ".srx/allowed_signers must use ssh-ed25519 keys, found '{key_type}'."
            ));
        }
        if key_data.len() < 44
            || !key_data.starts_with("AAAAC3NzaC1lZDI1NTE5")
            || !key_data
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
        {
            return Err(".srx/allowed_signers contains invalid ssh-ed25519 key data.".to_owned());
        }
        let mut has_file_ns = false;
        for opt in &tokens[1..tokens.len() - 2] {
            if let Some(rest) = opt.strip_prefix("namespaces=") {
                let ns_raw = rest
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(rest);
                if ns_raw.split(',').any(|ns| ns.trim() == "file") {
                    has_file_ns = true;
                }
            }
        }
        if !has_file_ns {
            return Err(
                ".srx/allowed_signers entry missing namespaces containing 'file'.".to_owned(),
            );
        }
        entry_count += 1;
    }
    if entry_count == 0 {
        return Err(".srx/allowed_signers must contain at least one signer entry.".to_owned());
    }
    if !has_mandrh_principal {
        return Err(".srx/allowed_signers must include principal 'sarvex@mandrh'.".to_owned());
    }
    Ok(())
}

pub fn check_sharbh_binaries_lock(repo_root: &Path) -> Result<(), String> {
    let raw = fs::read_to_string(repo_root.join("sharbh-binaries.lock"))
        .map_err(|e| format!("Failed reading sharbh-binaries.lock: {e}"))?;
    validate_lockfile_text(&raw)
}

fn validate_lockfile_text(raw: &str) -> Result<(), String> {
    if !raw.contains("schema_version: 1") {
        return Err("sharbh-binaries.lock must declare schema_version: 1.".to_owned());
    }
    if !raw.contains("sharbh_repo: \"https://github.com/Tantrh/sharbh\"") {
        return Err("sharbh-binaries.lock must point strictly to Tantrh/sharbh.".to_owned());
    }
    if !raw.contains("allowed_signers:") {
        return Err("sharbh-binaries.lock must declare allowed_signers.".to_owned());
    }
    for forbidden in ["srx-onnx", "srx-oracle"] {
        if raw.contains(&format!("name: \"{forbidden}\"")) {
            return Err(format!(
                "sharbh-binaries.lock must not pin forbidden library crate '{forbidden}'."
            ));
        }
    }
    for req in [
        "srxd",
        "srx-proxy",
        "srx-jail",
        "srx-pty",
        "srx-llm",
        "srx-agent",
        "srx-lint",
        "srx",
    ] {
        if !raw.contains(&format!("name: \"{req}\"")) {
            return Err(format!(
                "sharbh-binaries.lock missing required binary '{req}'."
            ));
        }
    }
    let mut seen_hashes = 0usize;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("sha256:") {
            let hex = rest.trim().trim_matches('"');
            if hex.len() != 64
                || !hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(format!(
                    "sharbh-binaries.lock contains invalid sha256 '{hex}'."
                ));
            }
            seen_hashes += 1;
        }
    }
    if seen_hashes < 8 {
        return Err(
            "sharbh-binaries.lock must include sha256 digests for all 8 binaries.".to_owned(),
        );
    }
    Ok(())
}

pub fn check_uki_recipe(repo_root: &Path) -> Result<(), String> {
    crate::uki::check_uki_recipe(repo_root)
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

#[cfg(test)]
mod lockfile_tests {
    use super::{validate_allowed_signers_text, validate_lockfile_text};

    #[test]
    fn validates_lockfile_schema_and_rejects_bad_repo_or_hex() {
        let z = "0000000000000000000000000000000000000000000000000000000000000000";
        let ok = format!(
            "schema_version: 1\nsharbh_repo: \"https://github.com/Tantrh/sharbh\"\nallowed_signers: \".srx/allowed_signers\"\n\
             binaries:\n\
               - name: \"srxd\"\n    sha256: \"{z}\"\n\
               - name: \"srx-proxy\"\n    sha256: \"{z}\"\n\
               - name: \"srx-jail\"\n    sha256: \"{z}\"\n\
               - name: \"srx-pty\"\n    sha256: \"{z}\"\n\
               - name: \"srx-llm\"\n    sha256: \"{z}\"\n\
               - name: \"srx-agent\"\n    sha256: \"{z}\"\n\
               - name: \"srx-lint\"\n    sha256: \"{z}\"\n\
               - name: \"srx\"\n    sha256: \"{z}\"\n"
        );
        assert!(validate_lockfile_text(&ok).is_ok());
        assert!(validate_lockfile_text(&ok.replace("Tantrh/sharbh", "other/repo")).is_err());
        assert!(validate_lockfile_text(&ok.replace("00000000", "ZZZZZZZZ")).is_err());
        for bad in ["srx-onnx", "srx-oracle"] {
            let with_bad = format!("{ok}  - name: \"{bad}\"\n    sha256: \"{z}\"\n");
            assert!(validate_lockfile_text(&with_bad).is_err());
        }
    }

    #[test]
    fn validates_allowed_signers_policy() {
        let ok = "# comment\nsarvex@sharbh,sarvex@mandrh namespaces=\"file,git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEho9NXaCEGrhxrVVn6V+h+SkdGWmdD835KFNn+YcHVp\n";
        assert!(validate_allowed_signers_text(ok).is_ok());
        assert!(validate_allowed_signers_text("").is_err());
        assert!(validate_allowed_signers_text("-----BEGIN OPENSSH PRIVATE KEY-----\n").is_err());
        assert!(validate_allowed_signers_text(&ok.replace("ssh-ed25519", "ssh-rsa")).is_err());
        assert!(validate_allowed_signers_text(&ok.replace("file,git", "git")).is_err());
        assert!(
            validate_allowed_signers_text(&ok.replace("sarvex@mandrh", "sarvex@other")).is_err()
        );
        assert!(validate_allowed_signers_text(&ok.replace("AAAAIEho", "$$$$IEho")).is_err());
    }

    #[test]
    fn assurance_liveness_wiring_passes_repo_and_flags_missing_fixture()
    -> Result<(), Box<dyn std::error::Error>> {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .ok_or("missing repo root")?;
        assert!(super::check_assurance_liveness_wiring(repo_root).is_ok());

        let dir = std::env::temp_dir().join(format!(
            "mn-assure-06-wire-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)?;
        let err = match super::check_assurance_liveness_wiring(&dir) {
            Ok(()) => return Err("expected DetectorInert error".into()),
            Err(e) => e,
        };
        assert!(err.starts_with("DetectorInert: MN-ASSURE-06"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
