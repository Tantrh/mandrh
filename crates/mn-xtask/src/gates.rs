//! Validates `.srx/gates.yaml`, `.srx/uki-recipe.yaml`, and the zero-entitlement boundary.

use crate::fsio;
use crate::terminal::sanitize_terminal_text;
use std::fs;
use std::path::{Component, Path};

const EXPECTED_PRIMARY_GATES: usize = 4;
const EXPECTED_SUB_GATES: usize = 8;
const MAX_WALK_DEPTH: usize = 64;
const MAX_WALK_ENTRIES: usize = 16_384;
const GATE_STATUSES: &[&str] = &["measured", "modelled", "scaffold", "planned"];
const GATE_BACKENDS: &[&str] = &["native", "model", "firmware", "hardware"];
const LIVE_BACKENDS: &[&str] = &["firmware", "hardware"];
/// Gates whose subject is portable Rust, so a native test run measures them.
const NATIVE_GATES: &[&str] = &["MN-0", "MN-0.1", "MN-3.1"];

const PROHIBITED_ENTITLEMENT_TOKENS: &[&str] = &[
    "sharbh-enterprise",
    "check_entitlement",
    "license_expiry",
    "license_key_expired",
    "LicenseEnforcer",
    "MeterUsage",
    "RegisterUsage",
];

fn is_safe_evidence_rel(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\\') {
        return false;
    }
    let mut saw_component = false;
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => saw_component = true,
            _ => return false,
        }
    }
    saw_component
}

pub fn check(repo_root: &Path) -> Result<(), String> {
    let gates_raw = fsio::read_regular_utf8_capped(
        &repo_root.join(".srx/gates.yaml"),
        fsio::MAX_XTASK_FILE_BYTES,
        ".srx/gates.yaml",
    )?;
    let (primary_gates, sub_gates) = parse_gates(&gates_raw);
    let (primary, sub) = (primary_gates.len(), sub_gates.len());
    if primary != EXPECTED_PRIMARY_GATES || sub != EXPECTED_SUB_GATES {
        return Err(format!(
            ".srx/gates.yaml expected {EXPECTED_PRIMARY_GATES} primary + {EXPECTED_SUB_GATES} sub-gates, got {primary} + {sub}."
        ));
    }
    for gate in primary_gates.iter().chain(&sub_gates) {
        validate_gate(gate)?;
        if !is_safe_evidence_rel(&gate.evidence) {
            return Err(format!(
                ".srx/gates.yaml references unsafe evidence path '{}'.",
                gate.evidence
            ));
        }
        let path = repo_root.join(&gate.evidence);
        let parent_ok = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .is_none_or(|p| fsio::reject_symlink_ancestors(p).is_ok());
        let is_regular = parent_ok
            && fs::symlink_metadata(&path).is_ok_and(|meta| {
                !fsio::is_symlink_or_reparse(&meta) && meta.file_type().is_file()
            });
        if !is_regular {
            return Err(format!(
                ".srx/gates.yaml references missing evidence '{}'.",
                gate.evidence
            ));
        }
        if gate.status == "measured" && LIVE_BACKENDS.contains(&gate.backend.as_str()) {
            let receipt =
                fsio::read_regular_utf8_capped(&path, fsio::MAX_XTASK_FILE_BYTES, &gate.evidence)?;
            validate_receipt(&gate.id, &receipt)?;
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
            "crates/mn-attest/src/spdm.rs",
            &[
                "SPDM_VERSION_1_3",
                "verify_spdm_peripheral_admission",
                "verify_host_and_spdm_peripheral_handshake",
            ],
        ),
        (
            "crates/mn-init/src/lockfile.rs",
            &["FORBIDDEN_LIBRARY_CRATES"],
        ),
    ];

    for (rel, needles) in REQUIREMENTS {
        let path = repo_root.join(rel);
        let text = fsio::read_regular_utf8_capped(&path, fsio::MAX_XTASK_FILE_BYTES, rel)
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
    let raw = fsio::read_regular_utf8_capped(
        &repo_root.join(".srx/allowed_signers"),
        fsio::MAX_XTASK_FILE_BYTES,
        ".srx/allowed_signers",
    )?;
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
    let raw = fsio::read_regular_utf8_capped(
        &repo_root.join("sharbh-binaries.lock"),
        fsio::MAX_XTASK_FILE_BYTES,
        "sharbh-binaries.lock",
    )?;
    validate_lockfile_text(&raw)?;
    check_lock_signature(repo_root)
}

/// Fails unless `sharbh-binaries.lock.sig` signs the lockfile with a key in `allowed_signers`.
///
/// `ssh-keygen` is a second verifier beside the one in `mn-init`; `mn-xtask` has no crates.
fn check_lock_signature(repo_root: &Path) -> Result<(), String> {
    let (lock, _) = fsio::open_regular_nofollow(
        &repo_root.join("sharbh-binaries.lock"),
        Some(fsio::MAX_XTASK_FILE_BYTES),
        "sharbh-binaries.lock",
    )?;
    let out = std::process::Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f", ".srx/allowed_signers"])
        .args(["-I", "sarvex@mandrh", "-n", "file"])
        .args(["-s", "sharbh-binaries.lock.sig"])
        .current_dir(repo_root)
        .stdin(lock)
        .output()
        .map_err(|e| format!("Failed running ssh-keygen: {e}"))?;
    if !out.status.success() {
        let safe_err = sanitize_terminal_text(String::from_utf8_lossy(&out.stderr).trim());
        return Err(format!(
            "sharbh-binaries.lock.sig does not match sharbh-binaries.lock: {safe_err}"
        ));
    }
    Ok(())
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
    if let Ok(meta) = fs::symlink_metadata(&root_manifest) {
        if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            errors.push("Cargo.toml must be a regular non-symlink file.".to_owned());
        } else if let Ok(text) =
            fsio::read_regular_utf8_capped(&root_manifest, fsio::MAX_XTASK_FILE_BYTES, "Cargo.toml")
            && text.contains("sharbh-enterprise")
        {
            errors.push("Prohibited reference to 'sharbh-enterprise' in Cargo.toml.".to_owned());
        }
    }
    let crates_dir = repo_root.join("crates");
    if let Err(err) = fsio::reject_symlink_ancestors(&crates_dir) {
        errors.push(err);
    } else if let Ok(meta) = fs::symlink_metadata(&crates_dir) {
        if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
            errors.push("crates directory must not be a symlink.".to_owned());
        } else {
            let mut visited = 0usize;
            walk_zero_entitlement_rs(repo_root, &crates_dir, 0, &mut visited, &mut errors);
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    Ok(())
}

#[derive(Debug, Default)]
struct Gate {
    id: String,
    status: String,
    backend: String,
    evidence: String,
}

/// Parses `.srx/gates.yaml` into its primary gates and sub-gates.
fn parse_gates(raw: &str) -> (Vec<Gate>, Vec<Gate>) {
    let mut primary = Vec::new();
    let mut sub = Vec::new();
    let mut section: Option<&mut Vec<Gate>> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "primary_gates:" {
            section = Some(&mut primary);
        } else if trimmed == "sub_gates:" {
            section = Some(&mut sub);
        } else if let Some(gates) = section.as_deref_mut()
            && let Some((key, value)) = trimmed.split_once(':')
        {
            let value = value.trim().trim_matches('"').to_owned();
            if key == "- id" {
                gates.push(Gate {
                    id: value,
                    ..Gate::default()
                });
            } else if let Some(gate) = gates.last_mut() {
                match key {
                    "status" => gate.status = value,
                    "backend" => gate.backend = value,
                    "evidence" => gate.evidence = value,
                    _ => {}
                }
            }
        }
    }
    (primary, sub)
}

/// Rejects a status that the declared backend cannot support.
fn validate_gate(gate: &Gate) -> Result<(), String> {
    let Gate {
        id,
        status,
        backend,
        ..
    } = gate;
    if !GATE_STATUSES.contains(&status.as_str()) {
        return Err(format!("Gate {id} has unknown status '{status}'."));
    }
    if !GATE_BACKENDS.contains(&backend.as_str()) {
        return Err(format!("Gate {id} has unknown backend '{backend}'."));
    }
    if status == "modelled" && backend != "model" {
        return Err(format!(
            "Gate {id} is modelled, so its backend must be 'model'."
        ));
    }
    let native_ok = backend == "native" && NATIVE_GATES.contains(&id.as_str());
    if status == "measured" && !native_ok && !LIVE_BACKENDS.contains(&backend.as_str()) {
        return Err(format!(
            "Gate {id} cannot be measured on backend '{backend}'; it needs firmware or hardware."
        ));
    }
    Ok(())
}

/// A live receipt must name where and with what the measurement ran.
fn validate_receipt(id: &str, receipt: &str) -> Result<(), String> {
    for field in ["Host", "Kernel", "Tools"] {
        let marker = format!("**{field}:**");
        let filled = receipt.lines().any(|line| {
            line.split_once(&marker)
                .is_some_and(|(_, value)| !value.trim().is_empty())
        });
        if !filled {
            return Err(format!("Gate {id} receipt is missing '{marker}'."));
        }
    }
    Ok(())
}

fn walk_zero_entitlement_rs(
    repo_root: &Path,
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    errors: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH || *visited >= MAX_WALK_ENTRIES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        if *visited >= MAX_WALK_ENTRIES {
            break;
        }
        *visited += 1;
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if fsio::is_symlink_or_reparse(&meta) {
            continue;
        }
        if meta.file_type().is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "target" || name == ".git" {
                continue;
            }
            walk_zero_entitlement_rs(repo_root, &path, depth + 1, visited, errors);
        } else if meta.file_type().is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
        {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if rel == "crates/mn-xtask/src/gates.rs" {
                continue;
            }
            if let Ok(text) =
                fsio::read_regular_utf8_capped(&path, fsio::MAX_XTASK_FILE_BYTES, &rel)
            {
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

#[cfg(test)]
mod gate_status_tests {
    use super::{Gate, parse_gates, validate_gate, validate_receipt};

    fn gate(id: &str, status: &str, backend: &str) -> Gate {
        Gate {
            id: id.to_owned(),
            status: status.to_owned(),
            backend: backend.to_owned(),
            evidence: "plan/X.md".to_owned(),
        }
    }

    #[test]
    fn measured_needs_a_live_backend_on_platform_gates() {
        assert!(validate_gate(&gate("MN-1.1", "measured", "model")).is_err());
        assert!(validate_gate(&gate("MN-1.1", "measured", "native")).is_err());
        assert!(validate_gate(&gate("MN-1.1", "measured", "firmware")).is_ok());
        assert!(validate_gate(&gate("MN-1", "measured", "hardware")).is_ok());
        assert!(validate_gate(&gate("MN-1.1", "modelled", "model")).is_ok());
    }

    #[test]
    fn portable_gates_may_be_measured_natively() {
        for id in ["MN-0", "MN-0.1", "MN-3.1"] {
            assert!(
                validate_gate(&gate(id, "measured", "native")).is_ok(),
                "{id}"
            );
            assert!(
                validate_gate(&gate(id, "measured", "model")).is_err(),
                "{id}"
            );
        }
    }

    #[test]
    fn rejects_unknown_or_inconsistent_values() {
        assert!(validate_gate(&gate("MN-1", "done", "model")).is_err());
        assert!(validate_gate(&gate("MN-1", "scaffold", "mock")).is_err());
        assert!(validate_gate(&gate("MN-1", "scaffold", "")).is_err());
        assert!(validate_gate(&gate("MN-1", "modelled", "hardware")).is_err());
    }

    #[test]
    fn live_receipt_names_host_kernel_and_tools() {
        let ok = "* **Host:** `lab-1`\n* **Kernel:** `6.12`\n* **Tools:** `swtpm 0.10`\n";
        assert!(validate_receipt("MN-1", ok).is_ok());
        for field in ["Host", "Kernel", "Tools"] {
            let missing = ok.replace(&format!("**{field}:**"), "**Other:**");
            assert!(validate_receipt("MN-1", &missing).is_err(), "{field}");
        }
        assert!(
            validate_receipt("MN-1", "* **Host:**\n* **Kernel:** x\n* **Tools:** y\n").is_err()
        );
    }

    #[test]
    fn repository_gates_are_honest() -> Result<(), String> {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .ok_or("missing repo root")?;
        let raw = std::fs::read_to_string(repo_root.join(".srx/gates.yaml"))
            .map_err(|e| e.to_string())?;
        let (primary, sub) = parse_gates(&raw);
        assert_eq!((primary.len(), sub.len()), (4, 8));
        primary.iter().chain(&sub).try_for_each(validate_gate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_signature_check_fails_on_a_tampered_or_unsigned_lock() -> Result<(), String> {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        check_lock_signature(&repo)?;

        let dir = std::env::temp_dir().join(format!("mn-lock-signature-{}", std::process::id()));
        let io = |e: std::io::Error| e.to_string();
        fs::create_dir_all(dir.join(".srx")).map_err(io)?;
        for name in [
            "sharbh-binaries.lock",
            "sharbh-binaries.lock.sig",
            ".srx/allowed_signers",
        ] {
            fs::copy(repo.join(name), dir.join(name)).map_err(io)?;
        }
        check_lock_signature(&dir)?;

        let lock = dir.join("sharbh-binaries.lock");
        let mut text = fs::read_to_string(&lock).map_err(io)?;
        text.push_str("# appended\n");
        fs::write(&lock, text).map_err(io)?;
        assert!(check_lock_signature(&dir).is_err(), "tampered lock passed");

        fs::remove_file(dir.join("sharbh-binaries.lock.sig")).map_err(io)?;
        assert!(check_lock_signature(&dir).is_err(), "unsigned lock passed");
        fs::remove_dir_all(&dir).map_err(io)
    }

    #[test]
    fn is_safe_evidence_rel_accepts_normal_and_rejects_traversal() {
        assert!(super::is_safe_evidence_rel("plan/MN0_RESULTS.md"));
        for bad in ["", "/etc/hosts", "../escape.md", "./a.md", "plan\\a.md"] {
            assert!(
                !super::is_safe_evidence_rel(bad),
                "expected reject: {bad:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn zero_entitlement_boundary_rejects_symlinked_crates_or_manifest() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("mn-ze-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_crates = base.join("real-crates");
        fs::create_dir_all(&real_crates).map_err(|e| e.to_string())?;
        let real_toml = base.join("real-Cargo.toml");
        fs::write(&real_toml, "[workspace]\nmembers = []\n").map_err(|e| e.to_string())?;

        let r1 = base.join("r1");
        fs::create_dir_all(&r1).map_err(|e| e.to_string())?;
        symlink(&real_crates, r1.join("crates")).map_err(|e| e.to_string())?;
        assert!(super::check_zero_entitlement_boundary(&r1).is_err());

        let r2 = base.join("r2");
        fs::create_dir_all(&r2).map_err(|e| e.to_string())?;
        symlink(&real_toml, r2.join("Cargo.toml")).map_err(|e| e.to_string())?;
        assert!(super::check_zero_entitlement_boundary(&r2).is_err());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
