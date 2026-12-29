//! Static `#![no_std]` stable-Rust Ring-0 and zero-Track-A boundary verifier (`MN-3.1`).

use std::fs;
use std::path::Path;

const MAX_WALK_DEPTH: usize = 64;
const FORBIDDEN_TRACK_DEPS: &[&str] = &["sharbh", "srx-", "shulni", "prangri"];

/// Runs all static `MN-3.1` boundary checks against `repo_root`.
pub fn check_ring0_boundary(repo_root: &Path) -> Result<(), String> {
    let mut errors = Vec::new();
    check_no_std_source(repo_root, "crates/mn-abi/src/lib.rs", &mut errors);
    check_no_std_source(repo_root, "crates/mn-sim/src/lib.rs", &mut errors);
    check_no_std_source(repo_root, "crates/mn-k/src/lib.rs", &mut errors);
    check_ring0_manifests(repo_root, &mut errors);
    check_workspace_root_manifest(repo_root, &mut errors);

    let crates_dir = repo_root.join("crates");
    if crates_dir.is_dir() {
        scan_crates_dir(repo_root, &crates_dir, 0, &mut errors);
    } else {
        errors.push("Missing crates/ directory.".to_owned());
    }

    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    println!(
        "OK: ring0-check passed (#![no_std] mn-abi/mn-sim/mn-k, stable Rust, Apache-2.0, zero Track A/Shulni edges)."
    );
    Ok(())
}

fn check_no_std_source(repo_root: &Path, rel: &str, errors: &mut Vec<String>) {
    let path = repo_root.join(rel);
    let Ok(raw) = fs::read_to_string(&path) else {
        errors.push(format!("Missing required #![no_std] crate file '{rel}'."));
        return;
    };
    let prod = raw.split("#[cfg(test)]").next().unwrap_or(&raw);
    if !prod.contains("#![no_std]") {
        errors.push(format!("'{rel}' must declare #![no_std]."));
    }
    if prod.contains("std::") || prod.contains("extern crate std") {
        errors.push(format!(
            "'{rel}' references std outside #[cfg(test)]; Ring-0 core must remain #![no_std]."
        ));
    }
}

fn check_ring0_manifests(repo_root: &Path, errors: &mut Vec<String>) {
    if let Ok(abi_toml) = fs::read_to_string(repo_root.join("crates/mn-abi/Cargo.toml")) {
        let deps = extract_dependency_lines(&abi_toml);
        if !deps.is_empty() {
            errors.push("crates/mn-abi/Cargo.toml must have zero dependencies.".to_owned());
        }
    } else {
        errors.push("Missing crates/mn-abi/Cargo.toml.".to_owned());
    }

    if let Ok(sim_toml) = fs::read_to_string(repo_root.join("crates/mn-sim/Cargo.toml")) {
        let deps = extract_dependency_lines(&sim_toml);
        for dep in deps {
            if !dep.starts_with("mn-abi") {
                errors.push(format!(
                    "crates/mn-sim/Cargo.toml must depend only on mn-abi, found '{dep}'."
                ));
            }
        }
    } else {
        errors.push("Missing crates/mn-sim/Cargo.toml.".to_owned());
    }
}

fn check_workspace_root_manifest(repo_root: &Path, errors: &mut Vec<String>) {
    let Ok(raw) = fs::read_to_string(repo_root.join("Cargo.toml")) else {
        errors.push("Missing root Cargo.toml.".to_owned());
        return;
    };
    if !raw.contains("unsafe_code = \"forbid\"") {
        errors.push("Root Cargo.toml must set unsafe_code = \"forbid\".".to_owned());
    }
    if !raw.contains("license = \"Apache-2.0\"") {
        errors.push("Root Cargo.toml must set license = \"Apache-2.0\".".to_owned());
    }
    check_manifest_deps("Cargo.toml", &raw, errors);
}

fn scan_crates_dir(root: &Path, dir: &Path, depth: usize, errors: &mut Vec<String>) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let nightly_attr = concat!("#![", "feature(");
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name == "target" || name == ".git" {
                continue;
            }
            scan_crates_dir(root, &path, depth + 1, errors);
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if path.extension().and_then(|e| e.to_str()) == Some("sn") {
            errors.push(format!(
                "Forbidden Shulni source '{rel}' under crates/ (ADR-0009 Decision #1)."
            ));
            continue;
        }
        if name == "Cargo.toml"
            && let Ok(raw) = fs::read_to_string(&path)
        {
            check_manifest_deps(&rel, &raw, errors);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(raw) = fs::read_to_string(&path)
        {
            for (idx, line) in raw.lines().enumerate() {
                if line.trim_start().starts_with(nightly_attr) {
                    errors.push(format!(
                        "Forbidden nightly attribute in '{rel}' line {}.",
                        idx + 1
                    ));
                }
            }
        }
    }
}

fn extract_dependency_lines(manifest: &str) -> Vec<String> {
    let mut in_deps = false;
    let mut out = Vec::new();
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(hdr) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let h = hdr.trim();
            in_deps = h == "dependencies"
                || h == "dev-dependencies"
                || h == "build-dependencies"
                || h == "workspace.dependencies"
                || h.ends_with(".dependencies")
                || h.ends_with(".dev-dependencies")
                || h.ends_with(".build-dependencies");
            continue;
        }
        if in_deps {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn check_manifest_deps(rel: &str, manifest: &str, errors: &mut Vec<String>) {
    for dep in extract_dependency_lines(manifest) {
        let lower = dep.to_ascii_lowercase();
        for &banned in FORBIDDEN_TRACK_DEPS {
            if lower.contains(banned) {
                if banned == "prangri"
                    && rel == "crates/mn-site/Cargo.toml"
                    && lower.contains("pn-web")
                {
                    continue;
                }
                errors.push(format!(
                    "Forbidden cross-repo dependency edge '{banned}' in '{rel}': {dep}"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_root(tag: &str) -> std::path::PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("mn-ring0-check-{tag}-{ns}"))
    }

    #[test]
    fn rejects_missing_no_std_nightly_attr_and_track_a_dep() -> Result<(), String> {
        let root = tmp_root("bad");
        fs::create_dir_all(root.join("crates/mn-abi/src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("crates/mn-sim/src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("crates/mn-k/src")).map_err(|e| e.to_string())?;
        fs::write(
            root.join("Cargo.toml"),
            "[workspace.package]\nlicense = \"Apache-2.0\"\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            root.join("crates/mn-abi/Cargo.toml"),
            "[package]\nname = \"mn-abi\"\n[dependencies]\nsrx-proto = \"0.0.1\"\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            root.join("crates/mn-abi/src/lib.rs"),
            "pub fn bad() { let _ = std::mem::size_of::<u8>(); }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            root.join("crates/mn-sim/Cargo.toml"),
            "[package]\nname = \"mn-sim\"\n[dependencies]\nmn-abi = { path = \"../mn-abi\" }\n",
        )
        .map_err(|e| e.to_string())?;
        let nightly_line = format!("{}foo)]\n#![no_std]\n", concat!("#![", "feature("));
        fs::write(root.join("crates/mn-sim/src/lib.rs"), nightly_line)
            .map_err(|e| e.to_string())?;
        fs::write(root.join("crates/mn-sim/kernel.sn"), "fn main() {}\n")
            .map_err(|e| e.to_string())?;
        fs::write(root.join("crates/mn-k/src/lib.rs"), "#![no_std]\n")
            .map_err(|e| e.to_string())?;

        let err = check_ring0_boundary(&root).err().unwrap_or_default();
        assert!(err.contains("#![no_std]"));
        assert!(err.contains("zero dependencies"));
        assert!(err.contains("srx-"));
        assert!(err.contains("nightly attribute"));
        assert!(err.contains("Forbidden Shulni source"));

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn passes_clean_minimal_ring0_layout() -> Result<(), String> {
        let root = tmp_root("ok");
        fs::create_dir_all(root.join("crates/mn-abi/src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("crates/mn-sim/src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("crates/mn-k/src")).map_err(|e| e.to_string())?;
        fs::write(
            root.join("Cargo.toml"),
            "[workspace.package]\nlicense = \"Apache-2.0\"\nrepository = \"https://github.com/Tantrh/mandrh\"\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            root.join("crates/mn-abi/Cargo.toml"),
            "[package]\nname = \"mn-abi\"\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(root.join("crates/mn-abi/src/lib.rs"), "#![no_std]\n")
            .map_err(|e| e.to_string())?;
        fs::write(
            root.join("crates/mn-sim/Cargo.toml"),
            "[package]\nname = \"mn-sim\"\n[dependencies]\nmn-abi = { path = \"../mn-abi\" }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(root.join("crates/mn-sim/src/lib.rs"), "#![no_std]\n")
            .map_err(|e| e.to_string())?;
        fs::write(root.join("crates/mn-k/src/lib.rs"), "#![no_std]\n")
            .map_err(|e| e.to_string())?;

        let res = check_ring0_boundary(&root);
        let _ = fs::remove_dir_all(&root);
        res
    }

    #[test]
    fn allows_prangri_pn_web_only_in_mn_site_manifest() {
        let mut site_ok = Vec::new();
        check_manifest_deps(
            "crates/mn-site/Cargo.toml",
            "[dependencies]\npn-web = { git = \"https://github.com/Tantrh/prangri\", rev = \"47c807a4\" }\n",
            &mut site_ok,
        );
        assert!(
            site_ok.is_empty(),
            "expected site pn-web allowed: {site_ok:?}"
        );

        let mut site_srx = Vec::new();
        check_manifest_deps(
            "crates/mn-site/Cargo.toml",
            "[dependencies]\nsrx-proto = \"0.0.1\"\n",
            &mut site_srx,
        );
        assert_eq!(site_srx.len(), 1);
        assert!(site_srx[0].contains("srx-"));

        let mut vmm_bad = Vec::new();
        check_manifest_deps(
            "crates/mn-vmm/Cargo.toml",
            "[dependencies]\npn-web = { git = \"https://github.com/Tantrh/prangri\", rev = \"47c807a4\" }\n",
            &mut vmm_bad,
        );
        assert_eq!(vmm_bad.len(), 1);
        assert!(vmm_bad[0].contains("prangri"));
    }
}
