//! Runs `cargo deny` on the workspace and on each crate that the workspace excludes.

use crate::fsio;
use crate::terminal::sanitize_terminal_text;
use std::path::Component;
use std::path::Path;
use std::process::Command;

pub fn run(repo_root: &Path) -> Result<(), String> {
    let root = fsio::read_regular_utf8_capped(
        &repo_root.join("Cargo.toml"),
        fsio::MAX_XTASK_FILE_BYTES,
        "Cargo.toml",
    )?;
    let manifests = manifests(&root)?;
    let mut failed = Vec::new();
    for manifest in &manifests {
        println!("cargo deny check: {}", sanitize_terminal_text(manifest));
        let status = Command::new("cargo")
            .args(["deny", "--locked", "--manifest-path", manifest, "check"])
            .current_dir(repo_root)
            .status()
            .map_err(|e| format!("Failed running cargo deny: {e}"))?;
        if !status.success() {
            failed.push(sanitize_terminal_text(manifest));
        }
    }
    if !failed.is_empty() {
        return Err(format!("cargo deny failed for: {}", failed.join(", ")));
    }
    println!("OK: cargo deny passed for {} manifests.", manifests.len());
    Ok(())
}

fn validate_excluded_dir(dir: &str) -> Result<(), String> {
    let safe = sanitize_terminal_text(dir);
    if dir.is_empty()
        || dir.starts_with('/')
        || dir.contains('\\')
        || dir.contains('\0')
        || Path::new(dir)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(format!(
            "Cargo.toml workspace `exclude` entry is unsafe: '{safe}'."
        ));
    }
    Ok(())
}

/// The root manifest plus one manifest for each entry in the workspace `exclude` list.
fn manifests(root_manifest: &str) -> Result<Vec<String>, String> {
    let list = root_manifest
        .split_once("\nexclude = [")
        .and_then(|(_, rest)| rest.split_once(']'))
        .ok_or("Cargo.toml has no closed workspace `exclude` list")?
        .0;
    let mut manifests = vec!["Cargo.toml".to_owned()];
    for line in list.lines() {
        let code = line.split('#').next().unwrap_or_default();
        for dir in code.split('"').skip(1).step_by(2) {
            validate_excluded_dir(dir)?;
            manifests.push(format!("{dir}/Cargo.toml"));
        }
    }
    Ok(manifests)
}

#[cfg(test)]
mod tests {
    use super::manifests;

    #[test]
    fn lists_the_workspace_and_each_excluded_crate() -> Result<(), String> {
        let raw = "[workspace]\nmembers = [\n    \"crates/a\",\n]\nexclude = [\n    \"crates/x\", # tool\n    \"crates/y\",\n]\n\n[workspace.package]\n";
        assert_eq!(
            manifests(raw)?,
            ["Cargo.toml", "crates/x/Cargo.toml", "crates/y/Cargo.toml"]
        );
        assert_eq!(
            manifests("[workspace]\nexclude = [\"crates/z\"]\n")?,
            ["Cargo.toml", "crates/z/Cargo.toml"]
        );
        Ok(())
    }

    #[test]
    fn a_missing_or_unclosed_exclude_list_is_an_error() {
        assert!(manifests("[workspace]\nmembers = []\n").is_err());
        assert!(manifests("[workspace]\nexclude = [\n    \"crates/x\",\n").is_err());
    }

    #[test]
    fn rejects_traversal_absolute_and_backslash_exclude_entries() {
        for bad in [
            "",
            "../evil",
            "crates/../evil",
            "/etc/evil",
            "crates\\evil",
            ".",
        ] {
            let raw = format!("[workspace]\nexclude = [\"{bad}\"]\n");
            assert!(manifests(&raw).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn covers_the_excluded_crates_of_this_repository() -> Result<(), String> {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .ok_or("missing repo root")?;
        let raw =
            std::fs::read_to_string(repo_root.join("Cargo.toml")).map_err(|e| e.to_string())?;
        let list = manifests(&raw)?;
        for name in ["mn-xtask", "mn-site", "mn-k", "mn-flagship-sys"] {
            assert!(
                list.contains(&format!("crates/{name}/Cargo.toml")),
                "{name}"
            );
        }
        for manifest in &list {
            assert!(repo_root.join(manifest).is_file(), "{manifest}");
        }
        Ok(())
    }

    #[test]
    fn license_policy_matches_agents_md() -> Result<(), String> {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .ok_or("missing repo root")?;
        let read = |name: &str| {
            std::fs::read_to_string(repo_root.join(name)).map_err(|e| format!("{name}: {e}"))
        };
        let agents = read("AGENTS.md")?;
        let documented: Vec<&str> = agents
            .lines()
            .find(|line| line.contains("Allow only permissive Cargo dependencies"))
            .ok_or("AGENTS.md has no license allowlist")?
            .split('`')
            .skip(1)
            .step_by(2)
            .collect();
        let deny = read("deny.toml")?;
        let enforced: Vec<&str> = deny
            .split_once("\nallow = [")
            .and_then(|(_, rest)| rest.split_once(']'))
            .ok_or("deny.toml has no license allowlist")?
            .0
            .split('"')
            .skip(1)
            .step_by(2)
            .collect();
        assert_eq!(enforced, documented);
        // The one documented per-crate exception; any other exception fails here.
        let exceptions: Vec<&str> = deny
            .lines()
            .filter(|line| line.starts_with("exceptions"))
            .collect();
        assert_eq!(
            exceptions,
            [r#"exceptions = [{ crate = "unicode-ident", allow = ["Unicode-3.0"] }]"#]
        );
        assert!(!deny.contains("[[licenses.exceptions]]"));
        assert!(
            agents.contains("Allow `Unicode-3.0` only for `unicode-ident`"),
            "AGENTS.md does not document the exception"
        );
        Ok(())
    }
}
