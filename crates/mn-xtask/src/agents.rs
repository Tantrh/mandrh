//! Local zero-dependency `agents render|check` backed by shared `agents_core`.

use std::fs;
use std::path::Path;

use crate::agents_core::{self, RepoConfig};
use crate::fsio;

/// Locked SHA-256 of `agents_core.rs`.
#[cfg(test)]
const EXPECTED_AGENTS_CORE_SHA256: &str =
    "5b72145e856020b656c6bcc32184c302be350e9f217f86a0267c2349530c4be3";

const CONFIG: RepoConfig = RepoConfig {
    rule_stem: "mandrh",
    cursor_desc: "Canonical Mandrh workspace rules",
};

/// Front-doors that every Tantrh repository ships. Keep this list equal to `.agents/doors/`.
const REQUIRED_DOORS: &[&str] = &[
    "brainstorm",
    "check",
    "fix",
    "hyperplan",
    "land",
    "map",
    "onboard",
    "promote",
    "report",
    "review",
    "scout",
    "ship",
    "spec",
    "start",
    "triage",
];

/// Render rules, front-doors, skills, and hook configs for the seven agent runtimes.
pub fn render(repo_root: &Path) -> Result<(), String> {
    check_sources(repo_root)?;
    agents_core::render(repo_root, CONFIG)
}

/// Verify projected agent files match canonical `.agents/` sources.
pub fn check(repo_root: &Path) -> Result<(), String> {
    check_sources(repo_root)?;
    agents_core::check(repo_root, CONFIG)
}

fn check_sources(repo_root: &Path) -> Result<(), String> {
    fsio::verify_existing_real_dir(&repo_root.join(".agents/doors"))?;
    for door in REQUIRED_DOORS {
        let rel = format!(".agents/doors/{door}.md");
        let is_file = fs::symlink_metadata(repo_root.join(&rel))
            .is_ok_and(|m| !fsio::is_symlink_or_reparse(&m) && m.file_type().is_file());
        if !is_file {
            return Err(format!("Missing required front-door '{rel}'."));
        }
    }
    let readme_rel = ".agents/README.md";
    let readme = fsio::read_regular_utf8_capped(
        &repo_root.join(readme_rel),
        fsio::MAX_XTASK_FILE_BYTES,
        readme_rel,
    )?;
    for door in REQUIRED_DOORS {
        if !readme.contains(&format!("(`/{door}`)")) {
            return Err(format!("{readme_rel} does not list front-door '/{door}'."));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{EXPECTED_AGENTS_CORE_SHA256, REQUIRED_DOORS, check, render};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_repo() -> Result<PathBuf, String> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mn-agents-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".agents/rules")).map_err(|e| e.to_string())?;
        fs::create_dir_all(dir.join(".agents/doors")).map_err(|e| e.to_string())?;
        fs::write(dir.join(".agents/rules/mandrh.md"), "# Rules\n").map_err(|e| e.to_string())?;
        let mut readme = String::new();
        for slug in REQUIRED_DOORS {
            readme.push_str(&format!("* (`/{slug}`)\n"));
            fs::write(
                dir.join(format!(".agents/doors/{slug}.md")),
                format!("---\ndescription: {slug} door.\nmanual: true\n---\n\nRun {slug}.\n"),
            )
            .map_err(|e| e.to_string())?;
        }
        fs::write(dir.join(".agents/README.md"), readme).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    #[test]
    fn agents_core_digest_matches_locked_hash() {
        let actual = crate::sha256::sha256_hex(include_bytes!("agents_core.rs"));
        assert_eq!(actual, EXPECTED_AGENTS_CORE_SHA256);
    }

    #[test]
    fn render_projects_every_door_to_every_runtime() -> Result<(), String> {
        let dir = temp_repo()?;
        render(&dir)?;
        check(&dir)?;
        for slug in REQUIRED_DOORS {
            for rel in [
                format!(".agents/skills/{slug}/SKILL.md"),
                format!(".claude/commands/{slug}.md"),
                format!(".cursor/commands/{slug}.md"),
                format!(".gemini/commands/{slug}.toml"),
                format!(".grok/commands/{slug}.md"),
                format!(".opencode/commands/{slug}.md"),
            ] {
                assert!(dir.join(&rel).is_file(), "missing {rel}");
            }
        }
        for rel in [
            "AGENTS.md",
            "GEMINI.md",
            ".claude/settings.json",
            ".codex/hooks.json",
            ".cursor/hooks.json",
            ".gemini/settings.json",
            ".grok/hooks/pre-tool.json",
        ] {
            assert!(dir.join(rel).is_file(), "missing {rel}");
        }
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn check_rejects_missing_door_and_unlisted_door() -> Result<(), String> {
        let dir = temp_repo()?;
        render(&dir)?;
        let readme = dir.join(".agents/README.md");
        let listed = fs::read_to_string(&readme).map_err(|e| e.to_string())?;
        fs::write(&readme, listed.replace("(`/fix`)", "")).map_err(|e| e.to_string())?;
        assert!(check(&dir).is_err_and(|e| e.contains("/fix")));
        fs::write(&readme, listed).map_err(|e| e.to_string())?;
        fs::remove_file(dir.join(".agents/doors/ship.md")).map_err(|e| e.to_string())?;
        assert!(check(&dir).is_err_and(|e| e.contains("ship.md")));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_doors() -> Result<(), String> {
        use std::os::unix::fs::symlink;
        let dir = temp_repo()?;
        let outside = dir.join("outside.md");
        fs::write(&outside, "---\ndescription: x.\n---\n\nbody.\n").map_err(|e| e.to_string())?;
        symlink(&outside, dir.join(".agents/doors/evil.md")).map_err(|e| e.to_string())?;
        assert!(render(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
