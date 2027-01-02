//! `CHANGELOG.d/` fragment validation and folding into `CHANGELOG.md`.
//!
//! Fragments use the same file name and section rules as `sn-xtask` and `pn-xtask`.
//! Folding prefixes each bullet with its section name and appends it to the current `VERSION` section of `CHANGELOG.md`.

use crate::{fsio, terminal};
use std::fs;
use std::path::{Path, PathBuf};

const FRAGMENT_DIR: &str = "CHANGELOG.d";
const CHANGELOG: &str = "CHANGELOG.md";
const SECTIONS: &[&str] = &["Added", "Changed", "Fixed", "Removed", "Security"];
const MAX_FRAGMENTS: usize = 4_096;

/// Validate pending fragments and the current version heading in `CHANGELOG.md`.
pub fn check(repo_root: &Path) -> Result<(), String> {
    let text = read(repo_root, CHANGELOG)?;
    section_end(&text, &version(repo_root)?)?;
    read(repo_root, &format!("{FRAGMENT_DIR}/README.md"))?;
    let count = load(repo_root)?.len();
    println!("OK: changelog check passed ({count} pending fragment(s)).");
    Ok(())
}

/// Append every fragment bullet to the current version section, then remove the fragments.
pub fn fold(repo_root: &Path) -> Result<(), String> {
    let fragments = load(repo_root)?;
    if fragments.is_empty() {
        println!("OK: changelog fold found 0 fragments (no-op).");
        return Ok(());
    }
    let text = read(repo_root, CHANGELOG)?;
    let end = section_end(&text, &version(repo_root)?)?;
    let mut out = text[..end].trim_end().to_owned();
    out.push('\n');
    for (_, bullets) in &fragments {
        for bullet in bullets {
            out.push_str(&format!("* {bullet}\n"));
        }
    }
    if end < text.len() {
        out.push('\n');
        out.push_str(&text[end..]);
    }
    fsio::write_regular_atomic_nofollow(&repo_root.join(CHANGELOG), out.as_bytes())?;
    for (path, _) in &fragments {
        remove_regular_fragment(path)?;
    }
    println!(
        "OK: changelog fold merged {} fragment(s) into {CHANGELOG}.",
        fragments.len()
    );
    Ok(())
}

fn remove_regular_fragment(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        format!(
            "{CHANGELOG} already holds every fragment, but inspecting '{}' failed: {e}.",
            path.display()
        )
    })?;
    if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing to remove symlink or non-regular fragment '{}'.",
            path.display()
        ));
    }
    fs::remove_file(path).map_err(|e| {
        format!(
            "{CHANGELOG} already holds every fragment, but removal of '{}' failed: {e}. Delete the remaining fragments by hand.",
            path.display()
        )
    })
}

fn read(repo_root: &Path, rel: &str) -> Result<String, String> {
    fsio::read_regular_utf8_capped(&repo_root.join(rel), fsio::MAX_XTASK_FILE_BYTES, rel)
}

fn version(repo_root: &Path) -> Result<String, String> {
    Ok(read(repo_root, "VERSION")?.trim().to_owned())
}

/// Return the byte offset where the section for `version` ends.
fn section_end(text: &str, version: &str) -> Result<usize, String> {
    let heading = format!("## `{version}`");
    let mut offset = 0usize;
    let mut inside = false;
    for line in text.split_inclusive('\n') {
        if line.starts_with("## ") {
            if inside {
                return Ok(offset);
            }
            inside = line
                .strip_prefix(&heading)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace));
        }
        offset += line.len();
    }
    if inside {
        Ok(text.len())
    } else {
        Err(format!("{CHANGELOG} must contain a '{heading}' heading."))
    }
}

fn load(repo_root: &Path) -> Result<Vec<(PathBuf, Vec<String>)>, String> {
    let dir = repo_root.join(FRAGMENT_DIR);
    fsio::verify_existing_real_dir(&dir)?;
    let mut out = Vec::new();
    for (idx, entry) in fs::read_dir(&dir)
        .map_err(|e| format!("Failed reading {FRAGMENT_DIR}: {e}"))?
        .enumerate()
    {
        if idx >= MAX_FRAGMENTS {
            return Err(format!("{FRAGMENT_DIR} exceeds {MAX_FRAGMENTS} entries."));
        }
        let entry = entry.map_err(|e| format!("Failed reading {FRAGMENT_DIR}: {e}"))?;
        let raw_name = entry.file_name();
        let name = raw_name.to_string_lossy();
        if name == "README.md" || !name.ends_with(".md") {
            continue;
        }
        let rel = format!("{FRAGMENT_DIR}/{}", terminal::sanitize_terminal_text(&name));
        if !is_valid_name(&name) {
            return Err(format!("{rel}: name must match YYYYMMDD-<slug>.md."));
        }
        let path = entry.path();
        let body = fsio::read_regular_utf8_capped(&path, fsio::MAX_XTASK_FILE_BYTES, &rel)?;
        let bullets = parse(&body).map_err(|e| format!("{rel}: {e}"))?;
        out.push((path, bullets));
    }
    out.sort();
    Ok(out)
}

fn is_valid_name(name: &str) -> bool {
    let Some((date, slug)) = name.strip_suffix(".md").and_then(|s| s.split_once('-')) else {
        return false;
    };
    let in_range = |range: std::ops::Range<usize>, low: u32, high: u32| {
        date.get(range)
            .and_then(|s| s.parse::<u32>().ok())
            .is_some_and(|v| (low..=high).contains(&v))
    };
    date.len() == 8
        && date.bytes().all(|b| b.is_ascii_digit())
        && in_range(0..4, 2000, 2100)
        && in_range(4..6, 1, 12)
        && in_range(6..8, 1, 31)
        && !slug.is_empty()
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn parse(body: &str) -> Result<Vec<String>, String> {
    if body.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || terminal::is_invisible_or_bidi(c)
    }) {
        return Err("contains a control or invisible character.".to_owned());
    }
    let mut section: Option<&str> = None;
    let mut bullets = Vec::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix("### ") {
            section = SECTIONS.iter().copied().find(|s| *s == name.trim());
            if section.is_none() {
                return Err(format!("section must be one of: {}.", SECTIONS.join(", ")));
            }
        } else if let Some(item) = line.strip_prefix("* ").or_else(|| line.strip_prefix("- ")) {
            let Some(section) = section else {
                return Err("bullet appears before a '### <Section>' heading.".to_owned());
            };
            bullets.push(format!("**{section}:** {}", item.trim()));
        } else {
            return Err("each line must be a '### <Section>' heading or one bullet.".to_owned());
        }
    }
    if bullets.is_empty() {
        return Err("add at least one bullet.".to_owned());
    }
    Ok(bullets)
}

#[cfg(test)]
mod tests {
    use super::{check, fold, is_valid_name, parse};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_repo(changelog: &str) -> Result<PathBuf, String> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mn-changelog-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("CHANGELOG.d")).map_err(|e| e.to_string())?;
        for (rel, text) in [
            ("VERSION", "0.0.1\n"),
            ("CHANGELOG.md", changelog),
            ("CHANGELOG.d/README.md", "# Fragments\n"),
        ] {
            fs::write(dir.join(rel), text).map_err(|e| e.to_string())?;
        }
        Ok(dir)
    }

    #[test]
    fn fold_appends_to_the_current_version_section_only() -> Result<(), String> {
        let dir =
            temp_repo("# Log\n\n## `0.0.1` — 2026-12-26\n\n* One.\n\n## `0.0.0`\n\n* Old.\n")?;
        let fragment = dir.join("CHANGELOG.d/20270101-two.md");
        fs::write(
            &fragment,
            "### Added\n\n* Two.\n\n### Security\n\n* Three.\n",
        )
        .map_err(|e| e.to_string())?;
        check(&dir)?;
        fold(&dir)?;
        let text = fs::read_to_string(dir.join("CHANGELOG.md")).map_err(|e| e.to_string())?;
        assert_eq!(
            text,
            "# Log\n\n## `0.0.1` — 2026-12-26\n\n* One.\n* **Added:** Two.\n* **Security:** Three.\n\n## `0.0.0`\n\n* Old.\n"
        );
        assert!(!fragment.exists());
        fold(&dir)?;
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn check_rejects_missing_version_heading_and_bad_fragment() -> Result<(), String> {
        let dir = temp_repo("# Log\n\n## `0.0.10`\n")?;
        assert!(check(&dir).is_err());
        fs::write(dir.join("CHANGELOG.md"), "## `0.0.1`\n").map_err(|e| e.to_string())?;
        check(&dir)?;
        fs::write(dir.join("CHANGELOG.d/20270101-x.md"), "* No section.\n")
            .map_err(|e| e.to_string())?;
        assert!(check(&dir).is_err());
        assert!(fold(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn validates_names_and_bodies() {
        assert!(is_valid_name("20270101-agent-doors.md"));
        for bad in [
            "agent.md",
            "20271301-x.md",
            "20270101-.md",
            "20270101-Up.md",
            "2027011-x.md",
        ] {
            assert!(!is_valid_name(bad), "{bad}");
        }
        assert!(parse("### Added\n\n* Ok.\n").is_ok());
        for bad in [
            "### Other\n* x\n",
            "### Added\n",
            "### Added\nprose\n",
            "### Added\n* a\u{202E}\n",
        ] {
            assert!(parse(bad).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn remove_regular_fragment_rejects_symlink_and_removes_file() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("mn-changelog-rm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let target = dir.join("target.md");
        let link = dir.join("link.md");
        fs::write(&target, b"keep").map_err(|e| e.to_string())?;
        symlink(&target, &link).map_err(|e| e.to_string())?;

        assert!(super::remove_regular_fragment(&link).is_err());
        assert_eq!(fs::read(&target).map_err(|e| e.to_string())?, b"keep");

        super::remove_regular_fragment(&target)?;
        assert!(!target.exists());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
