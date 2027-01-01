//! Project canonical `.agents/` rules and front-doors onto Grok and related surfaces.

use crate::fsio;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const RULE_STEM: &str = "mandrh";
const CURSOR_DESC: &str = "Canonical Mandrh workspace rules";
const GENERATED_MARKER: &str = "<!-- mn:door:generated -->";
const REQUIRED_DOORS: &[&str] = &["land", "onboard", "start"];
const GROK_RULE_BODY: &str = "\
# Mandrh Grok Rules

* **Author:** `sarvex` (`sarvex@tantrh.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

* Follow `AGENTS.md` for Mandrh workspace rules.
* Use `/onboard`, `/start`, and `/land` for the canonical front-doors.
* Work only in a dedicated detached worktree from `origin/main`.
* Do not create or push a branch.
* Land finished work on `origin/main`.
* Edit `.agents/` and run `cargo xtask agents render` after agent-instruction changes.
* Run `cargo xtask agents check` before you land work.
";

#[derive(Clone, Debug, PartialEq, Eq)]
struct Door {
    slug: String,
    description: String,
    manual: bool,
    body: String,
}

/// Render Grok, Cursor, `AGENTS.md`, and `GEMINI.md` projections from `.agents/`.
pub fn render(repo_root: &Path) -> Result<(), String> {
    let projections = build_projections(repo_root)?;
    let count = projections.len();
    for (rel, content) in projections {
        write_file(&repo_root.join(&rel), &content)?;
    }
    println!("OK: rendered {count} agent projection files.");
    Ok(())
}

/// Verify projected agent files match canonical `.agents/` sources.
pub fn check(repo_root: &Path) -> Result<(), String> {
    let projections = build_projections(repo_root)?;
    let expected: BTreeSet<PathBuf> = projections.iter().map(|(p, _)| p.clone()).collect();
    let mut drift = Vec::new();

    for (rel, want) in &projections {
        let rel_s = rel.display().to_string();
        match fsio::read_regular_utf8_capped(
            &repo_root.join(rel),
            fsio::MAX_XTASK_FILE_BYTES,
            &rel_s,
        ) {
            Ok(actual) if actual == *want => {}
            Ok(_) => drift.push(format!("{} (content drift)", rel.display())),
            Err(_) => drift.push(format!("{} (missing or unreadable)", rel.display())),
        }
    }

    for dir_rel in [
        ".agents/commands",
        ".agents/skills",
        ".cursor/commands",
        ".grok/commands",
    ] {
        collect_stale(repo_root, dir_rel, &expected, &mut drift)?;
    }

    if !drift.is_empty() {
        return Err(format!(
            "Agent projection drift detected ({}): {}. Run `cargo xtask agents render`.",
            drift.len(),
            drift.join(", ")
        ));
    }
    println!(
        "OK: agents check passed ({} Grok and related projection files match `.agents/`).",
        projections.len()
    );
    Ok(())
}

fn build_projections(repo_root: &Path) -> Result<Vec<(PathBuf, String)>, String> {
    let rule_rel = format!(".agents/rules/{RULE_STEM}.md");
    let rule_body = normalize(&read_required(repo_root, &rule_rel)?);
    if !rule_body.contains("ASD-STE100 Issue 9") {
        return Err(format!("{rule_rel} missing ASD-STE100 Issue 9 header."));
    }
    let doors = load_doors(repo_root)?;
    let grok_rule = GROK_RULE_BODY.to_owned();
    let cursor_rule =
        format!("---\ndescription: {CURSOR_DESC}\nalwaysApply: true\n---\n\n{grok_rule}");

    let mut out = vec![
        (PathBuf::from("AGENTS.md"), rule_body.clone()),
        (PathBuf::from("GEMINI.md"), rule_body),
        (
            PathBuf::from(format!(".grok/rules/{RULE_STEM}.md")),
            grok_rule,
        ),
        (
            PathBuf::from(format!(".cursor/rules/{RULE_STEM}.mdc")),
            cursor_rule,
        ),
    ];

    for door in &doors {
        let desc = escape_double_quoted(&door.description);
        let disable = if door.manual {
            "disable-model-invocation: true\n"
        } else {
            ""
        };
        let command = format!(
            "---\ndescription: \"{desc}\"\n---\n\n{}\n\n{GENERATED_MARKER}\n",
            door.body
        );
        let skill = format!(
            "---\nname: {}\ndescription: \"{desc}\"\n{disable}---\n\n{}\n\n{GENERATED_MARKER}\n",
            door.slug, door.body
        );
        out.push((
            PathBuf::from(format!(".agents/skills/{}/SKILL.md", door.slug)),
            skill,
        ));
        out.push((
            PathBuf::from(format!(".agents/commands/{}.md", door.slug)),
            command.clone(),
        ));
        out.push((
            PathBuf::from(format!(".grok/commands/{}.md", door.slug)),
            command.clone(),
        ));
        out.push((
            PathBuf::from(format!(".cursor/commands/{}.md", door.slug)),
            command,
        ));
    }

    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn load_doors(repo_root: &Path) -> Result<Vec<Door>, String> {
    let dir = repo_root.join(".agents/doors");
    fsio::verify_existing_real_dir(&dir)?;
    let entries = fs::read_dir(&dir).map_err(|e| format!("Failed reading .agents/doors: {e}"))?;
    let mut doors = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let slug = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("Invalid door file name '{}'.", path.display()))?
            .to_owned();
        if !is_valid_slug(&slug) {
            return Err(format!("Invalid door slug '{slug}'."));
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed inspecting '{}': {e}", path.display()))?;
        if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(format!("Door '{slug}' must be a regular non-symlink file."));
        }
        let raw = fsio::read_regular_utf8_capped(&path, fsio::MAX_XTASK_FILE_BYTES, &slug)?;
        doors.push(parse_door(&slug, &normalize(&raw))?);
    }
    doors.sort_by(|a, b| a.slug.cmp(&b.slug));
    let found: BTreeSet<&str> = doors.iter().map(|d| d.slug.as_str()).collect();
    for required in REQUIRED_DOORS {
        if !found.contains(required) {
            return Err(format!(
                "Missing required front-door '.agents/doors/{required}.md'."
            ));
        }
    }
    Ok(doors)
}

fn parse_door(slug: &str, raw: &str) -> Result<Door, String> {
    let rest = raw
        .strip_prefix("---\n")
        .ok_or_else(|| format!("Door '{slug}' missing YAML frontmatter."))?;
    let (front, body) = rest
        .split_once("\n---\n")
        .ok_or_else(|| format!("Door '{slug}' missing frontmatter terminator."))?;
    let mut description = String::new();
    let mut manual = false;
    for line in front.lines() {
        if let Some(value) = line.strip_prefix("description:") {
            description = unquote(value.trim());
        } else if let Some(value) = line.strip_prefix("manual:") {
            manual = value.trim() == "true";
        }
    }
    if description.is_empty() {
        return Err(format!("Door '{slug}' missing description."));
    }
    Ok(Door {
        slug: slug.to_owned(),
        description,
        manual,
        body: body.trim().to_owned(),
    })
}

fn collect_stale(
    repo_root: &Path,
    dir_rel: &str,
    expected: &BTreeSet<PathBuf>,
    drift: &mut Vec<String>,
) -> Result<(), String> {
    let dir = repo_root.join(dir_rel);
    let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
        return Ok(());
    };
    if fsio::is_symlink_or_reparse(&dir_meta) || !dir_meta.file_type().is_dir() {
        drift.push(format!("{dir_rel} (symlink or non-directory)"));
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if fsio::is_symlink_or_reparse(&meta) {
            let rel = PathBuf::from(dir_rel).join(entry.file_name());
            drift.push(format!("{} (symlink)", rel.display()));
            continue;
        }
        if meta.file_type().is_dir() {
            let skill = PathBuf::from(dir_rel)
                .join(entry.file_name())
                .join("SKILL.md");
            if expected.contains(&skill) {
                continue;
            }
            let skill_s = skill.display().to_string();
            if let Ok(content) = fsio::read_regular_utf8_capped(
                &repo_root.join(&skill),
                fsio::MAX_XTASK_FILE_BYTES,
                &skill_s,
            ) && content.contains(GENERATED_MARKER)
            {
                drift.push(format!("{} (stale generated door)", skill.display()));
            }
            continue;
        }
        let rel = PathBuf::from(dir_rel).join(entry.file_name());
        if expected.contains(&rel) {
            continue;
        }
        let rel_s = rel.display().to_string();
        if let Ok(content) =
            fsio::read_regular_utf8_capped(&path, fsio::MAX_XTASK_FILE_BYTES, &rel_s)
            && content.contains(GENERATED_MARKER)
        {
            drift.push(format!("{} (stale generated door)", rel.display()));
        }
    }
    Ok(())
}

fn read_required(repo_root: &Path, rel: &str) -> Result<String, String> {
    fsio::read_regular_utf8_capped(&repo_root.join(rel), fsio::MAX_XTASK_FILE_BYTES, rel)
}

fn write_file(path: &Path, content: &str) -> Result<(), String> {
    fsio::write_regular_atomic_nofollow(path, content.as_bytes())
}

fn normalize(raw: &str) -> String {
    let text = raw.replace("\r\n", "\n");
    if text.ends_with('\n') {
        text
    } else {
        format!("{text}\n")
    }
}

fn unquote(value: &str) -> String {
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        value[1..value.len() - 1].to_owned()
    } else {
        value.to_owned()
    }
}

fn escape_double_quoted(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn is_valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::{check, parse_door, render};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_repo() -> Result<PathBuf, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("mn-agents-{nanos}"));
        fs::create_dir_all(dir.join(".agents/rules")).map_err(|e| e.to_string())?;
        fs::create_dir_all(dir.join(".agents/doors")).map_err(|e| e.to_string())?;
        fs::write(
            dir.join(".agents/rules/mandrh.md"),
            "# Mandrh Workspace Rules\n\n* **Standard:** ASD-STE100 Issue 9\n",
        )
        .map_err(|e| e.to_string())?;
        for slug in ["onboard", "start", "land"] {
            fs::write(
                dir.join(format!(".agents/doors/{slug}.md")),
                format!(
                    "---\ndescription: {slug} door.\nmanual: true\n---\n\nRun the {slug} door.\n"
                ),
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(dir)
    }

    #[test]
    fn parse_door_reads_manual_frontmatter() -> Result<(), String> {
        let door = parse_door(
            "onboard",
            "---\ndescription: Read-only tour.\nmanual: true\n---\n\nStay read-only.\n",
        )?;
        assert!(door.manual);
        assert_eq!(door.description, "Read-only tour.");
        assert_eq!(door.body, "Stay read-only.");
        Ok(())
    }

    #[test]
    fn render_and_check_project_grok_surfaces() -> Result<(), String> {
        let dir = temp_repo()?;
        render(&dir)?;
        check(&dir)?;
        assert!(dir.join(".grok/rules/mandrh.md").is_file());
        assert!(dir.join(".grok/commands/onboard.md").is_file());
        assert!(dir.join(".agents/skills/start/SKILL.md").is_file());
        assert!(dir.join(".cursor/rules/mandrh.mdc").is_file());
        assert!(dir.join(".cursor/commands/land.md").is_file());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_doors_and_stale_projection_symlinks() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let dir = temp_repo()?;
        let outside = dir.join("outside.md");
        fs::write(&outside, "---\ndescription: x.\n---\n\nbody.\n").map_err(|e| e.to_string())?;
        let door_link = dir.join(".agents/doors/evil.md");
        symlink(&outside, &door_link).map_err(|e| e.to_string())?;
        assert!(render(&dir).is_err());
        let _ = fs::remove_file(&door_link);

        render(&dir)?;
        let stale_link = dir.join(".grok/commands/stale.md");
        symlink(&outside, &stale_link).map_err(|e| e.to_string())?;
        assert!(check(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
