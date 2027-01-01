//! Strict `args_os` CLI parser and validator for `mn-site`.

use crate::error::SiteError;
use crate::http::{parse_https_url, validate_url_path_segment};
use crate::pages_deploy::DeployOptions;
use crate::terminal::{is_invisible_or_bidi, sanitize_terminal_text};
use crate::{BuildOptions, SiteTarget};
use std::env;
use std::ffi::OsString;
use std::path::PathBuf;

pub const MAX_CLI_ARGS: usize = 64;
pub const MAX_CLI_ARG_BYTES: usize = 4_096;
pub const DEFAULT_ORIGIN: &str = "https://mandrh.dev";
pub const DEFAULT_BASE_PATH: &str = "/";

#[derive(Debug, Clone)]
pub enum Command {
    Build {
        opts: BuildOptions,
        expect_island: bool,
        expect_arcade: bool,
        expect_flagship: bool,
    },
    Check {
        opts: BuildOptions,
        explicit_out: Option<PathBuf>,
        expect_island: bool,
        expect_arcade: bool,
        expect_flagship: bool,
    },
    Deploy(DeployOptions),
    Wallpapers {
        out: PathBuf,
    },
    Help,
}

fn has_forbidden_cli_char(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_invisible_or_bidi(c))
}

fn is_windows_reserved_component(component: &str) -> bool {
    if component.ends_with(['.', ' ']) {
        return true;
    }
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ');
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
    {
        return true;
    }
    if stem.len() == 4 {
        let prefix = &stem[..3];
        let digit = stem.as_bytes()[3];
        if (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
            && (b'1'..=b'9').contains(&digit)
        {
            return true;
        }
    }
    false
}

pub fn validate_cli_path(raw: &str, flag: &str) -> Result<PathBuf, SiteError> {
    if raw.trim().is_empty() {
        return Err(SiteError::CliUsage(format!(
            "Flag '{flag}' requires a non-empty path."
        )));
    }
    if has_forbidden_cli_char(raw) {
        return Err(SiteError::CliUsage(format!(
            "Flag '{flag}' contains forbidden control or invisible characters."
        )));
    }
    if raw.contains('/') && raw.contains('\\') {
        return Err(SiteError::CliUsage(format!(
            "Flag '{flag}' must not mix '/' and '\\' path separators."
        )));
    }
    for comp in raw.split(['/', '\\']) {
        if comp.is_empty() || comp == "." || comp == ".." {
            continue;
        }
        if is_windows_reserved_component(comp) {
            return Err(SiteError::CliUsage(format!(
                "Flag '{flag}' contains invalid or reserved path component '{}'.",
                sanitize_terminal_text(comp)
            )));
        }
    }
    Ok(PathBuf::from(raw))
}

pub fn validate_origin(raw: &str) -> Result<String, SiteError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_forbidden_cli_char(raw) {
        return Err(SiteError::CliUsage(
            "Flag '--origin' requires a valid https:// origin.".to_owned(),
        ));
    }
    let no_slash = trimmed.strip_suffix('/').unwrap_or(trimmed);
    if no_slash.contains('?') || no_slash.contains('#') {
        return Err(SiteError::CliUsage(
            "Flag '--origin' must not contain query or fragment components.".to_owned(),
        ));
    }
    let parsed = parse_https_url(no_slash)
        .map_err(|e| SiteError::CliUsage(format!("Invalid '--origin': {e}")))?;
    if parsed.path_and_query != "/" {
        return Err(SiteError::CliUsage(
            "Flag '--origin' must not contain a path component.".to_owned(),
        ));
    }
    Ok(no_slash.to_owned())
}

pub fn validate_base_path(raw: &str) -> Result<String, SiteError> {
    if raw.trim().is_empty() || has_forbidden_cli_char(raw) {
        return Err(SiteError::CliUsage(
            "Flag '--base-path' requires a valid path starting with '/'.".to_owned(),
        ));
    }
    if !raw.starts_with('/')
        || raw.chars().any(char::is_whitespace)
        || raw.contains(['\\', '?', '#'])
        || raw.contains("//")
    {
        return Err(SiteError::CliUsage(
            "Flag '--base-path' contains invalid syntax or forbidden characters.".to_owned(),
        ));
    }
    for seg in raw.split('/') {
        if seg == ".." || seg == "." {
            return Err(SiteError::CliUsage(
                "Flag '--base-path' must not contain '.' or '..' segments.".to_owned(),
            ));
        }
    }
    Ok(raw.to_owned())
}

fn validate_non_empty_value(raw: &str, flag: &str) -> Result<String, SiteError> {
    if raw.trim().is_empty() || has_forbidden_cli_char(raw) {
        return Err(SiteError::CliUsage(format!(
            "Flag '{flag}' requires a non-empty value without control characters."
        )));
    }
    Ok(raw.to_owned())
}

fn read_git_sha_env() -> Result<String, SiteError> {
    match env::var("SRX_GIT_SHA") {
        Ok(val) => {
            if val.trim().is_empty() {
                Ok("0000000".to_owned())
            } else if has_forbidden_cli_char(&val) || val.chars().any(char::is_whitespace) {
                Err(SiteError::CliUsage(
                    "Environment variable 'SRX_GIT_SHA' contains invalid characters.".to_owned(),
                ))
            } else {
                Ok(val)
            }
        }
        Err(_) => Ok("0000000".to_owned()),
    }
}

fn next_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, SiteError> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| SiteError::CliUsage(format!("Flag '{flag}' requires a value.")))
}

fn parse_target(raw: &str) -> Result<SiteTarget, SiteError> {
    match raw {
        "website" => Ok(SiteTarget::Website),
        "gh-pages" => Ok(SiteTarget::GhPages),
        other => Err(SiteError::CliUsage(format!(
            "Invalid '--target' value '{}'; expected 'website' or 'gh-pages'.",
            sanitize_terminal_text(other)
        ))),
    }
}

fn parse_build_or_check(args: &[String], is_check: bool) -> Result<Command, SiteError> {
    let mut repo = PathBuf::from(".");
    let mut explicit_out: Option<PathBuf> = None;
    let mut origin = DEFAULT_ORIGIN.to_owned();
    let mut base_path = DEFAULT_BASE_PATH.to_owned();
    let mut target = SiteTarget::Website;
    let mut island_dir: Option<PathBuf> = None;
    let mut arcade_dir: Option<PathBuf> = None;
    let mut flagship_dir: Option<PathBuf> = None;
    let mut fonts_dir: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--repo" => repo = validate_cli_path(next_value(args, &mut i, flag)?, flag)?,
            "--out" => {
                explicit_out = Some(validate_cli_path(next_value(args, &mut i, flag)?, flag)?)
            }
            "--origin" => origin = validate_origin(next_value(args, &mut i, flag)?)?,
            "--base-path" => base_path = validate_base_path(next_value(args, &mut i, flag)?)?,
            "--target" => target = parse_target(next_value(args, &mut i, flag)?)?,
            "--island-dir" => {
                island_dir = Some(validate_cli_path(next_value(args, &mut i, flag)?, flag)?)
            }
            "--arcade-dir" => {
                arcade_dir = Some(validate_cli_path(next_value(args, &mut i, flag)?, flag)?)
            }
            "--flagship-dir" => {
                flagship_dir = Some(validate_cli_path(next_value(args, &mut i, flag)?, flag)?)
            }
            "--fonts-dir" => {
                fonts_dir = Some(validate_cli_path(next_value(args, &mut i, flag)?, flag)?)
            }
            other => {
                return Err(SiteError::CliUsage(format!(
                    "Unknown flag '{}' for 'mn-site {}'.",
                    sanitize_terminal_text(other),
                    if is_check { "check" } else { "build" }
                )));
            }
        }
        i += 1;
    }

    if matches!(target, SiteTarget::GhPages)
        && (island_dir.is_some() || arcade_dir.is_some() || flagship_dir.is_some())
    {
        return Err(SiteError::CliUsage(
            "Target 'gh-pages' is strictly 0 B JS / 0 B WASM and cannot use bundle directories."
                .to_owned(),
        ));
    }

    let expect_island = island_dir.is_some() && matches!(target, SiteTarget::Website);
    let expect_arcade = arcade_dir.is_some() && matches!(target, SiteTarget::Website);
    let expect_flagship = flagship_dir.is_some() && matches!(target, SiteTarget::Website);
    let git_sha = read_git_sha_env()?;
    let out = explicit_out
        .clone()
        .unwrap_or_else(|| PathBuf::from("dist/website"));
    let opts = BuildOptions {
        target,
        repo,
        out,
        origin,
        base_path,
        git_sha,
        island_dir,
        arcade_dir,
        flagship_dir,
        fonts_dir,
    };
    if is_check {
        Ok(Command::Check {
            opts,
            explicit_out,
            expect_island,
            expect_arcade,
            expect_flagship,
        })
    } else {
        Ok(Command::Build {
            opts,
            expect_island,
            expect_arcade,
            expect_flagship,
        })
    }
}

fn parse_deploy(args: &[String]) -> Result<Command, SiteError> {
    let mut dir = PathBuf::from("dist/website");
    let mut project = "mandrh-web".to_owned();
    let mut branch = "main".to_owned();
    let mut commit_hash: Option<String> = None;
    let mut dry_run = false;

    let mut i = 1usize;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--dir" => dir = validate_cli_path(next_value(args, &mut i, flag)?, flag)?,
            "--project" => {
                let val = validate_non_empty_value(next_value(args, &mut i, flag)?, flag)?;
                validate_url_path_segment(&val, "--project").map_err(SiteError::CliUsage)?;
                project = val;
            }
            "--branch" => {
                branch = validate_non_empty_value(next_value(args, &mut i, flag)?, flag)?;
            }
            "--commit-hash" => {
                commit_hash = Some(validate_non_empty_value(
                    next_value(args, &mut i, flag)?,
                    flag,
                )?);
            }
            "--dry-run" => dry_run = true,
            other => {
                return Err(SiteError::CliUsage(format!(
                    "Unknown flag '{}' for 'mn-site deploy'.",
                    sanitize_terminal_text(other)
                )));
            }
        }
        i += 1;
    }

    Ok(Command::Deploy(DeployOptions {
        dir,
        project,
        branch,
        account_id: env::var("CLOUDFLARE_ACCOUNT_ID").ok(),
        commit_hash,
        dry_run,
    }))
}

fn parse_wallpapers(args: &[String]) -> Result<Command, SiteError> {
    let mut out = PathBuf::from("dist/wallpapers");
    let mut i = 1usize;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--out" => out = validate_cli_path(next_value(args, &mut i, flag)?, flag)?,
            other => {
                return Err(SiteError::CliUsage(format!(
                    "Unknown flag '{}' for 'mn-site wallpapers'.",
                    sanitize_terminal_text(other)
                )));
            }
        }
        i += 1;
    }
    Ok(Command::Wallpapers { out })
}

pub fn parse_args_os<I, S>(raw_args: I) -> Result<Command, SiteError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut args = Vec::new();
    for raw in raw_args {
        if args.len() >= MAX_CLI_ARGS {
            return Err(SiteError::CliUsage(format!(
                "Too many CLI arguments (limit {MAX_CLI_ARGS})."
            )));
        }
        let s = raw.into().into_string().map_err(|_| {
            SiteError::CliUsage("CLI argument contains invalid non-UTF-8 bytes.".to_owned())
        })?;
        if s.len() > MAX_CLI_ARG_BYTES {
            return Err(SiteError::CliUsage(format!(
                "CLI argument exceeds {MAX_CLI_ARG_BYTES} byte limit."
            )));
        }
        if has_forbidden_cli_char(&s) {
            return Err(SiteError::CliUsage(
                "CLI argument contains forbidden control or invisible characters.".to_owned(),
            ));
        }
        args.push(s);
    }

    match args.first().map(String::as_str) {
        Some("build") => parse_build_or_check(&args, false),
        Some("check") => parse_build_or_check(&args, true),
        Some("deploy") => parse_deploy(&args),
        Some("wallpapers") => parse_wallpapers(&args),
        Some("--help" | "-h") if args.len() == 1 => Ok(Command::Help),
        Some(other) => Err(SiteError::CliUsage(format!(
            "Unknown command '{}'. Usage: mn-site <build|check|deploy|wallpapers> [flags]",
            sanitize_terminal_text(other)
        ))),
        None => Err(SiteError::CliUsage(
            "Usage: mn-site <build|check|deploy|wallpapers> [flags]".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(items: &[&str]) -> Result<Command, SiteError> {
        parse_args_os(items.iter().copied())
    }

    #[test]
    fn parses_valid_commands() {
        assert!(matches!(
            parse(&["build", "--repo", ".", "--out", "dist/site"]),
            Ok(Command::Build { .. })
        ));
        assert!(matches!(
            parse(&["check", "--target", "gh-pages", "--base-path", "/mandrh/"]),
            Ok(Command::Check { .. })
        ));
        assert!(matches!(
            parse(&[
                "deploy",
                "--dir",
                "dist/site",
                "--project",
                "mandrh-web",
                "--dry-run"
            ]),
            Ok(Command::Deploy(_))
        ));
        assert!(matches!(
            parse(&["wallpapers", "--out", "dist/wallpapers"]),
            Ok(Command::Wallpapers { .. })
        ));
        assert!(matches!(parse(&["--help"]), Ok(Command::Help)));
    }

    #[test]
    fn rejects_bounds_controls_unknown_flags_and_unsafe_paths_or_urls() {
        let too_many: Vec<&str> = std::iter::repeat_n("x", MAX_CLI_ARGS + 1).collect();
        assert!(parse_args_os(too_many).is_err());

        let too_long = "a".repeat(MAX_CLI_ARG_BYTES + 1);
        assert!(parse_args_os(["build", "--repo", too_long.as_str()]).is_err());

        for bad in [
            vec!["build", "--bogus"],
            vec!["build", "--target", "invalid"],
            vec!["build", "--repo", "   "],
            vec!["build", "--repo", "a/b\\c"],
            vec!["build", "--repo", "dir/CON"],
            vec!["build", "--repo", "dir/NUL.txt"],
            vec!["build", "--repo", "ok\u{202E}"],
            vec!["build", "--repo", "ok\u{0085}"],
            vec!["build", "--origin", "javascript:alert(1)"],
            vec!["build", "--origin", "https://evil.test/path"],
            vec!["build", "--origin", "https://user@evil.test"],
            vec!["build", "--base-path", "no-slash"],
            vec!["build", "--base-path", "../evil"],
            vec!["build", "--base-path", "//evil"],
            vec!["build", "--target", "gh-pages", "--island-dir", "island"],
            vec!["deploy", "--project", "   "],
            vec!["deploy", "--branch", "   "],
            vec!["deploy", "--commit-hash", "   "],
        ] {
            assert!(parse(&bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_non_utf8_os_string() {
        use std::os::unix::ffi::OsStringExt as _;
        let bad = vec![OsString::from("build"), OsString::from_vec(vec![0xFF])];
        assert!(parse_args_os(bad).is_err());
    }
}
