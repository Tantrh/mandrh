//! Zero-dependency pure-Rust release pipeline for Mandrh (`dist`, `smoke`, `assemble`, `verify`).

use crate::fsio;
use crate::sha256::sha256_file;
use crate::terminal::{is_invisible_or_bidi, sanitize_terminal_text};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, DirEntry, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const REPO_URL: &str = "https://github.com/Tantrh/mandrh";
const PENDING: &str = "<SHA256_PENDING>";
const RELEASE_BINS: &[&str] = &["mn"];
const MAX_RELEASE_META_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DIR_ENTRIES: usize = 4096;
const MAX_WALK_DEPTH: usize = 64;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn validate_version_str(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        return Err(format!(
            "Invalid VERSION value '{}'.",
            sanitize_terminal_text(trimmed)
        ));
    }
    Ok(trimmed.to_owned())
}

fn read_version(repo_root: &Path) -> Result<String, String> {
    let raw = fsio::read_regular_utf8_capped(
        &repo_root.join("VERSION"),
        fsio::MAX_XTASK_FILE_BYTES,
        "VERSION",
    )?;
    validate_version_str(&raw)
}

fn resolve_tag(version: &str, override_tag: Option<&str>) -> String {
    if let Some(raw) = override_tag {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && trimmed.starts_with('v')
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        {
            return trimmed.to_owned();
        }
    }
    format!("v{version}")
}

fn channel_for_release(version: &str, tag: &str) -> &'static str {
    if version.contains("-alpha.") {
        "alpha"
    } else if version.contains("-beta.") {
        "beta"
    } else if version.contains("-rc.") {
        "rc"
    } else if let Some((_, num)) = tag.rsplit_once("-r")
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
    {
        "alpha"
    } else {
        "stable"
    }
}

fn channel_class_suffix(channel: &str) -> &'static str {
    match channel {
        "alpha" => "Alpha",
        "beta" => "Beta",
        "rc" => "Rc",
        _ => "",
    }
}

fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fsio::write_regular_atomic_nofollow(path, bytes)
}

fn next_val<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing value for {flag}."))
}

fn run_checked(cmd: &mut Command, label: &str) -> Result<String, String> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Failed to run {label}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let raw_detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "{label} failed ({}): {}",
            out.status,
            sanitize_terminal_text(raw_detail)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn make_temp_dir(prefix: &str) -> Result<TempDirGuard, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = env::temp_dir().join(format!("{prefix}-{}-{nanos}-{seq}", std::process::id()));
    fsio::ensure_safe_dir_nofollow(&path)?;
    Ok(TempDirGuard { path })
}

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err("Usage: cargo xtask release <dist|smoke|assemble|verify> [options]".to_owned());
    };
    let rest = &args[1..];
    match cmd {
        "dist" => cmd_dist(repo_root, rest),
        "smoke" => cmd_smoke(repo_root, rest),
        "assemble" => cmd_assemble(repo_root, rest),
        "verify" => cmd_verify(repo_root, rest),
        other => Err(format!(
            "Unknown release subcommand '{}'.",
            sanitize_terminal_text(other)
        )),
    }
}

fn check_dst_regular_or_missing(dst: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(format!(
                    "Refusing to overwrite symlink or non-regular file '{}'.",
                    sanitize_terminal_text(&dst.display().to_string())
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "Cannot stat '{}': {err}",
            sanitize_terminal_text(&dst.display().to_string())
        )),
    }
}

fn copy_regular(src: &Path, dst: &Path) -> Result<(), String> {
    let (mut src_file, src_meta) = fsio::open_regular_nofollow(src, None, "release artifact")?;
    let safe_dst = sanitize_terminal_text(&dst.display().to_string());
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fsio::ensure_safe_dir_nofollow(parent)?;
    check_dst_regular_or_missing(dst)?;

    let name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Invalid destination filename '{safe_dst}'."))?;
    let pid = std::process::id();
    let mut opened = None;
    for _ in 0..64u32 {
        let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{name}.copy.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        fsio::apply_unix_nofollow_nonblock(&mut opts)?;
        match opts.open(&tmp) {
            Ok(file) => {
                opened = Some((tmp, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("Cannot create temp file for '{safe_dst}': {err}")),
        }
    }
    let Some((tmp, mut tmp_file)) = opened else {
        return Err(format!(
            "Failed allocating unique temp file for '{safe_dst}'."
        ));
    };
    let copy_res = (|| -> io::Result<()> {
        let meta = tmp_file.metadata()?;
        if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "temp file is not regular",
            ));
        }
        io::copy(&mut src_file, &mut tmp_file)?;
        tmp_file.set_permissions(src_meta.permissions())?;
        tmp_file.sync_all()
    })();
    drop(tmp_file);
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot copy to '{safe_dst}': {err}"));
    }
    if let Err(err) = fsio::reject_symlink_ancestors(parent) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = check_dst_regular_or_missing(dst) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot install '{safe_dst}': {err}"));
    }
    Ok(())
}

fn windows_bsdtar_path_from(system_root: Option<&std::ffi::OsStr>) -> PathBuf {
    system_root
        .map(PathBuf::from)
        .map(|sr| sr.join("System32").join("tar.exe"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("tar"))
}

fn windows_bsdtar_path() -> PathBuf {
    windows_bsdtar_path_from(env::var_os("SystemRoot").as_deref())
}

fn windows_powershell_bin() -> &'static str {
    let probe = Command::new("pwsh")
        .args(["-NoProfile", "-Command", "$PSVersionTable.PSVersion.Major"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if probe.is_ok_and(|s| s.success()) {
        "pwsh"
    } else {
        "powershell"
    }
}

fn ps_single_quote(raw: &str) -> String {
    raw.replace('\'', "''")
}

fn prepare_archive_output(archive_path: &Path) -> Result<(), String> {
    if let Some(parent) = archive_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fsio::ensure_safe_dir_nofollow(parent)?;
    }
    let safe_path = sanitize_terminal_text(&archive_path.display().to_string());
    match fs::symlink_metadata(archive_path) {
        Ok(meta) => {
            if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(format!(
                    "Refusing symlink, reparse point, or non-regular archive output '{safe_path}'."
                ));
            }
            match fs::remove_file(archive_path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(format!(
                    "Cannot remove existing archive '{safe_path}': {err}"
                )),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("Cannot stat archive output '{safe_path}': {err}")),
    }
}

fn archive_stage(stage_dir: &Path, archive_path: &Path, is_windows: bool) -> Result<(), String> {
    fsio::verify_existing_real_dir(stage_dir)?;
    prepare_archive_output(archive_path)?;
    if is_windows {
        if cfg!(windows) {
            let tar_bin = windows_bsdtar_path();
            let mut tar_cmd = Command::new(&tar_bin);
            tar_cmd
                .args(["-a", "-cf"])
                .arg(archive_path)
                .arg("-C")
                .arg(stage_dir)
                .arg(".");
            if run_checked(&mut tar_cmd, "tar.exe -a -cf").is_ok() {
                return Ok(());
            }
            prepare_archive_output(archive_path)?;
            let shell = windows_powershell_bin();
            let stage_glob = ps_single_quote(&stage_dir.join("*").to_string_lossy());
            let out_escaped = ps_single_quote(&archive_path.to_string_lossy());
            let script = format!(
                "$ErrorActionPreference = 'Stop'; Compress-Archive -Path '{stage_glob}' -DestinationPath '{out_escaped}' -Force"
            );
            let mut cmd = Command::new(shell);
            cmd.args(["-NoProfile", "-Command", &script]);
            run_checked(&mut cmd, &format!("{shell} Compress-Archive"))?;
        } else {
            let mut cmd = Command::new("zip");
            cmd.current_dir(stage_dir)
                .args(["-qr"])
                .arg(archive_path)
                .arg(".");
            run_checked(&mut cmd, "zip")?;
        }
    } else {
        let mut cmd = Command::new("tar");
        cmd.args(["-czf"])
            .arg(archive_path)
            .arg("-C")
            .arg(stage_dir)
            .arg(".");
        run_checked(&mut cmd, "tar -czf")?;
    }
    Ok(())
}

fn write_sha256sums_for_dir(out_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    fsio::verify_existing_real_dir(out_dir)?;
    let mut entries: Vec<DirEntry> = Vec::new();
    for entry in
        fs::read_dir(out_dir).map_err(|e| format!("Cannot read '{}': {e}", out_dir.display()))?
    {
        if entries.len() >= MAX_DIR_ENTRIES {
            return Err("Too many files in output directory.".to_owned());
        }
        let entry = entry.map_err(|e| format!("Cannot list '{}': {e}", out_dir.display()))?;
        entries.push(entry);
    }
    entries.sort_by_key(DirEntry::file_name);

    let mut sums = BTreeMap::new();
    let mut body = String::new();
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "SHA256SUMS"
            || name == "SHA256SUMS.sig"
            || name.starts_with('.')
            || !(name.ends_with(".tar.gz") || name.ends_with(".zip"))
        {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Cannot stat '{}': {e}", path.display()))?;
        if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            continue;
        }
        let digest =
            sha256_file(&path).map_err(|e| format!("Failed hashing '{}': {e}", path.display()))?;
        body.push_str(&format!("{digest}  {name}\n"));
        sums.insert(name, digest);
    }
    write_atomic_nofollow(&out_dir.join("SHA256SUMS"), body.as_bytes())?;
    Ok(sums)
}

fn cmd_dist(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = read_version(repo_root)?;
    let mut triples: Vec<String> = Vec::new();
    let mut profile = "dist".to_owned();
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--triple" => triples.push(next_val(args, &mut i, "--triple")?.to_owned()),
            "--profile" => {
                let raw = next_val(args, &mut i, "--profile")?;
                if !matches!(raw, "dist" | "release") {
                    return Err(format!(
                        "Unsupported profile '{}'. Use dist or release.",
                        sanitize_terminal_text(raw)
                    ));
                }
                profile = raw.to_owned();
            }
            "--out" => {
                let p = PathBuf::from(next_val(args, &mut i, "--out")?);
                out_dir = if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                };
            }
            other => {
                return Err(format!(
                    "Unknown release dist argument '{}'.",
                    sanitize_terminal_text(other)
                ));
            }
        }
        i += 1;
    }
    if triples.is_empty() {
        return Err("Pass at least one --triple <target>.".to_owned());
    }
    fsio::ensure_safe_dir_nofollow(&out_dir)?;

    for triple in &triples {
        if !triple
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(format!(
                "Invalid target triple '{}'.",
                sanitize_terminal_text(triple)
            ));
        }
        let is_musl = triple.contains("-musl");
        let is_windows = triple.contains("-windows-");
        let builder = if is_musl { "cargo-zigbuild" } else { "cargo" };
        println!("==> [dist] Building mandrh {triple} via {builder} (profile={profile})");

        let mut build = if is_musl {
            let mut c = Command::new("cargo-zigbuild");
            c.arg("build");
            c
        } else {
            let mut c = Command::new("cargo");
            c.arg("build");
            c
        };
        build.current_dir(repo_root).args([
            "--locked",
            "--profile",
            &profile,
            "--target",
            triple,
            "-p",
            "mn-cli",
            "--bin",
            "mn",
        ]);
        run_checked(&mut build, &format!("{builder} build ({triple})"))?;

        let stage = make_temp_dir("mn-dist-stage")?;
        let bin_dir = stage.path.join("bin");
        fsio::ensure_safe_dir_nofollow(&bin_dir)?;

        let target_dir = repo_root.join("target").join(triple).join(&profile);
        for bin in RELEASE_BINS {
            let filename = if is_windows {
                format!("{bin}.exe")
            } else {
                (*bin).to_owned()
            };
            copy_regular(&target_dir.join(&filename), &bin_dir.join(&filename))?;
        }
        for doc in ["LICENSE", "NOTICE", "README.md"] {
            copy_regular(&repo_root.join(doc), &stage.path.join(doc))?;
        }

        let ext = if is_windows { "zip" } else { "tar.gz" };
        let archive_name = format!("mandrh-v{version}-{triple}.{ext}");
        let archive_path = out_dir.join(&archive_name);
        archive_stage(&stage.path, &archive_path, is_windows)?;
        println!("OK: wrote {}", archive_path.display());
    }

    write_sha256sums_for_dir(&out_dir)?;
    Ok(())
}

fn extract_archive(archive: &Path, dst: &Path) -> Result<(), String> {
    let name = archive
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Invalid archive filename.".to_owned())?;
    if name.ends_with(".zip") {
        if cfg!(windows) {
            let tar_bin = windows_bsdtar_path();
            let mut tar_cmd = Command::new(&tar_bin);
            tar_cmd.args(["-xf"]).arg(archive).args(["-C"]).arg(dst);
            if run_checked(&mut tar_cmd, "tar.exe -xf").is_ok() {
                return Ok(());
            }
            let shell = windows_powershell_bin();
            let src_escaped = ps_single_quote(&archive.to_string_lossy());
            let dst_escaped = ps_single_quote(&dst.to_string_lossy());
            let script = format!(
                "$ErrorActionPreference = 'Stop'; Expand-Archive -LiteralPath '{src_escaped}' -DestinationPath '{dst_escaped}' -Force"
            );
            let mut cmd = Command::new(shell);
            cmd.args(["-NoProfile", "-Command", &script]);
            run_checked(&mut cmd, &format!("{shell} Expand-Archive"))?;
        } else {
            let mut cmd = Command::new("unzip");
            cmd.args(["-q"]).arg(archive).args(["-d"]).arg(dst);
            run_checked(&mut cmd, "unzip")?;
        }
    } else if name.ends_with(".tar.gz") {
        let mut cmd = Command::new("tar");
        cmd.args(["-xzf"]).arg(archive).args(["-C"]).arg(dst);
        run_checked(&mut cmd, "tar -xzf")?;
    } else {
        return Err(format!("Unsupported archive format '{name}'."));
    }
    Ok(())
}

fn cmd_smoke(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = read_version(repo_root)?;
    let mut archive: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--archive" => {
                let p = PathBuf::from(next_val(args, &mut i, "--archive")?);
                archive = Some(if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                });
            }
            other => {
                return Err(format!(
                    "Unknown release smoke argument '{}'.",
                    sanitize_terminal_text(other)
                ));
            }
        }
        i += 1;
    }
    let archive = archive.ok_or_else(|| "Missing required --archive <path>.".to_owned())?;
    if let Some(parent) = archive.parent().filter(|p| !p.as_os_str().is_empty()) {
        fsio::reject_symlink_ancestors(parent)?;
    }
    let meta = fs::symlink_metadata(&archive)
        .map_err(|e| format!("Cannot stat '{}': {e}", archive.display()))?;
    if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err("Archive must be a regular non-symlink file.".to_owned());
    }

    let tmp = make_temp_dir("mn-smoke")?;
    extract_archive(&archive, &tmp.path)?;
    for doc in ["LICENSE", "NOTICE", "README.md"] {
        let doc_path = tmp.path.join(doc);
        let ok = fs::symlink_metadata(&doc_path)
            .is_ok_and(|m| !fsio::is_symlink_or_reparse(&m) && m.file_type().is_file());
        if !ok {
            return Err(format!("Archive missing required file '{doc}'."));
        }
    }
    let is_windows = archive
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".zip"));
    let bin_name = if is_windows { "mn.exe" } else { "mn" };
    let bin_dir = tmp.path.join("bin");
    fsio::verify_existing_real_dir(&bin_dir)?;
    let bin_path = bin_dir.join(bin_name);
    let bin_ok = fs::symlink_metadata(&bin_path)
        .is_ok_and(|m| !fsio::is_symlink_or_reparse(&m) && m.file_type().is_file());
    if !bin_ok {
        return Err(format!("Archive missing 'bin/{bin_name}'."));
    }

    let ver_out = run_checked(Command::new(&bin_path).arg("--version"), "mn --version")?;
    let expected = format!("mn {version}");
    if !ver_out.trim().contains(&expected) {
        return Err(format!(
            "Unexpected mn --version output: '{}' (expected '{expected}').",
            sanitize_terminal_text(ver_out.trim())
        ));
    }

    let doc_out = run_checked(
        Command::new(&bin_path).args(["doctor", "--json"]),
        "mn doctor --json",
    )?;
    if !doc_out.contains("\"ok\":true") {
        return Err(format!(
            "mn doctor --json failed: {}",
            sanitize_terminal_text(doc_out.trim())
        ));
    }

    println!(
        "OK: smoke-tested {} ({expected}, doctor ok=true)",
        archive.display()
    );
    Ok(())
}

fn hash_or_pending(sums: &BTreeMap<String, String>, filename: &str) -> String {
    sums.get(filename)
        .cloned()
        .unwrap_or_else(|| PENDING.to_owned())
}

fn render_homebrew_formula(
    class_name: &str,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> String {
    let base = format!("{REPO_URL}/releases/download/{tag}");
    let mac_arm = format!("mandrh-v{version}-aarch64-apple-darwin.tar.gz");
    let mac_x64 = format!("mandrh-v{version}-x86_64-apple-darwin.tar.gz");
    let lin_arm = format!("mandrh-v{version}-aarch64-unknown-linux-gnu.tar.gz");
    let lin_x64 = format!("mandrh-v{version}-x86_64-unknown-linux-gnu.tar.gz");

    format!(
        r##"class {class_name} < Formula
  desc "Mandrh capability-isolated Agentic Operating System lifecycle CLI"
  homepage "https://mandrh.dev"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{base}/{mac_arm}"
      sha256 "{mac_arm_sha}"
    end
    on_intel do
      url "{base}/{mac_x64}"
      sha256 "{mac_x64_sha}"
    end
  end

  on_linux do
    on_arm do
      url "{base}/{lin_arm}"
      sha256 "{lin_arm_sha}"
    end
    on_intel do
      url "{base}/{lin_x64}"
      sha256 "{lin_x64_sha}"
    end
  end

  def install
    bin.install "bin/mn"
    doc.install "LICENSE", "NOTICE", "README.md"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/mn --version")
    system bin/"mn", "doctor", "--json"
  end
end
"##,
        mac_arm_sha = hash_or_pending(sums, &mac_arm),
        mac_x64_sha = hash_or_pending(sums, &mac_x64),
        lin_arm_sha = hash_or_pending(sums, &lin_arm),
        lin_x64_sha = hash_or_pending(sums, &lin_x64),
    )
}

fn render_scoop_manifest(version: &str, tag: &str, sums: &BTreeMap<String, String>) -> String {
    let base = format!("{REPO_URL}/releases/download/{tag}");
    let x64_zip = format!("mandrh-v{version}-x86_64-pc-windows-msvc.zip");
    let arm64_zip = format!("mandrh-v{version}-aarch64-pc-windows-msvc.zip");

    format!(
        r#"{{
  "version": "{version}",
  "description": "Mandrh capability-isolated Agentic Operating System lifecycle CLI",
  "homepage": "https://mandrh.dev",
  "license": "Apache-2.0",
  "architecture": {{
    "64bit": {{
      "url": "{base}/{x64_zip}",
      "hash": "{x64_sha}"
    }},
    "arm64": {{
      "url": "{base}/{arm64_zip}",
      "hash": "{arm64_sha}"
    }}
  }},
  "bin": [
    "bin/mn.exe"
  ],
  "autoupdate": {{
    "architecture": {{
      "64bit": {{
        "url": "{REPO_URL}/releases/download/v$version/mandrh-v$version-x86_64-pc-windows-msvc.zip"
      }},
      "arm64": {{
        "url": "{REPO_URL}/releases/download/v$version/mandrh-v$version-aarch64-pc-windows-msvc.zip"
      }}
    }}
  }}
}}
"#,
        x64_sha = hash_or_pending(sums, &x64_zip),
        arm64_sha = hash_or_pending(sums, &arm64_zip),
    )
}

fn render_release_json(
    version: &str,
    tag: &str,
    channel: &str,
    sums: &BTreeMap<String, String>,
) -> String {
    let items: Vec<String> = sums
        .iter()
        .map(|(name, sha)| {
            let url = format!("{REPO_URL}/releases/download/{tag}/{name}");
            format!("    {{\"filename\":\"{name}\",\"sha256\":\"{sha}\",\"url\":\"{url}\"}}")
        })
        .collect();
    format!(
        "{{\n  \"schema_version\": 1,\n  \"repo\": \"Tantrh/mandrh\",\n  \"version\": \"{version}\",\n  \"tag\": \"{tag}\",\n  \"channel\": \"{channel}\",\n  \"artifacts\": [\n{}\n  ]\n}}\n",
        items.join(",\n")
    )
}

fn cmd_assemble(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut version = read_version(repo_root)?;
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));
    let mut tag_override: Option<String> = env::var("SHARBH_RELEASE_TAG").ok();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" => {
                version = validate_version_str(next_val(args, &mut i, "--version")?)?;
            }
            "--tag" => tag_override = Some(next_val(args, &mut i, "--tag")?.to_owned()),
            "--out" => {
                let p = PathBuf::from(next_val(args, &mut i, "--out")?);
                out_dir = if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                };
            }
            other => {
                return Err(format!(
                    "Unknown release assemble argument '{}'.",
                    sanitize_terminal_text(other)
                ));
            }
        }
        i += 1;
    }

    let tag = resolve_tag(&version, tag_override.as_deref());
    let channel = channel_for_release(&version, &tag);
    let sums = write_sha256sums_for_dir(&out_dir)?;
    if sums.is_empty() {
        return Err(format!(
            "No release archives found in '{}'.",
            out_dir.display()
        ));
    }

    let release_json = render_release_json(&version, &tag, channel, &sums);
    write_atomic_nofollow(
        &out_dir.join(format!("release-v{version}.json")),
        release_json.as_bytes(),
    )?;
    write_atomic_nofollow(
        &out_dir.join(format!("channel-{channel}.json")),
        release_json.as_bytes(),
    )?;

    let hb_dir = out_dir.join("manifests").join("homebrew");
    let sc_dir = out_dir.join("manifests").join("scoop");
    fsio::ensure_safe_dir_nofollow(&hb_dir)?;
    fsio::ensure_safe_dir_nofollow(&sc_dir)?;

    let main_hb = render_homebrew_formula("Mandrh", &version, &tag, &sums);
    let main_sc = render_scoop_manifest(&version, &tag, &sums);
    write_atomic_nofollow(&hb_dir.join("mandrh.rb"), main_hb.as_bytes())?;
    write_atomic_nofollow(&sc_dir.join("mandrh.json"), main_sc.as_bytes())?;

    if channel != "stable" {
        let class_name = format!("Mandrh{}", channel_class_suffix(channel));
        let ch_hb = render_homebrew_formula(&class_name, &version, &tag, &sums);
        write_atomic_nofollow(
            &hb_dir.join(format!("mandrh-{channel}.rb")),
            ch_hb.as_bytes(),
        )?;
        write_atomic_nofollow(
            &sc_dir.join(format!("mandrh-{channel}.json")),
            main_sc.as_bytes(),
        )?;
    }

    println!(
        "OK: assembled Mandrh release {tag} ({} archives, channel={channel})",
        sums.len()
    );
    Ok(())
}

fn check_no_pending(dir: &Path) -> Result<(), String> {
    check_no_pending_depth(dir, 0)
}

fn check_no_pending_depth(dir: &Path, depth: usize) -> Result<(), String> {
    if depth > MAX_WALK_DEPTH {
        return Err("Manifest directory exceeds maximum nesting depth.".to_owned());
    }
    fsio::reject_symlink_ancestors(dir)?;
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!(
                "Cannot stat '{}': {err}",
                sanitize_terminal_text(&dir.display().to_string())
            ));
        }
    };
    if fsio::is_symlink_or_reparse(&dir_meta) || !dir_meta.file_type().is_dir() {
        return Err(format!(
            "Manifest directory '{}' must be a real non-symlink directory.",
            sanitize_terminal_text(&dir.display().to_string())
        ));
    }
    let mut entries: Vec<DirEntry> = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("Cannot read '{}': {e}", dir.display()))? {
        if entries.len() >= MAX_DIR_ENTRIES {
            return Err("Too many entries in manifest directory.".to_owned());
        }
        let entry = entry.map_err(|e| format!("Cannot list '{}': {e}", dir.display()))?;
        entries.push(entry);
    }
    entries.sort_by_key(DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Cannot stat '{}': {e}", path.display()))?;
        if fsio::is_symlink_or_reparse(&meta) {
            return Err(format!(
                "Refusing symlink or reparse point '{}' under manifests.",
                sanitize_terminal_text(&path.display().to_string())
            ));
        }
        if meta.file_type().is_dir() {
            check_no_pending_depth(&path, depth + 1)?;
        } else if meta.file_type().is_file() {
            if meta.len() > MAX_RELEASE_META_BYTES {
                continue;
            }
            let text = fsio::read_regular_utf8_capped(&path, MAX_RELEASE_META_BYTES, "manifest")?;
            if text.contains(PENDING) {
                return Err(format!(
                    "Manifest '{}' contains {PENDING}.",
                    sanitize_terminal_text(&path.display().to_string())
                ));
            }
        }
    }
    Ok(())
}

fn cmd_verify(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = read_version(repo_root)?;
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                let p = PathBuf::from(next_val(args, &mut i, "--out")?);
                out_dir = if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                };
            }
            other => {
                return Err(format!(
                    "Unknown release verify argument '{}'.",
                    sanitize_terminal_text(other)
                ));
            }
        }
        i += 1;
    }

    let sums_path = out_dir.join("SHA256SUMS");
    let sums_text =
        fsio::read_regular_utf8_capped(&sums_path, MAX_RELEASE_META_BYTES, "SHA256SUMS")?;
    let mut count = 0usize;
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((expected, name)) = trimmed.split_once("  ") else {
            return Err(format!(
                "Malformed SHA256SUMS line: '{}'.",
                sanitize_terminal_text(trimmed)
            ));
        };
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "Invalid digest in SHA256SUMS for '{}'.",
                sanitize_terminal_text(name)
            ));
        }
        if name.is_empty()
            || name == "."
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || name
                .chars()
                .any(|c| c.is_control() || is_invisible_or_bidi(c))
        {
            return Err(format!(
                "Unsafe filename '{}' in SHA256SUMS.",
                sanitize_terminal_text(name)
            ));
        }
        let actual = sha256_file(&out_dir.join(name))
            .map_err(|e| format!("Cannot hash '{}': {e}", sanitize_terminal_text(name)))?;
        if actual != expected.to_ascii_lowercase() {
            return Err(format!(
                "SHA-256 mismatch for '{}'.",
                sanitize_terminal_text(name)
            ));
        }
        count += 1;
    }
    if count == 0 {
        return Err("SHA256SUMS has no entries.".to_owned());
    }
    check_no_pending(&out_dir.join("manifests"))?;
    println!(
        "OK: verified {count} artifact checksums in {}",
        out_dir.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_hex(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    #[test]
    fn resolve_tag_and_channel_work() {
        assert_eq!(resolve_tag("0.0.1", None), "v0.0.1");
        assert_eq!(resolve_tag("0.0.1", Some("v0.0.1-r2")), "v0.0.1-r2");
        assert_eq!(channel_for_release("0.0.1", "v0.0.1"), "stable");
        assert_eq!(channel_for_release("0.0.1", "v0.0.1-r2"), "alpha");
        assert_eq!(channel_for_release("0.1.0-rc.1", "v0.1.0-rc.1"), "rc");
    }

    #[test]
    fn manifests_contain_exact_hashes_and_no_pending() {
        let mut sums = BTreeMap::new();
        for name in [
            "mandrh-v0.0.1-aarch64-apple-darwin.tar.gz",
            "mandrh-v0.0.1-x86_64-apple-darwin.tar.gz",
            "mandrh-v0.0.1-aarch64-unknown-linux-gnu.tar.gz",
            "mandrh-v0.0.1-x86_64-unknown-linux-gnu.tar.gz",
            "mandrh-v0.0.1-x86_64-pc-windows-msvc.zip",
            "mandrh-v0.0.1-aarch64-pc-windows-msvc.zip",
        ] {
            sums.insert(name.to_owned(), fake_hex('a'));
        }
        let hb = render_homebrew_formula("Mandrh", "0.0.1", "v0.0.1", &sums);
        let sc = render_scoop_manifest("0.0.1", "v0.0.1", &sums);
        assert!(!hb.contains(PENDING));
        assert!(!sc.contains(PENDING));
        assert!(hb.contains("https://github.com/Tantrh/mandrh/releases/download/v0.0.1/"));
        assert!(sc.contains("\"bin/mn.exe\""));
    }

    #[test]
    fn windows_bsdtar_path_prefers_existing_system32_tar() {
        let Ok(tmp) = make_temp_dir("mn-release-bsdtar-test") else {
            panic!("failed creating temp dir");
        };
        assert_eq!(
            windows_bsdtar_path_from(Some(tmp.path.as_os_str())),
            PathBuf::from("tar")
        );
        let sys32 = tmp.path.join("System32");
        assert!(fs::create_dir_all(&sys32).is_ok());
        let tar_exe = sys32.join("tar.exe");
        assert!(fs::write(&tar_exe, b"").is_ok());
        assert_eq!(
            windows_bsdtar_path_from(Some(tmp.path.as_os_str())),
            tar_exe
        );
        assert_eq!(windows_bsdtar_path_from(None), PathBuf::from("tar"));
        assert_eq!(ps_single_quote("C:\\it's\\dir"), "C:\\it''s\\dir");
    }

    #[test]
    fn verify_checks_real_sha256sums() {
        let Ok(tmp) = make_temp_dir("mn-release-verify-test") else {
            panic!("failed creating temp dir");
        };
        assert!(fs::write(tmp.path.join("mandrh-v0.0.1-test.tar.gz"), b"abc").is_ok());
        assert!(write_sha256sums_for_dir(&tmp.path).is_ok());
        let out = tmp.path.to_string_lossy().into_owned();
        let res = cmd_verify(&tmp.path, &["--out".to_owned(), out]);
        assert!(res.is_err());
        let _ = fs::write(tmp.path.join("VERSION"), "0.0.1\n");
        let out2 = tmp.path.to_string_lossy().into_owned();
        assert!(cmd_verify(&tmp.path, &["--out".to_owned(), out2]).is_ok());
    }

    #[test]
    fn rejects_unsafe_version_and_sha256sums_entries() -> Result<(), String> {
        for bad in ["", "   ", "../evil", "0.0.1 beta", "0.0.1\x1b[31m"] {
            assert!(
                validate_version_str(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
        assert_eq!(validate_version_str(" 0.0.1-rc.1\n")?, "0.0.1-rc.1");

        let tmp = make_temp_dir("mn-release-unsafe-sums")?;
        fs::write(tmp.path.join("VERSION"), "0.0.1\n").map_err(|e| e.to_string())?;
        let digest = fake_hex('b');
        let out = tmp.path.to_string_lossy().into_owned();
        for bad_name in ["", ".", "../evil", "sub/file", "a\u{202E}b"] {
            fs::write(
                tmp.path.join("SHA256SUMS"),
                format!("{digest}  {bad_name}\n"),
            )
            .map_err(|e| e.to_string())?;
            assert!(
                cmd_verify(&tmp.path, &["--out".to_owned(), out.clone()]).is_err(),
                "expected error for {bad_name:?}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn copy_regular_and_verify_reject_symlinks() -> Result<(), String> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = make_temp_dir("mn-release-sym-test")?;
        let src = tmp.path.join("mn");
        let dst = tmp.path.join("out/mn");
        fs::write(&src, b"#!/bin/sh\necho ok\n").map_err(|e| e.to_string())?;
        fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;

        copy_regular(&src, &dst)?;
        let mode = fs::metadata(&dst)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0, "expected executable bit preserved");

        let src_link = tmp.path.join("mn-link");
        symlink(&src, &src_link).map_err(|e| e.to_string())?;
        assert!(copy_regular(&src_link, &tmp.path.join("out/from-link")).is_err());

        let dst_link = tmp.path.join("out/dst-link");
        symlink(&src, &dst_link).map_err(|e| e.to_string())?;
        assert!(copy_regular(&src, &dst_link).is_err());

        fs::write(tmp.path.join("VERSION"), "0.0.1\n").map_err(|e| e.to_string())?;
        fs::write(tmp.path.join("mandrh-v0.0.1-test.tar.gz"), b"abc").map_err(|e| e.to_string())?;
        write_sha256sums_for_dir(&tmp.path)?;
        let out = tmp.path.to_string_lossy().into_owned();
        let manifests_dir = tmp.path.join("manifests");
        fs::create_dir_all(&manifests_dir).map_err(|e| e.to_string())?;
        let real_manifest = tmp.path.join("real.rb");
        fs::write(&real_manifest, "class Mandrh; end\n").map_err(|e| e.to_string())?;
        symlink(&real_manifest, manifests_dir.join("mandrh.rb")).map_err(|e| e.to_string())?;
        assert!(cmd_verify(&tmp.path, &["--out".to_owned(), out.clone()]).is_err());

        let sums_dir = tmp.path.join("sums-link-dir");
        fs::create_dir_all(&sums_dir).map_err(|e| e.to_string())?;
        symlink(tmp.path.join("SHA256SUMS"), sums_dir.join("SHA256SUMS"))
            .map_err(|e| e.to_string())?;
        assert!(
            cmd_verify(
                &tmp.path,
                &["--out".to_owned(), sums_dir.to_string_lossy().into_owned()]
            )
            .is_err()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn prepare_archive_output_rejects_symlinks_and_dirs() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let tmp = make_temp_dir("mn-release-prep-arch")?;
        let target = tmp.path.join("out.tar.gz");
        fs::write(&target, b"old").map_err(|e| e.to_string())?;
        prepare_archive_output(&target)?;
        assert!(
            !target.exists(),
            "existing regular archive should be removed"
        );

        let real = tmp.path.join("real.bin");
        fs::write(&real, b"keep").map_err(|e| e.to_string())?;
        let sym_target = tmp.path.join("sym.tar.gz");
        symlink(&real, &sym_target).map_err(|e| e.to_string())?;
        assert!(prepare_archive_output(&sym_target).is_err());
        assert!(real.exists(), "symlink target must not be deleted");

        let dir_target = tmp.path.join("dir.tar.gz");
        fs::create_dir(&dir_target).map_err(|e| e.to_string())?;
        assert!(prepare_archive_output(&dir_target).is_err());

        let real_parent = tmp.path.join("real-parent");
        fs::create_dir(&real_parent).map_err(|e| e.to_string())?;
        let sym_parent = tmp.path.join("sym-parent");
        symlink(&real_parent, &sym_parent).map_err(|e| e.to_string())?;
        assert!(prepare_archive_output(&sym_parent.join("arch.tar.gz")).is_err());

        Ok(())
    }
}
