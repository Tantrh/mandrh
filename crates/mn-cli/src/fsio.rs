//! Fail-closed Unix nofollow/nonblock opens, Windows reparse-point guards, and capped reads.

use crate::terminal::sanitize_terminal_text;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

pub const MAX_CLI_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[cfg(unix)]
pub const fn unix_o_nofollow() -> Option<i32> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        Some(0o100000)
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "loongarch64",
            target_arch = "s390x"
        )
    ))]
    {
        Some(0x2_0000)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0100)
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "loongarch64",
                target_arch = "s390x"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        None
    }
}

#[cfg(unix)]
pub const fn unix_o_nonblock() -> Option<i32> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "loongarch64",
            target_arch = "s390x",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        Some(0x0800)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0004)
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "loongarch64",
                target_arch = "s390x",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        None
    }
}

pub fn apply_unix_nofollow_nonblock(opts: &mut OpenOptions) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let (Some(nofollow), Some(nonblock)) = (unix_o_nofollow(), unix_o_nonblock()) else {
            return Err(
                "Unsupported Unix target lacks verified O_NOFOLLOW/O_NONBLOCK flags.".to_owned(),
            );
        };
        opts.custom_flags(nofollow | nonblock);
    }
    #[cfg(not(unix))]
    {
        let _ = opts;
    }
    Ok(())
}

pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub fn is_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

pub fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|meta| !is_symlink_or_reparse(&meta) && meta.file_type().is_file())
}

pub fn reject_symlink_ancestors(dir: &Path) -> Result<(), String> {
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty()
            || ancestor.parent().is_none()
            || is_system_root_symlink(ancestor)
        {
            continue;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                    let safe_path = sanitize_terminal_text(&ancestor.display().to_string());
                    return Err(format!(
                        "Refusing symlink or non-directory ancestor '{safe_path}'."
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                let safe_path = sanitize_terminal_text(&ancestor.display().to_string());
                return Err(format!("Failed checking ancestor '{safe_path}': {err}"));
            }
        }
    }
    Ok(())
}

pub fn read_regular_utf8_capped(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<String, String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        reject_symlink_ancestors(parent)?;
    }
    let safe_path = sanitize_terminal_text(&path.display().to_string());
    let pre = fs::symlink_metadata(path)
        .map_err(|err| format!("Failed reading {label} '{safe_path}': {err}"))?;
    if is_symlink_or_reparse(&pre) || !pre.file_type().is_file() {
        return Err(format!(
            "{label} '{safe_path}' must be a regular non-symlink file."
        ));
    }
    if pre.len() > max_bytes {
        return Err(format!(
            "{label} '{safe_path}' exceeds {max_bytes} byte limit."
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_unix_nofollow_nonblock(&mut opts)?;
    let file = opts
        .open(path)
        .map_err(|err| format!("Failed reading {label} '{safe_path}': {err}"))?;
    let post = file
        .metadata()
        .map_err(|err| format!("Failed inspecting {label} '{safe_path}': {err}"))?;
    if is_symlink_or_reparse(&post) || !post.file_type().is_file() {
        return Err(format!("{label} '{safe_path}' is not a regular file."));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(format!(
                "{label} '{safe_path}' changed identity while opening."
            ));
        }
    }
    if post.len() > max_bytes {
        return Err(format!(
            "{label} '{safe_path}' exceeds {max_bytes} byte limit."
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("Failed reading {label} '{safe_path}': {err}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "{label} '{safe_path}' exceeds {max_bytes} byte limit."
        ));
    }
    String::from_utf8(buf).map_err(|err| format!("{label} '{safe_path}' is not valid UTF-8: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_utf8_capped_reads_and_enforces_limit() -> Result<(), String> {
        #[cfg(unix)]
        {
            assert!(unix_o_nofollow().is_some_and(|v| v != 0));
            assert!(unix_o_nonblock().is_some_and(|v| v != 0));
        }
        let base = std::env::temp_dir().join(format!("mn-cli-fsio-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let path = base.join("sample.txt");
        fs::write(&path, b"hello").map_err(|e| e.to_string())?;

        assert!(is_real_file(&path));
        assert_eq!(read_regular_utf8_capped(&path, 16, "sample")?, "hello");
        assert!(read_regular_utf8_capped(&path, 3, "sample").is_err());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn fsio_rejects_symlinks_and_symlink_parents() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("mn-cli-fsio-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let target = base.join("target.txt");
        let link = base.join("link.txt");
        fs::write(&target, b"secret").map_err(|e| e.to_string())?;
        symlink(&target, &link).map_err(|e| e.to_string())?;

        assert!(!is_real_file(&link));
        assert!(read_regular_utf8_capped(&link, 64, "sample").is_err());

        let real_dir = base.join("real");
        let link_dir = base.join("link_dir");
        fs::create_dir_all(&real_dir).map_err(|e| e.to_string())?;
        fs::write(real_dir.join("inside.txt"), b"ok").map_err(|e| e.to_string())?;
        symlink(&real_dir, &link_dir).map_err(|e| e.to_string())?;
        assert!(read_regular_utf8_capped(&link_dir.join("inside.txt"), 64, "sample").is_err());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
