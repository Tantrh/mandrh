//! Canonical fail-closed Unix open flags, Windows reparse-point guards, and capped reads.

use crate::error::SiteError;
use crate::terminal::sanitize_terminal_text;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

#[cfg(unix)]
pub(crate) const fn unix_o_nofollow() -> Option<i32> {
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
pub(crate) const fn unix_o_nonblock() -> Option<i32> {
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

pub(crate) fn apply_unix_nofollow_nonblock(opts: &mut OpenOptions) -> Result<(), SiteError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let (Some(nofollow), Some(nonblock)) = (unix_o_nofollow(), unix_o_nonblock()) else {
            return Err(SiteError::SecurityViolation(
                "Unsupported Unix target lacks verified O_NOFOLLOW/O_NONBLOCK flags.".to_owned(),
            ));
        };
        opts.custom_flags(nofollow | nonblock);
    }
    #[cfg(not(unix))]
    {
        let _ = opts;
    }
    Ok(())
}

pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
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

pub(crate) fn read_regular_file_capped(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, SiteError> {
    let safe_path = sanitize_terminal_text(&path.display().to_string());
    let pre = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&pre) || !pre.file_type().is_file() {
        return Err(SiteError::SecurityViolation(format!(
            "{label} '{safe_path}' must be a regular non-symlink file."
        )));
    }
    if pre.len() > max_bytes {
        return Err(SiteError::BudgetExceeded(format!(
            "{label} '{safe_path}' exceeds {max_bytes} byte limit."
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_unix_nofollow_nonblock(&mut opts)?;
    let file = opts.open(path)?;
    let post = file.metadata()?;
    if is_symlink_or_reparse(&post) || !post.file_type().is_file() {
        return Err(SiteError::SecurityViolation(format!(
            "{label} '{safe_path}' is not a regular file."
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(SiteError::SecurityViolation(format!(
                "{label} '{safe_path}' changed identity while opening."
            )));
        }
    }
    if post.len() > max_bytes {
        return Err(SiteError::BudgetExceeded(format!(
            "{label} '{safe_path}' exceeds {max_bytes} byte limit."
        )));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(SiteError::BudgetExceeded(format!(
            "{label} '{safe_path}' exceeds {max_bytes} byte limit."
        )));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_file_capped_reads_and_enforces_limit() -> Result<(), String> {
        #[cfg(unix)]
        {
            let nf = unix_o_nofollow().ok_or_else(|| "expected O_NOFOLLOW".to_owned())?;
            let nb = unix_o_nonblock().ok_or_else(|| "expected O_NONBLOCK".to_owned())?;
            assert_ne!(nf, 0);
            assert_ne!(nb, 0);
        }
        let base = std::env::temp_dir().join(format!("mn-site-fsio-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let path = base.join("sample.txt");
        fs::write(&path, b"hello").map_err(|e| e.to_string())?;

        let got = read_regular_file_capped(&path, 16, "sample").map_err(|e| e.to_string())?;
        assert_eq!(got, b"hello");
        assert!(matches!(
            read_regular_file_capped(&path, 3, "sample"),
            Err(SiteError::BudgetExceeded(_))
        ));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn read_regular_file_capped_rejects_symlinks() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("mn-site-fsio-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let target = base.join("target.txt");
        let link = base.join("link.txt");
        fs::write(&target, b"secret").map_err(|e| e.to_string())?;
        symlink(&target, &link).map_err(|e| e.to_string())?;

        assert!(matches!(
            read_regular_file_capped(&link, 64, "sample"),
            Err(SiteError::SecurityViolation(_))
        ));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
