//! Canonical fail-closed Unix open flags, Windows reparse-point guards, and capped reads.

use crate::error::SiteError;
use crate::terminal::sanitize_terminal_text;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

pub(crate) fn is_system_root_symlink(path: &Path) -> bool {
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

pub(crate) fn reject_symlink_ancestors(dir: &Path) -> Result<(), SiteError> {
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
                    return Err(SiteError::SecurityViolation(format!(
                        "Refusing symlink or non-directory ancestor '{safe_path}'."
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(SiteError::Io(err)),
        }
    }
    Ok(())
}

fn verify_existing_real_dir(dir: &Path) -> Result<(), SiteError> {
    reject_symlink_ancestors(dir)?;
    let safe_path = sanitize_terminal_text(&dir.display().to_string());
    if is_system_root_symlink(dir) {
        let meta = fs::metadata(dir)?;
        if !meta.file_type().is_dir() {
            return Err(SiteError::SecurityViolation(format!(
                "Refusing non-directory '{safe_path}'."
            )));
        }
        return Ok(());
    }
    let meta = fs::symlink_metadata(dir)?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
        return Err(SiteError::SecurityViolation(format!(
            "Refusing symlink or non-directory '{safe_path}'."
        )));
    }
    Ok(())
}

pub(crate) fn ensure_safe_dir_nofollow(dir: &Path) -> Result<(), SiteError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let mut to_create: Vec<PathBuf> = Vec::new();
    let mut cur = dir;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(_) => {
                verify_existing_real_dir(cur)?;
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                to_create.push(cur.to_path_buf());
                match cur.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() && parent != cur => {
                        cur = parent;
                    }
                    _ => break,
                }
            }
            Err(err) => return Err(SiteError::Io(err)),
        }
    }
    for sub in to_create.into_iter().rev() {
        match fs::create_dir(&sub) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(SiteError::Io(err)),
        }
        verify_existing_real_dir(&sub)?;
    }
    verify_existing_real_dir(dir)
}

fn check_regular_target_or_missing(path: &Path) -> Result<(), SiteError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                let safe_path = sanitize_terminal_text(&path.display().to_string());
                return Err(SiteError::SecurityViolation(format!(
                    "Refusing to overwrite symlink or non-regular '{safe_path}'."
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SiteError::Io(err)),
    }
}

pub(crate) fn write_regular_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), SiteError> {
    let safe_path = sanitize_terminal_text(&path.display().to_string());
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_safe_dir_nofollow(parent)?;
    }
    check_regular_target_or_missing(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("asset");
    let pid = std::process::id();
    let mut opened = None;
    for _ in 0..64u32 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{base}.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o644);
        }
        apply_unix_nofollow_nonblock(&mut opts)?;
        match opts.open(&tmp) {
            Ok(file) => {
                opened = Some((tmp, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(SiteError::Io(err)),
        }
    }
    let Some((tmp, mut file)) = opened else {
        return Err(SiteError::SecurityViolation(format!(
            "Failed allocating unique temp file for '{safe_path}'."
        )));
    };
    let write_res = (|| -> io::Result<()> {
        let meta = file.metadata()?;
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "temp file is not regular",
            ));
        }
        file.write_all(bytes)?;
        file.sync_all()
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(SiteError::Io(err));
    }
    if let Err(err) = reject_symlink_ancestors(parent) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = check_regular_target_or_missing(path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(SiteError::Io(err));
    }
    Ok(())
}

pub(crate) fn read_regular_file_capped(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, SiteError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        reject_symlink_ancestors(parent)?;
    }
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

        let real_dir = base.join("real");
        let link_dir = base.join("link_dir");
        fs::create_dir_all(&real_dir).map_err(|e| e.to_string())?;
        symlink(&real_dir, &link_dir).map_err(|e| e.to_string())?;
        assert!(ensure_safe_dir_nofollow(&link_dir.join("sub")).is_err());
        assert!(write_regular_atomic_nofollow(&link_dir.join("out.bin"), b"no").is_err());
        assert!(write_regular_atomic_nofollow(&link, b"no").is_err());
        assert!(!real_dir.join("sub").exists());
        assert_eq!(fs::read(&target).ok().as_deref(), Some(&b"secret"[..]));

        let ok_file = real_dir.join("nested/ok.bin");
        write_regular_atomic_nofollow(&ok_file, b"ok").map_err(|e| e.to_string())?;
        assert_eq!(fs::read(&ok_file).ok().as_deref(), Some(&b"ok"[..]));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
