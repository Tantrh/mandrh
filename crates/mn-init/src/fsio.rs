//! Fail-closed Unix nofollow/nonblock opens, Windows reparse-point guards, and atomic writes.

use std::fs::{self, DirBuilder, File, OpenOptions};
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

pub(crate) fn apply_unix_nofollow_nonblock(opts: &mut OpenOptions) -> Result<(), String> {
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

pub(crate) fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|meta| !is_symlink_or_reparse(&meta) && meta.file_type().is_file())
}

pub(crate) fn reject_symlink_ancestors(dir: &Path) -> Result<(), String> {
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
                    return Err(format!(
                        "Refusing symlink or non-directory ancestor '{}'.",
                        ancestor.display()
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!(
                    "Failed checking ancestor '{}': {err}",
                    ancestor.display()
                ));
            }
        }
    }
    Ok(())
}

fn verify_existing_real_dir(dir: &Path) -> Result<(), String> {
    reject_symlink_ancestors(dir)?;
    if is_system_root_symlink(dir) {
        let meta = fs::metadata(dir)
            .map_err(|err| format!("Failed checking directory '{}': {err}", dir.display()))?;
        if !meta.file_type().is_dir() {
            return Err(format!("Refusing non-directory '{}'.", dir.display()));
        }
        return Ok(());
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|err| format!("Failed checking directory '{}': {err}", dir.display()))?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
        return Err(format!(
            "Refusing symlink or non-directory '{}'.",
            dir.display()
        ));
    }
    Ok(())
}

pub(crate) fn ensure_safe_dir_nofollow(dir: &Path) -> Result<(), String> {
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
            Err(err) => {
                return Err(format!(
                    "Failed checking directory '{}': {err}",
                    cur.display()
                ));
            }
        }
    }
    for sub in to_create.into_iter().rev() {
        match fs::create_dir(&sub) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "Failed creating directory '{}': {err}",
                    sub.display()
                ));
            }
        }
        verify_existing_real_dir(&sub)?;
    }
    verify_existing_real_dir(dir)
}

pub(crate) fn create_private_scratch_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    reject_symlink_ancestors(&base)?;
    let pid = std::process::id();
    for _ in 0..64u32 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("{prefix}-{pid}-{seq}"));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut private = DirBuilder::new();
            private.mode(0o700);
            private
        };
        #[cfg(not(unix))]
        let builder = DirBuilder::new();
        match builder.create(&dir) {
            Ok(()) => {
                verify_existing_real_dir(&dir)?;
                return Ok(dir);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("Failed creating scratch dir: {err}")),
        }
    }
    Err("Failed allocating unique private scratch dir.".to_owned())
}

pub(crate) fn open_regular_nofollow(
    path: &Path,
    max_bytes: Option<u64>,
) -> Result<(File, fs::Metadata), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        reject_symlink_ancestors(parent)?;
    }
    let pre = fs::symlink_metadata(path)
        .map_err(|err| format!("Failed checking '{}': {err}", path.display()))?;
    if is_symlink_or_reparse(&pre) || !pre.file_type().is_file() {
        return Err(format!(
            "Path '{}' must be a regular non-symlink file.",
            path.display()
        ));
    }
    if let Some(limit) = max_bytes
        && pre.len() > limit
    {
        return Err(format!(
            "Path '{}' exceeds {limit} byte limit.",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_unix_nofollow_nonblock(&mut opts)?;
    let file = opts
        .open(path)
        .map_err(|err| format!("Failed opening '{}': {err}", path.display()))?;
    let post = file
        .metadata()
        .map_err(|err| format!("Failed inspecting '{}': {err}", path.display()))?;
    if is_symlink_or_reparse(&post) || !post.file_type().is_file() {
        return Err(format!("Path '{}' is not a regular file.", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(format!(
                "Path '{}' changed identity while opening.",
                path.display()
            ));
        }
    }
    if let Some(limit) = max_bytes
        && post.len() > limit
    {
        return Err(format!(
            "Path '{}' exceeds {limit} byte limit.",
            path.display()
        ));
    }
    Ok((file, post))
}

pub(crate) fn read_regular_file_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let (file, _) = open_regular_nofollow(path, Some(max_bytes))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("Failed reading '{}': {err}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "Path '{}' exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    Ok(buf)
}

fn check_regular_target_or_missing(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(format!(
                    "Refusing to overwrite symlink or non-regular '{}'.",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("Failed checking '{}': {err}", path.display())),
    }
}

pub(crate) fn write_regular_atomic_nofollow(
    path: &Path,
    bytes: &[u8],
    unix_mode: u32,
) -> Result<(), String> {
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
    let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("tmp");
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
            opts.mode(unix_mode);
        }
        #[cfg(not(unix))]
        let _ = unix_mode;
        apply_unix_nofollow_nonblock(&mut opts)?;
        match opts.open(&tmp) {
            Ok(file) => {
                opened = Some((tmp, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("Failed creating temp file: {err}")),
        }
    }
    let Some((tmp, mut file)) = opened else {
        return Err("Failed allocating unique temp file.".to_owned());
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
        return Err(format!("Failed writing '{}': {err}", path.display()));
    }
    if let Err(err) =
        reject_symlink_ancestors(parent).and_then(|()| check_regular_target_or_missing(path))
    {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed installing '{}': {err}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_dir_capped_read_and_atomic_write_work() -> Result<(), String> {
        let dir = create_private_scratch_dir("mn-init-fsio")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dmode = fs::metadata(&dir)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode();
            assert_eq!(dmode & 0o777, 0o700);
        }
        let secret = dir.join("secret.key");
        write_regular_atomic_nofollow(&secret, b"key-bytes", 0o600)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let fmode = fs::metadata(&secret)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode();
            assert_eq!(fmode & 0o777, 0o600);
        }
        assert_eq!(read_regular_file_capped(&secret, 32)?, b"key-bytes");
        assert!(read_regular_file_capped(&secret, 4).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn fsio_rejects_symlinks_on_read_write_and_dir_creation() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let dir = create_private_scratch_dir("mn-init-fsio-sym")?;
        let target = dir.join("target.bin");
        let link = dir.join("link.bin");
        fs::write(&target, b"keep").map_err(|e| e.to_string())?;
        symlink(&target, &link).map_err(|e| e.to_string())?;

        assert!(!is_real_file(&link));
        assert!(open_regular_nofollow(&link, Some(64)).is_err());
        assert!(read_regular_file_capped(&link, 64).is_err());
        assert!(write_regular_atomic_nofollow(&link, b"bad", 0o600).is_err());
        assert_eq!(fs::read(&target).ok().as_deref(), Some(&b"keep"[..]));

        let real_dir = dir.join("real");
        let link_dir = dir.join("link_dir");
        fs::create_dir(&real_dir).map_err(|e| e.to_string())?;
        symlink(&real_dir, &link_dir).map_err(|e| e.to_string())?;
        assert!(ensure_safe_dir_nofollow(&link_dir.join("sub")).is_err());
        assert!(write_regular_atomic_nofollow(&link_dir.join("out.bin"), b"bad", 0o600).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
