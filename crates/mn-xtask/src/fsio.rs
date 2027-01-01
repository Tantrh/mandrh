//! Fail-closed Unix nofollow/nonblock opens, Windows reparse-point guards, and capped reads.

use crate::terminal::sanitize_terminal_text;
#[cfg(unix)]
use crate::{unix_o_nofollow, unix_o_nonblock};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_XTASK_FILE_BYTES: u64 = 8 * 1024 * 1024;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn apply_unix_nofollow_nonblock(opts: &mut OpenOptions) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let nofollow = unix_o_nofollow();
        let nonblock = unix_o_nonblock();
        if nofollow == 0 || nonblock == 0 {
            return Err(
                "Unsupported Unix target lacks verified O_NOFOLLOW/O_NONBLOCK flags.".to_owned(),
            );
        }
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

pub fn verify_existing_real_dir(dir: &Path) -> Result<(), String> {
    reject_symlink_ancestors(dir)?;
    let safe_path = sanitize_terminal_text(&dir.display().to_string());
    if is_system_root_symlink(dir) {
        let meta = fs::metadata(dir)
            .map_err(|err| format!("Failed checking directory '{safe_path}': {err}"))?;
        if !meta.file_type().is_dir() {
            return Err(format!("Refusing non-directory '{safe_path}'."));
        }
        return Ok(());
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|err| format!("Failed checking directory '{safe_path}': {err}"))?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
        return Err(format!("Refusing symlink or non-directory '{safe_path}'."));
    }
    Ok(())
}

pub fn ensure_safe_dir_nofollow(dir: &Path) -> Result<(), String> {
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
                let safe_path = sanitize_terminal_text(&cur.display().to_string());
                return Err(format!("Failed checking directory '{safe_path}': {err}"));
            }
        }
    }
    for sub in to_create.into_iter().rev() {
        match fs::create_dir(&sub) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                let safe_path = sanitize_terminal_text(&sub.display().to_string());
                return Err(format!("Failed creating directory '{safe_path}': {err}"));
            }
        }
        verify_existing_real_dir(&sub)?;
    }
    verify_existing_real_dir(dir)
}

fn check_regular_target_or_missing(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                let safe_path = sanitize_terminal_text(&path.display().to_string());
                return Err(format!(
                    "Refusing to overwrite symlink or non-regular '{safe_path}'."
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => {
            let safe_path = sanitize_terminal_text(&path.display().to_string());
            Err(format!("Failed checking '{safe_path}': {err}"))
        }
    }
}

pub fn write_regular_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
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
            Err(err) => {
                return Err(format!(
                    "Failed creating temp file for '{safe_path}': {err}"
                ));
            }
        }
    }
    let Some((tmp, mut file)) = opened else {
        return Err(format!(
            "Failed allocating unique temp file for '{safe_path}'."
        ));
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
        return Err(format!("Failed writing '{safe_path}': {err}"));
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
        return Err(format!("Failed renaming temp file to '{safe_path}': {err}"));
    }
    Ok(())
}

pub fn open_regular_nofollow(
    path: &Path,
    max_bytes: Option<u64>,
    label: &str,
) -> Result<(File, fs::Metadata), String> {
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
    if let Some(limit) = max_bytes
        && pre.len() > limit
    {
        return Err(format!("{label} '{safe_path}' exceeds {limit} byte limit."));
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
    if let Some(limit) = max_bytes
        && post.len() > limit
    {
        return Err(format!("{label} '{safe_path}' exceeds {limit} byte limit."));
    }
    Ok((file, post))
}

pub fn read_regular_file_capped(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, String> {
    let safe_path = sanitize_terminal_text(&path.display().to_string());
    let (file, _) = open_regular_nofollow(path, Some(max_bytes), label)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("Failed reading {label} '{safe_path}': {err}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "{label} '{safe_path}' exceeds {max_bytes} byte limit."
        ));
    }
    Ok(buf)
}

pub fn read_regular_utf8_capped(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<String, String> {
    let safe_path = sanitize_terminal_text(&path.display().to_string());
    let bytes = read_regular_file_capped(path, max_bytes, label)?;
    String::from_utf8(bytes)
        .map_err(|err| format!("{label} '{safe_path}' is not valid UTF-8: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_file_capped_reads_and_enforces_limit() -> Result<(), String> {
        #[cfg(unix)]
        {
            assert_ne!(unix_o_nofollow(), 0);
            assert_ne!(unix_o_nonblock(), 0);
        }
        let base = std::env::temp_dir().join(format!("mn-xtask-fsio-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let path = base.join("sample.txt");
        fs::write(&path, b"hello").map_err(|e| e.to_string())?;

        let got = read_regular_utf8_capped(&path, 16, "sample")?;
        assert_eq!(got, "hello");
        assert!(read_regular_file_capped(&path, 3, "sample").is_err());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn fsio_rejects_symlinks_and_writes_atomically() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("mn-xtask-fsio-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let target = base.join("target.txt");
        let link = base.join("link.txt");
        fs::write(&target, b"secret").map_err(|e| e.to_string())?;
        symlink(&target, &link).map_err(|e| e.to_string())?;

        assert!(read_regular_file_capped(&link, 64, "sample").is_err());
        assert!(open_regular_nofollow(&link, Some(64), "sample").is_err());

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
        write_regular_atomic_nofollow(&ok_file, b"ok")?;
        assert_eq!(fs::read(&ok_file).ok().as_deref(), Some(&b"ok"[..]));

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
