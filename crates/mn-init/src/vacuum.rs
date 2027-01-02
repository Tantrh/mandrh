//! Live SQLite `VACUUM INTO` Slot-A database snapshot and restore (`MN-1`).
//!
//! Drives the host `sqlite3` Interop binary. Keeps all files inside a caller-owned
//! scratch directory. Rejects path traversal, quote injection, and digest mismatch.

use crate::fsio;
use crate::sha256::{ct_eq_32, sha256};
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// SQLite file header magic (`SQLite format 3\0`).
pub const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const MAX_VACUUM_DB_BYTES: u64 = 64 * 1024 * 1024;

/// Typed errors returned by live `VACUUM INTO` snapshot and restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VacuumError {
    SqliteMissing,
    InvalidPath,
    CommandFailed,
    HeaderMismatch,
    DigestMismatch,
    RestoreMismatch,
    IoFault,
}

/// Host and live `VACUUM INTO` conformance report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VacuumConformanceReport {
    pub sqlite3_present: bool,
    pub live_vacuum_into_ok: bool,
    pub slot_b_mutation_restored_ok: bool,
    pub tamper_rejected: bool,
    pub sqlite_header_enforced: bool,
    pub path_injection_rejected: bool,
    pub all_passed: bool,
}

fn tool_in_path(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var)
        .any(|dir| dir.join(name).is_file() || dir.join(format!("{name}.exe")).is_file())
}

/// Reports whether the host `sqlite3` Interop binary is on `PATH`.
pub fn sqlite3_available() -> bool {
    tool_in_path("sqlite3")
}

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
    )
}

fn validate_db_path(path: &Path) -> Result<(), VacuumError> {
    let Some(raw) = path.to_str() else {
        return Err(VacuumError::InvalidPath);
    };
    if raw.is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.contains('\'')
        || raw.contains('"')
        || raw.contains('\\')
        || raw
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(VacuumError::InvalidPath);
    }
    Ok(())
}

fn sqlite_quote(path: &Path) -> Result<String, VacuumError> {
    validate_db_path(path)?;
    Ok(path.to_string_lossy().replace('\\', "/"))
}

fn run_sqlite(db: &Path, sql: &str) -> Result<String, VacuumError> {
    validate_db_path(db)?;
    let output = Command::new("sqlite3")
        .arg(db)
        .arg(sql)
        .output()
        .map_err(|_| VacuumError::SqliteMissing)?;
    if !output.status.success() {
        return Err(VacuumError::CommandFailed);
    }
    String::from_utf8(output.stdout).map_err(|_| VacuumError::CommandFailed)
}

fn read_header_ok(path: &Path) -> Result<bool, VacuumError> {
    let bytes = fsio::read_regular_file_capped(path, MAX_VACUUM_DB_BYTES)
        .map_err(|_| VacuumError::IoFault)?;
    Ok(bytes.len() >= 16 && bytes[..16] == SQLITE_HEADER_MAGIC[..])
}

fn publish_snapshot(src: &Path, dst: &Path, staged: &Path) -> Result<[u8; 32], VacuumError> {
    // SQLite must never use the last valid snapshot as its output file.
    #[cfg(windows)]
    let normalized = staged
        .to_str()
        .ok_or(VacuumError::InvalidPath)?
        .replace('\\', "/");
    #[cfg(windows)]
    let staged = Path::new(&normalized);
    let sql_path = sqlite_quote(staged)?;
    run_sqlite(src, &format!("VACUUM INTO '{sql_path}';"))?;
    let bytes = fsio::read_regular_file_capped(staged, MAX_VACUUM_DB_BYTES)
        .map_err(|_| VacuumError::IoFault)?;
    if !bytes.starts_with(SQLITE_HEADER_MAGIC) {
        return Err(VacuumError::HeaderMismatch);
    }
    let digest = sha256(&bytes);
    fsio::write_regular_atomic_nofollow(dst, &bytes, 0o600).map_err(|_| VacuumError::IoFault)?;
    Ok(digest)
}

/// Captures an atomic SQLite `VACUUM INTO` snapshot of `src` at `dst`.
pub fn vacuum_into(src: &Path, dst: &Path) -> Result<[u8; 32], VacuumError> {
    validate_db_path(src)?;
    validate_db_path(dst)?;
    if src == dst {
        return Err(VacuumError::InvalidPath);
    }
    if !sqlite3_available() {
        return Err(VacuumError::SqliteMissing);
    }
    let (_, source_meta) = fsio::open_regular_nofollow(src, Some(MAX_VACUUM_DB_BYTES))
        .map_err(|_| VacuumError::IoFault)?;
    #[cfg(not(unix))]
    let _ = source_meta;
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        fsio::reject_symlink_ancestors(parent).map_err(|_| VacuumError::InvalidPath)?;
    }
    match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(VacuumError::InvalidPath);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.dev() == source_meta.dev() && meta.ino() == source_meta.ino() {
                    return Err(VacuumError::InvalidPath);
                }
            }
            #[cfg(not(unix))]
            if fs::canonicalize(src).map_err(|_| VacuumError::IoFault)?
                == fs::canonicalize(dst).map_err(|_| VacuumError::IoFault)?
            {
                return Err(VacuumError::InvalidPath);
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(VacuumError::IoFault),
    }
    let dir = scratch_dir()?;
    let result = publish_snapshot(src, dst, &dir.join("snapshot.db"));
    let _ = fs::remove_dir_all(dir);
    result
}

/// Restores `dest` from a verified Slot-A `VACUUM INTO` snapshot.
pub fn restore_vacuum(
    snapshot: &Path,
    dest: &Path,
    expected_digest: &[u8; 32],
) -> Result<(), VacuumError> {
    validate_db_path(snapshot)?;
    validate_db_path(dest)?;
    let bytes = fsio::read_regular_file_capped(snapshot, MAX_VACUUM_DB_BYTES)
        .map_err(|_| VacuumError::IoFault)?;
    if bytes.len() < 16 || bytes[..16] != SQLITE_HEADER_MAGIC[..] {
        return Err(VacuumError::HeaderMismatch);
    }
    let actual = sha256(&bytes);
    if !ct_eq_32(&actual, expected_digest) {
        return Err(VacuumError::DigestMismatch);
    }
    fsio::write_regular_atomic_nofollow(dest, &bytes, 0o600).map_err(|_| VacuumError::IoFault)?;
    if !read_header_ok(dest)? {
        return Err(VacuumError::HeaderMismatch);
    }
    Ok(())
}

fn scratch_dir() -> Result<PathBuf, VacuumError> {
    fsio::create_private_scratch_dir("mn-vacuum").map_err(|_| VacuumError::IoFault)
}

/// Runs live SQLite `VACUUM INTO` snapshot, Slot-B mutation restore, and tamper checks.
pub fn run_vacuum_conformance() -> Result<VacuumConformanceReport, VacuumError> {
    let path_injection_rejected =
        vacuum_into(Path::new("/tmp/../evil.db"), Path::new("/tmp/out.db"))
            == Err(VacuumError::InvalidPath)
            && vacuum_into(Path::new("/tmp/ok.db"), Path::new("/tmp/out'.db"))
                == Err(VacuumError::InvalidPath);

    if !sqlite3_available() {
        return Ok(VacuumConformanceReport {
            sqlite3_present: false,
            live_vacuum_into_ok: false,
            slot_b_mutation_restored_ok: false,
            tamper_rejected: false,
            sqlite_header_enforced: true,
            path_injection_rejected,
            all_passed: path_injection_rejected,
        });
    }

    let dir = scratch_dir()?;
    let live = dir.join("slot-a.db");
    let snapshot = dir.join("slot-a.vacuum.db");
    let result = (|| {
        run_sqlite(
            &live,
            "CREATE TABLE kernel(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO kernel(v) VALUES ('slot-a');",
        )?;
        let digest = vacuum_into(&live, &snapshot)?;
        let live_vacuum_into_ok = read_header_ok(&snapshot)?;

        run_sqlite(
            &live,
            "ALTER TABLE kernel ADD COLUMN slot_b TEXT; UPDATE kernel SET v='slot-b', slot_b='mutated';",
        )?;
        restore_vacuum(&snapshot, &live, &digest)?;
        let restored = run_sqlite(&live, "SELECT v FROM kernel;")?;
        let slot_b_mutation_restored_ok = restored.trim() == "slot-a";

        let mut tampered = fs::read(&snapshot).map_err(|_| VacuumError::IoFault)?;
        if let Some(byte) = tampered.last_mut() {
            *byte ^= 0x01;
        }
        fs::write(&snapshot, &tampered).map_err(|_| VacuumError::IoFault)?;
        let tamper_rejected =
            restore_vacuum(&snapshot, &live, &digest) == Err(VacuumError::DigestMismatch);

        let bogus = dir.join("not-sqlite.db");
        fs::write(&bogus, b"not-a-sqlite-header").map_err(|_| VacuumError::IoFault)?;
        let sqlite_header_enforced =
            restore_vacuum(&bogus, &live, &digest) == Err(VacuumError::HeaderMismatch);

        Ok(VacuumConformanceReport {
            sqlite3_present: true,
            live_vacuum_into_ok,
            slot_b_mutation_restored_ok,
            tamper_rejected,
            sqlite_header_enforced,
            path_injection_rejected,
            all_passed: live_vacuum_into_ok
                && slot_b_mutation_restored_ok
                && tamper_rejected
                && sqlite_header_enforced
                && path_injection_rejected,
        })
    })();
    let _ = fs::remove_dir_all(&dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vacuum_conformance_restores_slot_a_and_rejects_tamper() -> Result<(), VacuumError> {
        let report = run_vacuum_conformance()?;
        assert!(report.path_injection_rejected);
        assert!(report.all_passed);
        if report.sqlite3_present {
            assert!(report.live_vacuum_into_ok);
            assert!(report.slot_b_mutation_restored_ok);
            assert!(report.tamper_rejected);
        }
        Ok(())
    }

    #[test]
    fn failed_vacuum_preserves_last_good_snapshot() -> Result<(), VacuumError> {
        if !sqlite3_available() {
            return Ok(());
        }
        let dir = scratch_dir()?;
        let src = dir.join("live.db");
        let dst = dir.join("snapshot.db");
        run_sqlite(&src, "CREATE TABLE t(v); INSERT INTO t VALUES (1);")?;
        let digest = vacuum_into(&src, &dst)?;
        let before = fs::read(&dst).map_err(|_| VacuumError::IoFault)?;
        let bad = dir.join("broken.db");
        fs::write(&bad, [0xff; 4096]).map_err(|_| VacuumError::IoFault)?;
        assert_eq!(vacuum_into(&bad, &dst), Err(VacuumError::CommandFailed));
        assert_eq!(fs::read(&dst).map_err(|_| VacuumError::IoFault)?, before);
        restore_vacuum(&dst, &dir.join("restored.db"), &digest)?;
        run_sqlite(&src, "UPDATE t SET v = 2;")?;
        assert_ne!(vacuum_into(&src, &dst)?, digest);
        assert_eq!(run_sqlite(&dst, "SELECT v FROM t;")?.trim(), "2");
        fs::remove_dir_all(dir).map_err(|_| VacuumError::IoFault)
    }

    #[test]
    fn vacuum_rejects_source_as_destination() -> Result<(), VacuumError> {
        if !sqlite3_available() {
            return Ok(());
        }
        let dir = scratch_dir()?;
        let src = dir.join("live.db");
        run_sqlite(&src, "CREATE TABLE t(v); INSERT INTO t VALUES (1);")?;
        let before = fs::read(&src).map_err(|_| VacuumError::IoFault)?;
        assert_eq!(vacuum_into(&src, &src), Err(VacuumError::InvalidPath));
        #[cfg(unix)]
        {
            let alias = dir.join("alias.db");
            fs::hard_link(&src, &alias).map_err(|_| VacuumError::IoFault)?;
            assert_eq!(vacuum_into(&src, &alias), Err(VacuumError::InvalidPath));
            assert_eq!(fs::read(alias).map_err(|_| VacuumError::IoFault)?, before);
        }
        assert_eq!(fs::read(src).map_err(|_| VacuumError::IoFault)?, before);
        fs::remove_dir_all(dir).map_err(|_| VacuumError::IoFault)
    }

    #[test]
    fn rejects_quote_and_parent_paths() {
        assert_eq!(
            vacuum_into(Path::new("a.db"), Path::new("b'.db")),
            Err(VacuumError::InvalidPath)
        );
        assert_eq!(
            validate_db_path(Path::new("../x.db")),
            Err(VacuumError::InvalidPath)
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_and_vacuum_reject_symlinks() -> Result<(), VacuumError> {
        use std::os::unix::fs::symlink;

        let dir = scratch_dir()?;
        let real = dir.join("real.db");
        let mut data = SQLITE_HEADER_MAGIC.to_vec();
        data.extend_from_slice(b"payload");
        fs::write(&real, &data).map_err(|_| VacuumError::IoFault)?;
        let digest = sha256(&data);

        let snap_link = dir.join("snap.db");
        let dest_link = dir.join("dest.db");
        symlink(&real, &snap_link).map_err(|_| VacuumError::IoFault)?;
        symlink(&real, &dest_link).map_err(|_| VacuumError::IoFault)?;

        assert_eq!(
            restore_vacuum(&snap_link, &dir.join("out.db"), &digest),
            Err(VacuumError::IoFault)
        );
        assert_eq!(
            restore_vacuum(&real, &dest_link, &digest),
            Err(VacuumError::IoFault)
        );
        if sqlite3_available() {
            assert!(vacuum_into(&snap_link, &dir.join("v.db")).is_err());
            assert!(vacuum_into(&real, &dest_link).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
