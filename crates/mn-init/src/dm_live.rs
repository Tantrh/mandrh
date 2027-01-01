//! Live `dm-crypt` + `dm-integrity` loop suite (`MN-1`).
//!
//! Runs only on Linux with `cryptsetup`, `integritysetup`, `losetup`, root,
//! `dm-crypt`, and `dm-integrity`. Other hosts record an honest fail-closed
//! probe. Never formats a host disk. The stacked path opens `aes-xts`
//! `dm-crypt` on top of `sha256` `dm-integrity`.

use crate::fsio;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

const INTEGRITY_PAYLOAD: &[u8] = b"MN-STATE-DM-INTEGRITY-V1";
const CRYPT_PAYLOAD: &[u8] = b"MN-STATE-DM-CRYPT-V1";
const STACK_PAYLOAD: &[u8] = b"MN-STATE-STACK-V1";
const SECTOR: usize = 512;
const INTEGRITY_IMAGE_BYTES: usize = 64 * 1024 * 1024;
const CRYPT_IMAGE_BYTES: usize = 16 * 1024 * 1024;
const STACK_IMAGE_BYTES: usize = 32 * 1024 * 1024;
const CRYPT_KEY: [u8; 32] = [0x11; 32];
const CRYPT_WRONG_KEY: [u8; 32] = [0x22; 32];

/// Live `dm-crypt` + `dm-integrity` report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmLiveReport {
    pub os_linux: bool,
    pub cryptsetup_present: bool,
    pub integritysetup_present: bool,
    pub losetup_present: bool,
    pub root_capable: bool,
    pub live_integrity_ok: bool,
    pub tamper_rejected: bool,
    pub live_crypt_ok: bool,
    pub wrong_key_rejected: bool,
    pub live_stack_ok: bool,
    pub stack_tamper_rejected: bool,
    pub stack_wrong_key_rejected: bool,
    pub fail_closed: bool,
    pub all_passed: bool,
}

fn tool_in_path(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var).any(|dir| dir.join(name).is_file())
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .is_some_and(|s| s.trim() == "0")
}

fn scratch_dir(tag: &str) -> Result<PathBuf, ()> {
    fsio::create_private_scratch_dir(&format!("mn-{tag}")).map_err(|_| ())
}

fn run_cmd(bin: &str, args: &[&str]) -> Result<String, ()> {
    let output = Command::new(bin).args(args).output().map_err(|_| ())?;
    if !output.status.success() {
        return Err(());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn mapper_name(prefix: &str) -> String {
    format!("{prefix}{}", std::process::id() % 100_000)
}

fn sector_with_payload(payload: &[u8]) -> [u8; SECTOR] {
    let mut sector = [0u8; SECTOR];
    sector[..payload.len()].copy_from_slice(payload);
    sector
}

fn write_image(path: &Path, bytes: usize) -> Result<(), ()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fsio::reject_symlink_ancestors(parent).map_err(|_| ())?;
    }
    if fs::symlink_metadata(path).is_ok() {
        return Err(());
    }
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    fsio::apply_unix_nofollow_nonblock(&mut opts).map_err(|_| ())?;
    let mut file = opts.open(path).map_err(|_| ())?;
    file.write_all(&vec![0u8; bytes]).map_err(|_| ())
}

fn write_key(path: &Path, key: &[u8]) -> Result<(), ()> {
    fsio::write_regular_atomic_nofollow(path, key, 0o600).map_err(|_| ())
}

fn find_payload_offset(image: &Path, payload: &[u8]) -> Result<u64, ()> {
    let (mut file, _) = fsio::open_regular_nofollow(image, None).map_err(|_| ())?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut file_pos = 0u64;
    let mut carry = Vec::new();
    loop {
        let n = file.read(&mut buf).map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        let mut window = carry.clone();
        window.extend_from_slice(&buf[..n]);
        if let Some(pos) = window.windows(payload.len()).position(|w| w == payload) {
            let window_start = file_pos.saturating_sub(carry.len() as u64);
            return Ok(window_start + pos as u64);
        }
        let keep = payload.len().saturating_sub(1).min(window.len());
        carry = window[window.len() - keep..].to_vec();
        file_pos = file_pos.saturating_add(n as u64);
    }
}

fn load_module(name: &str) {
    let _ = Command::new("modprobe").arg(name).output();
}

fn run_live_integrity() -> Result<(bool, bool), ()> {
    load_module("dm_integrity");
    let dir = scratch_dir("dmi")?;
    let image = dir.join("state.img");
    write_image(&image, INTEGRITY_IMAGE_BYTES)?;
    let loop_dev = run_cmd("losetup", &["-f", "--show", &image.to_string_lossy()])?;
    let mapper = mapper_name("mnst");
    let cleanup = |loop_dev: &str, mapper: &str, dir: &Path| {
        let _ = Command::new("integritysetup")
            .args(["close", mapper])
            .output();
        let _ = Command::new("losetup").args(["-d", loop_dev]).output();
        let _ = fs::remove_dir_all(dir);
    };

    let format = Command::new("integritysetup")
        .args(["format", &loop_dev, "--integrity", "sha256", "--batch-mode"])
        .output()
        .map_err(|_| ())?;
    if !format.status.success() {
        cleanup(&loop_dev, &mapper, &dir);
        return Err(());
    }
    let open = Command::new("integritysetup")
        .args(["open", &loop_dev, &mapper, "--integrity-recalculate"])
        .output()
        .map_err(|_| ())?;
    if !open.status.success() {
        cleanup(&loop_dev, &mapper, &dir);
        return Err(());
    }
    let mapper_path = PathBuf::from(format!("/dev/mapper/{mapper}"));
    let sector = sector_with_payload(INTEGRITY_PAYLOAD);
    let write_ok = OpenOptions::new()
        .write(true)
        .open(&mapper_path)
        .and_then(|mut f| f.write_all(&sector))
        .is_ok();
    let mut read_back = [0u8; SECTOR];
    let read_ok = OpenOptions::new()
        .read(true)
        .open(&mapper_path)
        .and_then(|mut f| f.read_exact(&mut read_back))
        .is_ok()
        && read_back == sector;
    let _ = Command::new("integritysetup")
        .args(["close", &mapper])
        .output();

    let tamper_rejected = match find_payload_offset(&image, INTEGRITY_PAYLOAD) {
        Ok(off) => {
            let flipped = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&loop_dev)
                .and_then(|mut dev| {
                    dev.seek(SeekFrom::Start(off))?;
                    dev.write_all(&[0x5A])?;
                    dev.flush()
                })
                .is_ok();
            if !flipped {
                false
            } else {
                let reopen = Command::new("integritysetup")
                    .args(["open", &loop_dev, &mapper])
                    .output()
                    .map_err(|_| ())?;
                if reopen.status.success() {
                    let mut buf = [0u8; SECTOR];
                    let read = OpenOptions::new()
                        .read(true)
                        .open(&mapper_path)
                        .and_then(|mut f| f.read_exact(&mut buf));
                    let _ = Command::new("integritysetup")
                        .args(["close", &mapper])
                        .output();
                    read.is_err() || buf != sector
                } else {
                    true
                }
            }
        }
        Err(()) => false,
    };
    cleanup(&loop_dev, &mapper, &dir);
    Ok((write_ok && read_ok, tamper_rejected))
}

fn crypt_open(dev: &str, mapper: &str, key_file: &Path) -> Result<(), ()> {
    let output = Command::new("cryptsetup")
        .args([
            "open",
            "--type",
            "plain",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "256",
            "--key-file",
            &key_file.to_string_lossy(),
            dev,
            mapper,
        ])
        .output()
        .map_err(|_| ())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(())
    }
}

fn integrity_open(dev: &str, mapper: &str, recalculate: bool) -> Result<(), ()> {
    let mut args = vec!["open", dev, mapper];
    if recalculate {
        args.push("--integrity-recalculate");
    }
    let output = Command::new("integritysetup")
        .args(&args)
        .output()
        .map_err(|_| ())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(())
    }
}

fn integrity_close(mapper: &str) {
    let _ = Command::new("integritysetup")
        .args(["close", mapper])
        .output();
}

fn mapper_path(mapper: &str) -> PathBuf {
    PathBuf::from(format!("/dev/mapper/{mapper}"))
}

fn crypt_close(mapper: &str) {
    let _ = Command::new("cryptsetup").args(["close", mapper]).output();
}

fn read_mapper_sector(mapper: &str) -> Result<[u8; SECTOR], ()> {
    let mapper_path = PathBuf::from(format!("/dev/mapper/{mapper}"));
    let mut buf = [0u8; SECTOR];
    OpenOptions::new()
        .read(true)
        .open(&mapper_path)
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|_| ())?;
    Ok(buf)
}

fn run_live_crypt() -> Result<(bool, bool), ()> {
    load_module("dm_crypt");
    let dir = scratch_dir("dmc")?;
    let image = dir.join("state.img");
    let key_file = dir.join("key.bin");
    let wrong_file = dir.join("wrong.bin");
    write_image(&image, CRYPT_IMAGE_BYTES)?;
    write_key(&key_file, &CRYPT_KEY)?;
    write_key(&wrong_file, &CRYPT_WRONG_KEY)?;
    let loop_dev = run_cmd("losetup", &["-f", "--show", &image.to_string_lossy()])?;
    let mapper = mapper_name("mncr");
    let cleanup = |loop_dev: &str, mapper: &str, dir: &Path| {
        crypt_close(mapper);
        let _ = Command::new("losetup").args(["-d", loop_dev]).output();
        let _ = fs::remove_dir_all(dir);
    };

    if crypt_open(&loop_dev, &mapper, &key_file).is_err() {
        cleanup(&loop_dev, &mapper, &dir);
        return Err(());
    }
    let mapper_path = PathBuf::from(format!("/dev/mapper/{mapper}"));
    let sector = sector_with_payload(CRYPT_PAYLOAD);
    let write_ok = OpenOptions::new()
        .write(true)
        .open(&mapper_path)
        .and_then(|mut f| f.write_all(&sector))
        .is_ok();
    let read_ok = read_mapper_sector(&mapper).ok() == Some(sector);
    crypt_close(&mapper);

    let ciphertext_hides_payload = find_payload_offset(&image, CRYPT_PAYLOAD).is_err();

    let wrong_key_rejected = if crypt_open(&loop_dev, &mapper, &wrong_file).is_ok() {
        let wrong_read = read_mapper_sector(&mapper).ok();
        crypt_close(&mapper);
        wrong_read != Some(sector)
    } else {
        true
    };

    let reopen_ok = crypt_open(&loop_dev, &mapper, &key_file).is_ok()
        && read_mapper_sector(&mapper).ok() == Some(sector);
    crypt_close(&mapper);
    cleanup(&loop_dev, &mapper, &dir);
    Ok((
        write_ok && read_ok && ciphertext_hides_payload && reopen_ok,
        wrong_key_rejected,
    ))
}

fn run_live_stack() -> Result<(bool, bool, bool), ()> {
    load_module("dm_integrity");
    load_module("dm_crypt");
    let dir = scratch_dir("dms")?;
    let image = dir.join("state.img");
    let key_file = dir.join("key.bin");
    let wrong_file = dir.join("wrong.bin");
    write_image(&image, STACK_IMAGE_BYTES)?;
    write_key(&key_file, &CRYPT_KEY)?;
    write_key(&wrong_file, &CRYPT_WRONG_KEY)?;
    let loop_dev = run_cmd("losetup", &["-f", "--show", &image.to_string_lossy()])?;
    let int_mapper = mapper_name("mnin");
    let crypt_mapper = mapper_name("mnsc");
    let cleanup = |loop_dev: &str, int_mapper: &str, crypt_mapper: &str, dir: &Path| {
        crypt_close(crypt_mapper);
        integrity_close(int_mapper);
        let _ = Command::new("losetup").args(["-d", loop_dev]).output();
        let _ = fs::remove_dir_all(dir);
    };

    let format = Command::new("integritysetup")
        .args(["format", &loop_dev, "--integrity", "sha256", "--batch-mode"])
        .output()
        .map_err(|_| ())?;
    if !format.status.success() {
        cleanup(&loop_dev, &int_mapper, &crypt_mapper, &dir);
        return Err(());
    }
    if integrity_open(&loop_dev, &int_mapper, true).is_err() {
        cleanup(&loop_dev, &int_mapper, &crypt_mapper, &dir);
        return Err(());
    }
    let int_dev = mapper_path(&int_mapper);
    let int_dev_str = int_dev.to_string_lossy().into_owned();
    if crypt_open(&int_dev_str, &crypt_mapper, &key_file).is_err() {
        cleanup(&loop_dev, &int_mapper, &crypt_mapper, &dir);
        return Err(());
    }
    let sector = sector_with_payload(STACK_PAYLOAD);
    let write_ok = OpenOptions::new()
        .write(true)
        .open(mapper_path(&crypt_mapper))
        .and_then(|mut f| f.write_all(&sector))
        .is_ok();
    let read_ok = read_mapper_sector(&crypt_mapper).ok() == Some(sector);
    crypt_close(&crypt_mapper);

    let ciphertext_hides_payload = find_payload_offset(&image, STACK_PAYLOAD).is_err();
    let wrong_key_rejected = if crypt_open(&int_dev_str, &crypt_mapper, &wrong_file).is_ok() {
        let wrong_read = read_mapper_sector(&crypt_mapper).ok();
        crypt_close(&crypt_mapper);
        wrong_read != Some(sector)
    } else {
        true
    };
    let reopen_ok = crypt_open(&int_dev_str, &crypt_mapper, &key_file).is_ok()
        && read_mapper_sector(&crypt_mapper).ok() == Some(sector);
    crypt_close(&crypt_mapper);
    integrity_close(&int_mapper);

    // `dm-crypt` writes below the page cache of the integrity device, so a sector cached
    // before the write is stale. A reopened device has an empty cache.
    let ciphertext = if integrity_open(&loop_dev, &int_mapper, false).is_ok() {
        let read = read_mapper_sector(&int_mapper).ok();
        integrity_close(&int_mapper);
        read.filter(|ct| ct.iter().any(|byte| *byte != 0))
    } else {
        None
    };

    let stack_tamper_rejected = match ciphertext {
        Some(ct) => match find_payload_offset(&image, &ct) {
            Ok(off) => {
                let flipped = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&loop_dev)
                    .and_then(|mut dev| {
                        dev.seek(SeekFrom::Start(off))?;
                        dev.write_all(&[0x5A])?;
                        dev.flush()
                    })
                    .is_ok();
                if !flipped {
                    false
                } else if integrity_open(&loop_dev, &int_mapper, false).is_ok() {
                    let read = read_mapper_sector(&int_mapper);
                    integrity_close(&int_mapper);
                    read.is_err()
                } else {
                    true
                }
            }
            Err(()) => false,
        },
        None => false,
    };
    cleanup(&loop_dev, &int_mapper, &crypt_mapper, &dir);
    Ok((
        write_ok && read_ok && ciphertext_hides_payload && reopen_ok,
        stack_tamper_rejected,
        wrong_key_rejected,
    ))
}

fn fail_closed_report(
    os_linux: bool,
    cryptsetup_present: bool,
    integritysetup_present: bool,
    losetup_present: bool,
    root_capable: bool,
    all_passed: bool,
) -> DmLiveReport {
    DmLiveReport {
        os_linux,
        cryptsetup_present,
        integritysetup_present,
        losetup_present,
        root_capable,
        live_integrity_ok: false,
        tamper_rejected: false,
        live_crypt_ok: false,
        wrong_key_rejected: false,
        live_stack_ok: false,
        stack_tamper_rejected: false,
        stack_wrong_key_rejected: false,
        fail_closed: true,
        all_passed,
    }
}

/// Runs live `dm-integrity`, `dm-crypt`, and stacked `STATE` when the host can, else records fail-closed readiness.
pub fn run_dm_live_conformance() -> DmLiveReport {
    let os_linux = env::consts::OS == "linux";
    let cryptsetup_present = tool_in_path("cryptsetup");
    let integritysetup_present = tool_in_path("integritysetup");
    let losetup_present = tool_in_path("losetup");
    let root_capable = is_root();
    let can_run =
        os_linux && cryptsetup_present && integritysetup_present && losetup_present && root_capable;
    if !can_run {
        return fail_closed_report(
            os_linux,
            cryptsetup_present,
            integritysetup_present,
            losetup_present,
            root_capable,
            true,
        );
    }
    match (run_live_integrity(), run_live_crypt(), run_live_stack()) {
        (
            Ok((live_integrity_ok, tamper_rejected)),
            Ok((live_crypt_ok, wrong_key_rejected)),
            Ok((live_stack_ok, stack_tamper_rejected, stack_wrong_key_rejected)),
        ) => DmLiveReport {
            os_linux,
            cryptsetup_present,
            integritysetup_present,
            losetup_present,
            root_capable,
            live_integrity_ok,
            tamper_rejected,
            live_crypt_ok,
            wrong_key_rejected,
            live_stack_ok,
            stack_tamper_rejected,
            stack_wrong_key_rejected,
            fail_closed: false,
            all_passed: live_integrity_ok
                && tamper_rejected
                && live_crypt_ok
                && wrong_key_rejected
                && live_stack_ok
                && stack_tamper_rejected
                && stack_wrong_key_rejected,
        },
        _ => fail_closed_report(
            os_linux,
            cryptsetup_present,
            integritysetup_present,
            losetup_present,
            root_capable,
            false,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dm_live_fails_closed_without_linux_root_or_runs_state_suite() {
        let report = run_dm_live_conformance();
        if report.fail_closed {
            assert!(!report.live_integrity_ok);
            assert!(!report.live_crypt_ok);
            assert!(!report.live_stack_ok);
            if report.all_passed {
                assert!(
                    !report.os_linux
                        || !report.root_capable
                        || !report.cryptsetup_present
                        || !report.integritysetup_present
                        || !report.losetup_present
                );
            }
        } else {
            assert!(report.live_integrity_ok);
            assert!(report.tamper_rejected);
            assert!(report.live_crypt_ok);
            assert!(report.wrong_key_rejected);
            assert!(report.live_stack_ok);
            assert!(report.stack_tamper_rejected);
            assert!(report.stack_wrong_key_rejected);
            assert!(report.all_passed);
        }
    }

    #[cfg(unix)]
    #[test]
    fn write_key_uses_0600_mode_and_refuses_symlinks() -> Result<(), ()> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = scratch_dir("dm-key")?;
        let key = dir.join("k.bin");
        write_key(&key, b"secret")?;
        let mode = fs::metadata(&key).map_err(|_| ())?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let link = dir.join("k.link");
        symlink(&key, &link).map_err(|_| ())?;
        assert!(write_key(&link, b"evil").is_err());
        assert_eq!(fs::read(&key).ok().as_deref(), Some(&b"secret"[..]));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
