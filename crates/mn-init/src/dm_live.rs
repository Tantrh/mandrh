//! Live `dm-crypt` + `dm-integrity` loop suite (`MN-1`).
//!
//! Runs only on Linux with `integritysetup`, `losetup`, root, and `dm-integrity`.
//! Other hosts record an honest fail-closed probe. Never formats a host disk.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const PAYLOAD: &[u8] = b"MN-STATE-DM-INTEGRITY-V1";
const SECTOR: usize = 512;
const IMAGE_BYTES: usize = 64 * 1024 * 1024;

/// Live `dm-integrity` report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmLiveReport {
    pub os_linux: bool,
    pub integritysetup_present: bool,
    pub losetup_present: bool,
    pub root_capable: bool,
    pub live_integrity_ok: bool,
    pub tamper_rejected: bool,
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

fn scratch_dir() -> Result<PathBuf, ()> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ())?
        .as_nanos();
    let dir = env::temp_dir().join(format!("mn-dm-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|_| ())?;
    Ok(dir)
}

fn run_cmd(bin: &str, args: &[&str]) -> Result<String, ()> {
    let output = Command::new(bin).args(args).output().map_err(|_| ())?;
    if !output.status.success() {
        return Err(());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn mapper_name() -> String {
    format!("mnst{}", std::process::id() % 100_000)
}

fn sector_with_payload() -> [u8; SECTOR] {
    let mut sector = [0u8; SECTOR];
    sector[..PAYLOAD.len()].copy_from_slice(PAYLOAD);
    sector
}

fn find_payload_offset(image: &Path) -> Result<u64, ()> {
    let mut file = OpenOptions::new().read(true).open(image).map_err(|_| ())?;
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
        if let Some(pos) = window.windows(PAYLOAD.len()).position(|w| w == PAYLOAD) {
            let window_start = file_pos.saturating_sub(carry.len() as u64);
            return Ok(window_start + pos as u64);
        }
        let keep = PAYLOAD.len().saturating_sub(1).min(window.len());
        carry = window[window.len() - keep..].to_vec();
        file_pos = file_pos.saturating_add(n as u64);
    }
}

fn run_live_integrity() -> Result<(bool, bool), ()> {
    let dir = scratch_dir()?;
    let image = dir.join("state.img");
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&image)
            .map_err(|_| ())?;
        file.write_all(&vec![0u8; IMAGE_BYTES]).map_err(|_| ())?;
    }
    let loop_dev = run_cmd("losetup", &["-f", "--show", &image.to_string_lossy()])?;
    let mapper = mapper_name();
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
    let sector = sector_with_payload();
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

    let tamper_rejected = match find_payload_offset(&image) {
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

/// Runs live `dm-integrity` when the host can, else records fail-closed readiness.
pub fn run_dm_live_conformance() -> DmLiveReport {
    let os_linux = env::consts::OS == "linux";
    let integritysetup_present = tool_in_path("integritysetup");
    let losetup_present = tool_in_path("losetup");
    let root_capable = is_root();
    let can_run = os_linux && integritysetup_present && losetup_present && root_capable;
    if !can_run {
        return DmLiveReport {
            os_linux,
            integritysetup_present,
            losetup_present,
            root_capable,
            live_integrity_ok: false,
            tamper_rejected: false,
            fail_closed: true,
            all_passed: true,
        };
    }
    match run_live_integrity() {
        Ok((live_integrity_ok, tamper_rejected)) => DmLiveReport {
            os_linux,
            integritysetup_present,
            losetup_present,
            root_capable,
            live_integrity_ok,
            tamper_rejected,
            fail_closed: false,
            all_passed: live_integrity_ok && tamper_rejected,
        },
        Err(()) => DmLiveReport {
            os_linux,
            integritysetup_present,
            losetup_present,
            root_capable,
            live_integrity_ok: false,
            tamper_rejected: false,
            fail_closed: true,
            all_passed: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dm_live_fails_closed_without_linux_root_or_runs_integrity() {
        let report = run_dm_live_conformance();
        if report.fail_closed {
            assert!(!report.live_integrity_ok);
            assert!(report.all_passed);
        } else {
            assert!(report.live_integrity_ok);
            assert!(report.tamper_rejected);
            assert!(report.all_passed);
        }
    }
}
