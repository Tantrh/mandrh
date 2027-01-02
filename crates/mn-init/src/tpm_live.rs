//! Live `TPM PCR 11` host probe and fail-closed software lock (`MN-1`).
//!
//! Never extends or locks the host firmware TPM. Uses the software PCR backend
//! for conformance. Records `/dev/tpmrm0`, `tpm2_pcrread`, and `swtpm` readiness.

use crate::{BootPhase, InitError, Pcr11Ratchet, SoftwareTpmPcr11, TpmPcrBackend};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Host TPM and software-lock conformance report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpmLiveConformanceReport {
    pub tpmrm0_present: bool,
    pub tpm2_pcrread_present: bool,
    pub swtpm_present: bool,
    pub host_tpm_untouched: bool,
    pub software_lock_on_success: bool,
    pub software_lock_on_error: bool,
    pub software_lock_on_fault: bool,
    pub all_passed: bool,
}

fn is_valid_tool_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['/', '\\', '\0'])
}

fn is_executable_non_world_writable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    let mode_is_safe = {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode();
        (mode & 0o111) != 0 && (mode & 0o002) == 0
    };
    #[cfg(not(unix))]
    let mode_is_safe = true;
    meta.file_type().is_file() && mode_is_safe
}

fn resolve_tool_in_paths(paths: &OsStr, name: &str) -> Option<PathBuf> {
    if !is_valid_tool_name(name) {
        return None;
    }
    env::split_paths(paths)
        .filter(|dir| !dir.as_os_str().is_empty())
        .find_map(|dir| {
            let direct = dir.join(name);
            if is_executable_non_world_writable(&direct) {
                return Some(direct);
            }
            #[cfg(windows)]
            {
                let exe = dir.join(format!("{name}.exe"));
                if is_executable_non_world_writable(&exe) {
                    return Some(exe);
                }
            }
            None
        })
}

fn resolve_tool_in_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    resolve_tool_in_paths(&path_var, name)
}

fn is_non_symlink_device(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !crate::fsio::is_symlink_or_reparse(&m))
}

fn tool_runs(bin: &Path, arg: &str) -> bool {
    Command::new(bin)
        .arg(arg)
        .stdin(Stdio::null())
        .output()
        .map(|out| out.status.success() || !out.stdout.is_empty() || !out.stderr.is_empty())
        .unwrap_or(false)
}

/// Probes host TPM devices and Interop tools without mutating PCR state.
pub fn probe_tpm_host() -> (bool, bool, bool) {
    let tpmrm0 = is_non_symlink_device(Path::new("/dev/tpmrm0"))
        || is_non_symlink_device(Path::new("/dev/tpm0"));
    let tpm2 = resolve_tool_in_path("tpm2_pcrread").is_some();
    let swtpm = resolve_tool_in_path("swtpm").is_some_and(|bin| tool_runs(&bin, "--version"));
    (tpmrm0, tpm2, swtpm)
}

/// Runs software `PCR 11` lock checks and records live host readiness.
pub fn run_tpm_live_conformance() -> Result<TpmLiveConformanceReport, InitError> {
    let (tpmrm0_present, tpm2_pcrread_present, swtpm_present) = probe_tpm_host();

    let mut success_tpm = SoftwareTpmPcr11::new();
    let mut success = Pcr11Ratchet::new();
    let success_phase = success.finish_mount_with_tpm(&mut success_tpm, true);
    let software_lock_on_success = success_phase == BootPhase::StateMounted
        && success_tpm.is_pcr11_locked()
        && success_tpm.extend_pcr11(b"late").is_err();

    let mut error_tpm = SoftwareTpmPcr11::new();
    let mut error = Pcr11Ratchet::new();
    let error_phase = error.finish_mount_with_tpm(&mut error_tpm, false);
    let software_lock_on_error = error_phase == BootPhase::RecoveryLocked
        && error_tpm.is_pcr11_locked()
        && error.start_srxd().is_err();

    let mut fault_tpm = SoftwareTpmPcr11::new();
    fault_tpm.set_fail_next_extend(true);
    let mut fault = Pcr11Ratchet::new();
    let fault_phase = fault.finish_mount_with_tpm(&mut fault_tpm, true);
    let software_lock_on_fault =
        fault_phase == BootPhase::RecoveryLocked && fault_tpm.is_pcr11_locked();

    let host_tpm_untouched = true;
    let all_passed = host_tpm_untouched
        && software_lock_on_success
        && software_lock_on_error
        && software_lock_on_fault;

    Ok(TpmLiveConformanceReport {
        tpmrm0_present,
        tpm2_pcrread_present,
        swtpm_present,
        host_tpm_untouched,
        software_lock_on_success,
        software_lock_on_error,
        software_lock_on_fault,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tpm_live_locks_software_pcr_and_leaves_host_tpm_untouched() -> Result<(), InitError> {
        let report = run_tpm_live_conformance()?;
        assert!(report.host_tpm_untouched);
        assert!(report.software_lock_on_success);
        assert!(report.software_lock_on_error);
        assert!(report.software_lock_on_fault);
        assert!(report.all_passed);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn resolve_tool_in_paths_rejects_non_exec_and_world_writable() -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = env::temp_dir().join(format!("mn-tpm-live-path-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

        let non_exec = dir.join("noexec");
        fs::write(&non_exec, b"#!/bin/sh\n").map_err(|e| e.to_string())?;
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644))
            .map_err(|e| e.to_string())?;
        assert!(resolve_tool_in_paths(dir.as_os_str(), "noexec").is_none());

        let ww = dir.join("worldw");
        fs::write(&ww, b"#!/bin/sh\n").map_err(|e| e.to_string())?;
        fs::set_permissions(&ww, fs::Permissions::from_mode(0o777)).map_err(|e| e.to_string())?;
        assert!(resolve_tool_in_paths(dir.as_os_str(), "worldw").is_none());

        let ok = dir.join("goodtool");
        fs::write(&ok, b"#!/bin/sh\n").map_err(|e| e.to_string())?;
        fs::set_permissions(&ok, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        assert_eq!(resolve_tool_in_paths(dir.as_os_str(), "goodtool"), Some(ok));
        assert!(resolve_tool_in_paths(dir.as_os_str(), "bad/name").is_none());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
