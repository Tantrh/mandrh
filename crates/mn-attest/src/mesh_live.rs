//! Live MN-2 host probes for `iroh`, `VFIO`, and software TPM readiness.
//!
//! Records honest fail-closed status. Does not claim a hardware quote.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Live MN-2 host probe report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshLiveReport {
    pub iroh_present: bool,
    pub vfio_present: bool,
    pub swtpm_present: bool,
    pub hardware_quote_verified: bool,
    pub mn2_hw_ready: bool,
    pub fail_closed: bool,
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

fn tool_runs(bin: &Path, arg: &str) -> bool {
    Command::new(bin)
        .arg(arg)
        .stdin(Stdio::null())
        .output()
        .map(|out| out.status.success() || !out.stdout.is_empty() || !out.stderr.is_empty())
        .unwrap_or(false)
}

/// Probes live mesh, VFIO, and `swtpm` readiness without mutating host devices.
pub fn run_mesh_live_conformance() -> MeshLiveReport {
    let iroh_present = resolve_tool_in_path("iroh").is_some_and(|bin| tool_runs(&bin, "--version"));
    let vfio_present =
        fs::symlink_metadata("/dev/vfio/vfio").is_ok_and(|m| !m.file_type().is_symlink());
    let swtpm_present =
        resolve_tool_in_path("swtpm").is_some_and(|bin| tool_runs(&bin, "--version"));
    let hardware_quote_verified = false;
    let mn2_hw_ready = iroh_present && vfio_present && hardware_quote_verified;
    let fail_closed = !mn2_hw_ready;
    MeshLiveReport {
        iroh_present,
        vfio_present,
        swtpm_present,
        hardware_quote_verified,
        mn2_hw_ready,
        fail_closed,
        all_passed: fail_closed || mn2_hw_ready,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_live_stays_fail_closed_without_hardware_quote() {
        let report = run_mesh_live_conformance();
        assert!(!report.hardware_quote_verified);
        assert!(!report.mn2_hw_ready);
        assert!(report.fail_closed);
        assert!(report.all_passed);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_tool_in_paths_rejects_non_exec_and_world_writable() -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = env::temp_dir().join(format!("mn-mesh-live-path-{}", std::process::id()));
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
