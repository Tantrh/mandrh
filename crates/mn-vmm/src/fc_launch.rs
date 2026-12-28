//! Fail-closed Firecracker `>= 1.19.0` host launch supervisor (`MN-1`).
//!
//! Probes Linux KVM, `userfaultfd`, and the Firecracker binary. Spawns a microVM
//! only when the host is ready and the caller supplies existing kernel and rootfs
//! paths. Never downloads guest images.

use crate::firecracker::{
    FirecrackerVmPlan, build_firecracker_config, parse_firecracker_version_output,
};
use crate::{
    MIN_FIRECRACKER_VERSION, MicroVmLaunchSpec, PixmanWaylandCaps, VirtioTransport, VmmError,
};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// Host Firecracker launch probe and fail-closed guard report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FcLaunchReport {
    pub os_linux: bool,
    pub kvm_present: bool,
    pub userfaultfd_present: bool,
    pub firecracker_present: bool,
    pub firecracker_version_ok: bool,
    pub launch_fail_closed: bool,
    pub launched: bool,
    pub mn1_kvm_ready: bool,
    pub all_passed: bool,
}

/// Typed errors returned by the Firecracker launch supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FcLaunchError {
    NotLinux,
    KvmMissing,
    UserfaultfdMissing,
    FirecrackerMissing,
    VersionRejected,
    ImageMissing,
    InvalidPath,
    SpawnFailed,
    Plan(VmmError),
}

fn tool_in_path(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var)
        .any(|dir| dir.join(name).is_file() || dir.join(format!("{name}.exe")).is_file())
}

fn userfaultfd_present() -> bool {
    Path::new("/dev/userfaultfd").exists()
        || Path::new("/proc/sys/vm/unprivileged_userfaultfd").exists()
}

fn read_firecracker_version() -> Result<(u16, u16, u16), FcLaunchError> {
    let output = Command::new("firecracker")
        .arg("--version")
        .output()
        .map_err(|_| FcLaunchError::FirecrackerMissing)?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_firecracker_version_output(&format!("{stdout}{stderr}"))
        .map_err(|_| FcLaunchError::VersionRejected)
}

fn validate_existing_image(path: &Path) -> Result<(), FcLaunchError> {
    let raw = path.to_string_lossy();
    if raw.is_empty()
        || raw.contains("..")
        || raw.bytes().any(|b| b.is_ascii_control() || b == b'"')
    {
        return Err(FcLaunchError::InvalidPath);
    }
    if !path.is_file() {
        return Err(FcLaunchError::ImageMissing);
    }
    Ok(())
}

/// Probes whether this host can run Tier A Firecracker with `userfaultfd`.
pub fn probe_fc_launch() -> FcLaunchReport {
    let os_linux = env::consts::OS == "linux";
    let kvm_present = Path::new("/dev/kvm").exists();
    let uffd = userfaultfd_present();
    let firecracker_present = tool_in_path("firecracker");
    let firecracker_version_ok = firecracker_present && read_firecracker_version().is_ok();
    let mn1_kvm_ready =
        os_linux && kvm_present && uffd && firecracker_present && firecracker_version_ok;
    let launch_fail_closed = !mn1_kvm_ready;
    FcLaunchReport {
        os_linux,
        kvm_present,
        userfaultfd_present: uffd,
        firecracker_present,
        firecracker_version_ok,
        launch_fail_closed,
        launched: false,
        mn1_kvm_ready,
        all_passed: launch_fail_closed || mn1_kvm_ready,
    }
}

fn scratch_dir() -> Result<PathBuf, FcLaunchError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| FcLaunchError::SpawnFailed)?
        .as_nanos();
    let dir = env::temp_dir().join(format!("mn-fc-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|_| FcLaunchError::SpawnFailed)?;
    Ok(dir)
}

fn default_spec() -> MicroVmLaunchSpec {
    MicroVmLaunchSpec {
        firecracker_version: MIN_FIRECRACKER_VERSION,
        transport: VirtioTransport::Mmio,
        allow_audited_pci: false,
        has_kvm: true,
        uffd_enabled: true,
        vmgenid_enabled: true,
        vcpu_count: 1,
        mem_mib: 256,
        wayland_caps: PixmanWaylandCaps::quarantined_default(),
    }
}

/// Builds a hardened plan and optionally starts Firecracker.
///
/// When `execute` is false, returns a fail-closed probe. When `execute` is true,
/// requires Linux KVM, `userfaultfd`, Firecracker `>= 1.19.0`, and existing images.
pub fn run_fc_launch(
    execute: bool,
    kernel: Option<&Path>,
    rootfs: Option<&Path>,
) -> Result<FcLaunchReport, FcLaunchError> {
    let mut report = probe_fc_launch();
    if !execute {
        report.launch_fail_closed = !report.mn1_kvm_ready;
        report.all_passed = true;
        return Ok(report);
    }
    if !report.os_linux {
        return Err(FcLaunchError::NotLinux);
    }
    if !report.kvm_present {
        return Err(FcLaunchError::KvmMissing);
    }
    if !report.userfaultfd_present {
        return Err(FcLaunchError::UserfaultfdMissing);
    }
    if !report.firecracker_present {
        return Err(FcLaunchError::FirecrackerMissing);
    }
    if !report.firecracker_version_ok {
        return Err(FcLaunchError::VersionRejected);
    }
    let kernel = kernel.ok_or(FcLaunchError::ImageMissing)?;
    let rootfs = rootfs.ok_or(FcLaunchError::ImageMissing)?;
    validate_existing_image(kernel)?;
    validate_existing_image(rootfs)?;

    let dir = scratch_dir()?;
    let vsock = dir.join("vsock.sock");
    let config_path = dir.join("fc.json");
    let api_sock = dir.join("api.sock");
    let plan: FirecrackerVmPlan = build_firecracker_config(
        &default_spec(),
        &kernel.to_string_lossy(),
        &rootfs.to_string_lossy(),
        &vsock.to_string_lossy(),
        3,
    )
    .map_err(FcLaunchError::Plan)?;
    fs::write(&config_path, plan.render_json()).map_err(|_| FcLaunchError::SpawnFailed)?;

    let mut child = Command::new("firecracker")
        .arg("--api-sock")
        .arg(&api_sock)
        .arg("--config-file")
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| FcLaunchError::SpawnFailed)?;

    std::thread::sleep(std::time::Duration::from_millis(250));
    let launched = match child.try_wait() {
        Ok(None) => true,
        Ok(Some(_)) => false,
        Err(_) => false,
    };
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);

    report.launched = launched;
    report.launch_fail_closed = false;
    report.all_passed = launched;
    if launched {
        Ok(report)
    } else {
        Err(FcLaunchError::SpawnFailed)
    }
}

/// Runs the fail-closed Firecracker probe used by `mn fc-launch --json`.
pub fn run_fc_launch_conformance() -> FcLaunchReport {
    let mut report = probe_fc_launch();
    let blocked = run_fc_launch(true, None, None);
    report.launch_fail_closed = if report.mn1_kvm_ready {
        blocked == Err(FcLaunchError::ImageMissing)
    } else {
        matches!(
            blocked,
            Err(FcLaunchError::NotLinux
                | FcLaunchError::KvmMissing
                | FcLaunchError::UserfaultfdMissing
                | FcLaunchError::FirecrackerMissing
                | FcLaunchError::VersionRejected)
        )
    };
    report.launched = false;
    report.all_passed = report.launch_fail_closed;
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_is_honest_and_execute_fails_closed_without_images() {
        let report = run_fc_launch_conformance();
        assert!(report.all_passed);
        assert!(!report.launched);
        if env::consts::OS != "linux" {
            assert!(!report.mn1_kvm_ready);
            assert_eq!(
                run_fc_launch(true, None, None),
                Err(FcLaunchError::NotLinux)
            );
        }
    }

    #[test]
    fn rejects_parent_directory_kernel_path() {
        if env::consts::OS == "linux"
            && Path::new("/dev/kvm").exists()
            && tool_in_path("firecracker")
        {
            assert_eq!(
                run_fc_launch(
                    true,
                    Some(Path::new("/boot/../vmlinux")),
                    Some(Path::new("/x"))
                ),
                Err(FcLaunchError::InvalidPath)
            );
        }
    }
}
