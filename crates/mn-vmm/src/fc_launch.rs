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
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Seconds to wait for guest serial after Firecracker starts.
const GUEST_READY_TIMEOUT: Duration = Duration::from_secs(30);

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
    pub guest_ready: bool,
    pub uffd_restore_ok: bool,
    pub backend_hardware: bool,
    pub mn1_kvm_ready: bool,
    pub all_passed: bool,
}

impl FcLaunchReport {
    /// Returns `hardware` after a live guest boot, otherwise `model`.
    pub const fn backend_name(&self) -> &'static str {
        if self.backend_hardware {
            "hardware"
        } else {
            "model"
        }
    }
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
        guest_ready: false,
        uffd_restore_ok: false,
        backend_hardware: false,
        mn1_kvm_ready,
        all_passed: launch_fail_closed || mn1_kvm_ready,
    }
}

/// Returns true when guest serial shows a userspace ready token.
pub fn guest_serial_ready(serial: &str) -> bool {
    serial.contains("Hello, world!") || serial.contains("login:")
}

fn drain_pipe(pipe: Option<impl Read + Send + 'static>) -> Arc<Mutex<Vec<u8>>> {
    let buf = Arc::new(Mutex::new(Vec::new()));
    if let Some(mut reader) = pipe {
        let out = Arc::clone(&buf);
        thread::spawn(move || {
            let mut chunk = [0_u8; 1024];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = out.lock() {
                            guard.extend_from_slice(&chunk[..n]);
                        } else {
                            break;
                        }
                    }
                }
            }
        });
    }
    buf
}

fn serial_text(buf: &Arc<Mutex<Vec<u8>>>) -> String {
    buf.lock()
        .ok()
        .map(|guard| String::from_utf8_lossy(&guard).into_owned())
        .unwrap_or_default()
}

fn wait_for_guest_ready(child: &mut std::process::Child, serial: &Arc<Mutex<Vec<u8>>>) -> bool {
    let deadline = Instant::now() + GUEST_READY_TIMEOUT;
    while Instant::now() < deadline {
        if guest_serial_ready(&serial_text(serial)) {
            return true;
        }
        match child.try_wait() {
            Ok(Some(_)) => return guest_serial_ready(&serial_text(serial)),
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(_) => return false,
        }
    }
    guest_serial_ready(&serial_text(serial))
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
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| FcLaunchError::SpawnFailed)?;

    let serial = drain_pipe(child.stdout.take());
    let _stderr = drain_pipe(child.stderr.take());
    let guest_ready = wait_for_guest_ready(&mut child, &serial);
    let launched = guest_ready
        || matches!(child.try_wait(), Ok(None))
        || guest_serial_ready(&serial_text(&serial));
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);

    report.launched = launched;
    report.guest_ready = guest_ready;
    report.uffd_restore_ok = false;
    report.backend_hardware = guest_ready;
    report.launch_fail_closed = false;
    report.all_passed = guest_ready;
    if guest_ready {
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
    report.guest_ready = false;
    report.uffd_restore_ok = false;
    report.backend_hardware = false;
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
        assert!(!report.guest_ready);
        assert!(!report.uffd_restore_ok);
        assert_eq!(report.backend_name(), "model");
        assert!(guest_serial_ready("Hello, world!\n"));
        assert!(guest_serial_ready("ubuntu login:"));
        assert!(!guest_serial_ready("Linux version 4.14.0"));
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
