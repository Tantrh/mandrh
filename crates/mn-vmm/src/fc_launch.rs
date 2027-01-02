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
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Seconds to wait for guest serial after Firecracker starts.
const GUEST_READY_TIMEOUT: Duration = Duration::from_secs(30);
static NEXT_SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

struct ScratchDirGuard {
    path: PathBuf,
}

impl Drop for ScratchDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
    )
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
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

fn is_system_root_symlink(path: &Path) -> bool {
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

fn reject_symlink_ancestors(dir: &Path) -> Result<(), FcLaunchError> {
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
                    return Err(FcLaunchError::InvalidPath);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return Err(FcLaunchError::InvalidPath),
        }
    }
    Ok(())
}

#[cfg(unix)]
const fn unix_o_nofollow() -> Option<i32> {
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
const fn unix_o_nonblock() -> Option<i32> {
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

/// Host Firecracker launch probe and fail-closed guard report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FcLaunchReport {
    pub os_linux: bool,
    pub kvm_present: bool,
    pub userfaultfd_present: bool,
    pub firecracker_present: bool,
    pub firecracker_version_ok: bool,
    /// Version of an accepted `firecracker` binary.
    pub firecracker_version: Option<(u16, u16, u16)>,
    /// Time from process start to the guest-ready line, after a live boot.
    pub boot_ms: Option<u64>,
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
    /// The guest did not report ready before the timeout, or the VMM exited first.
    GuestNotReady,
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
    let raw = path.to_str().ok_or(FcLaunchError::InvalidPath)?;
    if raw.is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.contains('"')
        || raw.contains('\\')
        || raw
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(FcLaunchError::InvalidPath);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        reject_symlink_ancestors(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(FcLaunchError::InvalidPath);
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(FcLaunchError::ImageMissing),
        Err(_) => Err(FcLaunchError::InvalidPath),
    }
}

/// Probes whether this host can run Tier A Firecracker with `userfaultfd`.
pub fn probe_fc_launch() -> FcLaunchReport {
    let os_linux = env::consts::OS == "linux";
    let kvm_present = Path::new("/dev/kvm").exists();
    let uffd = userfaultfd_present();
    let firecracker_present = tool_in_path("firecracker");
    let firecracker_version = firecracker_present
        .then(read_firecracker_version)
        .and_then(Result::ok);
    let firecracker_version_ok = firecracker_version.is_some();
    let mn1_kvm_ready =
        os_linux && kvm_present && uffd && firecracker_present && firecracker_version_ok;
    let launch_fail_closed = !mn1_kvm_ready;
    FcLaunchReport {
        os_linux,
        kvm_present,
        userfaultfd_present: uffd,
        firecracker_present,
        firecracker_version_ok,
        firecracker_version,
        boot_ms: None,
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
    serial.contains("mandrh-guest: ready")
        || serial.contains("Hello, world!")
        || serial.contains("login:")
}

/// Serial evidence required for a live launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestReadiness {
    /// Accept any supported userspace token, including a login prompt.
    Generic,
    /// Require a complete line from the Mandrh guest's PID 1.
    Mandrh,
}

const MANDRH_LF: &[u8] = b"\nmandrh-guest: ready\n";
const MANDRH_CRLF: &[u8] = b"\nmandrh-guest: ready\r\n";

/// Scan all serial bytes with bounded memory, including tokens spanning reads.
fn scan_serial(mut reader: impl Read, readiness: GuestReadiness) -> io::Result<bool> {
    // Retain the longest incomplete token, including its preceding newline.
    const OVERLAP: usize = MANDRH_CRLF.len() - 1;
    let mut buf = [0u8; 1024 + OVERLAP];
    buf[0] = b'\n'; // The first byte is also at the beginning of a line.
    let mut kept = 1;
    loop {
        let n = match reader.read(&mut buf[kept..]) {
            Ok(0) => return Ok(false),
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        let end = kept + n;
        let bytes = &buf[..end];
        let ready = match readiness {
            GuestReadiness::Generic => guest_serial_ready(&String::from_utf8_lossy(bytes)),
            GuestReadiness::Mandrh => [MANDRH_LF, MANDRH_CRLF]
                .iter()
                .any(|token| bytes.windows(token.len()).any(|w| w == *token)),
        };
        if ready {
            return Ok(true);
        }
        kept = end.min(OVERLAP);
        buf.copy_within(end - kept..end, 0);
    }
}

fn wait_for_guest_ready(child: &mut Child, readiness: GuestReadiness, timeout: Duration) -> bool {
    let Some(mut stdout) = child.stdout.take() else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        if matches!(scan_serial(&mut stdout, readiness), Ok(true)) {
            let _ = tx.send(());
            // Keep the pipe open until the supervisor stops the VMM.
            let _ = io::copy(&mut stdout, &mut io::sink());
        }
    });
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(()) => return Instant::now() <= deadline && matches!(child.try_wait(), Ok(None)),
            Err(mpsc::RecvTimeoutError::Disconnected) => return false,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if !matches!(child.try_wait(), Ok(None)) {
                    return false;
                }
            }
        }
    }
    false
}

/// Kills and reaps the VMM process on every exit path.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts the VMM, waits for the guest-ready line, and stops the VMM.
///
/// Returns the boot time. A timeout or an early exit is an error.
fn supervise(
    mut command: Command,
    timeout: Duration,
    readiness: GuestReadiness,
) -> Result<Duration, FcLaunchError> {
    let started = Instant::now();
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| FcLaunchError::SpawnFailed)?;
    let mut guard = ChildGuard(child);
    if wait_for_guest_ready(&mut guard.0, readiness, timeout) {
        Ok(started.elapsed())
    } else {
        Err(FcLaunchError::GuestNotReady)
    }
}

fn scratch_dir() -> Result<ScratchDirGuard, FcLaunchError> {
    let base = env::temp_dir();
    reject_symlink_ancestors(&base)?;
    let pid = std::process::id();
    for _ in 0..64u32 {
        let seq = NEXT_SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("mn-fc-{pid}-{seq}"));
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
                let meta = fs::symlink_metadata(&dir).map_err(|_| FcLaunchError::SpawnFailed)?;
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                    return Err(FcLaunchError::SpawnFailed);
                }
                return Ok(ScratchDirGuard { path: dir });
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(FcLaunchError::SpawnFailed),
        }
    }
    Err(FcLaunchError::SpawnFailed)
}

fn write_config_private_nofollow(path: &Path, json: &str) -> Result<(), FcLaunchError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let (Some(nofollow), Some(nonblock)) = (unix_o_nofollow(), unix_o_nonblock()) else {
            return Err(FcLaunchError::SpawnFailed);
        };
        opts.mode(0o600).custom_flags(nofollow | nonblock);
    }
    let mut file = opts.open(path).map_err(|_| FcLaunchError::SpawnFailed)?;
    file.write_all(json.as_bytes())
        .map_err(|_| FcLaunchError::SpawnFailed)?;
    file.sync_all().map_err(|_| FcLaunchError::SpawnFailed)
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
    run_fc_launch_with_readiness(execute, kernel, rootfs, GuestReadiness::Generic)
}

/// Runs the same launch checks with an explicit serial evidence requirement.
pub fn run_fc_launch_with_readiness(
    execute: bool,
    kernel: Option<&Path>,
    rootfs: Option<&Path>,
    readiness: GuestReadiness,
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
    let vsock = dir.path.join("vsock.sock");
    let config_path = dir.path.join("fc.json");
    let api_sock = dir.path.join("api.sock");
    let plan: FirecrackerVmPlan = build_firecracker_config(
        &default_spec(),
        &kernel.to_string_lossy(),
        &rootfs.to_string_lossy(),
        &vsock.to_string_lossy(),
        3,
    )
    .map_err(FcLaunchError::Plan)?;
    write_config_private_nofollow(&config_path, &plan.render_json())?;

    let mut firecracker = Command::new("firecracker");
    firecracker
        .arg("--api-sock")
        .arg(&api_sock)
        .arg("--config-file")
        .arg(&config_path);
    let boot = supervise(firecracker, GUEST_READY_TIMEOUT, readiness)?;
    // The sockets live in the scratch directory.
    drop(dir);

    report.boot_ms = Some(u64::try_from(boot.as_millis()).unwrap_or(u64::MAX));
    report.launched = true;
    report.guest_ready = true;
    report.uffd_restore_ok = false;
    report.backend_hardware = true;
    report.launch_fail_closed = false;
    report.all_passed = true;
    Ok(report)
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
        assert_eq!(report.boot_ms, None);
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

    #[cfg(unix)]
    #[test]
    fn validate_existing_image_rejects_symlinks_parents_and_bidi() -> Result<(), FcLaunchError> {
        use std::os::unix::fs::symlink;

        let dir = scratch_dir()?;
        let real = dir.path.join("img.bin");
        write_config_private_nofollow(&real, "ok")?;
        validate_existing_image(&real)?;

        let link = dir.path.join("img.link");
        symlink(&real, &link).map_err(|_| FcLaunchError::SpawnFailed)?;
        assert_eq!(
            validate_existing_image(&link),
            Err(FcLaunchError::InvalidPath)
        );
        assert_eq!(
            validate_existing_image(Path::new("/tmp/a\u{202E}b")),
            Err(FcLaunchError::InvalidPath)
        );
        assert_eq!(
            validate_existing_image(Path::new("/tmp/../vmlinux")),
            Err(FcLaunchError::InvalidPath)
        );
        assert_eq!(
            validate_existing_image(&dir.path.join("missing.bin")),
            Err(FcLaunchError::ImageMissing)
        );
        Ok(())
    }

    #[test]
    fn strict_serial_requires_a_complete_line_even_across_reads() -> io::Result<()> {
        for serial in [
            "mandrh-guest: ready\n",
            "log\r\nmandrh-guest: ready\r\n",
            "login:\nHello, world!\nmandrh-guest: ready\nmore",
        ] {
            for split in 0..=serial.len() {
                let (a, b) = serial.as_bytes().split_at(split);
                assert!(scan_serial(a.chain(b), GuestReadiness::Mandrh)?);
            }
        }
        for serial in [
            "Hello, world!\n",
            "ubuntu login:",
            "mandrh-guest: ready",
            "mandrh-guest: ready\r",
            "mandrh-guest: ready soon\n",
            "log mandrh-guest: ready\n",
        ] {
            assert!(!scan_serial(serial.as_bytes(), GuestReadiness::Mandrh)?);
        }
        // A read boundary must never be mistaken for a line boundary.
        let long_line = vec![b'x'; 270_000];
        let late = long_line
            .as_slice()
            .chain("mandrh-guest: ready\n".as_bytes());
        assert!(!scan_serial(late, GuestReadiness::Mandrh)?);
        for token in ["Hello, world!", "login:"] {
            let late = long_line.as_slice().chain(token.as_bytes());
            assert!(scan_serial(late, GuestReadiness::Generic)?);
        }
        Ok(())
    }

    #[test]
    fn the_mandrh_guest_marker_counts_as_ready() {
        assert!(guest_serial_ready(
            "[    0.41] Run /sbin/init\nmandrh-guest: ready\n"
        ));
        assert!(!guest_serial_ready("mandrh-guest: console write failed"));
    }

    #[cfg(unix)]
    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg(script);
        command
    }

    #[cfg(unix)]
    #[test]
    fn supervise_reports_the_boot_time_of_a_ready_guest() -> Result<(), FcLaunchError> {
        let boot = supervise(
            shell("sleep 0.2; echo 'mandrh-guest: ready'; exec sleep 30"),
            Duration::from_secs(10),
            GuestReadiness::Mandrh,
        )?;
        assert!(boot >= Duration::from_millis(200), "{boot:?}");
        assert!(boot < Duration::from_secs(10), "{boot:?}");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn supervise_fails_closed_on_timeout_and_on_early_exit() {
        let started = Instant::now();
        assert_eq!(
            supervise(
                shell("exec sleep 30"),
                Duration::from_millis(200),
                GuestReadiness::Generic
            ),
            Err(FcLaunchError::GuestNotReady)
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(
            supervise(
                shell("echo 'Kernel panic'"),
                Duration::from_secs(10),
                GuestReadiness::Mandrh
            ),
            Err(FcLaunchError::GuestNotReady)
        );
        assert_eq!(
            supervise(
                Command::new("/nonexistent/firecracker"),
                Duration::from_secs(1),
                GuestReadiness::Generic
            ),
            Err(FcLaunchError::SpawnFailed)
        );
    }

    #[cfg(unix)]
    #[test]
    fn dropping_the_child_guard_kills_and_reaps_the_process() -> io::Result<()> {
        let guard = ChildGuard(shell("exec sleep 30").spawn()?);
        let pid = guard.0.id().to_string();
        let alive = || shell(&format!("kill -0 {pid} 2>/dev/null")).status();
        assert!(alive()?.success());
        drop(guard);
        assert!(!alive()?.success());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn mandrh_boot_rejects_generic_prompts_and_partial_lines() {
        let output = "echo 'Hello, world!'; echo 'login:'; echo 'log mandrh-guest: ready'; echo 'mandrh-guest: ready soon'; printf 'mandrh-guest: ready'; exec sleep 30";
        assert_eq!(
            supervise(
                shell(output),
                Duration::from_millis(500),
                GuestReadiness::Mandrh
            ),
            Err(FcLaunchError::GuestNotReady)
        );
    }

    #[cfg(unix)]
    #[test]
    fn mandrh_boot_accepts_a_late_marker() {
        let output = "head -c 270000 /dev/zero; echo; echo 'mandrh-guest: ready'; exec sleep 30";
        assert!(
            supervise(
                shell(output),
                Duration::from_secs(3),
                GuestReadiness::Mandrh
            )
            .is_ok()
        );
    }
}
