//! Builds the `Substrate-K` K0 boot stub and checks the QEMU UART banner.

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const TARGET: &str = "aarch64-unknown-none";
const BANNER: &str = "Mandrh Substrate-K K0";
const K1_LINE: &str = "Mandrh Substrate-K K1 el=1 vbar=ok svc=ok abi_ops=12 tlv=ok";
const K2_LINE: &str = "Mandrh Substrate-K K2 mmu=on wxn=on gic=v2 timer_irq=30";
const K3_LINE: &str = "Mandrh Substrate-K K3 frames=16 wx_fault=ok cap_table=ok quota=ok";
const K4_LINE: &str =
    "Mandrh Substrate-K K4 el0=ok svc_el0=ok el0_iso_fault=ok cap_ring=ok cap_audit=ok";
const K5_LINE: &str = "Mandrh Substrate-K K5 asid=2 preempt_irq=30 xdom_iso=ok svc_audit=ok";
const K6_LINE: &str = "Mandrh Substrate-K K6 ipc_xdom=ok cap_deny=ok uxn_fault=ok revoke=ok";
const K7_LINE: &str = "Mandrh Substrate-K K7 el=2 stage2=on hvc=ok s2_fault=ok";
const K8_LINE: &str = "Mandrh Substrate-K K8 vmid=2 iso_fault=ok hvc=ok";
const K9_LINE: &str = "Mandrh Substrate-K K9 smp=2 psci_cpu1=ok sgi_ipi=1 lock=ok";
const K10_LINE: &str = "Mandrh Substrate-K K10 vmmio_wr=ok vmmio_rd=ok virq=ok";
const K11_LINE: &str = "Mandrh Substrate-K K11 s2_xn=ok twi=ok vcnt=ok el2_cap=ok";
const K12_LINE: &str = "Mandrh Substrate-K K12 el2_mmu=on preempt_irq=26 vm_ipc=ok revoke=ok";
const K13_LINE: &str = "Mandrh Substrate-K K13 smp_el2=2 vmid_par=ok iso_par=ok lock_el2=ok";
const K14_LINE: &str = "Mandrh Substrate-K K14 s1_s2=on hpfar=ok vgic_irq=48 lr_eoi=ok";
const K15_LINE: &str = "Mandrh Substrate-K K15 el0_in_vm=ok virtio_mmio=ok virtio_irq=49";
const K16_LINE: &str = "Mandrh Substrate-K K16 virtq=ok dma_bytes=32 dma_guard=ok rng_irq=49";
const K17_LINE: &str = "Mandrh Substrate-K K17 blk_wr=ok blk_rd=ok oob_err=ok blk_irq=50";
const K18_LINE: &str = "Mandrh Substrate-K K18 fdt=ok psci=0.2 vuart=ok ansi_drop=2";
const K19_LINE: &str = "Mandrh Substrate-K K19 vpidr=ok tid3_el2=0 vgicd=ok vsgi=5";
const K20_LINE: &str = "Mandrh Substrate-K K20 vtimer_irq=27 s2_ro=ok psci_reset=ok";
const K21_LINE: &str = "Mandrh Substrate-K K21 smmu=v3 gbpa=abort ste=64 cmdq=3";
const K22_LINE: &str = "Mandrh Substrate-K K22 pcie=2 sid=8 bme=off s2_ste=ok cmdq=4";
const K23_LINE: &str = "Mandrh Substrate-K K23 pci_dma=32 smmu_fault=16 smmu_sid=8 evq=ok";
const K24_LINE: &str = "Mandrh Substrate-K K24 drv_vm=ok pci_dma=32 pci_irq=36 smmu_iso=ok";
const K25_LINE: &str =
    "Mandrh Substrate-K K25 drv_crash=ok smmu_rebind=2 restart_dma=32 ipc_relay=ok";
const K26_LINE: &str = "Mandrh Substrate-K K26 dma_l3=32 f_perm=19 f_kern=16 evq_drain=ok";
const K27_LINE: &str = "Mandrh Substrate-K K27 smmu_irq=106 preempt=ok fault=16 quarantine=ok";
const K28_LINE: &str = "Mandrh Substrate-K K28 msix_spi=80 msi_remap=ok pci_dma=32 sync_irq=108";
const K29_LINE: &str = "Mandrh Substrate-K K29 drv_app_smp=2 ipi_wake=2 xvm_dma=32 bar_iso=ok";
const K30_LINE: &str = "Mandrh Substrate-K K30 s1_dma=32 s1_fault=16 gerr_irq=109 cmdq_rec=ok";
const K31_LINE: &str = "Mandrh Substrate-K K31 strtab=2lvl tlbi_va=16 asid_sw=9 s1_dma2=32";
const K32_LINE: &str = "Mandrh Substrate-K K32 sched=2 preempt=ok ctx_iso=ok vmid_iso=ok";
const K33_LINE: &str = "Mandrh Substrate-K K33 meas_sha=ok tamper=rej code_ro=ok rtc_irq=34";
const K34_LINE: &str = "Mandrh Substrate-K K34 migrate=0to1 ipi_sgi=3 ctx_ok=ok vmpidr=ok";
const K35_LINE: &str = "Mandrh Substrate-K K35 cow_fault=1 cow_rw=ok parent_sha=ok budget=ok";
const K36_LINE: &str = "Mandrh Substrate-K K36 tfp_traps=3 fp_iso=ok zero_leak=ok lazy_skip=ok";
const K37_LINE: &str = "Mandrh Substrate-K K37 smc_trap=ok pmu_trap=ok dbg_trap=ok tvm_wxn=ok";
const K38_LINE: &str = "Mandrh Substrate-K K38 maint_irq=25 prio_ord=ok eoi_refill=ok lr_drain=ok";
const K39_LINE: &str = "Mandrh Substrate-K K39 smp_shoot=2 ro_is=ok ipa_is=ok no_leak=ok";
const K40_LINE: &str = "Mandrh Substrate-K K40 vserr=47 vfiq=ok wdog=26 vmgen=55";
const K41_LINE: &str = "Mandrh Substrate-K K41 bpt=ok wpt=ok sstep=ok brk=65";
const K42_LINE: &str = "Mandrh Substrate-K K42 trvm=ok tdz=64 tpc=ok tpu=ok";
const K43_LINE: &str = "Mandrh Substrate-K K43 twe=ok ttlb=ok tsw=ok tacr=ok";
const K44_LINE: &str = "Mandrh Substrate-K K44 widths=4 sext=ok xzr=ok isv0_rej=ok";
const K45_LINE: &str = "Mandrh Substrate-K K45 psci=1.0 standby=27 pwrdn=ok bad_ep=rej";
const K46_LINE: &str = "Mandrh Substrate-K K46 smp_vgic=2 ipi_0to1=6 ipi_1to0=7 bad_tgt=rej";
const K47_LINE: &str = "Mandrh Substrate-K K47 act_save=56 vm2_iso=57 apr_mask=58 vmcr=ok";
const K48_LINE: &str = "Mandrh Substrate-K K48 vsock=19 cid_spoof=rst stream=16 credit_rej=ok";
const K49_LINE: &str =
    "Mandrh Substrate-K K49 balloon=5 inflate_flt=ok rogue_pfn=rej deflate_zero=ok";
const K50_LINE: &str = "Mandrh Substrate-K K50 fs=26 trav_rej=ok read=16 ro_deny=ok replay_rej=ok";
const K51_LINE: &str = "Mandrh Substrate-K K51 con=3 ctrl=ok san_drop=3 port_rej=ok flood_cap=ok";
const K52_LINE: &str = "Mandrh Substrate-K K52 snap_sha=ok tamper_rej=ok restore_vm=2 vmgen_irq=63";
const K53_LINE: &str = "Mandrh Substrate-K K53 net=1 spoof_drop=2 vlan_drop=1 ssrf_drop=1 echo=16";
const K54_LINE: &str = "Mandrh Substrate-K K54 page_in=1 cow=1 cold_unmap=ok tamper_evict=ok";
const QEMU_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_QEMU_CAPTURE_BYTES: usize = 1024 * 1024;

fn ensure_serial_contains(serial: &str, expected: &str, label: &str) -> Result<(), String> {
    if serial.contains(expected) {
        return Ok(());
    }
    let clean = crate::terminal::sanitize_terminal_text(serial);
    Err(format!(
        "{label} QEMU serial did not contain '{expected}'. Captured: {clean}"
    ))
}

/// Builds `mn-k`, runs host tests, and requires the K0 UART banner under QEMU.
pub fn run(repo_root: &Path) -> Result<(), String> {
    let crate_dir = repo_root.join("crates/mn-k");
    crate::fsio::verify_existing_real_dir(&crate_dir)?;
    let _ = crate::fsio::open_regular_nofollow(
        &crate_dir.join("Cargo.toml"),
        Some(crate::fsio::MAX_XTASK_FILE_BYTES),
        "crates/mn-k/Cargo.toml",
    )?;

    run_cargo(&crate_dir, &["fmt", "--", "--check"])?;
    run_cargo(
        &crate_dir,
        &["clippy", "--all-targets", "--", "-D", "warnings"],
    )?;
    run_cargo(&crate_dir, &["test"])?;
    ensure_target()?;
    run_cargo(
        &crate_dir,
        &[
            "clippy",
            "--release",
            "--target",
            TARGET,
            "--",
            "-D",
            "warnings",
        ],
    )?;
    run_cargo(&crate_dir, &["build", "--release", "--target", TARGET])?;

    let elf = elf_path(&crate_dir);
    let _ = crate::fsio::open_regular_nofollow(&elf, Some(64 * 1024 * 1024), "K0 ELF")?;

    let serial = boot_qemu(&elf, "virt", "2", &[])?;
    for (label, expected) in [
        ("K0", BANNER),
        ("K1", K1_LINE),
        ("K2", K2_LINE),
        ("K3", K3_LINE),
        ("K4", K4_LINE),
        ("K5", K5_LINE),
        ("K6", K6_LINE),
        ("K9", K9_LINE),
    ] {
        ensure_serial_contains(&serial, expected, label)?;
    }

    let serial_el2 = boot_qemu(
        &elf,
        "virt,virtualization=on,iommu=smmuv3",
        "2",
        &[
            "-device",
            "virtio-rng-pci,disable-legacy=on,iommu_platform=on",
        ],
    )?;
    for (label, expected) in [
        ("K7", K7_LINE),
        ("K8", K8_LINE),
        ("K10", K10_LINE),
        ("K11", K11_LINE),
        ("K12", K12_LINE),
        ("K13", K13_LINE),
        ("K14", K14_LINE),
        ("K15", K15_LINE),
        ("K16", K16_LINE),
        ("K17", K17_LINE),
        ("K18", K18_LINE),
        ("K19", K19_LINE),
        ("K20", K20_LINE),
        ("K21", K21_LINE),
        ("K22", K22_LINE),
        ("K23", K23_LINE),
        ("K24", K24_LINE),
        ("K25", K25_LINE),
        ("K26", K26_LINE),
        ("K27", K27_LINE),
        ("K28", K28_LINE),
        ("K29", K29_LINE),
        ("K30", K30_LINE),
        ("K31", K31_LINE),
        ("K32", K32_LINE),
        ("K33", K33_LINE),
        ("K34", K34_LINE),
        ("K35", K35_LINE),
        ("K36", K36_LINE),
        ("K37", K37_LINE),
        ("K38", K38_LINE),
        ("K39", K39_LINE),
        ("K40", K40_LINE),
        ("K41", K41_LINE),
        ("K42", K42_LINE),
        ("K43", K43_LINE),
        ("K44", K44_LINE),
        ("K45", K45_LINE),
        ("K46", K46_LINE),
        ("K47", K47_LINE),
        ("K48", K48_LINE),
        ("K49", K49_LINE),
        ("K50", K50_LINE),
        ("K51", K51_LINE),
        ("K52", K52_LINE),
        ("K53", K53_LINE),
        ("K54", K54_LINE),
    ] {
        ensure_serial_contains(&serial_el2, expected, label)?;
    }

    println!(
        "OK: k0 passed (mn-k ELF booted, UART banner '{BANNER}', K1 verified '{K1_LINE}', K2 verified '{K2_LINE}', K3 verified '{K3_LINE}', K4 verified '{K4_LINE}', K5 verified '{K5_LINE}', K6 verified '{K6_LINE}', K7 verified '{K7_LINE}', K8 verified '{K8_LINE}', K9 verified '{K9_LINE}', K10 verified '{K10_LINE}', K11 verified '{K11_LINE}', K12 verified '{K12_LINE}', K13 verified '{K13_LINE}', K14 verified '{K14_LINE}', K15 verified '{K15_LINE}', K16 verified '{K16_LINE}', K17 verified '{K17_LINE}', K18 verified '{K18_LINE}', K19 verified '{K19_LINE}', K20 verified '{K20_LINE}', K21 verified '{K21_LINE}', K22 verified '{K22_LINE}', K23 verified '{K23_LINE}', K24 verified '{K24_LINE}', K25 verified '{K25_LINE}', K26 verified '{K26_LINE}', K27 verified '{K27_LINE}', K28 verified '{K28_LINE}', K29 verified '{K29_LINE}', K30 verified '{K30_LINE}', K31 verified '{K31_LINE}', K32 verified '{K32_LINE}', K33 verified '{K33_LINE}', K34 verified '{K34_LINE}', K35 verified '{K35_LINE}', K36 verified '{K36_LINE}', K37 verified '{K37_LINE}', K38 verified '{K38_LINE}', K39 verified '{K39_LINE}', K40 verified '{K40_LINE}', K41 verified '{K41_LINE}', K42 verified '{K42_LINE}', K43 verified '{K43_LINE}', K44 verified '{K44_LINE}', K45 verified '{K45_LINE}', K46 verified '{K46_LINE}', K47 verified '{K47_LINE}', K48 verified '{K48_LINE}', K49 verified '{K49_LINE}', K50 verified '{K50_LINE}', K51 verified '{K51_LINE}', K52 verified '{K52_LINE}', K53 verified '{K53_LINE}', K54 verified '{K54_LINE}')."
    );
    Ok(())
}

fn run_cargo(crate_dir: &Path, args: &[&str]) -> Result<(), String> {
    let status = Command::new("cargo")
        .args(args)
        .current_dir(crate_dir)
        .status()
        .map_err(|e| format!("Failed running cargo {}: {e}", args.join(" ")))?;
    if !status.success() {
        return Err(format!("cargo {} failed in crates/mn-k.", args.join(" ")));
    }
    Ok(())
}

fn ensure_target() -> Result<(), String> {
    let output = Command::new("rustup")
        .args(["target", "list", "--installed"])
        .output()
        .map_err(|e| format!("Failed listing rustup targets: {e}"))?;
    let installed = String::from_utf8_lossy(&output.stdout);
    if installed.lines().any(|line| line.trim() == TARGET) {
        return Ok(());
    }
    let status = Command::new("rustup")
        .args(["target", "add", TARGET])
        .status()
        .map_err(|e| format!("Failed adding target {TARGET}: {e}"))?;
    if !status.success() {
        return Err(format!("rustup target add {TARGET} failed."));
    }
    Ok(())
}

fn elf_path(crate_dir: &Path) -> PathBuf {
    let target_root = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| crate_dir.join("target"));
    target_root.join(TARGET).join("release").join("mn-k")
}

fn read_capped_drain<R: Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if captured.len() < cap {
                    let take = n.min(cap - captured.len());
                    captured.extend_from_slice(&buf[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    captured
}

fn boot_qemu(elf: &Path, machine: &str, smp: &str, extra_args: &[&str]) -> Result<String, String> {
    let qemu = find_qemu().ok_or_else(|| {
        "qemu-system-aarch64 is required for K0 UART proof. Install QEMU and retry.".to_owned()
    })?;
    let mut child = Command::new(qemu)
        .args([
            "-machine",
            machine,
            "-cpu",
            "cortex-a72",
            "-smp",
            smp,
            "-nic",
            "none",
            "-nographic",
            "-monitor",
            "none",
            "-serial",
            "stdio",
        ])
        .args(extra_args)
        .arg("-kernel")
        .arg(elf)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed starting qemu-system-aarch64: {e}"))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "QEMU stdout pipe missing.".to_owned())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "QEMU stderr pipe missing.".to_owned())?;

    let out_reader = thread::spawn(move || read_capped_drain(stdout, MAX_QEMU_CAPTURE_BYTES));
    let err_reader = thread::spawn(move || read_capped_drain(stderr, MAX_QEMU_CAPTURE_BYTES));

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() >= QEMU_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(e) => {
                let _ = child.kill();
                return Err(format!("Failed waiting for QEMU: {e}"));
            }
        }
    }

    let mut out = out_reader
        .join()
        .map_err(|_| "QEMU stdout reader thread panicked.".to_owned())?;
    let err = err_reader
        .join()
        .map_err(|_| "QEMU stderr reader thread panicked.".to_owned())?;
    out.extend_from_slice(&err);
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn validate_qemu_candidate(candidate: &Path, allow_symlink: bool) -> Option<PathBuf> {
    if candidate.as_os_str().is_empty() {
        return None;
    }
    let raw = candidate.to_string_lossy();
    if raw.starts_with('-')
        || raw
            .chars()
            .any(|c| c.is_control() || crate::terminal::is_invisible_or_bidi(c))
    {
        return None;
    }
    let meta = if allow_symlink {
        fs::metadata(candidate).ok()?
    } else {
        let lmeta = fs::symlink_metadata(candidate).ok()?;
        if crate::fsio::is_symlink_or_reparse(&lmeta) {
            return None;
        }
        lmeta
    };
    if !meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode();
        let forbidden_write = if allow_symlink { 0o002 } else { 0o022 };
        if (mode & 0o111) == 0 || (mode & forbidden_write) != 0 {
            return None;
        }
    }
    Some(candidate.to_path_buf())
}

fn find_qemu() -> Option<PathBuf> {
    if let Some(path) = env::var_os("QEMU_SYSTEM_AARCH64") {
        let candidate = PathBuf::from(path);
        if let Some(valid) = validate_qemu_candidate(&candidate, false) {
            return Some(valid);
        }
    }
    env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths)
            .filter(|dir| !dir.as_os_str().is_empty())
            .find_map(|dir| validate_qemu_candidate(&dir.join("qemu-system-aarch64"), true))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_constant_matches_boot_stub_contract() {
        assert_eq!(BANNER, "Mandrh Substrate-K K0");
        assert_eq!(
            K1_LINE,
            "Mandrh Substrate-K K1 el=1 vbar=ok svc=ok abi_ops=12 tlv=ok"
        );
        assert_eq!(
            K2_LINE,
            "Mandrh Substrate-K K2 mmu=on wxn=on gic=v2 timer_irq=30"
        );
        assert_eq!(
            K3_LINE,
            "Mandrh Substrate-K K3 frames=16 wx_fault=ok cap_table=ok quota=ok"
        );
        assert_eq!(
            K4_LINE,
            "Mandrh Substrate-K K4 el0=ok svc_el0=ok el0_iso_fault=ok cap_ring=ok cap_audit=ok"
        );
        assert_eq!(
            K5_LINE,
            "Mandrh Substrate-K K5 asid=2 preempt_irq=30 xdom_iso=ok svc_audit=ok"
        );
        assert_eq!(
            K6_LINE,
            "Mandrh Substrate-K K6 ipc_xdom=ok cap_deny=ok uxn_fault=ok revoke=ok"
        );
        assert_eq!(
            K7_LINE,
            "Mandrh Substrate-K K7 el=2 stage2=on hvc=ok s2_fault=ok"
        );
        assert_eq!(K8_LINE, "Mandrh Substrate-K K8 vmid=2 iso_fault=ok hvc=ok");
        assert_eq!(
            K9_LINE,
            "Mandrh Substrate-K K9 smp=2 psci_cpu1=ok sgi_ipi=1 lock=ok"
        );
        assert_eq!(
            K10_LINE,
            "Mandrh Substrate-K K10 vmmio_wr=ok vmmio_rd=ok virq=ok"
        );
        assert_eq!(
            K11_LINE,
            "Mandrh Substrate-K K11 s2_xn=ok twi=ok vcnt=ok el2_cap=ok"
        );
        assert_eq!(
            K12_LINE,
            "Mandrh Substrate-K K12 el2_mmu=on preempt_irq=26 vm_ipc=ok revoke=ok"
        );
        assert_eq!(
            K13_LINE,
            "Mandrh Substrate-K K13 smp_el2=2 vmid_par=ok iso_par=ok lock_el2=ok"
        );
        assert_eq!(
            K14_LINE,
            "Mandrh Substrate-K K14 s1_s2=on hpfar=ok vgic_irq=48 lr_eoi=ok"
        );
        assert_eq!(
            K15_LINE,
            "Mandrh Substrate-K K15 el0_in_vm=ok virtio_mmio=ok virtio_irq=49"
        );
        assert_eq!(
            K16_LINE,
            "Mandrh Substrate-K K16 virtq=ok dma_bytes=32 dma_guard=ok rng_irq=49"
        );
        assert_eq!(
            K23_LINE,
            "Mandrh Substrate-K K23 pci_dma=32 smmu_fault=16 smmu_sid=8 evq=ok"
        );
        assert_eq!(
            K24_LINE,
            "Mandrh Substrate-K K24 drv_vm=ok pci_dma=32 pci_irq=36 smmu_iso=ok"
        );
        assert_eq!(
            K25_LINE,
            "Mandrh Substrate-K K25 drv_crash=ok smmu_rebind=2 restart_dma=32 ipc_relay=ok"
        );
        assert_eq!(
            K26_LINE,
            "Mandrh Substrate-K K26 dma_l3=32 f_perm=19 f_kern=16 evq_drain=ok"
        );
        assert_eq!(
            K27_LINE,
            "Mandrh Substrate-K K27 smmu_irq=106 preempt=ok fault=16 quarantine=ok"
        );
        assert_eq!(
            K28_LINE,
            "Mandrh Substrate-K K28 msix_spi=80 msi_remap=ok pci_dma=32 sync_irq=108"
        );
        assert_eq!(
            K29_LINE,
            "Mandrh Substrate-K K29 drv_app_smp=2 ipi_wake=2 xvm_dma=32 bar_iso=ok"
        );
        assert_eq!(
            K30_LINE,
            "Mandrh Substrate-K K30 s1_dma=32 s1_fault=16 gerr_irq=109 cmdq_rec=ok"
        );
        assert_eq!(
            K33_LINE,
            "Mandrh Substrate-K K33 meas_sha=ok tamper=rej code_ro=ok rtc_irq=34"
        );
        assert_eq!(
            K34_LINE,
            "Mandrh Substrate-K K34 migrate=0to1 ipi_sgi=3 ctx_ok=ok vmpidr=ok"
        );
        assert_eq!(
            K35_LINE,
            "Mandrh Substrate-K K35 cow_fault=1 cow_rw=ok parent_sha=ok budget=ok"
        );
        assert_eq!(
            K36_LINE,
            "Mandrh Substrate-K K36 tfp_traps=3 fp_iso=ok zero_leak=ok lazy_skip=ok"
        );
        assert_eq!(
            K37_LINE,
            "Mandrh Substrate-K K37 smc_trap=ok pmu_trap=ok dbg_trap=ok tvm_wxn=ok"
        );
        assert_eq!(
            K38_LINE,
            "Mandrh Substrate-K K38 maint_irq=25 prio_ord=ok eoi_refill=ok lr_drain=ok"
        );
        assert_eq!(
            K39_LINE,
            "Mandrh Substrate-K K39 smp_shoot=2 ro_is=ok ipa_is=ok no_leak=ok"
        );
        assert_eq!(
            K40_LINE,
            "Mandrh Substrate-K K40 vserr=47 vfiq=ok wdog=26 vmgen=55"
        );
        assert_eq!(
            K41_LINE,
            "Mandrh Substrate-K K41 bpt=ok wpt=ok sstep=ok brk=65"
        );
        assert_eq!(
            K42_LINE,
            "Mandrh Substrate-K K42 trvm=ok tdz=64 tpc=ok tpu=ok"
        );
        assert_eq!(
            K43_LINE,
            "Mandrh Substrate-K K43 twe=ok ttlb=ok tsw=ok tacr=ok"
        );
        assert_eq!(
            K44_LINE,
            "Mandrh Substrate-K K44 widths=4 sext=ok xzr=ok isv0_rej=ok"
        );
        assert_eq!(
            K45_LINE,
            "Mandrh Substrate-K K45 psci=1.0 standby=27 pwrdn=ok bad_ep=rej"
        );
        assert_eq!(
            K46_LINE,
            "Mandrh Substrate-K K46 smp_vgic=2 ipi_0to1=6 ipi_1to0=7 bad_tgt=rej"
        );
        assert_eq!(
            K47_LINE,
            "Mandrh Substrate-K K47 act_save=56 vm2_iso=57 apr_mask=58 vmcr=ok"
        );
        assert_eq!(
            K48_LINE,
            "Mandrh Substrate-K K48 vsock=19 cid_spoof=rst stream=16 credit_rej=ok"
        );
        assert_eq!(
            K49_LINE,
            "Mandrh Substrate-K K49 balloon=5 inflate_flt=ok rogue_pfn=rej deflate_zero=ok"
        );
        assert_eq!(
            K50_LINE,
            "Mandrh Substrate-K K50 fs=26 trav_rej=ok read=16 ro_deny=ok replay_rej=ok"
        );
        assert_eq!(
            K51_LINE,
            "Mandrh Substrate-K K51 con=3 ctrl=ok san_drop=3 port_rej=ok flood_cap=ok"
        );
        assert_eq!(
            K52_LINE,
            "Mandrh Substrate-K K52 snap_sha=ok tamper_rej=ok restore_vm=2 vmgen_irq=63"
        );
        assert_eq!(
            K53_LINE,
            "Mandrh Substrate-K K53 net=1 spoof_drop=2 vlan_drop=1 ssrf_drop=1 echo=16"
        );
        assert_eq!(
            K54_LINE,
            "Mandrh Substrate-K K54 page_in=1 cow=1 cold_unmap=ok tamper_evict=ok"
        );
    }

    #[test]
    fn read_capped_drain_bounds_capture_and_drains_reader() {
        let payload = vec![b'A'; 10_000];
        let captured = read_capped_drain(&payload[..], 128);
        assert_eq!(captured.len(), 128);
        assert!(captured.iter().all(|&b| b == b'A'));
    }

    #[cfg(unix)]
    #[test]
    fn validate_qemu_candidate_enforces_override_and_path_rules() -> Result<(), String> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        assert!(validate_qemu_candidate(Path::new(""), false).is_none());
        assert!(validate_qemu_candidate(Path::new("-qemu"), false).is_none());
        assert!(validate_qemu_candidate(Path::new("/tmp/a\u{202E}b"), true).is_none());

        let dir = env::temp_dir().join(format!("mn-k0-qemu-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::fsio::ensure_safe_dir_nofollow(&dir)?;

        let exec = dir.join("qemu-bin");
        fs::write(&exec, b"#!/bin/sh\n").map_err(|e| e.to_string())?;
        fs::set_permissions(&exec, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        assert!(validate_qemu_candidate(&exec, false).is_some());
        assert!(validate_qemu_candidate(&exec, true).is_some());

        let link = dir.join("qemu-link");
        symlink(&exec, &link).map_err(|e| e.to_string())?;
        assert!(validate_qemu_candidate(&link, false).is_none());
        assert!(validate_qemu_candidate(&link, true).is_some());

        let gw = dir.join("qemu-gw");
        fs::write(&gw, b"#!/bin/sh\n").map_err(|e| e.to_string())?;
        fs::set_permissions(&gw, fs::Permissions::from_mode(0o775)).map_err(|e| e.to_string())?;
        assert!(validate_qemu_candidate(&gw, false).is_none());

        let ww = dir.join("qemu-ww");
        fs::write(&ww, b"#!/bin/sh\n").map_err(|e| e.to_string())?;
        fs::set_permissions(&ww, fs::Permissions::from_mode(0o777)).map_err(|e| e.to_string())?;
        assert!(validate_qemu_candidate(&ww, true).is_none());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
