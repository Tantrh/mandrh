//! Builds the `Substrate-K` K0 boot stub and checks the QEMU UART banner.

use std::env;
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
const QEMU_TIMEOUT: Duration = Duration::from_secs(8);

/// Builds `mn-k`, runs host tests, and requires the K0 UART banner under QEMU.
pub fn run(repo_root: &Path) -> Result<(), String> {
    let crate_dir = repo_root.join("crates/mn-k");
    if !crate_dir.join("Cargo.toml").is_file() {
        return Err("Missing crates/mn-k/Cargo.toml.".to_owned());
    }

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
    if !elf.is_file() {
        return Err(format!("K0 ELF missing at '{}'.", elf.display()));
    }

    let serial = boot_qemu(&elf, "virt", "2", &[])?;
    if !serial.contains(BANNER) {
        return Err(format!(
            "K0 QEMU serial did not contain '{BANNER}'. Captured: {serial}"
        ));
    }
    if !serial.contains(K1_LINE) {
        return Err(format!(
            "K1 QEMU serial did not contain '{K1_LINE}'. Captured: {serial}"
        ));
    }
    if !serial.contains(K2_LINE) {
        return Err(format!(
            "K2 QEMU serial did not contain '{K2_LINE}'. Captured: {serial}"
        ));
    }
    if !serial.contains(K3_LINE) {
        return Err(format!(
            "K3 QEMU serial did not contain '{K3_LINE}'. Captured: {serial}"
        ));
    }
    if !serial.contains(K4_LINE) {
        return Err(format!(
            "K4 QEMU serial did not contain '{K4_LINE}'. Captured: {serial}"
        ));
    }
    if !serial.contains(K5_LINE) {
        return Err(format!(
            "K5 QEMU serial did not contain '{K5_LINE}'. Captured: {serial}"
        ));
    }
    if !serial.contains(K6_LINE) {
        return Err(format!(
            "K6 QEMU serial did not contain '{K6_LINE}'. Captured: {serial}"
        ));
    }
    if !serial.contains(K9_LINE) {
        return Err(format!(
            "K9 QEMU serial did not contain '{K9_LINE}'. Captured: {serial}"
        ));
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
    if !serial_el2.contains(K7_LINE) {
        return Err(format!(
            "K7 QEMU serial did not contain '{K7_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K8_LINE) {
        return Err(format!(
            "K8 QEMU serial did not contain '{K8_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K10_LINE) {
        return Err(format!(
            "K10 QEMU serial did not contain '{K10_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K11_LINE) {
        return Err(format!(
            "K11 QEMU serial did not contain '{K11_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K12_LINE) {
        return Err(format!(
            "K12 QEMU serial did not contain '{K12_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K13_LINE) {
        return Err(format!(
            "K13 QEMU serial did not contain '{K13_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K14_LINE) {
        return Err(format!(
            "K14 QEMU serial did not contain '{K14_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K15_LINE) {
        return Err(format!(
            "K15 QEMU serial did not contain '{K15_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K16_LINE) {
        return Err(format!(
            "K16 QEMU serial did not contain '{K16_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K17_LINE) {
        return Err(format!(
            "K17 QEMU serial did not contain '{K17_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K18_LINE) {
        return Err(format!(
            "K18 QEMU serial did not contain '{K18_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K19_LINE) {
        return Err(format!(
            "K19 QEMU serial did not contain '{K19_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K20_LINE) {
        return Err(format!(
            "K20 QEMU serial did not contain '{K20_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K21_LINE) {
        return Err(format!(
            "K21 QEMU serial did not contain '{K21_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K22_LINE) {
        return Err(format!(
            "K22 QEMU serial did not contain '{K22_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K23_LINE) {
        return Err(format!(
            "K23 QEMU serial did not contain '{K23_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K24_LINE) {
        return Err(format!(
            "K24 QEMU serial did not contain '{K24_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K25_LINE) {
        return Err(format!(
            "K25 QEMU serial did not contain '{K25_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K26_LINE) {
        return Err(format!(
            "K26 QEMU serial did not contain '{K26_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K27_LINE) {
        return Err(format!(
            "K27 QEMU serial did not contain '{K27_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K28_LINE) {
        return Err(format!(
            "K28 QEMU serial did not contain '{K28_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K29_LINE) {
        return Err(format!(
            "K29 QEMU serial did not contain '{K29_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K30_LINE) {
        return Err(format!(
            "K30 QEMU serial did not contain '{K30_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K31_LINE) {
        return Err(format!(
            "K31 QEMU serial did not contain '{K31_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K32_LINE) {
        return Err(format!(
            "K32 QEMU serial did not contain '{K32_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K33_LINE) {
        return Err(format!(
            "K33 QEMU serial did not contain '{K33_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K34_LINE) {
        return Err(format!(
            "K34 QEMU serial did not contain '{K34_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K35_LINE) {
        return Err(format!(
            "K35 QEMU serial did not contain '{K35_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K36_LINE) {
        return Err(format!(
            "K36 QEMU serial did not contain '{K36_LINE}'. Captured: {serial_el2}"
        ));
    }
    if !serial_el2.contains(K37_LINE) {
        return Err(format!(
            "K37 QEMU serial did not contain '{K37_LINE}'. Captured: {serial_el2}"
        ));
    }

    println!(
        "OK: k0 passed (mn-k ELF booted, UART banner '{BANNER}', K1 verified '{K1_LINE}', K2 verified '{K2_LINE}', K3 verified '{K3_LINE}', K4 verified '{K4_LINE}', K5 verified '{K5_LINE}', K6 verified '{K6_LINE}', K7 verified '{K7_LINE}', K8 verified '{K8_LINE}', K9 verified '{K9_LINE}', K10 verified '{K10_LINE}', K11 verified '{K11_LINE}', K12 verified '{K12_LINE}', K13 verified '{K13_LINE}', K14 verified '{K14_LINE}', K15 verified '{K15_LINE}', K16 verified '{K16_LINE}', K17 verified '{K17_LINE}', K18 verified '{K18_LINE}', K19 verified '{K19_LINE}', K20 verified '{K20_LINE}', K21 verified '{K21_LINE}', K22 verified '{K22_LINE}', K23 verified '{K23_LINE}', K24 verified '{K24_LINE}', K25 verified '{K25_LINE}', K26 verified '{K26_LINE}', K27 verified '{K27_LINE}', K28 verified '{K28_LINE}', K29 verified '{K29_LINE}', K30 verified '{K30_LINE}', K31 verified '{K31_LINE}', K32 verified '{K32_LINE}', K33 verified '{K33_LINE}', K34 verified '{K34_LINE}', K35 verified '{K35_LINE}', K36 verified '{K36_LINE}', K37 verified '{K37_LINE}')."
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

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "QEMU stdout pipe missing.".to_owned())?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| "QEMU stderr pipe missing.".to_owned())?;

    let reader = thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.read_to_end(&mut out);
        let mut err = Vec::new();
        let _ = stderr.read_to_end(&mut err);
        out.extend_from_slice(&err);
        String::from_utf8_lossy(&out).into_owned()
    });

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

    reader
        .join()
        .map_err(|_| "QEMU serial reader thread panicked.".to_owned())
}

fn find_qemu() -> Option<PathBuf> {
    if let Ok(path) = env::var("QEMU_SYSTEM_AARCH64") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths).find_map(|dir| {
            let candidate = dir.join("qemu-system-aarch64");
            candidate.is_file().then_some(candidate)
        })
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
    }
}
