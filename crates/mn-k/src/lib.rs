//! Host-testable `Substrate-K` K0–K42 contracts: PL011 UART, EL1/EL0, ASID, IPC, Stage-2, VMID, SMP, vMMIO/vIRQ, S2-XN/TWI/vCNT/EL2-cap, EL2-MMU/CNTHP/VM-IPC, SMP-EL2, S1+S2/HPFAR/vGIC, EL0-in-VM/VirtIO-MMIO, Virtqueue-DMA, VirtIO-Blk, FDT/PSCI/vUART, VPIDR/TID3/vGICD, vTimer/S2-RO/PSCI-Reset, SMMUv3, PCIe/SMMU-S2, PCIe-DMA/SMMU-Fault, Driver-VM-VFIO/PCIe-INTx, Driver-VM-Recovery/SMMU-Rebind, SMMU-L3-4KiB/F-Permission, SMMU-IRQ-Preempt, PCIe-MSIX/GICv2M/SMMU-Sync-IRQ, SMP-Driver-App-VM/Cross-Core-CapRing-SGI/BAR-Isolation, SMMU-S1-CD-ASID/GERROR-SPI109-Recovery, SMMU-2Lvl-STRTAB/TLBI-NH-VA/ASID-Switch, EL2-Preempt-Sched/Full-vCPU-Ctx/VMID-Iso, Measured-Boot-SHA256/Tamper-Reject/S2-L3-RO/PL031-RTC-SPI34, SMP-EL2-vCPU-Migration/SGI3-Handoff/VMPIDR-Consistency, Stage2-CoW-Fork/Fault-Retry/Dirty-Budget/SHA256-Rollback, CPTR-EL2-TFP-Lazy-FP-SIMD/Q0-Q31-Zero-Leak/Int-Bypass, HCR-TSC-SMC-Trap/MDCR-TPM-TDA-Lockdown/HCR-TVM-WXN-Enforce, GICH-Maint-PPI25/Multi-LR-Prio/EOI-Underflow-Refill/ELRSR-Drain, SMP-Stage2-TLB-Shootdown/TLBI-VMALLS12E1IS/TLBI-IPAS2E1IS/No-Stale-Access, HCR-VSE-Virtual-SError/HCR-VF-Virtual-FIQ/CNTHP-Watchdog-Evict/VMGENID-RO-vSPI55, MDCR-TDE-Debug-Routing/HW-Breakpoint/Store-Watchpoint/Single-Step/BRK-Trap, HCR-TRVM-TTBR0-Shadow/HCR-TDZ-DC-ZVA-Emul/HCR-TPC-CIVAC/HCR-TPU-IC-IALLU, `mn-abi`, MMU, `GICv2`, and Ring-0 checks.
//!
//! The bare-metal binary lives in `src/main.rs`. This library stays `#![no_std]`
//! and free of `unsafe` code so the same checks run on host and on `aarch64-unknown-none`.

#![no_std]

use core::sync::atomic::{AtomicBool, Ordering};
use mn_abi::{
    AbiOp, AttestTier, CapHandle, ExtTlvHeader, HardwareTrustAttrs, MemSafety, RIGHT_DELEGATE,
    RIGHT_INTENT, RIGHT_READ, RIGHT_WRITE, TlvError,
    cap_audit::{
        AuditOutcome, CapAuditEvent, CapAuditRing, run_cap_audit_conformance, sha256_bytes,
    },
    cap_ring::{CapRing, RingSlot, run_cap_ring_conformance},
    cap_table::{CapTable, run_cap_table_conformance},
    codec::run_abi_codec_conformance,
    quota_ledger::{QuotaKind, QuotaLedger, QuotaLimits, run_quota_ledger_conformance},
    walk_tlv_stream,
};

/// Exact UART banner emitted by the K0 boot stub.
pub const K0_BANNER: &[u8] = b"Mandrh Substrate-K K0\n";

/// Exact K1 verification line expected on QEMU `virt` PL011 serial output.
pub const K1_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K1 el=1 vbar=ok svc=ok abi_ops=12 tlv=ok\n";

/// Exact K2 verification line expected on QEMU `virt` PL011 serial output.
pub const K2_EXPECTED_LINE: &[u8] = b"Mandrh Substrate-K K2 mmu=on wxn=on gic=v2 timer_irq=30\n";

/// Exact K3 verification line expected on QEMU `virt` PL011 serial output.
pub const K3_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K3 frames=16 wx_fault=ok cap_table=ok quota=ok\n";

/// Exact K4 verification line expected on QEMU `virt` PL011 serial output.
pub const K4_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K4 el0=ok svc_el0=ok el0_iso_fault=ok cap_ring=ok cap_audit=ok\n";

/// Exact K5 verification line expected on QEMU `virt` PL011 serial output.
pub const K5_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K5 asid=2 preempt_irq=30 xdom_iso=ok svc_audit=ok\n";

/// Exact K6 verification line expected on QEMU `virt` PL011 serial output.
pub const K6_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K6 ipc_xdom=ok cap_deny=ok uxn_fault=ok revoke=ok\n";

/// Exact K7 verification line expected on QEMU `virt,virtualization=on` serial output.
pub const K7_EXPECTED_LINE: &[u8] = b"Mandrh Substrate-K K7 el=2 stage2=on hvc=ok s2_fault=ok\n";

/// Exact K8 verification line expected on QEMU `virt,virtualization=on` serial output.
pub const K8_EXPECTED_LINE: &[u8] = b"Mandrh Substrate-K K8 vmid=2 iso_fault=ok hvc=ok\n";

/// Exact K9 verification line expected on QEMU `virt -smp 2` PL011 serial output.
pub const K9_EXPECTED_LINE: &[u8] = b"Mandrh Substrate-K K9 smp=2 psci_cpu1=ok sgi_ipi=1 lock=ok\n";

/// Exact K10 verification line expected on QEMU `virt,virtualization=on` serial output.
pub const K10_EXPECTED_LINE: &[u8] = b"Mandrh Substrate-K K10 vmmio_wr=ok vmmio_rd=ok virq=ok\n";

/// Exact K11 verification line expected on QEMU `virt,virtualization=on` serial output.
pub const K11_EXPECTED_LINE: &[u8] = b"Mandrh Substrate-K K11 s2_xn=ok twi=ok vcnt=ok el2_cap=ok\n";

/// Exact K12 verification line expected on QEMU `virt,virtualization=on` serial output.
pub const K12_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K12 el2_mmu=on preempt_irq=26 vm_ipc=ok revoke=ok\n";

/// Exact K13 verification line expected on QEMU `virt,virtualization=on -smp 2` serial output.
pub const K13_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K13 smp_el2=2 vmid_par=ok iso_par=ok lock_el2=ok\n";

/// Exact K14 verification line expected on QEMU `virt,virtualization=on -smp 2` serial output.
pub const K14_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K14 s1_s2=on hpfar=ok vgic_irq=48 lr_eoi=ok\n";

/// Exact K15 verification line expected on QEMU `virt,virtualization=on -smp 2` serial output.
pub const K15_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K15 el0_in_vm=ok virtio_mmio=ok virtio_irq=49\n";

/// Exact K16 verification line expected on QEMU `virt,virtualization=on -smp 2` serial output.
pub const K16_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K16 virtq=ok dma_bytes=32 dma_guard=ok rng_irq=49\n";

/// Exact K17 verification line expected on QEMU `virt,virtualization=on -smp 2` serial output.
pub const K17_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K17 blk_wr=ok blk_rd=ok oob_err=ok blk_irq=50\n";

/// Exact K18 verification line expected on QEMU `virt,virtualization=on -smp 2` serial output.
pub const K18_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K18 fdt=ok psci=0.2 vuart=ok ansi_drop=2\n";

/// Exact K19 verification line expected on QEMU `virt,virtualization=on -smp 2` serial output.
pub const K19_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K19 vpidr=ok tid3_el2=0 vgicd=ok vsgi=5\n";

/// Exact K20 verification line expected on QEMU `virt,virtualization=on -smp 2` serial output.
pub const K20_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K20 vtimer_irq=27 s2_ro=ok psci_reset=ok\n";

/// Exact K21 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial output.
pub const K21_EXPECTED_LINE: &[u8] = b"Mandrh Substrate-K K21 smmu=v3 gbpa=abort ste=64 cmdq=3\n";

/// Exact K22 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3` with `virtio-rng-pci`.
pub const K22_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K22 pcie=2 sid=8 bme=off s2_ste=ok cmdq=4\n";

/// Exact K23 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3` with `virtio-rng-pci`.
pub const K23_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K23 pci_dma=32 smmu_fault=16 smmu_sid=8 evq=ok\n";

/// Exact K24 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3` with `virtio-rng-pci`.
pub const K24_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K24 drv_vm=ok pci_dma=32 pci_irq=36 smmu_iso=ok\n";

/// Exact K25 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3` with `virtio-rng-pci`.
pub const K25_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K25 drv_crash=ok smmu_rebind=2 restart_dma=32 ipc_relay=ok\n";

/// Exact K26 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3` with `virtio-rng-pci`.
pub const K26_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K26 dma_l3=32 f_perm=19 f_kern=16 evq_drain=ok\n";

/// Exact K27 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3` with `virtio-rng-pci`.
pub const K27_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K27 smmu_irq=106 preempt=ok fault=16 quarantine=ok\n";

/// Exact K28 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3` with `virtio-rng-pci`.
pub const K28_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K28 msix_spi=80 msi_remap=ok pci_dma=32 sync_irq=108\n";

/// Exact K29 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K29_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K29 drv_app_smp=2 ipi_wake=2 xvm_dma=32 bar_iso=ok\n";

/// Exact K30 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K30_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K30 s1_dma=32 s1_fault=16 gerr_irq=109 cmdq_rec=ok\n";

/// Exact K31 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K31_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K31 strtab=2lvl tlbi_va=16 asid_sw=9 s1_dma2=32\n";

/// Exact K32 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K32_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K32 sched=2 preempt=ok ctx_iso=ok vmid_iso=ok\n";

/// Exact K33 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K33_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K33 meas_sha=ok tamper=rej code_ro=ok rtc_irq=34\n";

/// Exact K34 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K34_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K34 migrate=0to1 ipi_sgi=3 ctx_ok=ok vmpidr=ok\n";

/// Exact K35 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K35_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K35 cow_fault=1 cow_rw=ok parent_sha=ok budget=ok\n";

/// Exact K36 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K36_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K36 tfp_traps=3 fp_iso=ok zero_leak=ok lazy_skip=ok\n";

/// Exact K37 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K37_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K37 smc_trap=ok pmu_trap=ok dbg_trap=ok tvm_wxn=ok\n";

/// Exact K38 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K38_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K38 maint_irq=25 prio_ord=ok eoi_refill=ok lr_drain=ok\n";

/// Exact K39 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K39_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K39 smp_shoot=2 ro_is=ok ipa_is=ok no_leak=ok\n";

/// Exact K40 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K40_EXPECTED_LINE: &[u8] = b"Mandrh Substrate-K K40 vserr=47 vfiq=ok wdog=26 vmgen=55\n";

/// Exact K41 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K41_EXPECTED_LINE: &[u8] = b"Mandrh Substrate-K K41 bpt=ok wpt=ok sstep=ok brk=65\n";

/// Exact K42 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K42_EXPECTED_LINE: &[u8] = b"Mandrh Substrate-K K42 trvm=ok tdz=64 tpc=ok tpu=ok\n";

/// Exact K43 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K43_EXPECTED_LINE: &[u8] = b"Mandrh Substrate-K K43 twe=ok ttlb=ok tsw=ok tacr=ok\n";

/// `HCR_EL2.TWE` bit trapping `WFE` instructions executed at `EL0`/`EL1` to `EL2`.
pub const HCR_EL2_TWE: u64 = 1u64 << 14;
/// `HCR_EL2.TACR` bit trapping accesses to `ACTLR_EL1` to `EL2`.
pub const HCR_EL2_TACR: u64 = 1u64 << 21;
/// `HCR_EL2.TSW` bit trapping Set/Way data cache maintenance (`DC *SW`) to `EL2`.
pub const HCR_EL2_TSW: u64 = 1u64 << 22;
/// `HCR_EL2.TTLB` bit trapping `TLBI` maintenance instructions at `EL1` to `EL2`.
pub const HCR_EL2_TTLB: u64 = 1u64 << 25;
/// Guest `ACTLR_EL1` write probe token dropped (WI) by `EL2`.
pub const K43_ACTLR_PROBE: u64 = 0xDEAD_BEEF;
/// Guest `DC CISW` operand token trapped and denied by `EL2`.
pub const K43_DC_CISW_ARG: u64 = 0x40;
/// Guest `TLBI VAE1` operand token trapped and emulated by `EL2`.
pub const K43_TLBI_VA_ARG: u64 = 0x0004_0200;
/// `HVC` immediate emitted by K43 guest after completing all four `HCR_EL2` trap probes.
pub const K43_HVC_DONE: u16 = 0x003C;

/// Returns `true` when `esr` reports a trapped `WFE` instruction (`EC = 0x01`, `TI = 1`).
pub const fn is_k43_trapped_wfe(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_WFX && (decode_esr_iss(esr) & 0x03) == 1
}

/// Measured facts printed on the K43 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K43BootSummary {
    pub twe_ok: bool,
    pub ttlb_ok: bool,
    pub tsw_ok: bool,
    pub tacr_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k43_line(summary: K43BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K43 twe=");
    push_bytes(buf, &mut pos, if summary.twe_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" ttlb=");
    push_bytes(buf, &mut pos, if summary.ttlb_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" tsw=");
    push_bytes(buf, &mut pos, if summary.tsw_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" tacr=");
    push_bytes(buf, &mut pos, if summary.tacr_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K43 verification line.
pub fn contains_k43_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K43_EXPECTED_LINE.len())
        .any(|window| window == K43_EXPECTED_LINE)
}

/// `ESR_EL2.ISS.SSE` bit indicating a sign-extending trapped Stage-2 load.
pub const ESR_DABT_SSE_BIT: u32 = 1 << 21;
/// `ESR_EL2.ISS.SF` bit indicating a 64-bit destination register (`Xt`) on a Stage-2 load.
pub const ESR_DABT_SF_BIT: u32 = 1 << 15;
/// Unmapped IPA aperture emulating the K44 multi-width virtual MMIO bank.
pub const K44_VMMIO_IPA: u64 = 0x0000_0000_8800_0000;
/// Address span of the K44 virtual MMIO aperture.
pub const K44_VMMIO_SIZE: u64 = 0x1000;
/// `HVC` immediate emitted by the K44 guest after completing all virtual MMIO probes.
pub const K44_HVC_DONE: u16 = 0x003D;
/// Exact K44 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K44_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K44 widths=4 sext=ok xzr=ok isv0_rej=ok\n";

/// Decoded Stage-2 Data Abort syndrome fields for multi-width sign-extending MMIO emulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K44MmioTrap {
    pub is_write: bool,
    pub srt: u8,
    pub access_bytes: u8,
    pub sign_extend: bool,
    pub is_64bit: bool,
}

impl K44MmioTrap {
    /// Returns a distinct bit mask for `1`, `2`, `4`, or `8`-byte access width.
    pub const fn width_bit(&self) -> u32 {
        match self.access_bytes {
            1 => 1,
            2 => 2,
            4 => 4,
            8 => 8,
            _ => 0,
        }
    }
}

/// Decodes a trapped Stage-2 Data Abort `ESR_EL2` when `ISV = 1`.
pub const fn decode_k44_mmio_trap(esr: u64) -> Option<K44MmioTrap> {
    if decode_esr_ec(esr) != ESR_EC_DABT_LOWER {
        return None;
    }
    let iss = decode_esr_iss(esr);
    if (iss & ESR_DABT_ISV_BIT) == 0 {
        return None;
    }
    let sas = ((iss >> 22) & 0x03) as u8;
    Some(K44MmioTrap {
        is_write: (iss & ESR_DABT_WNR_BIT) != 0,
        srt: ((iss >> 16) & 0x1F) as u8,
        access_bytes: 1u8 << sas,
        sign_extend: (iss & ESR_DABT_SSE_BIT) != 0,
        is_64bit: (iss & ESR_DABT_SF_BIT) != 0,
    })
}

/// Returns `true` when `esr` is a lower-EL Stage-2 Data Abort with `ISV = 0`.
pub const fn is_k44_isv_zero_dabt(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_DABT_LOWER && (decode_esr_iss(esr) & ESR_DABT_ISV_BIT) == 0
}

/// Applies zero- or sign-extension matching `ESR_EL2.ISS.(SAS | SSE | SF)`.
pub const fn k44_extend_read(raw: u64, access_bytes: u8, sign_extend: bool, is_64bit: bool) -> u64 {
    match access_bytes {
        1 => {
            if !sign_extend {
                raw & 0xFF
            } else if is_64bit {
                ((raw as u8) as i8) as i64 as u64
            } else {
                (((raw as u8) as i8) as i32 as u32) as u64
            }
        }
        2 => {
            if !sign_extend {
                raw & 0xFFFF
            } else if is_64bit {
                ((raw as u16) as i16) as i64 as u64
            } else {
                (((raw as u16) as i16) as i32 as u32) as u64
            }
        }
        4 => {
            if !sign_extend {
                raw & 0xFFFF_FFFF
            } else {
                ((raw as u32) as i32) as i64 as u64
            }
        }
        8 => raw,
        _ => 0,
    }
}

/// Pure `#![no_std]` 16-byte virtual MMIO register bank for K44 width and sign-extension checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K44MmioBank {
    bytes: [u8; 16],
}

impl K44MmioBank {
    /// Zeroed register bank.
    pub const EMPTY: Self = Self { bytes: [0u8; 16] };

    /// Clears all bytes in the register bank.
    pub fn reset(&mut self) {
        self.bytes = [0u8; 16];
    }

    /// Writes `access_bytes` (`1`, `2`, `4`, or `8`) at aligned `offset`.
    pub fn write(&mut self, offset: usize, access_bytes: u8, val: u64) -> bool {
        if !matches!(access_bytes, 1 | 2 | 4 | 8) {
            return false;
        }
        let len = usize::from(access_bytes);
        if !offset.is_multiple_of(len) {
            return false;
        }
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        if end > self.bytes.len() {
            return false;
        }
        let le = val.to_le_bytes();
        self.bytes[offset..end].copy_from_slice(&le[..len]);
        true
    }

    /// Reads `access_bytes` (`1`, `2`, `4`, or `8`) at aligned `offset` with `SSE`/`SF` extension.
    pub fn read(
        &self,
        offset: usize,
        access_bytes: u8,
        sign_extend: bool,
        is_64bit: bool,
    ) -> Option<u64> {
        if !matches!(access_bytes, 1 | 2 | 4 | 8) {
            return None;
        }
        let len = usize::from(access_bytes);
        if !offset.is_multiple_of(len) {
            return None;
        }
        let end = offset.checked_add(len)?;
        if end > self.bytes.len() {
            return None;
        }
        let mut raw = [0u8; 8];
        raw[..len].copy_from_slice(&self.bytes[offset..end]);
        Some(k44_extend_read(
            u64::from_le_bytes(raw),
            access_bytes,
            sign_extend,
            is_64bit,
        ))
    }
}

/// Measured facts printed on the K44 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K44BootSummary {
    pub widths: u8,
    pub sext_ok: bool,
    pub xzr_ok: bool,
    pub isv0_rej_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k44_line(summary: K44BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K44 widths=");
    push_decimal(buf, &mut pos, usize::from(summary.widths));
    push_bytes(buf, &mut pos, b" sext=");
    push_bytes(buf, &mut pos, if summary.sext_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" xzr=");
    push_bytes(buf, &mut pos, if summary.xzr_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" isv0_rej=");
    push_bytes(
        buf,
        &mut pos,
        if summary.isv0_rej_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K44 verification line.
pub fn contains_k44_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K44_EXPECTED_LINE.len())
        .any(|window| window == K44_EXPECTED_LINE)
}

/// Encoded `PSCI 1.0` version returned by `PSCI_VERSION` in K45.
pub const PSCI_VERSION_1_0: u64 = 0x0001_0000;
/// ARM DEN0022D `PSCI_CPU_SUSPEND` (64-bit SMC64/HVC64) function identifier.
pub const PSCI_0_2_FN64_CPU_SUSPEND: u64 = 0xC400_0001;
/// `PSCI` `INVALID_PARAMETERS` return value (`-2`).
pub const PSCI_RET_INVALID_PARAMETERS: u64 = (-2i64) as u64;
/// `PSCI` `INVALID_ADDRESS` return value (`-9`).
pub const PSCI_RET_INVALID_ADDRESS: u64 = (-9i64) as u64;
/// `power_state` bit `16` selecting `StateType = Powerdown` (`0` is `Standby`).
pub const PSCI_SUSPEND_STATE_TYPE_BIT: u64 = 1 << 16;
/// Context ID echoed into `x0` at `__k45_resume_entry` after `PSCI_CPU_SUSPEND` powerdown.
pub const K45_CONTEXT_ID: u64 = 0x4B34_3557_4152_4D31;
/// Out-of-bounds entry IPA rejected by `k45_psci_dispatch` with `PSCI_RET_INVALID_ADDRESS`.
pub const K45_BAD_ENTRY_IPA: u64 = 0x0000_0000_8000_0000;
/// `HVC` immediate emitted by the K45 guest after completing suspend/resume probes.
pub const K45_HVC_DONE: u16 = 0x003E;
/// Exact K45 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K45_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K45 psci=1.0 standby=27 pwrdn=ok bad_ep=rej\n";

/// Decoded `PSCI_CPU_SUSPEND` `StateType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum K45SuspendMode {
    Standby,
    Powerdown,
}

/// Decodes `PSCI_CPU_SUSPEND` `power_state` rejecting reserved upper bits.
pub const fn k45_decode_suspend_mode(power_state: u64) -> Option<K45SuspendMode> {
    if (power_state & !0x01FF_FFFF) != 0 {
        return None;
    }
    if (power_state & PSCI_SUSPEND_STATE_TYPE_BIT) == 0 {
        Some(K45SuspendMode::Standby)
    } else {
        Some(K45SuspendMode::Powerdown)
    }
}

/// Verifies `entry` is 4-byte aligned and inside `[text_start, text_end)`.
pub const fn k45_entry_addr_valid(entry: u64, text_start: u64, text_end: u64) -> bool {
    (entry & 0x3) == 0 && text_start < text_end && entry >= text_start && entry < text_end
}

/// Action returned by the pure `#![no_std]` `PSCI 1.0` K45 dispatcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum K45PsciAction {
    Return(u64),
    SuspendStandby,
    SuspendPowerdown { entry: u64, context_id: u64 },
}

/// Pure `#![no_std]` `PSCI 1.0` `CPU_SUSPEND` dispatcher for K45.
pub const fn k45_psci_dispatch(
    func_id: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    text_start: u64,
    text_end: u64,
) -> K45PsciAction {
    match func_id {
        PSCI_0_2_FN_VERSION => K45PsciAction::Return(PSCI_VERSION_1_0),
        PSCI_1_0_FN_FEATURES => {
            if arg1 == PSCI_0_2_FN64_CPU_SUSPEND
                || arg1 == PSCI_0_2_FN_VERSION
                || arg1 == PSCI_1_0_FN_FEATURES
            {
                K45PsciAction::Return(PSCI_RET_SUCCESS)
            } else {
                K45PsciAction::Return(PSCI_RET_NOT_SUPPORTED)
            }
        }
        PSCI_0_2_FN64_CPU_SUSPEND => match k45_decode_suspend_mode(arg1) {
            None => K45PsciAction::Return(PSCI_RET_INVALID_PARAMETERS),
            Some(K45SuspendMode::Standby) => K45PsciAction::SuspendStandby,
            Some(K45SuspendMode::Powerdown) => {
                if k45_entry_addr_valid(arg2, text_start, text_end) {
                    K45PsciAction::SuspendPowerdown {
                        entry: arg2,
                        context_id: arg3,
                    }
                } else {
                    K45PsciAction::Return(PSCI_RET_INVALID_ADDRESS)
                }
            }
        },
        _ => K45PsciAction::Return(PSCI_RET_NOT_SUPPORTED),
    }
}

/// Measured facts printed on the K45 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K45BootSummary {
    pub psci_v1_ok: bool,
    pub standby_irq: u32,
    pub pwrdn_ok: bool,
    pub bad_ep_rej: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k45_line(summary: K45BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K45 psci=");
    push_bytes(
        buf,
        &mut pos,
        if summary.psci_v1_ok { b"1.0" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" standby=");
    push_decimal(buf, &mut pos, summary.standby_irq as usize);
    push_bytes(buf, &mut pos, b" pwrdn=");
    push_bytes(buf, &mut pos, if summary.pwrdn_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" bad_ep=");
    push_bytes(
        buf,
        &mut pos,
        if summary.bad_ep_rej { b"rej" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K45 verification line.
pub fn contains_k45_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K45_EXPECTED_LINE.len())
        .any(|window| window == K45_EXPECTED_LINE)
}

/// `GICD_IPRIORITYR1` offset (banked per-CPU priorities for SGIs `4..=7`).
pub const GICD_IPRIORITYR1: usize = 0x404;
/// Unmapped IPA aperture emulating the K46 dual-vCPU `vGICD` distributor.
pub const K46_VGICD_IPA: u64 = 0x0000_0000_8900_0000;
/// `vGICD_SGIR` register offset within `K46_VGICD_IPA`.
pub const K46_VGICD_SGIR_OFFSET: u64 = 0x0F00;
/// Physical `GICv2` SGI carrying `vCPU 0 -> vCPU 1` virtual IPIs in K46.
pub const K46_PHYS_SGI_0TO1: u32 = 4;
/// Physical `GICv2` SGI carrying `vCPU 1 -> vCPU 0` virtual IPIs in K46.
pub const K46_PHYS_SGI_1TO0: u32 = 5;
/// Virtual SGI sent from `vCPU 0` to `vCPU 1` in K46.
pub const K46_VSGI_0TO1: u32 = 6;
/// Virtual SGI sent from `vCPU 1` to `vCPU 0` in K46.
pub const K46_VSGI_1TO0: u32 = 7;
/// Virtual `MPIDR_EL1` identity assigned to `vCPU 0` in K46.
pub const K46_VMPIDR_CPU0: u64 = 0x0000_0000_8000_0000;
/// Virtual `MPIDR_EL1` identity assigned to `vCPU 1` in K46.
pub const K46_VMPIDR_CPU1: u64 = 0x0000_0000_8000_0001;
/// `HVC` immediate emitted by `vCPU 1` after enabling `GICV` and unmasking IRQs.
pub const K46_HVC_VCPU1_READY: u16 = 0x003F;
/// `HVC` immediate emitted by each K46 vCPU when completing the cross-vCPU IPI test.
pub const K46_HVC_DONE: u16 = 0x0040;
/// Exact K46 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K46_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K46 smp_vgic=2 ipi_0to1=6 ipi_1to0=7 bad_tgt=rej\n";

/// Decoded unicast `vGICD_SGIR` route target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K46SgiRoute {
    pub target_vcpu: u32,
    pub vsgi_id: u32,
}

/// Encodes a unicast `vGICD_SGIR` write targeting `target_vcpu` with `vsgi_id`.
pub const fn k46_encode_vgicd_sgir(target_vcpu: u32, vsgi_id: u32) -> u32 {
    ((1u32 << (target_vcpu & 7)) << 16) | (vsgi_id & 0x0F)
}

/// Validates and decodes a unicast `vGICD_SGIR` write for `vcpu_count` vCPUs.
pub const fn k46_route_vgicd_sgir(
    sgir: u32,
    sender_vcpu: u32,
    vcpu_count: u32,
) -> Option<K46SgiRoute> {
    if vcpu_count == 0 || vcpu_count > 8 || sender_vcpu >= vcpu_count {
        return None;
    }
    let filter = (sgir >> 24) & 0x03;
    if filter != 0 {
        return None;
    }
    let target_mask = (sgir >> 16) & 0xFF;
    let valid_mask = (1u32 << vcpu_count) - 1;
    if target_mask == 0 || (target_mask & !valid_mask) != 0 || target_mask.count_ones() != 1 {
        return None;
    }
    Some(K46SgiRoute {
        target_vcpu: target_mask.trailing_zeros(),
        vsgi_id: sgir & 0x0F,
    })
}

/// Measured facts printed on the K46 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K46BootSummary {
    pub smp_vgic: u32,
    pub ipi_0to1: u32,
    pub ipi_1to0: u32,
    pub bad_tgt_rej: bool,
}

impl K46BootSummary {
    /// Retain the guest observations even when a separate relay or teardown check fails.
    pub const fn from_relay(
        relay_ok: bool,
        ipi_0to1: u32,
        ipi_1to0: u32,
        bad_tgt_rej: bool,
    ) -> Self {
        Self {
            smp_vgic: if relay_ok { 2 } else { 1 },
            ipi_0to1,
            ipi_1to0,
            bad_tgt_rej,
        }
    }
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k46_line(summary: K46BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K46 smp_vgic=");
    push_decimal(buf, &mut pos, summary.smp_vgic as usize);
    push_bytes(buf, &mut pos, b" ipi_0to1=");
    push_decimal(buf, &mut pos, summary.ipi_0to1 as usize);
    push_bytes(buf, &mut pos, b" ipi_1to0=");
    push_decimal(buf, &mut pos, summary.ipi_1to0 as usize);
    push_bytes(buf, &mut pos, b" bad_tgt=");
    push_bytes(
        buf,
        &mut pos,
        if summary.bad_tgt_rej { b"rej" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K46 verification line.
pub fn contains_k46_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K46_EXPECTED_LINE.len())
        .any(|window| window == K46_EXPECTED_LINE)
}

/// `GICH_VMCR` offset (virtual machine control register shadowing `GICV_PMR` and `GICV_CTLR`).
pub const GICH_VMCR: usize = 0x008;
/// `GICH_LRn.State` value for an Active virtual interrupt (`0b10`).
pub const GICH_LR_STATE_ACTIVE: u32 = 0b10;
/// Active `vSPI` delivered to `VMID 1` before yielding mid-ISR in K47 (`priority5 = 0x04`).
pub const K47_VMA_VSPI: u32 = 56;
/// Isolated `vSPI` delivered to `VMID 2` while `VMID 1`'s `vGIC` context is parked in K47.
pub const K47_VMB_VSPI: u32 = 57;
/// Lower-priority `vSPI` masked by restored `GICH_APR` until `vSPI 56` completes EOI in K47.
pub const K47_VMA_LOWER_VSPI: u32 = 58;
/// 5-bit priority for `vSPI 56` (`0x04`, 8-bit `0x20`, `GICH_APR` bit `4`).
pub const K47_VMA_PRIO5: u32 = 0x04;
/// 5-bit priority for `vSPI 57` (`0x08`, 8-bit `0x40`).
pub const K47_VMB_PRIO5: u32 = 0x08;
/// 5-bit priority for `vSPI 58` (`0x10`, 8-bit `0x80`, masked while `vSPI 56` is Active).
pub const K47_VMA_LOWER_PRIO5: u32 = 0x10;
/// `GICV_PMR` value configured by `VMID 1` in K47.
pub const K47_VMA_PMR: u32 = 0xF0;
/// `GICV_PMR` value configured by `VMID 2` in K47.
pub const K47_VMB_PMR: u32 = 0xD0;
/// `HVC` immediate emitted by `VMID 1`'s IRQ handler to yield mid-ISR with `vSPI 56` Active.
pub const K47_HVC_VMA_YIELD: u16 = 0x0041;
/// `HVC` immediate emitted by `VMID 2` after verifying isolated `vSPI 57` delivery.
pub const K47_HVC_VMB_DONE: u16 = 0x0042;
/// `HVC` immediate emitted by `VMID 1` after EOIing `vSPI 56` and receiving `vSPI 58`.
pub const K47_HVC_VMA_DONE: u16 = 0x0043;
/// Exact K47 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K47_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K47 act_save=56 vm2_iso=57 apr_mask=58 vmcr=ok\n";

/// Saved hardware `GICv2` `GICH` virtual interrupt context for one vCPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K47VgicCtx {
    pub vmcr: u32,
    pub apr: u32,
    pub lr: [u32; 4],
}

impl K47VgicCtx {
    /// Zeroed virtual GIC context.
    pub const EMPTY: Self = Self {
        vmcr: 0,
        apr: 0,
        lr: [0; 4],
    };

    /// Returns the active `LR0` virtual interrupt ID when `LR0` is Active and `GICH_APR != 0`.
    pub const fn active_lr0_id(&self) -> Option<u32> {
        if gich_lr_state(self.lr[0]) == GICH_LR_STATE_ACTIVE && self.apr != 0 {
            Some(self.lr[0] & 0x03FF)
        } else {
            None
        }
    }

    /// Reconstructs the top 5 bits of `GICV_PMR` stored in `GICH_VMCR[31:27]`.
    pub const fn vmcr_pmr_byte(&self) -> u32 {
        ((self.vmcr >> 27) & 0x1F) << 3
    }
}

/// Measured facts printed on the K47 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K47BootSummary {
    pub act_save: u32,
    pub vm2_iso: u32,
    pub apr_mask: u32,
    pub vmcr_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k47_line(summary: K47BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K47 act_save=");
    push_decimal(buf, &mut pos, summary.act_save as usize);
    push_bytes(buf, &mut pos, b" vm2_iso=");
    push_decimal(buf, &mut pos, summary.vm2_iso as usize);
    push_bytes(buf, &mut pos, b" apr_mask=");
    push_decimal(buf, &mut pos, summary.apr_mask as usize);
    push_bytes(buf, &mut pos, b" vmcr=");
    push_bytes(buf, &mut pos, if summary.vmcr_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K47 verification line.
pub fn contains_k47_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K47_EXPECTED_LINE.len())
        .any(|window| window == K47_EXPECTED_LINE)
}

/// Guest `IPA` of sealed snapshot page 0 (initially unmapped `L3[0] = 0`).
pub const K54_PAGE0_IPA: u64 = 0x4020_0000;
/// Guest `IPA` of cold unaccessed snapshot page 1 (stays unmapped `L3[1] = 0`).
pub const K54_PAGE1_IPA: u64 = 0x4020_1000;
/// Guest `IPA` of tampered snapshot page 2 (never mapped `L3[2] = 0`).
pub const K54_PAGE2_IPA: u64 = 0x4020_2000;
/// Guest `IPA` of the `RW+XN` `4 KiB` Stage-2 `L3[3]` stack page in K54.
pub const K54_STACK_IPA: u64 = 0x4020_3000;
/// Total snapshot page slots tracked by the K54 demand pager.
pub const K54_SNAP_PAGES: usize = 3;
/// Maximum private dirty CoW pages allowed before fail-closed eviction in K54.
pub const K54_DIRTY_BUDGET: u32 = 1;
/// Initial word 0 written to sealed snapshot page 0.
pub const K54_PAGE0_WORD0: u64 = 0x4B35_3450_3057_3031;
/// Initial word 1 written to sealed snapshot page 0.
pub const K54_PAGE0_WORD1: u64 = 0x534E_4150_5041_4745;
/// Private CoW mutation written to snapshot page 0 after `RO -> RW` split.
pub const K54_PAGE0_MUT: u64 = 0x4B35_3443_4F57_4F4B;
/// Initial word 0 written to cold unaccessed snapshot page 1.
pub const K54_PAGE1_WORD0: u64 = 0x4B35_3443_4F4C_4431;
/// Initial word 0 written to tampered snapshot page 2 before bit flip.
pub const K54_PAGE2_WORD0: u64 = 0x4B35_3454_414D_5032;
/// Tail canary at offset `PAGE_SIZE - 8` of snapshot page 0.
pub const K54_TAIL_CANARY: u64 = 0x5546_4644_4B35_345A;
/// Return token written to saved `x0` when `EL2` evicts the guest on tamper.
pub const K54_EVICT_TOKEN: u64 = 0x4B35_3445_5649_4354;
/// Defense-in-depth `HVC` immediate if a guest ever runs past a tampered load.
pub const K54_HVC_BYPASS: u16 = 0x004B;
/// Exact K54 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K54_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K54 page_in=1 cow=1 cold_unmap=ok tamper_evict=ok\n";

/// Frame addresses defining the K54 demand-paged Stage-2 page table layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K54Stage2Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub stack_pa: u64,
}

/// Populates a Stage-2 map with `GICV`, `RO+X` code, unmapped `L3[0..3]`, and `RW+XN` `L3[3]`.
pub fn build_stage2_k54_pager(
    spec: K54Stage2Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let win_start = RAM_L2_BASE as u64;
    let win_end = (RAM_L2_BASE + RAM_L2_SIZE) as u64;
    if [spec.l2_pa, spec.l3_pa, spec.stack_pa]
        .iter()
        .any(|&a| a == 0 || !a.is_multiple_of(PAGE_SIZE as u64))
    {
        return false;
    }
    if spec.l2_pa == spec.l3_pa || spec.stack_pa < win_start || spec.stack_pa >= win_end {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[0] = s2_l1_block(0, true, false);
    l1.0[1] = table_desc(spec.l2_pa);
    l2.0[0] = s2_l2_block_ro(RAM_L2_BASE as u64, true);
    l2.0[1] = table_desc(spec.l3_pa);
    l3.0[3] = s2_l3_page(spec.stack_pa, true, false);
    true
}

/// Maps a page-aligned K54 snapshot guest `IPA` to its slot index (`0..3`).
pub const fn k54_ipa_to_slot(ipa: u64) -> Option<usize> {
    match ipa {
        K54_PAGE0_IPA => Some(0),
        K54_PAGE1_IPA => Some(1),
        K54_PAGE2_IPA => Some(2),
        _ => None,
    }
}

/// Computes the `SHA-256` digest of one `4 KiB` snapshot page.
pub fn k54_hash_page(page: &[u8; PAGE_SIZE]) -> [u8; 32] {
    mn_abi::cap_audit::sha256_bytes(page)
}

/// Decision returned by [`K54DemandPager`] for one Stage-2 fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum K54FaultAction {
    MapReadOnly(usize),
    CopyOnWrite(usize),
    EvictTamper,
    EvictDenied,
}

/// Pure `#![no_std]` lazy Stage-2 demand pager with per-page `SHA-256` checks and CoW budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K54DemandPager {
    expected_sha: [[u8; 32]; K54_SNAP_PAGES],
    ro_mapped_mask: u8,
    cow_dirty_mask: u8,
    read_faults: u32,
    cow_faults: u32,
    tamper_evicts: u32,
    sealed: bool,
}

impl K54DemandPager {
    /// Creates a new demand pager sealed to `expected_sha`.
    pub const fn new(expected_sha: [[u8; 32]; K54_SNAP_PAGES]) -> Self {
        Self {
            expected_sha,
            ro_mapped_mask: 0,
            cow_dirty_mask: 0,
            read_faults: 0,
            cow_faults: 0,
            tamper_evicts: 0,
            sealed: false,
        }
    }

    /// Handles a read-missing `L3` translation fault after hashing the backing frame.
    pub fn handle_read_missing(&mut self, slot: usize, actual_sha: &[u8; 32]) -> K54FaultAction {
        if self.sealed || slot >= K54_SNAP_PAGES {
            return K54FaultAction::EvictDenied;
        }
        let bit = 1u8 << slot;
        if (self.ro_mapped_mask & bit) != 0 {
            return K54FaultAction::EvictDenied;
        }
        if !k33_ct_eq_32(&self.expected_sha[slot], actual_sha) {
            self.sealed = true;
            self.tamper_evicts = self.tamper_evicts.saturating_add(1);
            return K54FaultAction::EvictTamper;
        }
        self.ro_mapped_mask |= bit;
        self.read_faults = self.read_faults.saturating_add(1);
        K54FaultAction::MapReadOnly(slot)
    }

    /// Handles a write-protect `L3` permission fault by promoting one private CoW copy.
    pub fn handle_write_protect(&mut self, slot: usize) -> K54FaultAction {
        if self.sealed || slot >= K54_SNAP_PAGES {
            return K54FaultAction::EvictDenied;
        }
        let bit = 1u8 << slot;
        if (self.ro_mapped_mask & bit) == 0 || (self.cow_dirty_mask & bit) != 0 {
            return K54FaultAction::EvictDenied;
        }
        if self.cow_dirty_mask.count_ones() >= K54_DIRTY_BUDGET {
            self.sealed = true;
            return K54FaultAction::EvictDenied;
        }
        self.cow_dirty_mask |= bit;
        self.cow_faults = self.cow_faults.saturating_add(1);
        K54FaultAction::CopyOnWrite(slot)
    }

    /// Returns total verified read-missing page-ins.
    pub const fn read_faults(&self) -> u32 {
        self.read_faults
    }

    /// Returns total promoted private CoW pages.
    pub const fn cow_faults(&self) -> u32 {
        self.cow_faults
    }

    /// Returns total fail-closed tamper evictions.
    pub const fn tamper_evicts(&self) -> u32 {
        self.tamper_evicts
    }

    /// Returns the bitmask of slots mapped read-only on demand.
    pub const fn ro_mapped_mask(&self) -> u8 {
        self.ro_mapped_mask
    }

    /// Returns the bitmask of slots promoted to private CoW frames.
    pub const fn cow_dirty_mask(&self) -> u8 {
        self.cow_dirty_mask
    }

    /// Returns `true` after a tamper event or budget violation seals the pager.
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }
}

/// Measured facts printed on the K54 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K54BootSummary {
    pub page_in: u32,
    pub cow: u32,
    pub cold_unmap_ok: bool,
    pub tamper_evict_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k54_line(summary: K54BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K54 page_in=");
    push_decimal(buf, &mut pos, summary.page_in as usize);
    push_bytes(buf, &mut pos, b" cow=");
    push_decimal(buf, &mut pos, summary.cow as usize);
    push_bytes(buf, &mut pos, b" cold_unmap=");
    push_bytes(
        buf,
        &mut pos,
        if summary.cold_unmap_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" tamper_evict=");
    push_bytes(
        buf,
        &mut pos,
        if summary.tamper_evict_ok {
            b"ok"
        } else {
            b"err"
        },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K54 verification line.
pub fn contains_k54_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K54_EXPECTED_LINE.len())
        .any(|window| window == K54_EXPECTED_LINE)
}

/// Unmapped Stage-2 IPA exposing the trapped K53 `VirtIO 1.2` `virtio-net` device.
pub const K53_VIRTIO_NET_IPA: u64 = 0x0000_0000_8E00_0000;
/// Register window size of the K53 `VirtIO-MMIO v2` `virtio-net` device (`0x100..=0x10B`).
pub const K53_VIRTIO_NET_SIZE: u64 = 0x110;
/// `VirtIO` network device ID (`virtio-net`, `DeviceID` offset `0x08`).
pub const K53_VIRTIO_DEV_NET: u32 = 1;
/// Virtual SPI interrupt ID injected through `GICH_LR0` on K53 `transmitq` notify.
pub const K53_VIRTIO_NET_IRQ_ID: u32 = 64;
/// Descriptor ring depth for K53 `virtio-net` `receiveq` (`Q0`) and `transmitq` (`Q1`).
pub const K53_VIRTQ_SIZE: u16 = 8;
/// Byte length of `virtio_net_hdr_v1`.
pub const K53_NET_HDR_LEN: usize = 12;
/// Byte length of an untagged Ethernet II header.
pub const K53_ETH_HDR_LEN: usize = 14;
/// Byte length of a minimal IPv4 header (`IHL = 5`).
pub const K53_IPV4_HDR_LEN: usize = 20;
/// Byte length of a UDP header.
pub const K53_UDP_HDR_LEN: usize = 8;
/// EtherType for IPv4.
pub const K53_ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType for IEEE 802.1Q VLAN tags (dropped by the airlock).
pub const K53_ETHERTYPE_VLAN: u16 = 0x8100;
/// EtherType for IEEE 802.1ad QinQ VLAN tags (dropped by the airlock).
pub const K53_ETHERTYPE_QINQ: u16 = 0x88A8;
/// IPv4 protocol number for UDP.
pub const K53_IP_PROTO_UDP: u8 = 17;
/// `VIRTIO_NET_S_LINK_UP` config status bit.
pub const K53_NET_STATUS_LINK_UP: u16 = 1;
/// Advertised `virtio-net` MTU (`1500` bytes).
pub const K53_NET_MTU: u16 = 1500;
/// Authorized guest source MAC address.
pub const K53_GUEST_MAC: [u8; 6] = [0x02, 0x4D, 0x4E, 0x00, 0x00, 0x53];
/// Gateway MAC address used as reply source MAC.
pub const K53_GW_MAC: [u8; 6] = [0x02, 0x4D, 0x4E, 0x00, 0x00, 0xFE];
/// Spoofed MAC address used in the anti-spoofing probe.
pub const K53_SPOOF_MAC: [u8; 6] = [0x02, 0xDE, 0xAD, 0x00, 0x00, 0x99];
/// Authorized guest source IPv4 address.
pub const K53_GUEST_IP: [u8; 4] = [10, 42, 0, 2];
/// Spoofed source IPv4 address used in the anti-spoofing probe.
pub const K53_SPOOF_IP: [u8; 4] = [10, 42, 0, 99];
/// Allowlisted external IPv4 echo destination.
pub const K53_ALLOW_DST_IP: [u8; 4] = [203, 0, 113, 10];
/// Cloud metadata IPv4 address blocked by the SSRF guard.
pub const K53_IMDS_IP: [u8; 4] = [169, 254, 169, 254];
/// Guest ephemeral UDP source port.
pub const K53_SRC_PORT: u16 = 53000;
/// Allowlisted external UDP destination port.
pub const K53_ALLOW_DST_PORT: u16 = 4430;
/// UDP payload echoed by the allowlisted endpoint (`16` bytes).
pub const K53_ECHO_PAYLOAD: &[u8; 16] = b"MANDRH-NET-K53OK";
/// `HVC` immediate emitted by the K53 guest after all `virtio-net` probes finish.
pub const K53_HVC_DONE: u16 = 0x004A;
/// Exact K53 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K53_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K53 net=1 spoof_drop=2 vlan_drop=1 ssrf_drop=1 echo=16\n";

/// L2/L3/L4 header fields used to build a K53 `virtio-net` UDP frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K53FrameSpec {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub ethertype: u16,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
}

/// Airlock decision returned after inspecting one guest `transmitq` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum K53NetVerdict {
    AdmitEcho(usize),
    DropSpoof,
    DropVlan,
    DropSsrf,
    DropMalformed,
}

/// Returns `true` for private, loopback, link-local/IMDS, CGNAT, multicast, or reserved IPv4 ranges.
pub const fn k53_is_forbidden_dst_ip(ip: [u8; 4]) -> bool {
    let [a, b, _, _] = ip;
    a == 0
        || a == 10
        || (a == 100 && b >= 64 && b <= 127)
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && b >= 16 && b <= 31)
        || (a == 192 && b == 168)
        || a >= 224
}

/// Encodes one `virtio_net_hdr_v1` + Ethernet II + IPv4 + UDP frame into `out`.
pub fn k53_build_net_frame(
    spec: K53FrameSpec,
    payload: &[u8],
    out: &mut [u8; 128],
) -> Option<usize> {
    let hdr_total = K53_NET_HDR_LEN + K53_ETH_HDR_LEN + K53_IPV4_HDR_LEN + K53_UDP_HDR_LEN;
    let total = hdr_total.checked_add(payload.len())?;
    if total > out.len() {
        return None;
    }
    out[..K53_NET_HDR_LEN].fill(0);
    let eth_off = K53_NET_HDR_LEN;
    out[eth_off..eth_off + 6].copy_from_slice(&spec.dst_mac);
    out[eth_off + 6..eth_off + 12].copy_from_slice(&spec.src_mac);
    out[eth_off + 12..eth_off + 14].copy_from_slice(&spec.ethertype.to_be_bytes());
    let ip_off = eth_off + K53_ETH_HDR_LEN;
    let ip_total_len = (K53_IPV4_HDR_LEN + K53_UDP_HDR_LEN + payload.len()) as u16;
    out[ip_off] = 0x45;
    out[ip_off + 1] = 0x00;
    out[ip_off + 2..ip_off + 4].copy_from_slice(&ip_total_len.to_be_bytes());
    out[ip_off + 4..ip_off + 8].fill(0);
    out[ip_off + 8] = 64;
    out[ip_off + 9] = K53_IP_PROTO_UDP;
    out[ip_off + 10..ip_off + 12].fill(0);
    out[ip_off + 12..ip_off + 16].copy_from_slice(&spec.src_ip);
    out[ip_off + 16..ip_off + 20].copy_from_slice(&spec.dst_ip);
    let udp_off = ip_off + K53_IPV4_HDR_LEN;
    let udp_len = (K53_UDP_HDR_LEN + payload.len()) as u16;
    out[udp_off..udp_off + 2].copy_from_slice(&spec.src_port.to_be_bytes());
    out[udp_off + 2..udp_off + 4].copy_from_slice(&spec.dst_port.to_be_bytes());
    out[udp_off + 4..udp_off + 6].copy_from_slice(&udp_len.to_be_bytes());
    out[udp_off + 6..udp_off + 8].fill(0);
    out[hdr_total..total].copy_from_slice(payload);
    Some(total)
}

/// Pure `#![no_std]` `VirtIO 1.2` `virtio-net` (`DeviceID = 1`) with fail-closed L2/L3 airlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K53VirtioNetDev {
    dma_ipa_base: u64,
    dma_size: u64,
    queue_sel: usize,
    queues: [K48QueueState; 2],
    status: u32,
    interrupt_status: u32,
    spoof_drop_count: u32,
    vlan_drop_count: u32,
    ssrf_drop_count: u32,
    malformed_drop_count: u32,
    echo_bytes: u32,
}

impl K53VirtioNetDev {
    /// Constructs a reset `virtio-net` device bounded to `[dma_ipa_base, dma_ipa_base + dma_size)`.
    pub const fn new(dma_ipa_base: u64, dma_size: u64) -> Self {
        Self {
            dma_ipa_base,
            dma_size,
            queue_sel: 0,
            queues: [K48QueueState::EMPTY; 2],
            status: 0,
            interrupt_status: 0,
            spoof_drop_count: 0,
            vlan_drop_count: 0,
            ssrf_drop_count: 0,
            malformed_drop_count: 0,
            echo_bytes: 0,
        }
    }

    /// Reads a 32-bit `VirtIO-MMIO v2` register or `virtio-net` config word (`mac`, `status`, `mtu`).
    pub fn mmio_read32(&self, offset: u64) -> Option<u32> {
        match offset {
            0x000 => Some(K15_VIRTIO_MAGIC),
            0x004 => Some(K15_VIRTIO_VERSION),
            0x008 => Some(K53_VIRTIO_DEV_NET),
            0x00C => Some(0x554D_4551),
            0x034 => Some(u32::from(K53_VIRTQ_SIZE)),
            0x044 => Some(self.queues[self.queue_sel].queue_ready),
            0x060 => Some(self.interrupt_status),
            0x070 => Some(self.status),
            0x100 => Some(u32::from_le_bytes([
                K53_GUEST_MAC[0],
                K53_GUEST_MAC[1],
                K53_GUEST_MAC[2],
                K53_GUEST_MAC[3],
            ])),
            0x104 => Some(u32::from_le_bytes([
                K53_GUEST_MAC[4],
                K53_GUEST_MAC[5],
                K53_NET_STATUS_LINK_UP as u8,
                (K53_NET_STATUS_LINK_UP >> 8) as u8,
            ])),
            0x108 => Some(u32::from_le_bytes([
                1,
                0,
                K53_NET_MTU as u8,
                (K53_NET_MTU >> 8) as u8,
            ])),
            _ => None,
        }
    }

    /// Writes a 32-bit `VirtIO-MMIO v2` register; returns `Some(true)` on ready `transmitq` notify.
    pub fn mmio_write32(&mut self, offset: u64, val: u32) -> Option<bool> {
        match offset {
            0x028 => Some(false),
            0x030 => {
                if val > 1 {
                    return None;
                }
                self.queue_sel = val as usize;
                Some(false)
            }
            0x038 => {
                if val == 0 || val > u32::from(K53_VIRTQ_SIZE) {
                    return None;
                }
                self.queues[self.queue_sel].queue_num = val;
                Some(false)
            }
            0x044 => {
                self.queues[self.queue_sel].queue_ready = val & 1;
                Some(false)
            }
            0x050 => {
                if val == 1
                    && self.status == K15_VIRTIO_STATUS_READY
                    && self.queues[0].queue_ready == 1
                    && self.queues[1].queue_ready == 1
                {
                    Some(true)
                } else {
                    Some(false)
                }
            }
            0x064 => {
                self.interrupt_status &= !val;
                Some(false)
            }
            0x070 => {
                if val == 0 {
                    *self = Self::new(self.dma_ipa_base, self.dma_size);
                } else {
                    self.status = val;
                }
                Some(false)
            }
            0x080 => {
                let q = &mut self.queues[self.queue_sel];
                q.desc_ipa = (q.desc_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x084 => {
                let q = &mut self.queues[self.queue_sel];
                q.desc_ipa = (q.desc_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            0x090 => {
                let q = &mut self.queues[self.queue_sel];
                q.avail_ipa = (q.avail_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x094 => {
                let q = &mut self.queues[self.queue_sel];
                q.avail_ipa = (q.avail_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            0x0A0 => {
                let q = &mut self.queues[self.queue_sel];
                q.used_ipa = (q.used_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x0A4 => {
                let q = &mut self.queues[self.queue_sel];
                q.used_ipa = (q.used_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            _ => None,
        }
    }

    /// Inspects one guest `transmitq` frame and admits only allowlisted UDP echo traffic.
    pub fn process_tx_frame(&mut self, tx_frame: &[u8], rx_out: &mut [u8; 128]) -> K53NetVerdict {
        let min_len = K53_NET_HDR_LEN + K53_ETH_HDR_LEN + K53_IPV4_HDR_LEN + K53_UDP_HDR_LEN;
        if tx_frame.len() < min_len || tx_frame.len() > 128 {
            self.malformed_drop_count = self.malformed_drop_count.saturating_add(1);
            return K53NetVerdict::DropMalformed;
        }
        if tx_frame[0] != 0 || tx_frame[1] != 0 {
            self.malformed_drop_count = self.malformed_drop_count.saturating_add(1);
            return K53NetVerdict::DropMalformed;
        }
        let eth = &tx_frame[K53_NET_HDR_LEN..];
        let ethertype = u16::from_be_bytes([eth[12], eth[13]]);
        if ethertype == K53_ETHERTYPE_VLAN || ethertype == K53_ETHERTYPE_QINQ {
            self.vlan_drop_count = self.vlan_drop_count.saturating_add(1);
            return K53NetVerdict::DropVlan;
        }
        if ethertype != K53_ETHERTYPE_IPV4 {
            self.malformed_drop_count = self.malformed_drop_count.saturating_add(1);
            return K53NetVerdict::DropMalformed;
        }
        if eth[6..12] != K53_GUEST_MAC {
            self.spoof_drop_count = self.spoof_drop_count.saturating_add(1);
            return K53NetVerdict::DropSpoof;
        }
        let ip = &eth[K53_ETH_HDR_LEN..];
        if (ip[0] >> 4) != 4 || (ip[0] & 0x0F) != 5 || ip[9] != K53_IP_PROTO_UDP {
            self.malformed_drop_count = self.malformed_drop_count.saturating_add(1);
            return K53NetVerdict::DropMalformed;
        }
        let ip_total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if ip_total_len < K53_IPV4_HDR_LEN + K53_UDP_HDR_LEN || ip_total_len > ip.len() {
            self.malformed_drop_count = self.malformed_drop_count.saturating_add(1);
            return K53NetVerdict::DropMalformed;
        }
        let src_ip = [ip[12], ip[13], ip[14], ip[15]];
        let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
        if src_ip != K53_GUEST_IP {
            self.spoof_drop_count = self.spoof_drop_count.saturating_add(1);
            return K53NetVerdict::DropSpoof;
        }
        let udp = &ip[K53_IPV4_HDR_LEN..ip_total_len];
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        if udp_len < K53_UDP_HDR_LEN || udp_len > udp.len() {
            self.malformed_drop_count = self.malformed_drop_count.saturating_add(1);
            return K53NetVerdict::DropMalformed;
        }
        if k53_is_forbidden_dst_ip(dst_ip)
            || dst_ip != K53_ALLOW_DST_IP
            || dst_port != K53_ALLOW_DST_PORT
        {
            self.ssrf_drop_count = self.ssrf_drop_count.saturating_add(1);
            return K53NetVerdict::DropSsrf;
        }
        let payload = &udp[K53_UDP_HDR_LEN..udp_len];
        let reply_spec = K53FrameSpec {
            src_mac: K53_GW_MAC,
            dst_mac: K53_GUEST_MAC,
            ethertype: K53_ETHERTYPE_IPV4,
            src_ip: dst_ip,
            dst_ip: src_ip,
            src_port: dst_port,
            dst_port: src_port,
        };
        let Some(reply_len) = k53_build_net_frame(reply_spec, payload, rx_out) else {
            self.malformed_drop_count = self.malformed_drop_count.saturating_add(1);
            return K53NetVerdict::DropMalformed;
        };
        rx_out[10..12].copy_from_slice(&1u16.to_le_bytes());
        self.echo_bytes = self.echo_bytes.saturating_add(payload.len() as u32);
        K53NetVerdict::AdmitEcho(reply_len)
    }

    /// Translates a guest DMA `IPA` range inside the configured aperture to a host `PA`.
    pub const fn dma_ipa_to_pa(&self, ipa: u64, len: u32, dma_pa: u64) -> Option<u64> {
        if !k16_dma_range_allowed(ipa, len, self.dma_ipa_base, self.dma_size) {
            return None;
        }
        Some(dma_pa + (ipa - self.dma_ipa_base))
    }

    /// Returns register state for queue `idx` (`0 = receiveq`, `1 = transmitq`).
    pub const fn queue(&self, idx: usize) -> Option<K48QueueState> {
        if idx < 2 {
            Some(self.queues[idx])
        } else {
            None
        }
    }

    /// Advances `last_avail_idx` for queue `idx` by 1 modulo `u16`.
    pub fn advance_avail(&mut self, idx: usize) {
        if idx < 2 {
            self.queues[idx].last_avail_idx = self.queues[idx].last_avail_idx.wrapping_add(1);
        }
    }

    /// Latches the `Used Buffer Notification` interrupt bit.
    pub fn raise_irq(&mut self) {
        self.interrupt_status |= 1;
    }

    /// Returns the number of dropped MAC/IP spoof frames.
    pub const fn spoof_drop_count(&self) -> u32 {
        self.spoof_drop_count
    }

    /// Returns the number of dropped VLAN-tagged frames.
    pub const fn vlan_drop_count(&self) -> u32 {
        self.vlan_drop_count
    }

    /// Returns the number of dropped SSRF or unlisted-destination frames.
    pub const fn ssrf_drop_count(&self) -> u32 {
        self.ssrf_drop_count
    }

    /// Returns total UDP payload bytes echoed through the allowlist.
    pub const fn echo_bytes(&self) -> u32 {
        self.echo_bytes
    }
}

/// Measured facts printed on the K53 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K53BootSummary {
    pub dev_id: u32,
    pub spoof_drop: u32,
    pub vlan_drop: u32,
    pub ssrf_drop: u32,
    pub echo_bytes: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k53_line(summary: K53BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K53 net=");
    push_decimal(buf, &mut pos, summary.dev_id as usize);
    push_bytes(buf, &mut pos, b" spoof_drop=");
    push_decimal(buf, &mut pos, summary.spoof_drop as usize);
    push_bytes(buf, &mut pos, b" vlan_drop=");
    push_decimal(buf, &mut pos, summary.vlan_drop as usize);
    push_bytes(buf, &mut pos, b" ssrf_drop=");
    push_decimal(buf, &mut pos, summary.ssrf_drop as usize);
    push_bytes(buf, &mut pos, b" echo=");
    push_decimal(buf, &mut pos, summary.echo_bytes as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K53 verification line.
pub fn contains_k53_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K53_EXPECTED_LINE.len())
        .any(|window| window == K53_EXPECTED_LINE)
}

/// Guest `IPA` of the `RW+XN` `4 KiB` Stage-2 `L3[0]` data page checkpointed in K52.
pub const K52_DATA_IPA: u64 = 0x4020_0000;
/// Guest `IPA` of the `RW+XN` `4 KiB` Stage-2 `L3[1]` stack page checkpointed in K52.
pub const K52_STACK_IPA: u64 = 0x4020_1000;
/// Guest `IPA` of the `RO+XN` `4 KiB` Stage-2 `L3[2]` `VMGENID` page in K52.
pub const K52_VMGEN_IPA: u64 = 0x4020_2000;
/// Pre-checkpoint magic written to [`K52_DATA_IPA`] before `hvc #0x48`.
pub const K52_DATA_PRE: u64 = 0x4B35_3250_5245_3031;
/// Post-restore magic written to [`K52_DATA_IPA`] inside fresh `VMID 2` frames.
pub const K52_DATA_POST: u64 = 0x4B35_3250_4F53_5432;
/// Stack canary pushed before checkpoint and verified after cold restore.
pub const K52_STACK_CANARY: u64 = 0x534E_4150_4B35_3231;
/// Base GPR canary seeded across `x22..=x27` before checkpoint.
pub const K52_GPR_BASE: u64 = 0x4B35_3200_0000_0001;
/// `HVC` immediate triggering the live `EL2` VM checkpoint in K52.
pub const K52_HVC_CHECKPOINT: u16 = 0x0048;
/// `HVC` immediate emitted after cold restore verification in `VMID 2`.
pub const K52_HVC_DONE: u16 = 0x0049;
/// Virtual SPI interrupt ID injected on cold restore to notify `VMGENID` epoch bump.
pub const K52_VMGEN_VSPI: u32 = 63;
/// Byte length of the portable vCPU context (`31` GPRs + `8` sysregs, excluding `vttbr_el2`).
pub const K52_PORTABLE_CTX_BYTES: usize = 312;
/// Exact K52 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K52_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K52 snap_sha=ok tamper_rej=ok restore_vm=2 vmgen_irq=63\n";

/// Frame addresses defining the K52 snapshot/restore Stage-2 page table layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K52Stage2Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub data_pa: u64,
    pub stack_pa: u64,
    pub vmgen_pa: u64,
}

/// Populates a Stage-2 map with `GICV`, `RO+X` code, `RW+XN` data/stack, and `RO+XN` `VMGENID`.
pub fn build_stage2_k52_snap(
    spec: K52Stage2Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let win_start = RAM_L2_BASE as u64;
    let win_end = (RAM_L2_BASE + RAM_L2_SIZE) as u64;
    let addrs = [
        spec.l2_pa,
        spec.l3_pa,
        spec.data_pa,
        spec.stack_pa,
        spec.vmgen_pa,
    ];
    if addrs
        .iter()
        .any(|&a| a == 0 || !a.is_multiple_of(PAGE_SIZE as u64))
    {
        return false;
    }
    if spec.l2_pa == spec.l3_pa
        || spec.data_pa == spec.stack_pa
        || spec.data_pa == spec.vmgen_pa
        || spec.stack_pa == spec.vmgen_pa
    {
        return false;
    }
    if [spec.data_pa, spec.stack_pa, spec.vmgen_pa]
        .iter()
        .any(|&pa| pa < win_start || pa >= win_end)
    {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[0] = s2_l1_block(0, true, false);
    l1.0[1] = table_desc(spec.l2_pa);
    l2.0[0] = s2_l2_block_ro(RAM_L2_BASE as u64, true);
    l2.0[1] = table_desc(spec.l3_pa);
    l3.0[0] = s2_l3_page(spec.data_pa, true, false);
    l3.0[1] = s2_l3_page(spec.stack_pa, true, false);
    l3.0[2] = s2_l3_page(spec.vmgen_pa, false, false);
    true
}

/// Encodes the 39 portable `u64` words of `ctx` (excluding host-physical `vttbr_el2`).
pub fn k52_encode_portable_ctx(ctx: &K32VCpuCtx) -> [u8; K52_PORTABLE_CTX_BYTES] {
    let mut out = [0u8; K52_PORTABLE_CTX_BYTES];
    let mut off = 0usize;
    for &reg in &ctx.gprs {
        out[off..off + 8].copy_from_slice(&reg.to_le_bytes());
        off += 8;
    }
    for sys in [
        ctx.sp_el1,
        ctx.elr_el2,
        ctx.spsr_el2,
        ctx.ttbr0_el1,
        ctx.sctlr_el1,
        ctx.vbar_el1,
        ctx.mair_el1,
        ctx.tcr_el1,
    ] {
        out[off..off + 8].copy_from_slice(&sys.to_le_bytes());
        off += 8;
    }
    out
}

/// Computes the chained `SHA-256` Merkle seal over portable vCPU context, data, and stack pages.
pub fn k52_seal_snapshot(ctx: &K32VCpuCtx, data_page: &[u8], stack_page: &[u8]) -> [u8; 32] {
    let ctx_bytes = k52_encode_portable_ctx(ctx);
    let h_ctx = mn_abi::cap_audit::sha256_bytes(&ctx_bytes);
    let h_data = mn_abi::cap_audit::sha256_bytes(data_page);
    let h_stack = mn_abi::cap_audit::sha256_bytes(stack_page);
    let mut leaves = [0u8; 96];
    leaves[0..32].copy_from_slice(&h_ctx);
    leaves[32..64].copy_from_slice(&h_data);
    leaves[64..96].copy_from_slice(&h_stack);
    mn_abi::cap_audit::sha256_bytes(&leaves)
}

/// Verifies a snapshot seal in constant time against `expected`.
pub fn k52_verify_snapshot(
    ctx: &K32VCpuCtx,
    data_page: &[u8],
    stack_page: &[u8],
    expected: &[u8; 32],
) -> bool {
    let got = k52_seal_snapshot(ctx, data_page, stack_page);
    k33_ct_eq_32(&got, expected)
}

/// Measured facts printed on the K52 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K52BootSummary {
    pub snap_sha_ok: bool,
    pub tamper_rej_ok: bool,
    pub restore_vmid: u32,
    pub vmgen_irq: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k52_line(summary: K52BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K52 snap_sha=");
    push_bytes(
        buf,
        &mut pos,
        if summary.snap_sha_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" tamper_rej=");
    push_bytes(
        buf,
        &mut pos,
        if summary.tamper_rej_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" restore_vm=");
    push_decimal(buf, &mut pos, summary.restore_vmid as usize);
    push_bytes(buf, &mut pos, b" vmgen_irq=");
    push_decimal(buf, &mut pos, summary.vmgen_irq as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K52 verification line.
pub fn contains_k52_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K52_EXPECTED_LINE.len())
        .any(|window| window == K52_EXPECTED_LINE)
}

/// Unmapped Stage-2 IPA exposing the trapped K51 `VirtIO 1.2` `virtio-console` device.
pub const K51_VIRTIO_CON_IPA: u64 = 0x0000_0000_8D00_0000;
/// Register window size of the K51 `VirtIO-MMIO v2` `virtio-console` device (`0x100..=0x10F`).
pub const K51_VIRTIO_CON_SIZE: u64 = 0x110;
/// `VirtIO` console device ID (`virtio-console`, `DeviceID` offset `0x08`).
pub const K51_VIRTIO_DEV_CONSOLE: u32 = 3;
/// Virtual SPI interrupt ID injected through `GICH_LR0` on K51 `QueueNotify`.
pub const K51_VIRTIO_CON_IRQ_ID: u32 = 62;
/// Descriptor ring depth for each K51 `virtio-console` queue (`Q0..=Q3`).
pub const K51_VIRTQ_SIZE: u16 = 4;
/// Maximum number of multiport channels advertised by K51 (`max_nr_ports = 2`).
pub const K51_MAX_PORTS: u32 = 2;
/// Per-port TX byte quota enforced by K51 to cap floods.
pub const K51_PORT_BYTE_QUOTA: u32 = 32;
/// Byte length of `virtio_console_control`.
pub const K51_CTRL_HDR_LEN: usize = 8;
/// Control event: guest driver is ready (`VIRTIO_CONSOLE_DEVICE_READY`).
pub const VIRTIO_CON_DEVICE_READY: u16 = 0;
/// Control event: add a console port (`VIRTIO_CONSOLE_PORT_ADD`).
pub const VIRTIO_CON_PORT_ADD: u16 = 1;
/// Control event: remove or reject a console port (`VIRTIO_CONSOLE_PORT_REMOVE`).
pub const VIRTIO_CON_PORT_REMOVE: u16 = 2;
/// Control event: open a console port (`VIRTIO_CONSOLE_PORT_OPEN`).
pub const VIRTIO_CON_PORT_OPEN: u16 = 6;
/// Dirty probe containing CSI (`\x1B[31m`), BiDi RLO (`\xE2\x80\xAE`), and BEL (`\x07`).
pub const K51_DIRTY_PAYLOAD: &[u8] = b"OK\x1B[31m-\xE2\x80\xAEK51\x07";
/// Expected sanitized output from [`K51_DIRTY_PAYLOAD`].
pub const K51_CLEAN_PAYLOAD: &[u8] = b"OK-K51";
/// Oversized burst length exceeding [`K51_PORT_BYTE_QUOTA`] after [`K51_CLEAN_PAYLOAD`].
pub const K51_FLOOD_LEN: usize = 48;
/// `HVC` immediate emitted by the K51 guest after completing all `virtio-console` probes.
pub const K51_HVC_DONE: u16 = 0x0047;
/// Exact K51 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K51_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K51 con=3 ctrl=ok san_drop=3 port_rej=ok flood_cap=ok\n";

/// OASIS `VirtIO 1.2` Section 5.3.6 `virtio_console_control` (`8` bytes little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioConsoleCtrl {
    pub id: u32,
    pub event: u16,
    pub value: u16,
}

impl VirtioConsoleCtrl {
    /// Encodes the control message into its 8-byte little-endian wire layout.
    pub const fn encode(&self) -> [u8; K51_CTRL_HDR_LEN] {
        let id = self.id.to_le_bytes();
        let event = self.event.to_le_bytes();
        let value = self.value.to_le_bytes();
        [
            id[0], id[1], id[2], id[3], event[0], event[1], value[0], value[1],
        ]
    }

    /// Decodes an 8-byte little-endian buffer into a `VirtioConsoleCtrl`.
    pub const fn decode(b: &[u8; K51_CTRL_HDR_LEN]) -> Self {
        Self {
            id: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            event: u16::from_le_bytes([b[4], b[5]]),
            value: u16::from_le_bytes([b[6], b[7]]),
        }
    }
}

/// Strips ANSI CSI/OSC, UTF-8 BiDi overrides, and C0/DEL control bytes; returns `(written, dropped)`.
pub fn k51_sanitize_console_bytes(input: &[u8], out: &mut [u8; 64]) -> (usize, u32) {
    let mut i = 0usize;
    let mut w = 0usize;
    let mut dropped = 0u32;
    while i < input.len() {
        let b = input[i];
        if b == 0x1B {
            dropped = dropped.saturating_add(1);
            if i + 1 < input.len() && input[i + 1] == b'[' {
                i += 2;
                while i < input.len() && !(0x40..=0x7E).contains(&input[i]) {
                    i += 1;
                }
                if i < input.len() {
                    i += 1;
                }
            } else if i + 1 < input.len() && input[i + 1] == b']' {
                i += 2;
                while i < input.len() {
                    if input[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if input[i] == 0x1B && i + 1 < input.len() && input[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            } else {
                i += 1;
            }
            continue;
        }
        if b == 0xE2 && i + 2 < input.len() {
            let b1 = input[i + 1];
            let b2 = input[i + 2];
            if (b1 == 0x80 && (0xAA..=0xAE).contains(&b2))
                || (b1 == 0x81 && (0xA6..=0xA9).contains(&b2))
            {
                dropped = dropped.saturating_add(1);
                i += 3;
                continue;
            }
        }
        if (b < 0x20 && b != b'\n' && b != b'\t') || b == 0x7F {
            dropped = dropped.saturating_add(1);
            i += 1;
            continue;
        }
        if w < out.len() {
            out[w] = b;
            w += 1;
        }
        i += 1;
    }
    (w, dropped)
}

/// Pure `#![no_std]` multiport `VirtIO 1.2` `virtio-console` (`DeviceID = 3`) state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K51VirtioConsoleDev {
    dma_ipa_base: u64,
    dma_size: u64,
    queue_sel: usize,
    queues: [K48QueueState; 4],
    status: u32,
    interrupt_status: u32,
    device_ready: bool,
    port0_open: bool,
    port0_bytes_used: u32,
    ctrl_ok_count: u32,
    san_drop_count: u32,
    bad_port_rej_count: u32,
    flood_cap_count: u32,
}

impl K51VirtioConsoleDev {
    /// Constructs a reset `virtio-console` device bounded to `[dma_ipa_base, dma_ipa_base + dma_size)`.
    pub const fn new(dma_ipa_base: u64, dma_size: u64) -> Self {
        Self {
            dma_ipa_base,
            dma_size,
            queue_sel: 0,
            queues: [K48QueueState::EMPTY; 4],
            status: 0,
            interrupt_status: 0,
            device_ready: false,
            port0_open: false,
            port0_bytes_used: 0,
            ctrl_ok_count: 0,
            san_drop_count: 0,
            bad_port_rej_count: 0,
            flood_cap_count: 0,
        }
    }

    /// Reads a 32-bit `VirtIO-MMIO v2` register or console config word (`cols`/`rows`, `max_nr_ports`).
    pub const fn mmio_read32(&self, offset: u64) -> Option<u32> {
        match offset {
            0x000 => Some(K15_VIRTIO_MAGIC),
            0x004 => Some(K15_VIRTIO_VERSION),
            0x008 => Some(K51_VIRTIO_DEV_CONSOLE),
            0x00C => Some(0x554D_4551),
            0x034 => Some(K51_VIRTQ_SIZE as u32),
            0x044 => Some(self.queues[self.queue_sel].queue_ready),
            0x060 => Some(self.interrupt_status),
            0x070 => Some(self.status),
            0x100 => Some(0x0018_0050),
            0x104 => Some(K51_MAX_PORTS),
            0x108 => Some(0),
            _ => None,
        }
    }

    /// Writes a 32-bit `VirtIO-MMIO v2` register; returns `Some(Some(tx_q))` on ready TX notify.
    pub fn mmio_write32(&mut self, offset: u64, val: u32) -> Option<Option<usize>> {
        match offset {
            0x028 | 0x108 => Some(None),
            0x030 => {
                if val > 3 {
                    return None;
                }
                self.queue_sel = val as usize;
                Some(None)
            }
            0x038 => {
                if val == 0 || val > u32::from(K51_VIRTQ_SIZE) {
                    return None;
                }
                self.queues[self.queue_sel].queue_num = val;
                Some(None)
            }
            0x044 => {
                self.queues[self.queue_sel].queue_ready = val & 1;
                Some(None)
            }
            0x050 => {
                if val == 1
                    && self.status == K15_VIRTIO_STATUS_READY
                    && self.queues[0].queue_ready == 1
                    && self.queues[1].queue_ready == 1
                {
                    Some(Some(1))
                } else if val == 3
                    && self.status == K15_VIRTIO_STATUS_READY
                    && self.queues[2].queue_ready == 1
                    && self.queues[3].queue_ready == 1
                {
                    Some(Some(3))
                } else {
                    Some(None)
                }
            }
            0x064 => {
                self.interrupt_status &= !val;
                Some(None)
            }
            0x070 => {
                if val == 0 {
                    *self = Self::new(self.dma_ipa_base, self.dma_size);
                } else {
                    self.status = val;
                }
                Some(None)
            }
            0x080 => {
                let q = &mut self.queues[self.queue_sel];
                q.desc_ipa = (q.desc_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(None)
            }
            0x084 => {
                let q = &mut self.queues[self.queue_sel];
                q.desc_ipa = (q.desc_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(None)
            }
            0x090 => {
                let q = &mut self.queues[self.queue_sel];
                q.avail_ipa = (q.avail_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(None)
            }
            0x094 => {
                let q = &mut self.queues[self.queue_sel];
                q.avail_ipa = (q.avail_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(None)
            }
            0x0A0 => {
                let q = &mut self.queues[self.queue_sel];
                q.used_ipa = (q.used_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(None)
            }
            0x0A4 => {
                let q = &mut self.queues[self.queue_sel];
                q.used_ipa = (q.used_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(None)
            }
            _ => None,
        }
    }

    /// Processes a multiport control message on `ctrl_tx` (`Q3`).
    pub fn process_ctrl(&mut self, req: VirtioConsoleCtrl) -> VirtioConsoleCtrl {
        if req.event == VIRTIO_CON_DEVICE_READY && req.value == 1 {
            self.device_ready = true;
            self.ctrl_ok_count = self.ctrl_ok_count.saturating_add(1);
            return VirtioConsoleCtrl {
                id: 0,
                event: VIRTIO_CON_PORT_ADD,
                value: 1,
            };
        }
        if req.event == VIRTIO_CON_PORT_OPEN
            && self.device_ready
            && req.id < K51_MAX_PORTS
            && req.value == 1
        {
            if req.id == 0 {
                self.port0_open = true;
            }
            self.ctrl_ok_count = self.ctrl_ok_count.saturating_add(1);
            return VirtioConsoleCtrl {
                id: req.id,
                event: VIRTIO_CON_PORT_OPEN,
                value: 1,
            };
        }
        self.bad_port_rej_count = self.bad_port_rej_count.saturating_add(1);
        VirtioConsoleCtrl {
            id: req.id,
            event: VIRTIO_CON_PORT_REMOVE,
            value: 0,
        }
    }

    /// Sanitizes and enforces the per-port byte quota on port 0 TX data.
    pub fn process_port0_tx(&mut self, input: &[u8], out: &mut [u8; 64]) -> usize {
        if !self.port0_open {
            self.bad_port_rej_count = self.bad_port_rej_count.saturating_add(1);
            return 0;
        }
        if self.port0_bytes_used.saturating_add(input.len() as u32) > K51_PORT_BYTE_QUOTA {
            self.flood_cap_count = self.flood_cap_count.saturating_add(1);
            return 0;
        }
        let (written, dropped) = k51_sanitize_console_bytes(input, out);
        self.port0_bytes_used = self.port0_bytes_used.saturating_add(written as u32);
        self.san_drop_count = self.san_drop_count.saturating_add(dropped);
        written
    }

    /// Translates a guest DMA `IPA` range inside the configured aperture to a host `PA`.
    pub const fn dma_ipa_to_pa(&self, ipa: u64, len: u32, dma_pa: u64) -> Option<u64> {
        if !k16_dma_range_allowed(ipa, len, self.dma_ipa_base, self.dma_size) {
            return None;
        }
        Some(dma_pa + (ipa - self.dma_ipa_base))
    }

    /// Returns register state for queue `idx` (`0..4`).
    pub const fn queue(&self, idx: usize) -> Option<K48QueueState> {
        if idx < 4 {
            Some(self.queues[idx])
        } else {
            None
        }
    }

    /// Advances `last_avail_idx` for queue `idx` by 1 modulo `u16`.
    pub fn advance_avail(&mut self, idx: usize) {
        if idx < 4 {
            self.queues[idx].last_avail_idx = self.queues[idx].last_avail_idx.wrapping_add(1);
        }
    }

    /// Latches the `Used Buffer Notification` interrupt bit.
    pub fn raise_irq(&mut self) {
        self.interrupt_status |= 1;
    }

    /// Returns the number of successful control handshakes.
    pub const fn ctrl_ok_count(&self) -> u32 {
        self.ctrl_ok_count
    }

    /// Returns total stripped ANSI/BiDi/control sequences.
    pub const fn san_drop_count(&self) -> u32 {
        self.san_drop_count
    }

    /// Returns the number of rejected invalid-port requests.
    pub const fn bad_port_rej_count(&self) -> u32 {
        self.bad_port_rej_count
    }

    /// Returns the number of flood-cap rejections.
    pub const fn flood_cap_count(&self) -> u32 {
        self.flood_cap_count
    }
}

/// Measured facts printed on the K51 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K51BootSummary {
    pub dev_id: u32,
    pub ctrl_ok: bool,
    pub san_drop: u32,
    pub port_rej_ok: bool,
    pub flood_cap_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k51_line(summary: K51BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K51 con=");
    push_decimal(buf, &mut pos, summary.dev_id as usize);
    push_bytes(buf, &mut pos, b" ctrl=");
    push_bytes(buf, &mut pos, if summary.ctrl_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" san_drop=");
    push_decimal(buf, &mut pos, summary.san_drop as usize);
    push_bytes(buf, &mut pos, b" port_rej=");
    push_bytes(
        buf,
        &mut pos,
        if summary.port_rej_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" flood_cap=");
    push_bytes(
        buf,
        &mut pos,
        if summary.flood_cap_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K51 verification line.
pub fn contains_k51_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K51_EXPECTED_LINE.len())
        .any(|window| window == K51_EXPECTED_LINE)
}

/// Unmapped Stage-2 IPA exposing the trapped K50 `VirtIO 1.2` `virtio-fs` device.
pub const K50_VIRTIO_FS_IPA: u64 = 0x0000_0000_8C00_0000;
/// Register window size of the K50 `VirtIO-MMIO v2` `virtio-fs` device (`0x100..=0x127`).
pub const K50_VIRTIO_FS_SIZE: u64 = 0x128;
/// `VirtIO` filesystem device ID (`virtio-fs`, `DeviceID` offset `0x08`).
pub const K50_VIRTIO_DEV_FS: u32 = 26;
/// Virtual SPI interrupt ID injected through `GICH_LR0` on K50 `requestq` notify.
pub const K50_VIRTIO_FS_IRQ_ID: u32 = 61;
/// Descriptor ring depth for K50 `virtio-fs` queues (`2`-descriptor chained `FUSE` pairs).
pub const K50_VIRTQ_SIZE: u16 = 8;
/// Guest `IPA` of the private `4 KiB` Stage-2 `L3[0]` stack page in K50.
pub const K50_STACK_IPA: u64 = 0x4020_0000;
/// Guest `IPA` of the `4 KiB` Stage-2 `L3[1]` split-virtqueue DMA page in K50.
pub const K50_DMA_IPA: u64 = 0x4020_1000;
/// `virtio-fs` mount tag exposed at config space offsets `0x100..=0x123`.
pub const K50_FS_TAG: &[u8; 9] = b"mandrh-ws";
/// Safe read-only file name served by the K50 `FUSE` stub.
pub const K50_RO_FILE_NAME: &[u8] = b"manifest.txt";
/// Path-traversal probe rejected with `EACCES` by K50.
pub const K50_TRAV_FILE_NAME: &[u8] = b"../etc/passwd";
/// Read-only payload returned for `manifest.txt` (`16` bytes).
pub const K50_RO_FILE_DATA: &[u8; 16] = b"MANDRH-FS-K50-RO";
/// Root directory `FUSE` node identifier.
pub const K50_ROOT_NODEID: u64 = 1;
/// Read-only `manifest.txt` `FUSE` node identifier.
pub const K50_RO_NODEID: u64 = 2;
/// Byte length of `fuse_in_header`.
pub const K50_FUSE_IN_HDR_LEN: usize = 40;
/// Byte length of `fuse_out_header`.
pub const K50_FUSE_OUT_HDR_LEN: usize = 16;
/// `FUSE` `LOOKUP` opcode (`1`).
pub const FUSE_OP_LOOKUP: u32 = 1;
/// `FUSE` `READ` opcode (`15`).
pub const FUSE_OP_READ: u32 = 15;
/// `FUSE` `WRITE` opcode (`16`).
pub const FUSE_OP_WRITE: u32 = 16;
/// `FUSE` `INIT` opcode (`26`).
pub const FUSE_OP_INIT: u32 = 26;
/// POSIX `-ENOENT`.
pub const FUSE_ERR_ENOENT: i32 = -2;
/// POSIX `-EACCES`.
pub const FUSE_ERR_EACCES: i32 = -13;
/// POSIX `-EINVAL`.
pub const FUSE_ERR_EINVAL: i32 = -22;
/// POSIX `-EROFS`.
pub const FUSE_ERR_EROFS: i32 = -30;
/// `HVC` immediate emitted by the K50 guest after completing all `virtio-fs` probes.
pub const K50_HVC_DONE: u16 = 0x0046;
/// Exact K50 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K50_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K50 fs=26 trav_rej=ok read=16 ro_deny=ok replay_rej=ok\n";

/// Frame addresses defining the K50 `virtio-fs` Stage-2 page table layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K50Stage2Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub stack_pa: u64,
    pub dma_pa: u64,
}

/// Populates a Stage-2 map with Device MMIO (`GICV`), `RO+X` code, and `RW+XN` `L3[0..=1]` pages.
pub fn build_stage2_k50_fs(
    spec: K50Stage2Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let win_start = RAM_L2_BASE as u64;
    let win_end = (RAM_L2_BASE + RAM_L2_SIZE) as u64;
    let addrs = [spec.l2_pa, spec.l3_pa, spec.stack_pa, spec.dma_pa];
    if addrs
        .iter()
        .any(|&a| a == 0 || !a.is_multiple_of(PAGE_SIZE as u64))
    {
        return false;
    }
    if spec.l2_pa == spec.l3_pa || spec.stack_pa == spec.dma_pa {
        return false;
    }
    if [spec.stack_pa, spec.dma_pa]
        .iter()
        .any(|&pa| pa < win_start || pa >= win_end)
    {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[0] = s2_l1_block(0, true, false);
    l1.0[1] = table_desc(spec.l2_pa);
    l2.0[0] = s2_l2_block_ro(RAM_L2_BASE as u64, true);
    l2.0[1] = table_desc(spec.l3_pa);
    l3.0[0] = s2_l3_page(spec.stack_pa, true, false);
    l3.0[1] = s2_l3_page(spec.dma_pa, true, false);
    true
}

/// `FUSE` 7.31 `fuse_in_header` (`40` bytes little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseInHdr {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub padding: u32,
}

impl FuseInHdr {
    /// Encodes the header into its 40-byte little-endian wire layout.
    pub const fn encode(&self) -> [u8; K50_FUSE_IN_HDR_LEN] {
        let mut out = [0u8; K50_FUSE_IN_HDR_LEN];
        let len = self.len.to_le_bytes();
        let opcode = self.opcode.to_le_bytes();
        let unique = self.unique.to_le_bytes();
        let nodeid = self.nodeid.to_le_bytes();
        let uid = self.uid.to_le_bytes();
        let gid = self.gid.to_le_bytes();
        let pid = self.pid.to_le_bytes();
        let padding = self.padding.to_le_bytes();
        let mut i = 0;
        while i < 4 {
            out[i] = len[i];
            out[4 + i] = opcode[i];
            out[24 + i] = uid[i];
            out[28 + i] = gid[i];
            out[32 + i] = pid[i];
            out[36 + i] = padding[i];
            i += 1;
        }
        let mut j = 0;
        while j < 8 {
            out[8 + j] = unique[j];
            out[16 + j] = nodeid[j];
            j += 1;
        }
        out
    }

    /// Decodes a 40-byte little-endian buffer into a `FuseInHdr`.
    pub const fn decode(b: &[u8; K50_FUSE_IN_HDR_LEN]) -> Self {
        Self {
            len: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            opcode: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            unique: u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            nodeid: u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            uid: u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
            gid: u32::from_le_bytes([b[28], b[29], b[30], b[31]]),
            pid: u32::from_le_bytes([b[32], b[33], b[34], b[35]]),
            padding: u32::from_le_bytes([b[36], b[37], b[38], b[39]]),
        }
    }
}

/// `FUSE` 7.31 `fuse_out_header` (`16` bytes little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseOutHdr {
    pub len: u32,
    pub error: i32,
    pub unique: u64,
}

impl FuseOutHdr {
    /// Encodes the header into its 16-byte little-endian wire layout.
    pub const fn encode(&self) -> [u8; K50_FUSE_OUT_HDR_LEN] {
        let mut out = [0u8; K50_FUSE_OUT_HDR_LEN];
        let len = self.len.to_le_bytes();
        let error = self.error.to_le_bytes();
        let unique = self.unique.to_le_bytes();
        let mut i = 0;
        while i < 4 {
            out[i] = len[i];
            out[4 + i] = error[i];
            i += 1;
        }
        let mut j = 0;
        while j < 8 {
            out[8 + j] = unique[j];
            j += 1;
        }
        out
    }

    /// Decodes a 16-byte little-endian buffer into a `FuseOutHdr`.
    pub const fn decode(b: &[u8; K50_FUSE_OUT_HDR_LEN]) -> Self {
        Self {
            len: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            error: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            unique: u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        }
    }
}

/// Returns `true` when `name` is a single safe filename component without traversal or BiDi chars.
pub fn k50_lookup_name_safe(name: &[u8]) -> bool {
    if name.is_empty() || name == b"." || name == b".." {
        return false;
    }
    let mut i = 0usize;
    while i < name.len() {
        let b = name[i];
        if b == 0 || b == b'/' || b == b'\\' || b < 0x20 || b == 0x7F {
            return false;
        }
        if b == 0xE2 && i + 2 < name.len() {
            let b1 = name[i + 1];
            let b2 = name[i + 2];
            if (b1 == 0x80 && (0xAA..=0xAE).contains(&b2))
                || (b1 == 0x81 && (0xA6..=0xA9).contains(&b2))
            {
                return false;
            }
        }
        i += 1;
    }
    !name.windows(2).any(|w| w == b"..")
}

/// Pure `#![no_std]` `VirtIO 1.2` `virtio-fs` (`DeviceID = 26`) read-only `FUSE` device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K50VirtioFsDev {
    dma_ipa_base: u64,
    dma_size: u64,
    queue_sel: usize,
    queues: [K48QueueState; 2],
    status: u32,
    interrupt_status: u32,
    initialized: bool,
    last_unique: u64,
    trav_rej_count: u32,
    read_bytes: u32,
    ro_deny_count: u32,
    replay_rej_count: u32,
}

impl K50VirtioFsDev {
    /// Constructs a reset read-only `virtio-fs` device bounded to `[dma_ipa_base, dma_ipa_base + dma_size)`.
    pub const fn new(dma_ipa_base: u64, dma_size: u64) -> Self {
        Self {
            dma_ipa_base,
            dma_size,
            queue_sel: 0,
            queues: [K48QueueState::EMPTY; 2],
            status: 0,
            interrupt_status: 0,
            initialized: false,
            last_unique: 0,
            trav_rej_count: 0,
            read_bytes: 0,
            ro_deny_count: 0,
            replay_rej_count: 0,
        }
    }

    /// Reads a 32-bit `VirtIO-MMIO v2` register or `virtio-fs` config word (`tag`, `num_request_queues`).
    pub fn mmio_read32(&self, offset: u64) -> Option<u32> {
        match offset {
            0x000 => Some(K15_VIRTIO_MAGIC),
            0x004 => Some(K15_VIRTIO_VERSION),
            0x008 => Some(K50_VIRTIO_DEV_FS),
            0x00C => Some(0x554D_4551),
            0x034 => Some(u32::from(K50_VIRTQ_SIZE)),
            0x044 => Some(self.queues[self.queue_sel].queue_ready),
            0x060 => Some(self.interrupt_status),
            0x070 => Some(self.status),
            0x100..=0x120 if (offset & 3) == 0 => {
                let base = (offset - 0x100) as usize;
                let mut word = [0u8; 4];
                for (i, slot) in word.iter_mut().enumerate() {
                    if let Some(&b) = K50_FS_TAG.get(base + i) {
                        *slot = b;
                    }
                }
                Some(u32::from_le_bytes(word))
            }
            0x124 => Some(1),
            _ => None,
        }
    }

    /// Writes a 32-bit `VirtIO-MMIO v2` register; returns `Some(true)` on ready `requestq` notify.
    pub fn mmio_write32(&mut self, offset: u64, val: u32) -> Option<bool> {
        match offset {
            0x028 => Some(false),
            0x030 => {
                if val > 1 {
                    return None;
                }
                self.queue_sel = val as usize;
                Some(false)
            }
            0x038 => {
                if val == 0 || val > u32::from(K50_VIRTQ_SIZE) {
                    return None;
                }
                self.queues[self.queue_sel].queue_num = val;
                Some(false)
            }
            0x044 => {
                self.queues[self.queue_sel].queue_ready = val & 1;
                Some(false)
            }
            0x050 => {
                if val == 1
                    && self.status == K15_VIRTIO_STATUS_READY
                    && self.queues[1].queue_ready == 1
                {
                    Some(true)
                } else {
                    Some(false)
                }
            }
            0x064 => {
                self.interrupt_status &= !val;
                Some(false)
            }
            0x070 => {
                if val == 0 {
                    *self = Self::new(self.dma_ipa_base, self.dma_size);
                } else {
                    self.status = val;
                }
                Some(false)
            }
            0x080 => {
                let q = &mut self.queues[self.queue_sel];
                q.desc_ipa = (q.desc_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x084 => {
                let q = &mut self.queues[self.queue_sel];
                q.desc_ipa = (q.desc_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            0x090 => {
                let q = &mut self.queues[self.queue_sel];
                q.avail_ipa = (q.avail_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x094 => {
                let q = &mut self.queues[self.queue_sel];
                q.avail_ipa = (q.avail_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            0x0A0 => {
                let q = &mut self.queues[self.queue_sel];
                q.used_ipa = (q.used_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x0A4 => {
                let q = &mut self.queues[self.queue_sel];
                q.used_ipa = (q.used_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            _ => None,
        }
    }

    /// Processes one `FUSE` 7.31 request and writes reply payload bytes into `out_payload`.
    pub fn process_fuse_request(
        &mut self,
        hdr: FuseInHdr,
        in_payload: &[u8],
        out_payload: &mut [u8; 32],
    ) -> (FuseOutHdr, usize) {
        let err_hdr = |code: i32| {
            (
                FuseOutHdr {
                    len: K50_FUSE_OUT_HDR_LEN as u32,
                    error: code,
                    unique: hdr.unique,
                },
                0,
            )
        };
        if hdr.len as usize != K50_FUSE_IN_HDR_LEN.saturating_add(in_payload.len())
            || hdr.padding != 0
        {
            return err_hdr(FUSE_ERR_EINVAL);
        }
        if hdr.unique == 0 || hdr.unique <= self.last_unique {
            self.replay_rej_count = self.replay_rej_count.saturating_add(1);
            return err_hdr(FUSE_ERR_EINVAL);
        }
        self.last_unique = hdr.unique;

        if hdr.opcode == FUSE_OP_INIT {
            if in_payload.len() < 8 {
                return err_hdr(FUSE_ERR_EINVAL);
            }
            self.initialized = true;
            out_payload[..4].copy_from_slice(&7u32.to_le_bytes());
            out_payload[4..8].copy_from_slice(&31u32.to_le_bytes());
            return (
                FuseOutHdr {
                    len: (K50_FUSE_OUT_HDR_LEN + 8) as u32,
                    error: 0,
                    unique: hdr.unique,
                },
                8,
            );
        }
        if !self.initialized {
            return err_hdr(FUSE_ERR_EINVAL);
        }

        match hdr.opcode {
            FUSE_OP_LOOKUP => {
                let name = in_payload.strip_suffix(&[0]).unwrap_or(in_payload);
                if !k50_lookup_name_safe(name) {
                    self.trav_rej_count = self.trav_rej_count.saturating_add(1);
                    return err_hdr(FUSE_ERR_EACCES);
                }
                if hdr.nodeid == K50_ROOT_NODEID && name == K50_RO_FILE_NAME {
                    out_payload[..8].copy_from_slice(&K50_RO_NODEID.to_le_bytes());
                    (
                        FuseOutHdr {
                            len: (K50_FUSE_OUT_HDR_LEN + 8) as u32,
                            error: 0,
                            unique: hdr.unique,
                        },
                        8,
                    )
                } else {
                    err_hdr(FUSE_ERR_ENOENT)
                }
            }
            FUSE_OP_READ => {
                if in_payload.len() < 20 {
                    return err_hdr(FUSE_ERR_EINVAL);
                }
                let offset = u64::from_le_bytes([
                    in_payload[8],
                    in_payload[9],
                    in_payload[10],
                    in_payload[11],
                    in_payload[12],
                    in_payload[13],
                    in_payload[14],
                    in_payload[15],
                ]);
                let size = u32::from_le_bytes([
                    in_payload[16],
                    in_payload[17],
                    in_payload[18],
                    in_payload[19],
                ]);
                if hdr.nodeid == K50_RO_NODEID && offset == 0 && size == 16 {
                    out_payload[..16].copy_from_slice(K50_RO_FILE_DATA);
                    self.read_bytes = self.read_bytes.saturating_add(16);
                    (
                        FuseOutHdr {
                            len: (K50_FUSE_OUT_HDR_LEN + 16) as u32,
                            error: 0,
                            unique: hdr.unique,
                        },
                        16,
                    )
                } else {
                    err_hdr(FUSE_ERR_EINVAL)
                }
            }
            FUSE_OP_WRITE => {
                self.ro_deny_count = self.ro_deny_count.saturating_add(1);
                err_hdr(FUSE_ERR_EROFS)
            }
            _ => err_hdr(FUSE_ERR_EINVAL),
        }
    }

    /// Translates a guest DMA `IPA` range inside the configured aperture to a host `PA`.
    pub const fn dma_ipa_to_pa(&self, ipa: u64, len: u32, dma_pa: u64) -> Option<u64> {
        if !k16_dma_range_allowed(ipa, len, self.dma_ipa_base, self.dma_size) {
            return None;
        }
        Some(dma_pa + (ipa - self.dma_ipa_base))
    }

    /// Returns register state for `requestq` (`Queue 1`).
    pub const fn req_queue(&self) -> K48QueueState {
        self.queues[1]
    }

    /// Advances `requestq` `last_avail_idx` by 1 modulo `u16`.
    pub fn advance_req_avail(&mut self) {
        self.queues[1].last_avail_idx = self.queues[1].last_avail_idx.wrapping_add(1);
    }

    /// Latches the `Used Buffer Notification` interrupt bit.
    pub fn raise_irq(&mut self) {
        self.interrupt_status |= 1;
    }

    /// Returns the number of rejected path-traversal lookup attempts.
    pub const fn trav_rej_count(&self) -> u32 {
        self.trav_rej_count
    }

    /// Returns total bytes served from the read-only mount.
    pub const fn read_bytes(&self) -> u32 {
        self.read_bytes
    }

    /// Returns the number of write denials on the read-only mount.
    pub const fn ro_deny_count(&self) -> u32 {
        self.ro_deny_count
    }

    /// Returns the number of replayed `unique` ID rejections.
    pub const fn replay_rej_count(&self) -> u32 {
        self.replay_rej_count
    }
}

/// Measured facts printed on the K50 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K50BootSummary {
    pub dev_id: u32,
    pub trav_rej_ok: bool,
    pub read_bytes: u32,
    pub ro_deny_ok: bool,
    pub replay_rej_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k50_line(summary: K50BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K50 fs=");
    push_decimal(buf, &mut pos, summary.dev_id as usize);
    push_bytes(buf, &mut pos, b" trav_rej=");
    push_bytes(
        buf,
        &mut pos,
        if summary.trav_rej_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" read=");
    push_decimal(buf, &mut pos, summary.read_bytes as usize);
    push_bytes(buf, &mut pos, b" ro_deny=");
    push_bytes(
        buf,
        &mut pos,
        if summary.ro_deny_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" replay_rej=");
    push_bytes(
        buf,
        &mut pos,
        if summary.replay_rej_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K50 verification line.
pub fn contains_k50_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K50_EXPECTED_LINE.len())
        .any(|window| window == K50_EXPECTED_LINE)
}

/// Unmapped Stage-2 IPA exposing the trapped K49 `VirtIO 1.2` `virtio-balloon` device.
pub const K49_VIRTIO_BALLOON_IPA: u64 = 0x0000_0000_8B00_0000;
/// Register window size of the K49 `VirtIO-MMIO v2` `virtio-balloon` device (`0x100..=0x107`).
pub const K49_VIRTIO_BALLOON_SIZE: u64 = 0x108;
/// `VirtIO` traditional memory balloon device ID (`virtio-balloon`, `DeviceID` offset `0x08`).
pub const K49_VIRTIO_DEV_BALLOON: u32 = 5;
/// Virtual SPI interrupt ID injected through `GICH_LR0` on K49 `QueueNotify`.
pub const K49_VIRTIO_BALLOON_IRQ_ID: u32 = 60;
/// Descriptor ring depth for K49 `virtio-balloon` `inflateq` (`0`) and `deflateq` (`1`).
pub const K49_VIRTQ_SIZE: u16 = 4;
/// Guest `IPA` of the `4 KiB` Stage-2 `L3[0]` target page reclaimed and returned in K49.
pub const K49_BALLOON_TARGET_IPA: u64 = 0x4020_0000;
/// Guest `IPA` of the private `4 KiB` Stage-2 `L3[1]` stack page in K49.
pub const K49_STACK_IPA: u64 = 0x4020_1000;
/// Guest `IPA` of the `4 KiB` Stage-2 `L3[2]` split-virtqueue DMA page in K49.
pub const K49_DMA_IPA: u64 = 0x4020_2000;
/// `4 KiB` PFN of [`K49_BALLOON_TARGET_IPA`] (`0x0004_0200`).
pub const K49_TARGET_PFN: u32 = (K49_BALLOON_TARGET_IPA >> 12) as u32;
/// Rogue hypervisor `.text` PFN rejected by `virtio-balloon` (`0x4008_0000 >> 12`).
pub const K49_ROGUE_PFN: u32 = 0x0004_0080;
/// Secret canary written to [`K49_BALLOON_TARGET_IPA`] before balloon inflation.
pub const K49_SECRET_CANARY: u64 = 0x4B34_3953_4543_5254;
/// Post-deflate magic written after confirming the remapped page was zero-scrubbed.
pub const K49_POST_DEFLATE_MAGIC: u64 = 0x4B34_3944_4546_4C31;
/// Sentinel placed in guest `x0` when reading the reclaimed page traps to `EL2`.
pub const K49_FAULT_SENTINEL: u64 = 0xDEAD_49FA_0170_4B34;
/// `HVC` immediate emitted by the K49 guest after completing all `virtio-balloon` probes.
pub const K49_HVC_DONE: u16 = 0x0045;
/// Exact K49 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K49_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K49 balloon=5 inflate_flt=ok rogue_pfn=rej deflate_zero=ok\n";

/// Frame addresses defining the K49 `virtio-balloon` Stage-2 page table layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K49Stage2Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub target_pa: u64,
    pub stack_pa: u64,
    pub dma_pa: u64,
}

/// Populates a Stage-2 map with Device MMIO (`GICV`), `RO+X` code, and `RW+XN` `L3[0..=2]` pages.
pub fn build_stage2_k49_balloon(
    spec: K49Stage2Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let win_start = RAM_L2_BASE as u64;
    let win_end = (RAM_L2_BASE + RAM_L2_SIZE) as u64;
    let addrs = [
        spec.l2_pa,
        spec.l3_pa,
        spec.target_pa,
        spec.stack_pa,
        spec.dma_pa,
    ];
    if addrs
        .iter()
        .any(|&a| a == 0 || !a.is_multiple_of(PAGE_SIZE as u64))
    {
        return false;
    }
    if spec.l2_pa == spec.l3_pa
        || spec.target_pa == spec.stack_pa
        || spec.target_pa == spec.dma_pa
        || spec.stack_pa == spec.dma_pa
    {
        return false;
    }
    if [spec.target_pa, spec.stack_pa, spec.dma_pa]
        .iter()
        .any(|&pa| pa < win_start || pa >= win_end)
    {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[0] = s2_l1_block(0, true, false);
    l1.0[1] = table_desc(spec.l2_pa);
    l2.0[0] = s2_l2_block_ro(RAM_L2_BASE as u64, true);
    l2.0[1] = table_desc(spec.l3_pa);
    l3.0[0] = s2_l3_page(spec.target_pa, true, false);
    l3.0[1] = s2_l3_page(spec.stack_pa, true, false);
    l3.0[2] = s2_l3_page(spec.dma_pa, true, false);
    true
}

/// Hypervisor action returned by [`K49VirtioBalloonDev::process_pfn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum K49BalloonAction {
    InflateReclaim,
    DeflateRemap,
    RejectRogue,
}

/// Pure `#![no_std]` `VirtIO 1.2` `virtio-balloon` (`DeviceID = 5`) state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K49VirtioBalloonDev {
    dma_ipa_base: u64,
    dma_size: u64,
    target_pfn: u32,
    queue_sel: usize,
    queues: [K48QueueState; 2],
    status: u32,
    interrupt_status: u32,
    num_pages: u32,
    actual: u32,
    inflated: bool,
    inflate_count: u32,
    rogue_pfn_count: u32,
    deflate_count: u32,
}

impl K49VirtioBalloonDev {
    /// Constructs a reset `virtio-balloon` device bounded to `[dma_ipa_base, dma_ipa_base + dma_size)`.
    pub const fn new(dma_ipa_base: u64, dma_size: u64, target_pfn: u32) -> Self {
        Self {
            dma_ipa_base,
            dma_size,
            target_pfn,
            queue_sel: 0,
            queues: [K48QueueState::EMPTY; 2],
            status: 0,
            interrupt_status: 0,
            num_pages: 1,
            actual: 0,
            inflated: false,
            inflate_count: 0,
            rogue_pfn_count: 0,
            deflate_count: 0,
        }
    }

    /// Reads a 32-bit `VirtIO-MMIO v2` register or balloon config word (`num_pages`/`actual`).
    pub const fn mmio_read32(&self, offset: u64) -> Option<u32> {
        match offset {
            0x000 => Some(K15_VIRTIO_MAGIC),
            0x004 => Some(K15_VIRTIO_VERSION),
            0x008 => Some(K49_VIRTIO_DEV_BALLOON),
            0x00C => Some(0x554D_4551),
            0x034 => Some(K49_VIRTQ_SIZE as u32),
            0x044 => Some(self.queues[self.queue_sel].queue_ready),
            0x060 => Some(self.interrupt_status),
            0x070 => Some(self.status),
            0x100 => Some(self.num_pages),
            0x104 => Some(self.actual),
            _ => None,
        }
    }

    /// Writes a 32-bit `VirtIO-MMIO v2` register; returns `Some(Some(q_idx))` on ready `QueueNotify`.
    pub fn mmio_write32(&mut self, offset: u64, val: u32) -> Option<Option<usize>> {
        match offset {
            0x028 => Some(None),
            0x030 => {
                if val > 1 {
                    return None;
                }
                self.queue_sel = val as usize;
                Some(None)
            }
            0x038 => {
                if val == 0 || val > u32::from(K49_VIRTQ_SIZE) {
                    return None;
                }
                self.queues[self.queue_sel].queue_num = val;
                Some(None)
            }
            0x044 => {
                self.queues[self.queue_sel].queue_ready = val & 1;
                Some(None)
            }
            0x050 => {
                if val <= 1
                    && self.status == K15_VIRTIO_STATUS_READY
                    && self.queues[val as usize].queue_ready == 1
                {
                    Some(Some(val as usize))
                } else {
                    Some(None)
                }
            }
            0x064 => {
                self.interrupt_status &= !val;
                Some(None)
            }
            0x070 => {
                if val == 0 {
                    *self = Self::new(self.dma_ipa_base, self.dma_size, self.target_pfn);
                } else {
                    self.status = val;
                }
                Some(None)
            }
            0x080 => {
                let q = &mut self.queues[self.queue_sel];
                q.desc_ipa = (q.desc_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(None)
            }
            0x084 => {
                let q = &mut self.queues[self.queue_sel];
                q.desc_ipa = (q.desc_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(None)
            }
            0x090 => {
                let q = &mut self.queues[self.queue_sel];
                q.avail_ipa = (q.avail_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(None)
            }
            0x094 => {
                let q = &mut self.queues[self.queue_sel];
                q.avail_ipa = (q.avail_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(None)
            }
            0x0A0 => {
                let q = &mut self.queues[self.queue_sel];
                q.used_ipa = (q.used_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(None)
            }
            0x0A4 => {
                let q = &mut self.queues[self.queue_sel];
                q.used_ipa = (q.used_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(None)
            }
            0x104 => Some(None),
            _ => None,
        }
    }

    /// Validates one guest-submitted PFN on `inflateq` (`0`) or `deflateq` (`1`).
    pub fn process_pfn(&mut self, queue_idx: usize, pfn: u32) -> K49BalloonAction {
        match queue_idx {
            0 if pfn == self.target_pfn && !self.inflated => {
                self.inflated = true;
                self.actual = 1;
                self.inflate_count = self.inflate_count.saturating_add(1);
                K49BalloonAction::InflateReclaim
            }
            1 if pfn == self.target_pfn && self.inflated => {
                self.inflated = false;
                self.actual = 0;
                self.deflate_count = self.deflate_count.saturating_add(1);
                K49BalloonAction::DeflateRemap
            }
            _ => {
                self.rogue_pfn_count = self.rogue_pfn_count.saturating_add(1);
                K49BalloonAction::RejectRogue
            }
        }
    }

    /// Translates a guest DMA `IPA` range inside the configured aperture to a host `PA`.
    pub const fn dma_ipa_to_pa(&self, ipa: u64, len: u32, dma_pa: u64) -> Option<u64> {
        if !k16_dma_range_allowed(ipa, len, self.dma_ipa_base, self.dma_size) {
            return None;
        }
        Some(dma_pa + (ipa - self.dma_ipa_base))
    }

    /// Returns register state for `inflateq` (`0`) or `deflateq` (`1`).
    pub const fn queue(&self, idx: usize) -> Option<K48QueueState> {
        if idx < 2 {
            Some(self.queues[idx])
        } else {
            None
        }
    }

    /// Advances `last_avail_idx` for queue `idx` by 1 modulo `u16`.
    pub fn advance_avail(&mut self, idx: usize) {
        if idx < 2 {
            self.queues[idx].last_avail_idx = self.queues[idx].last_avail_idx.wrapping_add(1);
        }
    }

    /// Latches the `Used Buffer Notification` interrupt bit.
    pub fn raise_irq(&mut self) {
        self.interrupt_status |= 1;
    }

    /// Returns the number of verified inflate reclamations.
    pub const fn inflate_count(&self) -> u32 {
        self.inflate_count
    }

    /// Returns the number of rejected rogue or out-of-order PFN requests.
    pub const fn rogue_pfn_count(&self) -> u32 {
        self.rogue_pfn_count
    }

    /// Returns the number of verified deflate remaps.
    pub const fn deflate_count(&self) -> u32 {
        self.deflate_count
    }

    /// Returns `true` while the target guest page is reclaimed by the hypervisor.
    pub const fn is_inflated(&self) -> bool {
        self.inflated
    }
}

/// Measured facts printed on the K49 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K49BootSummary {
    pub dev_id: u32,
    pub inflate_flt_ok: bool,
    pub rogue_pfn_rej: bool,
    pub deflate_zero_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k49_line(summary: K49BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K49 balloon=");
    push_decimal(buf, &mut pos, summary.dev_id as usize);
    push_bytes(buf, &mut pos, b" inflate_flt=");
    push_bytes(
        buf,
        &mut pos,
        if summary.inflate_flt_ok {
            b"ok"
        } else {
            b"err"
        },
    );
    push_bytes(buf, &mut pos, b" rogue_pfn=");
    push_bytes(
        buf,
        &mut pos,
        if summary.rogue_pfn_rej {
            b"rej"
        } else {
            b"err"
        },
    );
    push_bytes(buf, &mut pos, b" deflate_zero=");
    push_bytes(
        buf,
        &mut pos,
        if summary.deflate_zero_ok {
            b"ok"
        } else {
            b"err"
        },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K49 verification line.
pub fn contains_k49_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K49_EXPECTED_LINE.len())
        .any(|window| window == K49_EXPECTED_LINE)
}

/// Unmapped Stage-2 IPA exposing the trapped K48 `VirtIO 1.2` `virtio-vsock` device.
pub const K48_VIRTIO_VSOCK_IPA: u64 = 0x0000_0000_8A00_0000;
/// Register window size of the K48 `VirtIO-MMIO v2` `virtio-vsock` device (`0x100..=0x107` CID).
pub const K48_VIRTIO_VSOCK_SIZE: u64 = 0x108;
/// `VirtIO` socket device ID (`virtio-vsock`, `DeviceID` offset `0x08`).
pub const K48_VIRTIO_DEV_VSOCK: u32 = 19;
/// Virtual SPI interrupt ID injected through `GICH_LR0` on K48 `QueueNotify`.
pub const K48_VIRTIO_VSOCK_IRQ_ID: u32 = 59;
/// Descriptor ring depth for K48 `virtio-vsock` RX and TX split virtqueues.
pub const K48_VIRTQ_SIZE: u16 = 4;
/// Canonical host Context ID (`VMADDR_CID_HOST = 2`).
pub const K48_HOST_CID: u64 = 2;
/// Guest Context ID configured in `virtio-vsock` config space (`0x100..=0x107`).
pub const K48_GUEST_CID: u64 = 3;
/// Spoofed source Context ID rejected with `VIRTIO_VSOCK_OP_RST`.
pub const K48_SPOOF_CID: u64 = 99;
/// Host receive credit window advertised via `buf_alloc` in K48.
pub const K48_HOST_BUF_ALLOC: u32 = 32;
/// Byte length of the OASIS `VirtIO 1.2` `virtio_vsock_hdr` wire header.
pub const K48_VSOCK_HDR_LEN: usize = 44;
/// Stream socket type (`VIRTIO_VSOCK_TYPE_STREAM`).
pub const VIRTIO_VSOCK_TYPE_STREAM: u16 = 1;
/// Connection request opcode (`VIRTIO_VSOCK_OP_REQUEST`).
pub const VIRTIO_VSOCK_OP_REQUEST: u16 = 1;
/// Connection response opcode (`VIRTIO_VSOCK_OP_RESPONSE`).
pub const VIRTIO_VSOCK_OP_RESPONSE: u16 = 2;
/// Reset opcode (`VIRTIO_VSOCK_OP_RST`).
pub const VIRTIO_VSOCK_OP_RST: u16 = 3;
/// Stream payload opcode (`VIRTIO_VSOCK_OP_RW`).
pub const VIRTIO_VSOCK_OP_RW: u16 = 5;
/// Exact 16-byte stream payload echoed by K48.
pub const K48_STREAM_PAYLOAD: &[u8; 16] = b"MANDRH-VSOCK-K48";
/// Oversized `OP_RW` length exceeding remaining credit window (`16 + 24 > 32`).
pub const K48_OVERFLOW_LEN: u32 = 24;
/// `HVC` immediate emitted by the K48 guest after completing all four `virtio-vsock` probes.
pub const K48_HVC_DONE: u16 = 0x0044;
/// Exact K48 verification line expected on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` with `virtio-rng-pci`.
pub const K48_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K48 vsock=19 cid_spoof=rst stream=16 credit_rej=ok\n";

/// OASIS `VirtIO 1.2` Section 5.10.6 `virtio_vsock_hdr` (`44` bytes little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioVsockHdr {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub sock_type: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VirtioVsockHdr {
    /// Encodes the header into its 44-byte little-endian wire layout.
    pub const fn encode(&self) -> [u8; K48_VSOCK_HDR_LEN] {
        let mut out = [0u8; K48_VSOCK_HDR_LEN];
        let src_cid = self.src_cid.to_le_bytes();
        let dst_cid = self.dst_cid.to_le_bytes();
        let src_port = self.src_port.to_le_bytes();
        let dst_port = self.dst_port.to_le_bytes();
        let len = self.len.to_le_bytes();
        let sock_type = self.sock_type.to_le_bytes();
        let op = self.op.to_le_bytes();
        let flags = self.flags.to_le_bytes();
        let buf_alloc = self.buf_alloc.to_le_bytes();
        let fwd_cnt = self.fwd_cnt.to_le_bytes();
        let mut i = 0;
        while i < 8 {
            out[i] = src_cid[i];
            out[8 + i] = dst_cid[i];
            i += 1;
        }
        let mut j = 0;
        while j < 4 {
            out[16 + j] = src_port[j];
            out[20 + j] = dst_port[j];
            out[24 + j] = len[j];
            out[32 + j] = flags[j];
            out[36 + j] = buf_alloc[j];
            out[40 + j] = fwd_cnt[j];
            j += 1;
        }
        out[28] = sock_type[0];
        out[29] = sock_type[1];
        out[30] = op[0];
        out[31] = op[1];
        out
    }

    /// Decodes a 44-byte little-endian wire buffer into a `VirtioVsockHdr`.
    pub const fn decode(b: &[u8; K48_VSOCK_HDR_LEN]) -> Self {
        Self {
            src_cid: u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            dst_cid: u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            src_port: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            dst_port: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
            len: u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
            sock_type: u16::from_le_bytes([b[28], b[29]]),
            op: u16::from_le_bytes([b[30], b[31]]),
            flags: u32::from_le_bytes([b[32], b[33], b[34], b[35]]),
            buf_alloc: u32::from_le_bytes([b[36], b[37], b[38], b[39]]),
            fwd_cnt: u32::from_le_bytes([b[40], b[41], b[42], b[43]]),
        }
    }
}

/// Split-virtqueue register state for one K48 `virtio-vsock` queue (`0=RX`, `1=TX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K48QueueState {
    pub queue_num: u32,
    pub queue_ready: u32,
    pub desc_ipa: u64,
    pub avail_ipa: u64,
    pub used_ipa: u64,
    pub last_avail_idx: u16,
}

impl K48QueueState {
    /// Reset split-virtqueue state.
    pub const EMPTY: Self = Self {
        queue_num: 0,
        queue_ready: 0,
        desc_ipa: 0,
        avail_ipa: 0,
        used_ipa: 0,
        last_avail_idx: 0,
    };
}

/// Pure `#![no_std]` `VirtIO 1.2` `virtio-vsock` (`DeviceID = 19`) state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K48VirtioVsockDev {
    dma_base: u64,
    dma_size: u64,
    queue_sel: usize,
    queues: [K48QueueState; 2],
    status: u32,
    interrupt_status: u32,
    connected: bool,
    peer_port: u32,
    host_port: u32,
    rx_unacked: u32,
    spoof_rst_count: u32,
    stream_bytes: u32,
    credit_rej_count: u32,
}

impl K48VirtioVsockDev {
    /// Constructs a reset `virtio-vsock` device bounded to `[dma_base, dma_base + dma_size)`.
    pub const fn new(dma_base: u64, dma_size: u64) -> Self {
        Self {
            dma_base,
            dma_size,
            queue_sel: 0,
            queues: [K48QueueState::EMPTY; 2],
            status: 0,
            interrupt_status: 0,
            connected: false,
            peer_port: 0,
            host_port: 0,
            rx_unacked: 0,
            spoof_rst_count: 0,
            stream_bytes: 0,
            credit_rej_count: 0,
        }
    }

    /// Reads a 32-bit `VirtIO-MMIO v2` register or config word.
    pub const fn mmio_read32(&self, offset: u64) -> Option<u32> {
        match offset {
            0x000 => Some(K15_VIRTIO_MAGIC),
            0x004 => Some(K15_VIRTIO_VERSION),
            0x008 => Some(K48_VIRTIO_DEV_VSOCK),
            0x00C => Some(0x554D_4551),
            0x034 => Some(K48_VIRTQ_SIZE as u32),
            0x044 => Some(self.queues[self.queue_sel].queue_ready),
            0x060 => Some(self.interrupt_status),
            0x070 => Some(self.status),
            0x100 => Some(K48_GUEST_CID as u32),
            0x104 => Some((K48_GUEST_CID >> 32) as u32),
            _ => None,
        }
    }

    /// Writes a 32-bit `VirtIO-MMIO v2` register; returns `Some(true)` on ready TX `QueueNotify`.
    pub fn mmio_write32(&mut self, offset: u64, val: u32) -> Option<bool> {
        match offset {
            0x028 => Some(false),
            0x030 => {
                if val > 1 {
                    return None;
                }
                self.queue_sel = val as usize;
                Some(false)
            }
            0x038 => {
                if val == 0 || val > u32::from(K48_VIRTQ_SIZE) {
                    return None;
                }
                self.queues[self.queue_sel].queue_num = val;
                Some(false)
            }
            0x044 => {
                self.queues[self.queue_sel].queue_ready = val & 1;
                Some(false)
            }
            0x050 => {
                if val == 1
                    && self.status == K15_VIRTIO_STATUS_READY
                    && self.queues[0].queue_ready == 1
                    && self.queues[1].queue_ready == 1
                {
                    Some(true)
                } else {
                    Some(false)
                }
            }
            0x064 => {
                self.interrupt_status &= !val;
                Some(false)
            }
            0x070 => {
                if val == 0 {
                    *self = Self::new(self.dma_base, self.dma_size);
                } else {
                    self.status = val;
                }
                Some(false)
            }
            0x080 => {
                let q = &mut self.queues[self.queue_sel];
                q.desc_ipa = (q.desc_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x084 => {
                let q = &mut self.queues[self.queue_sel];
                q.desc_ipa = (q.desc_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            0x090 => {
                let q = &mut self.queues[self.queue_sel];
                q.avail_ipa = (q.avail_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x094 => {
                let q = &mut self.queues[self.queue_sel];
                q.avail_ipa = (q.avail_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            0x0A0 => {
                let q = &mut self.queues[self.queue_sel];
                q.used_ipa = (q.used_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x0A4 => {
                let q = &mut self.queues[self.queue_sel];
                q.used_ipa = (q.used_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            _ => None,
        }
    }

    /// Processes a guest-to-host TX packet and returns `(reply_hdr, echoed_payload_len)`.
    pub fn process_tx_packet(
        &mut self,
        tx_hdr: VirtioVsockHdr,
        payload: &[u8],
    ) -> (VirtioVsockHdr, usize) {
        let rst = VirtioVsockHdr {
            src_cid: K48_HOST_CID,
            dst_cid: K48_GUEST_CID,
            src_port: tx_hdr.dst_port,
            dst_port: tx_hdr.src_port,
            len: 0,
            sock_type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VIRTIO_VSOCK_OP_RST,
            flags: 0,
            buf_alloc: K48_HOST_BUF_ALLOC,
            fwd_cnt: 0,
        };
        if tx_hdr.src_cid != K48_GUEST_CID
            || tx_hdr.dst_cid != K48_HOST_CID
            || tx_hdr.sock_type != VIRTIO_VSOCK_TYPE_STREAM
        {
            self.spoof_rst_count = self.spoof_rst_count.saturating_add(1);
            return (rst, 0);
        }
        if tx_hdr.op == VIRTIO_VSOCK_OP_REQUEST && !self.connected {
            self.connected = true;
            self.peer_port = tx_hdr.src_port;
            self.host_port = tx_hdr.dst_port;
            self.rx_unacked = 0;
            return (
                VirtioVsockHdr {
                    op: VIRTIO_VSOCK_OP_RESPONSE,
                    ..rst
                },
                0,
            );
        }
        if tx_hdr.op == VIRTIO_VSOCK_OP_RW
            && self.connected
            && tx_hdr.src_port == self.peer_port
            && tx_hdr.dst_port == self.host_port
        {
            let next_unacked = self.rx_unacked.saturating_add(tx_hdr.len);
            if tx_hdr.len as usize != payload.len()
                || next_unacked > K48_HOST_BUF_ALLOC
                || payload.len() > 64
            {
                self.credit_rej_count = self.credit_rej_count.saturating_add(1);
                self.connected = false;
                return (rst, 0);
            }
            self.rx_unacked = next_unacked;
            self.stream_bytes = self.stream_bytes.saturating_add(tx_hdr.len);
            return (
                VirtioVsockHdr {
                    len: tx_hdr.len,
                    op: VIRTIO_VSOCK_OP_RW,
                    fwd_cnt: self.rx_unacked,
                    ..rst
                },
                payload.len(),
            );
        }
        self.connected = false;
        (rst, 0)
    }

    /// Returns RX queue (`Queue 0`) register state.
    pub const fn rx_queue(&self) -> K48QueueState {
        self.queues[0]
    }

    /// Returns TX queue (`Queue 1`) register state.
    pub const fn tx_queue(&self) -> K48QueueState {
        self.queues[1]
    }

    /// Advances the RX queue `last_avail_idx` by 1 modulo `u16`.
    pub fn advance_rx_avail(&mut self) {
        self.queues[0].last_avail_idx = self.queues[0].last_avail_idx.wrapping_add(1);
    }

    /// Advances the TX queue `last_avail_idx` by 1 modulo `u16`.
    pub fn advance_tx_avail(&mut self) {
        self.queues[1].last_avail_idx = self.queues[1].last_avail_idx.wrapping_add(1);
    }

    /// Latches the `Used Buffer Notification` interrupt bit.
    pub fn raise_irq(&mut self) {
        self.interrupt_status |= 1;
    }

    /// Checks `[addr, addr + len)` stays within the configured DMA aperture.
    pub const fn dma_range_ok(&self, addr: u64, len: u32) -> bool {
        k16_dma_range_allowed(addr, len, self.dma_base, self.dma_size)
    }

    /// Returns the number of spoofed-CID `RST` rejections observed.
    pub const fn spoof_rst_count(&self) -> u32 {
        self.spoof_rst_count
    }

    /// Returns total verified stream payload bytes echoed.
    pub const fn stream_bytes(&self) -> u32 {
        self.stream_bytes
    }

    /// Returns the number of credit-overflow `RST` rejections observed.
    pub const fn credit_rej_count(&self) -> u32 {
        self.credit_rej_count
    }
}

/// Measured facts printed on the K48 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K48BootSummary {
    pub dev_id: u32,
    pub cid_spoof_rst: bool,
    pub stream_bytes: u32,
    pub credit_rej_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k48_line(summary: K48BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K48 vsock=");
    push_decimal(buf, &mut pos, summary.dev_id as usize);
    push_bytes(buf, &mut pos, b" cid_spoof=");
    push_bytes(
        buf,
        &mut pos,
        if summary.cid_spoof_rst {
            b"rst"
        } else {
            b"err"
        },
    );
    push_bytes(buf, &mut pos, b" stream=");
    push_decimal(buf, &mut pos, summary.stream_bytes as usize);
    push_bytes(buf, &mut pos, b" credit_rej=");
    push_bytes(
        buf,
        &mut pos,
        if summary.credit_rej_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K48 verification line.
pub fn contains_k48_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K48_EXPECTED_LINE.len())
        .any(|window| window == K48_EXPECTED_LINE)
}

/// `HCR_EL2.TPC` (`TPCP`) bit trapping Point-of-Coherency cache maintenance (`DC CIVAC`, `DC CVAC`).
pub const HCR_EL2_TPC: u64 = 1u64 << 23;
/// `HCR_EL2.TPU` bit trapping Point-of-Unification cache maintenance (`IC IALLU`, `DC CVAU`).
pub const HCR_EL2_TPU: u64 = 1u64 << 24;
/// `HCR_EL2.TDZ` bit trapping `DC ZVA` data cache zero by virtual address.
pub const HCR_EL2_TDZ: u64 = 1u64 << 28;
/// `HCR_EL2.TRVM` bit trapping reads of `EL1` virtual-memory control registers (`TTBR0_EL1`).
pub const HCR_EL2_TRVM: u64 = 1u64 << 30;
/// Guest `RW+XN` cache-test data frame `IPA` (`L3[0]`).
pub const K42_DATA_IPA: u64 = 0x4020_0000;
/// Guest `RW+XN` stack frame `IPA` (`L3[1]`).
pub const K42_STACK_IPA: u64 = 0x4020_1000;
/// Virtualized `TTBR0_EL1` shadow value returned to K42 guest on `HCR_EL2.TRVM` read trap.
pub const K42_SHADOW_TTBR0: u64 = 0x0000_0000_4020_4000;
/// Tail sentinel written at `data_pa + block_bytes` proving exact `DC ZVA` zeroing span.
pub const K42_TAIL_CANARY: u64 = 0x4B34_3254_4149_4C42;
/// `HVC` immediate emitted by K42 guest after completing all four memory/cache trap probes.
pub const K42_HVC_DONE: u16 = 0x003B;

/// Decodes the `DC ZVA` zero-block size in bytes from `DCZID_EL0` (`None` if prohibited or oversized).
pub const fn decode_dczid_block_bytes(dczid: u64) -> Option<usize> {
    if (dczid & (1u64 << 4)) != 0 {
        return None;
    }
    let bs = (dczid & 0xF) as u32;
    if bs > 6 {
        return None;
    }
    Some(4usize << bs)
}

/// Measured facts printed on the K42 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K42BootSummary {
    pub trvm_ok: bool,
    pub tdz_bytes: usize,
    pub tpc_ok: bool,
    pub tpu_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k42_line(summary: K42BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K42 trvm=");
    push_bytes(buf, &mut pos, if summary.trvm_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" tdz=");
    push_decimal(buf, &mut pos, summary.tdz_bytes);
    push_bytes(buf, &mut pos, b" tpc=");
    push_bytes(buf, &mut pos, if summary.tpc_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" tpu=");
    push_bytes(buf, &mut pos, if summary.tpu_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K42 verification line.
pub fn contains_k42_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K42_EXPECTED_LINE.len())
        .any(|window| window == K42_EXPECTED_LINE)
}

/// `MDCR_EL2.TDE` bit routing lower-EL hardware debug exceptions directly to `EL2`.
pub const MDCR_EL2_TDE: u64 = 1u64 << 8;
/// `MDSCR_EL1.SS` bit enabling hardware software single-step.
pub const MDSCR_EL1_SS: u64 = 1u64 << 0;
/// `MDSCR_EL1.KDE` bit enabling kernel debug exceptions at `EL1`.
pub const MDSCR_EL1_KDE: u64 = 1u64 << 13;
/// `MDSCR_EL1.MDE` bit enabling monitor debug breakpoint and watchpoint events.
pub const MDSCR_EL1_MDE: u64 = 1u64 << 15;
/// `SPSR_EL2.SS` (`PSTATE.SS`) active-not-pending single-step bit.
pub const SPSR_SS_BIT: u64 = 1u64 << 21;
/// `SPSR_EL2.D` (`PSTATE.D`) debug exception mask bit.
pub const SPSR_D_BIT: u64 = 1u64 << 9;
/// `SPSR_EL2` selecting `EL1h` with `A/I/F` masked and `D = 0` so debug exceptions fire.
pub const SPSR_EL2_EL1H_DEBUG_UNMASKED: u64 = (0b0111 << 6) | 0b0101;
/// `DBGBCR0_EL1` enable value (`E=1, PMC=EL1+EL0, BAS=0xF`).
pub const DBGBCR_EL1_ENABLE: u64 = 1 | (0b11 << 1) | (0xF << 5);
/// `DBGWCR0_EL1` store-only `8`-byte watchpoint value (`E=1, PAC=EL1+EL0, LSC=Store, BAS=0xFF`).
pub const DBGWCR_EL1_STORE_8B: u64 = 1 | (0b11 << 1) | (0b10 << 3) | (0xFF << 5);
/// `ESR_EL2.EC` value for a lower-EL hardware breakpoint (`0x30`).
pub const ESR_EC_BREAKPT_LOWER: u32 = 0x30;
/// `ESR_EL2.EC` value for a lower-EL software single-step (`0x32`).
pub const ESR_EC_SOFTSTEP_LOWER: u32 = 0x32;
/// `ESR_EL2.EC` value for a lower-EL hardware watchpoint (`0x34`).
pub const ESR_EC_WATCHPT_LOWER: u32 = 0x34;
/// `ESR_EL2.EC` value for an `AArch64` `BRK` instruction (`0x3C`).
pub const ESR_EC_BRK64: u32 = 0x3C;
/// Guest `RW+XN` data frame `IPA` monitored by the K41 store-only watchpoint (`L3[0]`).
pub const K41_WATCH_IPA: u64 = 0x4020_0000;
/// Guest `RW+XN` stack `IPA` for K41 (`L3[1]`).
pub const K41_STACK_IPA: u64 = 0x4020_1000;
/// Initial sentinel stored in `K41_WATCH_IPA` before the watchpoint read-bypass check.
pub const K41_WATCH_INIT: u64 = 0x4B34_3149_4E49_5401;
/// Value written by the trapped store instruction once the watchpoint disarms and retries.
pub const K41_WATCH_MAGIC: u64 = 0x4B34_3157_5054_4F4B;
/// Software breakpoint immediate emitted by the K41 guest (`0x41 = 65`).
pub const K41_BRK_IMM: u16 = 0x0041;
/// `HVC` immediate emitted by the K41 guest to arm `EL2` single-step on the next instruction.
pub const K41_HVC_ARM_SSTEP: u16 = 0x0039;
/// `HVC` immediate emitted by the K41 guest after completing all four debug probes.
pub const K41_HVC_DONE: u16 = 0x003A;

/// Returns `true` when `esr` describes a lower-EL hardware breakpoint exception.
pub const fn is_k41_breakpoint_trap(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_BREAKPT_LOWER
}

/// Returns `true` when `esr` describes a lower-EL software single-step exception.
pub const fn is_k41_softstep_trap(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_SOFTSTEP_LOWER
}

/// Returns `true` when `esr` describes a lower-EL store watchpoint exception (`WnR = 1`).
pub const fn is_k41_store_watchpoint_trap(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_WATCHPT_LOWER && (decode_esr_iss(esr) & ESR_DABT_WNR_BIT) != 0
}

/// Decodes the `16`-bit immediate of an `AArch64` `BRK` trap (`EC = 0x3C`).
pub const fn decode_k41_brk_imm(esr: u64) -> Option<u16> {
    if decode_esr_ec(esr) == ESR_EC_BRK64 {
        Some((decode_esr_iss(esr) & 0xFFFF) as u16)
    } else {
        None
    }
}

/// Frame addresses defining the K41 Stage-2 debug introspection map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K41Stage2Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub watch_pa: u64,
    pub stack_pa: u64,
}

/// Populates a Stage-2 map with `RO+X` `L2[0]` code and `RW+XN` watchpoint/stack `L3` pages.
pub fn build_stage2_k41_debug(
    spec: K41Stage2Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let win_start = RAM_L2_BASE as u64;
    let win_end = (RAM_L2_BASE + RAM_L2_SIZE) as u64;
    let addrs = [spec.l2_pa, spec.l3_pa, spec.watch_pa, spec.stack_pa];
    if addrs
        .iter()
        .any(|&a| a == 0 || !a.is_multiple_of(PAGE_SIZE as u64))
    {
        return false;
    }
    if spec.l2_pa == spec.l3_pa || spec.watch_pa == spec.stack_pa {
        return false;
    }
    if [spec.watch_pa, spec.stack_pa]
        .iter()
        .any(|&pa| pa < win_start || pa >= win_end)
    {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[1] = table_desc(spec.l2_pa);
    l2.0[0] = s2_l2_block_ro(RAM_L2_BASE as u64, true);
    l2.0[1] = table_desc(spec.l3_pa);
    l3.0[0] = s2_l3_page(spec.watch_pa, true, false);
    l3.0[1] = s2_l3_page(spec.stack_pa, true, false);
    true
}

/// Measured facts printed on the K41 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K41BootSummary {
    pub bpt_ok: bool,
    pub wpt_ok: bool,
    pub sstep_ok: bool,
    pub brk_imm: u16,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k41_line(summary: K41BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K41 bpt=");
    push_bytes(buf, &mut pos, if summary.bpt_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" wpt=");
    push_bytes(buf, &mut pos, if summary.wpt_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" sstep=");
    push_bytes(buf, &mut pos, if summary.sstep_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" brk=");
    push_decimal(buf, &mut pos, summary.brk_imm as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K41 verification line.
pub fn contains_k41_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K41_EXPECTED_LINE.len())
        .any(|window| window == K41_EXPECTED_LINE)
}

/// `HCR_EL2.FMO` bit routing physical FIQs to `EL2` and enabling `HCR_EL2.VF`.
pub const HCR_EL2_FMO: u64 = 1u64 << 3;
/// `HCR_EL2.AMO` bit routing physical SErrors to `EL2` and enabling `HCR_EL2.VSE`.
pub const HCR_EL2_AMO: u64 = 1u64 << 5;
/// `HCR_EL2.VF` bit asserting a pending virtual FIQ into `EL1`.
pub const HCR_EL2_VF: u64 = 1u64 << 6;
/// `HCR_EL2.VSE` bit asserting a pending virtual SError into `EL1`.
pub const HCR_EL2_VSE: u64 = 1u64 << 8;
/// ARMv8-A `ESR_EL1.EC` exception class for an SError interrupt (`0x2F = 47`).
pub const ESR_EC_SERROR: u32 = 0x2F;
/// Guest `RO+XN` `VMGENID` fork-epoch page `IPA` (`L3[0]`).
pub const K40_VMGEN_IPA: u64 = 0x4020_0000;
/// Guest `RW+XN` stack page `IPA` (`L3[1]`).
pub const K40_STACK_IPA: u64 = 0x4020_1000;
/// Virtual SPI injected through `GICH_LR0` when the `VMGENID` epoch bumps.
pub const K40_VMGEN_VSPI: u32 = 55;
/// `HVC` immediate emitted by K40 guest SError handler to clear `HCR_EL2.VSE`.
pub const K40_HVC_CLEAR_VSE: u16 = 0x0035;
/// `HVC` immediate emitted by K40 guest FIQ handler to clear `HCR_EL2.VF`.
pub const K40_HVC_CLEAR_VF: u16 = 0x0036;
/// `HVC` immediate emitted by K40 guest to request a `VMGENID` fork-epoch bump.
pub const K40_HVC_VMGEN_BUMP: u16 = 0x0037;
/// `HVC` immediate emitted by K40 guest after completing Phase A checks.
pub const K40_HVC_DONE: u16 = 0x0038;
/// Domain-separation tag hashed into the `128`-bit `VMGENID` fork-epoch identifier.
pub const K40_VMGEN_DOMAIN_TAG: &[u8] = b"MN-K40-VMGENID-EPOCH";

/// Derives a deterministic `128`-bit `VMGENID` for `epoch` using `SHA-256`.
pub fn k40_vmgenid_for_epoch(epoch: u64) -> [u64; 2] {
    let mut buf = [0u8; 28];
    buf[..20].copy_from_slice(K40_VMGEN_DOMAIN_TAG);
    buf[20..28].copy_from_slice(&epoch.to_le_bytes());
    let digest = sha256_bytes(&buf);
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    lo.copy_from_slice(&digest[0..8]);
    hi.copy_from_slice(&digest[8..16]);
    [u64::from_le_bytes(lo), u64::from_le_bytes(hi)]
}

/// A K40 audit starts only after the guest acknowledges the new generation.
/// The ring is private so only the watchdog observation can complete the chain.
pub struct K40Audit(CapAuditRing<2>);

impl K40Audit {
    const EPOCH: u32 = 2;

    // K40 polls interrupt observations at each guest exit. Store the interrupt ID
    // in the slot and the verified epoch in the generation. Neither guest reseeding
    // nor a voluntary yield is part of this test.
    fn event(timestamp_ns: u64, irq: u32) -> CapAuditEvent {
        CapAuditEvent {
            timestamp_ns,
            domain_id: K8_VMID_A as u32,
            op: AbiOp::EventPoll,
            outcome: AuditOutcome::Allowed,
            cap_slot: irq,
            cap_gen: Self::EPOCH,
        }
    }

    /// Bind the guest's acknowledged interrupt to the page read back by EL2.
    pub fn observe_vmgen(timestamp_ns: u64, irq: u32, page: [u64; 2]) -> Option<Self> {
        if irq != K40_VMGEN_VSPI || page != k40_vmgenid_for_epoch(u64::from(Self::EPOCH)) {
            return None;
        }
        let mut ring = CapAuditRing::new().ok()?;
        ring.append(Self::event(timestamp_ns, irq)).ok()?;
        Some(Self(ring))
    }

    /// Complete the chain only for a physical timer preemption after the bump.
    pub fn observe_watchdog(mut self, timestamp_ns: u64, irq: u32) -> bool {
        irq == EL2_TIMER_PPI_INTID
            && self.0.append(Self::event(timestamp_ns, irq)).is_ok()
            && self.0.verify_chain() == Ok(2)
    }
}

/// Frame addresses defining the K40 Stage-2 map with a read-only `VMGENID` page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K40Stage2Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub vmgen_pa: u64,
    pub stack_pa: u64,
}

/// Populates a Stage-2 map with Device MMIO (`GICV`), `RO+X` code, `RO+XN` `VMGENID`, and `RW+XN` stack.
pub fn build_stage2_k40_vmgen(
    spec: K40Stage2Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let win_start = RAM_L2_BASE as u64;
    let win_end = (RAM_L2_BASE + RAM_L2_SIZE) as u64;
    let addrs = [spec.l2_pa, spec.l3_pa, spec.vmgen_pa, spec.stack_pa];
    if addrs
        .iter()
        .any(|&a| a == 0 || !a.is_multiple_of(PAGE_SIZE as u64))
    {
        return false;
    }
    if spec.l2_pa == spec.l3_pa || spec.vmgen_pa == spec.stack_pa {
        return false;
    }
    if [spec.vmgen_pa, spec.stack_pa]
        .iter()
        .any(|&pa| pa < win_start || pa >= win_end)
    {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[0] = s2_l1_block(0, true, false);
    l1.0[1] = table_desc(spec.l2_pa);
    l2.0[0] = s2_l2_block_ro(RAM_L2_BASE as u64, true);
    l2.0[1] = table_desc(spec.l3_pa);
    l3.0[0] = s2_l3_page(spec.vmgen_pa, false, false);
    l3.0[1] = s2_l3_page(spec.stack_pa, true, false);
    true
}

/// Measured facts printed on the K40 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K40BootSummary {
    pub vserr_ec: u32,
    pub vfiq_ok: bool,
    pub wdog_irq: u32,
    pub vmgen_irq: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k40_line(summary: K40BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K40 vserr=");
    push_decimal(buf, &mut pos, summary.vserr_ec as usize);
    push_bytes(buf, &mut pos, b" vfiq=");
    push_bytes(buf, &mut pos, if summary.vfiq_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" wdog=");
    push_decimal(buf, &mut pos, summary.wdog_irq as usize);
    push_bytes(buf, &mut pos, b" vmgen=");
    push_decimal(buf, &mut pos, summary.vmgen_irq as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K40 verification line.
pub fn contains_k40_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K40_EXPECTED_LINE.len())
        .any(|window| window == K40_EXPECTED_LINE)
}

/// Target guest `IPA` downgraded from `RW` to `RO` to unmapped during K39 shootdown (`L3[0]`).
pub const K39_TARGET_IPA: u64 = 0x4020_0000;
/// Guest private stack `IPA` for `pCPU 1` during K39 (`L3[1]`).
pub const K39_STACK_IPA: u64 = 0x4020_1000;
/// Shared `RW+XN` mailbox `IPA` synchronizing `pCPU 0` `EL2` and `pCPU 1` `EL1` (`L3[2]`).
pub const K39_SYNC_IPA: u64 = 0x4020_2000;
/// Value written by `pCPU 1` during Phase 1 to prime its local Stage-2 TLB.
pub const K39_PHASE1_MAGIC: u64 = 0x4B33_3950_4831_4F4B;
/// Poison pattern attempted during Phase 2 write fault and preloaded before Phase 3 read fault.
pub const K39_POISON_MAGIC: u64 = 0xDEAD_BEEF_CAFE_0039;
/// `HVC` immediate emitted by `pCPU 1` after completing all K39 shootdown phases.
pub const K39_HVC_DONE: u16 = 0x0034;
/// ARMv8-A Stage-2 Level 3 translation fault `DFSC` code (`0b000111`).
pub const ESR_DABT_DFSC_TRANS_L3: u32 = 0x07;

/// Frame addresses defining the K39 dual-core Stage-2 TLB shootdown table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K39Stage2Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub target_pa: u64,
    pub stack_pa: u64,
    pub sync_pa: u64,
}

/// Populates a Stage-2 map with `RO+X` `L2[0]` code and `RW+XN` `L3[0..=2]` shootdown pages.
pub fn build_stage2_k39_shootdown(
    spec: K39Stage2Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let win_start = RAM_L2_BASE as u64;
    let win_end = (RAM_L2_BASE + RAM_L2_SIZE) as u64;
    let addrs = [
        spec.l2_pa,
        spec.l3_pa,
        spec.target_pa,
        spec.stack_pa,
        spec.sync_pa,
    ];
    if addrs
        .iter()
        .any(|&a| a == 0 || !a.is_multiple_of(PAGE_SIZE as u64))
    {
        return false;
    }
    if spec.l2_pa == spec.l3_pa
        || spec.target_pa == spec.stack_pa
        || spec.target_pa == spec.sync_pa
        || spec.stack_pa == spec.sync_pa
    {
        return false;
    }
    if [spec.target_pa, spec.stack_pa, spec.sync_pa]
        .iter()
        .any(|&pa| pa < win_start || pa >= win_end)
    {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[1] = table_desc(spec.l2_pa);
    l2.0[0] = s2_l2_block_ro(RAM_L2_BASE as u64, true);
    l2.0[1] = table_desc(spec.l3_pa);
    l3.0[0] = s2_l3_page(spec.target_pa, true, false);
    l3.0[1] = s2_l3_page(spec.stack_pa, true, false);
    l3.0[2] = s2_l3_page(spec.sync_pa, true, false);
    true
}

/// Encodes `ipa` for ARMv8-A `TLBI IPAS2E1IS` (`bits[35:0] = IPA[47:12]`).
pub const fn k39_tlbi_ipas2_arg(ipa: u64) -> u64 {
    (ipa >> 12) & 0x0000_000F_FFFF_FFFF
}

/// Returns `true` when `esr` describes a lower-EL Stage-2 L3 unmapped read Data Abort.
pub const fn is_k39_s2_l3_unmap_read_fault(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_DABT_LOWER
        && (decode_esr_iss(esr) & ESR_DABT_WNR_BIT) == 0
        && (decode_esr_iss(esr) & ESR_DABT_DFSC_MASK) == ESR_DABT_DFSC_TRANS_L3
}

/// Polls the secondary CPU and returns the K39 cleanup result when it is off.
pub fn k39_after_cpu_off<T>(
    cpu_on_result: i64,
    max_polls: u32,
    mut affinity_info: impl FnMut() -> i64,
    reclaim: impl FnOnce() -> T,
) -> Option<T> {
    if cpu_on_result != 0 {
        return None;
    }
    for _ in 0..max_polls {
        if affinity_info() == PSCI_AFFINITY_OFF {
            return Some(reclaim());
        }
        core::hint::spin_loop();
    }
    None
}

/// Measured facts printed on the K39 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K39BootSummary {
    pub smp_shoot: u32,
    pub ro_is_ok: bool,
    pub ipa_is_ok: bool,
    pub no_leak_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k39_line(summary: K39BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K39 smp_shoot=");
    push_decimal(buf, &mut pos, summary.smp_shoot as usize);
    push_bytes(buf, &mut pos, b" ro_is=");
    push_bytes(buf, &mut pos, if summary.ro_is_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" ipa_is=");
    push_bytes(
        buf,
        &mut pos,
        if summary.ipa_is_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" no_leak=");
    push_bytes(
        buf,
        &mut pos,
        if summary.no_leak_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K39 verification line.
pub fn contains_k39_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K39_EXPECTED_LINE.len())
        .any(|window| window == K39_EXPECTED_LINE)
}

/// ARMv8 `GICv2` virtual interface maintenance interrupt (`PPI 9`, INTID `25`).
pub const GIC_MAINT_PPI_INTID: u32 = 25;
/// `GICH_HCR.EN` bit enabling the virtual CPU interface.
pub const GICH_HCR_EN: u32 = 1u32 << 0;
/// `GICH_HCR.UIE` bit asserting `GICH_MISR.U` when one or zero list registers are valid.
pub const GICH_HCR_UIE: u32 = 1u32 << 1;
/// `GICH_MISR` offset (maintenance interrupt status register).
pub const GICH_MISR: usize = 0x010;
/// `GICH_MISR.EOI` bit set when an `EOI`-marked list register finishes deactivation.
pub const GICH_MISR_EOI: u32 = 1u32 << 0;
/// `GICH_MISR.U` bit set on list register underflow.
pub const GICH_MISR_U: u32 = 1u32 << 1;
/// `GICH_EISR0` offset (end-of-interrupt status register 0).
pub const GICH_EISR0: usize = 0x020;
/// `GICH_ELRSR0` offset (empty list register status register 0).
pub const GICH_ELRSR0: usize = 0x030;
/// `GICH_APR` offset (active priorities register).
pub const GICH_APR: usize = 0x0F0;
/// `GICH_LRn.EOI` bit asserting a maintenance interrupt upon guest `GICV_EOIR` (`HW == 0`).
pub const GICH_LR_EOI_BIT: u32 = 1u32 << 19;
/// Low-priority virtual SPI loaded in `GICH_LR0` in K38 (`priority = 0x18`, `EOI = 0`).
pub const K38_VSPI_LOW: u32 = 52;
/// High-priority virtual SPI loaded in `GICH_LR1` in K38 (`priority = 0x04`, `EOI = 1`).
pub const K38_VSPI_HIGH: u32 = 53;
/// Overflow virtual SPI refilled into `GICH_LR1` inside the `PPI 25` maintenance handler (`priority = 0x08`).
pub const K38_VSPI_REFILL: u32 = 54;
/// Highest priority value used in K38 (`GICv2` lower numeric value = higher priority).
pub const K38_PRIO_HIGH: u32 = 0x04;
/// Medium priority value assigned to the refilled overflow virtual SPI in K38.
pub const K38_PRIO_MID: u32 = 0x08;
/// Lowest priority value used in K38.
pub const K38_PRIO_LOW: u32 = 0x18;
/// `HVC` immediate emitted by the K38 guest after receiving three virtual IRQs.
pub const K38_HVC_DONE: u16 = 0x0033;

/// Returns the MMIO byte offset of `GICH_LRn`.
pub const fn gich_lr_offset(index: usize) -> usize {
    GICH_LR0 + index * 4
}

/// Encodes a pending virtual interrupt entry for `GICH_LRn` with `EOI` maintenance enabled.
pub const fn gich_lr_pending_eoi(virtual_id: u32, priority5: u32) -> u32 {
    gich_lr_pending(virtual_id, priority5) | GICH_LR_EOI_BIT
}

/// Packs three 8-bit virtual IRQ IDs in delivery order (`first << 16 | second << 8 | third`).
pub const fn k38_pack_irq_order(first: u32, second: u32, third: u32) -> u64 {
    ((first as u64 & 0xFF) << 16) | ((second as u64 & 0xFF) << 8) | (third as u64 & 0xFF)
}

/// Returns `true` when all `list_regs` bits in `elrsr0` report empty list registers.
pub const fn gich_all_lrs_empty(elrsr0: u32, list_regs: u32) -> bool {
    if list_regs == 0 {
        return false;
    }
    if list_regs >= 32 {
        return elrsr0 == u32::MAX;
    }
    let mask = (1u32 << list_regs) - 1;
    (elrsr0 & mask) == mask
}

/// Measured facts printed on the K38 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K38BootSummary {
    pub maint_irq: u32,
    pub prio_ord_ok: bool,
    pub eoi_refill_ok: bool,
    pub lr_drain_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k38_line(summary: K38BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K38 maint_irq=");
    push_decimal(buf, &mut pos, summary.maint_irq as usize);
    push_bytes(buf, &mut pos, b" prio_ord=");
    push_bytes(
        buf,
        &mut pos,
        if summary.prio_ord_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" eoi_refill=");
    push_bytes(
        buf,
        &mut pos,
        if summary.eoi_refill_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" lr_drain=");
    push_bytes(
        buf,
        &mut pos,
        if summary.lr_drain_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K38 verification line.
pub fn contains_k38_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K38_EXPECTED_LINE.len())
        .any(|window| window == K38_EXPECTED_LINE)
}

/// `HCR_EL2.TSC` bit trapping `EL1` `SMC` instructions to `EL2` (`EC = 0x17`).
pub const HCR_EL2_TSC: u64 = 1u64 << 19;
/// `HCR_EL2.TVM` bit trapping `EL1` writes to virtual-memory control registers (`SCTLR_EL1`).
pub const HCR_EL2_TVM: u64 = 1u64 << 26;
/// `MDCR_EL2.TPMCR` bit trapping `PMCR_EL0` accesses to `EL2`.
pub const MDCR_EL2_TPMCR: u64 = 1u64 << 5;
/// `MDCR_EL2.TPM` bit trapping `PMU` register accesses including `PMCCNTR_EL0` to `EL2`.
pub const MDCR_EL2_TPM: u64 = 1u64 << 6;
/// `MDCR_EL2.TDA` bit trapping debug register accesses including `MDSCR_EL1` to `EL2`.
pub const MDCR_EL2_TDA: u64 = 1u64 << 9;
/// `ESR_EL2.EC` value for a trapped `AArch64` `SMC` instruction (`0x17`).
pub const ESR_EC_SMC64: u32 = 0x17;
/// `PSCI_RET_NOT_SUPPORTED` (`-1`) returned to guests issuing rogue `SMC` calls.
pub const K37_SMC_DENIED_RET: u64 = u64::MAX;
/// `HVC` immediate emitted by the K37 guest after completing all four security probes.
pub const K37_HVC_DONE: u16 = 0x0032;

/// Returns `true` when `esr` describes a trapped `AArch64` `SMC` instruction (`EC = 0x17`).
pub const fn is_k37_smc_trap(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_SMC64
}

/// Enforces `SCTLR_WXN` (`bit 19`) on any guest `SCTLR_EL1` write intercepted by `HCR_EL2.TVM`.
pub const fn enforce_k37_sctlr_wxn(attempted: u64) -> u64 {
    attempted | SCTLR_WXN
}

/// Measured facts printed on the K37 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K37BootSummary {
    pub smc_trap_ok: bool,
    pub pmu_trap_ok: bool,
    pub dbg_trap_ok: bool,
    pub tvm_wxn_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k37_line(summary: K37BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K37 smc_trap=");
    push_bytes(
        buf,
        &mut pos,
        if summary.smc_trap_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" pmu_trap=");
    push_bytes(
        buf,
        &mut pos,
        if summary.pmu_trap_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" dbg_trap=");
    push_bytes(
        buf,
        &mut pos,
        if summary.dbg_trap_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" tvm_wxn=");
    push_bytes(
        buf,
        &mut pos,
        if summary.tvm_wxn_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K37 verification line.
pub fn contains_k37_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K37_EXPECTED_LINE.len())
        .any(|window| window == K37_EXPECTED_LINE)
}

/// `CPTR_EL2.TFP` bit trapping lower-EL `FP/SIMD` instructions to `EL2` (`HCR_EL2.E2H == 0`).
pub const CPTR_EL2_TFP: u64 = 1u64 << 10;
/// `CPACR_EL1.FPEN = 0b11` permitting guest `EL1`/`EL0` `FP/SIMD` so traps route to `EL2`.
pub const CPACR_EL1_FPEN_FULL: u64 = 0b11u64 << 20;
/// `ESR_EL2.EC` value for a trapped `FP/SIMD` instruction (`0x07`).
pub const ESR_EC_FP_SIMD: u32 = 0x07;
/// `HVC` immediate emitted by K36 guests upon completing each phase.
pub const K36_HVC_DONE: u16 = 0x0031;
/// Byte size of [`K36FpCtx`] (`32 * 16` bytes for `Q0..Q31` + `16` bytes for `FPCR`/`FPSR`).
pub const K36_FP_CTX_SIZE: usize = 528;
/// Base seed written into `VMID 1` lanes `q0..q3` (`base + 0..7`).
pub const K36_VM_A_Q_BASE: u64 = 0x564D_314B_4559_0001;
/// Base seed written into `VMID 2` lanes `q0..q3` (`base + 0..7`).
pub const K36_VM_B_Q_BASE: u64 = 0x564D_3256_4543_0010;
/// Return token produced by the integer-only K36 guest without touching `FP/SIMD`.
pub const K36_INT_EXPECT: u64 = 0x4B33_3649_4E54_4F4B;

/// Full `AArch64` `FP/SIMD` register state (`Q0..Q31` plus `FPCR`/`FPSR`).
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K36FpCtx {
    pub q: [[u64; 2]; 32],
    pub fpcr: u64,
    pub fpsr: u64,
}

impl K36FpCtx {
    /// Zero-initialized `FP/SIMD` context preventing cross-VM vector leakage.
    pub const EMPTY: Self = Self {
        q: [[0u64; 2]; 32],
        fpcr: 0,
        fpsr: 0,
    };
}

/// Returns `true` when `esr` describes a trapped `FP/SIMD` instruction (`EC = 0x07`).
pub const fn is_k36_fp_simd_trap(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_FP_SIMD
}

/// Returns `true` when `ctx.q[0..4]` lanes equal `base + 0..7`.
pub fn k36_fp_lanes_match(ctx: &K36FpCtx, base: u64) -> bool {
    for (i, pair) in ctx.q.iter().enumerate().take(4) {
        let lo = base.wrapping_add((i * 2) as u64);
        let hi = base.wrapping_add((i * 2 + 1) as u64);
        if pair[0] != lo || pair[1] != hi {
            return false;
        }
    }
    true
}

/// Measured facts printed on the K36 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K36BootSummary {
    pub tfp_traps: u32,
    pub fp_iso_ok: bool,
    pub zero_leak_ok: bool,
    pub lazy_skip_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k36_line(summary: K36BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K36 tfp_traps=");
    push_decimal(buf, &mut pos, summary.tfp_traps as usize);
    push_bytes(buf, &mut pos, b" fp_iso=");
    push_bytes(
        buf,
        &mut pos,
        if summary.fp_iso_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" zero_leak=");
    push_bytes(
        buf,
        &mut pos,
        if summary.zero_leak_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" lazy_skip=");
    push_bytes(
        buf,
        &mut pos,
        if summary.lazy_skip_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K36 verification line.
pub fn contains_k36_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K36_EXPECTED_LINE.len())
        .any(|window| window == K36_EXPECTED_LINE)
}

/// Guest `IPA` armed read-only for Stage-2 `L3` Copy-on-Write (`L1[1] -> L2[1] -> L3[0]`).
pub const K35_COW_IPA: u64 = 0x4020_0000;
/// Guest private stack `IPA` (`L1[1] -> L2[1] -> L3[1]`).
pub const K35_STACK_IPA: u64 = 0x4020_1000;
/// Second read-only snapshot `IPA` (`L1[1] -> L2[1] -> L3[2]`) enforcing `K35_DIRTY_BUDGET`.
pub const K35_BUDGET_IPA: u64 = 0x4020_2000;
/// First snapshot sentinel word at offset `+0` of the parent `4 KiB` frame.
pub const K35_BASE_WORD0: u64 = 0x4241_5345_534E_4150;
/// Second snapshot sentinel word at offset `+8` of the parent `4 KiB` frame.
pub const K35_BASE_WORD1: u64 = 0x534E_4150_5348_4F54;
/// Tail marker at offset `+4088` proving full `4 KiB` page copy on CoW split.
pub const K35_TAIL_MARKER: u64 = 0x4B33_3554_4149_4C35;
/// Mutation written by speculative Branch A onto its private CoW frame.
pub const K35_BRANCH_MUTATION: u64 = 0x434F_574D_5554_4135;
/// Dirty-page budget ceiling for speculative Branch A in K35.
pub const K35_DIRTY_BUDGET: u32 = 1;
/// Token returned in `x0` when Branch A exceeds `K35_DIRTY_BUDGET` and is evicted.
pub const K35_BUDGET_DENIED_TOKEN: u64 = 0x4B33_3542_4447_4554;
/// `HVC` immediate emitted by parent `VMID 1` after verifying snapshot immutability.
pub const K35_HVC_PARENT_OK: u16 = 0x0030;

/// Frame addresses defining the K35 Stage-2 `L3` Copy-on-Write map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K35CowStage2Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub base_pa: u64,
    pub stack_pa: u64,
}

/// Populates a Stage-2 CoW map with RO+X `L2[0]` code, RO+XN snapshot pages, and RW+XN stack.
pub fn build_stage2_k35_cow(
    spec: K35CowStage2Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let win_start = RAM_L2_BASE as u64;
    let win_end = (RAM_L2_BASE + RAM_L2_SIZE) as u64;
    if spec.l2_pa == 0
        || spec.l3_pa == 0
        || !spec.l2_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.l3_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.base_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.stack_pa.is_multiple_of(PAGE_SIZE as u64)
        || spec.l2_pa == spec.l3_pa
        || spec.base_pa == spec.stack_pa
    {
        return false;
    }
    if spec.base_pa < win_start
        || spec.base_pa >= win_end
        || spec.stack_pa < win_start
        || spec.stack_pa >= win_end
    {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[1] = table_desc(spec.l2_pa);
    l2.0[0] = s2_l2_block_ro(RAM_L2_BASE as u64, true);
    l2.0[1] = table_desc(spec.l3_pa);
    l3.0[0] = s2_l3_page(spec.base_pa, false, false);
    l3.0[1] = s2_l3_page(spec.stack_pa, true, false);
    l3.0[2] = s2_l3_page(spec.base_pa, false, false);
    true
}

/// Returns `true` when `dirty_pages` remains strictly below `budget`.
pub const fn k35_cow_budget_allows(dirty_pages: u32, budget: u32) -> bool {
    dirty_pages < budget
}

/// Measured facts printed on the K35 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K35BootSummary {
    pub cow_faults: u32,
    pub cow_rw_ok: bool,
    pub parent_sha_ok: bool,
    pub budget_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k35_line(summary: K35BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K35 cow_fault=");
    push_decimal(buf, &mut pos, summary.cow_faults as usize);
    push_bytes(buf, &mut pos, b" cow_rw=");
    push_bytes(
        buf,
        &mut pos,
        if summary.cow_rw_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" parent_sha=");
    push_bytes(
        buf,
        &mut pos,
        if summary.parent_sha_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" budget=");
    push_bytes(
        buf,
        &mut pos,
        if summary.budget_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K35 verification line.
pub fn contains_k35_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K35_EXPECTED_LINE.len())
        .any(|window| window == K35_EXPECTED_LINE)
}

/// `GICv2` `SGI` INTID fired from `pCPU 0` to wake `pCPU 1` for K34 vCPU migration.
pub const K34_IPI_SGI_ID: u32 = 3;

/// Keep at least three quanta of guest work and allow 100 ms for delayed timer delivery.
pub const fn k34_guest_work_ticks(freq: u64, quantum: u64) -> u64 {
    let minimum = quantum.saturating_mul(3);
    let window = freq.div_ceil(10);
    if minimum > window { minimum } else { window }
}

/// Wait for both handoff signals. An abort or deadline must work without an interrupt.
pub fn k34_wait_handoff(
    deadline: u64,
    mut sample: impl FnMut() -> (u64, bool, bool, bool),
) -> bool {
    // Bound the wait if the counter stops.
    for _ in 0..64_000_000 {
        let (now, aborted, ready, interrupt) = sample();
        if aborted || now >= deadline {
            return false;
        }
        if ready && interrupt {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}
/// `HVC` immediate emitted by the migrated K34 guest after resuming on `pCPU 1`.
pub const K34_HVC_MIGRATED_DONE: u16 = 0x002F;
/// Virtual `MPIDR_EL1` (`VMPIDR_EL2`) presenting `vCPU 0` across physical cores (`RES1[31]=1`).
pub const K34_VMPIDR_VCPU0: u64 = 0x8000_0000;
/// Base canary seed loaded into `x21..x26` inside the migrating K34 guest.
pub const K34_SEED: u64 = 0x4B33_3400_0000_0001;
/// Stack canary stored on the migrating K34 guest `SP_EL1` frame.
pub const K34_STACK_CANARY: u64 = 0x5354_414B_3334_4D49;
/// Private `VMID 1` secret written on `pCPU 0` and read back on `pCPU 1`.
pub const K34_PRIVATE_SECRET: u64 = 0x4D49_4752_4154_4534;

/// Returns `true` when K34 migrated strictly from `pCPU 0` to `pCPU 1`.
pub const fn k34_migration_cpus_valid(src_cpu: u32, dst_cpu: u32) -> bool {
    src_cpu == 0 && dst_cpu == 1
}

/// Returns `true` when virtual `MPIDR_EL1` matches `expected` before and after migration.
pub const fn k34_vmpidr_matches(before: u64, after: u64, expected: u64) -> bool {
    before == expected && after == expected
}

/// Measured facts printed on the K34 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K34BootSummary {
    pub src_cpu: u32,
    pub dst_cpu: u32,
    pub ipi_sgi: u32,
    pub ctx_ok: bool,
    pub vmpidr_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k34_line(summary: K34BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K34 migrate=");
    push_decimal(buf, &mut pos, summary.src_cpu as usize);
    push_bytes(buf, &mut pos, b"to");
    push_decimal(buf, &mut pos, summary.dst_cpu as usize);
    push_bytes(buf, &mut pos, b" ipi_sgi=");
    push_decimal(buf, &mut pos, summary.ipi_sgi as usize);
    push_bytes(buf, &mut pos, b" ctx_ok=");
    push_bytes(buf, &mut pos, if summary.ctx_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" vmpidr=");
    push_bytes(
        buf,
        &mut pos,
        if summary.vmpidr_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K34 verification line.
pub fn contains_k34_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K34_EXPECTED_LINE.len())
        .any(|window| window == K34_EXPECTED_LINE)
}

/// ARM PrimeCell `PL031` RTC base MMIO address on QEMU `virt`.
pub const PL031_BASE: usize = 0x0901_0000;
/// `PL031` Data Register offset (32-bit Unix epoch seconds).
pub const PL031_RTCDR: usize = 0x000;
/// `PL031` Match Register offset (alarm target seconds).
pub const PL031_RTCMR: usize = 0x004;
/// `PL031` Interrupt Mask Set/Clear register offset (bit 0).
pub const PL031_RTCIMSC: usize = 0x010;
/// `PL031` Raw Interrupt Status register offset (bit 0).
pub const PL031_RTCRIS: usize = 0x014;
/// `PL031` Masked Interrupt Status register offset (bit 0).
pub const PL031_RTCMIS: usize = 0x018;
/// `PL031` Interrupt Clear Register offset (bit 0).
pub const PL031_RTCICR: usize = 0x01C;
/// `PL031` Peripheral ID0 register offset (`ID1..ID3` follow at `+4`, `+8`, `+12`).
pub const PL031_PERIPH_ID0: usize = 0xFE0;
/// Expected packed PrimeCell `PL031` peripheral ID with revision nibble cleared (`0x0004_1031`).
pub const PL031_PERIPH_ID_EXPECTED: u32 = 0x0004_1031;
/// Mask clearing `PeriphID2[7:4]` silicon revision (`bits[23:20]`) while checking part, designer, and config.
pub const PL031_PERIPH_ID_MASK: u32 = 0xFF0F_FFFF;
/// Wired `GICv2` `SPI 2` INTID for the `PL031` RTC on QEMU `virt` (`32 + 2 = 34`).
pub const PL031_RTC_IRQ: u32 = 34;
/// Enable/clear bit for [`PL031_RTC_IRQ`] inside `GICD_*1` registers.
pub const PL031_RTC_IRQ_BIT: u32 = 1u32 << (PL031_RTC_IRQ - 32);
/// `GICD_IPRIORITYR8` offset (IRQs `32..=35`).
pub const GICD_IPRIORITYR8: usize = 0x420;
/// `GICD_ITARGETSR8` offset (IRQs `32..=35`).
pub const GICD_ITARGETSR8: usize = 0x820;
/// `GICD_ICFGR2` offset (IRQs `32..=47`).
pub const GICD_ICFGR2: usize = 0xC08;
/// Edge-trigger bit for [`PL031_RTC_IRQ`] inside `GICD_ICFGR2` (cleared for level-sensitive).
pub const PL031_RTC_ICFGR_EDGE_BIT: u32 = 1u32 << 5;
/// Floor Unix epoch seconds validating real wall-clock RTC readings (Nov 2023).
pub const K33_MIN_VALID_EPOCH: u32 = 1_700_000_000;
/// Guest `EL1` immutable executable code `IPA` mapped at `L1[1] -> L2[1] -> L3[0]`.
pub const K33_GUEST_CODE_IPA: u64 = 0x4020_0000;
/// Guest `EL1` writable non-executable stack `IPA` mapped at `L1[1] -> L2[1] -> L3[1]`.
pub const K33_GUEST_STACK_IPA: u64 = 0x4020_1000;
/// Byte offset of `adr x1, .` inside the relocatable K33 guest payload.
pub const K33_GUEST_RO_PROBE_OFFSET: u64 = 16;
/// `HVC` immediate emitted by the measured K33 guest after surviving the RO write trap.
pub const K33_HVC_MEASURED_OK: u16 = 0x002E;
/// Witness token passed into and echoed back from the measured K33 guest.
pub const K33_GUEST_WITNESS: u64 = 0x4D4E_4B33_5645_5249;
/// Domain-separation prefix hashed before guest metadata and code bytes.
pub const K33_MEASURE_DOMAIN_TAG: &[u8] = b"MN-K33-MEASURED-BOOT-V1";
/// Maximum relocatable K33 guest payload size supported without heap allocation.
pub const K33_MAX_IMAGE_BYTES: usize = 192;

/// Packs the four PrimeCell `PERIPH_ID0..3` byte registers into one `u32`.
pub const fn pl031_periph_id(id0: u32, id1: u32, id2: u32, id3: u32) -> u32 {
    (id0 & 0xFF) | ((id1 & 0xFF) << 8) | ((id2 & 0xFF) << 16) | ((id3 & 0xFF) << 24)
}

/// Returns `true` when `PERIPH_ID0..3` matches ARM PrimeCell `PL031` (any silicon revision).
pub const fn pl031_periph_id_valid(id0: u32, id1: u32, id2: u32, id3: u32) -> bool {
    (pl031_periph_id(id0, id1, id2, id3) & PL031_PERIPH_ID_MASK) == PL031_PERIPH_ID_EXPECTED
}

/// Returns `true` when `esr` describes a lower-EL Stage-2 L3 permission write Data Abort.
pub const fn is_k33_s2_l3_ro_write_fault(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_DABT_LOWER
        && (decode_esr_iss(esr) & ESR_DABT_WNR_BIT) != 0
        && (decode_esr_iss(esr) & ESR_DABT_DFSC_MASK) == ESR_DABT_DFSC_PERM_L3
}

/// Constant-time equality comparison for two `32`-byte `SHA-256` digests.
pub fn k33_ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Computes a domain-separated `SHA-256` measurement over a guest image and launch binding.
pub fn k33_measure_guest_image(vmid: u16, entry_ipa: u64, image: &[u8]) -> Option<[u8; 32]> {
    if image.is_empty() || image.len() > K33_MAX_IMAGE_BYTES {
        return None;
    }
    let mut buf = [0u8; 256];
    let mut pos = 0usize;
    let tag_len = K33_MEASURE_DOMAIN_TAG.len();
    buf[pos..pos + tag_len].copy_from_slice(K33_MEASURE_DOMAIN_TAG);
    pos += tag_len;
    buf[pos..pos + 2].copy_from_slice(&vmid.to_le_bytes());
    pos += 2;
    buf[pos..pos + 8].copy_from_slice(&entry_ipa.to_le_bytes());
    pos += 8;
    let len_bytes = (image.len() as u32).to_le_bytes();
    buf[pos..pos + 4].copy_from_slice(&len_bytes);
    pos += 4;
    buf[pos..pos + image.len()].copy_from_slice(image);
    pos += image.len();
    Some(sha256_bytes(&buf[..pos]))
}

/// Frame addresses defining the strict two-page `W^X` Stage-2 map for the K33 guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K33Stage2Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub code_pa: u64,
    pub stack_pa: u64,
}

/// Populates a strict two-page Stage-2 table mapping `code_pa` as `RO+X` and `stack_pa` as `RW+XN`.
pub fn build_stage2_k33_measured(
    spec: K33Stage2Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let win_start = RAM_L2_BASE as u64;
    let win_end = (RAM_L2_BASE + RAM_L2_SIZE) as u64;
    if spec.l2_pa == 0
        || spec.l3_pa == 0
        || !spec.l2_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.l3_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.code_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.stack_pa.is_multiple_of(PAGE_SIZE as u64)
        || spec.l2_pa == spec.l3_pa
        || spec.code_pa == spec.stack_pa
    {
        return false;
    }
    if spec.code_pa < win_start
        || spec.code_pa >= win_end
        || spec.stack_pa < win_start
        || spec.stack_pa >= win_end
    {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[1] = table_desc(spec.l2_pa);
    l2.0[1] = table_desc(spec.l3_pa);
    l3.0[0] = s2_l3_page(spec.code_pa, false, true);
    l3.0[1] = s2_l3_page(spec.stack_pa, true, false);
    true
}

/// Measured facts printed on the K33 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K33BootSummary {
    pub meas_sha_ok: bool,
    pub tamper_rej_ok: bool,
    pub code_ro_ok: bool,
    pub rtc_irq: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k33_line(summary: K33BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K33 meas_sha=");
    push_bytes(
        buf,
        &mut pos,
        if summary.meas_sha_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" tamper=");
    push_bytes(
        buf,
        &mut pos,
        if summary.tamper_rej_ok {
            b"rej"
        } else {
            b"err"
        },
    );
    push_bytes(buf, &mut pos, b" code_ro=");
    push_bytes(
        buf,
        &mut pos,
        if summary.code_ro_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" rtc_irq=");
    push_decimal(buf, &mut pos, summary.rtc_irq as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K33 verification line.
pub fn contains_k33_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K33_EXPECTED_LINE.len())
        .any(|window| window == K33_EXPECTED_LINE)
}

/// `HVC` immediate emitted by a K32 guest VM when its preempted loop completes.
pub const K32_HVC_VM_DONE: u16 = 0x002D;
/// Safety ceiling on total `CNTHP` `PPI 26` ticks processed during K32 scheduling.
pub const K32_MAX_TICKS: u32 = 64;

/// Allow up to three extra intervals while the first real timer tick is pending.
pub const fn k32_needs_tick(ticks: u32, extensions: u32) -> bool {
    ticks == 0 && extensions < 3
}
/// Base canary seed loaded into `x21..x26` inside K32 VM A (`VMID 1`).
pub const K32_VM_A_SEED: u64 = 0x4156_0001_0000_0000;
/// Base canary seed loaded into `x21..x26` inside K32 VM B (`VMID 2`).
pub const K32_VM_B_SEED: u64 = 0x4256_0002_0000_0000;
/// Secret value written and re-read by VM A at `K8_PRIVATE_IPA` (`VMID 1` only).
pub const K32_VM_A_SECRET: u64 = 0x4B33_3256_4D41_5345;
/// Stack canary stored on VM A's private `SP_EL1` frame across preemptions.
pub const K32_VM_A_STACK_CANARY: u64 = 0x5354_414B_3332_4131;
/// Stack canary stored on VM B's private `SP_EL1` frame across preemptions.
pub const K32_VM_B_STACK_CANARY: u64 = 0x5354_414B_3332_4232;
/// Byte size of [`K32VCpuCtx`] (`31` GPRs + `9` architectural system registers).
pub const K32_VCPU_CTX_SIZE: usize = 320;

/// Full `AArch64` `EL1` vCPU architectural context saved across `CNTHP` `PPI 26` preemption.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K32VCpuCtx {
    pub gprs: [u64; 31],
    pub sp_el1: u64,
    pub elr_el2: u64,
    pub spsr_el2: u64,
    pub vttbr_el2: u64,
    pub ttbr0_el1: u64,
    pub sctlr_el1: u64,
    pub vbar_el1: u64,
    pub mair_el1: u64,
    pub tcr_el1: u64,
}

impl K32VCpuCtx {
    /// Zero-initialized vCPU context slot.
    pub const EMPTY: Self = Self {
        gprs: [0; 31],
        sp_el1: 0,
        elr_el2: 0,
        spsr_el2: 0,
        vttbr_el2: 0,
        ttbr0_el1: 0,
        sctlr_el1: 0,
        vbar_el1: 0,
        mair_el1: 0,
        tcr_el1: 0,
    };

    /// Builds an initial `EL1h` vCPU context with masked `DAIF` and default `MAIR`/`TCR`.
    pub const fn init_el1(entry: u64, sp_el1: u64, vttbr_el2: u64, arg0: u64, arg1: u64) -> Self {
        let mut gprs = [0u64; 31];
        gprs[0] = arg0;
        gprs[1] = arg1;
        Self {
            gprs,
            sp_el1,
            elr_el2: entry,
            spsr_el2: SPSR_EL2_EL1H_DAIF,
            vttbr_el2,
            ttbr0_el1: 0,
            sctlr_el1: 0,
            vbar_el1: 0,
            mair_el1: MAIR_EL1_VALUE,
            tcr_el1: TCR_EL1_VALUE,
        }
    }
}

/// Measured facts printed on the K32 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K32BootSummary {
    pub sched_vms: usize,
    pub preempt_ok: bool,
    pub ctx_iso_ok: bool,
    pub vmid_iso_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k32_line(summary: K32BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K32 sched=");
    push_decimal(buf, &mut pos, summary.sched_vms);
    push_bytes(buf, &mut pos, b" preempt=");
    push_bytes(
        buf,
        &mut pos,
        if summary.preempt_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" ctx_iso=");
    push_bytes(
        buf,
        &mut pos,
        if summary.ctx_iso_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" vmid_iso=");
    push_bytes(
        buf,
        &mut pos,
        if summary.vmid_iso_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K32 verification line.
pub fn contains_k32_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K32_EXPECTED_LINE.len())
        .any(|window| window == K32_EXPECTED_LINE)
}

/// `SMMU_IDR0.ST_LEVEL` field shift (`bits[28:27]`).
pub const SMMU_IDR0_ST_LEVEL_SHIFT: u32 = 27;
/// `SMMU_IDR0.ST_LEVEL` value indicating 2-level Stream Table support (`0b01`).
pub const SMMU_IDR0_ST_LEVEL_2LVL: u32 = 0b01;
/// `SMMU_STRTAB_BASE_CFG.FMT` bit selecting the 2-level Stream Table (`0b01` at bit `16`).
pub const SMMU_STRTAB_FMT_2LEVEL: u32 = 1 << 16;
/// `SMMU_STRTAB_BASE_CFG.SPLIT` exponent (`2^6 = 64` STEs per `4 KiB` L2 table).
pub const SMMU_STRTAB_SPLIT_6: u32 = 6;
/// K31 2-level Stream Table size exponent (`2^8 = 256` StreamIDs = `4` L1STDs).
pub const K31_STRTAB_LOG2SIZE: u32 = 8;
/// `L1STD.Span` encoding covering a full `64`-STE L2 table (`2^(7 - 1) = 64`).
pub const K31_L1STD_SPAN_64: u32 = 7;
/// `CMD_TLBI_NH_VA` opcode invalidating one Stage-1 `4 KiB` IOVA page.
pub const SMMU_CMD_OP_TLBI_NH_VA: u64 = 0x12;
/// Second non-zero `ASID` installed during the K31 live Stage-1 context switch.
pub const K31_SMMU_ASID_B: u16 = 9;
/// Non-identity Stage-1 DMA `IOVA` mapped to `buf2_pa` in `ASID 9` (`L3[259]`).
pub const K31_S1_BUF2_IOVA: u64 = 0x0000_0000_0010_3000;

/// Returns `true` when `SMMU_IDR0` advertises 2-level Stream Table support.
pub const fn smmu_supports_2level_strtab(idr0: u32) -> bool {
    ((idr0 >> SMMU_IDR0_ST_LEVEL_SHIFT) & 0x3) == SMMU_IDR0_ST_LEVEL_2LVL
}

/// Formats `SMMU_STRTAB_BASE_CFG` for a 2-level Stream Table (`FMT = 0b01`).
pub const fn smmu_strtab_cfg_2level(log2size: u32, split: u32) -> Option<u32> {
    if (split != 6 && split != 8 && split != 10) || log2size <= split || log2size > 32 {
        return None;
    }
    Some(SMMU_STRTAB_FMT_2LEVEL | (split << 6) | log2size)
}

/// Formats a valid `8`-byte `L1STD` descriptor pointing to `l2_pa` with `2^(span - 1)` STEs.
pub const fn smmu_l1std_valid(l2_pa: u64, span: u32) -> Option<u64> {
    if span == 0
        || span > 11
        || l2_pa == 0
        || !l2_pa.is_multiple_of(64)
        || (l2_pa & !0x000F_FFFF_FFFF_FFC0) != 0
    {
        return None;
    }
    Some(l2_pa | (span as u64))
}

/// Frame addresses defining a Stage-1 `SMMUv3` two-page DMA IOVA map in K31.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K31SmmuS1Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub ring_iova: u64,
    pub ring_pa: u64,
    pub buf_iova: u64,
    pub buf_pa: u64,
}

/// Populates a non-identity `4 KiB` Stage-1 table mapping `spec.ring_iova -> spec.ring_pa`
/// and `spec.buf_iova -> spec.buf_pa` (unprivileged RW, `PXN`, `UXN`, `nG`).
pub fn build_stage1_smmu_dma_iova_pair(
    spec: K31SmmuS1Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let page = PAGE_SIZE as u64;
    let max_iova = RAM_L2_SIZE as u64;
    if !spec.l2_pa.is_multiple_of(page)
        || !spec.l3_pa.is_multiple_of(page)
        || !spec.ring_iova.is_multiple_of(page)
        || !spec.ring_pa.is_multiple_of(page)
        || !spec.buf_iova.is_multiple_of(page)
        || !spec.buf_pa.is_multiple_of(page)
        || spec.ring_iova >= max_iova
        || spec.buf_iova >= max_iova
        || spec.ring_iova == spec.buf_iova
        || spec.ring_pa == spec.buf_pa
    {
        return false;
    }
    let ring_idx = (spec.ring_iova / page) as usize;
    let buf_idx = (spec.buf_iova / page) as usize;
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[0] = table_desc(spec.l2_pa);
    l2.0[0] = table_desc(spec.l3_pa);
    l3.0[ring_idx] = l3_el0_data_desc(spec.ring_pa);
    l3.0[buf_idx] = l3_el0_data_desc(spec.buf_pa);
    true
}

/// Measured facts printed on the K31 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K31BootSummary {
    pub strtab_2lvl_ok: bool,
    pub tlbi_va_fault: u8,
    pub asid_sw: u16,
    pub s1_dma2: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k31_line(summary: K31BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K31 strtab=");
    push_bytes(
        buf,
        &mut pos,
        if summary.strtab_2lvl_ok {
            b"2lvl"
        } else {
            b"err"
        },
    );
    push_bytes(buf, &mut pos, b" tlbi_va=");
    push_decimal(buf, &mut pos, summary.tlbi_va_fault as usize);
    push_bytes(buf, &mut pos, b" asid_sw=");
    push_decimal(buf, &mut pos, summary.asid_sw as usize);
    push_bytes(buf, &mut pos, b" s1_dma2=");
    push_decimal(buf, &mut pos, summary.s1_dma2 as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K31 verification line.
pub fn contains_k31_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K31_EXPECTED_LINE.len())
        .any(|window| window == K31_EXPECTED_LINE)
}

/// `SMMUv3` `STE` word 0 encoding with `V = 1` and `Config = 0b101` (Stage-1 translate, Stage-2 bypass).
pub const SMMU_STE_S1_CONFIG_W0: u64 = 1 | (0b101 << 1);
/// `SMMUv3` `STE` word 1 default for Stage-1: `S1DSS=0b10`, `S1CIR=WB`, `S1COR=WB`, `S1CSH=ISH` (`S1STALLD=0` for terminate-only `STALL_MODEL`).
pub const SMMU_STE_S1_W1_DEFAULT: u64 = 0b10 | (0b01 << 2) | (0b01 << 4) | (0b11 << 6);
/// Illegal `CMDQ` opcode (`0x00`) triggering `CERROR_ILL` (`1`) and `SMMU_GERROR.CMDQ_ERR`.
pub const SMMU_CMD_OP_ILLEGAL: u64 = 0x00;
/// `CMD_CFGI_CD` opcode invalidating a cached Context Descriptor.
pub const SMMU_CMD_OP_CFGI_CD: u64 = 0x05;
/// `CMD_TLBI_NH_ASID` opcode invalidating Stage-1 TLB entries by `ASID`.
pub const SMMU_CMD_OP_TLBI_NH_ASID: u64 = 0x11;
/// `SMMU_CMDQ_CONS.CERROR` code indicating an illegal command (`1`).
pub const SMMU_CERROR_ILL: u32 = 1;
/// `SMMU_GERROR.CMDQ_ERR` active error bit (`bit 0`).
pub const SMMU_GERROR_CMDQ_ERR: u32 = 1;
/// QEMU `virt` DTB `smmuv3@9050000` `gerror` `GICv2` INTID (`SPI 0x4d` = `32 + 77 = 109`).
pub const SMMU_GERROR_IRQ: u32 = 109;
/// Bit mask for [`SMMU_GERROR_IRQ`] inside `GICD_*3` registers (`bit 13`).
pub const SMMU_GERROR_IRQ_BIT: u32 = 1u32 << (SMMU_GERROR_IRQ - 96);
/// Edge-triggered bit for [`SMMU_GERROR_IRQ`] inside `GICD_ICFGR6` (`bit 27`).
pub const SMMU_GERROR_ICFGR_EDGE_BIT: u32 = 1u32 << (((SMMU_GERROR_IRQ - 96) * 2) + 1);
/// Non-zero `ASID` programmed into the K30 `SMMUv3` Stage-1 Context Descriptor.
pub const K30_SMMU_ASID: u16 = 7;
/// Non-identity Stage-1 DMA `IOVA` mapped to `ring_pa` (`L3[256]`).
pub const K30_S1_RING_IOVA: u64 = 0x0000_0000_0010_0000;
/// Non-identity Stage-1 DMA `IOVA` mapped to `buf_pa` (`L3[257]`).
pub const K30_S1_BUF_IOVA: u64 = 0x0000_0000_0010_1000;
/// Unmapped Stage-1 DMA `IOVA` triggering a Stage-1 (`S2=0`) `F_TRANSLATION` fault (`L3[258]`).
pub const K30_S1_UNMAPPED_IOVA: u64 = 0x0000_0000_0010_2000;

/// `64`-byte ARM `SMMUv3` Context Descriptor (`CD`, `ARM IHI 0070G` Section 5.4).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmmuCd(pub [u64; 8]);

impl SmmuCd {
    /// Builds an AArch64 `4 KiB` Stage-1 Context Descriptor (`T0SZ=25`, `IPS=40-bit`, `AA64=1`, `R=1`, `A=1`).
    pub const fn stage1_4k(asid: u16, ttb0_pa: u64) -> Option<Self> {
        if !ttb0_pa.is_multiple_of(4096) || (ttb0_pa & !0x000F_FFFF_FFFF_F000) != 0 {
            return None;
        }
        let w0 = 25u64
            | (0b01u64 << 8)
            | (0b01u64 << 10)
            | (0b11u64 << 12)
            | (25u64 << 16)
            | (0b10u64 << 22)
            | (1u64 << 30)
            | (1u64 << 31)
            | (0b010u64 << 32)
            | (1u64 << 41)
            | (1u64 << 45)
            | (1u64 << 46)
            | ((asid as u64) << 48);
        Some(Self([w0, ttb0_pa, 0, MAIR_EL1_VALUE, 0, 0, 0, 0]))
    }
}

/// Frame addresses defining the non-identity Stage-1 `SMMUv3` DMA map in K30.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K30SmmuS1Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub ring_pa: u64,
    pub buf_pa: u64,
}

/// Populates a non-identity `4 KiB` Stage-1 table mapping `K30_S1_RING_IOVA -> ring_pa` and
/// `K30_S1_BUF_IOVA -> buf_pa` (unprivileged RW, `PXN`, `UXN`, `nG`), leaving `K30_S1_UNMAPPED_IOVA` unmapped.
pub fn build_stage1_smmu_dma_iova(
    spec: K30SmmuS1Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    if !spec.l2_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.l3_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.ring_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.buf_pa.is_multiple_of(PAGE_SIZE as u64)
        || spec.ring_pa == spec.buf_pa
    {
        return false;
    }
    let ring_idx = (K30_S1_RING_IOVA / PAGE_SIZE as u64) as usize;
    let buf_idx = (K30_S1_BUF_IOVA / PAGE_SIZE as u64) as usize;
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[0] = table_desc(spec.l2_pa);
    l2.0[0] = table_desc(spec.l3_pa);
    l3.0[ring_idx] = l3_el0_data_desc(spec.ring_pa);
    l3.0[buf_idx] = l3_el0_data_desc(spec.buf_pa);
    true
}

/// Measured facts printed on the K30 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K30BootSummary {
    pub s1_dma: u32,
    pub s1_fault: u8,
    pub gerr_irq: u32,
    pub cmdq_rec_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k30_line(summary: K30BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K30 s1_dma=");
    push_decimal(buf, &mut pos, summary.s1_dma as usize);
    push_bytes(buf, &mut pos, b" s1_fault=");
    push_decimal(buf, &mut pos, summary.s1_fault as usize);
    push_bytes(buf, &mut pos, b" gerr_irq=");
    push_decimal(buf, &mut pos, summary.gerr_irq as usize);
    push_bytes(buf, &mut pos, b" cmdq_rec=");
    push_bytes(
        buf,
        &mut pos,
        if summary.cmdq_rec_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K30 verification line.
pub fn contains_k30_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K30_EXPECTED_LINE.len())
        .any(|window| window == K30_EXPECTED_LINE)
}

/// Hardware `GICv2` SGI #2 waking the concurrent App VM on `pCPU 1` in K29.
pub const K29_IPI_SGI_ID: u32 = 2;
/// Dedicated `SMMUv3` Stage-2 `VMID` for `STE[8]`, distinct from Driver VM (`1`) and App VM (`2`).
pub const K29_SMMU_VMID: u16 = 3;
/// `HVC` immediate signaling that the App VM on `pCPU 1` is ready with IRQs unmasked.
pub const K29_HVC_APP_READY: u16 = 0x0029;
/// `HVC` immediate used by the Driver VM on `pCPU 0` to send the entropy digest and fire `SGI #2`.
pub const K29_HVC_IPC_SEND: u16 = 0x002A;
/// `HVC` immediate used by the App VM on `pCPU 1` to receive the entropy digest from `CapRing`.
pub const K29_HVC_IPC_RECV: u16 = 0x002B;
/// `HVC` immediate used by both K29 VMs to exit cleanly back to `EL2`.
pub const K29_HVC_EXIT: u16 = 0x002C;

/// Builds an ARMv8 Stage-2 Level-2 `2 MiB` Device-nGnRnE read-write execute-never block descriptor.
pub const fn s2_l2_device_block(pa: u64) -> u64 {
    (pa & 0x0000_FFFF_FFE0_0000)
        | DESC_VALID
        | DESC_AF
        | (0b11u64 << 6)
        | DESC_SH_INNER
        | (0b10u64 << 53)
}

/// Populates the K29 App VM Stage-2 map exposing RAM and ONLY the `2 MiB` `GICV` device block,
/// leaving `PCIE_MMIO_BAR_BASE` (`0x1000_0000`) and `SMMU_BASE` (`0x0905_0000`) unmapped.
pub fn build_stage2_app_no_pcie(
    l1: &mut PageTable,
    l2_dev: &mut PageTable,
    l2_dev_pa: u64,
) -> bool {
    if !l2_dev_pa.is_multiple_of(PAGE_SIZE as u64) {
        return false;
    }
    let gicv_l2_idx = (GICV_BASE as u64 / S2_L2_BLOCK_SIZE) as usize;
    if gicv_l2_idx >= 512 {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2_dev = PageTable::EMPTY;
    l1.0[0] = table_desc(l2_dev_pa);
    l1.0[1] = s2_l1_block(0x4000_0000, false, true);
    l2_dev.0[gicv_l2_idx] = s2_l2_device_block((gicv_l2_idx as u64) * S2_L2_BLOCK_SIZE);
    true
}

/// Measured facts printed on the K29 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K29BootSummary {
    pub drv_app_smp: usize,
    pub ipi_wake: u32,
    pub xvm_dma: u32,
    pub bar_iso_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k29_line(summary: K29BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K29 drv_app_smp=");
    push_decimal(buf, &mut pos, summary.drv_app_smp);
    push_bytes(buf, &mut pos, b" ipi_wake=");
    push_decimal(buf, &mut pos, summary.ipi_wake as usize);
    push_bytes(buf, &mut pos, b" xvm_dma=");
    push_decimal(buf, &mut pos, summary.xvm_dma as usize);
    push_bytes(buf, &mut pos, b" bar_iso=");
    push_bytes(
        buf,
        &mut pos,
        if summary.bar_iso_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K29 verification line.
pub fn contains_k29_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K29_EXPECTED_LINE.len())
        .any(|window| window == K29_EXPECTED_LINE)
}

/// QEMU `virt` `GICv2M` MSI frame MMIO base address (`v2m@8020000`).
pub const GICV2M_BASE: usize = 0x0802_0000;
/// `GICv2M` `MSI_TYPER` register offset describing supported SPI range.
pub const GICV2M_MSI_TYPER: usize = 0x008;
/// `GICv2M` `MSI_SETSPI_NS` doorbell register offset.
pub const GICV2M_MSI_SETSPI_NS: usize = 0x040;
/// Expected `GICv2M` SPI allocated for `virtio-rng-pci` queue 0 MSI-X vector 0.
pub const K28_MSIX_SPI: u32 = 80;
/// Bit mask for [`K28_MSIX_SPI`] inside `GICD_*2` registers (`bit 16`).
pub const K28_MSIX_SPI_BIT: u32 = 1u32 << (K28_MSIX_SPI - 64);
/// `GICD_ISENABLER2` offset (IRQs `64..=95`).
pub const GICD_ISENABLER2: usize = 0x108;
/// `GICD_ICENABLER2` offset (IRQs `64..=95`).
pub const GICD_ICENABLER2: usize = 0x188;
/// `GICD_ICPENDR2` offset (IRQs `64..=95`).
pub const GICD_ICPENDR2: usize = 0x288;
/// `GICD_IPRIORITYR20` offset (IRQs `80..=83`).
pub const GICD_IPRIORITYR20: usize = 0x450;
/// `GICD_ITARGETSR20` offset (IRQs `80..=83`).
pub const GICD_ITARGETSR20: usize = 0x850;
/// `GICD_ICFGR5` offset (IRQs `80..=95`).
pub const GICD_ICFGR5: usize = 0xC14;
/// Edge-triggered bit for [`K28_MSIX_SPI`] inside `GICD_ICFGR5` (`bit 1`).
pub const K28_MSIX_ICFGR_EDGE_BIT: u32 = 1u32 << (((K28_MSIX_SPI - 80) * 2) + 1);
/// QEMU `virt` DTB `smmuv3@9050000` `cmdq-sync` `GICv2` INTID (`SPI 0x4c` = `32 + 76 = 108`).
pub const SMMU_CMDQ_SYNC_IRQ: u32 = 108;
/// Bit mask for [`SMMU_CMDQ_SYNC_IRQ`] inside `GICD_*3` registers (`bit 12`).
pub const SMMU_CMDQ_SYNC_IRQ_BIT: u32 = 1u32 << (SMMU_CMDQ_SYNC_IRQ - 96);
/// `GICD_IPRIORITYR27` offset (IRQs `108..=111`).
pub const GICD_IPRIORITYR27: usize = 0x46C;
/// `GICD_ITARGETSR27` offset (IRQs `108..=111`).
pub const GICD_ITARGETSR27: usize = 0x86C;
/// Edge-triggered bit for [`SMMU_CMDQ_SYNC_IRQ`] inside `GICD_ICFGR6` (`bit 25`).
pub const SMMU_CMDQ_SYNC_ICFGR_EDGE_BIT: u32 = 1u32 << (((SMMU_CMDQ_SYNC_IRQ - 96) * 2) + 1);
/// `CMD_SYNC` `CS = SIG_IRQ` (`0b01` at bits `[13:12]`).
pub const SMMU_CMD_SYNC_CS_SIG_IRQ: u64 = 1u64 << 12;
/// PCI Command `INTx` Disable bit (`bit 10`).
pub const PCI_CMD_INTX_DISABLE_BIT: u16 = 1 << 10;
/// PCI capability ID for `MSI-X` (`0x11`).
pub const PCI_CAP_ID_MSIX: u8 = 0x11;
/// `MSI-X` Message Control Enable bit (bit `31` of capability word 0).
pub const PCI_MSIX_CTRL_ENABLE_BIT: u32 = 1u32 << 31;
/// `MSI-X` Message Control Function Mask bit (bit `30` of capability word 0).
pub const PCI_MSIX_CTRL_FMASK_BIT: u32 = 1u32 << 30;
/// GPEX 32-bit PCIe MMIO address assigned to the `MSI-X` table BAR when separate from common BAR.
pub const PCIE_MSIX_BAR_BASE: u32 = 0x1010_0000;
/// VirtIO PCI common config offset: `msix_config` vector.
pub const VIRTIO_PCI_COMMON_MSIX_CONFIG: usize = 0x10;
/// VirtIO PCI common config offset: `queue_msix_vector`.
pub const VIRTIO_PCI_COMMON_Q_MSIX_VEC: usize = 0x1A;
/// VirtIO sentinel disabling MSI-X vector routing.
pub const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;
/// Remapped `IOVA` page (`L3` slot `511`) backed by [`GICV2M_BASE`] inside `SMMUv3` Stage-2.
pub const K28_MSI_IOVA: u64 = 0x0000_0000_401F_F000;

/// Extracts the base SPI INTID from `GICv2M` `MSI_TYPER[25:16]`.
pub const fn gicv2m_base_spi(typer: u32) -> u32 {
    (typer >> 16) & 0x03FF
}

/// Extracts the number of implemented SPI INTIDs from `GICv2M` `MSI_TYPER[9:0]`.
pub const fn gicv2m_num_spis(typer: u32) -> u32 {
    typer & 0x03FF
}

/// Returns `true` when `spi` falls inside the `GICv2M` SPI window reported by `typer`.
pub const fn gicv2m_spi_valid(typer: u32, spi: u32) -> bool {
    let base = gicv2m_base_spi(typer);
    let num = gicv2m_num_spis(typer);
    num > 0 && base >= 32 && spi >= base && (spi - base) < num
}

/// Parsed PCIe `MSI-X` capability header (`CapID = 0x11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciMsixCap {
    pub cap_offset: usize,
    pub table_size: u16,
    pub table_bir: u8,
    pub table_offset: u32,
}

impl PciMsixCap {
    /// Parses `MSI-X` capability words `0` and `1` at PCI config offset `cap_offset`.
    pub const fn parse(cap_offset: usize, w0: u32, w1: u32) -> Option<Self> {
        let cap_id = (w0 & 0xFF) as u8;
        let bir = (w1 & 0x07) as u8;
        if cap_id != PCI_CAP_ID_MSIX
            || cap_offset < 0x40
            || cap_offset > 0xF4
            || !cap_offset.is_multiple_of(4)
            || bir >= 6
        {
            return None;
        }
        let table_size = (((w0 >> 16) & 0x07FF) as u16) + 1;
        let table_offset = w1 & !0x07;
        Some(Self {
            cap_offset,
            table_size,
            table_bir: bir,
            table_offset,
        })
    }
}

/// Builds an ARMv8 Stage-2 Level-3 `4 KiB` Device-nGnRnE read-write execute-never page descriptor.
pub const fn s2_l3_device_page(pa: u64) -> u64 {
    (pa & 0x0000_FFFF_FFFF_F000)
        | DESC_TABLE_OR_PAGE
        | DESC_AF
        | (0b11u64 << 6)
        | DESC_SH_INNER
        | (0b10u64 << 53)
}

/// Frame addresses defining the strict three-page `SMMUv3` Stage-2 map with remapped `GICv2M` doorbell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K28SmmuMsiSpec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub ring_pa: u64,
    pub buf_pa: u64,
    pub msi_iova: u64,
    pub msi_pa: u64,
}

/// Populates a strict least-privilege `4 KiB` Stage-2 table mapping only `ring_pa` (RW),
/// `buf_pa` (RW), and `msi_iova -> msi_pa` (Device RW XN) with zero direct MMIO blocks.
pub fn build_stage2_smmu_l3_msi(
    spec: K28SmmuMsiSpec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let win_start = RAM_L2_BASE as u64;
    let win_end = (RAM_L2_BASE + RAM_L2_SIZE) as u64;
    if !spec.l2_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.l3_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.ring_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.buf_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.msi_iova.is_multiple_of(PAGE_SIZE as u64)
        || !spec.msi_pa.is_multiple_of(PAGE_SIZE as u64)
    {
        return false;
    }
    if spec.ring_pa < win_start
        || spec.ring_pa >= win_end
        || spec.buf_pa < win_start
        || spec.buf_pa >= win_end
        || spec.msi_iova < win_start
        || spec.msi_iova >= win_end
    {
        return false;
    }
    if spec.ring_pa == spec.buf_pa || spec.ring_pa == spec.msi_iova || spec.buf_pa == spec.msi_iova
    {
        return false;
    }
    let ring_idx = ((spec.ring_pa - win_start) / PAGE_SIZE as u64) as usize;
    let buf_idx = ((spec.buf_pa - win_start) / PAGE_SIZE as u64) as usize;
    let msi_idx = ((spec.msi_iova - win_start) / PAGE_SIZE as u64) as usize;
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[1] = table_desc(spec.l2_pa);
    l2.0[0] = table_desc(spec.l3_pa);
    l3.0[ring_idx] = s2_l3_page(spec.ring_pa, true, false);
    l3.0[buf_idx] = s2_l3_page(spec.buf_pa, true, false);
    l3.0[msi_idx] = s2_l3_device_page(spec.msi_pa);
    true
}

/// Measured facts printed on the K28 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K28BootSummary {
    pub msix_spi: u32,
    pub msi_remap_ok: bool,
    pub pci_dma: u32,
    pub sync_irq: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k28_line(summary: K28BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K28 msix_spi=");
    push_decimal(buf, &mut pos, summary.msix_spi as usize);
    push_bytes(buf, &mut pos, b" msi_remap=");
    push_bytes(
        buf,
        &mut pos,
        if summary.msi_remap_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" pci_dma=");
    push_decimal(buf, &mut pos, summary.pci_dma as usize);
    push_bytes(buf, &mut pos, b" sync_irq=");
    push_decimal(buf, &mut pos, summary.sync_irq as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K28 verification line.
pub fn contains_k28_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K28_EXPECTED_LINE.len())
        .any(|window| window == K28_EXPECTED_LINE)
}

/// `SMMU_IRQ_CTRL` wired interrupt enable register offset.
pub const SMMU_IRQ_CTRL: usize = 0x0050;
/// `SMMU_IRQ_CTRLACK` wired interrupt acknowledge register offset.
pub const SMMU_IRQ_CTRLACK: usize = 0x0054;
/// `SMMU_IRQ_CTRL.GERROR_IRQEN` bit (`bit 0`).
pub const SMMU_IRQ_CTRL_GERROR_IRQEN: u32 = 1 << 0;
/// `SMMU_IRQ_CTRL.EVENTQ_IRQEN` bit (`bit 2`).
pub const SMMU_IRQ_CTRL_EVENTQ_IRQEN: u32 = 1 << 2;
/// Combined `GERROR_IRQEN | EVENTQ_IRQEN` mask.
pub const SMMU_IRQ_CTRL_MASK: u32 = SMMU_IRQ_CTRL_GERROR_IRQEN | SMMU_IRQ_CTRL_EVENTQ_IRQEN;
/// QEMU `virt` DTB `smmuv3@9050000` `eventq` `GICv2` INTID (`SPI 0x4a` = `32 + 74 = 106`).
pub const SMMU_EVENTQ_IRQ: u32 = 106;
/// Bit mask for [`SMMU_EVENTQ_IRQ`] inside `GICD_*3` registers (`bit 10`).
pub const SMMU_EVENTQ_IRQ_BIT: u32 = 1u32 << (SMMU_EVENTQ_IRQ - 96);
/// `GICD_ISENABLER3` offset (IRQs `96..=127`).
pub const GICD_ISENABLER3: usize = 0x10C;
/// `GICD_ICENABLER3` offset (IRQs `96..=127`).
pub const GICD_ICENABLER3: usize = 0x18C;
/// `GICD_ICPENDR3` offset (IRQs `96..=127`).
pub const GICD_ICPENDR3: usize = 0x28C;
/// `GICD_IPRIORITYR26` offset (IRQs `104..=107`).
pub const GICD_IPRIORITYR26: usize = 0x468;
/// `GICD_ITARGETSR26` offset (IRQs `104..=107`).
pub const GICD_ITARGETSR26: usize = 0x868;
/// `GICD_ICFGR6` offset (IRQs `96..=111`).
pub const GICD_ICFGR6: usize = 0xC18;
/// Edge-triggered bit for [`SMMU_EVENTQ_IRQ`] inside `GICD_ICFGR6` (`bit 21`).
pub const SMMU_EVENTQ_ICFGR_EDGE_BIT: u32 = 1u32 << (((SMMU_EVENTQ_IRQ - 96) * 2) + 1);

/// Returns `true` when `SMMU_IRQ_CTRLACK` confirms all bits in `mask`.
pub const fn smmu_irq_ctrl_acked(ack: u32, mask: u32) -> bool {
    (ack & mask) == mask
}

/// Measured facts printed on the K27 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K27BootSummary {
    pub smmu_irq: u32,
    pub preempt_ok: bool,
    pub fault_code: u8,
    pub quarantine_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k27_line(summary: K27BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K27 smmu_irq=");
    push_decimal(buf, &mut pos, summary.smmu_irq as usize);
    push_bytes(buf, &mut pos, b" preempt=");
    push_bytes(
        buf,
        &mut pos,
        if summary.preempt_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" fault=");
    push_decimal(buf, &mut pos, summary.fault_code as usize);
    push_bytes(buf, &mut pos, b" quarantine=");
    push_bytes(
        buf,
        &mut pos,
        if summary.quarantine_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K27 verification line.
pub fn contains_k27_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K27_EXPECTED_LINE.len())
        .any(|window| window == K27_EXPECTED_LINE)
}

/// `SMMU_GERROR` global error status register offset.
pub const SMMU_GERROR: usize = 0x0060;
/// `SMMU_GERRORN` global error acknowledge register offset.
pub const SMMU_GERRORN: usize = 0x0064;
/// ARM `SMMUv3` `F_PERMISSION` event code (`0x13`, decimal `19`).
pub const SMMU_EVT_F_PERMISSION: u8 = 0x13;
/// Sentinel written into the Stage-2 `S2AP=RO` `4 KiB` DMA test frame.
pub const K26_RO_SENTINEL: u64 = 0x524F_494F_4D4D_5526;
/// Byte length used for fault-injection DMA writes in K26.
pub const K26_FAULT_DMA_LEN: u32 = 8;

/// Builds an ARMv8 Stage-2 Level-3 `4 KiB` Normal page descriptor.
pub const fn s2_l3_page(pa: u64, writable: bool, executable: bool) -> u64 {
    let ap = if writable { 0b11u64 << 6 } else { 0b01u64 << 6 };
    let xn = if executable { 0 } else { 0b10u64 << 53 };
    (pa & 0x0000_FFFF_FFFF_F000)
        | DESC_TABLE_OR_PAGE
        | DESC_AF
        | (0b1111 << 2)
        | ap
        | DESC_SH_INNER
        | xn
}

/// Computes the ring-buffer slot index for a wrapped `SMMUv3` queue pointer.
pub const fn smmu_queue_slot(index: u32, log2size: u32) -> usize {
    (index & ((1u32 << log2size) - 1)) as usize
}

/// Returns the bitmask of unacknowledged `SMMUv3` global errors (`GERROR ^ GERRORN`).
pub const fn smmu_gerror_active(gerror: u32, gerrorn: u32) -> u32 {
    gerror ^ gerrorn
}

/// Frame addresses defining the strict three-page `SMMUv3` Stage-2 map in K26.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K26SmmuL3Spec {
    pub l2_pa: u64,
    pub l3_pa: u64,
    pub ring_pa: u64,
    pub buf_pa: u64,
    pub ro_pa: u64,
}

/// Populates a strict least-privilege `4 KiB` Stage-2 table mapping only `ring_pa` (RW),
/// `buf_pa` (RW), and `ro_pa` (RO) with zero MMIO and all other pages unmapped.
pub fn build_stage2_smmu_l3_strict(
    spec: K26SmmuL3Spec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    let win_start = RAM_L2_BASE as u64;
    let win_end = (RAM_L2_BASE + RAM_L2_SIZE) as u64;
    if !spec.l2_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.l3_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.ring_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.buf_pa.is_multiple_of(PAGE_SIZE as u64)
        || !spec.ro_pa.is_multiple_of(PAGE_SIZE as u64)
    {
        return false;
    }
    if spec.ring_pa < win_start
        || spec.ring_pa >= win_end
        || spec.buf_pa < win_start
        || spec.buf_pa >= win_end
        || spec.ro_pa < win_start
        || spec.ro_pa >= win_end
    {
        return false;
    }
    if spec.ring_pa == spec.buf_pa || spec.ring_pa == spec.ro_pa || spec.buf_pa == spec.ro_pa {
        return false;
    }
    let ring_idx = ((spec.ring_pa - win_start) / PAGE_SIZE as u64) as usize;
    let buf_idx = ((spec.buf_pa - win_start) / PAGE_SIZE as u64) as usize;
    let ro_idx = ((spec.ro_pa - win_start) / PAGE_SIZE as u64) as usize;
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;
    l1.0[1] = table_desc(spec.l2_pa);
    l2.0[0] = table_desc(spec.l3_pa);
    l3.0[ring_idx] = s2_l3_page(spec.ring_pa, true, false);
    l3.0[buf_idx] = s2_l3_page(spec.buf_pa, true, false);
    l3.0[ro_idx] = s2_l3_page(spec.ro_pa, false, false);
    true
}

/// Measured facts printed on the K26 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K26BootSummary {
    pub dma_l3: u32,
    pub f_perm: u8,
    pub f_kern: u8,
    pub evq_drain_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k26_line(summary: K26BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K26 dma_l3=");
    push_decimal(buf, &mut pos, summary.dma_l3 as usize);
    push_bytes(buf, &mut pos, b" f_perm=");
    push_decimal(buf, &mut pos, summary.f_perm as usize);
    push_bytes(buf, &mut pos, b" f_kern=");
    push_decimal(buf, &mut pos, summary.f_kern as usize);
    push_bytes(buf, &mut pos, b" evq_drain=");
    push_bytes(
        buf,
        &mut pos,
        if summary.evq_drain_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K26 verification line.
pub fn contains_k26_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K26_EXPECTED_LINE.len())
        .any(|window| window == K26_EXPECTED_LINE)
}

/// Unmapped Stage-2 IPA mapped in Guest Stage-1 to simulate a Driver VM crash fault in K25.
pub const K25_CRASH_IPA: u64 = 0x0000_0000_8700_0000;
/// Exit token returned to `EL2` when Driver VM Generation 1 crashes on [`K25_CRASH_IPA`].
pub const K25_CRASH_EXIT_CODE: u64 = 0xDEAD_0025;
/// `HVC` immediate used by Driver VM Generation 1 to send an entropy digest over `CapRing`.
pub const K25_HVC_IPC_SEND: u16 = 0x0025;
/// `HVC` immediate used by Driver VM Generation 2 to receive the relayed entropy digest.
pub const K25_HVC_IPC_RECV: u16 = 0x0026;
/// Byte offset inside `ring_pa` storing [`K25GuestCfg`].
pub const K25_GUEST_CFG_OFFSET: usize = 0x300;

/// Shared hypervisor-to-driver-VM configuration block written at `ring_pa + K25_GUEST_CFG_OFFSET`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K25GuestCfg {
    pub common_base: u64,
    pub notify_addr: u64,
    pub crash_ipa: u64,
    pub expected_irq: u64,
    pub cap_weak: u64,
    pub cap_primary: u64,
}

/// Measured facts printed on the K25 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K25BootSummary {
    pub drv_crash_ok: bool,
    pub smmu_rebind: u32,
    pub restart_dma: u32,
    pub ipc_relay_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k25_line(summary: K25BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K25 drv_crash=");
    push_bytes(
        buf,
        &mut pos,
        if summary.drv_crash_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" smmu_rebind=");
    push_decimal(buf, &mut pos, summary.smmu_rebind as usize);
    push_bytes(buf, &mut pos, b" restart_dma=");
    push_decimal(buf, &mut pos, summary.restart_dma as usize);
    push_bytes(buf, &mut pos, b" ipc_relay=");
    push_bytes(
        buf,
        &mut pos,
        if summary.ipc_relay_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K25 verification line.
pub fn contains_k25_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K25_EXPECTED_LINE.len())
        .any(|window| window == K25_EXPECTED_LINE)
}

/// `GICD_ISENABLER1` offset (SPIs `32..=63`).
pub const GICD_ISENABLER1: usize = 0x104;
/// `GICD_ICENABLER1` offset (SPIs `32..=63`).
pub const GICD_ICENABLER1: usize = 0x184;
/// `GICD_ICPENDR1` offset (SPIs `32..=63`).
pub const GICD_ICPENDR1: usize = 0x284;
/// `GICD_IPRIORITYR9` offset (SPIs `36..=39`).
pub const GICD_IPRIORITYR9: usize = 0x424;
/// `GICD_ITARGETSR9` offset (SPIs `36..=39`).
pub const GICD_ITARGETSR9: usize = 0x824;
/// QEMU `virt` GPEX `INTA` base GIC INTID (`SPI 3` -> `32 + 3 = 35`).
pub const VIRT_PCIE_INTX_BASE_SPI: u32 = 35;
/// Expected GICv2 INTID for `00:01.0` `INTx` Pin A (`INTB` -> `SPI 4` -> `36`).
pub const K24_PCIE_INTX_SPI: u32 = 36;
/// Bit mask for [`K24_PCIE_INTX_SPI`] inside `GICD_*1` registers.
pub const K24_PCIE_INTX_BIT: u32 = 1u32 << (K24_PCIE_INTX_SPI - 32);
/// Byte offset inside `ring_pa` storing [`K24GuestCfg`].
pub const K24_GUEST_CFG_OFFSET: usize = 0x300;

/// Computes the QEMU `virt` GPEX `GICv2` INTID for PCIe slot `dev` and zero-based `INTx` pin (`0=A..3=D`).
pub const fn pcie_intx_gic_irq(dev: u8, pin_zero_based: u8) -> Option<u32> {
    if dev >= 32 || pin_zero_based >= 4 {
        return None;
    }
    Some(VIRT_PCIE_INTX_BASE_SPI + (((dev as u32) + (pin_zero_based as u32)) % 4))
}

/// Shared hypervisor-to-driver-VM configuration block written at `ring_pa + K24_GUEST_CFG_OFFSET`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K24GuestCfg {
    pub common_base: u64,
    pub notify_addr: u64,
    pub rogue_ipa: u64,
    pub expected_irq: u64,
}

/// Measured facts printed on the K24 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K24BootSummary {
    pub drv_vm_ok: bool,
    pub pci_dma: u32,
    pub pci_irq: u32,
    pub smmu_iso_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k24_line(summary: K24BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K24 drv_vm=");
    push_bytes(
        buf,
        &mut pos,
        if summary.drv_vm_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" pci_dma=");
    push_decimal(buf, &mut pos, summary.pci_dma as usize);
    push_bytes(buf, &mut pos, b" pci_irq=");
    push_decimal(buf, &mut pos, summary.pci_irq as usize);
    push_bytes(buf, &mut pos, b" smmu_iso=");
    push_bytes(
        buf,
        &mut pos,
        if summary.smmu_iso_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K24 verification line.
pub fn contains_k24_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K24_EXPECTED_LINE.len())
        .any(|window| window == K24_EXPECTED_LINE)
}

/// GPEX 32-bit PCIe MMIO BAR base address (mapped Device-nGnRnE in `EL2` `L1[0]`).
pub const PCIE_MMIO_BAR_BASE: u32 = 0x1000_0000;
/// PCI Command Memory Space Enable bit (`bit 1`).
pub const PCI_CMD_MEM_BIT: u16 = 1 << 1;
/// PCI Status Capabilities List bit (`bit 4`).
pub const PCI_STATUS_CAP_LIST_BIT: u16 = 1 << 4;
/// PCI BAR0 header register offset (`0x10`).
pub const PCI_BAR0_OFFSET: usize = 0x10;
/// PCI Capabilities Pointer header offset (`0x34`).
pub const PCI_CAP_PTR_OFFSET: usize = 0x34;
/// PCI Vendor-Specific capability ID (`0x09`) used by modern VirtIO PCI caps.
pub const PCI_CAP_ID_VNDR: u8 = 0x09;
/// VirtIO PCI capability type: common configuration.
pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
/// VirtIO PCI capability type: notifications.
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
/// VirtIO PCI capability type: ISR status.
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
/// VirtIO PCI common config offset: `device_feature_select`.
pub const VIRTIO_PCI_COMMON_DFSELECT: usize = 0x00;
/// VirtIO PCI common config offset: `device_feature`.
pub const VIRTIO_PCI_COMMON_DF: usize = 0x04;
/// VirtIO PCI common config offset: `driver_feature_select`.
pub const VIRTIO_PCI_COMMON_GFSELECT: usize = 0x08;
/// VirtIO PCI common config offset: `driver_feature`.
pub const VIRTIO_PCI_COMMON_GF: usize = 0x0C;
/// VirtIO PCI common config offset: `device_status`.
pub const VIRTIO_PCI_COMMON_STATUS: usize = 0x14;
/// VirtIO PCI common config offset: `queue_select`.
pub const VIRTIO_PCI_COMMON_Q_SELECT: usize = 0x16;
/// VirtIO PCI common config offset: `queue_size`.
pub const VIRTIO_PCI_COMMON_Q_SIZE: usize = 0x18;
/// VirtIO PCI common config offset: `queue_enable`.
pub const VIRTIO_PCI_COMMON_Q_ENABLE: usize = 0x1C;
/// VirtIO PCI common config offset: `queue_notify_off`.
pub const VIRTIO_PCI_COMMON_Q_NOTIFY_OFF: usize = 0x1E;
/// VirtIO PCI common config offset: `queue_desc` low 32 bits.
pub const VIRTIO_PCI_COMMON_Q_DESCLO: usize = 0x20;
/// VirtIO PCI common config offset: `queue_desc` high 32 bits.
pub const VIRTIO_PCI_COMMON_Q_DESCHI: usize = 0x24;
/// VirtIO PCI common config offset: `queue_driver` (avail) low 32 bits.
pub const VIRTIO_PCI_COMMON_Q_AVAILLO: usize = 0x28;
/// VirtIO PCI common config offset: `queue_driver` (avail) high 32 bits.
pub const VIRTIO_PCI_COMMON_Q_AVAILHI: usize = 0x2C;
/// VirtIO PCI common config offset: `queue_device` (used) low 32 bits.
pub const VIRTIO_PCI_COMMON_Q_USEDLO: usize = 0x30;
/// VirtIO PCI common config offset: `queue_device` (used) high 32 bits.
pub const VIRTIO_PCI_COMMON_Q_USEDHI: usize = 0x34;
/// VirtIO device status bit: `ACKNOWLEDGE`.
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
/// VirtIO device status bit: `DRIVER`.
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
/// VirtIO device status bit: `DRIVER_OK`.
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
/// VirtIO device status bit: `FEATURES_OK`.
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;
/// `VIRTIO_F_VERSION_1` (`bit 32`) expressed in feature word 1.
pub const VIRTIO_F_VERSION_1_WORD1_BIT: u32 = 1;
/// `VIRTIO_F_ACCESS_PLATFORM` (`bit 33`, `IOMMU_PLATFORM`) expressed in feature word 1.
pub const VIRTIO_F_ACCESS_PLATFORM_WORD1_BIT: u32 = 1 << 1;
/// ARM `SMMUv3` `F_TRANSLATION` event code (`0x10`, decimal `16`).
pub const SMMU_EVT_F_TRANSLATION: u8 = 0x10;
/// ARM `SMMUv3` event word 1 `S2` bit (`bit 103` overall, `word[1]` bit `39`).
pub const SMMU_EVT_W1_S2_BIT: u64 = 1u64 << 39;
/// Number of entropy bytes requested via `virtio-rng-pci` DMA in K23.
pub const K23_RNG_DMA_LEN: u32 = 32;
/// Queue depth programmed for QEMU's `virtio-rng-pci` (`max_q = 8`).
pub const K23_VIRTQ_SIZE: u16 = 8;

/// Wait up to 500 ms for a single request on a newly initialized RNG queue.
/// A stopped counter must not trap EL2 in an unbounded loop.
pub fn wait_rng_used(
    counter_hz: u64,
    mut read_counter: impl FnMut() -> u64,
    mut read_used: impl FnMut() -> u16,
) -> bool {
    if counter_hz == 0 {
        return false;
    }
    let start = read_counter();
    let timeout = counter_hz.div_ceil(2);
    for _ in 0..16_777_216 {
        match read_used() {
            1 => return true,
            0 => {}
            _ => return false,
        }
        if read_counter().wrapping_sub(start) >= timeout {
            break;
        }
        core::hint::spin_loop();
    }
    false
}

/// Returns the PCI header offset for `bar` (`0..6`).
pub const fn pci_bar_offset(bar: u8) -> Option<usize> {
    if bar < 6 {
        Some(PCI_BAR0_OFFSET + (bar as usize) * 4)
    } else {
        None
    }
}

/// BAR-relative slice described by a `VIRTIO_PCI_CAP_*` capability entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioPciCapLoc {
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
}

/// Discovered modern VirtIO 1.2 PCI transport capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioPciCaps {
    pub common: Option<VirtioPciCapLoc>,
    pub notify: Option<VirtioPciCapLoc>,
    pub notify_mult: u32,
    pub isr: Option<VirtioPciCapLoc>,
}

impl Default for VirtioPciCaps {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioPciCaps {
    /// Creates an empty capability descriptor set.
    pub const fn new() -> Self {
        Self {
            common: None,
            notify: None,
            notify_mult: 0,
            isr: None,
        }
    }

    /// Records a VirtIO PCI capability entry, rejecting invalid BAR indices or zero lengths.
    pub fn record_cap(
        &mut self,
        cfg_type: u8,
        bar: u8,
        offset: u32,
        length: u32,
        notify_mult: u32,
    ) -> bool {
        if bar >= 6 || length == 0 {
            return false;
        }
        let loc = VirtioPciCapLoc {
            bar,
            offset,
            length,
        };
        match cfg_type {
            VIRTIO_PCI_CAP_COMMON_CFG => {
                self.common = Some(loc);
                true
            }
            VIRTIO_PCI_CAP_NOTIFY_CFG => {
                self.notify = Some(loc);
                self.notify_mult = notify_mult;
                true
            }
            VIRTIO_PCI_CAP_ISR_CFG => {
                self.isr = Some(loc);
                true
            }
            _ => false,
        }
    }

    /// Returns `true` when common, notify, and ISR capabilities reside on the same valid BAR.
    pub const fn is_complete(&self) -> bool {
        match (self.common, self.notify, self.isr) {
            (Some(c), Some(n), Some(i)) => {
                c.bar < 6 && c.bar == n.bar && c.bar == i.bar && c.length >= 0x38
            }
            _ => false,
        }
    }

    /// Computes the BAR-relative queue notification register offset for `queue_notify_off`.
    pub const fn notify_offset(&self, queue_notify_off: u16) -> Option<u32> {
        let Some(notify) = self.notify else {
            return None;
        };
        let Some(delta) = (queue_notify_off as u32).checked_mul(self.notify_mult) else {
            return None;
        };
        if delta.checked_add(2).is_none() || delta + 2 > notify.length {
            return None;
        }
        notify.offset.checked_add(delta)
    }
}

/// `32`-byte ARM `SMMUv3` Event Queue record (`ARM IHI 0070G`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmmuEvent(pub [u64; 4]);

impl SmmuEvent {
    /// Returns the 8-bit event code (`word[0][7:0]`).
    pub const fn code(&self) -> u8 {
        (self.0[0] & 0xFF) as u8
    }

    /// Returns the 32-bit `StreamID` (`word[0][63:32]`).
    pub const fn stream_id(&self) -> u32 {
        (self.0[0] >> 32) as u32
    }

    /// Returns `true` when the fault occurred during Stage-2 translation (`word[1]` bit `39`).
    pub const fn is_stage2(&self) -> bool {
        (self.0[1] & SMMU_EVT_W1_S2_BIT) != 0
    }

    /// Returns the faulting input address (`word[2]`).
    pub const fn input_addr(&self) -> u64 {
        self.0[2]
    }
}

/// Measured facts printed on the K23 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K23BootSummary {
    pub pci_dma: u32,
    pub smmu_fault: u8,
    pub smmu_sid: u32,
    pub evq_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k23_line(summary: K23BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K23 pci_dma=");
    push_decimal(buf, &mut pos, summary.pci_dma as usize);
    push_bytes(buf, &mut pos, b" smmu_fault=");
    push_decimal(buf, &mut pos, summary.smmu_fault as usize);
    push_bytes(buf, &mut pos, b" smmu_sid=");
    push_decimal(buf, &mut pos, summary.smmu_sid as usize);
    push_bytes(buf, &mut pos, b" evq=");
    push_bytes(buf, &mut pos, if summary.evq_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K23 verification line.
pub fn contains_k23_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K23_EXPECTED_LINE.len())
        .any(|window| window == K23_EXPECTED_LINE)
}

/// `1 GiB` L1 base address covering QEMU `virt` `PCIe ECAM` (`0x40_1000_0000`).
pub const PCIE_ECAM_L1_BASE: u64 = 0x0000_0040_0000_0000;
/// `L1` table index mapping `0x40_0000_0000..0x40_3FFF_FFFF`.
pub const PCIE_ECAM_L1_INDEX: usize = 256;
/// QEMU `virt` `PCIe ECAM` configuration space base address.
pub const PCIE_ECAM_BASE: usize = 0x0000_0040_1000_0000;
/// Red Hat / QEMU PCI vendor ID for the GPEX host bridge (`1b36:0008`).
pub const PCI_VENDOR_REDHAT: u16 = 0x1B36;
/// GPEX PCIe host bridge device ID.
pub const PCI_DEV_GPEX_HOST: u16 = 0x0008;
/// VirtIO PCI vendor ID.
pub const PCI_VENDOR_VIRTIO: u16 = 0x1AF4;
/// Transitional `virtio-rng-pci` device ID (`0x1005`).
pub const PCI_DEV_VIRTIO_RNG_TRANS: u16 = 0x1005;
/// Modern `virtio-rng-pci` device ID (`0x1044`).
pub const PCI_DEV_VIRTIO_RNG_MODERN: u16 = 0x1044;
/// PCI Command/Status register offset (`0x04`).
pub const PCI_CMD_OFFSET: usize = 0x04;
/// PCI Command Bus Master Enable (`BME`) bit (`bit 2`).
pub const PCI_CMD_BME_BIT: u16 = 1 << 2;
/// `SMMUv3` `STE` word 0 encoding with `V = 1` and `Config = 0b110` (Stage-2 translate).
pub const SMMU_STE_S2_CONFIG_W0: u64 = 1 | (0b110 << 1);
/// `CMD_PREFETCH_CONFIG` opcode.
pub const SMMU_CMD_OP_PREFETCH_CONFIG: u64 = 0x01;
/// `CMD_CFGI_STE` opcode.
pub const SMMU_CMD_OP_CFGI_STE: u64 = 0x03;
/// `CMD_TLBI_S12_VMALL` opcode.
pub const SMMU_CMD_OP_TLBI_S12_VMALL: u64 = 0x28;

/// Computes the `PCIe ECAM` address for `(bus, dev, func, offset)`.
pub const fn pcie_ecam_addr(bus: u8, dev: u8, func: u8, offset: usize) -> Option<usize> {
    if dev >= 32 || func >= 8 || offset >= 4096 || !offset.is_multiple_of(4) {
        return None;
    }
    Some(
        PCIE_ECAM_BASE
            + ((bus as usize) << 20)
            + ((dev as usize) << 15)
            + ((func as usize) << 12)
            + offset,
    )
}

/// Computes the `16`-bit PCIe Requester ID (`StreamID` on QEMU `virt` `SMMUv3`).
pub const fn pcie_requester_id(bus: u8, dev: u8, func: u8) -> u32 {
    ((bus as u32) << 8) | (((dev & 0x1F) as u32) << 3) | ((func & 0x7) as u32)
}

/// Returns `true` when `(vendor, device)` identifies a transitional or modern `virtio-rng-pci`.
pub const fn is_virtio_rng_pci(vendor: u16, device: u16) -> bool {
    vendor == PCI_VENDOR_VIRTIO
        && (device == PCI_DEV_VIRTIO_RNG_TRANS || device == PCI_DEV_VIRTIO_RNG_MODERN)
}

/// `64`-byte ARM `SMMUv3` Stream Table Entry (`STE`, `ARM IHI 0070G`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmmuSte(pub [u64; 8]);

impl SmmuSte {
    /// Builds a fail-closed abort `STE` (`V = 1, Config = 0b000`).
    pub const fn abort() -> Self {
        Self([SMMU_STE_ABORT_W0, 0, 0, 0, 0, 0, 0, 0])
    }

    /// Builds a Stage-1 translating `STE` (`V = 1, Config = 0b101`) referencing `cd_pa`.
    pub const fn stage1(cd_pa: u64) -> Option<Self> {
        if !cd_pa.is_multiple_of(64) || (cd_pa & !0x000F_FFFF_FFFF_FFC0) != 0 {
            return None;
        }
        Some(Self([
            SMMU_STE_S1_CONFIG_W0 | cd_pa,
            SMMU_STE_S1_W1_DEFAULT,
            0,
            0,
            0,
            0,
            0,
            0,
        ]))
    }

    /// Builds a Stage-2 translating `STE` (`V = 1, Config = 0b110`) bound to `vmid` and `s2ttb_pa`.
    pub const fn stage2(vmid: u16, s2ttb_pa: u64) -> Option<Self> {
        if !s2ttb_pa.is_multiple_of(4096) || (s2ttb_pa & !0x000F_FFFF_FFFF_F000) != 0 {
            return None;
        }
        let w2 = (vmid as u64)
            | (32u64 << 32)
            | (1u64 << 38)
            | (1u64 << 40)
            | (1u64 << 42)
            | (3u64 << 44)
            | (2u64 << 48)
            | (1u64 << 51)
            | (1u64 << 58);
        Some(Self([SMMU_STE_S2_CONFIG_W0, 0, w2, s2ttb_pa, 0, 0, 0, 0]))
    }
}

/// Measured facts printed on the K22 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K22BootSummary {
    pub pcie_devs: usize,
    pub sid: u32,
    pub bme_off: bool,
    pub s2_ste_ok: bool,
    pub cmdq_cmds: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k22_line(summary: K22BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K22 pcie=");
    push_decimal(buf, &mut pos, summary.pcie_devs);
    push_bytes(buf, &mut pos, b" sid=");
    push_decimal(buf, &mut pos, summary.sid as usize);
    push_bytes(buf, &mut pos, b" bme=");
    push_bytes(buf, &mut pos, if summary.bme_off { b"off" } else { b"on" });
    push_bytes(buf, &mut pos, b" s2_ste=");
    push_bytes(
        buf,
        &mut pos,
        if summary.s2_ste_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" cmdq=");
    push_decimal(buf, &mut pos, summary.cmdq_cmds as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K22 verification line.
pub fn contains_k22_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K22_EXPECTED_LINE.len())
        .any(|window| window == K22_EXPECTED_LINE)
}

/// QEMU `virt,iommu=smmuv3` ARM `SMMUv3` MMIO base address (`ARM IHI 0070G`).
pub const SMMU_BASE: usize = 0x0905_0000;
/// `SMMU_IDR0` register offset.
pub const SMMU_IDR0: usize = 0x0000;
/// `SMMU_IDR5` register offset.
pub const SMMU_IDR5: usize = 0x0014;
/// `SMMU_IIDR` register offset.
pub const SMMU_IIDR: usize = 0x0018;
/// `SMMU_CR0` register offset.
pub const SMMU_CR0: usize = 0x0020;
/// `SMMU_CR0ACK` register offset.
pub const SMMU_CR0ACK: usize = 0x0024;
/// `SMMU_CR1` register offset.
pub const SMMU_CR1: usize = 0x0028;
/// `SMMU_GBPA` register offset.
pub const SMMU_GBPA: usize = 0x0044;
/// `SMMU_STRTAB_BASE` register offset (64-bit).
pub const SMMU_STRTAB_BASE: usize = 0x0080;
/// `SMMU_STRTAB_BASE_CFG` register offset.
pub const SMMU_STRTAB_BASE_CFG: usize = 0x0088;
/// `SMMU_CMDQ_BASE` register offset (64-bit).
pub const SMMU_CMDQ_BASE: usize = 0x0090;
/// `SMMU_CMDQ_PROD` register offset.
pub const SMMU_CMDQ_PROD: usize = 0x0098;
/// `SMMU_CMDQ_CONS` register offset.
pub const SMMU_CMDQ_CONS: usize = 0x009C;
/// `SMMU_EVENTQ_BASE` register offset (64-bit).
pub const SMMU_EVENTQ_BASE: usize = 0x00A0;
/// `SMMU_EVENTQ_PROD` register offset.
pub const SMMU_EVENTQ_PROD: usize = 0x00A8;
/// `SMMU_EVENTQ_CONS` register offset.
pub const SMMU_EVENTQ_CONS: usize = 0x00AC;

/// ARM JEDEC implementer ID reported in `SMMU_IIDR[11:0]`.
pub const SMMU_IIDR_IMPL_ARM: u32 = 0x43B;
/// `SMMU_IDR5.GRAN4K` bit indicating `4 KiB` translation granule support.
pub const SMMU_IDR5_GRAN4K: u32 = 1 << 4;
/// `SMMU_CR0.SMMUEN` bit.
pub const SMMU_CR0_SMMUEN: u32 = 1 << 0;
/// `SMMU_CR0.EVENTQEN` bit.
pub const SMMU_CR0_EVENTQEN: u32 = 1 << 2;
/// `SMMU_CR0.CMDQEN` bit.
pub const SMMU_CR0_CMDQEN: u32 = 1 << 3;
/// Combined `SMMUEN | EVENTQEN | CMDQEN` enable mask for `SMMU_CR0`.
pub const SMMU_CR0_ENABLE_MASK: u32 = SMMU_CR0_SMMUEN | SMMU_CR0_EVENTQEN | SMMU_CR0_CMDQEN;
/// `SMMU_CR1`: Inner Shareable WB-RA-WA for both Stream Table and Command/Event queues.
pub const SMMU_CR1_ISH_WB: u32 =
    (0b11 << 10) | (0b01 << 8) | (0b01 << 6) | (0b11 << 4) | (0b01 << 2) | 0b01;
/// `SMMU_GBPA.Update` trigger bit.
pub const SMMU_GBPA_UPDATE: u32 = 1 << 31;
/// `SMMU_GBPA.ABORT` bit failing closed on bypass transactions.
pub const SMMU_GBPA_ABORT: u32 = 1 << 20;
/// Linear Stream Table size exponent (`2^6 = 64` STEs × `64 B` = `4096 B`).
pub const SMMU_STRTAB_LOG2SIZE: u32 = 6;
/// Number of `64`-byte Stream Table Entries in the K21 linear Stream Table.
pub const SMMU_STE_COUNT: usize = 64;
/// Command and Event queue size exponent (`2^4 = 16` entries).
pub const SMMU_QUEUE_LOG2SIZE: u32 = 4;
/// `RA`/`WA` cache-allocation hint bit (`bit 62`) in `SMMU_*_BASE` registers.
pub const SMMU_BASE_RA_WA: u64 = 1u64 << 62;
/// `STE` word 0 encoding with `V = 1` and `Config = 0b000` (fail-closed abort).
pub const SMMU_STE_ABORT_W0: u64 = 1;
/// `CMD_CFGI_ALL` opcode.
pub const SMMU_CMD_OP_CFGI_ALL: u64 = 0x04;
/// `CMD_TLBI_NSNH_ALL` opcode.
pub const SMMU_CMD_OP_TLBI_NSNH_ALL: u64 = 0x30;
/// `CMD_SYNC` opcode.
pub const SMMU_CMD_OP_SYNC: u64 = 0x46;

/// Returns `true` when `SMMU_IIDR` reports ARM implementer ID `0x43B`.
pub const fn smmu_iidr_is_arm(iidr: u32) -> bool {
    (iidr & 0xFFF) == SMMU_IIDR_IMPL_ARM
}

/// Returns `true` when `SMMU_IDR0` advertises Stage-1/2 and `SMMU_IDR5` advertises `4 KiB` granule.
pub const fn smmu_caps_valid(idr0: u32, idr5: u32) -> bool {
    (idr0 & 0b11) != 0 && (idr5 & SMMU_IDR5_GRAN4K) != 0
}

/// Formats `SMMU_STRTAB_BASE` for a `4 KiB`-aligned physical address inside 52-bit PA space.
pub const fn smmu_strtab_base(pa: u64) -> Option<u64> {
    if !pa.is_multiple_of(4096) || (pa & !0x000F_FFFF_FFFF_F000) != 0 {
        return None;
    }
    Some(SMMU_BASE_RA_WA | pa)
}

/// Formats `SMMU_CMDQ_BASE` or `SMMU_EVENTQ_BASE` for a `512`-byte-aligned queue buffer.
pub const fn smmu_queue_base(pa: u64, log2size: u32) -> Option<u64> {
    if log2size > 19 || !pa.is_multiple_of(512) || (pa & !0x000F_FFFF_FFFF_FE00) != 0 {
        return None;
    }
    Some(SMMU_BASE_RA_WA | pa | (log2size as u64))
}

/// `16`-byte ARM `SMMUv3` Command Queue entry (`ARM IHI 0070G`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmmuCmd(pub [u64; 2]);

impl SmmuCmd {
    /// Builds `CMD_CFGI_ALL` covering all `StreamID` entries (`Range = 31`).
    pub const fn cfgi_all() -> Self {
        Self([SMMU_CMD_OP_CFGI_ALL, 31])
    }

    /// Builds `CMD_TLBI_NSNH_ALL` invalidating non-secure non-hyp TLB entries.
    pub const fn tlbi_nsnh_all() -> Self {
        Self([SMMU_CMD_OP_TLBI_NSNH_ALL, 0])
    }

    /// Builds `CMD_SYNC` with `CS = SIG_NONE` (`0`).
    pub const fn sync_none() -> Self {
        Self([SMMU_CMD_OP_SYNC, 0])
    }

    /// Builds `CMD_SYNC` with `CS = SIG_IRQ` (`1`) raising `cmdq-sync` (`SPI 108`).
    pub const fn sync_irq() -> Self {
        Self([SMMU_CMD_OP_SYNC | SMMU_CMD_SYNC_CS_SIG_IRQ, 0])
    }

    /// Builds an illegal command (`0x00`) to trigger `CERROR_ILL` and `SMMU_GERROR.CMDQ_ERR`.
    pub const fn illegal() -> Self {
        Self([SMMU_CMD_OP_ILLEGAL, 0])
    }

    /// Builds `CMD_CFGI_CD` targeting `sid` (`Leaf = 1`).
    pub const fn cfgi_cd(sid: u32) -> Self {
        Self([SMMU_CMD_OP_CFGI_CD | ((sid as u64) << 32), 1])
    }

    /// Builds `CMD_TLBI_NH_ASID` invalidating Stage-1 entries for `asid`.
    pub const fn tlbi_nh_asid(asid: u16) -> Self {
        Self([SMMU_CMD_OP_TLBI_NH_ASID | ((asid as u64) << 48), 0])
    }

    /// Builds `CMD_TLBI_NH_VA` invalidating one Stage-1 `4 KiB` IOVA page for `asid`.
    pub const fn tlbi_nh_va(asid: u16, iova: u64, leaf: bool) -> Self {
        let w0 = SMMU_CMD_OP_TLBI_NH_VA | ((asid as u64) << 48);
        let w1 = (iova & !0xFFF) | if leaf { 1 } else { 0 };
        Self([w0, w1])
    }

    /// Builds `CMD_CFGI_STE` targeting `sid` (`Leaf = 1`).
    pub const fn cfgi_ste(sid: u32) -> Self {
        Self([SMMU_CMD_OP_CFGI_STE | ((sid as u64) << 32), 1])
    }

    /// Builds `CMD_TLBI_S12_VMALL` invalidating all Stage-1/2 entries for `vmid`.
    pub const fn tlbi_s12_vmall(vmid: u16) -> Self {
        Self([SMMU_CMD_OP_TLBI_S12_VMALL | ((vmid as u64) << 32), 0])
    }

    /// Builds `CMD_PREFETCH_CONFIG` priming the `STE` cache for `sid`.
    pub const fn prefetch_config(sid: u32) -> Self {
        Self([SMMU_CMD_OP_PREFETCH_CONFIG | ((sid as u64) << 32), 0])
    }
}

/// Extracts the wrapped consumer index from `SMMU_CMDQ_CONS`.
pub const fn smmu_cmdq_cons_index(cons: u32, log2size: u32) -> u32 {
    cons & ((1u32 << (log2size + 1)) - 1)
}

/// Extracts the 7-bit `CERROR` code from `SMMU_CMDQ_CONS[30:24]`.
pub const fn smmu_cmdq_cerror(cons: u32) -> u32 {
    (cons >> 24) & 0x7F
}

/// Measured facts printed on the K21 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K21BootSummary {
    pub smmu_v3_ok: bool,
    pub gbpa_abort_ok: bool,
    pub ste_count: usize,
    pub cmdq_cmds: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k21_line(summary: K21BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K21 smmu=");
    push_bytes(
        buf,
        &mut pos,
        if summary.smmu_v3_ok { b"v3" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" gbpa=");
    push_bytes(
        buf,
        &mut pos,
        if summary.gbpa_abort_ok {
            b"abort"
        } else {
            b"err"
        },
    );
    push_bytes(buf, &mut pos, b" ste=");
    push_decimal(buf, &mut pos, summary.ste_count);
    push_bytes(buf, &mut pos, b" cmdq=");
    push_decimal(buf, &mut pos, summary.cmdq_cmds as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K21 verification line.
pub fn contains_k21_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K21_EXPECTED_LINE.len())
        .any(|window| window == K21_EXPECTED_LINE)
}

/// ARMv8 virtual timer PPI interrupt ID (`CNTV` on `GICv2`).
pub const VTIMER_PPI_INTID: u32 = 27;

/// `GICD_ICENABLER0` offset (clears SGIs and PPIs `0..=31`).
pub const GICD_ICENABLER0: usize = 0x180;

/// `DFSC` encoding for a Level 2 permission fault (Stage-2 `2 MiB` block `S2AP = RO`).
pub const ESR_DABT_DFSC_PERM_L2: u32 = 0x0E;

/// ARM DEN0022D `PSCI_SYSTEM_RESET` function identifier.
pub const PSCI_0_2_FN_SYSTEM_RESET: u64 = 0x8400_0009;

/// Builds a Stage-2 `2 MiB` read-only block descriptor (`S2AP = 0b01`).
pub const fn s2_l2_block_ro(pa: u64, executable: bool) -> u64 {
    let xn = if executable { 0 } else { 0b10 << 53 };
    (pa & 0x0000_FFFF_FFE0_0000)
        | DESC_VALID
        | DESC_AF
        | (0b1111 << 2)
        | (0b01 << 6)
        | DESC_SH_INNER
        | xn
}

/// Builds a Stage-2 map where `K8_PRIVATE_IPA` is mapped read-only and non-executable (`S2AP = RO`).
pub fn build_stage2_k20_ro(l1: &mut PageTable, l2: &mut PageTable, l2_pa: u64) -> bool {
    if !build_stage2_vmid(l1, l2, l2_pa, false) {
        return false;
    }
    let idx = ((K8_PRIVATE_IPA - 0x4000_0000) / S2_L2_BLOCK_SIZE) as usize;
    if idx >= 512 {
        return false;
    }
    l2.0[idx] = s2_l2_block_ro(K8_PRIVATE_IPA, false);
    true
}

/// Returns `true` when `esr` is a Lower-EL Stage-2 Level 2 write permission Data Abort.
pub const fn is_k20_s2_ro_write_fault(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_DABT_LOWER
        && (decode_esr_iss(esr) & ESR_DABT_WNR_BIT) != 0
        && (decode_esr_iss(esr) & ESR_DABT_DFSC_MASK) == ESR_DABT_DFSC_PERM_L2
}

/// Measured facts printed on the K20 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K20BootSummary {
    pub vtimer_irq: u32,
    pub s2_ro_ok: bool,
    pub psci_reset_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k20_line(summary: K20BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K20 vtimer_irq=");
    push_decimal(buf, &mut pos, summary.vtimer_irq as usize);
    push_bytes(buf, &mut pos, b" s2_ro=");
    push_bytes(buf, &mut pos, if summary.s2_ro_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" psci_reset=");
    push_bytes(
        buf,
        &mut pos,
        if summary.psci_reset_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K20 verification line.
pub fn contains_k20_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K20_EXPECTED_LINE.len())
        .any(|window| window == K20_EXPECTED_LINE)
}

/// `HCR_EL2.TID3` bit trapping guest reads of `AArch64` ID group 3 registers (`ID_AA64PFR0_EL1`).
pub const HCR_EL2_TID3: u64 = 1 << 18;

/// AArch64 `ESR_EL2.EC` value for trapped `MSR`/`MRS` system register accesses.
pub const ESR_EC_SYS64: u32 = 0x18;

/// Virtual `MIDR_EL1` presented to the K19 guest through `VPIDR_EL2`.
pub const K19_VPIDR_VALUE: u64 = 0x0000_0000_4D0F_0019;

/// Virtual `MPIDR_EL1` presented to the K19 guest through `VMPIDR_EL2` (`RES1` bit 31 | `Aff0 = 3`).
pub const K19_VMPIDR_VALUE: u64 = 0x0000_0000_8000_0003;

/// Trapped Stage-2 IPA exposing the K19 virtual `GICv2` Distributor (`vGICD`).
pub const K19_VGICD_IPA: u64 = 0x0000_0000_8600_0000;

/// Address span of the K19 virtual `GICv2` Distributor MMIO aperture.
pub const K19_VGICD_SIZE: u64 = 0x1000;

/// Virtual `GICD_TYPER` value (`ITLinesNumber=1`, 64 IRQs, 1 vCPU).
pub const K19_VGICD_TYPER: u32 = 0x0000_0001;

/// Virtual `GICD_IIDR` value identifying the Mandrh `vGICD`.
pub const K19_VGICD_IIDR: u32 = 0x0001_043B;

/// Virtual SGI interrupt ID triggered via trapped `vGICD_SGIR` in K19.
pub const K19_VSGI_ID: u32 = 5;

/// Decoded syndrome fields from an `ESR_EL2.EC = 0x18` (`MSR`/`MRS`) trap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysRegTrap {
    pub is_read: bool,
    pub op0: u8,
    pub op1: u8,
    pub crn: u8,
    pub crm: u8,
    pub op2: u8,
    pub rt: u8,
}

impl SysRegTrap {
    /// Returns `true` when the trapped instruction is `MRS <Xt>, ID_AA64PFR0_EL1`.
    pub const fn is_id_aa64pfr0_read(&self) -> bool {
        self.is_read
            && self.op0 == 3
            && self.op1 == 0
            && self.crn == 0
            && self.crm == 4
            && self.op2 == 0
    }

    /// Returns `true` when the trapped instruction is `MRS <Xt>, PMCCNTR_EL0`.
    pub const fn is_pmccntr_el0_read(&self) -> bool {
        self.is_read
            && self.op0 == 3
            && self.op1 == 3
            && self.crn == 9
            && self.crm == 13
            && self.op2 == 0
    }

    /// Returns `true` when the trapped instruction is `MRS <Xt>, MDSCR_EL1`.
    pub const fn is_mdscr_el1_read(&self) -> bool {
        self.is_read
            && self.op0 == 2
            && self.op1 == 0
            && self.crn == 0
            && self.crm == 2
            && self.op2 == 2
    }

    /// Returns `true` when the trapped instruction is `MSR SCTLR_EL1, <Xt>`.
    pub const fn is_sctlr_el1_write(&self) -> bool {
        !self.is_read
            && self.op0 == 3
            && self.op1 == 0
            && self.crn == 1
            && self.crm == 0
            && self.op2 == 0
    }

    /// Returns `true` when the trapped instruction is `MRS <Xt>, TTBR0_EL1`.
    pub const fn is_ttbr0_el1_read(&self) -> bool {
        self.is_read
            && self.op0 == 3
            && self.op1 == 0
            && self.crn == 2
            && self.crm == 0
            && self.op2 == 0
    }

    /// Returns `true` when the trapped instruction is `DC ZVA, <Xt>`.
    pub const fn is_dc_zva(&self) -> bool {
        !self.is_read
            && self.op0 == 1
            && self.op1 == 3
            && self.crn == 7
            && self.crm == 4
            && self.op2 == 1
    }

    /// Returns `true` when the trapped instruction is `DC CIVAC, <Xt>`.
    pub const fn is_dc_civac(&self) -> bool {
        !self.is_read
            && self.op0 == 1
            && self.op1 == 3
            && self.crn == 7
            && self.crm == 14
            && self.op2 == 1
    }

    /// Returns `true` when the trapped instruction is `IC IALLU`.
    pub const fn is_ic_iallu(&self) -> bool {
        !self.is_read
            && self.op0 == 1
            && self.op1 == 0
            && self.crn == 7
            && self.crm == 5
            && self.op2 == 0
    }

    /// Returns `true` when the trapped instruction is `MSR ACTLR_EL1, <Xt>`.
    pub const fn is_actlr_el1_write(&self) -> bool {
        !self.is_read
            && self.op0 == 3
            && self.op1 == 0
            && self.crn == 1
            && self.crm == 0
            && self.op2 == 1
    }

    /// Returns `true` when the trapped instruction is `MRS <Xt>, ACTLR_EL1`.
    pub const fn is_actlr_el1_read(&self) -> bool {
        self.is_read
            && self.op0 == 3
            && self.op1 == 0
            && self.crn == 1
            && self.crm == 0
            && self.op2 == 1
    }

    /// Returns `true` when the trapped instruction is `DC CISW, <Xt>`.
    pub const fn is_dc_cisw(&self) -> bool {
        !self.is_read
            && self.op0 == 1
            && self.op1 == 0
            && self.crn == 7
            && self.crm == 14
            && self.op2 == 2
    }

    /// Returns `true` when the trapped instruction is `TLBI VMALLE1`.
    pub const fn is_tlbi_vmalle1(&self) -> bool {
        !self.is_read
            && self.op0 == 1
            && self.op1 == 0
            && self.crn == 8
            && self.crm == 7
            && self.op2 == 0
    }

    /// Returns `true` when the trapped instruction is `TLBI VAE1, <Xt>`.
    pub const fn is_tlbi_vae1(&self) -> bool {
        !self.is_read
            && self.op0 == 1
            && self.op1 == 0
            && self.crn == 8
            && self.crm == 7
            && self.op2 == 1
    }
}

/// Decodes an `AArch64` trapped `MSR`/`MRS` syndrome from `ESR_EL2`.
pub const fn decode_sysreg_trap(esr: u64) -> Option<SysRegTrap> {
    if decode_esr_ec(esr) != ESR_EC_SYS64 {
        return None;
    }
    let iss = decode_esr_iss(esr);
    Some(SysRegTrap {
        is_read: (iss & 1) != 0,
        crm: ((iss >> 1) & 0xF) as u8,
        rt: ((iss >> 5) & 0x1F) as u8,
        crn: ((iss >> 10) & 0xF) as u8,
        op1: ((iss >> 14) & 0x7) as u8,
        op2: ((iss >> 17) & 0x7) as u8,
        op0: ((iss >> 20) & 0x3) as u8,
    })
}

/// Strips `EL2` (`bits[11:8]`), `EL3` (`bits[15:12]`), and `SVE` (`bits[35:32]`) from `ID_AA64PFR0_EL1`.
pub const fn sanitize_k19_id_aa64pfr0(host_pfr0: u64) -> u64 {
    host_pfr0 & !((0xFu64 << 8) | (0xFu64 << 12) | (0xFu64 << 32))
}

/// Pure `#![no_std]` virtual `GICv2` Distributor (`vGICD`) routing `SGIR` to `GICH_LR0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K19VirtualGicd {
    ctlr: u32,
    isenabler0: u32,
    typer_reads: u32,
    iidr_reads: u32,
    sgi_count: u32,
    last_sgi: Option<u32>,
}

impl Default for K19VirtualGicd {
    fn default() -> Self {
        Self::new()
    }
}

impl K19VirtualGicd {
    /// Creates a reset virtual `GICv2` Distributor state machine.
    pub const fn new() -> Self {
        Self {
            ctlr: 0,
            isenabler0: 0,
            typer_reads: 0,
            iidr_reads: 0,
            sgi_count: 0,
            last_sgi: None,
        }
    }

    /// Reads a 32-bit virtual `GICD` register at `offset`.
    pub fn read32(&mut self, offset: u64) -> Option<u32> {
        match offset {
            0x000 => Some(self.ctlr),
            0x004 => {
                self.typer_reads = self.typer_reads.saturating_add(1);
                Some(K19_VGICD_TYPER)
            }
            0x008 => {
                self.iidr_reads = self.iidr_reads.saturating_add(1);
                Some(K19_VGICD_IIDR)
            }
            0x100 => Some(self.isenabler0),
            _ => None,
        }
    }

    /// Writes a 32-bit virtual `GICD` register at `offset`.
    ///
    /// Returns `Some(Some(sgi_id))` when `GICD_SGIR` requests injecting a virtual SGI.
    pub fn write32(&mut self, offset: u64, val: u32) -> Option<Option<u32>> {
        match offset {
            0x000 => {
                self.ctlr = val & 1;
                Some(None)
            }
            0x100 => {
                self.isenabler0 |= val;
                Some(None)
            }
            0x180 => {
                self.isenabler0 &= !val;
                Some(None)
            }
            0xF00 => {
                let sgi_id = val & 0xF;
                let filter = (val >> 24) & 0x3;
                let cpu_list = (val >> 16) & 0xFF;
                let targeted = filter == 0b10 || (filter == 0b00 && (cpu_list & 1) != 0);
                if self.ctlr == 1 && (self.isenabler0 & (1u32 << sgi_id)) != 0 && targeted {
                    self.last_sgi = Some(sgi_id);
                    self.sgi_count = self.sgi_count.saturating_add(1);
                    Some(Some(sgi_id))
                } else {
                    Some(None)
                }
            }
            _ => None,
        }
    }

    pub const fn ctlr(&self) -> u32 {
        self.ctlr
    }

    pub const fn isenabler0(&self) -> u32 {
        self.isenabler0
    }

    pub const fn typer_reads(&self) -> u32 {
        self.typer_reads
    }

    pub const fn iidr_reads(&self) -> u32 {
        self.iidr_reads
    }

    pub const fn sgi_count(&self) -> u32 {
        self.sgi_count
    }

    pub const fn last_sgi(&self) -> Option<u32> {
        self.last_sgi
    }
}

/// Measured facts printed on the K19 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K19BootSummary {
    pub vpidr_ok: bool,
    pub tid3_el2_zero: bool,
    pub vgicd_ok: bool,
    pub vsgi: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k19_line(summary: K19BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K19 vpidr=");
    push_bytes(buf, &mut pos, if summary.vpidr_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" tid3_el2=");
    push_bytes(
        buf,
        &mut pos,
        if summary.tid3_el2_zero { b"0" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" vgicd=");
    push_bytes(buf, &mut pos, if summary.vgicd_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" vsgi=");
    push_decimal(buf, &mut pos, summary.vsgi as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K19 verification line.
pub fn contains_k19_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K19_EXPECTED_LINE.len())
        .any(|window| window == K19_EXPECTED_LINE)
}

/// Flattened Device Tree (`FDT`) magic value (big-endian on wire).
pub const FDT_MAGIC: u32 = 0xD00D_FEED;

/// Flattened Device Tree version implemented by the K18 guest DTB.
pub const FDT_VERSION: u32 = 17;

/// Minimum compatible Flattened Device Tree version.
pub const FDT_LAST_COMP_VERSION: u32 = 16;

/// FDT structure token starting a node.
pub const FDT_BEGIN_NODE: u32 = 1;

/// FDT structure token ending a node.
pub const FDT_END_NODE: u32 = 2;

/// FDT structure token defining a property.
pub const FDT_PROP: u32 = 3;

/// FDT structure token ending the structure block.
pub const FDT_END: u32 = 9;

/// Byte size of the standard FDT v17 header.
pub const FDT_HEADER_SIZE: usize = 40;

/// ARM DEN0022D `PSCI_VERSION` function identifier.
pub const PSCI_0_2_FN_VERSION: u64 = 0x8400_0000;

/// ARM DEN0022D `PSCI_FEATURES` function identifier.
pub const PSCI_1_0_FN_FEATURES: u64 = 0x8400_000A;

/// Encoded `PSCI 0.2` version returned by `PSCI_VERSION`.
pub const PSCI_VERSION_0_2: u64 = 0x0000_0002;

/// Standard `PSCI` success return code.
pub const PSCI_RET_SUCCESS: u64 = 0;

/// Standard `PSCI` unsupported return code (`-1` as 64-bit unsigned).
pub const PSCI_RET_NOT_SUPPORTED: u64 = u64::MAX;

/// `HVC` immediate used by standard ARM `PSCI 0.2` calls from Guest `EL1`.
pub const K18_HVC_PSCI: u16 = 0x0000;

/// Trapped Stage-2 IPA exposing the K18 virtual `PL011` UART console.
pub const K18_VUART_IPA: u64 = 0x0000_0000_8500_0000;

/// Address span of the K18 virtual `PL011` UART MMIO aperture.
pub const K18_VUART_SIZE: u64 = 0x1000;

/// `PL011` flag register value indicating both TX and RX FIFOs are empty (`TXFE | RXFE`).
pub const PL011_FR_TXFE_RXFE: u32 = 0x90;

/// `PL011` PrimeCell peripheral ID 0 register offset.
pub const PL011_PERIPHID0_OFFSET: u64 = 0xFE0;

/// `PL011` PrimeCell peripheral ID 0 value (`0x11`).
pub const PL011_PERIPHID0_VALUE: u32 = 0x11;

/// Expected sanitized payload captured from the K18 guest virtual `PL011` writes.
pub const K18_VUART_EXPECTED_TX: &[u8] = b"MNK18\n";

/// Summary returned after validating a K18 Flattened Device Tree blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K18FdtSummary {
    pub totalsize: usize,
    pub node_count: usize,
    pub prop_count: usize,
    pub has_psci: bool,
    pub has_pl011: bool,
}

const K18_DTB_STRINGS: &[u8] =
    b"#address-cells\0#size-cells\0compatible\0device_type\0reg\0method\0";
const K18_STR_OFF_ADDR_CELLS: u32 = 0;
const K18_STR_OFF_SIZE_CELLS: u32 = 15;
const K18_STR_OFF_COMPATIBLE: u32 = 27;
const K18_STR_OFF_DEVICE_TYPE: u32 = 38;
const K18_STR_OFF_REG: u32 = 50;
const K18_STR_OFF_METHOD: u32 = 54;

fn fdt_align4(n: usize) -> usize {
    (n + 3) & !3
}

fn fdt_push_u32(buf: &mut [u8], pos: &mut usize, val: u32) -> bool {
    let Some(end) = pos.checked_add(4) else {
        return false;
    };
    if end > buf.len() {
        return false;
    }
    buf[*pos..end].copy_from_slice(&val.to_be_bytes());
    *pos = end;
    true
}

fn fdt_push_u64(buf: &mut [u8], pos: &mut usize, val: u64) -> bool {
    let Some(end) = pos.checked_add(8) else {
        return false;
    };
    if end > buf.len() {
        return false;
    }
    buf[*pos..end].copy_from_slice(&val.to_be_bytes());
    *pos = end;
    true
}

fn fdt_push_bytes_padded4(buf: &mut [u8], pos: &mut usize, src: &[u8]) -> bool {
    let padded = fdt_align4(src.len());
    let Some(end) = pos.checked_add(padded) else {
        return false;
    };
    if end > buf.len() {
        return false;
    }
    buf[*pos..*pos + src.len()].copy_from_slice(src);
    let mut i = *pos + src.len();
    while i < end {
        buf[i] = 0;
        i += 1;
    }
    *pos = end;
    true
}

fn fdt_push_begin_node(buf: &mut [u8], pos: &mut usize, name_nul: &[u8]) -> bool {
    fdt_push_u32(buf, pos, FDT_BEGIN_NODE) && fdt_push_bytes_padded4(buf, pos, name_nul)
}

fn fdt_push_prop_bytes(buf: &mut [u8], pos: &mut usize, nameoff: u32, val: &[u8]) -> bool {
    fdt_push_u32(buf, pos, FDT_PROP)
        && fdt_push_u32(buf, pos, val.len() as u32)
        && fdt_push_u32(buf, pos, nameoff)
        && fdt_push_bytes_padded4(buf, pos, val)
}

fn fdt_push_prop_u32(buf: &mut [u8], pos: &mut usize, nameoff: u32, val: u32) -> bool {
    fdt_push_prop_bytes(buf, pos, nameoff, &val.to_be_bytes())
}

fn fdt_push_prop_reg2(buf: &mut [u8], pos: &mut usize, base: u64, size: u64) -> bool {
    fdt_push_u32(buf, pos, FDT_PROP)
        && fdt_push_u32(buf, pos, 16)
        && fdt_push_u32(buf, pos, K18_STR_OFF_REG)
        && fdt_push_u64(buf, pos, base)
        && fdt_push_u64(buf, pos, size)
}

fn fdt_read_be_u32(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    if end > buf.len() {
        return None;
    }
    Some(u32::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

/// Builds a minimal ARM64 Flattened Device Tree (`FDT` v17) describing RAM, `PSCI 0.2`, and `PL011`.
pub fn build_k18_guest_dtb(
    buf: &mut [u8; 512],
    ram_base: u64,
    ram_size: u64,
    vuart_ipa: u64,
) -> Option<usize> {
    *buf = [0u8; 512];
    let off_mem_rsvmap = FDT_HEADER_SIZE;
    let off_dt_struct = off_mem_rsvmap + 16;
    let mut pos = off_dt_struct;

    if !fdt_push_begin_node(buf, &mut pos, b"\0")
        || !fdt_push_prop_u32(buf, &mut pos, K18_STR_OFF_ADDR_CELLS, 2)
        || !fdt_push_prop_u32(buf, &mut pos, K18_STR_OFF_SIZE_CELLS, 2)
        || !fdt_push_prop_bytes(
            buf,
            &mut pos,
            K18_STR_OFF_COMPATIBLE,
            b"mandrh,substrate-k\0",
        )
        || !fdt_push_begin_node(buf, &mut pos, b"memory@40000000\0")
        || !fdt_push_prop_bytes(buf, &mut pos, K18_STR_OFF_DEVICE_TYPE, b"memory\0")
        || !fdt_push_prop_reg2(buf, &mut pos, ram_base, ram_size)
        || !fdt_push_u32(buf, &mut pos, FDT_END_NODE)
        || !fdt_push_begin_node(buf, &mut pos, b"psci\0")
        || !fdt_push_prop_bytes(buf, &mut pos, K18_STR_OFF_COMPATIBLE, b"arm,psci-0.2\0")
        || !fdt_push_prop_bytes(buf, &mut pos, K18_STR_OFF_METHOD, b"hvc\0")
        || !fdt_push_u32(buf, &mut pos, FDT_END_NODE)
        || !fdt_push_begin_node(buf, &mut pos, b"pl011@85000000\0")
        || !fdt_push_prop_bytes(buf, &mut pos, K18_STR_OFF_COMPATIBLE, b"arm,pl011\0")
        || !fdt_push_prop_reg2(buf, &mut pos, vuart_ipa, K18_VUART_SIZE)
        || !fdt_push_u32(buf, &mut pos, FDT_END_NODE)
        || !fdt_push_u32(buf, &mut pos, FDT_END_NODE)
        || !fdt_push_u32(buf, &mut pos, FDT_END)
    {
        return None;
    }

    let size_dt_struct = pos - off_dt_struct;
    let off_dt_strings = pos;
    let size_dt_strings = K18_DTB_STRINGS.len();
    let totalsize = fdt_align4(off_dt_strings.checked_add(size_dt_strings)?);
    if totalsize > buf.len() {
        return None;
    }
    buf[off_dt_strings..off_dt_strings + size_dt_strings].copy_from_slice(K18_DTB_STRINGS);

    let mut hdr_pos = 0usize;
    if !fdt_push_u32(buf, &mut hdr_pos, FDT_MAGIC)
        || !fdt_push_u32(buf, &mut hdr_pos, totalsize as u32)
        || !fdt_push_u32(buf, &mut hdr_pos, off_dt_struct as u32)
        || !fdt_push_u32(buf, &mut hdr_pos, off_dt_strings as u32)
        || !fdt_push_u32(buf, &mut hdr_pos, off_mem_rsvmap as u32)
        || !fdt_push_u32(buf, &mut hdr_pos, FDT_VERSION)
        || !fdt_push_u32(buf, &mut hdr_pos, FDT_LAST_COMP_VERSION)
        || !fdt_push_u32(buf, &mut hdr_pos, 0)
        || !fdt_push_u32(buf, &mut hdr_pos, size_dt_strings as u32)
        || !fdt_push_u32(buf, &mut hdr_pos, size_dt_struct as u32)
    {
        return None;
    }

    Some(totalsize)
}

/// Parses and validates a K18 Flattened Device Tree (`FDT` v17) blob without allocation.
pub fn parse_k18_fdt_summary(dtb: &[u8]) -> Option<K18FdtSummary> {
    if dtb.len() < FDT_HEADER_SIZE {
        return None;
    }
    let magic = fdt_read_be_u32(dtb, 0)?;
    let totalsize = fdt_read_be_u32(dtb, 4)? as usize;
    let off_dt_struct = fdt_read_be_u32(dtb, 8)? as usize;
    let off_dt_strings = fdt_read_be_u32(dtb, 12)? as usize;
    let off_mem_rsvmap = fdt_read_be_u32(dtb, 16)? as usize;
    let version = fdt_read_be_u32(dtb, 20)?;
    let last_comp = fdt_read_be_u32(dtb, 24)?;
    let size_dt_strings = fdt_read_be_u32(dtb, 32)? as usize;
    let size_dt_struct = fdt_read_be_u32(dtb, 36)? as usize;

    if magic != FDT_MAGIC
        || version != FDT_VERSION
        || last_comp > FDT_VERSION
        || totalsize < FDT_HEADER_SIZE
        || totalsize > dtb.len()
        || off_mem_rsvmap < FDT_HEADER_SIZE
        || !off_mem_rsvmap.is_multiple_of(8)
        || !off_dt_struct.is_multiple_of(4)
        || !size_dt_struct.is_multiple_of(4)
    {
        return None;
    }
    let struct_end = off_dt_struct.checked_add(size_dt_struct)?;
    let strings_end = off_dt_strings.checked_add(size_dt_strings)?;
    if struct_end > totalsize || strings_end > totalsize {
        return None;
    }

    let strings = &dtb[off_dt_strings..strings_end];
    let mut pos = off_dt_struct;
    let mut depth = 0usize;
    let mut node_count = 0usize;
    let mut prop_count = 0usize;
    let mut has_psci = false;
    let mut has_pl011 = false;

    while pos < struct_end {
        let token = fdt_read_be_u32(dtb, pos)?;
        pos += 4;
        match token {
            FDT_BEGIN_NODE => {
                let mut nul = None;
                let mut i = pos;
                while i < struct_end {
                    if dtb[i] == 0 {
                        nul = Some(i);
                        break;
                    }
                    i += 1;
                }
                let nul_pos = nul?;
                let next = fdt_align4((nul_pos + 1).checked_sub(pos)?);
                pos = pos.checked_add(next)?;
                if pos > struct_end {
                    return None;
                }
                depth += 1;
                node_count += 1;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            FDT_PROP => {
                if depth == 0 {
                    return None;
                }
                let len = fdt_read_be_u32(dtb, pos)? as usize;
                let nameoff = fdt_read_be_u32(dtb, pos + 4)? as usize;
                pos = pos.checked_add(8)?;
                if nameoff >= strings.len() {
                    return None;
                }
                let mut name_end = None;
                let mut j = nameoff;
                while j < strings.len() {
                    if strings[j] == 0 {
                        name_end = Some(j);
                        break;
                    }
                    j += 1;
                }
                let prop_name = &strings[nameoff..name_end?];
                let val_end = pos.checked_add(len)?;
                let next = pos.checked_add(fdt_align4(len))?;
                if val_end > struct_end || next > struct_end {
                    return None;
                }
                let val = &dtb[pos..val_end];
                if prop_name == b"compatible" {
                    if val == b"arm,psci-0.2\0" {
                        has_psci = true;
                    } else if val == b"arm,pl011\0" {
                        has_pl011 = true;
                    }
                }
                pos = next;
                prop_count += 1;
            }
            FDT_END => {
                if depth != 0 {
                    return None;
                }
                return Some(K18FdtSummary {
                    totalsize,
                    node_count,
                    prop_count,
                    has_psci,
                    has_pl011,
                });
            }
            _ => return None,
        }
    }
    None
}

/// Action returned by the `EL2` `PSCI 0.2` dispatcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum K18PsciAction {
    Return(u64),
    SystemOff,
    SystemReset,
}

/// Dispatches ARM DEN0022D `PSCI 0.2` hypercalls from Guest `EL1` (`HVC #0`).
pub const fn k18_psci_dispatch(func_id: u64, arg1: u64) -> K18PsciAction {
    match func_id {
        PSCI_0_2_FN_VERSION => K18PsciAction::Return(PSCI_VERSION_0_2),
        PSCI_1_0_FN_FEATURES => match arg1 {
            PSCI_0_2_FN_VERSION
            | PSCI_0_2_FN_SYSTEM_OFF
            | PSCI_0_2_FN_SYSTEM_RESET
            | PSCI_1_0_FN_FEATURES => K18PsciAction::Return(PSCI_RET_SUCCESS),
            _ => K18PsciAction::Return(PSCI_RET_NOT_SUPPORTED),
        },
        PSCI_0_2_FN_SYSTEM_OFF => K18PsciAction::SystemOff,
        PSCI_0_2_FN_SYSTEM_RESET => K18PsciAction::SystemReset,
        _ => K18PsciAction::Return(PSCI_RET_NOT_SUPPORTED),
    }
}

/// Pure `#![no_std]` virtual `PL011` console with Ring-0 ANSI/control-byte sanitization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K18VirtualUart {
    tx_buf: [u8; 64],
    tx_len: usize,
    sanitized_drops: u32,
    fr_reads: u32,
    id_reads: u32,
}

impl Default for K18VirtualUart {
    fn default() -> Self {
        Self::new()
    }
}

impl K18VirtualUart {
    /// Creates an empty virtual `PL011` console state machine.
    pub const fn new() -> Self {
        Self {
            tx_buf: [0u8; 64],
            tx_len: 0,
            sanitized_drops: 0,
            fr_reads: 0,
            id_reads: 0,
        }
    }

    /// Reads a 32-bit virtual `PL011` register at `offset`.
    pub fn read32(&mut self, offset: u64) -> Option<u32> {
        match offset {
            0x018 => {
                self.fr_reads = self.fr_reads.saturating_add(1);
                Some(PL011_FR_TXFE_RXFE)
            }
            PL011_PERIPHID0_OFFSET => {
                self.id_reads = self.id_reads.saturating_add(1);
                Some(PL011_PERIPHID0_VALUE)
            }
            _ => None,
        }
    }

    /// Handles a 32-bit virtual `PL011` data register write, dropping non-printable control bytes.
    pub fn write32(&mut self, offset: u64, val: u32) -> bool {
        if offset != 0x000 {
            return false;
        }
        let byte = (val & 0xFF) as u8;
        if (0x20..=0x7E).contains(&byte) || byte == b'\n' {
            if self.tx_len < self.tx_buf.len() {
                self.tx_buf[self.tx_len] = byte;
                self.tx_len += 1;
            }
        } else {
            self.sanitized_drops = self.sanitized_drops.saturating_add(1);
        }
        true
    }

    pub fn tx_bytes(&self) -> &[u8] {
        &self.tx_buf[..self.tx_len]
    }

    pub const fn sanitized_drops(&self) -> u32 {
        self.sanitized_drops
    }

    pub const fn fr_reads(&self) -> u32 {
        self.fr_reads
    }

    pub const fn id_reads(&self) -> u32 {
        self.id_reads
    }
}

/// Measured facts printed on the K18 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K18BootSummary {
    pub fdt_ok: bool,
    pub psci_ok: bool,
    pub vuart_ok: bool,
    pub ansi_drop: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k18_line(summary: K18BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K18 fdt=");
    push_bytes(buf, &mut pos, if summary.fdt_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" psci=");
    push_bytes(buf, &mut pos, if summary.psci_ok { b"0.2" } else { b"err" });
    push_bytes(buf, &mut pos, b" vuart=");
    push_bytes(buf, &mut pos, if summary.vuart_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" ansi_drop=");
    push_decimal(buf, &mut pos, summary.ansi_drop as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K18 verification line.
pub fn contains_k18_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K18_EXPECTED_LINE.len())
        .any(|window| window == K18_EXPECTED_LINE)
}

/// Unmapped Stage-2 IPA exposing the trapped K17 `VirtIO 1.2` `virtio-blk` device.
pub const K17_VIRTIO_BLK_IPA: u64 = 0x0000_0000_8400_0000;

/// Register window size of the K17 `VirtIO-MMIO v2` `virtio-blk` device (`0x100..=0x107` capacity).
pub const K17_VIRTIO_BLK_SIZE: u64 = 0x108;

/// `VirtIO` block device ID (`virtio-blk`, `DeviceID` offset `0x08`).
pub const K17_VIRTIO_DEV_BLK: u32 = 2;

/// Virtual SPI interrupt ID injected through `GICH_LR0` on K17 `QueueNotify`.
pub const K17_VIRTIO_BLK_IRQ_ID: u32 = 50;

/// Sector size in bytes for the K17 `virtio-blk` RAM disk.
pub const K17_BLK_SECTOR_SIZE: usize = 512;

/// Total sector capacity of the K17 `virtio-blk` RAM disk.
pub const K17_BLK_SECTORS: u64 = 2;

/// Valid target sector exercised by the K17 write/read round-trip.
pub const K17_BLK_TARGET_SECTOR: u64 = 1;

/// Out-of-bounds sector index used to prove `VIRTIO_BLK_S_IOERR`.
pub const K17_BLK_OOB_SECTOR: u64 = 9;

/// Magic 64-bit pattern stored at the start (and inverted at the end) of the K17 sector.
pub const K17_BLK_MAGIC: u64 = 0x4D4E_4B31_3742_4C4B;

/// `VirtIO` split-ring descriptor flag indicating continuation at `next`.
pub const VIRTQ_DESC_F_NEXT: u16 = 1;

/// `virtio-blk` request type for reading sectors from device to guest (`IN`).
pub const VIRTIO_BLK_T_IN: u32 = 0;

/// `virtio-blk` request type for writing sectors from guest to device (`OUT`).
pub const VIRTIO_BLK_T_OUT: u32 = 1;

/// `virtio-blk` completion status indicating success.
pub const VIRTIO_BLK_S_OK: u8 = 0;

/// `virtio-blk` completion status indicating device or bounds error.
pub const VIRTIO_BLK_S_IOERR: u8 = 1;

/// `virtio-blk` completion status indicating unsupported request type.
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

/// `VirtIO 1.2` `virtio-blk` request header (`16` bytes, little-endian).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioBlkReqHeader {
    pub req_type: u32,
    pub reserved: u32,
    pub sector: u64,
}

/// Validates a 3-descriptor `virtio-blk` chain `[header -> data -> status]` against DMA bounds and flags.
pub const fn validate_k17_blk_chain(
    hdr: VirtqDesc,
    data: VirtqDesc,
    status: VirtqDesc,
    req_type: u32,
    dma_base: u64,
    dma_size: u64,
) -> bool {
    let hdr_ok = (hdr.flags & VIRTQ_DESC_F_NEXT) != 0
        && (hdr.flags & VIRTQ_DESC_F_WRITE) == 0
        && hdr.len == 16
        && k16_dma_range_allowed(hdr.addr, 16, dma_base, dma_size);
    let data_flag_ok = match req_type {
        VIRTIO_BLK_T_IN => (data.flags & VIRTQ_DESC_F_WRITE) != 0,
        VIRTIO_BLK_T_OUT => (data.flags & VIRTQ_DESC_F_WRITE) == 0,
        _ => false,
    };
    let data_ok = (data.flags & VIRTQ_DESC_F_NEXT) != 0
        && data_flag_ok
        && data.len == K17_BLK_SECTOR_SIZE as u32
        && k16_dma_range_allowed(data.addr, K17_BLK_SECTOR_SIZE as u32, dma_base, dma_size);
    let status_ok = (status.flags & VIRTQ_DESC_F_NEXT) == 0
        && (status.flags & VIRTQ_DESC_F_WRITE) != 0
        && status.len == 1
        && k16_dma_range_allowed(status.addr, 1, dma_base, dma_size);
    hdr_ok && data_ok && status_ok
}

/// Pure `#![no_std]` `VirtIO 1.2` chained split-virtqueue `virtio-blk` RAM disk device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K17VirtioBlkDev {
    ring_base: u64,
    ring_size: u64,
    dma_base: u64,
    dma_size: u64,
    queue_sel: u32,
    queue_num: u32,
    queue_ready: u32,
    desc_ipa: u64,
    avail_ipa: u64,
    used_ipa: u64,
    last_avail_idx: u16,
    status: u32,
    interrupt_status: u32,
    disk: [u8; K17_BLK_SECTOR_SIZE * 2],
    writes_completed: u32,
    reads_completed: u32,
    oob_errors: u32,
    irq_acked: bool,
}

impl K17VirtioBlkDev {
    /// Creates a reset `virtio-blk` device confined to `ring_*` and `dma_*` windows.
    pub const fn new(ring_base: u64, ring_size: u64, dma_base: u64, dma_size: u64) -> Self {
        Self {
            ring_base,
            ring_size,
            dma_base,
            dma_size,
            queue_sel: 0,
            queue_num: 0,
            queue_ready: 0,
            desc_ipa: 0,
            avail_ipa: 0,
            used_ipa: 0,
            last_avail_idx: 0,
            status: 0,
            interrupt_status: 0,
            disk: [0u8; K17_BLK_SECTOR_SIZE * 2],
            writes_completed: 0,
            reads_completed: 0,
            oob_errors: 0,
            irq_acked: false,
        }
    }

    /// Reads a 32-bit `VirtIO-MMIO v2` `virtio-blk` register at `offset`.
    pub const fn read32(&self, offset: u64) -> Option<u32> {
        match offset {
            0x000 => Some(K15_VIRTIO_MAGIC),
            0x004 => Some(K15_VIRTIO_VERSION),
            0x008 => Some(K17_VIRTIO_DEV_BLK),
            0x034 => {
                if self.queue_sel == 0 {
                    Some(K16_VIRTQ_SIZE)
                } else {
                    Some(0)
                }
            }
            0x044 => Some(self.queue_ready),
            0x060 => Some(self.interrupt_status),
            0x070 => Some(self.status),
            0x100 => Some(K17_BLK_SECTORS as u32),
            0x104 => Some((K17_BLK_SECTORS >> 32) as u32),
            _ => None,
        }
    }

    /// Writes a 32-bit `VirtIO-MMIO v2` `virtio-blk` register at `offset`.
    ///
    /// Returns `Some(true)` on `QueueNotify` when queue 0 is configured and ready.
    pub fn write32(&mut self, offset: u64, val: u32) -> Option<bool> {
        match offset {
            0x030 => {
                self.queue_sel = val;
                Some(false)
            }
            0x038 => {
                if self.queue_sel == 0 && val > 0 && val <= K16_VIRTQ_SIZE {
                    self.queue_num = val;
                    Some(false)
                } else {
                    None
                }
            }
            0x044 => {
                if self.queue_sel == 0 && val <= 1 {
                    self.queue_ready = val;
                    Some(false)
                } else {
                    None
                }
            }
            0x050 => {
                if val == 0 && self.is_queue_configured() {
                    Some(true)
                } else {
                    None
                }
            }
            0x064 => {
                self.interrupt_status &= !val;
                if (val & 1) != 0 {
                    self.irq_acked = true;
                }
                Some(false)
            }
            0x070 => {
                self.status = val;
                Some(false)
            }
            0x080 => {
                self.desc_ipa = (self.desc_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x084 => {
                self.desc_ipa = (self.desc_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            0x090 => {
                self.avail_ipa = (self.avail_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x094 => {
                self.avail_ipa = (self.avail_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            0x0A0 => {
                self.used_ipa = (self.used_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x0A4 => {
                self.used_ipa = (self.used_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            _ => None,
        }
    }

    /// Returns `true` when `Status`, `QueueReady`, `QueueNum`, and all ring IPAs are valid.
    pub const fn is_queue_configured(&self) -> bool {
        self.status == K15_VIRTIO_STATUS_READY
            && self.queue_ready == 1
            && self.queue_num == K16_VIRTQ_SIZE
            && k16_dma_range_allowed(self.desc_ipa, 256, self.ring_base, self.ring_size)
            && k16_dma_range_allowed(self.avail_ipa, 40, self.ring_base, self.ring_size)
            && k16_dma_range_allowed(self.used_ipa, 136, self.ring_base, self.ring_size)
    }

    /// Executes one bounds-checked sector read or write against the in-memory RAM disk.
    pub fn execute_blk_op(
        &mut self,
        req_type: u32,
        sector: u64,
        data: &mut [u8; K17_BLK_SECTOR_SIZE],
    ) -> u8 {
        if sector >= K17_BLK_SECTORS {
            self.oob_errors = self.oob_errors.saturating_add(1);
            return VIRTIO_BLK_S_IOERR;
        }
        let off = (sector as usize) * K17_BLK_SECTOR_SIZE;
        match req_type {
            VIRTIO_BLK_T_OUT => {
                self.disk[off..off + K17_BLK_SECTOR_SIZE].copy_from_slice(data);
                self.writes_completed = self.writes_completed.saturating_add(1);
                VIRTIO_BLK_S_OK
            }
            VIRTIO_BLK_T_IN => {
                data.copy_from_slice(&self.disk[off..off + K17_BLK_SECTOR_SIZE]);
                self.reads_completed = self.reads_completed.saturating_add(1);
                VIRTIO_BLK_S_OK
            }
            _ => VIRTIO_BLK_S_UNSUPP,
        }
    }

    pub const fn desc_ipa(&self) -> u64 {
        self.desc_ipa
    }

    pub const fn avail_ipa(&self) -> u64 {
        self.avail_ipa
    }

    pub const fn used_ipa(&self) -> u64 {
        self.used_ipa
    }

    pub const fn last_avail_idx(&self) -> u16 {
        self.last_avail_idx
    }

    pub const fn dma_base(&self) -> u64 {
        self.dma_base
    }

    pub const fn dma_size(&self) -> u64 {
        self.dma_size
    }

    pub fn advance_avail_idx(&mut self) {
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
    }

    pub fn raise_interrupt(&mut self) {
        self.interrupt_status = 1;
    }

    pub const fn writes_completed(&self) -> u32 {
        self.writes_completed
    }

    pub const fn reads_completed(&self) -> u32 {
        self.reads_completed
    }

    pub const fn oob_errors(&self) -> u32 {
        self.oob_errors
    }

    pub const fn irq_acked(&self) -> bool {
        self.irq_acked
    }
}

/// Measured facts printed on the K17 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K17BootSummary {
    pub blk_wr_ok: bool,
    pub blk_rd_ok: bool,
    pub oob_err_ok: bool,
    pub blk_irq: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k17_line(summary: K17BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K17 blk_wr=");
    push_bytes(
        buf,
        &mut pos,
        if summary.blk_wr_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" blk_rd=");
    push_bytes(
        buf,
        &mut pos,
        if summary.blk_rd_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" oob_err=");
    push_bytes(
        buf,
        &mut pos,
        if summary.oob_err_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" blk_irq=");
    push_decimal(buf, &mut pos, summary.blk_irq as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K17 verification line.
pub fn contains_k17_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K17_EXPECTED_LINE.len())
        .any(|window| window == K17_EXPECTED_LINE)
}

/// Unmapped Stage-2 IPA exposing the trapped K16 `VirtIO 1.2` split-virtqueue `virtio-rng` device.
pub const K16_VIRTIO_MMIO_IPA: u64 = 0x0000_0000_8300_0000;

/// Register window size of the K16 `VirtIO-MMIO v2` device.
pub const K16_VIRTIO_MMIO_SIZE: u64 = 0x100;

/// Split-virtqueue ring depth advertised by K16 (`QueueNumMax`).
pub const K16_VIRTQ_SIZE: u32 = 16;

/// Requested entropy byte length per `virtio-rng` descriptor in K16.
pub const K16_RNG_REQ_LEN: u32 = 32;

/// Deterministic SplitMix64 seed used by the K16 `virtio-rng` device.
pub const K16_RNG_SEED: u64 = 0x4D4E_4B31_3600_0001;

/// Forbidden hypervisor `.text` IPA used as the rogue DMA descriptor target in K16.
pub const K16_ROGUE_DMA_IPA: u64 = 0x0000_0000_4008_0000;

/// `VirtIO` split-ring descriptor flag marking a device-writable buffer.
pub const VIRTQ_DESC_F_WRITE: u16 = 2;

/// `VirtIO 1.2` split-virtqueue descriptor entry (`16` bytes, little-endian).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtqDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

/// `VirtIO 1.2` split-virtqueue used ring element (`8` bytes, little-endian).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtqUsedElem {
    pub id: u32,
    pub len: u32,
}

/// Checks that `[addr .. addr + len)` fits inside the authorized guest DMA window `[dma_base .. dma_base + dma_size)`.
pub const fn k16_dma_range_allowed(addr: u64, len: u32, dma_base: u64, dma_size: u64) -> bool {
    if len == 0 || dma_size == 0 || addr < dma_base {
        return false;
    }
    let Some(req_end) = addr.checked_add(len as u64) else {
        return false;
    };
    let Some(win_end) = dma_base.checked_add(dma_size) else {
        return false;
    };
    req_end <= win_end
}

const fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Produces a deterministic 32-byte entropy block using SplitMix64.
pub const fn k16_rng_entropy_block(seed: u64) -> [u8; 32] {
    let mut state = seed;
    let w0 = splitmix64_next(&mut state).to_le_bytes();
    let w1 = splitmix64_next(&mut state).to_le_bytes();
    let w2 = splitmix64_next(&mut state).to_le_bytes();
    let w3 = splitmix64_next(&mut state).to_le_bytes();
    [
        w0[0], w0[1], w0[2], w0[3], w0[4], w0[5], w0[6], w0[7], w1[0], w1[1], w1[2], w1[3], w1[4],
        w1[5], w1[6], w1[7], w2[0], w2[1], w2[2], w2[3], w2[4], w2[5], w2[6], w2[7], w3[0], w3[1],
        w3[2], w3[3], w3[4], w3[5], w3[6], w3[7],
    ]
}

/// Pure `#![no_std]` `VirtIO 1.2` split-virtqueue `virtio-rng` device with DMA window guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K16VirtioRngDev {
    ring_base: u64,
    ring_size: u64,
    dma_base: u64,
    dma_size: u64,
    queue_sel: u32,
    queue_num: u32,
    queue_ready: u32,
    desc_ipa: u64,
    avail_ipa: u64,
    used_ipa: u64,
    last_avail_idx: u16,
    status: u32,
    interrupt_status: u32,
    dma_guard_rejected: bool,
    dma_bytes_written: u32,
    irq_acked: bool,
}

impl K16VirtioRngDev {
    /// Creates a reset `virtio-rng` device confined to `ring_*` and `dma_*` windows.
    pub const fn new(ring_base: u64, ring_size: u64, dma_base: u64, dma_size: u64) -> Self {
        Self {
            ring_base,
            ring_size,
            dma_base,
            dma_size,
            queue_sel: 0,
            queue_num: 0,
            queue_ready: 0,
            desc_ipa: 0,
            avail_ipa: 0,
            used_ipa: 0,
            last_avail_idx: 0,
            status: 0,
            interrupt_status: 0,
            dma_guard_rejected: false,
            dma_bytes_written: 0,
            irq_acked: false,
        }
    }

    /// Reads a 32-bit `VirtIO-MMIO v2` register at `offset`.
    pub const fn read32(&self, offset: u64) -> Option<u32> {
        match offset {
            0x000 => Some(K15_VIRTIO_MAGIC),
            0x004 => Some(K15_VIRTIO_VERSION),
            0x008 => Some(K15_VIRTIO_DEV_RNG),
            0x034 => {
                if self.queue_sel == 0 {
                    Some(K16_VIRTQ_SIZE)
                } else {
                    Some(0)
                }
            }
            0x044 => Some(self.queue_ready),
            0x060 => Some(self.interrupt_status),
            0x070 => Some(self.status),
            _ => None,
        }
    }

    /// Writes a 32-bit `VirtIO-MMIO v2` register at `offset`.
    ///
    /// Returns `Some(true)` on `QueueNotify` when queue 0 is configured and ready.
    pub fn write32(&mut self, offset: u64, val: u32) -> Option<bool> {
        match offset {
            0x030 => {
                self.queue_sel = val;
                Some(false)
            }
            0x038 => {
                if self.queue_sel == 0 && val > 0 && val <= K16_VIRTQ_SIZE {
                    self.queue_num = val;
                    Some(false)
                } else {
                    None
                }
            }
            0x044 => {
                if self.queue_sel == 0 && val <= 1 {
                    self.queue_ready = val;
                    Some(false)
                } else {
                    None
                }
            }
            0x050 => {
                if val == 0 && self.is_queue_configured() {
                    Some(true)
                } else {
                    None
                }
            }
            0x064 => {
                self.interrupt_status &= !val;
                if (val & 1) != 0 {
                    self.irq_acked = true;
                }
                Some(false)
            }
            0x070 => {
                self.status = val;
                Some(false)
            }
            0x080 => {
                self.desc_ipa = (self.desc_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x084 => {
                self.desc_ipa = (self.desc_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            0x090 => {
                self.avail_ipa = (self.avail_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x094 => {
                self.avail_ipa = (self.avail_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            0x0A0 => {
                self.used_ipa = (self.used_ipa & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                Some(false)
            }
            0x0A4 => {
                self.used_ipa = (self.used_ipa & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                Some(false)
            }
            _ => None,
        }
    }

    /// Returns `true` when `Status`, `QueueReady`, `QueueNum`, and all ring IPAs are valid.
    pub const fn is_queue_configured(&self) -> bool {
        self.status == K15_VIRTIO_STATUS_READY
            && self.queue_ready == 1
            && self.queue_num == K16_VIRTQ_SIZE
            && k16_dma_range_allowed(self.desc_ipa, 256, self.ring_base, self.ring_size)
            && k16_dma_range_allowed(self.avail_ipa, 40, self.ring_base, self.ring_size)
            && k16_dma_range_allowed(self.used_ipa, 136, self.ring_base, self.ring_size)
    }

    pub const fn desc_ipa(&self) -> u64 {
        self.desc_ipa
    }

    pub const fn avail_ipa(&self) -> u64 {
        self.avail_ipa
    }

    pub const fn used_ipa(&self) -> u64 {
        self.used_ipa
    }

    pub const fn last_avail_idx(&self) -> u16 {
        self.last_avail_idx
    }

    pub const fn dma_base(&self) -> u64 {
        self.dma_base
    }

    pub const fn dma_size(&self) -> u64 {
        self.dma_size
    }

    pub fn advance_avail_idx(&mut self) {
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
    }

    pub fn record_guard_reject(&mut self) {
        self.dma_guard_rejected = true;
    }

    pub fn record_dma_write(&mut self, bytes: u32) {
        self.dma_bytes_written = self.dma_bytes_written.saturating_add(bytes);
    }

    pub fn raise_interrupt(&mut self) {
        self.interrupt_status = 1;
    }

    pub const fn dma_guard_rejected(&self) -> bool {
        self.dma_guard_rejected
    }

    pub const fn dma_bytes_written(&self) -> u32 {
        self.dma_bytes_written
    }

    pub const fn irq_acked(&self) -> bool {
        self.irq_acked
    }
}

/// Measured facts printed on the K16 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K16BootSummary {
    pub virtq_ok: bool,
    pub dma_bytes: u32,
    pub dma_guard_ok: bool,
    pub rng_irq: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k16_line(summary: K16BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K16 virtq=");
    push_bytes(buf, &mut pos, if summary.virtq_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" dma_bytes=");
    push_decimal(buf, &mut pos, summary.dma_bytes as usize);
    push_bytes(buf, &mut pos, b" dma_guard=");
    push_bytes(
        buf,
        &mut pos,
        if summary.dma_guard_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" rng_irq=");
    push_decimal(buf, &mut pos, summary.rng_irq as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K16 verification line.
pub fn contains_k16_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K16_EXPECTED_LINE.len())
        .any(|window| window == K16_EXPECTED_LINE)
}

/// Unmapped Stage-2 IPA exposing the trapped K15 `VirtIO-MMIO v2` `virtio-rng` device.
pub const K15_VIRTIO_MMIO_IPA: u64 = 0x0000_0000_8200_0000;

/// Register window size of the K15 `VirtIO-MMIO v2` device.
pub const K15_VIRTIO_MMIO_SIZE: u64 = 0x100;

/// Little-endian `"virt"` `VirtIO-MMIO` magic value (`MagicValue` offset `0x00`).
pub const K15_VIRTIO_MAGIC: u32 = 0x7472_6976;

/// Modern `VirtIO 1.x` MMIO version (`Version` offset `0x04`).
pub const K15_VIRTIO_VERSION: u32 = 2;

/// `VirtIO` entropy device ID (`virtio-rng`, `DeviceID` offset `0x08`).
pub const K15_VIRTIO_DEV_RNG: u32 = 4;

/// `ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK` status bits (`Status` offset `0x70`).
pub const K15_VIRTIO_STATUS_READY: u32 = 0x0F;

/// Virtual SPI interrupt ID injected through `GICH_LR0` on `QueueNotify`.
pub const K15_VIRTIO_IRQ_ID: u32 = 49;

/// `SVC` immediate executed by the Guest `EL0` payload inside K15.
pub const K15_EL0_SVC_IMM: u16 = 0x0015;

/// Argument token verified by Guest `EL1` on `SVC #0x15`.
pub const K15_EL0_MAGIC: u64 = 0x4B15;

/// Pure `#![no_std]` `VirtIO-MMIO v2` `virtio-rng` register state machine for K15.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K15VirtioMmioDev {
    status: u32,
    interrupt_status: u32,
    queue_notified: bool,
    irq_acked: bool,
}

impl Default for K15VirtioMmioDev {
    fn default() -> Self {
        Self::new()
    }
}

impl K15VirtioMmioDev {
    /// Creates a reset `VirtIO-MMIO v2` device state machine.
    pub const fn new() -> Self {
        Self {
            status: 0,
            interrupt_status: 0,
            queue_notified: false,
            irq_acked: false,
        }
    }

    /// Reads a 32-bit register at `offset` within [`K15_VIRTIO_MMIO_SIZE`].
    pub const fn read32(&self, offset: u64) -> Option<u32> {
        match offset {
            0x000 => Some(K15_VIRTIO_MAGIC),
            0x004 => Some(K15_VIRTIO_VERSION),
            0x008 => Some(K15_VIRTIO_DEV_RNG),
            0x060 => Some(self.interrupt_status),
            0x070 => Some(self.status),
            _ => None,
        }
    }

    /// Writes a 32-bit register at `offset`.
    ///
    /// Returns `Some(true)` when `QueueNotify` requires `EL2` to inject `vSPI 49`.
    pub fn write32(&mut self, offset: u64, val: u32) -> Option<bool> {
        match offset {
            0x070 => {
                self.status = val;
                if val == 0 {
                    self.interrupt_status = 0;
                    self.queue_notified = false;
                    self.irq_acked = false;
                }
                Some(false)
            }
            0x050 => {
                if self.status == K15_VIRTIO_STATUS_READY && val == 0 {
                    self.interrupt_status = 1;
                    self.queue_notified = true;
                    Some(true)
                } else {
                    None
                }
            }
            0x064 => {
                self.interrupt_status &= !val;
                if (val & 1) != 0 {
                    self.irq_acked = true;
                }
                Some(false)
            }
            _ => None,
        }
    }

    /// Returns `true` after `DRIVER_OK`, queue notify, and interrupt acknowledge complete.
    pub const fn handshake_complete(&self) -> bool {
        self.status == K15_VIRTIO_STATUS_READY
            && self.queue_notified
            && self.irq_acked
            && self.interrupt_status == 0
    }
}

/// Guest Stage-1 mapping parameters for the K15 `EL2 -> EL1 -> EL0` proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K15GuestMapSpec {
    pub layout: KernelLayout,
    pub el0_code_pa: usize,
    pub el0_stack_pa: usize,
    pub l2_pa: u64,
    pub l3_pa: u64,
}

/// Builds Guest `EL1` Stage-1 tables with `EL0` RX/RW+XN pages and Device block `L1[2]` for VirtIO.
pub fn build_k15_guest_s1_tables(
    spec: K15GuestMapSpec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
) -> bool {
    if !build_stage1_tables(spec.layout, l1, l2, l3, spec.l2_pa, spec.l3_pa) {
        return false;
    }
    let data_range = spec.layout.rodata_end..spec.layout.ram_end;
    let aligned =
        spec.el0_code_pa.is_multiple_of(PAGE_SIZE) && spec.el0_stack_pa.is_multiple_of(PAGE_SIZE);
    let in_range =
        data_range.contains(&spec.el0_code_pa) && data_range.contains(&spec.el0_stack_pa);
    if !aligned || !in_range || spec.el0_code_pa == spec.el0_stack_pa {
        return false;
    }
    l1.0[2] = device_l1_block(0x8000_0000);
    let code_idx = (spec.el0_code_pa - RAM_L2_BASE) / PAGE_SIZE;
    let stack_idx = (spec.el0_stack_pa - RAM_L2_BASE) / PAGE_SIZE;
    l3.0[code_idx] = l3_el0_code_desc(spec.el0_code_pa as u64);
    l3.0[stack_idx] = l3_el0_data_desc(spec.el0_stack_pa as u64);
    true
}

/// Measured facts printed on the K15 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K15BootSummary {
    pub el0_in_vm_ok: bool,
    pub virtio_mmio_ok: bool,
    pub virtio_irq: u32,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k15_line(summary: K15BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K15 el0_in_vm=");
    push_bytes(
        buf,
        &mut pos,
        if summary.el0_in_vm_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" virtio_mmio=");
    push_bytes(
        buf,
        &mut pos,
        if summary.virtio_mmio_ok {
            b"ok"
        } else {
            b"err"
        },
    );
    push_bytes(buf, &mut pos, b" virtio_irq=");
    push_decimal(buf, &mut pos, summary.virtio_irq as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K15 verification line.
pub fn contains_k15_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K15_EXPECTED_LINE.len())
        .any(|window| window == K15_EXPECTED_LINE)
}

/// QEMU `virt` `GICv2` virtual interface control (`GICH`) MMIO base address.
pub const GICH_BASE: usize = 0x0803_0000;

/// `GICH_HCR` offset (hypervisor control register).
pub const GICH_HCR: usize = 0x000;

/// `GICH_VTR` offset (virtualization type register).
pub const GICH_VTR: usize = 0x004;

/// `GICH_LR0` offset (list register 0).
pub const GICH_LR0: usize = 0x100;

/// QEMU `virt` `GICv2` virtual CPU interface (`GICV`) MMIO base address.
pub const GICV_BASE: usize = 0x0804_0000;

/// Virtual SPI interrupt ID injected through `GICH_LR0` in K14.
pub const K14_VGIC_SPI_ID: u32 = 48;

/// First Guest Stage-1 VA aliased to [`K14_MAPPED_IPA`].
pub const K14_ALIAS_VA: u64 = 0x0000_0000_4020_0000;

/// Guest Stage-1 VA mapped to [`K14_UNMAPPED_IPA`] to trigger `HPFAR_EL2` fault.
pub const K14_FAULT_VA: u64 = 0x0000_0000_4020_1000;

/// Second Guest Stage-1 VA aliased to [`K14_MAPPED_IPA`].
pub const K14_ALIAS2_VA: u64 = 0x0000_0000_4020_2000;

/// Stage-2 mapped `2 MiB`-aligned IPA backing both K14 Guest VA aliases.
pub const K14_MAPPED_IPA: u64 = 0x0000_0000_4100_0000;

/// Stage-2 unmapped `2 MiB`-aligned IPA faulted through [`K14_FAULT_VA`].
pub const K14_UNMAPPED_IPA: u64 = 0x0000_0000_4120_0000;

/// Extracts the faulting `4 KiB`-aligned IPA from `HPFAR_EL2`.
pub const fn decode_hpfar_ipa(hpfar: u64) -> u64 {
    (hpfar & 0x0000_0FFF_FFFF_FFF0) << 8
}

/// Encodes a pending virtual interrupt entry for `GICH_LRn`.
pub const fn gich_lr_pending(virtual_id: u32, priority5: u32) -> u32 {
    (0b01u32 << 28) | ((priority5 & 0x1F) << 23) | (virtual_id & 0x03FF)
}

/// Extracts the 2-bit state field (`0=invalid`, `1=pending`, `2=active`, `3=pending+active`) from `GICH_LRn`.
pub const fn gich_lr_state(lr: u32) -> u32 {
    (lr >> 28) & 0x03
}

/// Extracts the number of implemented list registers from `GICH_VTR`.
pub const fn gich_vtr_list_regs(vtr: u32) -> u32 {
    (vtr & 0x3F) + 1
}

/// Physical addresses of the K14 Guest Stage-1 subtables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K14GuestTableAddrs {
    pub l2_pa: u64,
    pub l3_low_pa: u64,
    pub l3_high_pa: u64,
}

/// Builds Guest `EL1` Stage-1 tables with two VA aliases to [`K14_MAPPED_IPA`] and one to [`K14_UNMAPPED_IPA`].
pub fn build_k14_guest_s1_tables(
    layout: KernelLayout,
    addrs: K14GuestTableAddrs,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3_low: &mut PageTable,
    l3_high: &mut PageTable,
) -> bool {
    if !addrs.l3_high_pa.is_multiple_of(PAGE_SIZE as u64) {
        return false;
    }
    if !build_stage1_tables(layout, l1, l2, l3_low, addrs.l2_pa, addrs.l3_low_pa) {
        return false;
    }
    *l3_high = PageTable::EMPTY;
    l2.0[1] = table_desc(addrs.l3_high_pa);
    l3_high.0[0] = l3_page_desc(K14_MAPPED_IPA, true, false);
    l3_high.0[1] = l3_page_desc(K14_UNMAPPED_IPA, true, false);
    l3_high.0[2] = l3_page_desc(K14_MAPPED_IPA, true, false);
    true
}

/// Builds Hypervisor Stage-2 tables with [`K14_MAPPED_IPA`] mapped and [`K14_UNMAPPED_IPA`] unmapped.
pub fn build_stage2_k14(l1: &mut PageTable, l2: &mut PageTable, l2_pa: u64) -> bool {
    let unmapped_idx = ((K14_UNMAPPED_IPA - 0x4000_0000) / S2_L2_BLOCK_SIZE) as usize;
    if unmapped_idx >= 512 {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    l1.0[0] = s2_l1_block(0, true, false);
    l1.0[1] = table_desc(l2_pa);
    let mut i = 0usize;
    while i < 512 {
        let pa = 0x4000_0000u64 + (i as u64) * S2_L2_BLOCK_SIZE;
        l2.0[i] = if i == unmapped_idx {
            0
        } else {
            s2_l2_block(pa, true)
        };
        i += 1;
    }
    l1.0[0] != 0 && l1.0[1] != 0 && l1.0[2] == 0 && l2.0[unmapped_idx] == 0
}

/// Measured facts printed on the K14 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K14BootSummary {
    pub s1_s2_on: bool,
    pub hpfar_ok: bool,
    pub vgic_irq: u32,
    pub lr_eoi_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k14_line(summary: K14BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K14 s1_s2=");
    push_bytes(buf, &mut pos, if summary.s1_s2_on { b"on" } else { b"off" });
    push_bytes(buf, &mut pos, b" hpfar=");
    push_bytes(buf, &mut pos, if summary.hpfar_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" vgic_irq=");
    push_decimal(buf, &mut pos, summary.vgic_irq as usize);
    push_bytes(buf, &mut pos, b" lr_eoi=");
    push_bytes(
        buf,
        &mut pos,
        if summary.lr_eoi_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K14 verification line.
pub fn contains_k14_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K14_EXPECTED_LINE.len())
        .any(|window| window == K14_EXPECTED_LINE)
}

/// `HVC` immediate for dual-core `EL2` rendezvous barrier and cross-core `TtasLock` test.
pub const K13_HVC_BARRIER: u16 = 0x000E;

/// `HVC` immediate for per-CPU guest exit in K13.
pub const K13_HVC_EXIT: u16 = 0x000F;

/// Magic token written and read back by `VMID 1` on `pCPU 0` in K13.
pub const K13_VM1_MAGIC: u64 = 0x564D_3133_534D_5031;

/// Magic token returned by `VMID 2` on `pCPU 1` after its parallel Stage-2 fault in K13.
pub const K13_VM2_MAGIC: u64 = 0x564D_3233_534D_5032;

/// Returns the byte offset into the two-slot per-CPU `EL2` stack pointer array.
pub const fn k13_smp_slot_offset(mpidr: u64) -> Option<usize> {
    let aff0 = decode_mpidr_aff0(mpidr) as usize;
    if aff0 < 2 { Some(aff0 * 8) } else { None }
}

/// Measured facts printed on the K13 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K13BootSummary {
    pub smp_el2: usize,
    pub vmid_par_ok: bool,
    pub iso_par_ok: bool,
    pub lock_el2_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k13_line(summary: K13BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K13 smp_el2=");
    push_decimal(buf, &mut pos, summary.smp_el2);
    push_bytes(buf, &mut pos, b" vmid_par=");
    push_bytes(
        buf,
        &mut pos,
        if summary.vmid_par_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" iso_par=");
    push_bytes(
        buf,
        &mut pos,
        if summary.iso_par_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" lock_el2=");
    push_bytes(
        buf,
        &mut pos,
        if summary.lock_el2_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K13 verification line.
pub fn contains_k13_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K13_EXPECTED_LINE.len())
        .any(|window| window == K13_EXPECTED_LINE)
}

/// `GICD_IPRIORITYR6` offset (IRQs `24..=27`, including `CNTHP` PPI `26`).
pub const GICD_IPRIORITYR6: usize = 0x418;

/// Non-secure `EL2` physical timer (`CNTHP`) PPI interrupt ID on ARMv8 `GICv2`.
pub const EL2_TIMER_PPI_INTID: u32 = 26;

/// `TCR_EL2`: `T0SZ=25` (39-bit VA), 4 KiB granule, WB Inner Shareable, 40-bit PA, `RES1` bits 23 and 31.
pub const TCR_EL2_VALUE: u64 =
    25 | (0b01 << 8) | (0b01 << 10) | (0b11 << 12) | (0b010u64 << 16) | (1 << 23) | (1 << 31);

/// `HVC` immediate for capability-gated cross-VM IPC send in K12.
pub const K12_HVC_IPC_SEND: u16 = 0x000C;

/// `HVC` immediate for capability-gated cross-VM IPC receive in K12.
pub const K12_HVC_IPC_RECV: u16 = 0x000D;

/// Builds a `1 GiB` `EL2` (`E2H=0`) Stage-1 Device-nGnRnE block descriptor (`XN=1`, `AP=0b01`).
pub const fn el2_device_l1_block(pa: u64) -> u64 {
    (pa & 0x0000_FFFF_C000_0000)
        | DESC_VALID
        | DESC_AF
        | DESC_ATTR_DEVICE
        | DESC_AP_EL0_RW
        | DESC_UXN
}

/// Builds an L3 `4 KiB` `EL2` (`E2H=0`) Normal page descriptor rejecting `W+X` mappings (`0`).
pub const fn l3_el2_page_desc(pa: u64, writable: bool, executable: bool) -> u64 {
    if writable && executable {
        return 0;
    }
    let ap = if writable {
        DESC_AP_EL0_RW
    } else {
        DESC_AP_EL0_RO
    };
    let xn = if executable { 0 } else { DESC_UXN };
    (pa & 0x0000_FFFF_FFFF_F000)
        | DESC_TABLE_OR_PAGE
        | DESC_AF
        | DESC_SH_INNER
        | DESC_ATTR_NORMAL
        | ap
        | xn
}

/// Populates identity-mapped `EL2` Stage-1 L1/L2/L3 tables enforcing `W^X` and unmapped guard pages.
pub fn build_stage1_el2_tables(
    layout: KernelLayout,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
    l2_pa: u64,
    l3_pa: u64,
) -> bool {
    if !layout.is_valid()
        || !l2_pa.is_multiple_of(PAGE_SIZE as u64)
        || !l3_pa.is_multiple_of(PAGE_SIZE as u64)
    {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;

    l1.0[0] = el2_device_l1_block(0);
    l1.0[1] = table_desc(l2_pa);
    l1.0[PCIE_ECAM_L1_INDEX] = el2_device_l1_block(PCIE_ECAM_L1_BASE);
    l2.0[0] = table_desc(l3_pa);

    let mut addr = layout.text_start;
    while addr < layout.ram_end {
        let idx = (addr - RAM_L2_BASE) / PAGE_SIZE;
        let desc = if addr < layout.text_end {
            l3_el2_page_desc(addr as u64, false, true)
        } else if addr < layout.rodata_end {
            l3_el2_page_desc(addr as u64, false, false)
        } else {
            l3_el2_page_desc(addr as u64, true, false)
        };
        if desc == 0 {
            return false;
        }
        l3.0[idx] = desc;
        addr += PAGE_SIZE;
    }
    true
}

/// Measured facts printed on the K12 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K12BootSummary {
    pub el2_mmu_on: bool,
    pub preempt_irq: u32,
    pub vm_ipc_ok: bool,
    pub revoke_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k12_line(summary: K12BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K12 el2_mmu=");
    push_bytes(
        buf,
        &mut pos,
        if summary.el2_mmu_on { b"on" } else { b"off" },
    );
    push_bytes(buf, &mut pos, b" preempt_irq=");
    push_decimal(buf, &mut pos, summary.preempt_irq as usize);
    push_bytes(buf, &mut pos, b" vm_ipc=");
    push_bytes(
        buf,
        &mut pos,
        if summary.vm_ipc_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" revoke=");
    push_bytes(
        buf,
        &mut pos,
        if summary.revoke_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K12 verification line.
pub fn contains_k12_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K12_EXPECTED_LINE.len())
        .any(|window| window == K12_EXPECTED_LINE)
}

/// `HCR_EL2.TWI`: trap `WFI` instructions executed at `EL1` to `EL2`.
pub const HCR_EL2_TWI: u64 = 1 << 13;

/// `CNTHCTL_EL2` bits `EL1PCTEN | EL1PCEN` allowing Guest `EL1` reads of `CNTPCT_EL0`.
pub const CNTHCTL_EL2_EL1PCTEN: u64 = 0b11;

/// AArch64 `ESR_EL2.EC` value for a trapped `WF*` instruction.
pub const ESR_EC_WFX: u32 = 0x01;

/// Stage-2 Level 2 (`2 MiB` block) Instruction Abort permission fault `IFSC`.
pub const ESR_IABT_IFSC_PERM_L2: u32 = 0x0E;

/// `2 MiB`-aligned IPA mapped read-write with Stage-2 execute-never (`S2 XN`) in K11.
pub const K11_S2_NX_IPA: u64 = 0x0000_0000_4100_0000;

/// Non-zero virtual counter offset applied via `CNTVOFF_EL2` during K11.
pub const K11_CNTVOFF: u64 = 0x0000_0010_0000_0000;

/// `HVC` immediate issued by Guest `EL1` for K11 virtual counter and `EL2` capability audit.
pub const K11_HVC_CAP_CHECK: u16 = 0x000B;

/// Reply token written to guest `x0` when `HVC #0x0B` succeeds.
pub const K11_HVC_CAP_REPLY: u64 = 0x4341_503B;

/// Builds Stage-2 tables with RAM mapped in `2 MiB` blocks and [`K11_S2_NX_IPA`] marked `S2 XN`.
pub fn build_stage2_k11(l1: &mut PageTable, l2: &mut PageTable, l2_pa: u64) -> bool {
    let nx_idx = ((K11_S2_NX_IPA - 0x4000_0000) / S2_L2_BLOCK_SIZE) as usize;
    if nx_idx >= 512 {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    l1.0[0] = s2_l1_block(0, true, false);
    l1.0[1] = table_desc(l2_pa);
    let mut i = 0usize;
    while i < 512 {
        let pa = 0x4000_0000u64 + (i as u64) * S2_L2_BLOCK_SIZE;
        l2.0[i] = s2_l2_block(pa, i != nx_idx);
        i += 1;
    }
    l1.0[0] != 0 && l1.0[1] != 0 && l1.0[2] == 0 && l2.0[nx_idx] != 0
}

/// Returns `true` when `esr` is a Stage-2 Level 2 Instruction Abort permission fault (`S2 XN`).
pub const fn is_k11_s2_xn_fault(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_IABT_LOWER
        && (decode_esr_iss(esr) & ESR_DABT_DFSC_MASK) == ESR_IABT_IFSC_PERM_L2
}

/// Returns `true` when `esr` reports a trapped `WFI` instruction (`EC = 0x01`, `TI = 0`).
pub const fn is_k11_trapped_wfi(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_WFX && (decode_esr_iss(esr) & 0x03) == 0
}

/// Verifies `CNTVCT_EL0` sits inside `[p0 - offset ..= p1 - offset]` with wraparound safety.
pub const fn verify_virtual_counter_window(p0: u64, v: u64, p1: u64, offset: u64) -> bool {
    if offset == 0 {
        return false;
    }
    let span = p1.wrapping_sub(p0);
    if span >= (offset >> 1) {
        return false;
    }
    let reconstructed = v.wrapping_add(offset);
    reconstructed.wrapping_sub(p0) <= span
}

/// Measured facts printed on the K11 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K11BootSummary {
    pub s2_xn_ok: bool,
    pub twi_ok: bool,
    pub vcnt_ok: bool,
    pub el2_cap_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k11_line(summary: K11BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K11 s2_xn=");
    push_bytes(buf, &mut pos, if summary.s2_xn_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" twi=");
    push_bytes(buf, &mut pos, if summary.twi_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" vcnt=");
    push_bytes(buf, &mut pos, if summary.vcnt_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" el2_cap=");
    push_bytes(
        buf,
        &mut pos,
        if summary.el2_cap_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K11 verification line.
pub fn contains_k11_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K11_EXPECTED_LINE.len())
        .any(|window| window == K11_EXPECTED_LINE)
}

/// `ESR_EL2.ISS.ISV` bit indicating valid instruction syndrome for Stage-2 MMIO decode.
pub const ESR_DABT_ISV_BIT: u32 = 1 << 24;

/// Unmapped IPA emulating a trapped Stage-2 virtual device MMIO register in K10.
pub const K10_VDEV_MMIO_IPA: u64 = 0x0000_0000_8100_0000;

/// Command word written by Guest `EL1` to `K10_VDEV_MMIO_IPA`.
pub const K10_VDEV_CMD: u64 = 0x4D4E_5631;

/// Acknowledge word returned by `EL2` on a trapped Guest `EL1` MMIO read.
pub const K10_VDEV_ACK: u64 = 0x4143_4B31;

/// `HVC` immediate issued by Guest `EL1`'s virtual IRQ handler to clear `HCR_EL2.VI`.
pub const K10_HVC_VIRQ_EOI: u16 = 0x000A;

/// Token set by Guest `EL1`'s virtual IRQ handler to prove hardware `vIRQ` delivery.
pub const K10_VIRQ_ACK_MAGIC: u64 = 0x5649_5251;

/// `HCR_EL2.IMO`: route physical IRQs to `EL2` and enable `HCR_EL2.VI` virtual IRQ injection.
pub const HCR_EL2_IMO: u64 = 1 << 4;

/// `HCR_EL2.VI`: pending virtual IRQ injected from `EL2` into Guest `EL1`.
pub const HCR_EL2_VI: u64 = 1 << 7;

/// Decoded Stage-2 Data Abort syndrome for trapped virtual MMIO emulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stage2MmioTrap {
    pub is_write: bool,
    pub srt: u8,
    pub access_bytes: u8,
}

/// Decodes a trapped Stage-2 Data Abort `ESR_EL2` when `ISV=1`.
pub const fn decode_s2_mmio_trap(esr: u64) -> Option<Stage2MmioTrap> {
    if decode_esr_ec(esr) != ESR_EC_DABT_LOWER {
        return None;
    }
    let iss = decode_esr_iss(esr);
    if (iss & ESR_DABT_ISV_BIT) == 0 {
        return None;
    }
    let sas = ((iss >> 22) & 0x03) as u8;
    let access_bytes = 1u8 << sas;
    let srt = ((iss >> 16) & 0x1F) as u8;
    let is_write = (iss & ESR_DABT_WNR_BIT) != 0;
    Some(Stage2MmioTrap {
        is_write,
        srt,
        access_bytes,
    })
}

/// Measured facts printed on the K10 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K10BootSummary {
    pub vmmio_wr_ok: bool,
    pub vmmio_rd_ok: bool,
    pub virq_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k10_line(summary: K10BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K10 vmmio_wr=");
    push_bytes(
        buf,
        &mut pos,
        if summary.vmmio_wr_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" vmmio_rd=");
    push_bytes(
        buf,
        &mut pos,
        if summary.vmmio_rd_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" virq=");
    push_bytes(buf, &mut pos, if summary.virq_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K10 verification line.
pub fn contains_k10_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K10_EXPECTED_LINE.len())
        .any(|window| window == K10_EXPECTED_LINE)
}

/// PSCI 0.2 `CPU_OFF` function identifier (32-bit calling convention over `HVC #0`).
pub const PSCI_0_2_FN_CPU_OFF: u64 = 0x8400_0002;

/// PSCI 0.2 `CPU_ON` function identifier (64-bit calling convention over `HVC #0`).
pub const PSCI_0_2_FN64_CPU_ON: u64 = 0xC400_0003;

/// PSCI 0.2 `AFFINITY_INFO` function identifier (64-bit calling convention over `HVC #0`).
pub const PSCI_0_2_FN64_AFFINITY_INFO: u64 = 0xC400_0004;

/// PSCI `AFFINITY_INFO` status indicating target core is powered off.
pub const PSCI_AFFINITY_OFF: i64 = 1;

/// `GICD_IPRIORITYR0` offset (banked SGIs `0..=3` on `GICv2`).
pub const GICD_IPRIORITYR0: usize = 0x400;

/// `GICD_SGIR` offset (software generated interrupt register on `GICv2`).
pub const GICD_SGIR: usize = 0xF00;

/// Software-generated interrupt ID used for CPU 0 -> CPU 1 IPI proof.
pub const SGI_IPI_INTID: u32 = 1;

/// Mailbox token checked by CPU 1 upon receiving `SGI #1`.
pub const K9_IPI_TOKEN: u64 = 0x534D_5039_4950_4931;

/// Lock-protected increments performed per core in the K9 SMP spinlock proof.
pub const K9_LOCK_ITERS: u64 = 64;

/// Extracts the 8-bit `Aff0` core index from `MPIDR_EL1`.
pub const fn decode_mpidr_aff0(mpidr: u64) -> u8 {
    (mpidr & 0xFF) as u8
}

/// Builds a `GICD_SGIR` value targeting a single CPU (`0..=7`) with SGI `0..=15`.
pub const fn gicd_sgir_target_cpu(target_cpu: u8, sgi_id: u8) -> u32 {
    (((1u32 << (target_cpu & 0x07)) & 0xFF) << 16) | ((sgi_id as u32) & 0x0F)
}

/// `#![no_std]` zero-`unsafe` test-and-test-and-set spinlock using acquire/release atomics.
pub struct TtasLock {
    held: AtomicBool,
}

impl Default for TtasLock {
    fn default() -> Self {
        Self::new()
    }
}

impl TtasLock {
    /// Creates an unlocked `TtasLock`.
    pub const fn new() -> Self {
        Self {
            held: AtomicBool::new(false),
        }
    }

    /// Acquires the lock, spinning relaxed while contested.
    pub fn lock(&self) {
        loop {
            if self
                .held
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
            while self.held.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }

    /// Releases the lock.
    pub fn unlock(&self) {
        self.held.store(false, Ordering::Release);
    }

    /// Reports whether the lock is currently held.
    pub fn is_locked(&self) -> bool {
        self.held.load(Ordering::Relaxed)
    }
}

/// Measured facts printed on the K9 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K9BootSummary {
    pub smp_cpus: usize,
    pub psci_cpu1_ok: bool,
    pub sgi_ipi: u32,
    pub lock_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k9_line(summary: K9BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K9 smp=");
    push_decimal(buf, &mut pos, summary.smp_cpus);
    push_bytes(buf, &mut pos, b" psci_cpu1=");
    push_bytes(
        buf,
        &mut pos,
        if summary.psci_cpu1_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" sgi_ipi=");
    push_decimal(buf, &mut pos, summary.sgi_ipi as usize);
    push_bytes(buf, &mut pos, b" lock=");
    push_bytes(buf, &mut pos, if summary.lock_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the expected K9 verification line.
pub fn contains_k9_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K9_EXPECTED_LINE.len())
        .any(|window| window == K9_EXPECTED_LINE)
}

/// Private IPA mapped only for K8 VMID 1.
pub const K8_PRIVATE_IPA: u64 = 0x0000_0000_4100_0000;

/// `HVC` immediate used by the K8 `EL1` guest hypercall probe.
pub const K8_HVC_PING: u16 = 0x0009;

/// Stage-2 `2 MiB` block size.
pub const S2_L2_BLOCK_SIZE: u64 = 2 * 1024 * 1024;

/// K8 VMID for the guest that owns the private IPA.
pub const K8_VMID_A: u64 = 1;

/// K8 VMID for the guest that must fault on the private IPA.
pub const K8_VMID_B: u64 = 2;

/// `HVC` immediate used by the K7 `EL1` guest hypercall probe.
pub const K7_HVC_PING: u16 = 0x0007;

/// `HVC` immediate used by the K7 `EL1` guest to return to `EL2`.
pub const K7_HVC_EXIT: u16 = 0x0008;

/// Unmapped IPA that must raise a Stage-2 translation fault.
pub const K7_UNMAPPED_IPA: u64 = 0x0000_0000_8000_0000;

/// AArch64 `ESR_EL2.EC` value for `HVC` from `AArch64` state.
pub const ESR_EC_HVC64: u32 = 0x16;

/// `HCR_EL2.VM | HCR_EL2.RW` for Stage-2 translation and `AArch64` `EL1`.
pub const HCR_EL2_K7: u64 = (1 << 0) | (1 << 31);

/// `VTCR_EL2` for 32-bit IPA, 4 KiB granule, start level 1, 40-bit PA.
pub const VTCR_EL2_K7: u64 =
    32 | (0b01 << 6) | (0b01 << 8) | (0b01 << 10) | (0b11 << 12) | (0b010 << 16);

/// `SPSR_EL2` value entering `EL1h` with `DAIF` masked.
pub const SPSR_EL2_EL1H_DAIF: u64 = 0x0000_03C5;

/// AArch64 `ESR_EL1.EC` value for an Instruction Abort from a lower exception level (`EL0`).
pub const ESR_EC_IABT_LOWER: u32 = 0x20;

/// `SVC` immediate for sending a capability-gated IPC message from Domain A.
pub const K6_SVC_IPC_SEND: u16 = 0x0030;

/// `SVC` immediate for receiving a capability-gated IPC message in Domain B.
pub const K6_SVC_IPC_RECV: u16 = 0x0031;

/// Return code for an accepted `SVC #0x30` capability-gated send.
pub const K6_IPC_OK: u64 = 0x0000_0001;

/// Return code for a denied `SVC #0x30` send missing required capability rights.
pub const K6_IPC_ERR_DENIED: u64 = 0x0000_000E;

/// Magic message payload transferred across Domain A -> `CapRing` -> Domain B.
pub const K6_IPC_MSG_MAGIC: u64 = 0x4950_4336_CAFE_0006;

/// `SPSR_EL1` value entering `EL0t` with `D|A|F` masked and `I` (IRQ) enabled.
pub const SPSR_EL0T_IRQ_ENABLED: u64 = 0x0000_0340;

/// `SVC` immediate for live `EL0 -> EL1` capability/quota/audit dispatch in K5.
pub const K5_SVC_CAP_AUDIT: u16 = 0x0020;

/// Secret written into Domain A's private page before entering `EL0` wait loop.
pub const K5_DOM_A_SECRET: u64 = 0xA11C_E000_0000_5EC1;

/// Reply token returned by `EL1` to Domain A after live `SVC #0x20` audit.
pub const K5_SVC_AUDIT_REPLY: u64 = 0x4155_4435;

/// Argument token written to Domain B's own stack before its cross-domain probe.
pub const K5_DOM_B_ARG: u64 = 0xB0B0_0000_0000_0002;

/// Kernel `TTBR0_EL1` address space identifier.
pub const K5_ASID_KERNEL: u16 = 0;

/// Domain A `TTBR0_EL1` address space identifier.
pub const K5_ASID_DOM_A: u16 = 1;

/// Domain B `TTBR0_EL1` address space identifier.
pub const K5_ASID_DOM_B: u16 = 2;

/// AArch64 `ESR_EL1.EC` value for a Data Abort from a lower exception level (`EL0`).
pub const ESR_EC_DABT_LOWER: u32 = 0x24;

/// AArch64 `ESR_EL1.EC` value for a Data Abort from the current exception level.
pub const ESR_EC_DABT_CURR: u32 = 0x25;

/// `SVC` immediate for the K4 `EL0 -> EL1` capability ping hypercall.
pub const K4_SVC_CAP_PING: u16 = 0x0010;

/// `SVC` immediate for returning from the K4 `EL0` probe payload back to `EL1`.
pub const K4_SVC_EXIT: u16 = 0x0011;

/// Argument token passed into `EL0` and verified on `SVC #0x10`.
pub const K4_EL0_ARG_MAGIC: u64 = 0x4D4E_4B34;

/// Reply token written by `EL1` into saved `EL0` `x0` on `SVC #0x10`.
pub const K4_EL0_REPLY_MAGIC: u64 = 0x5352_5834;

/// `SPSR_EL1` value entering `EL0t` with `DAIF` masked.
pub const SPSR_EL0T_DAIF_MASKED: u64 = 0x0000_03C0;

/// `ESR_EL1.ISS.WnR` bit indicating a write access caused the Data Abort.
pub const ESR_DABT_WNR_BIT: u32 = 1 << 6;

/// `ESR_EL1.ISS.DFSC` mask for the 6-bit Data Fault Status Code.
pub const ESR_DABT_DFSC_MASK: u32 = 0x3F;

/// `DFSC` encoding for a Level 3 permission fault.
pub const ESR_DABT_DFSC_PERM_L3: u32 = 0x0F;

/// Number of `4 KiB` physical frames reserved in the K3 frame pool (`64 KiB`).
pub const FRAME_POOL_PAGES: usize = 16;

/// Immutable sentinel stored in `.rodata` to verify hardware write-fault trapping.
pub const K3_RO_SENTINEL_VALUE: u64 = 0xCAFE_BABE_DEAD_BEEF;

/// QEMU `virt` PL011 UART base address.
pub const PL011_BASE: usize = 0x0900_0000;

/// PL011 data register offset.
pub const PL011_DR: usize = 0x00;

/// PL011 flag register offset.
pub const PL011_FR: usize = 0x18;

/// PL011 transmit FIFO full bit.
pub const PL011_FR_TXFF: u32 = 1 << 5;

/// AArch64 `ESR_EL1.EC` value for `SVC` instruction execution in `AArch64` state.
pub const ESR_EC_SVC64: u32 = 0x15;

/// Immediate operand used by the K1 synchronous exception self-test (`svc #1`).
pub const K1_SVC_IMM: u16 = 0x0001;

/// PSCI 0.2 `SYSTEM_OFF` function identifier (32-bit calling convention over `HVC #0`).
pub const PSCI_0_2_FN_SYSTEM_OFF: u64 = 0x8400_0008;

/// Base translation granule size (`4 KiB`).
pub const PAGE_SIZE: usize = 4_096;

/// Base physical address of the `2 MiB` RAM window mapped via L3 pages.
pub const RAM_L2_BASE: usize = 0x4000_0000;

/// Span of the `2 MiB` RAM L2 window.
pub const RAM_L2_SIZE: usize = 2 * 1024 * 1024;

/// QEMU `virt` `GICv2` Distributor (`GICD`) MMIO base address.
pub const GICD_BASE: usize = 0x0800_0000;
/// `GICD_CTLR` offset.
pub const GICD_CTLR: usize = 0x000;
/// `GICD_ISENABLER0` offset (SGIs and PPIs `0..=31`).
pub const GICD_ISENABLER0: usize = 0x100;
/// `GICD_IPRIORITYR7` offset (IRQs `28..=31`, including PPI `30`).
pub const GICD_IPRIORITYR7: usize = 0x41C;

/// QEMU `virt` `GICv2` CPU Interface (`GICC`) MMIO base address.
pub const GICC_BASE: usize = 0x0801_0000;
/// `GICC_CTLR` offset.
pub const GICC_CTLR: usize = 0x000;
/// `GICC_PMR` offset (priority mask register).
pub const GICC_PMR: usize = 0x004;
/// `GICC_IAR` offset (interrupt acknowledge register).
pub const GICC_IAR: usize = 0x00C;
/// `GICC_EOIR` offset (end of interrupt register).
pub const GICC_EOIR: usize = 0x010;

/// Non-secure EL1 physical timer PPI interrupt ID on ARMv8 `GICv2`.
pub const TIMER_PPI_INTID: u32 = 30;

/// Lowest spurious interrupt ID returned by `GICC_IAR`.
pub const GIC_SPURIOUS_MIN: u32 = 1_020;

/// `MAIR_EL1`: Attr0 = `0x00` (Device-nGnRnE), Attr1 = `0xFF` (Normal WB-RA-WA).
pub const MAIR_EL1_VALUE: u64 = 0x0000_0000_0000_FF00;

/// `TCR_EL1`: `T0SZ=25` (39-bit VA), 4 KiB granule, Inner Shareable WB, `EPD1=1`, 40-bit PA.
pub const TCR_EL1_VALUE: u64 =
    25 | (0b01 << 8) | (0b01 << 10) | (0b11 << 12) | (1 << 23) | (0b010u64 << 32);

/// `SCTLR_EL1.M`: Stage-1 MMU enable.
pub const SCTLR_M: u64 = 1 << 0;
/// `SCTLR_EL1.C`: data cache enable.
pub const SCTLR_C: u64 = 1 << 2;
/// `SCTLR_EL1.I`: instruction cache enable.
pub const SCTLR_I: u64 = 1 << 12;
/// `SCTLR_EL1.WXN`: write permission implies execute-never.
pub const SCTLR_WXN: u64 = 1 << 19;

/// Stage-1 descriptor bits.
pub const DESC_VALID: u64 = 1;
pub const DESC_TABLE_OR_PAGE: u64 = 0b11;
pub const DESC_ATTR_DEVICE: u64 = 0 << 2;
pub const DESC_ATTR_NORMAL: u64 = 1 << 2;
pub const DESC_AP_EL1_RW: u64 = 0;
pub const DESC_AP_EL0_RW: u64 = 0b01 << 6;
pub const DESC_AP_EL1_RO: u64 = 0b10 << 6;
pub const DESC_AP_EL0_RO: u64 = 0b11 << 6;
pub const DESC_SH_INNER: u64 = 0b11 << 8;
pub const DESC_AF: u64 = 1 << 10;
pub const DESC_NG: u64 = 1 << 11;
pub const DESC_PXN: u64 = 1 << 53;
pub const DESC_UXN: u64 = 1 << 54;

/// A `4 KiB`-aligned AArch64 Stage-1 translation table with `512` descriptors.
#[repr(C, align(4096))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageTable(pub [u64; 512]);

impl PageTable {
    /// Zero-initialized translation table (all entries invalid/fault).
    pub const EMPTY: Self = Self([0; 512]);
}

/// Page-aligned linker boundaries defining `W^X` kernel sections inside RAM L2 window `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelLayout {
    pub text_start: usize,
    pub text_end: usize,
    pub rodata_end: usize,
    pub ram_end: usize,
}

impl KernelLayout {
    /// Returns `true` when every boundary is `4 KiB`-aligned, ordered, and inside the `2 MiB` window.
    pub const fn is_valid(&self) -> bool {
        let end = RAM_L2_BASE + RAM_L2_SIZE;
        self.text_start.is_multiple_of(PAGE_SIZE)
            && self.text_end.is_multiple_of(PAGE_SIZE)
            && self.rodata_end.is_multiple_of(PAGE_SIZE)
            && self.ram_end.is_multiple_of(PAGE_SIZE)
            && self.text_start >= RAM_L2_BASE
            && self.text_start < self.text_end
            && self.text_end <= self.rodata_end
            && self.rodata_end < self.ram_end
            && self.ram_end <= end
    }
}

/// Builds a `1 GiB` L1 Device-nGnRnE block descriptor (`PXN` and `UXN` set).
pub const fn device_l1_block(pa: u64) -> u64 {
    (pa & 0x0000_FFFF_C000_0000) | DESC_VALID | DESC_AF | DESC_ATTR_DEVICE | DESC_PXN | DESC_UXN
}

/// Builds a Stage-2 `1 GiB` block descriptor with `S2AP=RW`.
pub const fn s2_l1_block(pa: u64, device: bool, executable: bool) -> u64 {
    let memattr = if device { 0 } else { 0b1111 << 2 };
    let xn = if executable { 0 } else { 0b10 << 53 };
    (pa & 0x0000_FFFF_C000_0000) | DESC_VALID | DESC_AF | memattr | (0b11 << 6) | DESC_SH_INNER | xn
}

/// Identity-maps QEMU `virt` Device MMIO and RAM into a Stage-2 L1 table.
pub fn build_stage2_identity(l1: &mut PageTable) -> bool {
    *l1 = PageTable::EMPTY;
    l1.0[0] = s2_l1_block(0, true, false);
    l1.0[1] = s2_l1_block(0x4000_0000, false, true);
    l1.0[0] != 0 && l1.0[1] != 0 && l1.0[2] == 0
}

/// Builds a Stage-2 `2 MiB` block descriptor with `S2AP=RW`.
pub const fn s2_l2_block(pa: u64, executable: bool) -> u64 {
    let xn = if executable { 0 } else { 0b10 << 53 };
    (pa & 0x0000_FFFF_FFE0_0000)
        | DESC_VALID
        | DESC_AF
        | (0b1111 << 2)
        | (0b11 << 6)
        | DESC_SH_INNER
        | xn
}

/// Packs a Stage-2 table address and 8-bit VMID into `VTTBR_EL2`.
pub const fn vttbr_with_vmid(table_pa: u64, vmid: u64) -> u64 {
    (table_pa & 0x0000_FFFF_FFFF_F000) | ((vmid & 0xff) << 48)
}

/// Builds a VMID Stage-2 map of Device MMIO plus RAM `2 MiB` blocks.
///
/// When `hide_private` is `true`, the `2 MiB` block at [`K8_PRIVATE_IPA`] stays unmapped.
pub fn build_stage2_vmid(
    l1: &mut PageTable,
    l2: &mut PageTable,
    l2_pa: u64,
    hide_private: bool,
) -> bool {
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    l1.0[0] = s2_l1_block(0, true, false);
    l1.0[1] = table_desc(l2_pa);
    let mut i = 0usize;
    while i < 512 {
        let pa = 0x4000_0000u64 + (i as u64) * S2_L2_BLOCK_SIZE;
        l2.0[i] = s2_l2_block(pa, true);
        i += 1;
    }
    if hide_private {
        let idx = ((K8_PRIVATE_IPA - 0x4000_0000) / S2_L2_BLOCK_SIZE) as usize;
        if idx >= 512 {
            return false;
        }
        l2.0[idx] = 0;
    }
    l1.0[0] != 0 && l1.0[1] != 0 && l1.0[2] == 0 && l2.0[0] != 0
}

/// Builds an L1 or L2 table descriptor pointing to a `4 KiB`-aligned next-level table.
pub const fn table_desc(next_pa: u64) -> u64 {
    (next_pa & 0x0000_FFFF_FFFF_F000) | DESC_TABLE_OR_PAGE
}

/// Builds an L3 `4 KiB` Normal page descriptor while rejecting `W+X` mappings (`0` fault entry).
pub const fn l3_page_desc(pa: u64, writable: bool, executable: bool) -> u64 {
    if writable && executable {
        return 0;
    }
    let ap = if writable {
        DESC_AP_EL1_RW
    } else {
        DESC_AP_EL1_RO
    };
    let pxn = if executable { 0 } else { DESC_PXN };
    (pa & 0x0000_FFFF_FFFF_F000)
        | DESC_TABLE_OR_PAGE
        | DESC_AF
        | DESC_SH_INNER
        | DESC_ATTR_NORMAL
        | ap
        | pxn
        | DESC_UXN
}

/// Builds an L3 `4 KiB` `EL0` execute-only/read-only code descriptor (`PXN=1`, `UXN=0`, `AP_EL0_RO`, `nG`).
pub const fn l3_el0_code_desc(pa: u64) -> u64 {
    (pa & 0x0000_FFFF_FFFF_F000)
        | DESC_TABLE_OR_PAGE
        | DESC_AF
        | DESC_NG
        | DESC_SH_INNER
        | DESC_ATTR_NORMAL
        | DESC_AP_EL0_RO
        | DESC_PXN
}

/// Builds an L3 `4 KiB` `EL0` read-write non-executable data descriptor (`PXN=1`, `UXN=1`, `AP_EL0_RW`, `nG`).
pub const fn l3_el0_data_desc(pa: u64) -> u64 {
    (pa & 0x0000_FFFF_FFFF_F000)
        | DESC_TABLE_OR_PAGE
        | DESC_AF
        | DESC_NG
        | DESC_SH_INNER
        | DESC_ATTR_NORMAL
        | DESC_AP_EL0_RW
        | DESC_PXN
        | DESC_UXN
}

/// Encodes an L1 table physical address with a 16-bit `ASID` into `TTBR0_EL1` format.
pub const fn ttbr0_with_asid(l1_pa: u64, asid: u16) -> u64 {
    ((asid as u64) << 48) | (l1_pa & 0x0000_FFFF_FFFF_F000)
}

/// Page mapping specification for one isolated `EL0` domain address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainMapSpec {
    pub layout: KernelLayout,
    pub code_pa: usize,
    pub own_data_pa: usize,
    pub peer_data_pa: usize,
}

/// Builds Stage-1 tables for an `ASID`-tagged domain with `EL0` code/data and `EL1`-only peer page.
pub fn build_domain_tables(
    spec: DomainMapSpec,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
    l2_pa: u64,
    l3_pa: u64,
) -> bool {
    if !build_stage1_tables(spec.layout, l1, l2, l3, l2_pa, l3_pa) {
        return false;
    }
    let data_range = spec.layout.rodata_end..spec.layout.ram_end;
    let aligned = spec.code_pa.is_multiple_of(PAGE_SIZE)
        && spec.own_data_pa.is_multiple_of(PAGE_SIZE)
        && spec.peer_data_pa.is_multiple_of(PAGE_SIZE);
    let in_range = data_range.contains(&spec.code_pa)
        && data_range.contains(&spec.own_data_pa)
        && data_range.contains(&spec.peer_data_pa);
    let distinct = spec.code_pa != spec.own_data_pa
        && spec.code_pa != spec.peer_data_pa
        && spec.own_data_pa != spec.peer_data_pa;
    if !aligned || !in_range || !distinct {
        return false;
    }

    let code_idx = (spec.code_pa - RAM_L2_BASE) / PAGE_SIZE;
    let own_idx = (spec.own_data_pa - RAM_L2_BASE) / PAGE_SIZE;
    let peer_idx = (spec.peer_data_pa - RAM_L2_BASE) / PAGE_SIZE;
    l3.0[code_idx] = l3_el0_code_desc(spec.code_pa as u64);
    l3.0[own_idx] = l3_el0_data_desc(spec.own_data_pa as u64);
    l3.0[peer_idx] = l3_page_desc(spec.peer_data_pa as u64, true, false) | DESC_NG;
    true
}

/// Populates identity-mapped Stage-1 L1/L2/L3 tables enforcing `W^X` and unmapped guard pages.
pub fn build_stage1_tables(
    layout: KernelLayout,
    l1: &mut PageTable,
    l2: &mut PageTable,
    l3: &mut PageTable,
    l2_pa: u64,
    l3_pa: u64,
) -> bool {
    if !layout.is_valid()
        || !l2_pa.is_multiple_of(PAGE_SIZE as u64)
        || !l3_pa.is_multiple_of(PAGE_SIZE as u64)
    {
        return false;
    }
    *l1 = PageTable::EMPTY;
    *l2 = PageTable::EMPTY;
    *l3 = PageTable::EMPTY;

    // L1[0]: 0x0000_0000..0x3FFF_FFFF Device MMIO (GICv2, PL011 UART).
    l1.0[0] = device_l1_block(0);
    // L1[1]: 0x4000_0000..0x7FFF_FFFF -> L2 table.
    l1.0[1] = table_desc(l2_pa);
    // L2[0]: 0x4000_0000..0x401F_FFFF -> L3 table (4 KiB pages).
    l2.0[0] = table_desc(l3_pa);

    let mut addr = layout.text_start;
    while addr < layout.ram_end {
        let idx = (addr - RAM_L2_BASE) / PAGE_SIZE;
        let desc = if addr < layout.text_end {
            l3_page_desc(addr as u64, false, true)
        } else if addr < layout.rodata_end {
            l3_page_desc(addr as u64, false, false)
        } else {
            l3_page_desc(addr as u64, true, false)
        };
        if desc == 0 {
            return false;
        }
        l3.0[idx] = desc;
        addr += PAGE_SIZE;
    }
    true
}

/// Computes a `~5 ms` ARM Generic Timer countdown clamped into `[1_000 ..= 10_000_000]` ticks.
pub const fn timer_countdown_ticks(cntfrq: u64) -> u32 {
    let raw = cntfrq / 200;
    if raw < 1_000 {
        1_000
    } else if raw > 10_000_000 {
        10_000_000
    } else {
        raw as u32
    }
}

/// Extracts exception level (`0..=3`) from a raw `CurrentEL` system register value.
pub const fn decode_current_el(raw: u64) -> u8 {
    ((raw >> 2) & 0x03) as u8
}

/// Extracts the 6-bit exception class (`EC`) field from `ESR_EL1`.
pub const fn decode_esr_ec(esr: u64) -> u32 {
    ((esr >> 26) & 0x3F) as u32
}

/// Extracts the 25-bit instruction-specific syndrome (`ISS`) field from `ESR_EL1`.
pub const fn decode_esr_iss(esr: u64) -> u32 {
    (esr & 0x01FF_FFFF) as u32
}

/// Returns `true` when `esr` matches the expected K1 `SVC #1` trap.
pub const fn is_expected_k1_svc(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_SVC64 && decode_esr_iss(esr) == (K1_SVC_IMM as u32)
}

/// Returns `true` when `esr` is an EL1 Level 3 write permission Data Abort.
pub const fn is_expected_k3_ro_write_fault(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_DABT_CURR
        && (decode_esr_iss(esr) & ESR_DABT_WNR_BIT) != 0
        && (decode_esr_iss(esr) & ESR_DABT_DFSC_MASK) == ESR_DABT_DFSC_PERM_L3
}

/// Returns `true` when `esr` matches an `AArch64` `SVC` trap with immediate `imm`.
pub const fn is_k4_el0_svc(esr: u64, imm: u16) -> bool {
    decode_esr_ec(esr) == ESR_EC_SVC64 && decode_esr_iss(esr) == (imm as u32)
}

/// Returns `true` when `esr` is a Lower-EL (`EL0`) Level 3 read permission Data Abort.
pub const fn is_expected_k4_el0_iso_fault(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_DABT_LOWER
        && (decode_esr_iss(esr) & ESR_DABT_WNR_BIT) == 0
        && (decode_esr_iss(esr) & ESR_DABT_DFSC_MASK) == ESR_DABT_DFSC_PERM_L3
}

/// Returns `true` when `esr` is a Lower-EL (`EL0`) Level 3 Instruction Abort (`UXN` violation).
pub const fn is_expected_k6_el0_uxn_fault(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_IABT_LOWER
        && (decode_esr_iss(esr) & ESR_DABT_DFSC_MASK) == ESR_DABT_DFSC_PERM_L3
}

/// Packs a [`CapHandle`] slot and generation into a single 64-bit register token.
pub const fn pack_cap_id(handle: CapHandle) -> u64 {
    (handle.slot as u64) | ((handle.generation as u64) << 32)
}

/// Produces a deterministic 32-byte payload digest from a 64-bit message token.
pub const fn k6_payload_digest(msg: u64) -> [u8; 32] {
    let b = msg.to_le_bytes();
    [
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[0], b[1], b[2], b[3], b[4], b[5], b[6],
        b[7], b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[0], b[1], b[2], b[3], b[4], b[5],
        b[6], b[7],
    ]
}

/// Live `#![no_std]` Ring-0 IPC broker uniting `CapTable`, `CapRing`, `QuotaLedger`, and `CapAuditRing`.
pub struct K6IpcState {
    table: CapTable<8>,
    ring: CapRing<4>,
    ledger: QuotaLedger,
    audit: CapAuditRing<8>,
    root: CapHandle,
    cap_tx: CapHandle,
    cap_rx: CapHandle,
    cap_weak: CapHandle,
    next_ts: u64,
}

impl K6IpcState {
    /// Initializes domains `1` and `2`, root/derived capabilities, IPC ring, and audit chain.
    pub fn new() -> Option<Self> {
        let mut table: CapTable<8> = CapTable::new();
        let root = table
            .mint_root(RIGHT_READ | RIGHT_WRITE | RIGHT_INTENT | RIGHT_DELEGATE)
            .ok()?;
        let cap_tx = table.derive(root, RIGHT_WRITE | RIGHT_INTENT).ok()?;
        let cap_rx = table.derive(root, RIGHT_READ).ok()?;
        let cap_weak = table.derive(root, RIGHT_WRITE).ok()?;
        let ring = CapRing::<4>::new(RIGHT_WRITE | RIGHT_INTENT).ok()?;
        let mut ledger = QuotaLedger::new();
        let limits = QuotaLimits {
            max_syscalls: 16,
            max_ipc_msgs: 8,
            max_frames: 8,
            max_bytes: 32_768,
        };
        ledger.register_domain(1, limits).ok()?;
        ledger.register_domain(2, limits).ok()?;
        let audit = CapAuditRing::<8>::new().ok()?;
        Some(Self {
            table,
            ring,
            ledger,
            audit,
            root,
            cap_tx,
            cap_rx,
            cap_weak,
            next_ts: 0,
        })
    }

    /// Register token for the attenuated handle missing `RIGHT_INTENT`.
    pub const fn cap_weak_id(&self) -> u64 {
        pack_cap_id(self.cap_weak)
    }

    /// Register token for the valid Domain A send handle.
    pub const fn cap_tx_id(&self) -> u64 {
        pack_cap_id(self.cap_tx)
    }

    /// Register token for the valid Domain B receive handle.
    pub const fn cap_rx_id(&self) -> u64 {
        pack_cap_id(self.cap_rx)
    }

    /// Handles `SVC #0x30`: denies `cap_weak` with audit record, or enqueues `msg` via `cap_tx`.
    pub fn handle_send(&mut self, packed_cap: u64, msg: u64) -> u64 {
        self.next_ts = self.next_ts.saturating_add(100);
        let slot = RingSlot {
            op_tag: 0x30,
            flags: 0,
            seq: 1,
            payload_hash: k6_payload_digest(msg),
        };
        if packed_cap == pack_cap_id(self.cap_weak) {
            if self.ring.try_push(self.cap_weak, slot).is_ok() {
                return 0;
            }
            let event = CapAuditEvent {
                timestamp_ns: self.next_ts,
                domain_id: 1,
                op: AbiOp::CapInvoke,
                outcome: AuditOutcome::DeniedMissingRight,
                cap_slot: self.cap_weak.slot,
                cap_gen: self.cap_weak.generation,
            };
            if self.audit.append(event).is_err() {
                return 0;
            }
            return K6_IPC_ERR_DENIED;
        }
        if packed_cap == pack_cap_id(self.cap_tx) {
            if self
                .table
                .validate(self.cap_tx, RIGHT_WRITE | RIGHT_INTENT)
                .is_err()
                || self.ledger.charge(1, QuotaKind::IpcMsg, 1).is_err()
                || self.ring.try_push(self.cap_tx, slot).is_err()
            {
                return 0;
            }
            let event = CapAuditEvent {
                timestamp_ns: self.next_ts,
                domain_id: 1,
                op: AbiOp::CapInvoke,
                outcome: AuditOutcome::Allowed,
                cap_slot: self.cap_tx.slot,
                cap_gen: self.cap_tx.generation,
            };
            if self.audit.append(event).is_err() {
                return 0;
            }
            return K6_IPC_OK;
        }
        0
    }

    /// Handles `SVC #0x31`: validates `cap_rx`, pops Domain A's slot, verifies digest, and audits.
    pub fn handle_recv(&mut self, packed_cap: u64, expected_msg: u64) -> u64 {
        self.next_ts = self.next_ts.saturating_add(100);
        if packed_cap != pack_cap_id(self.cap_rx)
            || self.table.validate(self.cap_rx, RIGHT_READ).is_err()
            || self.ledger.charge(2, QuotaKind::IpcMsg, 1).is_err()
        {
            return 0;
        }
        let Ok(slot) = self.ring.try_pop(self.cap_rx) else {
            return 0;
        };
        if slot.op_tag != 0x30
            || slot.seq != 1
            || slot.payload_hash != k6_payload_digest(expected_msg)
        {
            return 0;
        }
        let event = CapAuditEvent {
            timestamp_ns: self.next_ts,
            domain_id: 2,
            op: AbiOp::CapInvoke,
            outcome: AuditOutcome::Allowed,
            cap_slot: self.cap_rx.slot,
            cap_gen: self.cap_rx.generation,
        };
        if self.audit.append(event).is_err() {
            return 0;
        }
        expected_msg
    }

    /// Cascade-revokes `root`, checks derived handles fail closed, and verifies the SHA-256 audit chain.
    pub fn revoke_and_verify(&mut self) -> bool {
        self.table.revoke_cascade(self.root) == Ok(4)
            && self.table.validate(self.cap_tx, RIGHT_WRITE).is_err()
            && self.table.validate(self.cap_rx, RIGHT_READ).is_err()
            && self.audit.verify_chain() == Ok(3)
            && self.audit.stats() == (3, 0, 1)
    }
}

/// Zero-alloc `#![no_std]` bitmap allocator for up to 32 `4 KiB` physical frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysFrameAllocator {
    base: usize,
    count: usize,
    alloc_bitmap: u32,
}

impl PhysFrameAllocator {
    /// Creates an allocator over `[base .. end)` inside the `2 MiB` RAM L2 window.
    pub const fn new(base: usize, end: usize) -> Option<Self> {
        let window_end = RAM_L2_BASE + RAM_L2_SIZE;
        if base < RAM_L2_BASE
            || end > window_end
            || !base.is_multiple_of(PAGE_SIZE)
            || !end.is_multiple_of(PAGE_SIZE)
            || end <= base
        {
            return None;
        }
        let count = (end - base) / PAGE_SIZE;
        if count == 0 || count > 32 {
            return None;
        }
        Some(Self {
            base,
            count,
            alloc_bitmap: 0,
        })
    }

    /// Allocates the lowest free `4 KiB` frame physical address.
    pub fn alloc_frame(&mut self) -> Option<usize> {
        for idx in 0..self.count {
            let bit = 1u32 << idx;
            if (self.alloc_bitmap & bit) == 0 {
                self.alloc_bitmap |= bit;
                return Some(self.base + idx * PAGE_SIZE);
            }
        }
        None
    }

    /// Frees `pa`, rejecting unaligned, out-of-range, or already-free frames.
    pub fn free_frame(&mut self, pa: usize) -> bool {
        if pa < self.base || !pa.is_multiple_of(PAGE_SIZE) {
            return false;
        }
        let idx = (pa - self.base) / PAGE_SIZE;
        if idx >= self.count {
            return false;
        }
        let bit = 1u32 << idx;
        if (self.alloc_bitmap & bit) == 0 {
            return false;
        }
        self.alloc_bitmap &= !bit;
        true
    }

    /// Total frames managed by this allocator.
    pub const fn total_frames(&self) -> usize {
        self.count
    }

    /// Number of currently allocated frames.
    pub const fn allocated_frames(&self) -> usize {
        self.alloc_bitmap.count_ones() as usize
    }

    /// Number of currently free frames.
    pub const fn free_frames(&self) -> usize {
        self.count - self.allocated_frames()
    }
}

/// Summary of the `#![no_std]` Ring-0 `CapTable` and `QuotaLedger` checks in K3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K3Ring0SelfTest {
    pub cap_table_ok: bool,
    pub quota_ok: bool,
    pub all_passed: bool,
}

/// Runs `mn-abi` Ring-0 capability table and quota ledger conformance checks without heap alloc.
pub fn run_k3_ring0_selftest() -> K3Ring0SelfTest {
    let cap_table_ok = run_cap_table_conformance().is_ok_and(|r| r.all_passed);
    let quota_ok = run_quota_ledger_conformance().is_ok_and(|r| r.all_passed);
    K3Ring0SelfTest {
        cap_table_ok,
        quota_ok,
        all_passed: cap_table_ok && quota_ok,
    }
}

/// Summary of the `#![no_std]` Ring-0 `CapRing` and `CapAuditRing` checks in K4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K4Ring0SelfTest {
    pub cap_ring_ok: bool,
    pub cap_audit_ok: bool,
    pub all_passed: bool,
}

/// Runs `mn-abi` Ring-0 capability ring and audit ring conformance checks without heap alloc.
pub fn run_k4_ring0_selftest() -> K4Ring0SelfTest {
    let cap_ring_ok = run_cap_ring_conformance().is_ok_and(|r| r.all_passed);
    let cap_audit_ok = run_cap_audit_conformance().is_ok_and(|r| r.all_passed);
    K4Ring0SelfTest {
        cap_ring_ok,
        cap_audit_ok,
        all_passed: cap_ring_ok && cap_audit_ok,
    }
}

/// Executes one live Ring-0 `CapTable` + `QuotaLedger` + `CapAuditRing` dispatch for `SVC #0x20`.
pub fn run_k5_live_svc_audit(domain_id: u32) -> bool {
    let mut table: CapTable<8> = CapTable::new();
    let Ok(root) = table.mint_root(RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE) else {
        return false;
    };
    let Ok(derived) = table.derive(root, RIGHT_READ) else {
        return false;
    };
    if table.validate(derived, RIGHT_READ).is_err() {
        return false;
    }

    let mut ledger = QuotaLedger::new();
    let limits = QuotaLimits {
        max_syscalls: 8,
        max_ipc_msgs: 4,
        max_frames: 4,
        max_bytes: 16_384,
    };
    if ledger.register_domain(domain_id, limits).is_err() {
        return false;
    }
    if ledger.charge(domain_id, QuotaKind::Syscall, 1).is_err() {
        return false;
    }

    let Ok(mut audit) = CapAuditRing::<8>::new() else {
        return false;
    };
    let event = CapAuditEvent {
        timestamp_ns: 1_000,
        domain_id,
        op: AbiOp::CapInvoke,
        outcome: AuditOutcome::Allowed,
        cap_slot: derived.slot,
        cap_gen: derived.generation,
    };
    if audit.append(event).is_err() {
        return false;
    }
    audit.verify_chain() == Ok(1)
}

/// Summary of the `#![no_std]` `mn-abi` self-test executed inside K1 bare-metal boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K1AbiSelfTest {
    pub abi_ops: usize,
    pub cap_attenuate_ok: bool,
    pub tlv_walk_ok: bool,
    pub hw_trust_ok: bool,
    pub codec_ok: bool,
    pub all_passed: bool,
}

/// Runs the `#![no_std]` zero-alloc `mn-abi-v1` checks directly on bare metal or host.
pub fn run_k1_abi_selftest() -> K1AbiSelfTest {
    let mut ops_ok = AbiOp::ALL.len() == 12;
    for op in AbiOp::ALL {
        if AbiOp::from_u8(op as u8) != Some(op) {
            ops_ok = false;
        }
    }

    let parent = CapHandle {
        slot: 1,
        generation: 7,
        rights: RIGHT_READ | RIGHT_DELEGATE,
    };
    let child = parent.attenuate(RIGHT_READ | RIGHT_WRITE);
    let cap_attenuate_ok = child.rights == RIGHT_READ;

    let mut tlv_buf = [0u8; 20];
    let h1 = ExtTlvHeader {
        tag: 0x0007,
        critical: false,
        len: 2,
    }
    .encode();
    let h2 = ExtTlvHeader {
        tag: 0x0009,
        critical: true,
        len: 4,
    }
    .encode();
    tlv_buf[0..7].copy_from_slice(&h1);
    tlv_buf[7..9].copy_from_slice(&[0xAA, 0xBB]);
    tlv_buf[9..16].copy_from_slice(&h2);
    tlv_buf[16..20].copy_from_slice(&[1, 2, 3, 4]);
    let tlv_walk_ok = walk_tlv_stream(&tlv_buf, &[0x0009]) == Ok(2)
        && walk_tlv_stream(&tlv_buf, &[]) == Err(TlvError::UnsupportedCriticalTag(0x0009));

    let mte_host = HardwareTrustAttrs {
        attest: AttestTier::MeasuredBoot,
        mem_safety: MemSafety::ProbabilisticTag,
    };
    let hw_trust_ok = mte_host.satisfies(AttestTier::MeasuredBoot, false)
        && !mte_host.satisfies(AttestTier::MeasuredBoot, true);

    let codec_ok = run_abi_codec_conformance().is_ok_and(|r| r.all_passed);
    let all_passed = ops_ok && cap_attenuate_ok && tlv_walk_ok && hw_trust_ok && codec_ok;

    K1AbiSelfTest {
        abi_ops: AbiOp::ALL.len(),
        cap_attenuate_ok,
        tlv_walk_ok,
        hw_trust_ok,
        codec_ok,
        all_passed,
    }
}

/// Measured facts printed on the K1 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K1BootSummary {
    pub el: u8,
    pub vbar_ok: bool,
    pub svc_ok: bool,
    pub abi_ops: usize,
    pub tlv_ok: bool,
}

/// Measured facts printed on the K2 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K2BootSummary {
    pub mmu_on: bool,
    pub wxn_on: bool,
    pub gic_v2: bool,
    pub timer_irq: u32,
}

/// Measured facts printed on the K3 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K3BootSummary {
    pub frames: usize,
    pub wx_fault_ok: bool,
    pub cap_table_ok: bool,
    pub quota_ok: bool,
}

/// Measured facts printed on the K4 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K4BootSummary {
    pub el0_ok: bool,
    pub svc_el0_ok: bool,
    pub el0_iso_fault_ok: bool,
    pub cap_ring_ok: bool,
    pub cap_audit_ok: bool,
}

/// Measured facts printed on the K5 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K5BootSummary {
    pub asid_count: usize,
    pub preempt_irq: u32,
    pub xdom_iso_ok: bool,
    pub svc_audit_ok: bool,
}

/// Measured facts printed on the K6 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K6BootSummary {
    pub ipc_xdom_ok: bool,
    pub cap_deny_ok: bool,
    pub uxn_fault_ok: bool,
    pub revoke_ok: bool,
}

fn push_bytes(buf: &mut [u8; 96], pos: &mut usize, src: &[u8]) {
    for &b in src {
        if *pos < buf.len() {
            buf[*pos] = b;
            *pos += 1;
        }
    }
}

fn push_decimal(buf: &mut [u8; 96], pos: &mut usize, mut val: usize) {
    let mut digits = [0u8; 20];
    let mut len = 0usize;
    if val == 0 {
        digits[0] = b'0';
        len = 1;
    } else {
        while val > 0 && len < digits.len() {
            digits[len] = b'0' + (val % 10) as u8;
            val /= 10;
            len += 1;
        }
    }
    while len > 0 {
        len -= 1;
        if *pos < buf.len() {
            buf[*pos] = digits[len];
            *pos += 1;
        }
    }
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k1_line(summary: K1BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K1 el=");
    push_decimal(buf, &mut pos, usize::from(summary.el));
    push_bytes(buf, &mut pos, b" vbar=");
    push_bytes(buf, &mut pos, if summary.vbar_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" svc=");
    push_bytes(buf, &mut pos, if summary.svc_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" abi_ops=");
    push_decimal(buf, &mut pos, summary.abi_ops);
    push_bytes(buf, &mut pos, b" tlv=");
    push_bytes(buf, &mut pos, if summary.tlv_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k2_line(summary: K2BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K2 mmu=");
    push_bytes(buf, &mut pos, if summary.mmu_on { b"on" } else { b"off" });
    push_bytes(buf, &mut pos, b" wxn=");
    push_bytes(buf, &mut pos, if summary.wxn_on { b"on" } else { b"off" });
    push_bytes(buf, &mut pos, b" gic=");
    push_bytes(buf, &mut pos, if summary.gic_v2 { b"v2" } else { b"err" });
    push_bytes(buf, &mut pos, b" timer_irq=");
    push_decimal(buf, &mut pos, summary.timer_irq as usize);
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k3_line(summary: K3BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K3 frames=");
    push_decimal(buf, &mut pos, summary.frames);
    push_bytes(buf, &mut pos, b" wx_fault=");
    push_bytes(
        buf,
        &mut pos,
        if summary.wx_fault_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" cap_table=");
    push_bytes(
        buf,
        &mut pos,
        if summary.cap_table_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" quota=");
    push_bytes(buf, &mut pos, if summary.quota_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k4_line(summary: K4BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K4 el0=");
    push_bytes(buf, &mut pos, if summary.el0_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" svc_el0=");
    push_bytes(
        buf,
        &mut pos,
        if summary.svc_el0_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" el0_iso_fault=");
    push_bytes(
        buf,
        &mut pos,
        if summary.el0_iso_fault_ok {
            b"ok"
        } else {
            b"err"
        },
    );
    push_bytes(buf, &mut pos, b" cap_ring=");
    push_bytes(
        buf,
        &mut pos,
        if summary.cap_ring_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" cap_audit=");
    push_bytes(
        buf,
        &mut pos,
        if summary.cap_audit_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k5_line(summary: K5BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K5 asid=");
    push_decimal(buf, &mut pos, summary.asid_count);
    push_bytes(buf, &mut pos, b" preempt_irq=");
    push_decimal(buf, &mut pos, summary.preempt_irq as usize);
    push_bytes(buf, &mut pos, b" xdom_iso=");
    push_bytes(
        buf,
        &mut pos,
        if summary.xdom_iso_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" svc_audit=");
    push_bytes(
        buf,
        &mut pos,
        if summary.svc_audit_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Result of the K7 `EL2` Stage-2, `HVC`, and IPA fault self-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K7BootSummary {
    /// Exception level sampled at boot (`2` on QEMU `virtualization=on`).
    pub el: u8,
    /// `true` when Stage-2 translation is enabled.
    pub stage2_on: bool,
    /// `true` when the `EL1` guest `HVC #7` reached `EL2`.
    pub hvc_ok: bool,
    /// `true` when an unmapped IPA raised a Stage-2 fault.
    pub s2_fault_ok: bool,
}

/// Returns `true` when `esr` is an `AArch64` `HVC` with the expected immediate.
pub const fn is_k7_hvc(esr: u64, imm: u16) -> bool {
    decode_esr_ec(esr) == ESR_EC_HVC64 && (decode_esr_iss(esr) as u16) == imm
}

/// Returns `true` when `esr` is a Stage-2 Data Abort from a lower exception level.
pub const fn is_k7_s2_data_abort(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_DABT_LOWER
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k7_line(summary: K7BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K7 el=");
    push_decimal(buf, &mut pos, summary.el as usize);
    push_bytes(buf, &mut pos, b" stage2=");
    push_bytes(
        buf,
        &mut pos,
        if summary.stage2_on { b"on" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" hvc=");
    push_bytes(buf, &mut pos, if summary.hvc_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" s2_fault=");
    push_bytes(
        buf,
        &mut pos,
        if summary.s2_fault_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the exact K7 verification line.
pub fn contains_k7_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K7_EXPECTED_LINE.len())
        .any(|window| window == K7_EXPECTED_LINE)
}

/// Result of the K8 two-VMID Stage-2 isolation self-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K8BootSummary {
    /// Number of VMIDs exercised (`2` on success).
    pub vmid_count: u8,
    /// `true` when VMID 2 faulted on the private IPA.
    pub iso_fault_ok: bool,
    /// `true` when both guests reached `EL2` through `HVC`.
    pub hvc_ok: bool,
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k8_line(summary: K8BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K8 vmid=");
    push_decimal(buf, &mut pos, summary.vmid_count as usize);
    push_bytes(buf, &mut pos, b" iso_fault=");
    push_bytes(
        buf,
        &mut pos,
        if summary.iso_fault_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" hvc=");
    push_bytes(buf, &mut pos, if summary.hvc_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Returns `true` when `haystack` contains the exact K8 verification line.
pub fn contains_k8_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K8_EXPECTED_LINE.len())
        .any(|window| window == K8_EXPECTED_LINE)
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k6_line(summary: K6BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K6 ipc_xdom=");
    push_bytes(
        buf,
        &mut pos,
        if summary.ipc_xdom_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" cap_deny=");
    push_bytes(
        buf,
        &mut pos,
        if summary.cap_deny_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" uxn_fault=");
    push_bytes(
        buf,
        &mut pos,
        if summary.uxn_fault_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b" revoke=");
    push_bytes(
        buf,
        &mut pos,
        if summary.revoke_ok { b"ok" } else { b"err" },
    );
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Writes `bytes` through a PL011-style data register.
///
/// `write_dr` stores one byte. `tx_full` reports whether the transmit FIFO is full.
pub fn write_banner<F, W>(bytes: &[u8], mut tx_full: F, mut write_dr: W)
where
    F: FnMut() -> bool,
    W: FnMut(u8),
{
    for &byte in bytes {
        while tx_full() {}
        write_dr(byte);
    }
}

/// Returns `true` when `haystack` contains the K0 banner.
pub fn contains_k0_banner(haystack: &[u8]) -> bool {
    haystack
        .windows(K0_BANNER.len())
        .any(|window| window == K0_BANNER)
}

/// Returns `true` when `haystack` contains the expected K1 verification line.
pub fn contains_k1_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K1_EXPECTED_LINE.len())
        .any(|window| window == K1_EXPECTED_LINE)
}

/// Returns `true` when `haystack` contains the expected K2 verification line.
pub fn contains_k2_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K2_EXPECTED_LINE.len())
        .any(|window| window == K2_EXPECTED_LINE)
}

/// Returns `true` when `haystack` contains the expected K3 verification line.
pub fn contains_k3_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K3_EXPECTED_LINE.len())
        .any(|window| window == K3_EXPECTED_LINE)
}

/// Returns `true` when `haystack` contains the expected K4 verification line.
pub fn contains_k4_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K4_EXPECTED_LINE.len())
        .any(|window| window == K4_EXPECTED_LINE)
}

/// Returns `true` when `haystack` contains the expected K5 verification line.
pub fn contains_k5_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K5_EXPECTED_LINE.len())
        .any(|window| window == K5_EXPECTED_LINE)
}

/// Returns `true` when `haystack` contains the expected K6 verification line.
pub fn contains_k6_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K6_EXPECTED_LINE.len())
        .any(|window| window == K6_EXPECTED_LINE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_is_exact_ascii_line() {
        assert_eq!(K0_BANNER, b"Mandrh Substrate-K K0\n");
        assert!(contains_k0_banner(b"noise\nMandrh Substrate-K K0\nmore"));
        assert!(!contains_k0_banner(b"Mandrh Substrate-K"));
    }

    #[test]
    fn write_banner_emits_every_byte_after_tx_ready() {
        let mut seen = [0u8; 32];
        let mut len = 0usize;
        let mut spins = 0u8;
        write_banner(
            K0_BANNER,
            || {
                spins = spins.saturating_add(1);
                spins < 2
            },
            |byte| {
                seen[len] = byte;
                len += 1;
            },
        );
        assert_eq!(&seen[..len], K0_BANNER);
        assert!(spins >= 2);
    }

    #[test]
    fn decodes_current_el_and_esr_fields() {
        assert_eq!(decode_current_el(0b0100), 1);
        assert_eq!(decode_current_el(0b1000), 2);
        assert_eq!(decode_current_el(0b1100), 3);
        let svc_esr = ((ESR_EC_SVC64 as u64) << 26) | (K1_SVC_IMM as u64);
        assert_eq!(decode_esr_ec(svc_esr), ESR_EC_SVC64);
        assert_eq!(decode_esr_iss(svc_esr), 1);
        assert!(is_expected_k1_svc(svc_esr));
        assert!(!is_expected_k1_svc(svc_esr + 1));
    }

    #[test]
    fn k1_abi_selftest_passes_without_alloc() {
        let report = run_k1_abi_selftest();
        assert_eq!(report.abi_ops, 12);
        assert!(report.cap_attenuate_ok);
        assert!(report.tlv_walk_ok);
        assert!(report.hw_trust_ok);
        assert!(report.codec_ok);
        assert!(report.all_passed);
    }

    #[test]
    fn format_k1_line_matches_expected_contract() {
        let mut buf = [0u8; 96];
        let len = format_k1_line(
            K1BootSummary {
                el: 1,
                vbar_ok: true,
                svc_ok: true,
                abi_ops: 12,
                tlv_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K1_EXPECTED_LINE);
        assert!(contains_k1_line(&buf[..len]));
        let err_len = format_k1_line(
            K1BootSummary {
                el: 2,
                vbar_ok: false,
                svc_ok: false,
                abi_ops: 0,
                tlv_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K1 el=2 vbar=err svc=err abi_ops=0 tlv=err\n"
        );
    }

    #[test]
    fn l3_page_desc_enforces_wx_invariant() {
        assert_eq!(l3_page_desc(0x4008_0000, true, true), 0);
        let rx = l3_page_desc(0x4008_0000, false, true);
        assert_ne!(rx & DESC_AP_EL1_RO, 0);
        assert_eq!(rx & DESC_PXN, 0);
        assert_ne!(rx & DESC_UXN, 0);
        let ro = l3_page_desc(0x4008_1000, false, false);
        assert_ne!(ro & DESC_AP_EL1_RO, 0);
        assert_ne!(ro & DESC_PXN, 0);
        let rw = l3_page_desc(0x4008_2000, true, false);
        assert_eq!(rw & DESC_AP_EL1_RO, 0);
        assert_ne!(rw & DESC_PXN, 0);
    }

    #[test]
    fn build_stage1_tables_maps_wx_sections_and_guard_pages() {
        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let layout = KernelLayout {
            text_start: 0x4008_0000,
            text_end: 0x4008_2000,
            rodata_end: 0x4008_3000,
            ram_end: 0x4008_5000,
        };
        assert!(build_stage1_tables(
            layout,
            &mut l1,
            &mut l2,
            &mut l3,
            0x4009_0000,
            0x4009_1000
        ));
        assert_eq!(l1.0[0], device_l1_block(0));
        assert_eq!(l1.0[1], table_desc(0x4009_0000));
        assert_eq!(l2.0[0], table_desc(0x4009_1000));
        assert_eq!(l3.0[0x7F], 0); // Unmapped guard page below text_start
        assert_eq!(l3.0[0x80], l3_page_desc(0x4008_0000, false, true)); // RX
        assert_eq!(l3.0[0x82], l3_page_desc(0x4008_2000, false, false)); // RO+XN
        assert_eq!(l3.0[0x83], l3_page_desc(0x4008_3000, true, false)); // RW+XN
        assert_eq!(l3.0[0x85], 0); // Unmapped guard page above ram_end
    }

    #[test]
    fn timer_ticks_clamp_and_format_k2_line() {
        assert_eq!(timer_countdown_ticks(62_500_000), 312_500);
        assert_eq!(timer_countdown_ticks(1_000), 1_000);
        assert_eq!(timer_countdown_ticks(10_000_000_000), 10_000_000);

        let mut buf = [0u8; 96];
        let len = format_k2_line(
            K2BootSummary {
                mmu_on: true,
                wxn_on: true,
                gic_v2: true,
                timer_irq: 30,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K2_EXPECTED_LINE);
        assert!(contains_k2_line(&buf[..len]));
    }

    #[test]
    fn decodes_k3_ro_write_fault_esr() {
        let valid_esr = ((ESR_EC_DABT_CURR as u64) << 26)
            | (ESR_DABT_WNR_BIT as u64)
            | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(is_expected_k3_ro_write_fault(valid_esr));

        let read_fault = ((ESR_EC_DABT_CURR as u64) << 26) | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(!is_expected_k3_ro_write_fault(read_fault));

        let wrong_ec = ((ESR_EC_SVC64 as u64) << 26)
            | (ESR_DABT_WNR_BIT as u64)
            | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(!is_expected_k3_ro_write_fault(wrong_ec));

        let wrong_dfsc = ((ESR_EC_DABT_CURR as u64) << 26) | (ESR_DABT_WNR_BIT as u64) | 0x07;
        assert!(!is_expected_k3_ro_write_fault(wrong_dfsc));
    }

    #[test]
    fn phys_frame_allocator_exhausts_rejects_double_free_and_reclaims() {
        let base = 0x400A_0000;
        let end = base + FRAME_POOL_PAGES * PAGE_SIZE;

        // Invalid bounds must be rejected.
        assert!(PhysFrameAllocator::new(base - 1, end).is_none());
        assert!(PhysFrameAllocator::new(base, end + 1).is_none());
        assert!(PhysFrameAllocator::new(0x3FFF_F000, 0x4000_0000).is_none());
        assert!(PhysFrameAllocator::new(base, base).is_none());
        assert!(PhysFrameAllocator::new(base, base + 33 * PAGE_SIZE).is_none());
        assert!(PhysFrameAllocator::new(base, RAM_L2_BASE + RAM_L2_SIZE + PAGE_SIZE).is_none());

        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            panic!("valid frame pool bounds rejected");
        };
        assert_eq!(alloc.total_frames(), FRAME_POOL_PAGES);
        assert_eq!(alloc.allocated_frames(), 0);
        assert_eq!(alloc.free_frames(), FRAME_POOL_PAGES);

        let mut frames = [0usize; FRAME_POOL_PAGES];
        for (idx, slot) in frames.iter_mut().enumerate() {
            let Some(pa) = alloc.alloc_frame() else {
                panic!("expected free frame");
            };
            assert_eq!(pa, base + idx * PAGE_SIZE);
            *slot = pa;
        }
        assert!(alloc.alloc_frame().is_none());
        assert_eq!(alloc.allocated_frames(), FRAME_POOL_PAGES);
        assert_eq!(alloc.free_frames(), 0);

        // Reject out-of-range and unaligned frees.
        assert!(!alloc.free_frame(base - PAGE_SIZE));
        assert!(!alloc.free_frame(end));
        assert!(!alloc.free_frame(base + 8));

        for pa in frames {
            assert!(alloc.free_frame(pa));
            assert!(!alloc.free_frame(pa)); // double-free rejected
        }
        assert_eq!(alloc.allocated_frames(), 0);
        assert_eq!(alloc.free_frames(), FRAME_POOL_PAGES);
    }

    #[test]
    fn k3_ring0_selftest_and_format_line() {
        let report = run_k3_ring0_selftest();
        assert!(report.cap_table_ok);
        assert!(report.quota_ok);
        assert!(report.all_passed);

        let mut buf = [0u8; 96];
        let len = format_k3_line(
            K3BootSummary {
                frames: FRAME_POOL_PAGES,
                wx_fault_ok: true,
                cap_table_ok: true,
                quota_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K3_EXPECTED_LINE);
        assert!(contains_k3_line(&buf[..len]));

        let err_len = format_k3_line(
            K3BootSummary {
                frames: 0,
                wx_fault_ok: false,
                cap_table_ok: false,
                quota_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K3 frames=0 wx_fault=err cap_table=err quota=err\n"
        );
    }

    #[test]
    fn l3_el0_descriptors_enforce_pxn_and_wx_boundaries() {
        let code = l3_el0_code_desc(0x400A_0000);
        assert_eq!(code & (0b11 << 6), DESC_AP_EL0_RO);
        assert_ne!(code & DESC_PXN, 0);
        assert_eq!(code & DESC_UXN, 0);

        let data = l3_el0_data_desc(0x400A_1000);
        assert_eq!(data & (0b11 << 6), DESC_AP_EL0_RW);
        assert_ne!(data & DESC_PXN, 0);
        assert_ne!(data & DESC_UXN, 0);
    }

    #[test]
    fn decodes_k4_el0_svc_and_iso_fault_esr() {
        let ping_esr = ((ESR_EC_SVC64 as u64) << 26) | (K4_SVC_CAP_PING as u64);
        assert!(is_k4_el0_svc(ping_esr, K4_SVC_CAP_PING));
        assert!(!is_k4_el0_svc(ping_esr, K4_SVC_EXIT));

        let exit_esr = ((ESR_EC_SVC64 as u64) << 26) | (K4_SVC_EXIT as u64);
        assert!(is_k4_el0_svc(exit_esr, K4_SVC_EXIT));

        let iso_esr = ((ESR_EC_DABT_LOWER as u64) << 26) | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(is_expected_k4_el0_iso_fault(iso_esr));

        let write_esr = iso_esr | (ESR_DABT_WNR_BIT as u64);
        assert!(!is_expected_k4_el0_iso_fault(write_esr));

        let el1_esr = ((ESR_EC_DABT_CURR as u64) << 26) | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(!is_expected_k4_el0_iso_fault(el1_esr));

        let bad_dfsc = ((ESR_EC_DABT_LOWER as u64) << 26) | 0x07;
        assert!(!is_expected_k4_el0_iso_fault(bad_dfsc));
    }

    #[test]
    fn k4_ring0_selftest_and_format_line() {
        let report = run_k4_ring0_selftest();
        assert!(report.cap_ring_ok);
        assert!(report.cap_audit_ok);
        assert!(report.all_passed);

        let mut buf = [0u8; 96];
        let len = format_k4_line(
            K4BootSummary {
                el0_ok: true,
                svc_el0_ok: true,
                el0_iso_fault_ok: true,
                cap_ring_ok: true,
                cap_audit_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K4_EXPECTED_LINE);
        assert!(contains_k4_line(&buf[..len]));

        let err_len = format_k4_line(
            K4BootSummary {
                el0_ok: false,
                svc_el0_ok: false,
                el0_iso_fault_ok: false,
                cap_ring_ok: false,
                cap_audit_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K4 el0=err svc_el0=err el0_iso_fault=err cap_ring=err cap_audit=err\n"
        );
    }

    #[test]
    fn ttbr0_asid_and_domain_tables_isolate_peer_pages() {
        assert_eq!(ttbr0_with_asid(0x4009_0000, 1), 0x0001_0000_4009_0000);
        assert_eq!(ttbr0_with_asid(0x4009_0001, 2), 0x0002_0000_4009_0000);

        let layout = KernelLayout {
            text_start: 0x4008_0000,
            text_end: 0x4008_2000,
            rodata_end: 0x4008_3000,
            ram_end: 0x4009_0000,
        };
        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let spec = DomainMapSpec {
            layout,
            code_pa: 0x4008_4000,
            own_data_pa: 0x4008_5000,
            peer_data_pa: 0x4008_6000,
        };
        assert!(build_domain_tables(
            spec,
            &mut l1,
            &mut l2,
            &mut l3,
            0x4009_1000,
            0x4009_2000
        ));
        assert_ne!(l3.0[0x84] & DESC_NG, 0);
        assert_eq!(l3.0[0x84] & (0b11 << 6), DESC_AP_EL0_RO);
        assert_ne!(l3.0[0x85] & DESC_NG, 0);
        assert_eq!(l3.0[0x85] & (0b11 << 6), DESC_AP_EL0_RW);
        assert_ne!(l3.0[0x86] & DESC_NG, 0);
        assert_eq!(l3.0[0x86] & (0b11 << 6), DESC_AP_EL1_RW);

        let dup = DomainMapSpec {
            peer_data_pa: 0x4008_5000,
            ..spec
        };
        assert!(!build_domain_tables(
            dup,
            &mut l1,
            &mut l2,
            &mut l3,
            0x4009_1000,
            0x4009_2000
        ));
        let unaligned = DomainMapSpec {
            code_pa: 0x4008_4004,
            ..spec
        };
        assert!(!build_domain_tables(
            unaligned,
            &mut l1,
            &mut l2,
            &mut l3,
            0x4009_1000,
            0x4009_2000
        ));
    }

    #[test]
    fn k5_live_svc_audit_and_format_line() {
        assert!(run_k5_live_svc_audit(1));
        assert!(!run_k5_live_svc_audit(0));

        let mut buf = [0u8; 96];
        let len = format_k5_line(
            K5BootSummary {
                asid_count: 2,
                preempt_irq: TIMER_PPI_INTID,
                xdom_iso_ok: true,
                svc_audit_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K5_EXPECTED_LINE);
        assert!(contains_k5_line(&buf[..len]));

        let err_len = format_k5_line(
            K5BootSummary {
                asid_count: 0,
                preempt_irq: 0,
                xdom_iso_ok: false,
                svc_audit_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K5 asid=0 preempt_irq=0 xdom_iso=err svc_audit=err\n"
        );
    }

    #[test]
    fn decodes_k6_el0_uxn_instruction_abort_esr() {
        let valid = ((ESR_EC_IABT_LOWER as u64) << 26) | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(is_expected_k6_el0_uxn_fault(valid));

        let data_abort = ((ESR_EC_DABT_LOWER as u64) << 26) | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(!is_expected_k6_el0_uxn_fault(data_abort));

        let el1_iabt = (0x21u64 << 26) | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(!is_expected_k6_el0_uxn_fault(el1_iabt));

        let wrong_ifsc = ((ESR_EC_IABT_LOWER as u64) << 26) | 0x07;
        assert!(!is_expected_k6_el0_uxn_fault(wrong_ifsc));
    }

    #[test]
    fn k6_ipc_state_enforces_deny_transfer_audit_and_cascade_revoke() {
        let Some(mut state) = K6IpcState::new() else {
            panic!("failed to initialize K6IpcState");
        };
        assert_eq!(
            state.handle_send(state.cap_weak_id(), K6_IPC_MSG_MAGIC),
            K6_IPC_ERR_DENIED
        );
        assert_eq!(
            state.handle_send(state.cap_tx_id(), K6_IPC_MSG_MAGIC),
            K6_IPC_OK
        );
        assert_eq!(
            state.handle_recv(state.cap_rx_id(), K6_IPC_MSG_MAGIC),
            K6_IPC_MSG_MAGIC
        );
        assert!(state.revoke_and_verify());

        let mut buf = [0u8; 96];
        let len = format_k6_line(
            K6BootSummary {
                ipc_xdom_ok: true,
                cap_deny_ok: true,
                uxn_fault_ok: true,
                revoke_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K6_EXPECTED_LINE);
        assert!(contains_k6_line(&buf[..len]));

        let err_len = format_k6_line(
            K6BootSummary {
                ipc_xdom_ok: false,
                cap_deny_ok: false,
                uxn_fault_ok: false,
                revoke_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K6 ipc_xdom=err cap_deny=err uxn_fault=err revoke=err\n"
        );
    }

    #[test]
    fn k7_stage2_identity_and_format_line() {
        let mut l1 = PageTable::EMPTY;
        assert!(build_stage2_identity(&mut l1));
        assert_eq!(l1.0[2], 0);
        assert!(is_k7_hvc(
            ((ESR_EC_HVC64 as u64) << 26) | u64::from(K7_HVC_PING),
            K7_HVC_PING
        ));
        assert!(is_k7_s2_data_abort((ESR_EC_DABT_LOWER as u64) << 26));

        let mut buf = [0u8; 96];
        let len = format_k7_line(
            K7BootSummary {
                el: 2,
                stage2_on: true,
                hvc_ok: true,
                s2_fault_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K7_EXPECTED_LINE);
        assert!(contains_k7_line(&buf[..len]));
    }

    #[test]
    fn k8_vmid_stage2_hide_private_and_format_line() {
        let mut l1_a = PageTable::EMPTY;
        let mut l2_a = PageTable::EMPTY;
        let mut l1_b = PageTable::EMPTY;
        let mut l2_b = PageTable::EMPTY;
        assert!(build_stage2_vmid(&mut l1_a, &mut l2_a, 0x4008_1000, false));
        assert!(build_stage2_vmid(&mut l1_b, &mut l2_b, 0x4008_2000, true));
        let private_idx = ((K8_PRIVATE_IPA - 0x4000_0000) / S2_L2_BLOCK_SIZE) as usize;
        assert_ne!(l2_a.0[private_idx], 0);
        assert_eq!(l2_b.0[private_idx], 0);
        assert_eq!(vttbr_with_vmid(0x4008_0000, K8_VMID_B) >> 48, K8_VMID_B);

        let mut buf = [0u8; 96];
        let len = format_k8_line(
            K8BootSummary {
                vmid_count: 2,
                iso_fault_ok: true,
                hvc_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K8_EXPECTED_LINE);
        assert!(contains_k8_line(&buf[..len]));
    }

    #[test]
    fn decodes_mpidr_sgir_and_ttas_lock() {
        assert_eq!(decode_mpidr_aff0(0x0000_0000_8000_0000), 0);
        assert_eq!(decode_mpidr_aff0(0x0000_0000_8000_0001), 1);
        assert_eq!(gicd_sgir_target_cpu(1, 1), 0x0002_0001);
        assert_eq!(gicd_sgir_target_cpu(0, 1), 0x0001_0001);
        assert_eq!(gicd_sgir_target_cpu(3, 5), 0x0008_0005);

        let lock = TtasLock::new();
        assert!(!lock.is_locked());
        lock.lock();
        assert!(lock.is_locked());
        lock.unlock();
        assert!(!lock.is_locked());
    }

    #[test]
    fn format_k9_line_matches_expected_contract() {
        let mut buf = [0u8; 96];
        let len = format_k9_line(
            K9BootSummary {
                smp_cpus: 2,
                psci_cpu1_ok: true,
                sgi_ipi: SGI_IPI_INTID,
                lock_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K9_EXPECTED_LINE);
        assert!(contains_k9_line(&buf[..len]));

        let err_len = format_k9_line(
            K9BootSummary {
                smp_cpus: 1,
                psci_cpu1_ok: false,
                sgi_ipi: 0,
                lock_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K9 smp=1 psci_cpu1=err sgi_ipi=0 lock=err\n"
        );
    }

    #[test]
    fn k10_s2_mmio_decode_and_format_line() {
        let wr_esr = ((ESR_EC_DABT_LOWER as u64) << 26)
            | (ESR_DABT_ISV_BIT as u64)
            | (0b10u64 << 22)
            | (ESR_DABT_WNR_BIT as u64);
        assert_eq!(
            decode_s2_mmio_trap(wr_esr),
            Some(Stage2MmioTrap {
                is_write: true,
                srt: 0,
                access_bytes: 4,
            })
        );

        let rd_esr = ((ESR_EC_DABT_LOWER as u64) << 26)
            | (ESR_DABT_ISV_BIT as u64)
            | (0b10u64 << 22)
            | (2u64 << 16);
        assert_eq!(
            decode_s2_mmio_trap(rd_esr),
            Some(Stage2MmioTrap {
                is_write: false,
                srt: 2,
                access_bytes: 4,
            })
        );

        // Missing ISV bit or wrong EC must fail closed.
        let no_isv = ((ESR_EC_DABT_LOWER as u64) << 26) | (0b10u64 << 22);
        assert_eq!(decode_s2_mmio_trap(no_isv), None);
        let wrong_ec = ((ESR_EC_DABT_CURR as u64) << 26) | (ESR_DABT_ISV_BIT as u64);
        assert_eq!(decode_s2_mmio_trap(wrong_ec), None);

        let mut buf = [0u8; 96];
        let len = format_k10_line(
            K10BootSummary {
                vmmio_wr_ok: true,
                vmmio_rd_ok: true,
                virq_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K10_EXPECTED_LINE);
        assert!(contains_k10_line(&buf[..len]));

        let err_len = format_k10_line(
            K10BootSummary {
                vmmio_wr_ok: false,
                vmmio_rd_ok: false,
                virq_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K10 vmmio_wr=err vmmio_rd=err virq=err\n"
        );
    }

    #[test]
    fn k11_stage2_xn_twi_vcnt_and_format_line() {
        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        assert!(build_stage2_k11(&mut l1, &mut l2, 0x4008_1000));
        let nx_idx = ((K11_S2_NX_IPA - 0x4000_0000) / S2_L2_BLOCK_SIZE) as usize;
        assert_eq!(nx_idx, 8);
        assert_eq!(l2.0[0] & (0b10u64 << 53), 0);
        assert_eq!(l2.0[nx_idx] & (0b10u64 << 53), 0b10u64 << 53);

        let xn_esr = ((ESR_EC_IABT_LOWER as u64) << 26) | (ESR_IABT_IFSC_PERM_L2 as u64);
        assert!(is_k11_s2_xn_fault(xn_esr));
        let l3_esr = ((ESR_EC_IABT_LOWER as u64) << 26) | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(!is_k11_s2_xn_fault(l3_esr));
        let dabt_esr = ((ESR_EC_DABT_LOWER as u64) << 26) | (ESR_IABT_IFSC_PERM_L2 as u64);
        assert!(!is_k11_s2_xn_fault(dabt_esr));

        let wfi_esr = (ESR_EC_WFX as u64) << 26;
        assert!(is_k11_trapped_wfi(wfi_esr));
        assert!(!is_k11_trapped_wfi(wfi_esr | 1));
        assert!(!is_k11_trapped_wfi((ESR_EC_HVC64 as u64) << 26));

        let p0 = K11_CNTVOFF + 1_000;
        let v = 1_010;
        let p1 = K11_CNTVOFF + 1_020;
        assert!(verify_virtual_counter_window(p0, v, p1, K11_CNTVOFF));
        assert!(verify_virtual_counter_window(
            500,
            510u64.wrapping_sub(K11_CNTVOFF),
            520,
            K11_CNTVOFF
        ));
        assert!(!verify_virtual_counter_window(p0, v, p1, 0));
        assert!(!verify_virtual_counter_window(500, 510, 520, K11_CNTVOFF));

        let mut buf = [0u8; 96];
        let len = format_k11_line(
            K11BootSummary {
                s2_xn_ok: true,
                twi_ok: true,
                vcnt_ok: true,
                el2_cap_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K11_EXPECTED_LINE);
        assert!(contains_k11_line(&buf[..len]));

        let err_len = format_k11_line(
            K11BootSummary {
                s2_xn_ok: false,
                twi_ok: false,
                vcnt_ok: false,
                el2_cap_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K11 s2_xn=err twi=err vcnt=err el2_cap=err\n"
        );
    }

    #[test]
    fn k12_el2_stage1_wx_and_format_line() {
        assert_eq!(l3_el2_page_desc(0x4008_0000, true, true), 0);
        let rx = l3_el2_page_desc(0x4008_0000, false, true);
        assert_eq!(rx & (0b11 << 6), DESC_AP_EL0_RO);
        assert_eq!(rx & DESC_UXN, 0);
        assert_eq!(rx & DESC_PXN, 0);
        let ro = l3_el2_page_desc(0x4008_1000, false, false);
        assert_eq!(ro & (0b11 << 6), DESC_AP_EL0_RO);
        assert_ne!(ro & DESC_UXN, 0);
        assert_eq!(ro & DESC_PXN, 0);
        let rw = l3_el2_page_desc(0x4008_2000, true, false);
        assert_eq!(rw & (0b11 << 6), DESC_AP_EL0_RW);
        assert_ne!(rw & DESC_UXN, 0);
        assert_eq!(rw & DESC_PXN, 0);

        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let layout = KernelLayout {
            text_start: 0x4008_0000,
            text_end: 0x4008_2000,
            rodata_end: 0x4008_3000,
            ram_end: 0x4008_5000,
        };
        assert!(build_stage1_el2_tables(
            layout,
            &mut l1,
            &mut l2,
            &mut l3,
            0x4009_0000,
            0x4009_1000
        ));
        assert_eq!(l1.0[0], el2_device_l1_block(0));
        assert_eq!(l1.0[1], table_desc(0x4009_0000));
        assert_eq!(l2.0[0], table_desc(0x4009_1000));
        assert_eq!(l3.0[0x7F], 0);
        assert_eq!(l3.0[0x80], l3_el2_page_desc(0x4008_0000, false, true));
        assert_eq!(l3.0[0x82], l3_el2_page_desc(0x4008_2000, false, false));
        assert_eq!(l3.0[0x83], l3_el2_page_desc(0x4008_3000, true, false));
        assert_eq!(l3.0[0x85], 0);

        let mut buf = [0u8; 96];
        let len = format_k12_line(
            K12BootSummary {
                el2_mmu_on: true,
                preempt_irq: EL2_TIMER_PPI_INTID,
                vm_ipc_ok: true,
                revoke_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K12_EXPECTED_LINE);
        assert!(contains_k12_line(&buf[..len]));

        let err_len = format_k12_line(
            K12BootSummary {
                el2_mmu_on: false,
                preempt_irq: 0,
                vm_ipc_ok: false,
                revoke_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K12 el2_mmu=off preempt_irq=0 vm_ipc=err revoke=err\n"
        );
    }

    #[test]
    fn k13_smp_slot_and_format_line() {
        assert_eq!(k13_smp_slot_offset(0x0000_0000_8000_0000), Some(0));
        assert_eq!(k13_smp_slot_offset(0x0000_0000_8000_0001), Some(8));
        assert_eq!(k13_smp_slot_offset(0x0000_0000_8000_0002), None);

        let mut buf = [0u8; 96];
        let len = format_k13_line(
            K13BootSummary {
                smp_el2: 2,
                vmid_par_ok: true,
                iso_par_ok: true,
                lock_el2_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K13_EXPECTED_LINE);
        assert!(contains_k13_line(&buf[..len]));

        let err_len = format_k13_line(
            K13BootSummary {
                smp_el2: 1,
                vmid_par_ok: false,
                iso_par_ok: false,
                lock_el2_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K13 smp_el2=1 vmid_par=err iso_par=err lock_el2=err\n"
        );
    }

    #[test]
    fn k14_two_stage_hpfar_vgic_and_format_line() {
        assert_eq!(decode_hpfar_ipa(K14_UNMAPPED_IPA >> 8), K14_UNMAPPED_IPA);
        let lr = gich_lr_pending(K14_VGIC_SPI_ID, 0x10);
        assert_eq!(gich_lr_state(lr), 0b01);
        assert_eq!(lr & 0x03FF, K14_VGIC_SPI_ID);
        assert_eq!(gich_lr_state(0), 0);
        assert_eq!(gich_vtr_list_regs(3), 4);

        let layout = KernelLayout {
            text_start: 0x4008_0000,
            text_end: 0x4008_2000,
            rodata_end: 0x4008_3000,
            ram_end: 0x4008_5000,
        };
        let addrs = K14GuestTableAddrs {
            l2_pa: 0x4009_0000,
            l3_low_pa: 0x4009_1000,
            l3_high_pa: 0x4009_2000,
        };
        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3_low = PageTable::EMPTY;
        let mut l3_high = PageTable::EMPTY;
        assert!(build_k14_guest_s1_tables(
            layout,
            addrs,
            &mut l1,
            &mut l2,
            &mut l3_low,
            &mut l3_high
        ));
        assert_eq!(l2.0[1], table_desc(0x4009_2000));
        assert_eq!(l3_high.0[0], l3_page_desc(K14_MAPPED_IPA, true, false));
        assert_eq!(l3_high.0[1], l3_page_desc(K14_UNMAPPED_IPA, true, false));
        assert_eq!(l3_high.0[2], l3_page_desc(K14_MAPPED_IPA, true, false));

        let mut s2_l1 = PageTable::EMPTY;
        let mut s2_l2 = PageTable::EMPTY;
        assert!(build_stage2_k14(&mut s2_l1, &mut s2_l2, 0x4009_3000));
        assert_ne!(s2_l2.0[8], 0);
        assert_eq!(s2_l2.0[9], 0);

        let mut buf = [0u8; 96];
        let len = format_k14_line(
            K14BootSummary {
                s1_s2_on: true,
                hpfar_ok: true,
                vgic_irq: K14_VGIC_SPI_ID,
                lr_eoi_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K14_EXPECTED_LINE);
        assert!(contains_k14_line(&buf[..len]));

        let err_len = format_k14_line(
            K14BootSummary {
                s1_s2_on: false,
                hpfar_ok: false,
                vgic_irq: 0,
                lr_eoi_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K14 s1_s2=off hpfar=err vgic_irq=0 lr_eoi=err\n"
        );
    }

    #[test]
    fn k15_virtio_mmio_guest_s1_and_format_line() {
        let mut dev = K15VirtioMmioDev::new();
        assert_eq!(dev.read32(0x000), Some(K15_VIRTIO_MAGIC));
        assert_eq!(dev.read32(0x004), Some(K15_VIRTIO_VERSION));
        assert_eq!(dev.read32(0x008), Some(K15_VIRTIO_DEV_RNG));
        assert_eq!(dev.read32(0x070), Some(0));
        assert_eq!(dev.read32(0x0FC), None);
        assert_eq!(dev.write32(0x050, 0), None); // not DRIVER_OK yet
        assert_eq!(dev.write32(0x070, K15_VIRTIO_STATUS_READY), Some(false));
        assert_eq!(dev.read32(0x070), Some(K15_VIRTIO_STATUS_READY));
        assert_eq!(dev.write32(0x050, 0), Some(true));
        assert_eq!(dev.read32(0x060), Some(1));
        assert!(!dev.handshake_complete());
        assert_eq!(dev.write32(0x064, 1), Some(false));
        assert_eq!(dev.read32(0x060), Some(0));
        assert!(dev.handshake_complete());
        assert_eq!(dev.write32(0x070, 0), Some(false));
        assert!(!dev.handshake_complete());

        let layout = KernelLayout {
            text_start: 0x4008_0000,
            text_end: 0x4008_2000,
            rodata_end: 0x4008_3000,
            ram_end: 0x4008_6000,
        };
        let spec = K15GuestMapSpec {
            layout,
            el0_code_pa: 0x4008_4000,
            el0_stack_pa: 0x4008_5000,
            l2_pa: 0x4009_0000,
            l3_pa: 0x4009_1000,
        };
        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        assert!(build_k15_guest_s1_tables(spec, &mut l1, &mut l2, &mut l3));
        assert_eq!(l1.0[2], device_l1_block(0x8000_0000));
        assert_eq!(l3.0[0x84], l3_el0_code_desc(0x4008_4000));
        assert_eq!(l3.0[0x85], l3_el0_data_desc(0x4008_5000));
        let bad = K15GuestMapSpec {
            el0_stack_pa: 0x4008_4000,
            ..spec
        };
        assert!(!build_k15_guest_s1_tables(bad, &mut l1, &mut l2, &mut l3));

        let mut buf = [0u8; 96];
        let len = format_k15_line(
            K15BootSummary {
                el0_in_vm_ok: true,
                virtio_mmio_ok: true,
                virtio_irq: K15_VIRTIO_IRQ_ID,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K15_EXPECTED_LINE);
        assert!(contains_k15_line(&buf[..len]));

        let err_len = format_k15_line(
            K15BootSummary {
                el0_in_vm_ok: false,
                virtio_mmio_ok: false,
                virtio_irq: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K15 el0_in_vm=err virtio_mmio=err virtio_irq=0\n"
        );
    }

    #[test]
    fn k16_virtq_dma_guard_entropy_and_format_line() {
        assert!(k16_dma_range_allowed(0x400B_0000, 32, 0x400B_0000, 4096));
        assert!(!k16_dma_range_allowed(
            K16_ROGUE_DMA_IPA,
            32,
            0x400B_0000,
            4096
        ));
        assert!(!k16_dma_range_allowed(0x400B_0FF0, 32, 0x400B_0000, 4096));
        assert!(!k16_dma_range_allowed(u64::MAX - 8, 32, 0x400B_0000, 4096));
        assert!(!k16_dma_range_allowed(0x400B_0000, 0, 0x400B_0000, 4096));

        let e1 = k16_rng_entropy_block(K16_RNG_SEED);
        let e2 = k16_rng_entropy_block(K16_RNG_SEED);
        assert_eq!(e1, e2);
        assert!(e1.iter().any(|&b| b != 0));

        let mut dev = K16VirtioRngDev::new(0x400A_0000, 4096, 0x400B_0000, 4096);
        assert_eq!(dev.read32(0x000), Some(K15_VIRTIO_MAGIC));
        assert_eq!(dev.read32(0x034), Some(K16_VIRTQ_SIZE));
        assert_eq!(dev.write32(0x050, 0), None);
        assert_eq!(dev.write32(0x030, 0), Some(false));
        assert_eq!(dev.write32(0x038, K16_VIRTQ_SIZE), Some(false));
        assert_eq!(dev.write32(0x080, 0x400A_0000), Some(false));
        assert_eq!(dev.write32(0x084, 0), Some(false));
        assert_eq!(dev.write32(0x090, 0x400A_0100), Some(false));
        assert_eq!(dev.write32(0x094, 0), Some(false));
        assert_eq!(dev.write32(0x0A0, 0x400A_0200), Some(false));
        assert_eq!(dev.write32(0x0A4, 0), Some(false));
        assert_eq!(dev.write32(0x044, 1), Some(false));
        assert_eq!(dev.write32(0x070, K15_VIRTIO_STATUS_READY), Some(false));
        assert!(dev.is_queue_configured());
        assert_eq!(dev.write32(0x050, 0), Some(true));
        dev.record_guard_reject();
        dev.record_dma_write(K16_RNG_REQ_LEN);
        dev.raise_interrupt();
        assert_eq!(dev.write32(0x064, 1), Some(false));
        assert!(dev.dma_guard_rejected());
        assert_eq!(dev.dma_bytes_written(), K16_RNG_REQ_LEN);
        assert!(dev.irq_acked());

        let mut buf = [0u8; 96];
        let len = format_k16_line(
            K16BootSummary {
                virtq_ok: true,
                dma_bytes: K16_RNG_REQ_LEN,
                dma_guard_ok: true,
                rng_irq: K15_VIRTIO_IRQ_ID,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K16_EXPECTED_LINE);
        assert!(contains_k16_line(&buf[..len]));

        let err_len = format_k16_line(
            K16BootSummary {
                virtq_ok: false,
                dma_bytes: 0,
                dma_guard_ok: false,
                rng_irq: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K16 virtq=err dma_bytes=0 dma_guard=err rng_irq=0\n"
        );
    }

    #[test]
    fn k17_virtio_blk_chain_dma_and_format_line() {
        let base = 0x400B_0000u64;
        let size = 4096u64;
        let hdr_ok = VirtqDesc {
            addr: base,
            len: 16,
            flags: VIRTQ_DESC_F_NEXT,
            next: 1,
        };
        let data_out = VirtqDesc {
            addr: base + 0x200,
            len: K17_BLK_SECTOR_SIZE as u32,
            flags: VIRTQ_DESC_F_NEXT,
            next: 2,
        };
        let data_in = VirtqDesc {
            addr: base + 0x400,
            len: K17_BLK_SECTOR_SIZE as u32,
            flags: VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE,
            next: 2,
        };
        let status_ok = VirtqDesc {
            addr: base + 0x100,
            len: 1,
            flags: VIRTQ_DESC_F_WRITE,
            next: 0,
        };
        assert!(validate_k17_blk_chain(
            hdr_ok,
            data_out,
            status_ok,
            VIRTIO_BLK_T_OUT,
            base,
            size
        ));
        assert!(validate_k17_blk_chain(
            hdr_ok,
            data_in,
            status_ok,
            VIRTIO_BLK_T_IN,
            base,
            size
        ));
        assert!(!validate_k17_blk_chain(
            hdr_ok,
            data_out,
            status_ok,
            VIRTIO_BLK_T_IN,
            base,
            size
        ));
        assert!(!validate_k17_blk_chain(
            hdr_ok,
            data_in,
            status_ok,
            VIRTIO_BLK_T_OUT,
            base,
            size
        ));
        assert!(!validate_k17_blk_chain(
            hdr_ok, data_out, status_ok, 99, base, size
        ));
        let hdr_no_next = VirtqDesc { flags: 0, ..hdr_ok };
        assert!(!validate_k17_blk_chain(
            hdr_no_next,
            data_out,
            status_ok,
            VIRTIO_BLK_T_OUT,
            base,
            size
        ));
        let data_rogue = VirtqDesc {
            addr: K16_ROGUE_DMA_IPA,
            ..data_in
        };
        assert!(!validate_k17_blk_chain(
            hdr_ok,
            data_rogue,
            status_ok,
            VIRTIO_BLK_T_IN,
            base,
            size
        ));
        let status_next = VirtqDesc {
            flags: VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            ..status_ok
        };
        assert!(!validate_k17_blk_chain(
            hdr_ok,
            data_out,
            status_next,
            VIRTIO_BLK_T_OUT,
            base,
            size
        ));

        let mut dev = K17VirtioBlkDev::new(0x400A_0000, size, base, size);
        assert_eq!(dev.read32(0x000), Some(K15_VIRTIO_MAGIC));
        assert_eq!(dev.read32(0x004), Some(K15_VIRTIO_VERSION));
        assert_eq!(dev.read32(0x008), Some(K17_VIRTIO_DEV_BLK));
        assert_eq!(dev.read32(0x034), Some(K16_VIRTQ_SIZE));
        assert_eq!(dev.read32(0x100), Some(K17_BLK_SECTORS as u32));
        assert_eq!(dev.read32(0x104), Some(0));
        assert_eq!(dev.write32(0x050, 0), None);
        assert_eq!(dev.write32(0x030, 0), Some(false));
        assert_eq!(dev.write32(0x038, K16_VIRTQ_SIZE), Some(false));
        assert_eq!(dev.write32(0x080, 0x400A_0000), Some(false));
        assert_eq!(dev.write32(0x084, 0), Some(false));
        assert_eq!(dev.write32(0x090, 0x400A_0100), Some(false));
        assert_eq!(dev.write32(0x094, 0), Some(false));
        assert_eq!(dev.write32(0x0A0, 0x400A_0200), Some(false));
        assert_eq!(dev.write32(0x0A4, 0), Some(false));
        assert_eq!(dev.write32(0x044, 1), Some(false));
        assert_eq!(dev.write32(0x070, K15_VIRTIO_STATUS_READY), Some(false));
        assert!(dev.is_queue_configured());
        assert_eq!(dev.write32(0x050, 0), Some(true));

        let mut wr_buf = [0u8; K17_BLK_SECTOR_SIZE];
        wr_buf[..8].copy_from_slice(&K17_BLK_MAGIC.to_le_bytes());
        wr_buf[K17_BLK_SECTOR_SIZE - 8..].copy_from_slice(&(!K17_BLK_MAGIC).to_le_bytes());
        assert_eq!(
            dev.execute_blk_op(VIRTIO_BLK_T_OUT, K17_BLK_TARGET_SECTOR, &mut wr_buf),
            VIRTIO_BLK_S_OK
        );
        let mut rd_buf = [0u8; K17_BLK_SECTOR_SIZE];
        assert_eq!(
            dev.execute_blk_op(VIRTIO_BLK_T_IN, K17_BLK_TARGET_SECTOR, &mut rd_buf),
            VIRTIO_BLK_S_OK
        );
        assert_eq!(rd_buf, wr_buf);
        let mut oob_buf = [0u8; K17_BLK_SECTOR_SIZE];
        assert_eq!(
            dev.execute_blk_op(VIRTIO_BLK_T_IN, K17_BLK_OOB_SECTOR, &mut oob_buf),
            VIRTIO_BLK_S_IOERR
        );
        assert_eq!(
            dev.execute_blk_op(99, K17_BLK_TARGET_SECTOR, &mut oob_buf),
            VIRTIO_BLK_S_UNSUPP
        );
        assert_eq!(dev.writes_completed(), 1);
        assert_eq!(dev.reads_completed(), 1);
        assert_eq!(dev.oob_errors(), 1);

        dev.raise_interrupt();
        assert_eq!(dev.write32(0x064, 1), Some(false));
        assert!(dev.irq_acked());

        let mut buf = [0u8; 96];
        let len = format_k17_line(
            K17BootSummary {
                blk_wr_ok: true,
                blk_rd_ok: true,
                oob_err_ok: true,
                blk_irq: K17_VIRTIO_BLK_IRQ_ID,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K17_EXPECTED_LINE);
        assert!(contains_k17_line(&buf[..len]));

        let err_len = format_k17_line(
            K17BootSummary {
                blk_wr_ok: false,
                blk_rd_ok: false,
                oob_err_ok: false,
                blk_irq: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K17 blk_wr=err blk_rd=err oob_err=err blk_irq=0\n"
        );
    }

    #[test]
    fn k18_fdt_psci_vuart_and_format_line() {
        let mut dtb = [0u8; 512];
        let Some(total) = build_k18_guest_dtb(&mut dtb, 0x4000_0000, 0x0020_0000, K18_VUART_IPA)
        else {
            panic!("build_k18_guest_dtb returned None");
        };
        assert!(total <= 512);
        let summary = parse_k18_fdt_summary(&dtb[..total]);
        assert_eq!(
            summary,
            Some(K18FdtSummary {
                totalsize: total,
                node_count: 4,
                prop_count: 9,
                has_psci: true,
                has_pl011: true,
            })
        );
        assert_eq!(parse_k18_fdt_summary(&dtb[..32]), None);
        let mut bad = dtb;
        bad[0] = 0xAA;
        assert_eq!(parse_k18_fdt_summary(&bad[..total]), None);

        assert_eq!(
            k18_psci_dispatch(PSCI_0_2_FN_VERSION, 0),
            K18PsciAction::Return(PSCI_VERSION_0_2)
        );
        assert_eq!(
            k18_psci_dispatch(PSCI_1_0_FN_FEATURES, PSCI_0_2_FN_SYSTEM_OFF),
            K18PsciAction::Return(PSCI_RET_SUCCESS)
        );
        assert_eq!(
            k18_psci_dispatch(PSCI_1_0_FN_FEATURES, 0xDEAD),
            K18PsciAction::Return(PSCI_RET_NOT_SUPPORTED)
        );
        assert_eq!(
            k18_psci_dispatch(PSCI_0_2_FN_SYSTEM_OFF, 1),
            K18PsciAction::SystemOff
        );
        assert_eq!(
            k18_psci_dispatch(0x8400_9999, 0),
            K18PsciAction::Return(PSCI_RET_NOT_SUPPORTED)
        );

        let mut vuart = K18VirtualUart::new();
        assert_eq!(
            vuart.read32(PL011_PERIPHID0_OFFSET),
            Some(PL011_PERIPHID0_VALUE)
        );
        assert_eq!(vuart.read32(0x018), Some(PL011_FR_TXFE_RXFE));
        assert_eq!(vuart.read32(0x020), None);
        assert!(!vuart.write32(0x004, 0x41));
        for &b in b"MNK18\x1b\x07\n" {
            assert!(vuart.write32(0x000, u32::from(b)));
        }
        assert_eq!(vuart.tx_bytes(), K18_VUART_EXPECTED_TX);
        assert_eq!(vuart.sanitized_drops(), 2);
        assert_eq!(vuart.fr_reads(), 1);
        assert_eq!(vuart.id_reads(), 1);

        let mut buf = [0u8; 96];
        let len = format_k18_line(
            K18BootSummary {
                fdt_ok: true,
                psci_ok: true,
                vuart_ok: true,
                ansi_drop: 2,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K18_EXPECTED_LINE);
        assert!(contains_k18_line(&buf[..len]));

        let err_len = format_k18_line(
            K18BootSummary {
                fdt_ok: false,
                psci_ok: false,
                vuart_ok: false,
                ansi_drop: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K18 fdt=err psci=err vuart=err ansi_drop=0\n"
        );
    }

    #[test]
    fn k19_sysreg_tid3_vgicd_and_format_line() {
        let mrs_pfr0_esr =
            ((ESR_EC_SYS64 as u64) << 26) | (3u64 << 20) | (4u64 << 1) | (10u64 << 5) | 1u64;
        let Some(trap) = decode_sysreg_trap(mrs_pfr0_esr) else {
            panic!("decode_sysreg_trap returned None");
        };
        assert!(trap.is_id_aa64pfr0_read());
        assert_eq!(trap.rt, 10);
        assert_eq!(decode_sysreg_trap((ESR_EC_HVC64 as u64) << 26), None);
        let msr_pfr0_esr = mrs_pfr0_esr & !1u64;
        assert!(decode_sysreg_trap(msr_pfr0_esr).is_some_and(|t| !t.is_id_aa64pfr0_read()));

        assert_eq!(
            sanitize_k19_id_aa64pfr0(0x0000_0001_0000_2222),
            0x0000_0000_0000_0022
        );

        let mut gicd = K19VirtualGicd::new();
        assert_eq!(gicd.read32(0x004), Some(K19_VGICD_TYPER));
        assert_eq!(gicd.read32(0x008), Some(K19_VGICD_IIDR));
        assert_eq!(gicd.read32(0x00C), None);
        assert_eq!(gicd.write32(0xF00, 0x0200_0000 | K19_VSGI_ID), Some(None));
        assert_eq!(gicd.write32(0x100, 1u32 << K19_VSGI_ID), Some(None));
        assert_eq!(gicd.read32(0x100), Some(1u32 << K19_VSGI_ID));
        assert_eq!(gicd.write32(0xF00, 0x0200_0000 | K19_VSGI_ID), Some(None));
        assert_eq!(gicd.write32(0x000, 1), Some(None));
        assert_eq!(gicd.read32(0x000), Some(1));
        assert_eq!(
            gicd.write32(0xF00, 0x0200_0000 | K19_VSGI_ID),
            Some(Some(K19_VSGI_ID))
        );
        assert_eq!(gicd.sgi_count(), 1);
        assert_eq!(gicd.last_sgi(), Some(K19_VSGI_ID));
        assert_eq!(gicd.write32(0x180, 1u32 << K19_VSGI_ID), Some(None));
        assert_eq!(gicd.write32(0xF00, 0x0200_0000 | K19_VSGI_ID), Some(None));
        assert_eq!(gicd.typer_reads(), 1);
        assert_eq!(gicd.iidr_reads(), 1);
        assert_eq!(gicd.ctlr(), 1);
        assert_eq!(gicd.isenabler0(), 0);

        let mut buf = [0u8; 96];
        let len = format_k19_line(
            K19BootSummary {
                vpidr_ok: true,
                tid3_el2_zero: true,
                vgicd_ok: true,
                vsgi: K19_VSGI_ID,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K19_EXPECTED_LINE);
        assert!(contains_k19_line(&buf[..len]));

        let err_len = format_k19_line(
            K19BootSummary {
                vpidr_ok: false,
                tid3_el2_zero: false,
                vgicd_ok: false,
                vsgi: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K19 vpidr=err tid3_el2=err vgicd=err vsgi=0\n"
        );
    }

    #[test]
    fn k20_vtimer_s2_ro_psci_reset_and_format_line() {
        let ro_nx = s2_l2_block_ro(K8_PRIVATE_IPA, false);
        assert_eq!(ro_nx & (0b11 << 6), 0b01 << 6);
        assert_eq!(ro_nx & (0b11 << 53), 0b10 << 53);
        let ro_x = s2_l2_block_ro(K8_PRIVATE_IPA, true);
        assert_eq!(ro_x & (0b11 << 6), 0b01 << 6);
        assert_eq!(ro_x & (0b11 << 53), 0);

        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        assert!(build_stage2_k20_ro(&mut l1, &mut l2, 0x4009_0000));
        assert_eq!(l2.0[8], s2_l2_block_ro(K8_PRIVATE_IPA, false));

        let ro_write_esr = ((ESR_EC_DABT_LOWER as u64) << 26)
            | (ESR_DABT_WNR_BIT as u64)
            | (ESR_DABT_DFSC_PERM_L2 as u64);
        assert!(is_k20_s2_ro_write_fault(ro_write_esr));
        assert!(!is_k20_s2_ro_write_fault(
            ro_write_esr & !(ESR_DABT_WNR_BIT as u64)
        ));
        assert!(!is_k20_s2_ro_write_fault(
            ((ESR_EC_DABT_LOWER as u64) << 26)
                | (ESR_DABT_WNR_BIT as u64)
                | (ESR_DABT_DFSC_PERM_L3 as u64)
        ));
        assert!(!is_k20_s2_ro_write_fault(
            ((ESR_EC_DABT_CURR as u64) << 26)
                | (ESR_DABT_WNR_BIT as u64)
                | (ESR_DABT_DFSC_PERM_L2 as u64)
        ));

        assert_eq!(
            k18_psci_dispatch(PSCI_0_2_FN_SYSTEM_RESET, 1),
            K18PsciAction::SystemReset
        );
        assert_eq!(
            k18_psci_dispatch(PSCI_1_0_FN_FEATURES, PSCI_0_2_FN_SYSTEM_RESET),
            K18PsciAction::Return(PSCI_RET_SUCCESS)
        );

        let mut buf = [0u8; 96];
        let len = format_k20_line(
            K20BootSummary {
                vtimer_irq: VTIMER_PPI_INTID,
                s2_ro_ok: true,
                psci_reset_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K20_EXPECTED_LINE);
        assert!(contains_k20_line(&buf[..len]));

        let err_len = format_k20_line(
            K20BootSummary {
                vtimer_irq: 0,
                s2_ro_ok: false,
                psci_reset_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K20 vtimer_irq=0 s2_ro=err psci_reset=err\n"
        );
    }

    #[test]
    fn k21_smmuv3_regs_ste_cmdq_and_format_line() {
        assert!(smmu_iidr_is_arm(0x0000_043B));
        assert!(!smmu_iidr_is_arm(0x0000_0001));
        assert!(smmu_caps_valid(0b11, SMMU_IDR5_GRAN4K));
        assert!(!smmu_caps_valid(0, SMMU_IDR5_GRAN4K));
        assert!(!smmu_caps_valid(0b11, 0));

        assert_eq!(
            smmu_strtab_base(0x400A_0000),
            Some(SMMU_BASE_RA_WA | 0x400A_0000)
        );
        assert_eq!(smmu_strtab_base(0x400A_0800), None);
        assert_eq!(smmu_strtab_base(1u64 << 55), None);

        assert_eq!(
            smmu_queue_base(0x400B_0000, SMMU_QUEUE_LOG2SIZE),
            Some(SMMU_BASE_RA_WA | 0x400B_0000 | u64::from(SMMU_QUEUE_LOG2SIZE))
        );
        assert_eq!(smmu_queue_base(0x400B_0100, SMMU_QUEUE_LOG2SIZE), None);
        assert_eq!(smmu_queue_base(0x400B_0000, 20), None);

        assert_eq!(SmmuCmd::cfgi_all().0, [SMMU_CMD_OP_CFGI_ALL, 31]);
        assert_eq!(SmmuCmd::tlbi_nsnh_all().0, [SMMU_CMD_OP_TLBI_NSNH_ALL, 0]);
        assert_eq!(SmmuCmd::sync_none().0, [SMMU_CMD_OP_SYNC, 0]);

        assert_eq!(smmu_cmdq_cons_index(0x0000_0003, SMMU_QUEUE_LOG2SIZE), 3);
        assert_eq!(smmu_cmdq_cerror(0x0000_0003), 0);
        assert_eq!(smmu_cmdq_cerror(0x0200_0001), 2);

        let mut buf = [0u8; 96];
        let len = format_k21_line(
            K21BootSummary {
                smmu_v3_ok: true,
                gbpa_abort_ok: true,
                ste_count: SMMU_STE_COUNT,
                cmdq_cmds: 3,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K21_EXPECTED_LINE);
        assert!(contains_k21_line(&buf[..len]));

        let err_len = format_k21_line(
            K21BootSummary {
                smmu_v3_ok: false,
                gbpa_abort_ok: false,
                ste_count: 0,
                cmdq_cmds: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K21 smmu=err gbpa=err ste=0 cmdq=0\n"
        );
    }

    #[test]
    fn k22_pcie_ecam_smmu_s2_ste_and_format_line() {
        assert_eq!(pcie_ecam_addr(0, 1, 0, 0), Some(PCIE_ECAM_BASE + 0x8000));
        assert_eq!(pcie_ecam_addr(0, 32, 0, 0), None);
        assert_eq!(pcie_ecam_addr(0, 1, 8, 0), None);
        assert_eq!(pcie_ecam_addr(0, 1, 0, 2), None);
        assert_eq!(pcie_requester_id(0, 1, 0), 8);
        assert!(is_virtio_rng_pci(
            PCI_VENDOR_VIRTIO,
            PCI_DEV_VIRTIO_RNG_TRANS
        ));
        assert!(is_virtio_rng_pci(
            PCI_VENDOR_VIRTIO,
            PCI_DEV_VIRTIO_RNG_MODERN
        ));
        assert!(!is_virtio_rng_pci(PCI_VENDOR_REDHAT, PCI_DEV_GPEX_HOST));

        assert_eq!(SmmuSte::abort().0[0], SMMU_STE_ABORT_W0);
        let Some(ste) = SmmuSte::stage2(1, 0x400A_0000) else {
            panic!("SmmuSte::stage2 returned None");
        };
        assert_eq!(ste.0[0], SMMU_STE_S2_CONFIG_W0);
        assert_eq!(ste.0[2] & 0xFFFF, 1);
        assert_eq!((ste.0[2] >> 32) & 0x3F, 32);
        assert_eq!((ste.0[2] >> 38) & 0x3, 1);
        assert_ne!(ste.0[2] & (1u64 << 51), 0);
        assert_ne!(ste.0[2] & (1u64 << 58), 0);
        assert_eq!(ste.0[3], 0x400A_0000);
        assert_eq!(SmmuSte::stage2(1, 0x400A_0800), None);
        assert_eq!(SmmuSte::stage2(1, 1u64 << 55), None);

        assert_eq!(
            SmmuCmd::cfgi_ste(8).0,
            [SMMU_CMD_OP_CFGI_STE | (8u64 << 32), 1]
        );
        assert_eq!(
            SmmuCmd::tlbi_s12_vmall(1).0,
            [SMMU_CMD_OP_TLBI_S12_VMALL | (1u64 << 32), 0]
        );
        assert_eq!(
            SmmuCmd::prefetch_config(8).0,
            [SMMU_CMD_OP_PREFETCH_CONFIG | (8u64 << 32), 0]
        );

        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let layout = KernelLayout {
            text_start: 0x4008_0000,
            text_end: 0x4008_2000,
            rodata_end: 0x4008_3000,
            ram_end: 0x4008_5000,
        };
        assert!(build_stage1_el2_tables(
            layout,
            &mut l1,
            &mut l2,
            &mut l3,
            0x4009_0000,
            0x4009_1000
        ));
        assert_eq!(
            l1.0[PCIE_ECAM_L1_INDEX],
            el2_device_l1_block(PCIE_ECAM_L1_BASE)
        );

        let mut buf = [0u8; 96];
        let len = format_k22_line(
            K22BootSummary {
                pcie_devs: 2,
                sid: 8,
                bme_off: true,
                s2_ste_ok: true,
                cmdq_cmds: 4,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K22_EXPECTED_LINE);
        assert!(contains_k22_line(&buf[..len]));

        let err_len = format_k22_line(
            K22BootSummary {
                pcie_devs: 0,
                sid: 0,
                bme_off: false,
                s2_ste_ok: false,
                cmdq_cmds: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K22 pcie=0 sid=0 bme=on s2_ste=err cmdq=0\n"
        );
    }

    #[test]
    fn rng_dma_wait_handles_late_completion_and_deadline() {
        let mut polls = 0;
        let mut tick = u64::MAX - 4;
        assert!(wait_rng_used(
            62_500_000,
            || {
                tick = tick.wrapping_add(1);
                tick
            },
            || {
                polls += 1;
                u16::from(polls == 2_000_002)
            }
        ));
        assert_eq!(polls, 2_000_002);

        let mut tick = 0;
        assert!(!wait_rng_used(
            1_000,
            || {
                tick += 100;
                tick
            },
            || 0
        ));
        assert_eq!(tick, 600);
        assert!(!wait_rng_used(0, || 0, || 1));
        assert!(!wait_rng_used(1_000, || 0, || 2));
    }

    #[test]
    fn k23_virtio_pci_caps_smmu_event_and_format_line() {
        assert_eq!(pci_bar_offset(0), Some(0x10));
        assert_eq!(pci_bar_offset(4), Some(0x20));
        assert_eq!(pci_bar_offset(5), Some(0x24));
        assert_eq!(pci_bar_offset(6), None);

        let mut caps = VirtioPciCaps::new();
        assert!(!caps.is_complete());
        assert!(!caps.record_cap(VIRTIO_PCI_CAP_COMMON_CFG, 6, 0, 0x1000, 0));
        assert!(!caps.record_cap(VIRTIO_PCI_CAP_COMMON_CFG, 4, 0, 0, 0));
        assert!(!caps.record_cap(99, 4, 0, 0x1000, 0));
        assert!(caps.record_cap(VIRTIO_PCI_CAP_COMMON_CFG, 4, 0x0000, 0x1000, 0));
        assert!(caps.record_cap(VIRTIO_PCI_CAP_ISR_CFG, 4, 0x1000, 0x1000, 0));
        assert!(!caps.is_complete());
        assert!(caps.record_cap(VIRTIO_PCI_CAP_NOTIFY_CFG, 4, 0x3000, 0x1000, 4));
        assert!(caps.is_complete());
        assert_eq!(caps.notify_offset(0), Some(0x3000));
        assert_eq!(caps.notify_offset(2), Some(0x3008));
        assert_eq!(caps.notify_offset(2000), None);

        let mut other_bar = VirtioPciCaps::default();
        assert!(other_bar.record_cap(VIRTIO_PCI_CAP_COMMON_CFG, 4, 0, 0x1000, 0));
        assert!(other_bar.record_cap(VIRTIO_PCI_CAP_ISR_CFG, 2, 0, 0x1000, 0));
        assert!(other_bar.record_cap(VIRTIO_PCI_CAP_NOTIFY_CFG, 4, 0x3000, 0x1000, 4));
        assert!(!other_bar.is_complete());

        let ev = SmmuEvent([
            u64::from(SMMU_EVT_F_TRANSLATION) | (8u64 << 32),
            SMMU_EVT_W1_S2_BIT,
            K8_PRIVATE_IPA,
            0,
        ]);
        assert_eq!(ev.code(), SMMU_EVT_F_TRANSLATION);
        assert_eq!(ev.stream_id(), 8);
        assert!(ev.is_stage2());
        assert_eq!(ev.input_addr(), K8_PRIVATE_IPA);

        let non_s2 = SmmuEvent([u64::from(SMMU_EVT_F_TRANSLATION), 0, 0, 0]);
        assert!(!non_s2.is_stage2());

        let mut buf = [0u8; 96];
        let len = format_k23_line(
            K23BootSummary {
                pci_dma: K23_RNG_DMA_LEN,
                smmu_fault: SMMU_EVT_F_TRANSLATION,
                smmu_sid: 8,
                evq_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K23_EXPECTED_LINE);
        assert!(contains_k23_line(&buf[..len]));

        let err_len = format_k23_line(
            K23BootSummary {
                pci_dma: 0,
                smmu_fault: 0,
                smmu_sid: 0,
                evq_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K23 pci_dma=0 smmu_fault=0 smmu_sid=0 evq=err\n"
        );
    }

    #[test]
    fn k24_pcie_intx_driver_vm_and_format_line() {
        assert_eq!(pcie_intx_gic_irq(0, 0), Some(35));
        assert_eq!(pcie_intx_gic_irq(1, 0), Some(K24_PCIE_INTX_SPI));
        assert_eq!(pcie_intx_gic_irq(1, 3), Some(35));
        assert_eq!(pcie_intx_gic_irq(32, 0), None);
        assert_eq!(pcie_intx_gic_irq(1, 4), None);
        assert_eq!(K24_PCIE_INTX_BIT, 1u32 << 4);

        let cfg = K24GuestCfg {
            common_base: PCIE_MMIO_BAR_BASE as u64,
            notify_addr: (PCIE_MMIO_BAR_BASE + 0x3000) as u64,
            rogue_ipa: K8_PRIVATE_IPA,
            expected_irq: u64::from(K24_PCIE_INTX_SPI),
        };
        assert_eq!(core::mem::size_of_val(&cfg), 32);
        assert_eq!(cfg.expected_irq, 36);

        let mut buf = [0u8; 96];
        let len = format_k24_line(
            K24BootSummary {
                drv_vm_ok: true,
                pci_dma: K23_RNG_DMA_LEN,
                pci_irq: K24_PCIE_INTX_SPI,
                smmu_iso_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K24_EXPECTED_LINE);
        assert!(contains_k24_line(&buf[..len]));

        let err_len = format_k24_line(
            K24BootSummary {
                drv_vm_ok: false,
                pci_dma: 0,
                pci_irq: 0,
                smmu_iso_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K24 drv_vm=err pci_dma=0 pci_irq=0 smmu_iso=err\n"
        );
    }

    #[test]
    fn k25_driver_crash_rebind_and_format_line() {
        let cfg = K25GuestCfg {
            common_base: PCIE_MMIO_BAR_BASE as u64,
            notify_addr: (PCIE_MMIO_BAR_BASE + 0x3000) as u64,
            crash_ipa: K25_CRASH_IPA,
            expected_irq: u64::from(K24_PCIE_INTX_SPI),
            cap_weak: 1,
            cap_primary: 2,
        };
        assert_eq!(core::mem::size_of_val(&cfg), 48);
        assert_eq!(K25_CRASH_IPA, 0x0000_0000_8700_0000);
        assert_eq!(K25_CRASH_EXIT_CODE, 0xDEAD_0025);

        let mut buf = [0u8; 96];
        let len = format_k25_line(
            K25BootSummary {
                drv_crash_ok: true,
                smmu_rebind: 2,
                restart_dma: K23_RNG_DMA_LEN,
                ipc_relay_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K25_EXPECTED_LINE);
        assert!(contains_k25_line(&buf[..len]));

        let err_len = format_k25_line(
            K25BootSummary {
                drv_crash_ok: false,
                smmu_rebind: 0,
                restart_dma: 0,
                ipc_relay_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K25 drv_crash=err smmu_rebind=0 restart_dma=0 ipc_relay=err\n"
        );
    }

    #[test]
    fn k26_smmu_l3_strict_f_perm_and_format_line() {
        let rw = s2_l3_page(0x400A_0000, true, false);
        assert_eq!(rw & 0b11, DESC_TABLE_OR_PAGE);
        assert_eq!(rw & (0b11 << 6), 0b11 << 6);
        assert_eq!(rw & (0b11 << 53), 0b10 << 53);
        let ro_x = s2_l3_page(0x400A_1000, false, true);
        assert_eq!(ro_x & (0b11 << 6), 0b01 << 6);
        assert_eq!(ro_x & (0b11 << 53), 0);

        assert_eq!(smmu_queue_slot(0, SMMU_QUEUE_LOG2SIZE), 0);
        assert_eq!(smmu_queue_slot(16, SMMU_QUEUE_LOG2SIZE), 0);
        assert_eq!(smmu_queue_slot(19, SMMU_QUEUE_LOG2SIZE), 3);
        assert_eq!(smmu_gerror_active(0x05, 0x05), 0);
        assert_eq!(smmu_gerror_active(0x05, 0x04), 1);

        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let spec = K26SmmuL3Spec {
            l2_pa: 0x4009_0000,
            l3_pa: 0x4009_1000,
            ring_pa: 0x400A_0000,
            buf_pa: 0x400A_1000,
            ro_pa: 0x400A_2000,
        };
        assert!(build_stage2_smmu_l3_strict(spec, &mut l1, &mut l2, &mut l3));
        assert_eq!(l1.0[0], 0);
        assert_eq!(l1.0[1], table_desc(spec.l2_pa));
        assert_eq!(l2.0[0], table_desc(spec.l3_pa));
        let mapped = l3.0.iter().filter(|&&e| e != 0).count();
        assert_eq!(mapped, 3);
        assert_eq!(l3.0[0xA0], s2_l3_page(spec.ring_pa, true, false));
        assert_eq!(l3.0[0xA1], s2_l3_page(spec.buf_pa, true, false));
        assert_eq!(l3.0[0xA2], s2_l3_page(spec.ro_pa, false, false));

        assert!(!build_stage2_smmu_l3_strict(
            K26SmmuL3Spec {
                buf_pa: spec.ring_pa,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_smmu_l3_strict(
            K26SmmuL3Spec {
                ro_pa: spec.ro_pa + 16,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_smmu_l3_strict(
            K26SmmuL3Spec {
                ro_pa: K8_PRIVATE_IPA,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));

        let mut buf = [0u8; 96];
        let len = format_k26_line(
            K26BootSummary {
                dma_l3: K23_RNG_DMA_LEN,
                f_perm: SMMU_EVT_F_PERMISSION,
                f_kern: SMMU_EVT_F_TRANSLATION,
                evq_drain_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K26_EXPECTED_LINE);
        assert!(contains_k26_line(&buf[..len]));

        let err_len = format_k26_line(
            K26BootSummary {
                dma_l3: 0,
                f_perm: 0,
                f_kern: 0,
                evq_drain_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K26 dma_l3=0 f_perm=0 f_kern=0 evq_drain=err\n"
        );
    }

    #[test]
    fn k27_smmu_irq_preempt_and_format_line() {
        assert_eq!(SMMU_EVENTQ_IRQ, 106);
        assert_eq!(SMMU_EVENTQ_IRQ_BIT, 1u32 << 10);
        assert_eq!(SMMU_EVENTQ_ICFGR_EDGE_BIT, 1u32 << 21);
        assert!(smmu_irq_ctrl_acked(0x05, SMMU_IRQ_CTRL_MASK));
        assert!(!smmu_irq_ctrl_acked(0x01, SMMU_IRQ_CTRL_MASK));
        assert!(!smmu_irq_ctrl_acked(0x00, SMMU_IRQ_CTRL_MASK));

        let mut buf = [0u8; 96];
        let len = format_k27_line(
            K27BootSummary {
                smmu_irq: SMMU_EVENTQ_IRQ,
                preempt_ok: true,
                fault_code: SMMU_EVT_F_TRANSLATION,
                quarantine_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K27_EXPECTED_LINE);
        assert!(contains_k27_line(&buf[..len]));

        let err_len = format_k27_line(
            K27BootSummary {
                smmu_irq: 0,
                preempt_ok: false,
                fault_code: 0,
                quarantine_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K27 smmu_irq=0 preempt=err fault=0 quarantine=err\n"
        );
    }

    #[test]
    fn k28_gicv2m_msix_and_smmu_sync_contracts_work() {
        let typer = (80u32 << 16) | 64u32;
        assert_eq!(gicv2m_base_spi(typer), 80);
        assert_eq!(gicv2m_num_spis(typer), 64);
        assert!(gicv2m_spi_valid(typer, K28_MSIX_SPI));
        assert!(gicv2m_spi_valid(typer, 143));
        assert!(!gicv2m_spi_valid(typer, 79));
        assert!(!gicv2m_spi_valid(typer, 144));
        assert!(!gicv2m_spi_valid(80u32 << 16, 80));

        assert_eq!(K28_MSIX_SPI, 80);
        assert_eq!(K28_MSIX_SPI_BIT, 1u32 << 16);
        assert_eq!(K28_MSIX_ICFGR_EDGE_BIT, 1u32 << 1);
        assert_eq!(SMMU_CMDQ_SYNC_IRQ, 108);
        assert_eq!(SMMU_CMDQ_SYNC_IRQ_BIT, 1u32 << 12);
        assert_eq!(SMMU_CMDQ_SYNC_ICFGR_EDGE_BIT, 1u32 << 25);
        assert_eq!(
            SmmuCmd::sync_irq(),
            SmmuCmd([SMMU_CMD_OP_SYNC | (1u64 << 12), 0])
        );

        let cap = PciMsixCap::parse(0x98, 0x0001_0011, 0x0000_0001);
        assert_eq!(
            cap,
            Some(PciMsixCap {
                cap_offset: 0x98,
                table_size: 2,
                table_bir: 1,
                table_offset: 0,
            })
        );
        assert_eq!(PciMsixCap::parse(0x98, 0x0001_0009, 0x0000_0001), None);
        assert_eq!(PciMsixCap::parse(0x99, 0x0001_0011, 0x0000_0001), None);
        assert_eq!(PciMsixCap::parse(0x20, 0x0001_0011, 0x0000_0001), None);
        assert_eq!(PciMsixCap::parse(0xF8, 0x0001_0011, 0x0000_0001), None);
        assert_eq!(PciMsixCap::parse(0x98, 0x0001_0011, 0x0000_0006), None);

        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let spec = K28SmmuMsiSpec {
            l2_pa: 0x400A_0000,
            l3_pa: 0x400A_1000,
            ring_pa: 0x400A_2000,
            buf_pa: 0x400A_3000,
            msi_iova: K28_MSI_IOVA,
            msi_pa: GICV2M_BASE as u64,
        };
        assert!(build_stage2_smmu_l3_msi(spec, &mut l1, &mut l2, &mut l3));
        assert_eq!(l1.0[0], 0);
        assert_eq!(l1.0[1], table_desc(spec.l2_pa));
        assert_eq!(l2.0[0], table_desc(spec.l3_pa));
        assert_eq!(l3.0[0xA2], s2_l3_page(spec.ring_pa, true, false));
        assert_eq!(l3.0[0xA3], s2_l3_page(spec.buf_pa, true, false));
        assert_eq!(l3.0[511], s2_l3_device_page(spec.msi_pa));
        assert_eq!(l3.0[0x80], 0);

        assert!(!build_stage2_smmu_l3_msi(
            K28SmmuMsiSpec {
                msi_pa: spec.msi_pa + 4,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_smmu_l3_msi(
            K28SmmuMsiSpec {
                msi_iova: spec.buf_pa,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_smmu_l3_msi(
            K28SmmuMsiSpec {
                msi_iova: K8_PRIVATE_IPA,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));

        let mut buf = [0u8; 96];
        let len = format_k28_line(
            K28BootSummary {
                msix_spi: K28_MSIX_SPI,
                msi_remap_ok: true,
                pci_dma: K23_RNG_DMA_LEN,
                sync_irq: SMMU_CMDQ_SYNC_IRQ,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K28_EXPECTED_LINE);
        assert!(contains_k28_line(&buf[..len]));

        let err_len = format_k28_line(
            K28BootSummary {
                msix_spi: 0,
                msi_remap_ok: false,
                pci_dma: 0,
                sync_irq: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K28 msix_spi=0 msi_remap=err pci_dma=0 sync_irq=0\n"
        );
    }

    #[test]
    fn k29_smp_driver_app_stage2_and_format_line() {
        let mut l1 = PageTable::EMPTY;
        let mut l2_dev = PageTable::EMPTY;
        assert!(build_stage2_app_no_pcie(&mut l1, &mut l2_dev, 0x400B_0000));
        assert_eq!(l1.0[0], table_desc(0x400B_0000));
        assert_eq!(l1.0[1], s2_l1_block(0x4000_0000, false, true));
        assert_eq!(l2_dev.0[64], s2_l2_device_block(0x0800_0000));
        assert_eq!(l2_dev.0[72], 0);
        assert_eq!(l2_dev.0[128], 0);
        assert!(!build_stage2_app_no_pcie(&mut l1, &mut l2_dev, 0x400B_0004));

        let mut buf = [0u8; 96];
        let len = format_k29_line(
            K29BootSummary {
                drv_app_smp: 2,
                ipi_wake: K29_IPI_SGI_ID,
                xvm_dma: K23_RNG_DMA_LEN,
                bar_iso_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K29_EXPECTED_LINE);
        assert!(contains_k29_line(&buf[..len]));

        let err_len = format_k29_line(
            K29BootSummary {
                drv_app_smp: 1,
                ipi_wake: 0,
                xvm_dma: 0,
                bar_iso_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K29 drv_app_smp=1 ipi_wake=0 xvm_dma=0 bar_iso=err\n"
        );
    }

    #[test]
    fn k30_smmu_stage1_cd_and_gerror_contracts_work() {
        assert_eq!(SMMU_GERROR_IRQ, 109);
        assert_eq!(SMMU_GERROR_IRQ_BIT, 1u32 << 13);
        assert_eq!(SMMU_GERROR_ICFGR_EDGE_BIT, 1u32 << 27);
        assert_eq!(SmmuCmd::illegal(), SmmuCmd([0, 0]));
        assert_eq!(
            SmmuCmd::cfgi_cd(8),
            SmmuCmd([SMMU_CMD_OP_CFGI_CD | (8u64 << 32), 1])
        );
        assert_eq!(
            SmmuCmd::tlbi_nh_asid(K30_SMMU_ASID),
            SmmuCmd([SMMU_CMD_OP_TLBI_NH_ASID | (7u64 << 48), 0])
        );

        let ste = SmmuSte::stage1(0x400C_0000);
        assert!(ste.is_some());
        if let Some(s) = ste {
            assert_eq!(s.0[0] & 0x0F, 1 | (0b101 << 1));
            assert_eq!(s.0[0] & !0x3F, 0x400C_0000);
            assert_eq!(s.0[1], SMMU_STE_S1_W1_DEFAULT);
        }
        assert_eq!(SmmuSte::stage1(0x400C_0004), None);

        let cd = SmmuCd::stage1_4k(K30_SMMU_ASID, 0x400D_0000);
        assert!(cd.is_some());
        if let Some(c) = cd {
            assert_eq!(c.0[0] >> 48, u64::from(K30_SMMU_ASID));
            assert_ne!(c.0[0] & (1u64 << 31), 0);
            assert_ne!(c.0[0] & (1u64 << 41), 0);
            assert_eq!(c.0[1], 0x400D_0000);
            assert_eq!(c.0[3], MAIR_EL1_VALUE);
        }
        assert_eq!(SmmuCd::stage1_4k(K30_SMMU_ASID, 0x400D_0010), None);

        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let spec = K30SmmuS1Spec {
            l2_pa: 0x400D_1000,
            l3_pa: 0x400D_2000,
            ring_pa: 0x400D_3000,
            buf_pa: 0x400D_4000,
        };
        assert!(build_stage1_smmu_dma_iova(spec, &mut l1, &mut l2, &mut l3));
        assert_eq!(l1.0[0], table_desc(spec.l2_pa));
        assert_eq!(l1.0[1], 0);
        assert_eq!(l2.0[0], table_desc(spec.l3_pa));
        assert_eq!(l3.0[256], l3_el0_data_desc(spec.ring_pa));
        assert_eq!(l3.0[257], l3_el0_data_desc(spec.buf_pa));
        assert_eq!(l3.0[258], 0);
        assert!(!build_stage1_smmu_dma_iova(
            K30SmmuS1Spec {
                buf_pa: spec.ring_pa,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage1_smmu_dma_iova(
            K30SmmuS1Spec {
                ring_pa: spec.ring_pa + 16,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));

        let mut buf = [0u8; 96];
        let len = format_k30_line(
            K30BootSummary {
                s1_dma: K23_RNG_DMA_LEN,
                s1_fault: SMMU_EVT_F_TRANSLATION,
                gerr_irq: SMMU_GERROR_IRQ,
                cmdq_rec_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K30_EXPECTED_LINE);
        assert!(contains_k30_line(&buf[..len]));

        let err_len = format_k30_line(
            K30BootSummary {
                s1_dma: 0,
                s1_fault: 0,
                gerr_irq: 0,
                cmdq_rec_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K30 s1_dma=0 s1_fault=0 gerr_irq=0 cmdq_rec=err\n"
        );
    }

    #[test]
    fn k31_smmu_2lvl_tlbi_va_and_asid_switch_contracts_work() {
        assert!(smmu_supports_2level_strtab(
            SMMU_IDR0_ST_LEVEL_2LVL << SMMU_IDR0_ST_LEVEL_SHIFT
        ));
        assert!(!smmu_supports_2level_strtab(0));
        assert!(!smmu_supports_2level_strtab(
            0b10 << SMMU_IDR0_ST_LEVEL_SHIFT
        ));

        assert_eq!(
            smmu_strtab_cfg_2level(K31_STRTAB_LOG2SIZE, SMMU_STRTAB_SPLIT_6),
            Some(0x0001_0188)
        );
        assert_eq!(smmu_strtab_cfg_2level(6, 6), None);
        assert_eq!(smmu_strtab_cfg_2level(8, 7), None);
        assert_eq!(smmu_strtab_cfg_2level(33, 6), None);

        assert_eq!(
            smmu_l1std_valid(0x400E_0000, K31_L1STD_SPAN_64),
            Some(0x400E_0007)
        );
        assert_eq!(smmu_l1std_valid(0, K31_L1STD_SPAN_64), None);
        assert_eq!(smmu_l1std_valid(0x400E_0000, 0), None);
        assert_eq!(smmu_l1std_valid(0x400E_0000, 12), None);
        assert_eq!(smmu_l1std_valid(0x400E_0010, K31_L1STD_SPAN_64), None);

        assert_eq!(
            SmmuCmd::tlbi_nh_va(K30_SMMU_ASID, K30_S1_BUF_IOVA | 0x20, true),
            SmmuCmd([
                SMMU_CMD_OP_TLBI_NH_VA | ((K30_SMMU_ASID as u64) << 48),
                K30_S1_BUF_IOVA | 1,
            ])
        );
        assert_eq!(
            SmmuCmd::tlbi_nh_va(K31_SMMU_ASID_B, K31_S1_BUF2_IOVA, false),
            SmmuCmd([
                SMMU_CMD_OP_TLBI_NH_VA | ((K31_SMMU_ASID_B as u64) << 48),
                K31_S1_BUF2_IOVA,
            ])
        );

        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let spec = K31SmmuS1Spec {
            l2_pa: 0x400E_1000,
            l3_pa: 0x400E_2000,
            ring_iova: K30_S1_RING_IOVA,
            ring_pa: 0x400E_3000,
            buf_iova: K31_S1_BUF2_IOVA,
            buf_pa: 0x400E_4000,
        };
        assert!(build_stage1_smmu_dma_iova_pair(
            spec, &mut l1, &mut l2, &mut l3
        ));
        assert_eq!(l1.0[0], table_desc(spec.l2_pa));
        assert_eq!(l1.0[1], 0);
        assert_eq!(l2.0[0], table_desc(spec.l3_pa));
        assert_eq!(l3.0[256], l3_el0_data_desc(spec.ring_pa));
        assert_eq!(l3.0[257], 0);
        assert_eq!(l3.0[259], l3_el0_data_desc(spec.buf_pa));
        assert!(!build_stage1_smmu_dma_iova_pair(
            K31SmmuS1Spec {
                buf_iova: spec.ring_iova,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage1_smmu_dma_iova_pair(
            K31SmmuS1Spec {
                buf_pa: spec.ring_pa,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage1_smmu_dma_iova_pair(
            K31SmmuS1Spec {
                buf_iova: RAM_L2_SIZE as u64,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage1_smmu_dma_iova_pair(
            K31SmmuS1Spec {
                ring_pa: spec.ring_pa + 8,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));

        let mut buf = [0u8; 96];
        let len = format_k31_line(
            K31BootSummary {
                strtab_2lvl_ok: true,
                tlbi_va_fault: SMMU_EVT_F_TRANSLATION,
                asid_sw: K31_SMMU_ASID_B,
                s1_dma2: K23_RNG_DMA_LEN,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K31_EXPECTED_LINE);
        assert!(contains_k31_line(&buf[..len]));

        let err_len = format_k31_line(
            K31BootSummary {
                strtab_2lvl_ok: false,
                tlbi_va_fault: 0,
                asid_sw: 0,
                s1_dma2: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K31 strtab=err tlbi_va=0 asid_sw=0 s1_dma2=0\n"
        );
    }

    #[test]
    fn k32_elapsed_time_does_not_prove_preemption() {
        assert!(k32_needs_tick(0, 0));
        assert!(k32_needs_tick(0, 2));
        assert!(!k32_needs_tick(0, 3));
        assert!(!k32_needs_tick(1, 0));
        assert!(!k32_needs_tick(u32::MAX, 1));
    }

    #[test]
    fn k32_vcpu_ctx_layout_and_format_line() {
        assert_eq!(core::mem::size_of::<K32VCpuCtx>(), K32_VCPU_CTX_SIZE);
        assert_eq!(core::mem::offset_of!(K32VCpuCtx, gprs), 0x000);
        assert_eq!(core::mem::offset_of!(K32VCpuCtx, sp_el1), 0x0F8);
        assert_eq!(core::mem::offset_of!(K32VCpuCtx, elr_el2), 0x100);
        assert_eq!(core::mem::offset_of!(K32VCpuCtx, spsr_el2), 0x108);
        assert_eq!(core::mem::offset_of!(K32VCpuCtx, vttbr_el2), 0x110);
        assert_eq!(core::mem::offset_of!(K32VCpuCtx, ttbr0_el1), 0x118);
        assert_eq!(core::mem::offset_of!(K32VCpuCtx, sctlr_el1), 0x120);
        assert_eq!(core::mem::offset_of!(K32VCpuCtx, vbar_el1), 0x128);
        assert_eq!(core::mem::offset_of!(K32VCpuCtx, mair_el1), 0x130);
        assert_eq!(core::mem::offset_of!(K32VCpuCtx, tcr_el1), 0x138);

        let ctx = K32VCpuCtx::init_el1(0x4001_0000, 0x4002_1000, 0x0001_0000_4003_0000, 77, 99);
        assert_eq!(ctx.gprs[0], 77);
        assert_eq!(ctx.gprs[1], 99);
        assert!(ctx.gprs[2..].iter().all(|&r| r == 0));
        assert_eq!(ctx.elr_el2, 0x4001_0000);
        assert_eq!(ctx.sp_el1, 0x4002_1000);
        assert_eq!(ctx.vttbr_el2, 0x0001_0000_4003_0000);
        assert_eq!(ctx.spsr_el2, SPSR_EL2_EL1H_DAIF);
        assert_eq!(ctx.mair_el1, MAIR_EL1_VALUE);
        assert_eq!(ctx.tcr_el1, TCR_EL1_VALUE);

        let mut buf = [0u8; 96];
        let len = format_k32_line(
            K32BootSummary {
                sched_vms: 2,
                preempt_ok: true,
                ctx_iso_ok: true,
                vmid_iso_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K32_EXPECTED_LINE);
        assert!(contains_k32_line(&buf[..len]));

        let err_len = format_k32_line(
            K32BootSummary {
                sched_vms: 1,
                preempt_ok: false,
                ctx_iso_ok: false,
                vmid_iso_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K32 sched=1 preempt=err ctx_iso=err vmid_iso=err\n"
        );
    }

    #[test]
    fn k33_measured_boot_stage2_and_pl031_contracts_work() {
        assert_eq!(
            pl031_periph_id(0x31, 0x10, 0x04, 0x00),
            PL031_PERIPH_ID_EXPECTED
        );
        assert!(pl031_periph_id_valid(0x31, 0x10, 0x04, 0x00));
        assert!(pl031_periph_id_valid(0x31, 0x10, 0x14, 0x00));
        assert!(!pl031_periph_id_valid(0x30, 0x10, 0x14, 0x00));
        assert!(!pl031_periph_id_valid(0x31, 0x10, 0x14, 0x01));

        let l3_ro_wr = ((ESR_EC_DABT_LOWER as u64) << 26)
            | (ESR_DABT_WNR_BIT as u64)
            | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(is_k33_s2_l3_ro_write_fault(l3_ro_wr));
        let l3_ro_rd = ((ESR_EC_DABT_LOWER as u64) << 26) | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(!is_k33_s2_l3_ro_write_fault(l3_ro_rd));
        let l2_ro_wr = ((ESR_EC_DABT_LOWER as u64) << 26)
            | (ESR_DABT_WNR_BIT as u64)
            | (ESR_DABT_DFSC_PERM_L2 as u64);
        assert!(!is_k33_s2_l3_ro_write_fault(l2_ro_wr));
        let curr_wr = ((ESR_EC_DABT_CURR as u64) << 26)
            | (ESR_DABT_WNR_BIT as u64)
            | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(!is_k33_s2_l3_ro_write_fault(curr_wr));

        let image = [0xD5u8, 0x03, 0x20, 0x1F, 0x00, 0x00, 0x00, 0x14];
        let Some(d0) = k33_measure_guest_image(1, K33_GUEST_CODE_IPA, &image) else {
            panic!("valid K33 image should hash");
        };
        let Some(d1) = k33_measure_guest_image(1, K33_GUEST_CODE_IPA, &image) else {
            panic!("repeated K33 image should hash");
        };
        assert!(k33_ct_eq_32(&d0, &d1));

        let mut flipped = image;
        flipped[0] ^= 0x01;
        let Some(d_flip) = k33_measure_guest_image(1, K33_GUEST_CODE_IPA, &flipped) else {
            panic!("flipped image should hash");
        };
        assert!(!k33_ct_eq_32(&d0, &d_flip));

        let Some(d_vmid) = k33_measure_guest_image(2, K33_GUEST_CODE_IPA, &image) else {
            panic!("alternate vmid should hash");
        };
        assert!(!k33_ct_eq_32(&d0, &d_vmid));

        let Some(d_ipa) = k33_measure_guest_image(1, K33_GUEST_CODE_IPA + 0x1000, &image) else {
            panic!("alternate entry_ipa should hash");
        };
        assert!(!k33_ct_eq_32(&d0, &d_ipa));

        assert_eq!(k33_measure_guest_image(1, K33_GUEST_CODE_IPA, &[]), None);
        let oversized = [0xAAu8; K33_MAX_IMAGE_BYTES + 1];
        assert_eq!(
            k33_measure_guest_image(1, K33_GUEST_CODE_IPA, &oversized),
            None
        );

        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let spec = K33Stage2Spec {
            l2_pa: 0x400E_0000,
            l3_pa: 0x400E_1000,
            code_pa: 0x400E_2000,
            stack_pa: 0x400E_3000,
        };
        assert!(build_stage2_k33_measured(spec, &mut l1, &mut l2, &mut l3));
        assert_eq!(l1.0[1], table_desc(spec.l2_pa));
        assert_eq!(l1.0[0], 0);
        assert_eq!(l2.0[1], table_desc(spec.l3_pa));
        assert_eq!(l2.0[0], 0);
        assert_eq!(l3.0[0], s2_l3_page(spec.code_pa, false, true));
        assert_eq!(l3.0[1], s2_l3_page(spec.stack_pa, true, false));
        assert_eq!(l3.0[2], 0);
        assert!(!build_stage2_k33_measured(
            K33Stage2Spec {
                code_pa: spec.stack_pa,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k33_measured(
            K33Stage2Spec {
                l3_pa: spec.l2_pa,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k33_measured(
            K33Stage2Spec {
                code_pa: spec.code_pa + 8,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k33_measured(
            K33Stage2Spec {
                stack_pa: (RAM_L2_BASE + RAM_L2_SIZE) as u64,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k33_measured(
            K33Stage2Spec { l2_pa: 0, ..spec },
            &mut l1,
            &mut l2,
            &mut l3,
        ));

        let mut buf = [0u8; 96];
        let len = format_k33_line(
            K33BootSummary {
                meas_sha_ok: true,
                tamper_rej_ok: true,
                code_ro_ok: true,
                rtc_irq: PL031_RTC_IRQ,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K33_EXPECTED_LINE);
        assert!(contains_k33_line(&buf[..len]));

        let err_len = format_k33_line(
            K33BootSummary {
                meas_sha_ok: false,
                tamper_rej_ok: false,
                code_ro_ok: false,
                rtc_irq: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K33 meas_sha=err tamper=err code_ro=err rtc_irq=0\n"
        );
    }

    #[test]
    fn k34_handoff_handles_delayed_timer_and_missing_interrupt() {
        let quantum = u64::from(timer_countdown_ticks(62_500_000));
        let window = k34_guest_work_ticks(62_500_000, quantum);
        assert!(window > quantum * 4);
        assert!(window < 62_500_000);
        assert_eq!(k34_guest_work_ticks(1, u64::MAX), u64::MAX);
        for (abort, ready, interrupt, expect, samples) in [
            (true, false, false, false, 2),
            (true, true, true, false, 2),
            (false, true, false, false, 4),
            (false, false, true, false, 4),
            (false, true, true, true, 2),
        ] {
            let mut n = 0;
            let ok = k34_wait_handoff(4, || {
                n += 1;
                (n, n >= 2 && abort, ready, n >= 2 && interrupt)
            });
            assert_eq!((ok, n), (expect, samples));
        }
    }

    #[test]
    fn k34_smp_vcpu_migration_contracts_work() {
        assert!(k34_migration_cpus_valid(0, 1));
        assert!(!k34_migration_cpus_valid(0, 0));
        assert!(!k34_migration_cpus_valid(1, 1));
        assert!(!k34_migration_cpus_valid(1, 0));

        assert!(k34_vmpidr_matches(
            K34_VMPIDR_VCPU0,
            K34_VMPIDR_VCPU0,
            K34_VMPIDR_VCPU0
        ));
        assert!(!k34_vmpidr_matches(
            K34_VMPIDR_VCPU0 | 1,
            K34_VMPIDR_VCPU0,
            K34_VMPIDR_VCPU0
        ));
        assert!(!k34_vmpidr_matches(
            K34_VMPIDR_VCPU0,
            K34_VMPIDR_VCPU0 | 1,
            K34_VMPIDR_VCPU0
        ));

        assert_eq!(
            gicd_sgir_target_cpu(1, K34_IPI_SGI_ID as u8),
            (1u32 << 17) | K34_IPI_SGI_ID
        );

        let mut buf = [0u8; 96];
        let len = format_k34_line(
            K34BootSummary {
                src_cpu: 0,
                dst_cpu: 1,
                ipi_sgi: K34_IPI_SGI_ID,
                ctx_ok: true,
                vmpidr_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K34_EXPECTED_LINE);
        assert!(contains_k34_line(&buf[..len]));

        let err_len = format_k34_line(
            K34BootSummary {
                src_cpu: 0,
                dst_cpu: 0,
                ipi_sgi: 0,
                ctx_ok: false,
                vmpidr_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K34 migrate=0to0 ipi_sgi=0 ctx_ok=err vmpidr=err\n"
        );
    }

    #[test]
    fn k35_stage2_cow_fork_budget_and_format_line() {
        assert!(k35_cow_budget_allows(0, 1));
        assert!(!k35_cow_budget_allows(1, 1));
        assert!(!k35_cow_budget_allows(0, 0));

        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let spec = K35CowStage2Spec {
            l2_pa: 0x400E_0000,
            l3_pa: 0x400E_1000,
            base_pa: 0x400E_2000,
            stack_pa: 0x400E_3000,
        };
        assert!(build_stage2_k35_cow(spec, &mut l1, &mut l2, &mut l3));
        assert_eq!(l1.0[1], table_desc(spec.l2_pa));
        assert_eq!(l1.0[0], 0);
        assert_eq!(l2.0[0], s2_l2_block_ro(RAM_L2_BASE as u64, true));
        assert_eq!(l2.0[1], table_desc(spec.l3_pa));
        assert_eq!(l3.0[0], s2_l3_page(spec.base_pa, false, false));
        assert_eq!(l3.0[1], s2_l3_page(spec.stack_pa, true, false));
        assert_eq!(l3.0[2], s2_l3_page(spec.base_pa, false, false));
        assert_eq!(l3.0[3], 0);

        assert!(!build_stage2_k35_cow(
            K35CowStage2Spec { l2_pa: 0, ..spec },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k35_cow(
            K35CowStage2Spec {
                l3_pa: spec.l2_pa,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k35_cow(
            K35CowStage2Spec {
                base_pa: spec.stack_pa,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k35_cow(
            K35CowStage2Spec {
                base_pa: spec.base_pa + 16,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k35_cow(
            K35CowStage2Spec {
                stack_pa: (RAM_L2_BASE + RAM_L2_SIZE) as u64,
                ..spec
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));

        let mut buf = [0u8; 96];
        let len = format_k35_line(
            K35BootSummary {
                cow_faults: 1,
                cow_rw_ok: true,
                parent_sha_ok: true,
                budget_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K35_EXPECTED_LINE);
        assert!(contains_k35_line(&buf[..len]));

        let err_len = format_k35_line(
            K35BootSummary {
                cow_faults: 0,
                cow_rw_ok: false,
                parent_sha_ok: false,
                budget_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K35 cow_fault=0 cow_rw=err parent_sha=err budget=err\n"
        );
    }

    #[test]
    fn k36_lazy_fp_simd_ctx_layout_and_format_line() {
        assert_eq!(core::mem::size_of::<K36FpCtx>(), K36_FP_CTX_SIZE);
        assert_eq!(core::mem::align_of::<K36FpCtx>(), 16);
        assert_eq!(core::mem::offset_of!(K36FpCtx, q), 0);
        assert_eq!(core::mem::offset_of!(K36FpCtx, fpcr), 512);
        assert_eq!(core::mem::offset_of!(K36FpCtx, fpsr), 520);

        assert!(is_k36_fp_simd_trap((ESR_EC_FP_SIMD as u64) << 26));
        assert!(!is_k36_fp_simd_trap((ESR_EC_HVC64 as u64) << 26));
        assert!(!is_k36_fp_simd_trap((ESR_EC_DABT_LOWER as u64) << 26));

        let mut ctx = K36FpCtx::EMPTY;
        for (i, pair) in ctx.q.iter_mut().enumerate().take(4) {
            pair[0] = K36_VM_A_Q_BASE.wrapping_add((i * 2) as u64);
            pair[1] = K36_VM_A_Q_BASE.wrapping_add((i * 2 + 1) as u64);
        }
        assert!(k36_fp_lanes_match(&ctx, K36_VM_A_Q_BASE));
        ctx.q[2][1] ^= 1;
        assert!(!k36_fp_lanes_match(&ctx, K36_VM_A_Q_BASE));

        let mut buf = [0u8; 96];
        let len = format_k36_line(
            K36BootSummary {
                tfp_traps: 3,
                fp_iso_ok: true,
                zero_leak_ok: true,
                lazy_skip_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K36_EXPECTED_LINE);
        assert!(contains_k36_line(&buf[..len]));

        let err_len = format_k36_line(
            K36BootSummary {
                tfp_traps: 0,
                fp_iso_ok: false,
                zero_leak_ok: false,
                lazy_skip_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K36 tfp_traps=0 fp_iso=err zero_leak=err lazy_skip=err\n"
        );
    }

    #[test]
    fn k37_smc_pmu_dbg_tvm_traps_and_format_line() {
        assert!(is_k37_smc_trap((ESR_EC_SMC64 as u64) << 26));
        assert!(!is_k37_smc_trap((ESR_EC_HVC64 as u64) << 26));
        assert!(!is_k37_smc_trap((ESR_EC_SYS64 as u64) << 26));

        let mk_sys = |op0: u64, op1: u64, crn: u64, crm: u64, op2: u64, rt: u64, is_rd: u64| {
            ((ESR_EC_SYS64 as u64) << 26)
                | (op0 << 20)
                | (op2 << 17)
                | (op1 << 14)
                | (crn << 10)
                | (rt << 5)
                | (crm << 1)
                | is_rd
        };
        let Some(pmu) = decode_sysreg_trap(mk_sys(3, 3, 9, 13, 0, 10, 1)) else {
            panic!("pmccntr_el0 read must decode");
        };
        assert!(pmu.is_pmccntr_el0_read());
        assert_eq!(pmu.rt, 10);
        let Some(pmu_wr) = decode_sysreg_trap(mk_sys(3, 3, 9, 13, 0, 10, 0)) else {
            panic!("pmccntr_el0 write must decode");
        };
        assert!(!pmu_wr.is_pmccntr_el0_read());

        let Some(dbg) = decode_sysreg_trap(mk_sys(2, 0, 0, 2, 2, 11, 1)) else {
            panic!("mdscr_el1 read must decode");
        };
        assert!(dbg.is_mdscr_el1_read());
        assert_eq!(dbg.rt, 11);
        let Some(dbg_wr) = decode_sysreg_trap(mk_sys(2, 0, 0, 2, 2, 11, 0)) else {
            panic!("mdscr_el1 write must decode");
        };
        assert!(!dbg_wr.is_mdscr_el1_read());

        let Some(sctlr) = decode_sysreg_trap(mk_sys(3, 0, 1, 0, 0, 12, 0)) else {
            panic!("sctlr_el1 write must decode");
        };
        assert!(sctlr.is_sctlr_el1_write());
        assert_eq!(sctlr.rt, 12);
        let Some(sctlr_rd) = decode_sysreg_trap(mk_sys(3, 0, 1, 0, 0, 12, 1)) else {
            panic!("sctlr_el1 read must decode");
        };
        assert!(!sctlr_rd.is_sctlr_el1_write());

        assert_eq!(enforce_k37_sctlr_wxn(SCTLR_I), SCTLR_I | SCTLR_WXN);

        let mut buf = [0u8; 96];
        let len = format_k37_line(
            K37BootSummary {
                smc_trap_ok: true,
                pmu_trap_ok: true,
                dbg_trap_ok: true,
                tvm_wxn_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K37_EXPECTED_LINE);
        assert!(contains_k37_line(&buf[..len]));

        let err_len = format_k37_line(
            K37BootSummary {
                smc_trap_ok: false,
                pmu_trap_ok: false,
                dbg_trap_ok: false,
                tvm_wxn_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K37 smc_trap=err pmu_trap=err dbg_trap=err tvm_wxn=err\n"
        );
    }

    #[test]
    fn k38_gich_maint_multi_lr_and_format_line() {
        assert_eq!(gich_lr_offset(0), GICH_LR0);
        assert_eq!(gich_lr_offset(1), GICH_LR0 + 4);
        assert_eq!(gich_lr_offset(3), GICH_LR0 + 12);

        let lr_eoi = gich_lr_pending_eoi(K38_VSPI_HIGH, K38_PRIO_HIGH);
        assert_eq!(gich_lr_state(lr_eoi), 0b01);
        assert_ne!(lr_eoi & GICH_LR_EOI_BIT, 0);
        assert_eq!(lr_eoi & 0x03FF, K38_VSPI_HIGH);
        assert_eq!(
            gich_lr_pending(K38_VSPI_LOW, K38_PRIO_LOW) & GICH_LR_EOI_BIT,
            0
        );

        assert_eq!(
            k38_pack_irq_order(K38_VSPI_HIGH, K38_VSPI_REFILL, K38_VSPI_LOW),
            0x0035_3634
        );

        assert!(!gich_all_lrs_empty(0b1111, 0));
        assert!(gich_all_lrs_empty(0b1111, 4));
        assert!(!gich_all_lrs_empty(0b1101, 4));
        assert!(gich_all_lrs_empty(u32::MAX, 32));
        assert!(!gich_all_lrs_empty(0x7FFF_FFFF, 32));

        let mut buf = [0u8; 96];
        let len = format_k38_line(
            K38BootSummary {
                maint_irq: GIC_MAINT_PPI_INTID,
                prio_ord_ok: true,
                eoi_refill_ok: true,
                lr_drain_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K38_EXPECTED_LINE);
        assert!(contains_k38_line(&buf[..len]));

        let err_len = format_k38_line(
            K38BootSummary {
                maint_irq: 0,
                prio_ord_ok: false,
                eoi_refill_ok: false,
                lr_drain_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K38 maint_irq=0 prio_ord=err eoi_refill=err lr_drain=err\n"
        );
    }

    #[test]
    fn k39_reclaims_only_after_confirmed_shutdown() {
        for (start, affinity, expected_polls) in [(0, 0, 3), (0, 2, 3), (0, -1, 3), (-4, 1, 0)] {
            let mut polls = 0;
            let mut reclaimed = false;
            let result = k39_after_cpu_off(
                start,
                3,
                || {
                    polls += 1;
                    affinity
                },
                || reclaimed = true,
            );
            assert_eq!(result, None);
            assert_eq!(polls, expected_polls);
            assert!(!reclaimed);
        }

        let mut polls = 0;
        let result = k39_after_cpu_off(
            0,
            3,
            || {
                polls += 1;
                if polls == 3 { PSCI_AFFINITY_OFF } else { 0 }
            },
            || 42,
        );
        assert_eq!(result, Some(42));
        assert_eq!(polls, 3);
    }

    #[test]
    fn k39_smp_stage2_tlb_shootdown_and_format_line() {
        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let valid = K39Stage2Spec {
            l2_pa: 0x4000_2000,
            l3_pa: 0x4000_3000,
            target_pa: 0x4008_0000,
            stack_pa: 0x4008_1000,
            sync_pa: 0x4008_2000,
        };
        assert!(build_stage2_k39_shootdown(valid, &mut l1, &mut l2, &mut l3));
        assert_ne!(l1.0[1], 0);
        assert_ne!(l2.0[0], 0);
        assert_ne!(l2.0[1], 0);
        assert_ne!(l3.0[0], 0);
        assert_ne!(l3.0[1], 0);
        assert_ne!(l3.0[2], 0);

        let mut alias = valid;
        alias.sync_pa = alias.target_pa;
        assert!(!build_stage2_k39_shootdown(
            alias, &mut l1, &mut l2, &mut l3
        ));

        let mut misaligned = valid;
        misaligned.target_pa += 8;
        assert!(!build_stage2_k39_shootdown(
            misaligned, &mut l1, &mut l2, &mut l3
        ));

        assert_eq!(k39_tlbi_ipas2_arg(K39_TARGET_IPA), 0x4_0200);
        assert_eq!(k39_tlbi_ipas2_arg(0x0000_FFFF_FFFF_FFFF), 0x000F_FFFF_FFFF);

        let trans_l3_rd = ((ESR_EC_DABT_LOWER as u64) << 26) | (ESR_DABT_DFSC_TRANS_L3 as u64);
        let trans_l3_wr = trans_l3_rd | (ESR_DABT_WNR_BIT as u64);
        let perm_l3_rd = ((ESR_EC_DABT_LOWER as u64) << 26) | (ESR_DABT_DFSC_PERM_L3 as u64);
        assert!(is_k39_s2_l3_unmap_read_fault(trans_l3_rd));
        assert!(!is_k39_s2_l3_unmap_read_fault(trans_l3_wr));
        assert!(!is_k39_s2_l3_unmap_read_fault(perm_l3_rd));

        let mut buf = [0u8; 96];
        let len = format_k39_line(
            K39BootSummary {
                smp_shoot: 2,
                ro_is_ok: true,
                ipa_is_ok: true,
                no_leak_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K39_EXPECTED_LINE);
        assert!(contains_k39_line(&buf[..len]));

        let err_len = format_k39_line(
            K39BootSummary {
                smp_shoot: 1,
                ro_is_ok: false,
                ipa_is_ok: false,
                no_leak_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K39 smp_shoot=1 ro_is=err ipa_is=err no_leak=err\n"
        );
    }

    #[test]
    fn k40_audit_records_interrupt_evidence_without_claiming_guest_reseed() {
        for (ns, irq) in [(120, K40_VMGEN_VSPI), (170, EL2_TIMER_PPI_INTID)] {
            let event = K40Audit::event(ns, irq);
            assert_eq!(event.op, AbiOp::EventPoll);
            assert_eq!(event.timestamp_ns, ns);
            assert_eq!(event.cap_slot, irq);
            assert_eq!(event.cap_gen, 2);
        }
    }

    #[test]
    fn k40_audit_requires_both_observed_transitions_in_order() {
        let gen2 = k40_vmgenid_for_epoch(2);
        let observe = |irq, page| K40Audit::observe_vmgen(120, irq, page);
        assert!(observe(0, gen2).is_none());
        assert!(observe(EL2_TIMER_PPI_INTID, gen2).is_none());
        assert!(observe(K40_VMGEN_VSPI, k40_vmgenid_for_epoch(1)).is_none());

        let complete = |ns, irq| {
            observe(K40_VMGEN_VSPI, gen2).is_some_and(|audit| audit.observe_watchdog(ns, irq))
        };
        assert!(!complete(170, 0));
        assert!(!complete(170, K40_VMGEN_VSPI));
        assert!(!complete(119, EL2_TIMER_PPI_INTID));
        assert!(complete(170, EL2_TIMER_PPI_INTID));
    }

    #[test]
    fn k40_vserr_vfiq_wdog_vmgen_and_format_line() {
        assert_eq!(ESR_EC_SERROR, 47);

        let gen1 = k40_vmgenid_for_epoch(1);
        let gen1_again = k40_vmgenid_for_epoch(1);
        let gen2 = k40_vmgenid_for_epoch(2);
        assert_eq!(gen1, gen1_again);
        assert_ne!(gen1, gen2);
        assert_ne!(gen1, [0, 0]);
        assert_ne!(gen2, [0, 0]);

        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let valid = K40Stage2Spec {
            l2_pa: 0x4000_2000,
            l3_pa: 0x4000_3000,
            vmgen_pa: 0x4008_0000,
            stack_pa: 0x4008_1000,
        };
        assert!(build_stage2_k40_vmgen(valid, &mut l1, &mut l2, &mut l3));
        assert_ne!(l1.0[0], 0);
        assert_ne!(l1.0[1], 0);
        assert_ne!(l2.0[0], 0);
        assert_ne!(l2.0[1], 0);
        assert_ne!(l3.0[0], 0);
        assert_ne!(l3.0[1], 0);

        let mut alias = valid;
        alias.stack_pa = alias.vmgen_pa;
        assert!(!build_stage2_k40_vmgen(alias, &mut l1, &mut l2, &mut l3));

        let mut misaligned = valid;
        misaligned.vmgen_pa += 4;
        assert!(!build_stage2_k40_vmgen(
            misaligned, &mut l1, &mut l2, &mut l3
        ));

        let mut buf = [0u8; 96];
        let len = format_k40_line(
            K40BootSummary {
                vserr_ec: ESR_EC_SERROR,
                vfiq_ok: true,
                wdog_irq: EL2_TIMER_PPI_INTID,
                vmgen_irq: K40_VMGEN_VSPI,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K40_EXPECTED_LINE);
        assert!(contains_k40_line(&buf[..len]));

        let err_len = format_k40_line(
            K40BootSummary {
                vserr_ec: 0,
                vfiq_ok: false,
                wdog_irq: 0,
                vmgen_irq: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K40 vserr=0 vfiq=err wdog=0 vmgen=0\n"
        );
    }

    #[test]
    fn k41_el2_debug_bpt_wpt_sstep_brk_and_format_line() {
        let bpt_esr = (ESR_EC_BREAKPT_LOWER as u64) << 26;
        let step_esr = (ESR_EC_SOFTSTEP_LOWER as u64) << 26;
        let wpt_wr_esr = ((ESR_EC_WATCHPT_LOWER as u64) << 26) | (ESR_DABT_WNR_BIT as u64);
        let wpt_rd_esr = (ESR_EC_WATCHPT_LOWER as u64) << 26;
        let brk_esr = ((ESR_EC_BRK64 as u64) << 26) | (K41_BRK_IMM as u64);

        assert!(is_k41_breakpoint_trap(bpt_esr));
        assert!(!is_k41_breakpoint_trap(step_esr));
        assert!(is_k41_softstep_trap(step_esr));
        assert!(!is_k41_softstep_trap(bpt_esr));
        assert!(is_k41_store_watchpoint_trap(wpt_wr_esr));
        assert!(!is_k41_store_watchpoint_trap(wpt_rd_esr));
        assert_eq!(decode_k41_brk_imm(brk_esr), Some(65));
        assert_eq!(decode_k41_brk_imm(bpt_esr), None);

        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let valid = K41Stage2Spec {
            l2_pa: 0x4000_2000,
            l3_pa: 0x4000_3000,
            watch_pa: 0x4008_0000,
            stack_pa: 0x4008_1000,
        };
        assert!(build_stage2_k41_debug(valid, &mut l1, &mut l2, &mut l3));
        assert_ne!(l1.0[1], 0);
        assert_ne!(l2.0[0], 0);
        assert_ne!(l2.0[1], 0);
        assert_ne!(l3.0[0], 0);
        assert_ne!(l3.0[1], 0);

        let mut alias = valid;
        alias.stack_pa = alias.watch_pa;
        assert!(!build_stage2_k41_debug(alias, &mut l1, &mut l2, &mut l3));

        let mut misaligned = valid;
        misaligned.watch_pa += 8;
        assert!(!build_stage2_k41_debug(
            misaligned, &mut l1, &mut l2, &mut l3
        ));

        let mut buf = [0u8; 96];
        let len = format_k41_line(
            K41BootSummary {
                bpt_ok: true,
                wpt_ok: true,
                sstep_ok: true,
                brk_imm: K41_BRK_IMM,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K41_EXPECTED_LINE);
        assert!(contains_k41_line(&buf[..len]));

        let err_len = format_k41_line(
            K41BootSummary {
                bpt_ok: false,
                wpt_ok: false,
                sstep_ok: false,
                brk_imm: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K41 bpt=err wpt=err sstep=err brk=0\n"
        );
    }

    #[test]
    fn k42_trvm_tdz_tpc_tpu_and_format_line() {
        assert_eq!(HCR_EL2_TPC, 1u64 << 23);
        assert_eq!(HCR_EL2_TPU, 1u64 << 24);
        assert_eq!(HCR_EL2_TDZ, 1u64 << 28);
        assert_eq!(HCR_EL2_TRVM, 1u64 << 30);
        assert_eq!(decode_dczid_block_bytes(0x4), Some(64));
        assert_eq!(decode_dczid_block_bytes(0x14), None);
        assert_eq!(decode_dczid_block_bytes(0x7), None);

        let mk_sys = |op0: u64, op1: u64, crn: u64, crm: u64, op2: u64, rt: u64, is_rd: u64| {
            ((ESR_EC_SYS64 as u64) << 26)
                | (op0 << 20)
                | (op2 << 17)
                | (op1 << 14)
                | (crn << 10)
                | (rt << 5)
                | (crm << 1)
                | is_rd
        };
        let Some(ttbr_rd) = decode_sysreg_trap(mk_sys(3, 0, 2, 0, 0, 10, 1)) else {
            panic!("ttbr0_el1 read must decode");
        };
        assert!(ttbr_rd.is_ttbr0_el1_read());
        let Some(ttbr_wr) = decode_sysreg_trap(mk_sys(3, 0, 2, 0, 0, 10, 0)) else {
            panic!("ttbr0_el1 write must decode");
        };
        assert!(!ttbr_wr.is_ttbr0_el1_read());

        let Some(zva) = decode_sysreg_trap(mk_sys(1, 3, 7, 4, 1, 0, 0)) else {
            panic!("dc zva must decode");
        };
        assert!(zva.is_dc_zva());
        assert!(!zva.is_dc_civac());

        let Some(civac) = decode_sysreg_trap(mk_sys(1, 3, 7, 14, 1, 0, 0)) else {
            panic!("dc civac must decode");
        };
        assert!(civac.is_dc_civac());
        assert!(!civac.is_dc_zva());

        let Some(ic) = decode_sysreg_trap(mk_sys(1, 0, 7, 5, 0, 31, 0)) else {
            panic!("ic iallu must decode");
        };
        assert!(ic.is_ic_iallu());
        assert!(!ic.is_dc_civac());

        let mut buf = [0u8; 96];
        let len = format_k42_line(
            K42BootSummary {
                trvm_ok: true,
                tdz_bytes: 64,
                tpc_ok: true,
                tpu_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K42_EXPECTED_LINE);
        assert!(contains_k42_line(&buf[..len]));

        let err_len = format_k42_line(
            K42BootSummary {
                trvm_ok: false,
                tdz_bytes: 0,
                tpc_ok: false,
                tpu_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K42 trvm=err tdz=0 tpc=err tpu=err\n"
        );
    }

    #[test]
    fn k43_twe_ttlb_tsw_tacr_and_format_line() {
        assert_eq!(HCR_EL2_TWE, 1u64 << 14);
        assert_eq!(HCR_EL2_TACR, 1u64 << 21);
        assert_eq!(HCR_EL2_TSW, 1u64 << 22);
        assert_eq!(HCR_EL2_TTLB, 1u64 << 25);

        let wfe_esr = ((ESR_EC_WFX as u64) << 26) | 1;
        let wfi_esr = (ESR_EC_WFX as u64) << 26;
        assert!(is_k43_trapped_wfe(wfe_esr));
        assert!(!is_k43_trapped_wfe(wfi_esr));
        assert!(!is_k43_trapped_wfe(((ESR_EC_HVC64 as u64) << 26) | 1));

        let mk_sys = |op0: u64, op1: u64, crn: u64, crm: u64, op2: u64, rt: u64, is_rd: u64| {
            ((ESR_EC_SYS64 as u64) << 26)
                | (op0 << 20)
                | (op2 << 17)
                | (op1 << 14)
                | (crn << 10)
                | (rt << 5)
                | (crm << 1)
                | is_rd
        };
        let Some(actlr_wr) = decode_sysreg_trap(mk_sys(3, 0, 1, 0, 1, 10, 0)) else {
            panic!("actlr_el1 write must decode");
        };
        assert!(actlr_wr.is_actlr_el1_write());
        assert!(!actlr_wr.is_actlr_el1_read());

        let Some(actlr_rd) = decode_sysreg_trap(mk_sys(3, 0, 1, 0, 1, 11, 1)) else {
            panic!("actlr_el1 read must decode");
        };
        assert!(actlr_rd.is_actlr_el1_read());
        assert!(!actlr_rd.is_actlr_el1_write());

        let Some(cisw) = decode_sysreg_trap(mk_sys(1, 0, 7, 14, 2, 12, 0)) else {
            panic!("dc cisw must decode");
        };
        assert!(cisw.is_dc_cisw());
        assert!(!cisw.is_tlbi_vmalle1());

        let Some(vmalle1) = decode_sysreg_trap(mk_sys(1, 0, 8, 7, 0, 31, 0)) else {
            panic!("tlbi vmalle1 must decode");
        };
        assert!(vmalle1.is_tlbi_vmalle1());
        assert!(!vmalle1.is_tlbi_vae1());

        let Some(vae1) = decode_sysreg_trap(mk_sys(1, 0, 8, 7, 1, 13, 0)) else {
            panic!("tlbi vae1 must decode");
        };
        assert!(vae1.is_tlbi_vae1());
        assert!(!vae1.is_tlbi_vmalle1());
        assert!(!vae1.is_dc_cisw());

        let mut buf = [0u8; 96];
        let len = format_k43_line(
            K43BootSummary {
                twe_ok: true,
                ttlb_ok: true,
                tsw_ok: true,
                tacr_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K43_EXPECTED_LINE);
        assert!(contains_k43_line(&buf[..len]));

        let err_len = format_k43_line(
            K43BootSummary {
                twe_ok: false,
                ttlb_ok: false,
                tsw_ok: false,
                tacr_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K43 twe=err ttlb=err tsw=err tacr=err\n"
        );
    }

    #[test]
    fn k44_multiwidth_sext_xzr_isv0_and_format_line() {
        let mk_dabt = |sas: u64, sse: u64, srt: u64, sf: u64, wnr: u64, isv: u64| {
            ((ESR_EC_DABT_LOWER as u64) << 26)
                | (isv << 24)
                | (sas << 22)
                | (sse << 21)
                | (srt << 16)
                | (sf << 15)
                | (wnr << 6)
        };
        assert_eq!(decode_k44_mmio_trap(mk_dabt(0, 0, 1, 0, 1, 0)), None);
        assert!(is_k44_isv_zero_dabt(mk_dabt(0, 0, 1, 0, 1, 0)));
        assert!(!is_k44_isv_zero_dabt(mk_dabt(0, 0, 1, 0, 1, 1)));
        assert!(!is_k44_isv_zero_dabt((ESR_EC_HVC64 as u64) << 26));

        let Some(t1) = decode_k44_mmio_trap(mk_dabt(0, 1, 9, 0, 0, 1)) else {
            panic!("1-byte signed load must decode");
        };
        assert_eq!(t1.access_bytes, 1);
        assert_eq!(t1.width_bit(), 1);
        assert!(t1.sign_extend);
        assert!(!t1.is_64bit);
        assert!(!t1.is_write);
        assert_eq!(t1.srt, 9);

        let Some(t2) = decode_k44_mmio_trap(mk_dabt(1, 1, 11, 1, 0, 1)) else {
            panic!("2-byte signed load must decode");
        };
        assert_eq!(t2.access_bytes, 2);
        assert_eq!(t2.width_bit(), 2);
        assert!(t2.sign_extend);
        assert!(t2.is_64bit);

        let Some(t4) = decode_k44_mmio_trap(mk_dabt(2, 1, 12, 1, 0, 1)) else {
            panic!("4-byte signed load must decode");
        };
        assert_eq!(t4.access_bytes, 4);
        assert_eq!(t4.width_bit(), 4);

        let Some(t8) = decode_k44_mmio_trap(mk_dabt(3, 0, 31, 1, 1, 1)) else {
            panic!("8-byte XZR store must decode");
        };
        assert_eq!(t8.access_bytes, 8);
        assert_eq!(t8.width_bit(), 8);
        assert_eq!(t8.srt, 31);
        assert!(t8.is_write);

        let mut bank = K44MmioBank::EMPTY;
        assert!(bank.write(0, 1, 0x85));
        assert!(bank.write(2, 2, 0x80F1));
        assert!(bank.write(4, 4, 0x8000_CAFE));
        assert!(bank.write(8, 8, 0x4B34_344D_4D49_4F38));
        assert!(!bank.write(1, 2, 0x1234));
        assert!(!bank.write(16, 1, 0x12));
        assert_eq!(bank.read(1, 2, false, false), None);
        assert_eq!(bank.read(16, 1, false, false), None);

        assert_eq!(bank.read(0, 1, false, false), Some(0x85));
        assert_eq!(bank.read(0, 1, true, false), Some(0x0000_0000_FFFF_FF85));
        assert_eq!(bank.read(0, 1, true, true), Some(0xFFFF_FFFF_FFFF_FF85));
        assert_eq!(bank.read(2, 2, false, false), Some(0x80F1));
        assert_eq!(bank.read(2, 2, true, true), Some(0xFFFF_FFFF_FFFF_80F1));
        assert_eq!(bank.read(4, 4, false, false), Some(0x8000_CAFE));
        assert_eq!(bank.read(4, 4, true, true), Some(0xFFFF_FFFF_8000_CAFE));
        assert_eq!(bank.read(8, 8, false, true), Some(0x4B34_344D_4D49_4F38));

        bank.reset();
        assert_eq!(bank.read(8, 8, false, true), Some(0));

        let mut buf = [0u8; 96];
        let len = format_k44_line(
            K44BootSummary {
                widths: 4,
                sext_ok: true,
                xzr_ok: true,
                isv0_rej_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K44_EXPECTED_LINE);
        assert!(contains_k44_line(&buf[..len]));

        let err_len = format_k44_line(
            K44BootSummary {
                widths: 0,
                sext_ok: false,
                xzr_ok: false,
                isv0_rej_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K44 widths=0 sext=err xzr=err isv0_rej=err\n"
        );
    }

    #[test]
    fn k45_psci10_cpu_suspend_and_format_line() {
        assert_eq!(k45_decode_suspend_mode(0), Some(K45SuspendMode::Standby));
        assert_eq!(
            k45_decode_suspend_mode(PSCI_SUSPEND_STATE_TYPE_BIT),
            Some(K45SuspendMode::Powerdown)
        );
        assert_eq!(k45_decode_suspend_mode(1u64 << 31), None);
        assert_eq!(k45_decode_suspend_mode(1u64 << 40), None);

        let text_start = 0x4008_0000u64;
        let text_end = 0x400C_0000u64;
        assert!(k45_entry_addr_valid(0x4009_1000, text_start, text_end));
        assert!(!k45_entry_addr_valid(0x4009_1002, text_start, text_end));
        assert!(!k45_entry_addr_valid(
            K45_BAD_ENTRY_IPA,
            text_start,
            text_end
        ));
        assert!(!k45_entry_addr_valid(0x4009_1000, text_end, text_start));

        assert_eq!(
            k45_psci_dispatch(PSCI_0_2_FN_VERSION, 0, 0, 0, text_start, text_end),
            K45PsciAction::Return(PSCI_VERSION_1_0)
        );
        assert_eq!(
            k45_psci_dispatch(
                PSCI_1_0_FN_FEATURES,
                PSCI_0_2_FN64_CPU_SUSPEND,
                0,
                0,
                text_start,
                text_end
            ),
            K45PsciAction::Return(PSCI_RET_SUCCESS)
        );
        assert_eq!(
            k45_psci_dispatch(PSCI_1_0_FN_FEATURES, 0x1234, 0, 0, text_start, text_end),
            K45PsciAction::Return(PSCI_RET_NOT_SUPPORTED)
        );
        assert_eq!(
            k45_psci_dispatch(PSCI_0_2_FN64_CPU_SUSPEND, 0, 0, 0, text_start, text_end),
            K45PsciAction::SuspendStandby
        );
        assert_eq!(
            k45_psci_dispatch(
                PSCI_0_2_FN64_CPU_SUSPEND,
                PSCI_SUSPEND_STATE_TYPE_BIT,
                0x4009_1000,
                K45_CONTEXT_ID,
                text_start,
                text_end
            ),
            K45PsciAction::SuspendPowerdown {
                entry: 0x4009_1000,
                context_id: K45_CONTEXT_ID,
            }
        );
        assert_eq!(
            k45_psci_dispatch(
                PSCI_0_2_FN64_CPU_SUSPEND,
                PSCI_SUSPEND_STATE_TYPE_BIT,
                K45_BAD_ENTRY_IPA,
                0,
                text_start,
                text_end
            ),
            K45PsciAction::Return(PSCI_RET_INVALID_ADDRESS)
        );
        assert_eq!(
            k45_psci_dispatch(
                PSCI_0_2_FN64_CPU_SUSPEND,
                1u64 << 31,
                0x4009_1000,
                0,
                text_start,
                text_end
            ),
            K45PsciAction::Return(PSCI_RET_INVALID_PARAMETERS)
        );
        assert_eq!(
            k45_psci_dispatch(0x8400_DEAD, 0, 0, 0, text_start, text_end),
            K45PsciAction::Return(PSCI_RET_NOT_SUPPORTED)
        );

        let mut buf = [0u8; 96];
        let len = format_k45_line(
            K45BootSummary {
                psci_v1_ok: true,
                standby_irq: VTIMER_PPI_INTID,
                pwrdn_ok: true,
                bad_ep_rej: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K45_EXPECTED_LINE);
        assert!(contains_k45_line(&buf[..len]));

        let err_len = format_k45_line(
            K45BootSummary {
                psci_v1_ok: false,
                standby_irq: 0,
                pwrdn_ok: false,
                bad_ep_rej: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K45 psci=err standby=0 pwrdn=err bad_ep=err\n"
        );
    }

    #[test]
    fn k46_timeout_preserves_each_observed_event() {
        let partial = K46BootSummary::from_relay(false, 6, 0, true);
        assert_eq!(partial.smp_vgic, 1);
        assert_eq!(partial.ipi_0to1, 6);
        assert_eq!(partial.ipi_1to0, 0);
        assert!(partial.bad_tgt_rej);

        let mut line = [0u8; 96];
        for missing in [
            partial,
            K46BootSummary::from_relay(false, 6, 7, true),
            K46BootSummary::from_relay(true, 0, 7, true),
            K46BootSummary::from_relay(true, 6, 0, true),
            K46BootSummary::from_relay(true, 6, 7, false),
        ] {
            let len = format_k46_line(missing, &mut line);
            assert!(!contains_k46_line(&line[..len]));
        }
        let len = format_k46_line(K46BootSummary::from_relay(true, 6, 7, true), &mut line);
        assert!(contains_k46_line(&line[..len]));
    }

    #[test]
    fn k46_smp_vgicd_sgi_routing_and_format_line() {
        assert_eq!(GICD_IPRIORITYR1, 0x404);
        assert_eq!(
            k46_route_vgicd_sgir(k46_encode_vgicd_sgir(1, K46_VSGI_0TO1), 0, 2),
            Some(K46SgiRoute {
                target_vcpu: 1,
                vsgi_id: K46_VSGI_0TO1,
            })
        );
        assert_eq!(
            k46_route_vgicd_sgir(k46_encode_vgicd_sgir(0, K46_VSGI_1TO0), 1, 2),
            Some(K46SgiRoute {
                target_vcpu: 0,
                vsgi_id: K46_VSGI_1TO0,
            })
        );
        assert_eq!(
            k46_route_vgicd_sgir(k46_encode_vgicd_sgir(3, 8), 0, 2),
            None
        );
        assert_eq!(k46_route_vgicd_sgir(6, 0, 2), None);
        assert_eq!(k46_route_vgicd_sgir((0b11u32 << 16) | 6, 0, 2), None);
        assert_eq!(
            k46_route_vgicd_sgir((1u32 << 24) | k46_encode_vgicd_sgir(1, 6), 0, 2),
            None
        );
        assert_eq!(
            k46_route_vgicd_sgir(k46_encode_vgicd_sgir(0, 6), 0, 0),
            None
        );
        assert_eq!(
            k46_route_vgicd_sgir(k46_encode_vgicd_sgir(0, 6), 0, 9),
            None
        );
        assert_eq!(
            k46_route_vgicd_sgir(k46_encode_vgicd_sgir(0, 6), 2, 2),
            None
        );

        let mut buf = [0u8; 96];
        let len = format_k46_line(
            K46BootSummary {
                smp_vgic: 2,
                ipi_0to1: K46_VSGI_0TO1,
                ipi_1to0: K46_VSGI_1TO0,
                bad_tgt_rej: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K46_EXPECTED_LINE);
        assert!(contains_k46_line(&buf[..len]));

        let err_len = format_k46_line(
            K46BootSummary {
                smp_vgic: 1,
                ipi_0to1: 0,
                ipi_1to0: 0,
                bad_tgt_rej: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K46 smp_vgic=1 ipi_0to1=0 ipi_1to0=0 bad_tgt=err\n"
        );
    }

    #[test]
    fn k47_vgic_ctx_active_apr_vmcr_and_format_line() {
        assert_eq!(GICH_VMCR, 0x008);
        assert_eq!(K47VgicCtx::EMPTY.active_lr0_id(), None);

        let active_ctx = K47VgicCtx {
            vmcr: ((K47_VMA_PMR >> 3) << 27) | 1,
            apr: 1u32 << K47_VMA_PRIO5,
            lr: [
                (GICH_LR_STATE_ACTIVE << 28) | (K47_VMA_PRIO5 << 23) | K47_VMA_VSPI,
                0,
                0,
                0,
            ],
        };
        assert_eq!(active_ctx.active_lr0_id(), Some(56));
        assert_eq!(active_ctx.vmcr_pmr_byte(), K47_VMA_PMR);

        let no_apr = K47VgicCtx {
            apr: 0,
            ..active_ctx
        };
        assert_eq!(no_apr.active_lr0_id(), None);

        let pending_lr = K47VgicCtx {
            lr: [gich_lr_pending(K47_VMA_VSPI, K47_VMA_PRIO5), 0, 0, 0],
            ..active_ctx
        };
        assert_eq!(pending_lr.active_lr0_id(), None);

        let mut buf = [0u8; 96];
        let len = format_k47_line(
            K47BootSummary {
                act_save: K47_VMA_VSPI,
                vm2_iso: K47_VMB_VSPI,
                apr_mask: K47_VMA_LOWER_VSPI,
                vmcr_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K47_EXPECTED_LINE);
        assert!(contains_k47_line(&buf[..len]));

        let err_len = format_k47_line(
            K47BootSummary {
                act_save: 0,
                vm2_iso: 0,
                apr_mask: 0,
                vmcr_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K47 act_save=0 vm2_iso=0 apr_mask=0 vmcr=err\n"
        );
    }

    #[test]
    fn k48_virtio_vsock_cid_stream_credit_and_format_line() {
        let hdr = VirtioVsockHdr {
            src_cid: K48_GUEST_CID,
            dst_cid: K48_HOST_CID,
            src_port: 5000,
            dst_port: 7000,
            len: 16,
            sock_type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VIRTIO_VSOCK_OP_RW,
            flags: 0,
            buf_alloc: 64,
            fwd_cnt: 0,
        };
        assert_eq!(VirtioVsockHdr::decode(&hdr.encode()), hdr);

        let mut dev = K48VirtioVsockDev::new(0x4020_0000, 4096);
        assert_eq!(dev.mmio_read32(0x000), Some(K15_VIRTIO_MAGIC));
        assert_eq!(dev.mmio_read32(0x008), Some(K48_VIRTIO_DEV_VSOCK));
        assert_eq!(dev.mmio_read32(0x100), Some(K48_GUEST_CID as u32));
        assert_eq!(dev.mmio_read32(0x104), Some(0));
        assert_eq!(
            dev.mmio_write32(0x070, K15_VIRTIO_STATUS_READY),
            Some(false)
        );
        assert_eq!(dev.mmio_write32(0x030, 0), Some(false));
        assert_eq!(dev.mmio_write32(0x044, 1), Some(false));
        assert_eq!(dev.mmio_write32(0x030, 1), Some(false));
        assert_eq!(dev.mmio_write32(0x044, 1), Some(false));
        assert_eq!(dev.mmio_write32(0x050, 1), Some(true));

        let spoof = VirtioVsockHdr {
            src_cid: K48_SPOOF_CID,
            op: VIRTIO_VSOCK_OP_REQUEST,
            len: 0,
            ..hdr
        };
        let (r0, l0) = dev.process_tx_packet(spoof, &[]);
        assert_eq!(r0.op, VIRTIO_VSOCK_OP_RST);
        assert_eq!(l0, 0);
        assert_eq!(dev.spoof_rst_count(), 1);

        let req = VirtioVsockHdr {
            op: VIRTIO_VSOCK_OP_REQUEST,
            len: 0,
            ..hdr
        };
        let (r1, l1) = dev.process_tx_packet(req, &[]);
        assert_eq!(r1.op, VIRTIO_VSOCK_OP_RESPONSE);
        assert_eq!(r1.buf_alloc, K48_HOST_BUF_ALLOC);
        assert_eq!(l1, 0);

        let (r2, l2) = dev.process_tx_packet(hdr, K48_STREAM_PAYLOAD);
        assert_eq!(r2.op, VIRTIO_VSOCK_OP_RW);
        assert_eq!(r2.len, 16);
        assert_eq!(r2.fwd_cnt, 16);
        assert_eq!(l2, 16);
        assert_eq!(dev.stream_bytes(), 16);

        let overflow = VirtioVsockHdr {
            len: K48_OVERFLOW_LEN,
            ..hdr
        };
        let (r3, l3) = dev.process_tx_packet(overflow, &[0xAAu8; K48_OVERFLOW_LEN as usize]);
        assert_eq!(r3.op, VIRTIO_VSOCK_OP_RST);
        assert_eq!(l3, 0);
        assert_eq!(dev.credit_rej_count(), 1);

        let mut buf = [0u8; 96];
        let len = format_k48_line(
            K48BootSummary {
                dev_id: K48_VIRTIO_DEV_VSOCK,
                cid_spoof_rst: true,
                stream_bytes: 16,
                credit_rej_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K48_EXPECTED_LINE);
        assert!(contains_k48_line(&buf[..len]));

        let err_len = format_k48_line(
            K48BootSummary {
                dev_id: 0,
                cid_spoof_rst: false,
                stream_bytes: 0,
                credit_rej_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K48 vsock=0 cid_spoof=err stream=0 credit_rej=err\n"
        );
    }

    #[test]
    fn k49_virtio_balloon_stage2_reclaim_rogue_pfn_and_format_line() {
        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let valid = K49Stage2Spec {
            l2_pa: 0x400E_0000,
            l3_pa: 0x400E_1000,
            target_pa: 0x400E_2000,
            stack_pa: 0x400E_3000,
            dma_pa: 0x400E_4000,
        };
        assert!(build_stage2_k49_balloon(valid, &mut l1, &mut l2, &mut l3));
        assert_ne!(l1.0[0], 0);
        assert_ne!(l1.0[1], 0);
        assert_ne!(l2.0[0], 0);
        assert_ne!(l2.0[1], 0);
        assert_ne!(l3.0[0], 0);
        assert_ne!(l3.0[1], 0);
        assert_ne!(l3.0[2], 0);
        assert!(!build_stage2_k49_balloon(
            K49Stage2Spec {
                dma_pa: valid.target_pa,
                ..valid
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k49_balloon(
            K49Stage2Spec {
                target_pa: 0x4020_0000,
                ..valid
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));

        let mut dev = K49VirtioBalloonDev::new(K49_DMA_IPA, PAGE_SIZE as u64, K49_TARGET_PFN);
        assert_eq!(dev.mmio_read32(0x000), Some(K15_VIRTIO_MAGIC));
        assert_eq!(dev.mmio_read32(0x004), Some(K15_VIRTIO_VERSION));
        assert_eq!(dev.mmio_read32(0x008), Some(K49_VIRTIO_DEV_BALLOON));
        assert_eq!(dev.mmio_read32(0x100), Some(1));
        assert_eq!(dev.mmio_read32(0x104), Some(0));
        assert_eq!(dev.mmio_write32(0x070, K15_VIRTIO_STATUS_READY), Some(None));
        assert_eq!(dev.mmio_write32(0x030, 0), Some(None));
        assert_eq!(dev.mmio_write32(0x038, 4), Some(None));
        assert_eq!(dev.mmio_write32(0x044, 1), Some(None));
        assert_eq!(dev.mmio_write32(0x030, 1), Some(None));
        assert_eq!(dev.mmio_write32(0x038, 4), Some(None));
        assert_eq!(dev.mmio_write32(0x044, 1), Some(None));
        assert_eq!(dev.mmio_write32(0x050, 0), Some(Some(0)));
        assert_eq!(dev.mmio_write32(0x050, 1), Some(Some(1)));
        assert_eq!(dev.mmio_write32(0x104, 99), Some(None));
        assert_eq!(dev.mmio_read32(0x104), Some(0));

        assert_eq!(
            dev.dma_ipa_to_pa(K49_DMA_IPA + 0x200, 4, 0x4020_2000),
            Some(0x4020_2200)
        );
        assert_eq!(dev.dma_ipa_to_pa(0x4008_0000, 4, 0x4020_2000), None);
        assert_eq!(
            dev.process_pfn(1, K49_TARGET_PFN),
            K49BalloonAction::RejectRogue
        );
        assert_eq!(
            dev.process_pfn(0, K49_TARGET_PFN),
            K49BalloonAction::InflateReclaim
        );
        assert!(dev.is_inflated());
        assert_eq!(dev.mmio_read32(0x104), Some(1));
        assert_eq!(
            dev.process_pfn(0, K49_TARGET_PFN),
            K49BalloonAction::RejectRogue
        );
        assert_eq!(
            dev.process_pfn(0, K49_ROGUE_PFN),
            K49BalloonAction::RejectRogue
        );
        assert_eq!(
            dev.process_pfn(1, K49_TARGET_PFN),
            K49BalloonAction::DeflateRemap
        );
        assert!(!dev.is_inflated());
        assert_eq!(dev.mmio_read32(0x104), Some(0));
        assert_eq!(dev.inflate_count(), 1);
        assert_eq!(dev.rogue_pfn_count(), 3);
        assert_eq!(dev.deflate_count(), 1);

        let mut buf = [0u8; 96];
        let len = format_k49_line(
            K49BootSummary {
                dev_id: K49_VIRTIO_DEV_BALLOON,
                inflate_flt_ok: true,
                rogue_pfn_rej: true,
                deflate_zero_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K49_EXPECTED_LINE);
        assert!(contains_k49_line(&buf[..len]));

        let err_len = format_k49_line(
            K49BootSummary {
                dev_id: 0,
                inflate_flt_ok: false,
                rogue_pfn_rej: false,
                deflate_zero_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K49 balloon=0 inflate_flt=err rogue_pfn=err deflate_zero=err\n"
        );
    }

    #[test]
    fn k50_virtio_fs_fuse_traversal_ro_replay_and_format_line() {
        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let valid = K50Stage2Spec {
            l2_pa: 0x400E_0000,
            l3_pa: 0x400E_1000,
            stack_pa: 0x400E_2000,
            dma_pa: 0x400E_3000,
        };
        assert!(build_stage2_k50_fs(valid, &mut l1, &mut l2, &mut l3));
        assert!(!build_stage2_k50_fs(
            K50Stage2Spec {
                dma_pa: valid.stack_pa,
                ..valid
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k50_fs(
            K50Stage2Spec {
                stack_pa: 0x4020_0000,
                ..valid
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));

        let in_hdr = FuseInHdr {
            len: 48,
            opcode: FUSE_OP_INIT,
            unique: 1,
            nodeid: 0,
            uid: 0,
            gid: 0,
            pid: 1,
            padding: 0,
        };
        assert_eq!(FuseInHdr::decode(&in_hdr.encode()), in_hdr);
        let out_hdr = FuseOutHdr {
            len: 24,
            error: 0,
            unique: 1,
        };
        assert_eq!(FuseOutHdr::decode(&out_hdr.encode()), out_hdr);

        assert!(k50_lookup_name_safe(K50_RO_FILE_NAME));
        assert!(!k50_lookup_name_safe(b""));
        assert!(!k50_lookup_name_safe(K50_TRAV_FILE_NAME));
        assert!(!k50_lookup_name_safe(b"a/b"));
        assert!(!k50_lookup_name_safe(b"a\\b"));
        assert!(!k50_lookup_name_safe(b"bad\x00name"));
        assert!(!k50_lookup_name_safe(b"bad\x1Bname"));
        assert!(!k50_lookup_name_safe(b"bad\xE2\x80\xAEname"));
        assert!(!k50_lookup_name_safe(b"bad\xE2\x81\xA6name"));

        let mut dev = K50VirtioFsDev::new(K50_DMA_IPA, PAGE_SIZE as u64);
        assert_eq!(dev.mmio_read32(0x008), Some(K50_VIRTIO_DEV_FS));
        assert_eq!(dev.mmio_read32(0x100), Some(u32::from_le_bytes(*b"mand")));
        assert_eq!(dev.mmio_read32(0x104), Some(u32::from_le_bytes(*b"rh-w")));
        assert_eq!(
            dev.mmio_read32(0x108),
            Some(u32::from_le_bytes(*b"s\0\0\0"))
        );
        assert_eq!(dev.mmio_read32(0x124), Some(1));
        assert_eq!(
            dev.mmio_write32(0x070, K15_VIRTIO_STATUS_READY),
            Some(false)
        );
        assert_eq!(dev.mmio_write32(0x030, 1), Some(false));
        assert_eq!(dev.mmio_write32(0x038, 8), Some(false));
        assert_eq!(dev.mmio_write32(0x044, 1), Some(false));
        assert_eq!(dev.mmio_write32(0x050, 1), Some(true));

        let mut out = [0u8; 32];
        let (r0, l0) = dev.process_fuse_request(in_hdr, &[7, 0, 0, 0, 31, 0, 0, 0], &mut out);
        assert_eq!(r0.error, 0);
        assert_eq!(l0, 8);
        assert_eq!(&out[..4], &7u32.to_le_bytes());

        let trav_hdr = FuseInHdr {
            len: (K50_FUSE_IN_HDR_LEN + K50_TRAV_FILE_NAME.len()) as u32,
            opcode: FUSE_OP_LOOKUP,
            unique: 2,
            nodeid: K50_ROOT_NODEID,
            ..in_hdr
        };
        let (r1, l1) = dev.process_fuse_request(trav_hdr, K50_TRAV_FILE_NAME, &mut out);
        assert_eq!(r1.error, FUSE_ERR_EACCES);
        assert_eq!(l1, 0);
        assert_eq!(dev.trav_rej_count(), 1);

        let look_hdr = FuseInHdr {
            len: (K50_FUSE_IN_HDR_LEN + K50_RO_FILE_NAME.len()) as u32,
            opcode: FUSE_OP_LOOKUP,
            unique: 3,
            nodeid: K50_ROOT_NODEID,
            ..in_hdr
        };
        let (r2, l2) = dev.process_fuse_request(look_hdr, K50_RO_FILE_NAME, &mut out);
        assert_eq!(r2.error, 0);
        assert_eq!(l2, 8);
        assert_eq!(&out[..8], &K50_RO_NODEID.to_le_bytes());

        let mut rd_in = [0u8; 20];
        rd_in[16..20].copy_from_slice(&16u32.to_le_bytes());
        let rd_hdr = FuseInHdr {
            len: (K50_FUSE_IN_HDR_LEN + 20) as u32,
            opcode: FUSE_OP_READ,
            unique: 4,
            nodeid: K50_RO_NODEID,
            ..in_hdr
        };
        let (r3, l3) = dev.process_fuse_request(rd_hdr, &rd_in, &mut out);
        assert_eq!(r3.error, 0);
        assert_eq!(l3, 16);
        assert_eq!(&out[..16], K50_RO_FILE_DATA);
        assert_eq!(dev.read_bytes(), 16);

        let wr_hdr = FuseInHdr {
            len: (K50_FUSE_IN_HDR_LEN + 7) as u32,
            opcode: FUSE_OP_WRITE,
            unique: 5,
            nodeid: K50_RO_NODEID,
            ..in_hdr
        };
        let (r4, l4) = dev.process_fuse_request(wr_hdr, b"TAMPER!", &mut out);
        assert_eq!(r4.error, FUSE_ERR_EROFS);
        assert_eq!(l4, 0);
        assert_eq!(dev.ro_deny_count(), 1);

        let (r5, l5) = dev.process_fuse_request(rd_hdr, &rd_in, &mut out);
        assert_eq!(r5.error, FUSE_ERR_EINVAL);
        assert_eq!(l5, 0);
        assert_eq!(dev.replay_rej_count(), 1);

        let mut buf = [0u8; 96];
        let len = format_k50_line(
            K50BootSummary {
                dev_id: K50_VIRTIO_DEV_FS,
                trav_rej_ok: true,
                read_bytes: 16,
                ro_deny_ok: true,
                replay_rej_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K50_EXPECTED_LINE);
        assert!(contains_k50_line(&buf[..len]));

        let err_len = format_k50_line(
            K50BootSummary {
                dev_id: 0,
                trav_rej_ok: false,
                read_bytes: 0,
                ro_deny_ok: false,
                replay_rej_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K50 fs=0 trav_rej=err read=0 ro_deny=err replay_rej=err\n"
        );
    }

    #[test]
    fn k51_virtio_console_multiport_sanitize_port_flood_and_format_line() {
        let ctrl = VirtioConsoleCtrl {
            id: 0,
            event: VIRTIO_CON_DEVICE_READY,
            value: 1,
        };
        assert_eq!(VirtioConsoleCtrl::decode(&ctrl.encode()), ctrl);

        let mut clean = [0u8; 64];
        let (n_osc, d_osc) =
            k51_sanitize_console_bytes(b"A\x1B]0;title\x07B\x1B]2;x\x1B\\C", &mut clean);
        assert_eq!(&clean[..n_osc], b"ABC");
        assert_eq!(d_osc, 2);

        let mut dev = K51VirtioConsoleDev::new(K50_DMA_IPA, PAGE_SIZE as u64);
        assert_eq!(dev.mmio_read32(0x008), Some(K51_VIRTIO_DEV_CONSOLE));
        assert_eq!(dev.mmio_read32(0x100), Some(0x0018_0050));
        assert_eq!(dev.mmio_read32(0x104), Some(K51_MAX_PORTS));
        assert_eq!(dev.mmio_write32(0x070, K15_VIRTIO_STATUS_READY), Some(None));
        for q in 0u32..4 {
            assert_eq!(dev.mmio_write32(0x030, q), Some(None));
            assert_eq!(dev.mmio_write32(0x038, 4), Some(None));
            assert_eq!(dev.mmio_write32(0x044, 1), Some(None));
        }
        assert_eq!(dev.mmio_write32(0x050, 3), Some(Some(3)));
        assert_eq!(dev.mmio_write32(0x050, 1), Some(Some(1)));

        let r0 = dev.process_ctrl(ctrl);
        assert_eq!(
            r0,
            VirtioConsoleCtrl {
                id: 0,
                event: VIRTIO_CON_PORT_ADD,
                value: 1
            }
        );
        let r1 = dev.process_ctrl(VirtioConsoleCtrl {
            id: 0,
            event: VIRTIO_CON_PORT_OPEN,
            value: 1,
        });
        assert_eq!(r1.event, VIRTIO_CON_PORT_OPEN);
        let r2 = dev.process_ctrl(VirtioConsoleCtrl {
            id: 9,
            event: VIRTIO_CON_PORT_OPEN,
            value: 1,
        });
        assert_eq!(r2.event, VIRTIO_CON_PORT_REMOVE);
        assert_eq!(dev.bad_port_rej_count(), 1);

        let w = dev.process_port0_tx(K51_DIRTY_PAYLOAD, &mut clean);
        assert_eq!(&clean[..w], K51_CLEAN_PAYLOAD);
        assert_eq!(dev.san_drop_count(), 3);

        let f = dev.process_port0_tx(&[b'X'; K51_FLOOD_LEN], &mut clean);
        assert_eq!(f, 0);
        assert_eq!(dev.flood_cap_count(), 1);

        let mut buf = [0u8; 96];
        let len = format_k51_line(
            K51BootSummary {
                dev_id: K51_VIRTIO_DEV_CONSOLE,
                ctrl_ok: true,
                san_drop: 3,
                port_rej_ok: true,
                flood_cap_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K51_EXPECTED_LINE);
        assert!(contains_k51_line(&buf[..len]));

        let err_len = format_k51_line(
            K51BootSummary {
                dev_id: 0,
                ctrl_ok: false,
                san_drop: 0,
                port_rej_ok: false,
                flood_cap_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K51 con=0 ctrl=err san_drop=0 port_rej=err flood_cap=err\n"
        );
    }

    #[test]
    fn k52_snapshot_seal_tamper_stage2_and_format_line() {
        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let valid = K52Stage2Spec {
            l2_pa: 0x400E_0000,
            l3_pa: 0x400E_1000,
            data_pa: 0x400E_2000,
            stack_pa: 0x400E_3000,
            vmgen_pa: 0x400E_4000,
        };
        assert!(build_stage2_k52_snap(valid, &mut l1, &mut l2, &mut l3));
        assert_eq!(l3.0[0], s2_l3_page(valid.data_pa, true, false));
        assert_eq!(l3.0[1], s2_l3_page(valid.stack_pa, true, false));
        assert_eq!(l3.0[2], s2_l3_page(valid.vmgen_pa, false, false));
        assert!(!build_stage2_k52_snap(
            K52Stage2Spec {
                vmgen_pa: valid.data_pa,
                ..valid
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k52_snap(
            K52Stage2Spec {
                data_pa: 0x4020_0000,
                ..valid
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));

        let ctx = K32VCpuCtx::init_el1(0x4008_1000, 0x4020_2000, 0x1_0000_0000_0000, 1, 2);
        let data = [0x11u8; 64];
        let stack = [0x22u8; 64];
        let seal = k52_seal_snapshot(&ctx, &data, &stack);
        assert!(k52_verify_snapshot(&ctx, &data, &stack, &seal));

        let mut rebound = ctx;
        rebound.vttbr_el2 = 0x2_0000_0000_0000;
        assert!(k52_verify_snapshot(&rebound, &data, &stack, &seal));

        let mut bad_gpr = ctx;
        bad_gpr.gprs[22] ^= 1;
        assert!(!k52_verify_snapshot(&bad_gpr, &data, &stack, &seal));

        let mut bad_elr = ctx;
        bad_elr.elr_el2 ^= 4;
        assert!(!k52_verify_snapshot(&bad_elr, &data, &stack, &seal));

        let mut bad_data = data;
        bad_data[0] ^= 0x80;
        assert!(!k52_verify_snapshot(&ctx, &bad_data, &stack, &seal));

        let mut bad_stack = stack;
        bad_stack[63] ^= 1;
        assert!(!k52_verify_snapshot(&ctx, &data, &bad_stack, &seal));

        let mut buf = [0u8; 96];
        let len = format_k52_line(
            K52BootSummary {
                snap_sha_ok: true,
                tamper_rej_ok: true,
                restore_vmid: 2,
                vmgen_irq: K52_VMGEN_VSPI,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K52_EXPECTED_LINE);
        assert!(contains_k52_line(&buf[..len]));

        let err_len = format_k52_line(
            K52BootSummary {
                snap_sha_ok: false,
                tamper_rej_ok: false,
                restore_vmid: 0,
                vmgen_irq: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K52 snap_sha=err tamper_rej=err restore_vm=0 vmgen_irq=0\n"
        );
    }

    #[test]
    fn k53_virtio_net_airlock_spoof_vlan_ssrf_echo_and_format_line() {
        assert!(k53_is_forbidden_dst_ip([0, 0, 0, 0]));
        assert!(k53_is_forbidden_dst_ip([10, 0, 0, 1]));
        assert!(k53_is_forbidden_dst_ip([100, 64, 0, 1]));
        assert!(k53_is_forbidden_dst_ip([127, 0, 0, 1]));
        assert!(k53_is_forbidden_dst_ip(K53_IMDS_IP));
        assert!(k53_is_forbidden_dst_ip([172, 16, 0, 1]));
        assert!(k53_is_forbidden_dst_ip([192, 168, 1, 1]));
        assert!(k53_is_forbidden_dst_ip([224, 0, 0, 1]));
        assert!(!k53_is_forbidden_dst_ip(K53_ALLOW_DST_IP));

        let mut dev = K53VirtioNetDev::new(K50_DMA_IPA, PAGE_SIZE as u64);
        assert_eq!(dev.mmio_read32(0x000), Some(K15_VIRTIO_MAGIC));
        assert_eq!(dev.mmio_read32(0x004), Some(K15_VIRTIO_VERSION));
        assert_eq!(dev.mmio_read32(0x008), Some(K53_VIRTIO_DEV_NET));
        assert_eq!(
            dev.mmio_read32(0x100),
            Some(u32::from_le_bytes([
                K53_GUEST_MAC[0],
                K53_GUEST_MAC[1],
                K53_GUEST_MAC[2],
                K53_GUEST_MAC[3],
            ]))
        );
        assert_eq!(
            dev.mmio_read32(0x104),
            Some(u32::from_le_bytes([
                K53_GUEST_MAC[4],
                K53_GUEST_MAC[5],
                1,
                0,
            ]))
        );
        assert_eq!(
            dev.mmio_read32(0x108),
            Some(u32::from_le_bytes([
                1,
                0,
                K53_NET_MTU as u8,
                (K53_NET_MTU >> 8) as u8,
            ]))
        );
        assert_eq!(
            dev.mmio_write32(0x070, K15_VIRTIO_STATUS_READY),
            Some(false)
        );
        for q in 0u32..2 {
            assert_eq!(dev.mmio_write32(0x030, q), Some(false));
            assert_eq!(
                dev.mmio_write32(0x038, u32::from(K53_VIRTQ_SIZE)),
                Some(false)
            );
            assert_eq!(dev.mmio_write32(0x044, 1), Some(false));
        }
        assert_eq!(dev.mmio_write32(0x050, 1), Some(true));

        let base_spec = K53FrameSpec {
            src_mac: K53_GUEST_MAC,
            dst_mac: K53_GW_MAC,
            ethertype: K53_ETHERTYPE_IPV4,
            src_ip: K53_GUEST_IP,
            dst_ip: K53_ALLOW_DST_IP,
            src_port: K53_SRC_PORT,
            dst_port: K53_ALLOW_DST_PORT,
        };
        let mut tx = [0u8; 128];
        let mut rx = [0u8; 128];

        let n = k53_build_net_frame(
            K53FrameSpec {
                src_mac: K53_SPOOF_MAC,
                ..base_spec
            },
            K53_ECHO_PAYLOAD,
            &mut tx,
        )
        .unwrap_or(0);
        assert_eq!(
            dev.process_tx_frame(&tx[..n], &mut rx),
            K53NetVerdict::DropSpoof
        );

        let n = k53_build_net_frame(
            K53FrameSpec {
                src_ip: K53_SPOOF_IP,
                ..base_spec
            },
            K53_ECHO_PAYLOAD,
            &mut tx,
        )
        .unwrap_or(0);
        assert_eq!(
            dev.process_tx_frame(&tx[..n], &mut rx),
            K53NetVerdict::DropSpoof
        );

        for et in [K53_ETHERTYPE_VLAN, K53_ETHERTYPE_QINQ] {
            let n = k53_build_net_frame(
                K53FrameSpec {
                    ethertype: et,
                    ..base_spec
                },
                K53_ECHO_PAYLOAD,
                &mut tx,
            )
            .unwrap_or(0);
            assert_eq!(
                dev.process_tx_frame(&tx[..n], &mut rx),
                K53NetVerdict::DropVlan
            );
        }

        let n = k53_build_net_frame(
            K53FrameSpec {
                dst_ip: K53_IMDS_IP,
                ..base_spec
            },
            K53_ECHO_PAYLOAD,
            &mut tx,
        )
        .unwrap_or(0);
        assert_eq!(
            dev.process_tx_frame(&tx[..n], &mut rx),
            K53NetVerdict::DropSsrf
        );

        let n = k53_build_net_frame(
            K53FrameSpec {
                dst_port: 8080,
                ..base_spec
            },
            K53_ECHO_PAYLOAD,
            &mut tx,
        )
        .unwrap_or(0);
        assert_eq!(
            dev.process_tx_frame(&tx[..n], &mut rx),
            K53NetVerdict::DropSsrf
        );

        let n = k53_build_net_frame(base_spec, K53_ECHO_PAYLOAD, &mut tx).unwrap_or(0);
        tx[0] = 1;
        assert_eq!(
            dev.process_tx_frame(&tx[..n], &mut rx),
            K53NetVerdict::DropMalformed
        );
        tx[0] = 0;

        assert_eq!(
            dev.process_tx_frame(&tx[..n], &mut rx),
            K53NetVerdict::AdmitEcho(70)
        );
        assert_eq!(&rx[10..12], &1u16.to_le_bytes());
        assert_eq!(&rx[12..18], &K53_GUEST_MAC);
        assert_eq!(&rx[18..24], &K53_GW_MAC);
        assert_eq!(&rx[38..42], &K53_ALLOW_DST_IP);
        assert_eq!(&rx[42..46], &K53_GUEST_IP);
        assert_eq!(&rx[46..48], &K53_ALLOW_DST_PORT.to_be_bytes());
        assert_eq!(&rx[48..50], &K53_SRC_PORT.to_be_bytes());
        assert_eq!(&rx[54..70], K53_ECHO_PAYLOAD);

        assert_eq!(dev.spoof_drop_count(), 2);
        assert_eq!(dev.vlan_drop_count(), 2);
        assert_eq!(dev.ssrf_drop_count(), 2);
        assert_eq!(dev.echo_bytes(), 16);

        let mut buf = [0u8; 96];
        let len = format_k53_line(
            K53BootSummary {
                dev_id: K53_VIRTIO_DEV_NET,
                spoof_drop: 2,
                vlan_drop: 1,
                ssrf_drop: 1,
                echo_bytes: 16,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K53_EXPECTED_LINE);
        assert!(contains_k53_line(&buf[..len]));

        let err_len = format_k53_line(
            K53BootSummary {
                dev_id: 0,
                spoof_drop: 0,
                vlan_drop: 0,
                ssrf_drop: 0,
                echo_bytes: 0,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K53 net=0 spoof_drop=0 vlan_drop=0 ssrf_drop=0 echo=0\n"
        );
    }

    #[test]
    fn k54_demand_pager_sha_cow_tamper_stage2_and_format_line() {
        let mut l1 = PageTable::EMPTY;
        let mut l2 = PageTable::EMPTY;
        let mut l3 = PageTable::EMPTY;
        let valid = K54Stage2Spec {
            l2_pa: 0x400E_0000,
            l3_pa: 0x400E_1000,
            stack_pa: 0x400E_2000,
        };
        assert!(build_stage2_k54_pager(valid, &mut l1, &mut l2, &mut l3));
        assert_eq!(l3.0[0], 0);
        assert_eq!(l3.0[1], 0);
        assert_eq!(l3.0[2], 0);
        assert_eq!(l3.0[3], s2_l3_page(valid.stack_pa, true, false));
        assert!(!build_stage2_k54_pager(
            K54Stage2Spec {
                l3_pa: valid.l2_pa,
                ..valid
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));
        assert!(!build_stage2_k54_pager(
            K54Stage2Spec {
                stack_pa: 0x4020_0000,
                ..valid
            },
            &mut l1,
            &mut l2,
            &mut l3,
        ));

        assert_eq!(k54_ipa_to_slot(K54_PAGE0_IPA), Some(0));
        assert_eq!(k54_ipa_to_slot(K54_PAGE1_IPA), Some(1));
        assert_eq!(k54_ipa_to_slot(K54_PAGE2_IPA), Some(2));
        assert_eq!(k54_ipa_to_slot(K54_STACK_IPA), None);
        assert_eq!(k54_ipa_to_slot(K54_PAGE0_IPA + 8), None);

        let p0 = [0x11u8; PAGE_SIZE];
        let p1 = [0x22u8; PAGE_SIZE];
        let mut p2 = [0x33u8; PAGE_SIZE];
        let expected = [k54_hash_page(&p0), k54_hash_page(&p1), k54_hash_page(&p2)];
        p2[0] ^= 0x80;
        let bad2 = k54_hash_page(&p2);

        let mut pager = K54DemandPager::new(expected);
        assert_eq!(
            pager.handle_read_missing(0, &expected[0]),
            K54FaultAction::MapReadOnly(0)
        );
        assert_eq!(
            pager.handle_read_missing(0, &expected[0]),
            K54FaultAction::EvictDenied
        );
        assert_eq!(
            pager.handle_write_protect(0),
            K54FaultAction::CopyOnWrite(0)
        );
        assert_eq!(
            pager.handle_read_missing(1, &expected[1]),
            K54FaultAction::MapReadOnly(1)
        );
        assert_eq!(pager.handle_write_protect(1), K54FaultAction::EvictDenied);
        assert!(pager.is_sealed());

        let mut pager2 = K54DemandPager::new(expected);
        assert_eq!(
            pager2.handle_read_missing(0, &expected[0]),
            K54FaultAction::MapReadOnly(0)
        );
        assert_eq!(
            pager2.handle_write_protect(0),
            K54FaultAction::CopyOnWrite(0)
        );
        assert_eq!(
            pager2.handle_read_missing(2, &bad2),
            K54FaultAction::EvictTamper
        );
        assert!(pager2.is_sealed());
        assert_eq!(pager2.read_faults(), 1);
        assert_eq!(pager2.cow_faults(), 1);
        assert_eq!(pager2.tamper_evicts(), 1);
        assert_eq!(pager2.ro_mapped_mask(), 0b001);
        assert_eq!(pager2.cow_dirty_mask(), 0b001);
        assert_eq!(
            pager2.handle_read_missing(1, &expected[1]),
            K54FaultAction::EvictDenied
        );

        let mut buf = [0u8; 96];
        let len = format_k54_line(
            K54BootSummary {
                page_in: 1,
                cow: 1,
                cold_unmap_ok: true,
                tamper_evict_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K54_EXPECTED_LINE);
        assert!(contains_k54_line(&buf[..len]));

        let err_len = format_k54_line(
            K54BootSummary {
                page_in: 0,
                cow: 0,
                cold_unmap_ok: false,
                tamper_evict_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K54 page_in=0 cow=0 cold_unmap=err tamper_evict=err\n"
        );
    }
}
