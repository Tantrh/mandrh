# Mandrh Substrate-K K0 Verification Receipt

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-29`

This receipt records the `K0`–`K54` boot results. Primary gate `MN-3` stays `planned`.

## Gate Results

| Step | Scope | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `K0` | `#![no_std]` `mn-k` ELF prints a UART banner on QEMU `virt` | **Booted** | `cargo xtask k0` |
| `K1` | EL1 `VBAR_EL1` vector table, `SVC #1` trap, and `#![no_std]` `mn-abi` self-test on QEMU `virt` | **Booted** | `cargo xtask k0` |
| `K2` | Stage-1 `4 KiB` `W^X` `MMU` (`WXN`) and `GICv2` timer PPI `30` IRQ on QEMU `virt` | **Booted** | `cargo xtask k0` |
| `K3` | Physical `4 KiB` frame pool, `.rodata` write-fault trap, and Ring-0 `CapTable`/`QuotaLedger` self-test on QEMU `virt` | **Booted** | `cargo xtask k0` |
| `K4` | Unprivileged `EL0` sandbox, `EL0` `SVC #0x10`/`#0x11`, isolation fault trap, and Ring-0 `CapRing`/`CapAuditRing` checks on QEMU `virt` | **Booted** | `cargo xtask k0` |
| `K5` | Two `ASID`-tagged `EL0` domains, `GICv2` timer preemption, cross-domain isolation trap, and live `SVC #0x20` audit on QEMU `virt` | **Booted** | `cargo xtask k0` |
| `K6` | Cross-domain `CapRing` IPC, attenuated capability denial audit, `EL0` `UXN` stack-execution trap, and cascade revocation on QEMU `virt` | **Booted** | `cargo xtask k0` |
| `K7` | `EL2` Stage-2 identity map, `HVC` trap, and unmapped IPA fault on QEMU `virt,virtualization=on` | **Booted** | `cargo xtask k0` |
| `K8` | Two-VMID Stage-2 isolation with a private IPA fault on QEMU `virt,virtualization=on` | **Booted** | `cargo xtask k0` |
| `K9` | Two-core `SMP` via `PSCI CPU_ON`/`CPU_OFF`, `GICv2 SGI #1` IPI, and cross-core `TtasLock` on QEMU `virt -smp 2` | **Booted** | `cargo xtask k0` |
| `K10` | Trapped Stage-2 virtual MMIO write/read emulation and `HCR_EL2.VI` virtual IRQ injection on QEMU `virt,virtualization=on` | **Booted** | `cargo xtask k0` |
| `K11` | Stage-2 `XN` trap, `HCR_EL2.TWI` `WFI` trap, `CNTVOFF_EL2` virtual counter, and `EL2` `HVC #0x0B` capability audit on QEMU `virt,virtualization=on` | **Booted** | `cargo xtask k0` |
| `K12` | `EL2` Stage-1 `4 KiB` `W^X` `MMU`, `CNTHP` PPI `26` preemption, and cross-VM `VMID 1 -> VMID 2` `CapRing` IPC with cascade revocation on QEMU `virt,virtualization=on` | **Booted** | `cargo xtask k0` |
| `K13` | Dual-core `SMP EL2` via `PSCI SMC #0`, parallel `VMID 1`/`VMID 2` rendezvous, Stage-2 isolation, and `TtasLock` on QEMU `virt,virtualization=on -smp 2` | **Booted** | `cargo xtask k0` |
| `K14` | Nested Guest `EL1` Stage-1 + Hypervisor Stage-2 `MMU`, `HPFAR_EL2` IPA trap, and hardware `GICv2` `GICH`/`GICV` vSPI `48` on QEMU `virt,virtualization=on -smp 2` | **Booted** | `cargo xtask k0` |
| `K15` | Three-level `EL2 -> EL1 -> EL0` `SVC #0x15` and trapped `VirtIO-MMIO v2` `virtio-rng` with `GICH` vSPI `49` on QEMU `virt,virtualization=on -smp 2` | **Booted** | `cargo xtask k0` |
| `K16` | `VirtIO 1.2` split-virtqueue DMA `virtio-rng` transfer (`32` bytes) and rogue-GPA DMA guard rejection on QEMU `virt,virtualization=on -smp 2` | **Booted** | `cargo xtask k0` |
| `K17` | Chained `VirtIO 1.2` `virtio-blk` split-virtqueue DMA write/read round-trip, out-of-bounds `IOERR` check, and `vSPI 50` on QEMU `virt,virtualization=on -smp 2` | **Booted** | `cargo xtask k0` |
| `K18` | `FDT` v17 guest `DTB` handoff, `PSCI 0.2` (`HVC #0`) virtualization, and trapped `PL011` `vUART` ANSI sanitization on QEMU `virt,virtualization=on -smp 2` | **Booted** | `cargo xtask k0` |
| `K19` | `VPIDR_EL2`/`VMPIDR_EL2` virtual identity, `HCR_EL2.TID3` ID sanitization, and trapped `vGICD` `SGI #5` injection on QEMU `virt,virtualization=on -smp 2` | **Booted** | `cargo xtask k0` |
| `K20` | Hardware `CNTV` `PPI 27` virtual timer forwarding, Stage-2 `S2AP = RO` write-fault trap, and `PSCI_SYSTEM_RESET` on QEMU `virt,virtualization=on -smp 2` | **Booted** | `cargo xtask k0` |
| `K21` | Live ARM `SMMUv3` `IOMMU` bring-up at `0x0905_0000`, `SMMU_GBPA.ABORT`, `64`-entry abort `STE`, and `3`-command `CMDQ` execution on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K22` | `PCIe ECAM` Bus-0 scan discovering `virtio-rng-pci` (`StreamID 8`, `BME=0`), `SMMUv3` Stage-2 `STE` binding (`VMID 1`), and `4`-command `CMDQ` sync on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K23` | Real `virtio-rng-pci` DMA (`32` bytes) through `SMMUv3` Stage-2 and hardware `F_TRANSLATION` (`16`) `EVENTQ` fault on unmapped IPA `0x4100_0000` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K24` | Unprivileged `EL1` driver VM drives `virtio-rng-pci` directly behind `SMMUv3` Stage-2 with `INTx` `SPI 36` forwarding via `GICH`/`GICV` and `F_TRANSLATION` isolation on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K25` | Driver VM crash quarantine on `0x8700_0000`, live `SMMUv3` `VMID 1 -> Abort -> VMID 2` rebind, hot restart `virtio-rng-pci` DMA (`32` bytes, `SPI 36`), and `CapRing` entropy relay on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K26` | Strict `4 KiB` L3 `SMMUv3` Stage-2 map (`ring`/`buf` RW, `ro` RO, zero MMIO), `32`-byte DMA, hardware `F_PERMISSION` (`19`) RO write fault, `F_TRANSLATION` (`16`) kernel `.text` guard, and `EVENTQ` drain with zero `GERROR` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K27` | Wired `SMMUv3` `EVENTQ` `SPI 106` preemption of an uncooperative rogue `EL1` driver VM (`DAIF.I = 1`) after a hostile kernel `.text` DMA attempt, ISR `EVENTQ` drain, and live `StreamID 8` quarantine to `Abort` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K28` | Hardware `PCIe MSI-X` via `SMMUv3` Stage-2 remapped `GICv2M` doorbell (`SPI 80`) into an `EL1` driver VM (`INTx` disabled, `32`-byte DMA) and wired `SMMUv3` `CMD_SYNC` completion `SPI 108` at `EL2` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K29` | Concurrent dual-core `SMP EL2` hardware driver VM (`pCPU 0`, `VMID 1`, `virtio-rng-pci` `MSI-X` `SPI 80` behind `SMMUv3` `VMID 3`) and isolated app VM (`pCPU 1`, `VMID 2`) with `TtasLock`-protected `CapRing` relay, `GICv2` `SGI #2` wakeup via `GICH_LR0`, and `BAR4` Stage-2 isolation fault on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K30` | `SMMUv3` Stage-1 Context Descriptor (`ASID 7`, non-identity `4 KiB` IOVA DMA `32`-byte transfer, Stage-1 `F_TRANSLATION` `16` fault) and live `SMMU_GERROR` `CMDQ_ERR` recovery via wired `SPI 109` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K31` | `SMMUv3` 2-level Stream Table (`FMT = 0b01`, `SPLIT = 6`, `L1STD` span `64`), surgical `CMD_TLBI_NH_VA` single-page revocation (`F_TRANSLATION` `16`, zero DMA write), and live Stage-1 `ASID 7 -> ASID 9` context switch (`32`-byte DMA) on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K32` | Preemptive full-context `EL2` timeslice scheduler switching `VMID 1` and `VMID 2` across `CNTHP` `PPI 26` ticks with `31`-GPR and `9`-sysreg isolation and private IPA fault on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K33` | Measured `EL1` guest boot (`SHA-256`), fail-closed tamper rejection, strict `4 KiB` Stage-2 `L3` `RO+X` code fault, and hardware `PL031` RTC `SPI 34` alarm IRQ at `EL2` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K34` | Live dual-core `SMP` `EL2` vCPU migration (`pCPU 0` -> `pCPU 1`) across `CNTHP` `PPI 26` preemption with `TtasLock`-protected `320`-byte context handoff, `GICv2` `SGI #3` wakeup, private Stage-2 continuity, and `VMPIDR_EL2` consistency on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K35` | Hardware Stage-2 `L3` Copy-on-Write (`fork_world()`) fault-and-retry split, fail-closed dirty-page `BranchBudget` eviction, `4 KiB` `SHA-256` parent immutability proof, and zero-leak rollback on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K36` | Hardware `CPTR_EL2.TFP` lazy `FP/SIMD` (`Q0..Q31` + `FPCR`/`FPSR`) trap-and-switch, zero-leak cross-VM vector isolation (`VMID 1` <-> `VMID 2`), and integer-only bypass on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K37` | Hardware `EL2` security traps: `HCR_EL2.TSC` rogue `SMC` denial, `MDCR_EL2.TPM`/`TPMCR` `PMCCNTR_EL0` lockdown, `MDCR_EL2.TDA` `MDSCR_EL1` trap, and `HCR_EL2.TVM` `SCTLR_EL1` `WXN` enforcement on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K38` | Hardware `GICv2` `GICH` maintenance IRQ `PPI 25`, multi-LR priority order (`53` -> `54` -> `52`), `GICH_MISR.EOI`/`U` overflow refill via `GICH_EISR0`, and `GICH_ELRSR0` drain on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K39` | Dual-core `SMP` `EL2` cross-core Stage-2 TLB shootdown: `TLBI VMALLS12E1IS` `RW -> RO` permission fault (`0x0F`) and `TLBI IPAS2E1IS` unmapped read fault (`0x07`) on `pCPU 1` with zero stale access on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K40` | Virtual SError (`HCR_EL2.VSE`, `ESR_EL1.EC = 47`), Virtual FIQ (`HCR_EL2.VF`), `CNTHP` `PPI 26` watchdog eviction of a `DAIF = 0x3C0` guest with `CapAuditRing` chain proof, and read-only `VMGENID` epoch bump with `vSPI 55` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K41` | `EL2` hardware debug routing (`MDCR_EL2.TDE`): instruction breakpoint (`DBGBVR0_EL1`), store-only watchpoint (`DBGWVR0_EL1`), single-step (`MDSCR_EL1.SS`), and `BRK #65` trap on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K42` | `EL2` memory and cache traps: `HCR_EL2.TRVM` shadow `TTBR0_EL1`, `HCR_EL2.TDZ` `DC ZVA` `64`-byte emulation, `HCR_EL2.TPC` `DC CIVAC` downgrade, and `HCR_EL2.TPU` `IC IALLU` trap on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K43` | `EL2` `HCR_EL2` trap matrix: `TWE` `WFE` trap, `TTLB` `TLBI VMALLE1`/`VAE1` emulation, `TSW` `DC CISW` denial, and `TACR` `ACTLR_EL1` RAZ/WI virtualization on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K44` | Stage-2 `vMMIO` emulator: `1`/`2`/`4`/`8`-byte widths, `SSE`/`SF` sign extension, `SRT=31` `XZR` store safety, and `ISV=0` `STP` rejection on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K45` | `PSCI 1.0` `CPU_SUSPEND`: `Standby` and `Powerdown` warm-reset resume with hardware `CNTV` `PPI 27` wakeup and `INVALID_ADDRESS` guard on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K46` | Dual-core `SMP` `vGICD_SGIR` virtual IPI relay: `vSGI #6` (`0->1`) and `vSGI #7` (`1->0`) over hardware `SGI #4`/`#5` and banked `GICH_LR0`, plus invalid target rejection on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K47` | `GICH` virtual interrupt context save/restore: active `LR0` (`vSPI 56`), `GICH_APR` priority masking of `vSPI 58`, `GICH_VMCR` `PMR` fidelity, and `VMID 2` isolation (`vSPI 57`) on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K48` | Trapped `VirtIO 1.2` `virtio-vsock` (`DeviceID = 19`): `CID` anti-spoofing `RST`, `16`-byte `REQUEST`/`RESPONSE`/`RW` echo, credit-overflow `RST`, and `vSPI 59` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K49` | Trapped `VirtIO 1.2` `virtio-balloon` (`DeviceID = 5`): Stage-2 `L3[0]` reclaim fault, rogue `.text` PFN rejection, zero-scrubbed deflate remap, and `vSPI 60` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K50` | Trapped `VirtIO 1.2` `virtio-fs` (`DeviceID = 26`): chained `FUSE` 7.31 descriptors, traversal `EACCES`, `16`-byte read, read-only `EROFS`, replay `EINVAL`, and `vSPI 61` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K51` | Trapped `VirtIO 1.2` `virtio-console` (`DeviceID = 3`, multiport): control handshake, `3`-sequence ANSI/BiDi/C0 sanitization, invalid-port rejection, per-port flood cap, and `vSPI 62` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K52` | Live `EL2` VM checkpoint, chained `SHA-256` Merkle seal, fail-closed tamper rejection, and cold restore into fresh `VMID 2` frames with `VMGENID` epoch bump (`vSPI 63`) on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K53` | Trapped `VirtIO 1.2` `virtio-net` (`DeviceID = 1`): L2/L3 egress airlock, MAC/IP spoof drop, VLAN drop, IMDS SSRF drop, `16`-byte UDP echo, and `vSPI 64` on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `K54` | Demand-paged lazy snapshot restore: Stage-2 `L3` read-missing `RO+XN` page-in with `SHA-256`, lazy `CoW` split, cold unmapped page, and fail-closed tamper eviction on QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` | **Booted** | `cargo xtask k0` |
| `MN-3` | Bare-metal Type-1 hypervisor with driver VMs and hardware `IOMMU` | **Planned** | `plan/MN3_SUBGATE_RESULTS.md` |

## Measured Output

* Host tests in `crates/mn-k` pass.
* `cargo build --release --target aarch64-unknown-none` produces `mn-k`.
* QEMU serial contains `Mandrh Substrate-K K0`.
* QEMU serial contains `Mandrh Substrate-K K1 el=1 vbar=ok svc=ok abi_ops=12 tlv=ok`.
* QEMU serial contains `Mandrh Substrate-K K2 mmu=on wxn=on gic=v2 timer_irq=30`.
* QEMU serial contains `Mandrh Substrate-K K3 frames=16 wx_fault=ok cap_table=ok quota=ok`.
* QEMU serial contains `Mandrh Substrate-K K4 el0=ok svc_el0=ok el0_iso_fault=ok cap_ring=ok cap_audit=ok`.
* QEMU serial contains `Mandrh Substrate-K K5 asid=2 preempt_irq=30 xdom_iso=ok svc_audit=ok`.
* QEMU serial contains `Mandrh Substrate-K K6 ipc_xdom=ok cap_deny=ok uxn_fault=ok revoke=ok`.
* QEMU `virt,virtualization=on` serial contains `Mandrh Substrate-K K7 el=2 stage2=on hvc=ok s2_fault=ok`.
* QEMU `virt,virtualization=on` serial contains `Mandrh Substrate-K K8 vmid=2 iso_fault=ok hvc=ok`.
* QEMU `virt -smp 2` serial contains `Mandrh Substrate-K K9 smp=2 psci_cpu1=ok sgi_ipi=1 lock=ok`.
* QEMU `virt,virtualization=on` serial contains `Mandrh Substrate-K K10 vmmio_wr=ok vmmio_rd=ok virq=ok`.
* QEMU `virt,virtualization=on` serial contains `Mandrh Substrate-K K11 s2_xn=ok twi=ok vcnt=ok el2_cap=ok`.
* QEMU `virt,virtualization=on` serial contains `Mandrh Substrate-K K12 el2_mmu=on preempt_irq=26 vm_ipc=ok revoke=ok`.
* QEMU `virt,virtualization=on -smp 2` serial contains `Mandrh Substrate-K K13 smp_el2=2 vmid_par=ok iso_par=ok lock_el2=ok`.
* QEMU `virt,virtualization=on -smp 2` serial contains `Mandrh Substrate-K K14 s1_s2=on hpfar=ok vgic_irq=48 lr_eoi=ok`.
* QEMU `virt,virtualization=on -smp 2` serial contains `Mandrh Substrate-K K15 el0_in_vm=ok virtio_mmio=ok virtio_irq=49`.
* QEMU `virt,virtualization=on -smp 2` serial contains `Mandrh Substrate-K K16 virtq=ok dma_bytes=32 dma_guard=ok rng_irq=49`.
* QEMU `virt,virtualization=on -smp 2` serial contains `Mandrh Substrate-K K17 blk_wr=ok blk_rd=ok oob_err=ok blk_irq=50`.
* QEMU `virt,virtualization=on -smp 2` serial contains `Mandrh Substrate-K K18 fdt=ok psci=0.2 vuart=ok ansi_drop=2`.
* QEMU `virt,virtualization=on -smp 2` serial contains `Mandrh Substrate-K K19 vpidr=ok tid3_el2=0 vgicd=ok vsgi=5`.
* QEMU `virt,virtualization=on -smp 2` serial contains `Mandrh Substrate-K K20 vtimer_irq=27 s2_ro=ok psci_reset=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K21 smmu=v3 gbpa=abort ste=64 cmdq=3`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K22 pcie=2 sid=8 bme=off s2_ste=ok cmdq=4`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K23 pci_dma=32 smmu_fault=16 smmu_sid=8 evq=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K24 drv_vm=ok pci_dma=32 pci_irq=36 smmu_iso=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K25 drv_crash=ok smmu_rebind=2 restart_dma=32 ipc_relay=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K26 dma_l3=32 f_perm=19 f_kern=16 evq_drain=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K27 smmu_irq=106 preempt=ok fault=16 quarantine=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K28 msix_spi=80 msi_remap=ok pci_dma=32 sync_irq=108`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K29 drv_app_smp=2 ipi_wake=2 xvm_dma=32 bar_iso=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K30 s1_dma=32 s1_fault=16 gerr_irq=109 cmdq_rec=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K31 strtab=2lvl tlbi_va=16 asid_sw=9 s1_dma2=32`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K32 sched=2 preempt=ok ctx_iso=ok vmid_iso=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K33 meas_sha=ok tamper=rej code_ro=ok rtc_irq=34`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K34 migrate=0to1 ipi_sgi=3 ctx_ok=ok vmpidr=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K35 cow_fault=1 cow_rw=ok parent_sha=ok budget=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K36 tfp_traps=3 fp_iso=ok zero_leak=ok lazy_skip=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K37 smc_trap=ok pmu_trap=ok dbg_trap=ok tvm_wxn=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K38 maint_irq=25 prio_ord=ok eoi_refill=ok lr_drain=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K39 smp_shoot=2 ro_is=ok ipa_is=ok no_leak=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K40 vserr=47 vfiq=ok wdog=26 vmgen=55`.
  The audit requires the guest to observe the new generation before watchdog eviction. K40 does not test guest `PRNG` reseeding.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K41 bpt=ok wpt=ok sstep=ok brk=65`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K42 trvm=ok tdz=64 tpc=ok tpu=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K43 twe=ok ttlb=ok tsw=ok tacr=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K44 widths=4 sext=ok xzr=ok isv0_rej=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K45 psci=1.0 standby=27 pwrdn=ok bad_ep=rej`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K46 smp_vgic=2 ipi_0to1=6 ipi_1to0=7 bad_tgt=rej`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K47 act_save=56 vm2_iso=57 apr_mask=58 vmcr=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K48 vsock=19 cid_spoof=rst stream=16 credit_rej=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K49 balloon=5 inflate_flt=ok rogue_pfn=rej deflate_zero=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K50 fs=26 trav_rej=ok read=16 ro_deny=ok replay_rej=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K51 con=3 ctrl=ok san_drop=3 port_rej=ok flood_cap=ok`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K52 snap_sha=ok tamper_rej=ok restore_vm=2 vmgen_irq=63`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K53 net=1 spoof_drop=2 vlan_drop=1 ssrf_drop=1 echo=16`.
* QEMU `virt,virtualization=on,iommu=smmuv3 -smp 2` serial contains `Mandrh Substrate-K K54 page_in=1 cow=1 cold_unmap=ok tamper_evict=ok`.

## Reproduce Locally

```sh
cargo xtask k0
```
