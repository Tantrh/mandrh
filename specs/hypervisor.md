# Mandrh `Substrate-K` Bare-Metal Hypervisor Specification

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active (`K0`–`K54` boot verified on QEMU; `MN-3` remains planned)
* **Standard:** ASD-STE100 Issue 9

* **Implementation language:** Strictly `#![no_std]` stable Rust (zero `Shulni` Ring-0 host kernel, preserving Sharbh `ADR-0009` Decision #1).
* **ABI reuse:** Implements the exact `12`-operation `mn-abi-v1` micro-core verified on `crates/mn-sim`.
* **Driver isolation:** Runs Linux or FreeBSD kernels strictly as unprivileged IOMMU-isolated `VFIO` driver VMs beneath the microkernel, turning driver crashes into restartable compartments while keeping core crates `Apache-2.0`.
* **Track A boundary:** Zero build or runtime dependency flows from `Tantrh/sharbh` into `Substrate-K`.
* **K0 boot stub:** `crates/mn-k` builds an `aarch64-unknown-none` ELF. QEMU `virt` loads that ELF. The stub writes `Mandrh Substrate-K K0` to the PL011 UART and waits. `cargo xtask k0` rebuilds the ELF and checks that banner. `MN-3` stays `planned` until a driver VM boots behind a hardware `IOMMU`.

* **K1 EL1 self-test:** `_start` zeroes `.bss`. `kmain` installs a `2048`-byte aligned `VBAR_EL1` table, executes `SVC #1`, verifies `ESR_EL1`, runs `#![no_std]` `mn-abi` checks, prints the `K1` status line, and invokes PSCI `SYSTEM_OFF`.
* **K2 MMU and IRQ self-test:** `kmain` builds identity-mapped `4 KiB` `W^X` Stage-1 tables, enables `SCTLR_EL1.(M | C | I | WXN)`, arms `GICv2` and ARM Generic Timer PPI `30`, handles the IRQ, prints the `K2` status line, and invokes PSCI `SYSTEM_OFF`.
* **K3 frame pool and Ring-0 self-test:** `kmain` allocates, tests, scrubs, and frees 16 physical `4 KiB` frames. It traps a `.rodata` write as an EL1 Level 3 permission Data Abort. It runs `#![no_std]` `CapTable` and `QuotaLedger` checks, prints the `K3` line, and invokes PSCI `SYSTEM_OFF`.
* **K4 EL0 sandbox and audit self-test:** `kmain` maps two frames as `EL0` RX and RW+XN, runs `EL0` code, handles `SVC #0x10` and `#0x11`, and traps an `EL0` read fault against `.rodata`. It restores and scrubs both frames, runs `CapRing` and `CapAuditRing` checks, and prints the `K4` line.
* **K5 multi-domain ASID and preemption test:** `kmain` switches two `ASID`-tagged `EL0` domains without full TLB flush. Timer PPI `30` preempts Domain A after live `SVC #0x20` audit. Domain B traps on Domain A's page.
* **K6 cross-domain IPC and UXN test:** Domain A tests `cap_weak` denial and sends `K6_IPC_MSG_MAGIC` via `SVC #0x30`. Domain B receives it via `SVC #0x31`, traps `UXN` on stack execution, and `EL1` cascade-revokes `root`.
* **K7 EL2 Stage-2 test:** QEMU `virt,virtualization=on` starts `mn-k` at `EL2`. `kmain` identity-maps Stage-2 RAM and device MMIO, enters an `EL1` guest, traps `HVC #7`, and faults unmapped IPA `0x80000000`.
* **K8 VMID isolation test:** After `K7`, `kmain` builds two Stage-2 maps. VMID `1` maps private IPA `0x41000000`. VMID `2` hides that IPA. Guest B faults on the private load.
* **K9 two-core SMP and IPI test:** CPU 0 boots CPU 1 via `PSCI CPU_ON` with shared Stage-1 tables. CPU 0 sends `GICv2 SGI #1`, both cores update a counter under `TtasLock`, and CPU 1 powers off.
* **K10 virtual MMIO and virtual IRQ test:** Guest `EL1` writes `K10_VDEV_CMD` to IPA `0x81000000` and reads `K10_VDEV_ACK` via `EL2` Stage-2 decode. `EL2` injects `HCR_EL2.VI` and clears it on `HVC #0x0A`.
* **K11 Stage-2 XN, WFI trap, virtual counter, and EL2 cap test:** Guest `EL1` executes at Stage-2 `XN` IPA `0x41000000` and traps to `EL2`. `EL2` traps `WFI` via `HCR_EL2.TWI`, checks `CNTVOFF_EL2`, and runs `HVC #0x0B` capability audit.
* **K12 EL2 W^X MMU, CNTHP preemption, and cross-VM IPC test:** `EL2` enables its `4 KiB` Stage-1 `W^X` `MMU`. `VMID 1` sends a message via `HVC #0x0C` and is preempted by `CNTHP` PPI `26`. `VMID 2` receives via `HVC #0x0D` and `EL2` cascade-revokes `root`.
* **K13 dual-core SMP EL2 test:** `pCPU 0` boots `pCPU 1` at `EL2` via `PSCI SMC #0`. Both cores run `VMID 1` and `VMID 2` together across an `EL2` rendezvous, `TtasLock`, and Stage-2 isolation fault.
* **K14 nested S1+S2 MMU and hardware vGIC test:** Guest `EL1` enables Stage-1 `W^X` `MMU` over Stage-2. `EL2` verifies `HPFAR_EL2` on an unmapped IPA fault and injects `vSPI 48` via `GICH`/`GICV`.
* **K15 EL0-in-VM and VirtIO-MMIO v2 test:** Guest `EL1` drops into `EL0` and handles `SVC #0x15` locally. `EL2` traps `VirtIO-MMIO v2` `virtio-rng` accesses at `0x82000000` and injects `vSPI 49`.
* **K16 VirtIO 1.2 split-virtqueue DMA test:** Guest `EL1` submits a rogue hypervisor `.text` descriptor and a `32`-byte DMA descriptor. `EL2` rejects the rogue descriptor, fills the guest frame, and injects `vSPI 49`.
* **K17 VirtIO 1.2 chained virtio-blk test:** Guest `EL1` sends chained write, read, and out-of-bounds descriptors to `0x8400_0000`. `EL2` checks descriptor flags, verifies round-trip bytes, returns `IOERR`, and injects `vSPI 50`.
* **K18 FDT, PSCI 0.2, and vUART test:** `EL2` passes an `FDT` v17 `DTB` in `x0` to Guest `EL1`. Guest `EL1` writes to trapped `PL011` `0x8500_0000` and exits via `PSCI_SYSTEM_OFF`.
* **K19 VPIDR, TID3, and vGICD test:** `EL2` sets `VPIDR_EL2`/`VMPIDR_EL2` and traps `ID_AA64PFR0_EL1` via `HCR_EL2.TID3` to strip `EL2`/`EL3`. Trapped `vGICD` at `0x8600_0000` routes `SGI #5` into `GICH_LR0`.
* **K20 vTimer, Stage-2 RO, and PSCI reset test:** Guest `EL1` traps a write to a Stage-2 read-only block. `EL2` forwards `CNTV` `PPI 27` through `GICH_LR0` and handles `PSCI_SYSTEM_RESET`.
* **K21 SMMUv3 hardware IOMMU test:** `EL2` initializes `SMMUv3` at `0x0905_0000` with `SMMU_GBPA.ABORT` and `64` abort `STE` entries. Hardware `CMDQ` runs `CFGI_ALL`, `TLBI_NSNH_ALL`, and `SYNC` with zero `CERROR`.
* **K22 PCIe ECAM and SMMUv3 Stage-2 STE test:** `EL2` maps `PCIe ECAM` at `0x40_1000_0000` and discovers `virtio-rng-pci` (`StreamID 8`, `BME=0`). `SMMUv3` binds `StreamID 8` to `VMID 1` Stage-2 and completes four `CMDQ` commands.
* **K23 PCIe DMA and SMMUv3 fault test:** `EL2` arms `SMMUv3` before enabling `BME` on `virtio-rng-pci,disable-legacy=on,iommu_platform=on` (`StreamID 8`). A `32`-byte DMA completes through Stage-2. A rogue DMA to unmapped `0x4100_0000` records `F_TRANSLATION` (`16`) in `EVENTQ`.
* **K24 driver VM PCIe passthrough and INTx test:** An `EL1` driver VM drives `virtio-rng-pci` directly behind shared `SMMUv3` Stage-2 tables. `EL2` forwards hardware `SPI 36` through `GICH`/`GICV`, masks the line, and confirms `F_TRANSLATION` for rogue DMA to `0x4100_0000`.
* **K25 driver VM crash recovery and SMMUv3 rebind test:** Driver VM Generation 1 relays a hardware entropy digest over `CapRing` and crashes on `0x8700_0000`. `EL2` rebinds `SMMUv3` `STE[8]` from `VMID 1` to `Abort` to `VMID 2`. Generation 2 reads the digest and runs fresh `32`-byte DMA with `SPI 36`.
* **K26 least-privilege 4 KiB L3 SMMUv3 DMA isolation test:** `EL2` maps only `ring_pa` (RW), `buf_pa` (RW), and `ro_pa` (RO) in a `4 KiB` Stage-2 L3 table with zero MMIO. `virtio-rng-pci` runs `32`-byte DMA, faults `F_PERMISSION` (`19`) on `ro_pa`, faults `F_TRANSLATION` (`16`) on `.text`, and drains `EVENTQ` with zero `GERROR`.
* **K27 SMMUv3 EVENTQ SPI 106 preemption test:** `EL2` enables `SMMU_IRQ_CTRL` (`EVENTQ_IRQEN | GERROR_IRQEN`) wired to `SPI 106`. An uncooperative rogue `EL1` driver VM (`DAIF.I = 1`) kicks a DMA write to `.text`. `SPI 106` preempts and evicts the guest, drains `EVENTQ`, and quarantines `StreamID 8` to `Abort`.
* **K28 PCIe MSI-X, GICv2M remap, and CMD_SYNC IRQ test:** `EL2` maps `GICv2M` at `IOVA 0x401F_F000` in a strict `4 KiB` Stage-2 L3 table and verifies `CMD_SYNC` raises `SPI 108`. With `INTx` disabled, `virtio-rng-pci` runs `32`-byte DMA and delivers `MSI-X` `SPI 80` to an `EL1` driver VM.
* **K29 concurrent SMP EL2 driver VM and app VM test:** `pCPU 0` runs a driver VM (`VMID 1`) driving `virtio-rng-pci` (`MSI-X` `SPI 80`) behind `SMMUv3` `VMID 3`. `pCPU 1` runs an app VM (`VMID 2`) concurrently, wakes on `GICv2` `SGI #2` via `GICH_LR0`, traps `BAR4`, and reads the digest via `TtasLock`-protected `CapRing`.
* **K30 SMMUv3 Stage-1 CD and GERROR recovery test:** `EL2` configures a Stage-1 Context Descriptor (`ASID 7`) mapping non-identity `4 KiB` IOVAs for `virtio-rng-pci` `32`-byte DMA and traps Stage-1 `F_TRANSLATION` (`16`). `EL2` injects an illegal `CMDQ` opcode, handles wired `SPI 109`, repairs the slot, acknowledges `SMMU_GERRORN`, and resumes `CMDQ`.
* **K31 SMMUv3 2-level STRTAB, TLBI_NH_VA, and ASID switch test:** `EL2` configures a 2-level Stream Table (`FMT = 0b01`, `SPLIT = 6`) for `virtio-rng-pci` `32`-byte DMA under `ASID 7`. `EL2` unmaps the buffer page, runs `CMD_TLBI_NH_VA`, verifies Stage-1 `F_TRANSLATION` (`16`), switches to `ASID 9`, and completes fresh `32`-byte DMA.
* **K32 preemptive full-context multi-VM EL2 scheduler test:** `EL2` saves and restores `31` GPRs and `9` system registers across `CNTHP` `PPI 26` ticks to round-robin `VMID 1` and `VMID 2`. Both VMs keep private `SP_EL1`, `VBAR_EL1`, and register canaries intact while `VMID 2` traps on `K8_PRIVATE_IPA`.
* **K33 measured guest boot and PL031 RTC test:** `EL2` hashes the relocatable guest payload with `SHA-256` and rejects a flipped bit with zero execution. It boots the valid image in a strict `4 KiB` Stage-2 `L3` `RO+X` page, traps a self-write, logs both events in `CapAuditRing`, and handles `PL031` `SPI 34`.
* **K34 SMP EL2 live vCPU migration test:** `CNTHP` `PPI 26` preempts a `VMID 1` guest on `pCPU 0`. `EL2` transfers the `320`-byte context under `TtasLock`, wakes `pCPU 1` via `GICv2` `SGI #3`, and verifies GPR canaries, stack canary, private data, and `VMPIDR_EL2`.
* **K35 Stage-2 CoW fork_world test:** `EL2` maps a parent `4 KiB` frame read-only into `VMID 2`. On write fault, `EL2` copies the page, promotes `L3[0]` to `RW`, retries the store, enforces `K35_DIRTY_BUDGET`, checks parent `SHA-256`, and scrubs the branch frame.
* **K36 lazy FP/SIMD isolation test:** `EL2` arms `CPTR_EL2.TFP` in assembly. An integer-only guest completes with zero traps. Two VMs trap on `FP/SIMD` access, swap `528`-byte `Q0..Q31` and `FPCR`/`FPSR` contexts in assembly, and verify zero cross-VM leakage.
* **K37 EL2 security trap-and-enforce test:** `EL2` enables `HCR_EL2.TSC`, `MDCR_EL2.TPM`/`TPMCR`, `MDCR_EL2.TDA`, and `HCR_EL2.TVM`. It denies rogue `SMC #0`, zeroes `PMCCNTR_EL0` and `MDSCR_EL1` reads, and enforces `SCTLR_WXN` on guest `SCTLR_EL1` writes.
* **K38 GICH maintenance interrupt and multi-LR priority test:** `EL2` loads `vSPI 52` (`LR0`, low priority) and `EOI`-marked `vSPI 53` (`LR1`, high priority) with `GICH_HCR.UIE`. Hardware `PPI 25` reports `GICH_MISR.EOI`, `GICH_MISR.U`, and `GICH_EISR0` bit `1`. `EL2` refills `vSPI 54` (`LR1`, medium priority), verifies guest delivery order `53`, `54`, `52`, and checks `GICH_ELRSR0` drain.
* **K39 SMP Stage-2 TLB shootdown test:** `pCPU 1` primes its `VMID 1` Stage-2 TLB on `0x4020_0000` with zero local `tlbi`. `pCPU 0` downgrades `L3[0]` to `RO`, broadcasts `TLBI VMALLS12E1IS`, and verifies a permission fault (`0x0F`) on `pCPU 1`. `pCPU 0` then unmaps `L3[0]`, broadcasts `TLBI IPAS2E1IS` and `TLBI VMALLE1IS`, and verifies a translation fault (`0x07`) with zero stale read.
* **K40 virtual SError, virtual FIQ, watchdog, and VMGENID test:** `EL2` injects `HCR_EL2.VF` and `HCR_EL2.VSE` (`ESR_EL1.EC = 47`) independently into Guest `EL1`. `EL2` updates a read-only `4 KiB` Stage-2 `L3` `VMGENID` page and traps a hostile write. The guest acknowledges `vSPI 55` and sees the new generation. This check does not prove a guest `PRNG` reseed. Next, `CNTHP` `PPI 26` evicts a `DAIF = 0x3C0` guest. At each exit, `EL2` records the interrupt ID, verified epoch, and physical counter time in a local `CapAuditRing`.
* **K41 EL2 hardware debug and introspection test:** `EL2` enables `MDCR_EL2.TDE` against an `EL1` guest with zero debug vectors. It verifies `DBGBVR0_EL1` breakpoint retry, `DBGWVR0_EL1` store-only watchpoint read bypass and store retry, `MDSCR_EL1.SS` single-step after one instruction, and `BRK #65` step-over.
* **K42 EL2 memory and cache trap test:** `EL2` enables `HCR_EL2.TRVM`, `HCR_EL2.TDZ`, `HCR_EL2.TPC`, and `HCR_EL2.TPU`. It returns a shadow `TTBR0_EL1` value, emulates `64`-byte `DC ZVA`, downgrades `DC CIVAC` to `DC CVAC`, and re-issues `IC IALLU`.
* **K43 EL2 HCR_EL2 trap matrix test:** `EL2` enables `HCR_EL2.TWE`, `HCR_EL2.TTLB`, `HCR_EL2.TSW`, and `HCR_EL2.TACR`. It traps `WFE`, emulates `TLBI VMALLE1` and `TLBI VAE1`, denies `DC CISW`, and virtualizes `ACTLR_EL1` as RAZ/WI.
* **K44 multi-width sign-extending vMMIO test:** `EL2` emulates `1`, `2`, `4`, and `8`-byte Stage-2 MMIO accesses with `SSE`/`SF` sign extension. It handles `SRT=31` (`XZR`) stores safely and rejects `ISV=0` `STP` aborts without mutation.
* **K45 PSCI 1.0 CPU_SUSPEND test:** `EL2` handles `PSCI_VERSION` (`1.0`), `PSCI_FEATURES`, and `PSCI_CPU_SUSPEND`. It wakes `Standby` and `Powerdown` modes on `CNTV` `PPI 27` and rejects bad entry addresses.
* **K46 SMP vGICD virtual IPI relay test:** Two `EL1` vCPUs run together on `pCPU 0` and `pCPU 1`. `EL2` relays `vSGI #6` and `vSGI #7` over `SGI #4` and `SGI #5` and rejects bad targets.
* **K47 GICH active context save and restore test:** `EL2` saves `GICH_VMCR`, `GICH_APR`, and Active `LR0` (`vSPI 56`) during a `VMID 1` mid-ISR yield. It isolates `VMID 2` (`vSPI 57`), restores `VMID 1`, and proves `GICH_APR` masks `vSPI 58` until EOI.
* **K48 VirtIO-vsock stream socket test:** `EL2` emulates `virtio-vsock` (`DeviceID = 19`) over split virtqueues with `vSPI 59`. It resets spoofed CIDs, echoes `16` stream bytes, and resets credit-window overflows.
* **K49 VirtIO-balloon Stage-2 reclaim test:** `EL2` emulates `virtio-balloon` (`DeviceID = 5`) over split virtqueues with `vSPI 60`. It unmaps `L3[0]` on inflate, rejects rogue PFNs, and zero-scrubs `L3[0]` before deflate remap.
* **K50 VirtIO-fs chained FUSE test:** `EL2` emulates read-only `virtio-fs` (`DeviceID = 26`) with `vSPI 61`. It rejects path traversal, serves `16` bytes, denies writes with `EROFS`, and rejects replayed request IDs.
* **K51 VirtIO-console multiport test:** `EL2` emulates multiport `virtio-console` (`DeviceID = 3`) with `vSPI 62`. It runs the control handshake, strips ANSI/BiDi/C0 bytes, rejects bad ports, and caps port floods.
* **K52 VM snapshot and cold restore test:** `EL2` checkpoints `VMID 1`, seals portable state with `SHA-256`, and rejects a flipped bit. It restores into fresh `VMID 2` frames with `VMGENID` epoch bump and `vSPI 63`.
* **K53 VirtIO-net L2/L3 airlock test:** `EL2` emulates `virtio-net` (`DeviceID = 1`) with `vSPI 64`. It drops spoofed MAC/IP, VLAN, and IMDS frames, and echoes `16` allowlisted UDP bytes.
* **K54 demand-paged snapshot restore test:** `EL2` faults in page `0` `RO+XN` after `SHA-256` check and promotes a private `CoW` copy. Cold page `1` stays unmapped, and tampered page `2` evicts the guest.

## K0–K54 Exit Criteria

1. Build `crates/mn-k` for `aarch64-unknown-none` with stable Rust.
2. Boot the ELF with `qemu-system-aarch64 -machine virt -smp 2`.
3. Read `Mandrh Substrate-K K0` from the serial console.
4. Read `Mandrh Substrate-K K1 el=1 vbar=ok svc=ok abi_ops=12 tlv=ok` from the serial console.
5. Read `Mandrh Substrate-K K2 mmu=on wxn=on gic=v2 timer_irq=30` from the serial console.
6. Read `Mandrh Substrate-K K3 frames=16 wx_fault=ok cap_table=ok quota=ok` from the serial console.
7. Read `Mandrh Substrate-K K4 el0=ok svc_el0=ok el0_iso_fault=ok cap_ring=ok cap_audit=ok` from the serial console.
8. Read `Mandrh Substrate-K K5 asid=2 preempt_irq=30 xdom_iso=ok svc_audit=ok` from the serial console.
9. Read `Mandrh Substrate-K K6 ipc_xdom=ok cap_deny=ok uxn_fault=ok revoke=ok` from the serial console.
10. Boot the same ELF with `qemu-system-aarch64 -machine virt,virtualization=on -smp 2`.
11. Read `Mandrh Substrate-K K7 el=2 stage2=on hvc=ok s2_fault=ok` from the serial console.
12. Read `Mandrh Substrate-K K8 vmid=2 iso_fault=ok hvc=ok` from the serial console.
13. Read `Mandrh Substrate-K K9 smp=2 psci_cpu1=ok sgi_ipi=1 lock=ok` from the serial console.
14. Read `Mandrh Substrate-K K10 vmmio_wr=ok vmmio_rd=ok virq=ok` from the serial console.
15. Read `Mandrh Substrate-K K11 s2_xn=ok twi=ok vcnt=ok el2_cap=ok` from the serial console.
16. Read `Mandrh Substrate-K K12 el2_mmu=on preempt_irq=26 vm_ipc=ok revoke=ok` from the serial console.
17. Read `Mandrh Substrate-K K13 smp_el2=2 vmid_par=ok iso_par=ok lock_el2=ok` from the serial console.
18. Read `Mandrh Substrate-K K14 s1_s2=on hpfar=ok vgic_irq=48 lr_eoi=ok` from the serial console.
19. Read `Mandrh Substrate-K K15 el0_in_vm=ok virtio_mmio=ok virtio_irq=49` from the serial console.
20. Read `Mandrh Substrate-K K16 virtq=ok dma_bytes=32 dma_guard=ok rng_irq=49` from the serial console.
21. Read `Mandrh Substrate-K K17 blk_wr=ok blk_rd=ok oob_err=ok blk_irq=50` from the serial console.
22. Read `Mandrh Substrate-K K18 fdt=ok psci=0.2 vuart=ok ansi_drop=2` from the serial console.
23. Read `Mandrh Substrate-K K19 vpidr=ok tid3_el2=0 vgicd=ok vsgi=5` from the serial console.
24. Read `Mandrh Substrate-K K20 vtimer_irq=27 s2_ro=ok psci_reset=ok` from the serial console.
25. Read `Mandrh Substrate-K K21 smmu=v3 gbpa=abort ste=64 cmdq=3` on `virt,virtualization=on,iommu=smmuv3 -smp 2`.
26. Read `Mandrh Substrate-K K22 pcie=2 sid=8 bme=off s2_ste=ok cmdq=4` with `-device virtio-rng-pci`.
27. Read `Mandrh Substrate-K K23 pci_dma=32 smmu_fault=16 smmu_sid=8 evq=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
28. Read `Mandrh Substrate-K K24 drv_vm=ok pci_dma=32 pci_irq=36 smmu_iso=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
29. Read `Mandrh Substrate-K K25 drv_crash=ok smmu_rebind=2 restart_dma=32 ipc_relay=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
30. Read `Mandrh Substrate-K K26 dma_l3=32 f_perm=19 f_kern=16 evq_drain=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
31. Read `Mandrh Substrate-K K27 smmu_irq=106 preempt=ok fault=16 quarantine=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
32. Read `Mandrh Substrate-K K28 msix_spi=80 msi_remap=ok pci_dma=32 sync_irq=108` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
33. Read `Mandrh Substrate-K K29 drv_app_smp=2 ipi_wake=2 xvm_dma=32 bar_iso=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
34. Read `Mandrh Substrate-K K30 s1_dma=32 s1_fault=16 gerr_irq=109 cmdq_rec=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
35. Read `Mandrh Substrate-K K31 strtab=2lvl tlbi_va=16 asid_sw=9 s1_dma2=32` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
36. Read `Mandrh Substrate-K K32 sched=2 preempt=ok ctx_iso=ok vmid_iso=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
37. Read `Mandrh Substrate-K K33 meas_sha=ok tamper=rej code_ro=ok rtc_irq=34` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
38. Read `Mandrh Substrate-K K34 migrate=0to1 ipi_sgi=3 ctx_ok=ok vmpidr=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
39. Read `Mandrh Substrate-K K35 cow_fault=1 cow_rw=ok parent_sha=ok budget=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
40. Read `Mandrh Substrate-K K36 tfp_traps=3 fp_iso=ok zero_leak=ok lazy_skip=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
41. Read `Mandrh Substrate-K K37 smc_trap=ok pmu_trap=ok dbg_trap=ok tvm_wxn=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
42. Read `Mandrh Substrate-K K38 maint_irq=25 prio_ord=ok eoi_refill=ok lr_drain=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
43. Read `Mandrh Substrate-K K39 smp_shoot=2 ro_is=ok ipa_is=ok no_leak=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
44. Read `Mandrh Substrate-K K40 vserr=47 vfiq=ok wdog=26 vmgen=55` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
45. Read `Mandrh Substrate-K K41 bpt=ok wpt=ok sstep=ok brk=65` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
46. Read `Mandrh Substrate-K K42 trvm=ok tdz=64 tpc=ok tpu=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
47. Read `Mandrh Substrate-K K43 twe=ok ttlb=ok tsw=ok tacr=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
48. Read `Mandrh Substrate-K K44 widths=4 sext=ok xzr=ok isv0_rej=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
49. Read `Mandrh Substrate-K K45 psci=1.0 standby=27 pwrdn=ok bad_ep=rej` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
50. Read `Mandrh Substrate-K K46 smp_vgic=2 ipi_0to1=6 ipi_1to0=7 bad_tgt=rej` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
51. Read `Mandrh Substrate-K K47 act_save=56 vm2_iso=57 apr_mask=58 vmcr=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
52. Read `Mandrh Substrate-K K48 vsock=19 cid_spoof=rst stream=16 credit_rej=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
53. Read `Mandrh Substrate-K K49 balloon=5 inflate_flt=ok rogue_pfn=rej deflate_zero=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
54. Read `Mandrh Substrate-K K50 fs=26 trav_rej=ok read=16 ro_deny=ok replay_rej=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
55. Read `Mandrh Substrate-K K51 con=3 ctrl=ok san_drop=3 port_rej=ok flood_cap=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
56. Read `Mandrh Substrate-K K52 snap_sha=ok tamper_rej=ok restore_vm=2 vmgen_irq=63` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
57. Read `Mandrh Substrate-K K53 net=1 spoof_drop=2 vlan_drop=1 ssrf_drop=1 echo=16` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
58. Read `Mandrh Substrate-K K54 page_in=1 cow=1 cold_unmap=ok tamper_evict=ok` with `-device virtio-rng-pci,disable-legacy=on,iommu_platform=on`.
59. Keep primary gate `MN-3` at `planned`.
