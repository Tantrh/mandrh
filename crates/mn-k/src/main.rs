//! `Substrate-K` K0–K48 boot kernel. On `aarch64-unknown-none` this is the QEMU entry.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod bare {
    use core::arch::global_asm;
    use core::cell::UnsafeCell;
    use core::panic::PanicInfo;
    use core::ptr::{read_volatile, write_volatile};
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use mn_abi::{
        AbiOp,
        cap_audit::{AuditOutcome, CapAuditEvent, CapAuditRing, sha256_bytes},
    };
    use mn_k::{
        CNTHCTL_EL2_EL1PCTEN, CPACR_EL1_FPEN_FULL, CPTR_EL2_TFP, DBGBCR_EL1_ENABLE,
        DBGWCR_EL1_STORE_8B, DomainMapSpec, EL2_TIMER_PPI_INTID, ESR_EC_DABT_LOWER, ESR_EC_SERROR,
        FRAME_POOL_PAGES, FUSE_ERR_EACCES, FUSE_ERR_EINVAL, FUSE_ERR_EROFS, FUSE_OP_INIT,
        FUSE_OP_LOOKUP, FUSE_OP_READ, FUSE_OP_WRITE, FuseInHdr, FuseOutHdr, GIC_MAINT_PPI_INTID,
        GICC_BASE, GICC_CTLR, GICC_EOIR, GICC_IAR, GICC_PMR, GICD_BASE, GICD_CTLR, GICD_ICENABLER0,
        GICD_ICENABLER1, GICD_ICENABLER2, GICD_ICENABLER3, GICD_ICFGR2, GICD_ICFGR5, GICD_ICFGR6,
        GICD_ICPENDR1, GICD_ICPENDR2, GICD_ICPENDR3, GICD_IPRIORITYR0, GICD_IPRIORITYR1,
        GICD_IPRIORITYR6, GICD_IPRIORITYR7, GICD_IPRIORITYR8, GICD_IPRIORITYR9, GICD_IPRIORITYR20,
        GICD_IPRIORITYR26, GICD_IPRIORITYR27, GICD_ISENABLER0, GICD_ISENABLER1, GICD_ISENABLER2,
        GICD_ISENABLER3, GICD_ITARGETSR8, GICD_ITARGETSR9, GICD_ITARGETSR20, GICD_ITARGETSR26,
        GICD_ITARGETSR27, GICD_SGIR, GICH_APR, GICH_BASE, GICH_EISR0, GICH_ELRSR0, GICH_HCR,
        GICH_HCR_EN, GICH_HCR_UIE, GICH_LR0, GICH_MISR, GICH_MISR_EOI, GICH_MISR_U, GICH_VMCR,
        GICH_VTR, GICV2M_BASE, GICV2M_MSI_SETSPI_NS, GICV2M_MSI_TYPER, HCR_EL2_AMO, HCR_EL2_FMO,
        HCR_EL2_IMO, HCR_EL2_K7, HCR_EL2_TACR, HCR_EL2_TDZ, HCR_EL2_TID3, HCR_EL2_TPC, HCR_EL2_TPU,
        HCR_EL2_TRVM, HCR_EL2_TSC, HCR_EL2_TSW, HCR_EL2_TTLB, HCR_EL2_TVM, HCR_EL2_TWE,
        HCR_EL2_TWI, HCR_EL2_VF, HCR_EL2_VI, HCR_EL2_VSE, K0_BANNER, K1BootSummary, K2BootSummary,
        K3_RO_SENTINEL_VALUE, K3BootSummary, K4_EL0_ARG_MAGIC, K4_EL0_REPLY_MAGIC, K4_SVC_CAP_PING,
        K4_SVC_EXIT, K4BootSummary, K5_ASID_DOM_A, K5_ASID_DOM_B, K5_ASID_KERNEL, K5_DOM_A_SECRET,
        K5_DOM_B_ARG, K5_SVC_AUDIT_REPLY, K5_SVC_CAP_AUDIT, K5BootSummary, K6_IPC_ERR_DENIED,
        K6_IPC_MSG_MAGIC, K6_IPC_OK, K6_SVC_IPC_RECV, K6_SVC_IPC_SEND, K6BootSummary, K6IpcState,
        K7_HVC_EXIT, K7_HVC_PING, K7_UNMAPPED_IPA, K7BootSummary, K8_HVC_PING, K8_PRIVATE_IPA,
        K8_VMID_A, K8_VMID_B, K8BootSummary, K9_IPI_TOKEN, K9_LOCK_ITERS, K9BootSummary,
        K10_HVC_VIRQ_EOI, K10_VDEV_ACK, K10_VDEV_CMD, K10_VDEV_MMIO_IPA, K10_VIRQ_ACK_MAGIC,
        K10BootSummary, K11_CNTVOFF, K11_HVC_CAP_CHECK, K11_HVC_CAP_REPLY, K11_S2_NX_IPA,
        K11BootSummary, K12_HVC_IPC_RECV, K12_HVC_IPC_SEND, K12BootSummary, K13_HVC_BARRIER,
        K13_HVC_EXIT, K13_VM1_MAGIC, K13_VM2_MAGIC, K13BootSummary, K14_ALIAS_VA, K14_FAULT_VA,
        K14_UNMAPPED_IPA, K14_VGIC_SPI_ID, K14BootSummary, K14GuestTableAddrs, K15_VIRTIO_IRQ_ID,
        K15_VIRTIO_MMIO_IPA, K15_VIRTIO_MMIO_SIZE, K15BootSummary, K15GuestMapSpec,
        K15VirtioMmioDev, K16_RNG_REQ_LEN, K16_RNG_SEED, K16_VIRTIO_MMIO_IPA, K16_VIRTIO_MMIO_SIZE,
        K16_VIRTQ_SIZE, K16BootSummary, K16VirtioRngDev, K17_BLK_SECTOR_SIZE, K17_VIRTIO_BLK_IPA,
        K17_VIRTIO_BLK_IRQ_ID, K17_VIRTIO_BLK_SIZE, K17BootSummary, K17VirtioBlkDev, K18_HVC_PSCI,
        K18_VUART_EXPECTED_TX, K18_VUART_IPA, K18_VUART_SIZE, K18BootSummary, K18PsciAction,
        K18VirtualUart, K19_VGICD_IPA, K19_VGICD_SIZE, K19_VMPIDR_VALUE, K19_VPIDR_VALUE,
        K19_VSGI_ID, K19BootSummary, K19VirtualGicd, K20BootSummary, K21BootSummary,
        K22BootSummary, K23_RNG_DMA_LEN, K23_VIRTQ_SIZE, K23BootSummary, K24_GUEST_CFG_OFFSET,
        K24_PCIE_INTX_BIT, K24_PCIE_INTX_SPI, K24BootSummary, K24GuestCfg, K25_CRASH_EXIT_CODE,
        K25_CRASH_IPA, K25_GUEST_CFG_OFFSET, K25_HVC_IPC_RECV, K25_HVC_IPC_SEND, K25BootSummary,
        K25GuestCfg, K26_FAULT_DMA_LEN, K26_RO_SENTINEL, K26BootSummary, K26SmmuL3Spec,
        K27BootSummary, K28_MSI_IOVA, K28_MSIX_ICFGR_EDGE_BIT, K28_MSIX_SPI, K28_MSIX_SPI_BIT,
        K28BootSummary, K28SmmuMsiSpec, K29_HVC_APP_READY, K29_HVC_EXIT, K29_HVC_IPC_RECV,
        K29_HVC_IPC_SEND, K29_IPI_SGI_ID, K29_SMMU_VMID, K29BootSummary, K30_S1_BUF_IOVA,
        K30_S1_RING_IOVA, K30_S1_UNMAPPED_IOVA, K30_SMMU_ASID, K30BootSummary, K30SmmuS1Spec,
        K31_L1STD_SPAN_64, K31_S1_BUF2_IOVA, K31_SMMU_ASID_B, K31_STRTAB_LOG2SIZE, K31BootSummary,
        K31SmmuS1Spec, K32_HVC_VM_DONE, K32_MAX_TICKS, K32BootSummary, K32VCpuCtx,
        K33_GUEST_CODE_IPA, K33_GUEST_RO_PROBE_OFFSET, K33_GUEST_STACK_IPA, K33_GUEST_WITNESS,
        K33_HVC_MEASURED_OK, K33_MAX_IMAGE_BYTES, K33_MIN_VALID_EPOCH, K33BootSummary,
        K33Stage2Spec, K34_HVC_MIGRATED_DONE, K34_IPI_SGI_ID, K34_VMPIDR_VCPU0, K34BootSummary,
        K35_BASE_WORD0, K35_BASE_WORD1, K35_BRANCH_MUTATION, K35_BUDGET_DENIED_TOKEN,
        K35_BUDGET_IPA, K35_COW_IPA, K35_DIRTY_BUDGET, K35_HVC_PARENT_OK, K35_STACK_IPA,
        K35_TAIL_MARKER, K35BootSummary, K35CowStage2Spec, K36_HVC_DONE, K36_INT_EXPECT,
        K36_VM_A_Q_BASE, K36_VM_B_Q_BASE, K36BootSummary, K36FpCtx, K37_HVC_DONE,
        K37_SMC_DENIED_RET, K37BootSummary, K38_HVC_DONE, K38_PRIO_HIGH, K38_PRIO_LOW,
        K38_PRIO_MID, K38_VSPI_HIGH, K38_VSPI_LOW, K38_VSPI_REFILL, K38BootSummary, K39_HVC_DONE,
        K39_PHASE1_MAGIC, K39_STACK_IPA, K39_SYNC_IPA, K39_TARGET_IPA, K39BootSummary,
        K39Stage2Spec, K40_HVC_CLEAR_VF, K40_HVC_CLEAR_VSE, K40_HVC_DONE, K40_HVC_VMGEN_BUMP,
        K40_STACK_IPA, K40_VMGEN_IPA, K40_VMGEN_VSPI, K40BootSummary, K40Stage2Spec,
        K41_HVC_ARM_SSTEP, K41_HVC_DONE, K41_STACK_IPA, K41_WATCH_INIT, K41_WATCH_IPA,
        K41_WATCH_MAGIC, K41BootSummary, K41Stage2Spec, K42_DATA_IPA, K42_HVC_DONE,
        K42_SHADOW_TTBR0, K42_STACK_IPA, K42_TAIL_CANARY, K42BootSummary, K43_ACTLR_PROBE,
        K43_DC_CISW_ARG, K43_HVC_DONE, K43_TLBI_VA_ARG, K43BootSummary, K44_HVC_DONE,
        K44_VMMIO_IPA, K44_VMMIO_SIZE, K44BootSummary, K44MmioBank, K45_HVC_DONE, K45BootSummary,
        K45PsciAction, K46_HVC_DONE, K46_HVC_VCPU1_READY, K46_PHYS_SGI_0TO1, K46_PHYS_SGI_1TO0,
        K46_VGICD_IPA, K46_VGICD_SGIR_OFFSET, K46_VMPIDR_CPU0, K46_VMPIDR_CPU1, K46BootSummary,
        K47_HVC_VMA_DONE, K47_HVC_VMA_YIELD, K47_HVC_VMB_DONE, K47_VMA_LOWER_PRIO5,
        K47_VMA_LOWER_VSPI, K47_VMA_PMR, K47_VMA_PRIO5, K47_VMA_VSPI, K47_VMB_PRIO5, K47_VMB_VSPI,
        K47BootSummary, K47VgicCtx, K48_GUEST_CID, K48_HOST_BUF_ALLOC, K48_HOST_CID, K48_HVC_DONE,
        K48_OVERFLOW_LEN, K48_SPOOF_CID, K48_STREAM_PAYLOAD, K48_VIRTIO_DEV_VSOCK,
        K48_VIRTIO_VSOCK_IPA, K48_VIRTIO_VSOCK_IRQ_ID, K48_VIRTIO_VSOCK_SIZE, K48_VIRTQ_SIZE,
        K48_VSOCK_HDR_LEN, K48BootSummary, K48VirtioVsockDev, K49_BALLOON_TARGET_IPA, K49_DMA_IPA,
        K49_FAULT_SENTINEL, K49_HVC_DONE, K49_POST_DEFLATE_MAGIC, K49_ROGUE_PFN, K49_SECRET_CANARY,
        K49_STACK_IPA, K49_TARGET_PFN, K49_VIRTIO_BALLOON_IPA, K49_VIRTIO_BALLOON_IRQ_ID,
        K49_VIRTIO_BALLOON_SIZE, K49_VIRTIO_DEV_BALLOON, K49_VIRTQ_SIZE, K49BalloonAction,
        K49BootSummary, K49Stage2Spec, K49VirtioBalloonDev, K50_DMA_IPA, K50_FUSE_IN_HDR_LEN,
        K50_FUSE_OUT_HDR_LEN, K50_HVC_DONE, K50_RO_FILE_DATA, K50_RO_FILE_NAME, K50_RO_NODEID,
        K50_ROOT_NODEID, K50_STACK_IPA, K50_TRAV_FILE_NAME, K50_VIRTIO_DEV_FS, K50_VIRTIO_FS_IPA,
        K50_VIRTIO_FS_IRQ_ID, K50_VIRTIO_FS_SIZE, K50_VIRTQ_SIZE, K50BootSummary, K50Stage2Spec,
        K50VirtioFsDev, K51_CLEAN_PAYLOAD, K51_CTRL_HDR_LEN, K51_DIRTY_PAYLOAD, K51_FLOOD_LEN,
        K51_HVC_DONE, K51_MAX_PORTS, K51_VIRTIO_CON_IPA, K51_VIRTIO_CON_IRQ_ID,
        K51_VIRTIO_CON_SIZE, K51_VIRTIO_DEV_CONSOLE, K51_VIRTQ_SIZE, K51BootSummary,
        K51VirtioConsoleDev, K52_DATA_IPA, K52_DATA_POST, K52_HVC_CHECKPOINT, K52_HVC_DONE,
        K52_STACK_IPA, K52_VMGEN_IPA, K52_VMGEN_VSPI, K52BootSummary, K52Stage2Spec,
        K53_ALLOW_DST_IP, K53_ALLOW_DST_PORT, K53_ECHO_PAYLOAD, K53_ETHERTYPE_IPV4,
        K53_ETHERTYPE_VLAN, K53_GUEST_IP, K53_GUEST_MAC, K53_GW_MAC, K53_HVC_DONE, K53_IMDS_IP,
        K53_NET_MTU, K53_NET_STATUS_LINK_UP, K53_SPOOF_IP, K53_SPOOF_MAC, K53_SRC_PORT,
        K53_VIRTIO_DEV_NET, K53_VIRTIO_NET_IPA, K53_VIRTIO_NET_IRQ_ID, K53_VIRTIO_NET_SIZE,
        K53_VIRTQ_SIZE, K53BootSummary, K53FrameSpec, K53NetVerdict, K53VirtioNetDev,
        K54_EVICT_TOKEN, K54_HVC_BYPASS, K54_PAGE0_IPA, K54_PAGE0_MUT, K54_PAGE0_WORD0,
        K54_PAGE0_WORD1, K54_PAGE1_WORD0, K54_PAGE2_IPA, K54_PAGE2_WORD0, K54_SNAP_PAGES,
        K54_STACK_IPA, K54_TAIL_CANARY, K54BootSummary, K54DemandPager, K54FaultAction,
        K54Stage2Spec, KernelLayout, MAIR_EL1_VALUE, MDCR_EL2_TDA, MDCR_EL2_TDE, MDCR_EL2_TPM,
        MDCR_EL2_TPMCR, MDSCR_EL1_KDE, MDSCR_EL1_MDE, MDSCR_EL1_SS, PAGE_SIZE, PCI_CAP_ID_MSIX,
        PCI_CAP_ID_VNDR, PCI_CAP_PTR_OFFSET, PCI_CMD_BME_BIT, PCI_CMD_INTX_DISABLE_BIT,
        PCI_CMD_MEM_BIT, PCI_CMD_OFFSET, PCI_DEV_GPEX_HOST, PCI_MSIX_CTRL_ENABLE_BIT,
        PCI_MSIX_CTRL_FMASK_BIT, PCI_STATUS_CAP_LIST_BIT, PCI_VENDOR_REDHAT, PCIE_MMIO_BAR_BASE,
        PCIE_MSIX_BAR_BASE, PL011_BASE, PL011_DR, PL011_FR, PL011_FR_TXFF, PL031_BASE,
        PL031_PERIPH_ID0, PL031_RTC_ICFGR_EDGE_BIT, PL031_RTC_IRQ, PL031_RTC_IRQ_BIT, PL031_RTCDR,
        PL031_RTCICR, PL031_RTCIMSC, PL031_RTCMIS, PL031_RTCMR, PSCI_0_2_FN_CPU_OFF,
        PSCI_0_2_FN_SYSTEM_OFF, PSCI_0_2_FN_VERSION, PSCI_0_2_FN64_AFFINITY_INFO,
        PSCI_0_2_FN64_CPU_ON, PSCI_0_2_FN64_CPU_SUSPEND, PSCI_1_0_FN_FEATURES, PSCI_AFFINITY_OFF,
        PSCI_RET_INVALID_ADDRESS, PSCI_RET_SUCCESS, PSCI_VERSION_0_2, PSCI_VERSION_1_0, PageTable,
        PciMsixCap, PhysFrameAllocator, RAM_L2_BASE, RAM_L2_SIZE, SCTLR_C, SCTLR_I, SCTLR_M,
        SCTLR_WXN, SGI_IPI_INTID, SMMU_BASE, SMMU_CERROR_ILL, SMMU_CMDQ_BASE, SMMU_CMDQ_CONS,
        SMMU_CMDQ_PROD, SMMU_CMDQ_SYNC_ICFGR_EDGE_BIT, SMMU_CMDQ_SYNC_IRQ, SMMU_CMDQ_SYNC_IRQ_BIT,
        SMMU_CR0, SMMU_CR0_ENABLE_MASK, SMMU_CR0ACK, SMMU_CR1, SMMU_CR1_ISH_WB, SMMU_EVENTQ_BASE,
        SMMU_EVENTQ_CONS, SMMU_EVENTQ_ICFGR_EDGE_BIT, SMMU_EVENTQ_IRQ, SMMU_EVENTQ_IRQ_BIT,
        SMMU_EVENTQ_PROD, SMMU_EVT_F_PERMISSION, SMMU_EVT_F_TRANSLATION, SMMU_GBPA,
        SMMU_GBPA_ABORT, SMMU_GBPA_UPDATE, SMMU_GERROR, SMMU_GERROR_CMDQ_ERR,
        SMMU_GERROR_ICFGR_EDGE_BIT, SMMU_GERROR_IRQ, SMMU_GERROR_IRQ_BIT, SMMU_GERRORN, SMMU_IDR0,
        SMMU_IDR5, SMMU_IIDR, SMMU_IRQ_CTRL, SMMU_IRQ_CTRL_MASK, SMMU_IRQ_CTRLACK,
        SMMU_QUEUE_LOG2SIZE, SMMU_STE_ABORT_W0, SMMU_STE_COUNT, SMMU_STRTAB_BASE,
        SMMU_STRTAB_BASE_CFG, SMMU_STRTAB_LOG2SIZE, SMMU_STRTAB_SPLIT_6, SPSR_D_BIT,
        SPSR_EL0T_DAIF_MASKED, SPSR_EL0T_IRQ_ENABLED, SPSR_EL2_EL1H_DAIF,
        SPSR_EL2_EL1H_DEBUG_UNMASKED, SPSR_SS_BIT, SmmuCd, SmmuCmd, SmmuEvent, SmmuSte,
        TCR_EL1_VALUE, TCR_EL2_VALUE, TIMER_PPI_INTID, TtasLock, VIRTIO_BLK_S_OK, VIRTIO_BLK_T_IN,
        VIRTIO_BLK_T_OUT, VIRTIO_CON_DEVICE_READY, VIRTIO_CON_PORT_ADD, VIRTIO_CON_PORT_OPEN,
        VIRTIO_CON_PORT_REMOVE, VIRTIO_F_ACCESS_PLATFORM_WORD1_BIT, VIRTIO_F_VERSION_1_WORD1_BIT,
        VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_PCI_COMMON_DF, VIRTIO_PCI_COMMON_DFSELECT,
        VIRTIO_PCI_COMMON_GF, VIRTIO_PCI_COMMON_GFSELECT, VIRTIO_PCI_COMMON_Q_AVAILHI,
        VIRTIO_PCI_COMMON_Q_AVAILLO, VIRTIO_PCI_COMMON_Q_DESCHI, VIRTIO_PCI_COMMON_Q_DESCLO,
        VIRTIO_PCI_COMMON_Q_ENABLE, VIRTIO_PCI_COMMON_Q_NOTIFY_OFF, VIRTIO_PCI_COMMON_Q_SELECT,
        VIRTIO_PCI_COMMON_Q_SIZE, VIRTIO_PCI_COMMON_Q_USEDHI, VIRTIO_PCI_COMMON_Q_USEDLO,
        VIRTIO_PCI_COMMON_STATUS, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER,
        VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FEATURES_OK, VIRTIO_VSOCK_OP_REQUEST,
        VIRTIO_VSOCK_OP_RESPONSE, VIRTIO_VSOCK_OP_RST, VIRTIO_VSOCK_OP_RW,
        VIRTIO_VSOCK_TYPE_STREAM, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE, VTCR_EL2_K7,
        VTIMER_PPI_INTID, VirtioBlkReqHeader, VirtioConsoleCtrl, VirtioPciCaps, VirtioVsockHdr,
        VirtqDesc, VirtqUsedElem, build_domain_tables, build_k14_guest_s1_tables,
        build_k15_guest_s1_tables, build_k18_guest_dtb, build_stage1_el2_tables,
        build_stage1_smmu_dma_iova, build_stage1_smmu_dma_iova_pair, build_stage1_tables,
        build_stage2_app_no_pcie, build_stage2_identity, build_stage2_k11, build_stage2_k14,
        build_stage2_k20_ro, build_stage2_k33_measured, build_stage2_k35_cow,
        build_stage2_k39_shootdown, build_stage2_k40_vmgen, build_stage2_k41_debug,
        build_stage2_k49_balloon, build_stage2_k50_fs, build_stage2_k52_snap,
        build_stage2_k54_pager, build_stage2_smmu_l3_msi, build_stage2_smmu_l3_strict,
        build_stage2_vmid, decode_current_el, decode_dczid_block_bytes, decode_esr_ec,
        decode_hpfar_ipa, decode_k41_brk_imm, decode_k44_mmio_trap, decode_mpidr_aff0,
        decode_s2_mmio_trap, decode_sysreg_trap, device_l1_block, enforce_k37_sctlr_wxn,
        format_k1_line, format_k2_line, format_k3_line, format_k4_line, format_k5_line,
        format_k6_line, format_k7_line, format_k8_line, format_k9_line, format_k10_line,
        format_k11_line, format_k12_line, format_k13_line, format_k14_line, format_k15_line,
        format_k16_line, format_k17_line, format_k18_line, format_k19_line, format_k20_line,
        format_k21_line, format_k22_line, format_k23_line, format_k24_line, format_k25_line,
        format_k26_line, format_k27_line, format_k28_line, format_k29_line, format_k30_line,
        format_k31_line, format_k32_line, format_k33_line, format_k34_line, format_k35_line,
        format_k36_line, format_k37_line, format_k38_line, format_k39_line, format_k40_line,
        format_k41_line, format_k42_line, format_k43_line, format_k44_line, format_k45_line,
        format_k46_line, format_k47_line, format_k48_line, format_k49_line, format_k50_line,
        format_k51_line, format_k52_line, format_k53_line, format_k54_line, gicd_sgir_target_cpu,
        gich_all_lrs_empty, gich_lr_offset, gich_lr_pending, gich_lr_pending_eoi, gich_lr_state,
        gich_vtr_list_regs, gicv2m_base_spi, gicv2m_spi_valid, is_expected_k1_svc,
        is_expected_k3_ro_write_fault, is_expected_k4_el0_iso_fault, is_expected_k6_el0_uxn_fault,
        is_k4_el0_svc, is_k7_hvc, is_k7_s2_data_abort, is_k11_s2_xn_fault, is_k11_trapped_wfi,
        is_k20_s2_ro_write_fault, is_k33_s2_l3_ro_write_fault, is_k36_fp_simd_trap,
        is_k37_smc_trap, is_k39_s2_l3_unmap_read_fault, is_k41_breakpoint_trap,
        is_k41_softstep_trap, is_k41_store_watchpoint_trap, is_k43_trapped_wfe,
        is_k44_isv_zero_dabt, is_virtio_rng_pci, k16_dma_range_allowed, k16_rng_entropy_block,
        k18_psci_dispatch, k33_ct_eq_32, k33_measure_guest_image, k34_migration_cpus_valid,
        k34_vmpidr_matches, k35_cow_budget_allows, k36_fp_lanes_match, k38_pack_irq_order,
        k39_tlbi_ipas2_arg, k40_vmgenid_for_epoch, k45_psci_dispatch, k46_route_vgicd_sgir,
        k52_seal_snapshot, k52_verify_snapshot, k53_build_net_frame, k54_hash_page,
        k54_ipa_to_slot, l3_el0_code_desc, l3_el0_data_desc, l3_page_desc, parse_k18_fdt_summary,
        pci_bar_offset, pcie_ecam_addr, pcie_intx_gic_irq, pcie_requester_id,
        pl031_periph_id_valid, run_k1_abi_selftest, run_k3_ring0_selftest, run_k4_ring0_selftest,
        run_k5_live_svc_audit, s2_l3_page, sanitize_k19_id_aa64pfr0, smmu_caps_valid,
        smmu_cmdq_cerror, smmu_cmdq_cons_index, smmu_gerror_active, smmu_iidr_is_arm,
        smmu_irq_ctrl_acked, smmu_l1std_valid, smmu_queue_base, smmu_queue_slot, smmu_strtab_base,
        smmu_strtab_cfg_2level, smmu_supports_2level_strtab, timer_countdown_ticks,
        ttbr0_with_asid, validate_k17_blk_chain, verify_virtual_counter_window, vttbr_with_vmid,
        write_banner,
    };

    #[repr(transparent)]
    struct PageTableCell(UnsafeCell<PageTable>);

    // SAFETY: Stage-1 page tables are mutated exclusively on CPU 0 before enabling `SCTLR_EL1.M`.
    unsafe impl Sync for PageTableCell {}

    static L1_TABLE: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L2_TABLE: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L3_TABLE: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L1_DOM_A: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L2_DOM_A: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L3_DOM_A: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L1_DOM_B: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L2_DOM_B: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L3_DOM_B: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L1_STAGE2: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L2_STAGE2_A: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L1_STAGE2_B: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L2_STAGE2_B: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));

    #[repr(transparent)]
    struct K6IpcCell(UnsafeCell<Option<K6IpcState>>);

    // SAFETY: `K6_IPC` is accessed exclusively on single-core EL1/EL2 in K6/K12/K25, and
    // serialized by `K9_LOCK` across dual-core `EL2` in K29.
    unsafe impl Sync for K6IpcCell {}

    static K6_IPC: K6IpcCell = K6IpcCell(UnsafeCell::new(None));

    #[repr(transparent)]
    struct K9CounterCell(UnsafeCell<u64>);

    // SAFETY: `K9_COUNTER` is mutated exclusively while holding `K9_LOCK` across both cores.
    unsafe impl Sync for K9CounterCell {}

    static K9_LOCK: TtasLock = TtasLock::new();
    static K9_COUNTER: K9CounterCell = K9CounterCell(UnsafeCell::new(0));

    #[repr(transparent)]
    struct K15VirtioCell(UnsafeCell<K15VirtioMmioDev>);

    // SAFETY: `K15_VIRTIO` is accessed exclusively on single-core `EL2` during K15 execution.
    unsafe impl Sync for K15VirtioCell {}

    static K15_VIRTIO: K15VirtioCell = K15VirtioCell(UnsafeCell::new(K15VirtioMmioDev::new()));

    #[repr(transparent)]
    struct K16VirtioCell(UnsafeCell<K16VirtioRngDev>);

    // SAFETY: `K16_VIRTIO` is accessed exclusively on single-core `EL2` during K16 execution.
    unsafe impl Sync for K16VirtioCell {}

    static K16_VIRTIO: K16VirtioCell =
        K16VirtioCell(UnsafeCell::new(K16VirtioRngDev::new(0, 0, 0, 0)));

    #[repr(transparent)]
    struct K17VirtioCell(UnsafeCell<K17VirtioBlkDev>);

    // SAFETY: `K17_VIRTIO` is accessed exclusively on single-core `EL2` during K17 execution.
    unsafe impl Sync for K17VirtioCell {}

    static K17_VIRTIO: K17VirtioCell =
        K17VirtioCell(UnsafeCell::new(K17VirtioBlkDev::new(0, 0, 0, 0)));

    #[repr(transparent)]
    struct K18VuartCell(UnsafeCell<K18VirtualUart>);

    // SAFETY: `K18_VUART` is accessed exclusively on single-core `EL2` during K18 execution.
    unsafe impl Sync for K18VuartCell {}

    static K18_VUART: K18VuartCell = K18VuartCell(UnsafeCell::new(K18VirtualUart::new()));
    static K18_PSCI_VER_SEEN: AtomicBool = AtomicBool::new(false);
    static K18_PSCI_FEAT_CALLS: AtomicU32 = AtomicU32::new(0);
    static K18_PSCI_OFF_SEEN: AtomicBool = AtomicBool::new(false);

    #[repr(transparent)]
    struct K19VgicdCell(UnsafeCell<K19VirtualGicd>);

    // SAFETY: `K19_VGICD` is accessed exclusively on single-core `EL2` during K19 execution.
    unsafe impl Sync for K19VgicdCell {}

    static K19_VGICD: K19VgicdCell = K19VgicdCell(UnsafeCell::new(K19VirtualGicd::new()));
    static K19_TID3_TRAP_SEEN: AtomicBool = AtomicBool::new(false);
    static K20_VTIMER_FWD_SEEN: AtomicBool = AtomicBool::new(false);
    static K24_ISR_MMIO_ADDR: AtomicU64 = AtomicU64::new(0);
    static K24_PCIE_IRQ_FWD_SEEN: AtomicBool = AtomicBool::new(false);
    static K25_CRASH_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static K25_IPC_DIGEST: AtomicU64 = AtomicU64::new(0);
    static K27_QUEUES_PA: AtomicU64 = AtomicU64::new(0);
    static K27_TARGET_PA: AtomicU64 = AtomicU64::new(0);
    static K27_SMMU_IRQ_ID: AtomicU32 = AtomicU32::new(0);
    static K27_SMMU_FAULT_CODE: AtomicU32 = AtomicU32::new(0);
    static K27_SMMU_FAULT_OK: AtomicBool = AtomicBool::new(false);
    static K28_SYNC_IRQ_SEEN: AtomicBool = AtomicBool::new(false);
    static K28_SYNC_IRQ_ID: AtomicU32 = AtomicU32::new(0);
    static K28_MSIX_FWD_SEEN: AtomicBool = AtomicBool::new(false);
    static K29_CPU1_ONLINE: AtomicBool = AtomicBool::new(false);
    static K29_CPU1_MMU_OK: AtomicBool = AtomicBool::new(false);
    static K29_CPU1_EL: AtomicU32 = AtomicU32::new(0);
    static K29_CPU1_MPIDR: AtomicU32 = AtomicU32::new(0);
    static K29_APP_GUEST_STACK: AtomicU64 = AtomicU64::new(0);
    static K29_APP_CAP_RX: AtomicU64 = AtomicU64::new(0);
    static K29_APP_READY: AtomicBool = AtomicBool::new(false);
    static K29_APP_IPI_FWD_SEEN: AtomicBool = AtomicBool::new(false);
    static K29_APP_LR_CLEAN: AtomicBool = AtomicBool::new(false);
    static K29_BAR_ISO_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static K29_IPC_DIGEST: AtomicU64 = AtomicU64::new(0);
    static K29_CPU1_VM_RET: AtomicU64 = AtomicU64::new(0);
    static K29_CPU1_DONE: AtomicBool = AtomicBool::new(false);
    static K30_GERROR_IRQ_SEEN: AtomicBool = AtomicBool::new(false);
    static K30_GERROR_IRQ_ID: AtomicU32 = AtomicU32::new(0);
    static K30_GERROR_ACTIVE: AtomicU32 = AtomicU32::new(0);
    #[repr(C, align(16))]
    struct K32VCpuCell(UnsafeCell<K32VCpuCtx>);

    // SAFETY: Single-core `EL2` scheduler exclusively owns `K32_VCPUS` during K32.
    // During K34, `K34_MIGRATE_CTX` ownership transfers under `K9_LOCK` plus `K34_MIGRATE_READY`
    // Acquire/Release ordering and `SGI #3` so only one physical core accesses it at a time.
    unsafe impl Sync for K32VCpuCell {}

    static K32_VCPUS: [K32VCpuCell; 2] = [
        K32VCpuCell(UnsafeCell::new(K32VCpuCtx::EMPTY)),
        K32VCpuCell(UnsafeCell::new(K32VCpuCtx::EMPTY)),
    ];
    static K34_MIGRATE_CTX: K32VCpuCell = K32VCpuCell(UnsafeCell::new(K32VCpuCtx::EMPTY));
    static K32_CUR_VCPU: AtomicU32 = AtomicU32::new(0);
    static K32_DONE_MASK: AtomicU32 = AtomicU32::new(0);
    static K32_TICK_COUNTS: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
    static K32_EXTENSIONS: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
    static K32_SWITCHES: AtomicU32 = AtomicU32::new(0);
    static K32_TOTAL_TICKS: AtomicU32 = AtomicU32::new(0);
    static K32_QUANTUM_TICKS: AtomicU64 = AtomicU64::new(0);
    static K32_VMID_ISO_FAULT: AtomicBool = AtomicBool::new(false);
    static K32_VM_CTX_OK: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];
    static K32_VM_PROGRESS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
    static K32_VM_A_SECRET_OK: AtomicBool = AtomicBool::new(false);
    static K32_UNEXPECTED_TRAP: AtomicBool = AtomicBool::new(false);
    static K33_GUEST_RAN: AtomicBool = AtomicBool::new(false);
    static K33_GUEST_WITNESS_OK: AtomicBool = AtomicBool::new(false);
    static K33_CODE_RO_FAULT: AtomicBool = AtomicBool::new(false);
    static K33_RTC_IRQ_SEEN: AtomicBool = AtomicBool::new(false);
    static K33_RTC_IRQ_ID: AtomicU32 = AtomicU32::new(0);
    static K33_RTC_MIS_OK: AtomicBool = AtomicBool::new(false);
    static K34_CPU1_ONLINE: AtomicBool = AtomicBool::new(false);
    static K34_CPU1_MMU_OK: AtomicBool = AtomicBool::new(false);
    static K34_CPU1_EL: AtomicU32 = AtomicU32::new(0);
    static K34_CPU1_MPIDR: AtomicU32 = AtomicU32::new(0);
    static K34_CPU1_SGI_SEEN: AtomicBool = AtomicBool::new(false);
    static K34_CPU1_SGI_ID: AtomicU32 = AtomicU32::new(0);
    static K34_MIGRATE_READY: AtomicBool = AtomicBool::new(false);
    static K34_ABORT: AtomicBool = AtomicBool::new(false);
    static K34_PREEMPT_SEEN: AtomicBool = AtomicBool::new(false);
    static K34_PREEMPT_CPU: AtomicU32 = AtomicU32::new(u32::MAX);
    static K34_FINISH_CPU: AtomicU32 = AtomicU32::new(u32::MAX);
    static K34_GUEST_DONE: AtomicBool = AtomicBool::new(false);
    static K34_CTX_OK: AtomicBool = AtomicBool::new(false);
    static K34_SECRET_OK: AtomicBool = AtomicBool::new(false);
    static K34_VMPIDR_OK: AtomicBool = AtomicBool::new(false);
    static K34_UNEXPECTED_TRAP: AtomicBool = AtomicBool::new(false);
    static K34_CPU1_DONE: AtomicBool = AtomicBool::new(false);
    static K35_COW_ARMED: AtomicBool = AtomicBool::new(false);
    static K35_BASE_PA: AtomicU64 = AtomicU64::new(0);
    static K35_COW_PA: AtomicU64 = AtomicU64::new(0);
    static K35_COW_FAULTS: AtomicU32 = AtomicU32::new(0);
    static K35_COW_PROMOTED: AtomicBool = AtomicBool::new(false);
    static K35_BRANCH_RW_OK: AtomicBool = AtomicBool::new(false);
    static K35_BUDGET_DENY: AtomicBool = AtomicBool::new(false);
    static K35_PARENT_VERIFY_OK: AtomicBool = AtomicBool::new(false);
    #[repr(C, align(16))]
    struct K36FpCell(UnsafeCell<K36FpCtx>);

    // SAFETY: Single-core `EL2` exclusively owns `K36_FP_CTX` while K36 runs.
    unsafe impl Sync for K36FpCell {}

    static K36_FP_CTX: [K36FpCell; 2] = [
        K36FpCell(UnsafeCell::new(K36FpCtx::EMPTY)),
        K36FpCell(UnsafeCell::new(K36FpCtx::EMPTY)),
    ];
    static K36_TFP_TRAPS: AtomicU32 = AtomicU32::new(0);
    static K36_UNEXPECTED_TRAP: AtomicBool = AtomicBool::new(false);
    static K37_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K37_SMC_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K37_PMU_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K37_DBG_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K37_TVM_ENFORCED: AtomicBool = AtomicBool::new(false);
    static K38_MAINT_IRQ_ID: AtomicU32 = AtomicU32::new(0);
    static K38_MAINT_COUNT: AtomicU32 = AtomicU32::new(0);
    static K38_MAINT_MISR: AtomicU32 = AtomicU32::new(0);
    static K38_MAINT_EISR0: AtomicU32 = AtomicU32::new(0);
    static K38_REFILL_PENDING: AtomicBool = AtomicBool::new(false);
    static K38_REFILL_DONE: AtomicBool = AtomicBool::new(false);
    static K38_GUEST_ORDER: AtomicU64 = AtomicU64::new(0);
    static K38_GUEST_COUNT: AtomicU32 = AtomicU32::new(0);
    static K39_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K39_CPU1_ONLINE: AtomicBool = AtomicBool::new(false);
    static K39_CPU1_MMU_OK: AtomicBool = AtomicBool::new(false);
    static K39_CPU1_EL: AtomicU32 = AtomicU32::new(0);
    static K39_CPU1_MPIDR: AtomicU32 = AtomicU32::new(0);
    static K39_CPU1_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K39_CPU1_DONE: AtomicBool = AtomicBool::new(false);
    static K39_RO_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static K39_RO_FAULT_CPU: AtomicU32 = AtomicU32::new(u32::MAX);
    static K39_UNMAP_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static K39_UNMAP_FAULT_CPU: AtomicU32 = AtomicU32::new(u32::MAX);
    static K39_UNEXPECTED_TRAP: AtomicBool = AtomicBool::new(false);
    static K40_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K40_VMGEN_PA: AtomicU64 = AtomicU64::new(0);
    static K40_VFIQ_SEEN: AtomicBool = AtomicBool::new(false);
    static K40_VSERROR_SEEN: AtomicBool = AtomicBool::new(false);
    static K40_VMGEN_BUMPED: AtomicBool = AtomicBool::new(false);
    static K40_VMGEN_RO_FAULT: AtomicBool = AtomicBool::new(false);
    static K40_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K40_GUEST_SERR_EC: AtomicU32 = AtomicU32::new(0);
    static K40_GUEST_VMGEN_IRQ: AtomicU32 = AtomicU32::new(0);
    static K41_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K41_BPT_SEEN: AtomicBool = AtomicBool::new(false);
    static K41_BPT_PC_OK: AtomicBool = AtomicBool::new(false);
    static K41_WPT_COUNT: AtomicU32 = AtomicU32::new(0);
    static K41_WPT_FAR_OK: AtomicBool = AtomicBool::new(false);
    static K41_SSTEP_START_PC: AtomicU64 = AtomicU64::new(0);
    static K41_SSTEP_SEEN: AtomicBool = AtomicBool::new(false);
    static K41_SSTEP_PC_OK: AtomicBool = AtomicBool::new(false);
    static K41_BRK_IMM_SEEN: AtomicU32 = AtomicU32::new(0);
    static K41_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K42_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K42_DATA_PA: AtomicU64 = AtomicU64::new(0);
    static K42_DCZVA_BYTES: AtomicU32 = AtomicU32::new(0);
    static K42_TRVM_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K42_TDZ_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K42_TPC_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K42_TPU_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K42_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K43_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K43_TWE_COUNT: AtomicU32 = AtomicU32::new(0);
    static K43_TTLB_VMALL_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K43_TTLB_VA_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K43_TSW_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K43_TACR_WR_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K43_TACR_RD_TRAPPED: AtomicBool = AtomicBool::new(false);
    static K43_GUEST_OK: AtomicBool = AtomicBool::new(false);
    struct K44BankCell(UnsafeCell<K44MmioBank>);

    // SAFETY: Single-core `EL2` exclusively owns `K44_BANK` while K44 runs.
    unsafe impl Sync for K44BankCell {}

    static K44_BANK: K44BankCell = K44BankCell(UnsafeCell::new(K44MmioBank::EMPTY));
    static K44_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K44_WR_WIDTH_MASK: AtomicU32 = AtomicU32::new(0);
    static K44_RD_WIDTH_MASK: AtomicU32 = AtomicU32::new(0);
    static K44_SSE_MASK: AtomicU32 = AtomicU32::new(0);
    static K44_XZR_WR_SEEN: AtomicBool = AtomicBool::new(false);
    static K44_ISV0_REJECTED: AtomicBool = AtomicBool::new(false);
    static K44_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K45_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K45_PSCI_VER_OK: AtomicBool = AtomicBool::new(false);
    static K45_PSCI_FEAT_OK: AtomicBool = AtomicBool::new(false);
    static K45_STANDBY_IRQ: AtomicU32 = AtomicU32::new(0);
    static K45_PWRDN_WAKE_OK: AtomicBool = AtomicBool::new(false);
    static K45_BAD_EP_REJ: AtomicBool = AtomicBool::new(false);
    static K45_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K46_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K46_VCPU1_STACK_TOP: AtomicU64 = AtomicU64::new(0);
    static K46_CPU1_ONLINE: AtomicBool = AtomicBool::new(false);
    static K46_VCPU1_READY: AtomicBool = AtomicBool::new(false);
    static K46_CPU1_DONE: AtomicBool = AtomicBool::new(false);
    static K46_PENDING_VSGI_CPU1: AtomicU32 = AtomicU32::new(0);
    static K46_PENDING_VSGI_CPU0: AtomicU32 = AtomicU32::new(0);
    static K46_SGI_0TO1_FWD: AtomicBool = AtomicBool::new(false);
    static K46_SGI_1TO0_FWD: AtomicBool = AtomicBool::new(false);
    static K46_VCPU1_GOT_VSGI: AtomicU32 = AtomicU32::new(0);
    static K46_VCPU0_GOT_VSGI: AtomicU32 = AtomicU32::new(0);
    static K46_BAD_TGT_REJ: AtomicBool = AtomicBool::new(false);
    static K46_VCPU0_OK: AtomicBool = AtomicBool::new(false);
    static K46_VCPU1_OK: AtomicBool = AtomicBool::new(false);
    struct K47VgicCell(UnsafeCell<K47VgicCtx>);

    // SAFETY: Single-core `EL2` exclusively owns `K47_VMA_VGIC` while K47 runs.
    unsafe impl Sync for K47VgicCell {}

    static K47_VMA_VGIC: K47VgicCell = K47VgicCell(UnsafeCell::new(K47VgicCtx::EMPTY));
    static K47_VMA_YIELDED: AtomicBool = AtomicBool::new(false);
    static K47_VMA_ELR_EL2: AtomicU64 = AtomicU64::new(0);
    static K47_VMA_SPSR_EL2: AtomicU64 = AtomicU64::new(0);
    static K47_VMA_SP_EL1: AtomicU64 = AtomicU64::new(0);
    static K47_VMA_ELR_EL1: AtomicU64 = AtomicU64::new(0);
    static K47_VMA_SPSR_EL1: AtomicU64 = AtomicU64::new(0);
    static K47_VMA_IAR_WORD: AtomicU64 = AtomicU64::new(0);
    static K47_VMB_RESULT: AtomicU64 = AtomicU64::new(0);
    static K47_VMA_RESULT: AtomicU64 = AtomicU64::new(0);
    struct K48VsockCell(UnsafeCell<K48VirtioVsockDev>);

    // SAFETY: Single-core `EL2` exclusively owns `K48_VSOCK` while K48 runs.
    unsafe impl Sync for K48VsockCell {}

    static K48_VSOCK: K48VsockCell = K48VsockCell(UnsafeCell::new(K48VirtioVsockDev::new(0, 0)));
    static K48_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K48_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K48_DEV_ID_SEEN: AtomicU32 = AtomicU32::new(0);
    struct K49BalloonCell(UnsafeCell<K49VirtioBalloonDev>);

    // SAFETY: Single-core `EL2` exclusively owns `K49_BALLOON` while K49 runs.
    unsafe impl Sync for K49BalloonCell {}

    static K49_BALLOON: K49BalloonCell =
        K49BalloonCell(UnsafeCell::new(K49VirtioBalloonDev::new(0, 0, 0)));
    static K49_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K49_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K49_DEV_ID_SEEN: AtomicU32 = AtomicU32::new(0);
    static K49_INFLATE_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static K49_TARGET_PA: AtomicU64 = AtomicU64::new(0);
    static K49_DMA_PA: AtomicU64 = AtomicU64::new(0);
    struct K50FsCell(UnsafeCell<K50VirtioFsDev>);

    // SAFETY: Single-core `EL2` exclusively owns `K50_FS` while K50 runs.
    unsafe impl Sync for K50FsCell {}

    static K50_FS: K50FsCell = K50FsCell(UnsafeCell::new(K50VirtioFsDev::new(0, 0)));
    static K50_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K50_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K50_DEV_ID_SEEN: AtomicU32 = AtomicU32::new(0);
    static K50_DMA_PA: AtomicU64 = AtomicU64::new(0);
    struct K51ConCell(UnsafeCell<K51VirtioConsoleDev>);

    // SAFETY: Single-core `EL2` exclusively owns `K51_CON` while K51 runs.
    unsafe impl Sync for K51ConCell {}

    static K51_CON: K51ConCell = K51ConCell(UnsafeCell::new(K51VirtioConsoleDev::new(0, 0)));
    static K51_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K51_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K51_DEV_ID_SEEN: AtomicU32 = AtomicU32::new(0);
    static K51_DMA_PA: AtomicU64 = AtomicU64::new(0);
    static K52_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K52_CHECKPOINT_SEEN: AtomicBool = AtomicBool::new(false);
    static K52_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K52_VMGEN_IRQ_SEEN: AtomicU32 = AtomicU32::new(0);
    struct K53NetCell(UnsafeCell<K53VirtioNetDev>);

    // SAFETY: Single-core `EL2` exclusively owns `K53_NET` while K53 runs.
    unsafe impl Sync for K53NetCell {}

    static K53_NET: K53NetCell = K53NetCell(UnsafeCell::new(K53VirtioNetDev::new(0, 0)));
    static K53_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K53_GUEST_OK: AtomicBool = AtomicBool::new(false);
    static K53_DEV_ID_SEEN: AtomicU32 = AtomicU32::new(0);
    static K53_DMA_PA: AtomicU64 = AtomicU64::new(0);
    struct K54PagerCell(UnsafeCell<K54DemandPager>);

    // SAFETY: Single-core `EL2` exclusively owns `K54_PAGER` while K54 runs.
    unsafe impl Sync for K54PagerCell {}

    static K54_PAGER: K54PagerCell = K54PagerCell(UnsafeCell::new(K54DemandPager::new(
        [[0u8; 32]; K54_SNAP_PAGES],
    )));
    static K54_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K54_GUEST_PHASE12_OK: AtomicBool = AtomicBool::new(false);
    static K54_BYPASS_SEEN: AtomicBool = AtomicBool::new(false);
    static K54_SNAP0_PA: AtomicU64 = AtomicU64::new(0);
    static K54_SNAP1_PA: AtomicU64 = AtomicU64::new(0);
    static K54_SNAP2_PA: AtomicU64 = AtomicU64::new(0);
    static K54_PRIV0_PA: AtomicU64 = AtomicU64::new(0);
    static K20_S2_RO_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static K20_PSCI_RESET_SEEN: AtomicBool = AtomicBool::new(false);

    #[unsafe(link_section = ".rodata")]
    static K3_RO_SENTINEL: u64 = K3_RO_SENTINEL_VALUE;

    static SVC_SEEN: AtomicBool = AtomicBool::new(false);
    static SVC_ESR: AtomicU64 = AtomicU64::new(0);
    static DABT_ARMED: AtomicBool = AtomicBool::new(false);
    static DABT_SEEN: AtomicBool = AtomicBool::new(false);
    static DABT_ESR: AtomicU64 = AtomicU64::new(0);
    static DABT_FAR: AtomicU64 = AtomicU64::new(0);
    static TIMER_IRQ_SEEN: AtomicBool = AtomicBool::new(false);
    static TIMER_IRQ_ID: AtomicU32 = AtomicU32::new(0);
    static EL0_SVC_SEEN: AtomicBool = AtomicBool::new(false);
    static EL0_ISO_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static EL0_EXITED: AtomicBool = AtomicBool::new(false);
    static K5_SVC_AUDIT_OK: AtomicBool = AtomicBool::new(false);
    static K5_PREEMPT_IRQ_SEEN: AtomicBool = AtomicBool::new(false);
    static K5_PREEMPT_IRQ_ID: AtomicU32 = AtomicU32::new(0);
    static K5_EXPECTED_XDOM_FAR: AtomicU64 = AtomicU64::new(0);
    static K5_XDOM_ISO_SEEN: AtomicBool = AtomicBool::new(false);
    static K6_EXPECTED_UXN_FAR: AtomicU64 = AtomicU64::new(0);
    static K6_UXN_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static K7_HVC_SEEN: AtomicBool = AtomicBool::new(false);
    static K7_S2_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static K7_GUEST_DONE: AtomicBool = AtomicBool::new(false);
    static K8_HVC_SEEN: AtomicBool = AtomicBool::new(false);
    static K8_ISO_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static K8_GUEST_DONE: AtomicBool = AtomicBool::new(false);
    static CPU1_ONLINE: AtomicBool = AtomicBool::new(false);
    static CPU1_MMU_OK: AtomicBool = AtomicBool::new(false);
    static CPU1_MPIDR: AtomicU32 = AtomicU32::new(0);
    static K9_IPI_MAILBOX: AtomicU64 = AtomicU64::new(0);
    static CPU1_IPI_SEEN: AtomicBool = AtomicBool::new(false);
    static CPU1_IPI_ID: AtomicU32 = AtomicU32::new(0);
    static CPU1_DONE: AtomicBool = AtomicBool::new(false);
    static K10_VDEV_REG: AtomicU64 = AtomicU64::new(0);
    static K10_VMMIO_WR_SEEN: AtomicBool = AtomicBool::new(false);
    static K10_VMMIO_RD_SEEN: AtomicBool = AtomicBool::new(false);
    static K10_VIRQ_EOI_SEEN: AtomicBool = AtomicBool::new(false);
    static K11_S2_XN_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static K11_WFI_TRAP_SEEN: AtomicBool = AtomicBool::new(false);
    static K11_VCNT_OK: AtomicBool = AtomicBool::new(false);
    static K11_EL2_CAP_OK: AtomicBool = AtomicBool::new(false);
    static K12_PREEMPT_IRQ_SEEN: AtomicBool = AtomicBool::new(false);
    static K12_PREEMPT_IRQ_ID: AtomicU32 = AtomicU32::new(0);
    static K13_ACTIVE: AtomicBool = AtomicBool::new(false);
    static K13_CPU1_ONLINE: AtomicBool = AtomicBool::new(false);
    static K13_CPU1_MMU_OK: AtomicBool = AtomicBool::new(false);
    static K13_CPU1_EL: AtomicU32 = AtomicU32::new(0);
    static K13_CPU1_MPIDR: AtomicU32 = AtomicU32::new(0);
    static K13_CPU1_GUEST_STACK: AtomicU64 = AtomicU64::new(0);
    static K13_START_PARALLEL: AtomicBool = AtomicBool::new(false);
    static K13_RENDEZVOUS: AtomicU32 = AtomicU32::new(0);
    static K13_ISO_FAULT_SEEN: AtomicBool = AtomicBool::new(false);
    static K13_CPU0_EXIT: AtomicBool = AtomicBool::new(false);
    static K13_CPU1_EXIT: AtomicBool = AtomicBool::new(false);
    static K13_CPU1_VM_RET: AtomicU64 = AtomicU64::new(0);
    static K13_CPU1_DONE: AtomicBool = AtomicBool::new(false);
    static K14_HPFAR_FAULT_SEEN: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" {
        static __k1_vectors: u8;
        static __k7_vectors: u8;
        static __k7_guest_el1: u8;
        static __k8_guest_a: u8;
        static __k8_guest_b: u8;
        static __k9_cpu1_entry: u8;
        static __k10_guest_el1: u8;
        static __k11_guest_el1: u8;
        static __k12_guest_a: u8;
        static __k12_guest_b: u8;
        static __k13_el2_cpu1_entry: u8;
        static __k13_guest_a: u8;
        static __k13_guest_b: u8;
        static __k14_guest_vectors: u8;
        static __k14_guest_el1: u8;
        static __k15_guest_vectors: u8;
        static __k15_guest_el1: u8;
        static __k15_el0_payload_start: u8;
        static __k15_el0_payload_end: u8;
        static __k16_guest_vectors: u8;
        static __k16_guest_el1: u8;
        static __k17_guest_el1: u8;
        static __k18_guest_el1: u8;
        static __k19_guest_el1: u8;
        static __k20_guest_el1: u8;
        static __k24_driver_vm_el1: u8;
        static __k25_drv_gen1_el1: u8;
        static __k25_drv_gen2_el1: u8;
        static __k27_rogue_drv_el1: u8;
        static __k28_msix_drv_el1: u8;
        static __k29_el2_cpu1_entry: u8;
        static __k29_drv_vm_el1: u8;
        static __k29_app_vm_el1: u8;
        static __k32_vectors: u8;
        static __k32_vm_a: u8;
        static __k32_vm_b: u8;
        static __k33_measured_guest_start: u8;
        static __k33_measured_guest_end: u8;
        static __k34_vectors: u8;
        static __k34_el2_cpu1_entry: u8;
        static __k34_migrating_guest: u8;
        static __k35_branch_a_el1: u8;
        static __k35_parent_verify_el1: u8;
        static __k36_vectors: u8;
        static __k36_int_only_el1: u8;
        static __k36_vm_a_seed_el1: u8;
        static __k36_vm_b_probe_el1: u8;
        static __k36_vm_a_verify_el1: u8;
        static __k37_trapped_guest_el1: u8;
        static __k38_guest_vectors: u8;
        static __k38_guest_el1: u8;
        static __k39_el2_cpu1_entry: u8;
        static __k39_guest_cpu1_el1: u8;
        static __k40_guest_vectors: u8;
        static __k40_guest_el1: u8;
        static __k40_wedged_guest_el1: u8;
        static __k41_debug_guest_el1: u8;
        static __k41_bpt_target: u8;
        static __k41_sstep_insn: u8;
        static __k41_sstep_after: u8;
        static __k42_cache_traps_guest_el1: u8;
        static __k43_hcr_traps_guest_el1: u8;
        static __k44_mmio_guest_el1: u8;
        static __k45_psci_guest_el1: u8;
        static __k45_resume_entry: u8;
        static __k46_el2_cpu1_entry: u8;
        static __k46_vcpu0_el1: u8;
        static __k46_vcpu1_el1: u8;
        static __k47_vma_vectors: u8;
        static __k47_vma_el1: u8;
        static __k47_vmb_el1: u8;
        static __k48_vsock_guest_el1: u8;
        fn k48_poll_virq() -> u64;
        fn k48_mmio_rd(mmio: u64, off: u64) -> u32;
        fn k48_mmio_wr(mmio: u64, off: u64, val: u32);
        static __k49_balloon_guest_el1: u8;
        fn k49_probe_read_u64(addr: u64) -> u64;
        static __k50_fs_guest_el1: u8;
        static __k51_con_guest_el1: u8;
        static __k52_snap_guest_el1: u8;
        static __k53_net_guest_el1: u8;
        static __k54_pager_guest_el1: u8;
        static __text_start: u8;
        static __text_end: u8;
        static __rodata_end: u8;
        static __heap_frames_start: u8;
        static __heap_frames_end: u8;
        static __ram_end: u8;
        static __k4_el0_payload_start: u8;
        static __k4_el0_payload_end: u8;
        static __k5_dom_a_payload_start: u8;
        static __k5_dom_a_payload_end: u8;
        static __k5_dom_b_payload_start: u8;
        static __k5_dom_b_payload_end: u8;
        static __k6_dom_a_payload_start: u8;
        static __k6_dom_a_payload_end: u8;
        static __k6_dom_b_payload_start: u8;
        static __k6_dom_b_payload_end: u8;
        fn k4_enter_el0(code_va: u64, stack_top: u64, arg0: u64, probe_addr: u64, spsr: u64)
        -> u64;
        fn k7_enter_el1(code_ipa: u64, stack_top: u64, fault_ipa: u64, spsr: u64) -> u64;
        fn k12_enter_el1(code_ipa: u64, stack_top: u64, arg0: u64, arg1: u64, spsr: u64) -> u64;
        fn k32_enter_sched();
        fn k34_run_vcpu();
        fn k36_enter_el1_with_tfp(
            code_ipa: u64,
            stack_top: u64,
            arg0: u64,
            arg1: u64,
            spsr: u64,
            cptr: u64,
        ) -> u64;
        fn k36_fp_restore_tpidr();
    }

    global_asm!(
        r#"
        .section .text.boot, "ax"
        .global _start
        _start:
            adrp x0, __stack_top
            add x0, x0, :lo12:__stack_top
            mov sp, x0

            mrs x3, CurrentEL
            lsr x3, x3, #2
            cmp x3, #2
            b.eq 20f

            // Enable EL1 FP/SIMD access (CPACR_EL1.FPEN = 0b11).
            mov x0, #(3 << 20)
            msr cpacr_el1, x0
            isb
            b 21f
        20:
            msr cptr_el2, xzr
            isb
        21:

            adrp x1, __bss_start
            add x1, x1, :lo12:__bss_start
            adrp x2, __bss_end
            add x2, x2, :lo12:__bss_end
        1:
            cmp x1, x2
            b.hs 2f
            str xzr, [x1], #8
            b 1b
        2:
            bl kmain
        3:
            wfe
            b 3b

        .section .text.vectors, "ax"
        .balign 2048
        .global __k1_vectors
        __k1_vectors:
            // Current EL with SP0
            b __k1_sync_spx
            .balign 128
            b __k2_irq_spx
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            // Current EL with SPx
            .balign 128
            b __k1_sync_spx
            .balign 128
            b __k2_irq_spx
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            // Lower EL using AArch64
            .balign 128
            b __k4_sync_el0
            .balign 128
            b __k5_irq_el0
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            // Lower EL using AArch32
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .

        .section .text.vectors.el2, "ax"
        .balign 2048
        .global __k7_vectors
        __k7_vectors:
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_sync_spx
            .balign 128
            b __k28_el2_irq_spx
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_sync_el1
            .balign 128
            b __k12_irq_el1
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang

        .text
        __k7_hang:
            wfe
            b __k7_hang

        __k7_sync_spx:
            b __k7_hang

        __k28_el2_irq_spx:
            sub sp, sp, #176
            stp x0, x1, [sp, #0]
            stp x2, x3, [sp, #16]
            stp x4, x5, [sp, #32]
            stp x6, x7, [sp, #48]
            stp x8, x9, [sp, #64]
            stp x10, x11, [sp, #80]
            stp x12, x13, [sp, #96]
            stp x14, x15, [sp, #112]
            stp x16, x17, [sp, #128]
            stp x18, x19, [sp, #144]
            stp x29, x30, [sp, #160]
            bl k28_el2_self_irq_handler
            ldp x29, x30, [sp, #160]
            ldp x18, x19, [sp, #144]
            ldp x16, x17, [sp, #128]
            ldp x14, x15, [sp, #112]
            ldp x12, x13, [sp, #96]
            ldp x10, x11, [sp, #80]
            ldp x8, x9, [sp, #64]
            ldp x6, x7, [sp, #48]
            ldp x4, x5, [sp, #32]
            ldp x2, x3, [sp, #16]
            ldp x0, x1, [sp, #0]
            add sp, sp, #176
            eret

        __k7_sync_el1:
            sub sp, sp, #176
            stp x0, x1, [sp, #0]
            stp x2, x3, [sp, #16]
            stp x4, x5, [sp, #32]
            stp x6, x7, [sp, #48]
            stp x8, x9, [sp, #64]
            stp x10, x11, [sp, #80]
            stp x12, x13, [sp, #96]
            stp x14, x15, [sp, #112]
            stp x16, x17, [sp, #128]
            stp x18, x19, [sp, #144]
            stp x29, x30, [sp, #160]
            mrs x0, esr_el2
            mrs x1, far_el2
            mov x2, sp
            bl k7_el2_sync_handler
            cmp x0, #2
            b.eq __k7_el1_return
            cmp x0, #3
            b.ne 23f
            ldr x2, [sp, #168]
            msr elr_el2, x2
            b 22f
        23:
            cbz x0, 22f
            mrs x2, elr_el2
            add x2, x2, #4
            msr elr_el2, x2
        22:
            ldp x29, x30, [sp, #160]
            ldp x18, x19, [sp, #144]
            ldp x16, x17, [sp, #128]
            ldp x14, x15, [sp, #112]
            ldp x12, x13, [sp, #96]
            ldp x10, x11, [sp, #80]
            ldp x8, x9, [sp, #64]
            ldp x6, x7, [sp, #48]
            ldp x4, x5, [sp, #32]
            ldp x2, x3, [sp, #16]
            ldp x0, x1, [sp, #0]
            add sp, sp, #176
            eret

        __k7_el1_return:
            ldr x0, [sp, #0]
            mrs x9, mpidr_el1
            and x9, x9, #0xFF
            lsl x9, x9, #3
            adrp x10, __k7_saved_el2_sp
            add x10, x10, :lo12:__k7_saved_el2_sp
            add x9, x10, x9
            ldr x10, [x9]
            mov sp, x10
            ldp x29, x30, [sp, #80]
            ldp x27, x28, [sp, #64]
            ldp x25, x26, [sp, #48]
            ldp x23, x24, [sp, #32]
            ldp x21, x22, [sp, #16]
            ldp x19, x20, [sp, #0]
            add sp, sp, #96
            ret

        __k12_irq_el1:
            sub sp, sp, #176
            stp x0, x1, [sp, #0]
            stp x2, x3, [sp, #16]
            stp x4, x5, [sp, #32]
            stp x6, x7, [sp, #48]
            stp x8, x9, [sp, #64]
            stp x10, x11, [sp, #80]
            stp x12, x13, [sp, #96]
            stp x14, x15, [sp, #112]
            stp x16, x17, [sp, #128]
            stp x18, x19, [sp, #144]
            stp x29, x30, [sp, #160]
            bl k12_el2_irq_handler
            cbnz x0, __k7_el1_return
            ldp x29, x30, [sp, #160]
            ldp x18, x19, [sp, #144]
            ldp x16, x17, [sp, #128]
            ldp x14, x15, [sp, #112]
            ldp x12, x13, [sp, #96]
            ldp x10, x11, [sp, #80]
            ldp x8, x9, [sp, #64]
            ldp x6, x7, [sp, #48]
            ldp x4, x5, [sp, #32]
            ldp x2, x3, [sp, #16]
            ldp x0, x1, [sp, #0]
            add sp, sp, #176
            eret

        .global k12_enter_el1
        k12_enter_el1:
            sub sp, sp, #96
            stp x19, x20, [sp, #0]
            stp x21, x22, [sp, #16]
            stp x23, x24, [sp, #32]
            stp x25, x26, [sp, #48]
            stp x27, x28, [sp, #64]
            stp x29, x30, [sp, #80]
            mrs x9, mpidr_el1
            and x9, x9, #0xFF
            lsl x9, x9, #3
            adrp x10, __k7_saved_el2_sp
            add x10, x10, :lo12:__k7_saved_el2_sp
            add x9, x10, x9
            mov x10, sp
            str x10, [x9]
            msr elr_el2, x0
            msr sp_el1, x1
            msr spsr_el2, x4
            mov x0, x2
            mov x1, x3
            isb
            eret

        .global k7_enter_el1
        k7_enter_el1:
            sub sp, sp, #96
            stp x19, x20, [sp, #0]
            stp x21, x22, [sp, #16]
            stp x23, x24, [sp, #32]
            stp x25, x26, [sp, #48]
            stp x27, x28, [sp, #64]
            stp x29, x30, [sp, #80]
            mrs x9, mpidr_el1
            and x9, x9, #0xFF
            lsl x9, x9, #3
            adrp x10, __k7_saved_el2_sp
            add x10, x10, :lo12:__k7_saved_el2_sp
            add x9, x10, x9
            mov x10, sp
            str x10, [x9]
            msr elr_el2, x0
            msr sp_el1, x1
            msr spsr_el2, x3
            mov x1, x2
            mov x0, xzr
            isb
            eret

        .global __k7_guest_el1
        __k7_guest_el1:
            hvc #7
            ldr x0, [x1]
            hvc #8
            wfe
            b __k7_guest_el1

        .balign 2048
        __k10_guest_vectors:
            // Current EL with SP0
            b __k10_guest_hang
            .balign 128
            b __k10_guest_irq
            .balign 128
            b __k10_guest_hang
            .balign 128
            b __k10_guest_hang
            // Current EL with SPx
            .balign 128
            b __k10_guest_hang
            .balign 128
            b __k10_guest_irq
            .balign 128
            b __k10_guest_hang
            .balign 128
            b __k10_guest_hang
            // Lower EL using AArch64
            .balign 128
            b __k10_guest_hang
            .balign 128
            b __k10_guest_hang
            .balign 128
            b __k10_guest_hang
            .balign 128
            b __k10_guest_hang
            // Lower EL using AArch32
            .balign 128
            b __k10_guest_hang
            .balign 128
            b __k10_guest_hang
            .balign 128
            b __k10_guest_hang
            .balign 128
            b __k10_guest_hang

        __k10_guest_hang:
            wfe
            b __k10_guest_hang

        __k10_guest_irq:
            mov x3, #0x5251
            movk x3, #0x5649, lsl #16
            hvc #0x0a
            eret

        .global __k10_guest_el1
        __k10_guest_el1:
            adrp x0, __k10_guest_vectors
            add x0, x0, :lo12:__k10_guest_vectors
            msr vbar_el1, x0
            isb
            mov x0, #0x5631
            movk x0, #0x4d4e, lsl #16
            str w0, [x1]
            mov x2, xzr
            ldr w2, [x1]
            mov x3, xzr
            msr daifclr, #2
            isb
            nop
            msr daifset, #2
            isb
            orr x0, x3, x2, lsl #32
            hvc #8
            wfe
            b __k10_guest_el1

        .global __k11_guest_el1
        __k11_guest_el1:
            mov x2, #0x03C0
            movk x2, #0xD65F, lsl #16
            str w2, [x1]
            dsb ish
            isb
            blr x1
            wfi
            isb
            mrs x0, cntpct_el0
            isb
            mrs x1, cntvct_el0
            isb
            mrs x2, cntpct_el0
            hvc #0x0b
            hvc #8
            wfe
            b __k11_guest_el1

        .global __k12_guest_a
        __k12_guest_a:
            mov x4, x1
            hvc #0x0c
            mov x3, x0
            mov x0, x4
            hvc #0x0c
            orr x0, x0, x3, lsl #32
        1:
            b 1b

        .global __k12_guest_b
        __k12_guest_b:
            hvc #0x0d
            hvc #8
            wfe
            b __k12_guest_b

        .global __k8_guest_a
        __k8_guest_a:
            hvc #9
            mov x0, #0x4b38
            str x0, [x1]
            hvc #8
            wfe
            b __k8_guest_a

        .global __k8_guest_b
        __k8_guest_b:
            hvc #9
            ldr x0, [x1]
            hvc #8
            wfe
            b __k8_guest_b

        .text
        __k1_sync_spx:
            sub sp, sp, #176
            stp x0, x1, [sp, #0]
            stp x2, x3, [sp, #16]
            stp x4, x5, [sp, #32]
            stp x6, x7, [sp, #48]
            stp x8, x9, [sp, #64]
            stp x10, x11, [sp, #80]
            stp x12, x13, [sp, #96]
            stp x14, x15, [sp, #112]
            stp x16, x17, [sp, #128]
            stp x18, x19, [sp, #144]
            stp x29, x30, [sp, #160]
            mrs x0, esr_el1
            mrs x1, far_el1
            bl k1_sync_exception_handler
            cbz x0, 1f
            mrs x2, elr_el1
            add x2, x2, #4
            msr elr_el1, x2
        1:
            ldp x29, x30, [sp, #160]
            ldp x18, x19, [sp, #144]
            ldp x16, x17, [sp, #128]
            ldp x14, x15, [sp, #112]
            ldp x12, x13, [sp, #96]
            ldp x10, x11, [sp, #80]
            ldp x8, x9, [sp, #64]
            ldp x6, x7, [sp, #48]
            ldp x4, x5, [sp, #32]
            ldp x2, x3, [sp, #16]
            ldp x0, x1, [sp, #0]
            add sp, sp, #176
            eret

        __k2_irq_spx:
            sub sp, sp, #176
            stp x0, x1, [sp, #0]
            stp x2, x3, [sp, #16]
            stp x4, x5, [sp, #32]
            stp x6, x7, [sp, #48]
            stp x8, x9, [sp, #64]
            stp x10, x11, [sp, #80]
            stp x12, x13, [sp, #96]
            stp x14, x15, [sp, #112]
            stp x16, x17, [sp, #128]
            stp x18, x19, [sp, #144]
            stp x29, x30, [sp, #160]
            bl k2_irq_handler
            ldp x29, x30, [sp, #160]
            ldp x18, x19, [sp, #144]
            ldp x16, x17, [sp, #128]
            ldp x14, x15, [sp, #112]
            ldp x12, x13, [sp, #96]
            ldp x10, x11, [sp, #80]
            ldp x8, x9, [sp, #64]
            ldp x6, x7, [sp, #48]
            ldp x4, x5, [sp, #32]
            ldp x2, x3, [sp, #16]
            ldp x0, x1, [sp, #0]
            add sp, sp, #176
            eret

        .section .bss
        .balign 8
        __k4_saved_el1_sp:
            .quad 0
        .balign 8
        __k7_saved_el2_sp:
            .quad 0, 0

        .section .rodata
        .balign 4
        .global __k4_el0_payload_start
        .global __k4_el0_payload_end
        __k4_el0_payload_start:
            sub sp, sp, #16
            str x0, [sp]
            ldr x0, [sp]
            svc #0x10
            ldr x2, [x1]
            svc #0x11
        1:
            b 1b
        __k4_el0_payload_end:

        .balign 4
        .global __k5_dom_a_payload_start
        .global __k5_dom_a_payload_end
        __k5_dom_a_payload_start:
            sub sp, sp, #16
            str x0, [sp]
            svc #0x20
        1:
            b 1b
        __k5_dom_a_payload_end:

        .balign 4
        .global __k5_dom_b_payload_start
        .global __k5_dom_b_payload_end
        __k5_dom_b_payload_start:
            sub sp, sp, #16
            str x0, [sp]
            ldr x2, [x1]
            svc #0x11
        1:
            b 1b
        __k5_dom_b_payload_end:

        .balign 4
        .global __k6_dom_a_payload_start
        .global __k6_dom_a_payload_end
        __k6_dom_a_payload_start:
            sub sp, sp, #16
            str x1, [sp]
            svc #0x30
            mov x3, x0
            ldr x0, [sp]
            svc #0x30
            orr x0, x0, x3, lsl #32
            svc #0x11
        1:
            b 1b
        __k6_dom_a_payload_end:

        .balign 4
        .global __k6_dom_b_payload_start
        .global __k6_dom_b_payload_end
        __k6_dom_b_payload_start:
            sub sp, sp, #16
            mov x2, #0x03C0
            movk x2, #0xD65F, lsl #16
            str w2, [sp]
            svc #0x31
            mov x1, sp
            blr x1
            svc #0x11
        1:
            b 1b
        __k6_dom_b_payload_end:

        .balign 4
        .global __k15_el0_payload_start
        .global __k15_el0_payload_end
        __k15_el0_payload_start:
            sub sp, sp, #16
            mov x0, #0x4B15
            str x0, [sp]
            ldr x0, [sp]
            svc #0x15
        1:
            b 1b
        __k15_el0_payload_end:

        .balign 4
        .global __k33_measured_guest_start
        .global __k33_measured_guest_end
        __k33_measured_guest_start:
            sub sp, sp, #16
            str x0, [sp]
            ldr x2, [sp]
            add sp, sp, #16
            adr x1, .
            str xzr, [x1]
            mov x0, x2
            hvc #0x2E
        1:
            wfe
            b 1b
        __k33_measured_guest_end:

        .text
        .global k4_enter_el0
        k4_enter_el0:
            sub sp, sp, #96
            stp x19, x20, [sp, #0]
            stp x21, x22, [sp, #16]
            stp x23, x24, [sp, #32]
            stp x25, x26, [sp, #48]
            stp x27, x28, [sp, #64]
            stp x29, x30, [sp, #80]
            adrp x9, __k4_saved_el1_sp
            add x9, x9, :lo12:__k4_saved_el1_sp
            mov x10, sp
            str x10, [x9]
            msr elr_el1, x0
            msr sp_el0, x1
            msr spsr_el1, x4
            mov x0, x2
            mov x1, x3
            mov x2, xzr
            mov x3, xzr
            mov x4, xzr
            mov x5, xzr
            mov x6, xzr
            mov x7, xzr
            mov x8, xzr
            mov x9, xzr
            mov x10, xzr
            mov x11, xzr
            mov x12, xzr
            mov x13, xzr
            mov x14, xzr
            mov x15, xzr
            mov x16, xzr
            mov x17, xzr
            mov x18, xzr
            isb
            eret

        __k4_sync_el0:
            sub sp, sp, #176
            stp x0, x1, [sp, #0]
            stp x2, x3, [sp, #16]
            stp x4, x5, [sp, #32]
            stp x6, x7, [sp, #48]
            stp x8, x9, [sp, #64]
            stp x10, x11, [sp, #80]
            stp x12, x13, [sp, #96]
            stp x14, x15, [sp, #112]
            stp x16, x17, [sp, #128]
            stp x18, x19, [sp, #144]
            stp x29, x30, [sp, #160]
            mrs x0, esr_el1
            mrs x1, far_el1
            mov x2, sp
            bl k4_el0_sync_handler
            cmp x0, #2
            b.eq __k4_el0_return
            cmp x0, #3
            b.ne 3f
            ldr x2, [sp, #168]
            msr elr_el1, x2
            b 2f
        3:
            cbz x0, 2f
            mrs x2, elr_el1
            add x2, x2, #4
            msr elr_el1, x2
        2:
            ldp x29, x30, [sp, #160]
            ldp x18, x19, [sp, #144]
            ldp x16, x17, [sp, #128]
            ldp x14, x15, [sp, #112]
            ldp x12, x13, [sp, #96]
            ldp x10, x11, [sp, #80]
            ldp x8, x9, [sp, #64]
            ldp x6, x7, [sp, #48]
            ldp x4, x5, [sp, #32]
            ldp x2, x3, [sp, #16]
            ldp x0, x1, [sp, #0]
            add sp, sp, #176
            eret

        __k4_el0_return:
            ldr x0, [sp, #0]
            adrp x9, __k4_saved_el1_sp
            add x9, x9, :lo12:__k4_saved_el1_sp
            ldr x10, [x9]
            mov sp, x10
            ldp x29, x30, [sp, #80]
            ldp x27, x28, [sp, #64]
            ldp x25, x26, [sp, #48]
            ldp x23, x24, [sp, #32]
            ldp x21, x22, [sp, #16]
            ldp x19, x20, [sp, #0]
            add sp, sp, #96
            ret

        __k5_irq_el0:
            sub sp, sp, #176
            stp x0, x1, [sp, #0]
            stp x2, x3, [sp, #16]
            stp x4, x5, [sp, #32]
            stp x6, x7, [sp, #48]
            stp x8, x9, [sp, #64]
            stp x10, x11, [sp, #80]
            stp x12, x13, [sp, #96]
            stp x14, x15, [sp, #112]
            stp x16, x17, [sp, #128]
            stp x18, x19, [sp, #144]
            stp x29, x30, [sp, #160]
            bl k5_el0_irq_handler
            cbnz x0, __k4_el0_return
            ldp x29, x30, [sp, #160]
            ldp x18, x19, [sp, #144]
            ldp x16, x17, [sp, #128]
            ldp x14, x15, [sp, #112]
            ldp x12, x13, [sp, #96]
            ldp x10, x11, [sp, #80]
            ldp x8, x9, [sp, #64]
            ldp x6, x7, [sp, #48]
            ldp x4, x5, [sp, #32]
            ldp x2, x3, [sp, #16]
            ldp x0, x1, [sp, #0]
            add sp, sp, #176
            eret

        .global __k9_cpu1_entry
        __k9_cpu1_entry:
            mov sp, x0
            mov x1, #(3 << 20)
            msr cpacr_el1, x1
            isb
            bl k9_cpu1_main
        1:
            wfe
            b 1b

        .global __k13_el2_cpu1_entry
        __k13_el2_cpu1_entry:
            mov sp, x0
            msr cptr_el2, xzr
            isb
            bl k13_el2_cpu1_main
        1:
            wfe
            b 1b

        .global __k13_guest_a
        __k13_guest_a:
            mov x2, x0
            mov x0, #1
            hvc #0x0e
            str x2, [x1]
            ldr x3, [x1]
            str xzr, [x1]
            cmp x0, #1
            csel x0, x3, xzr, eq
            hvc #0x0f
            wfe
            b __k13_guest_a

        .global __k13_guest_b
        __k13_guest_b:
            mov x2, x0
            mov x0, #2
            hvc #0x0e
            ldr x3, [x1]
            cmp x0, #1
            csel x0, x2, xzr, eq
            hvc #0x0f
            wfe
            b __k13_guest_b

        .balign 2048
        .global __k14_guest_vectors
        __k14_guest_vectors:
            // Current EL with SP0
            b __k14_guest_hang
            .balign 128
            b __k14_guest_irq
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            // Current EL with SPx
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_irq
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            // Lower EL using AArch64
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            // Lower EL using AArch32
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang

        __k14_guest_hang:
            wfe
            b __k14_guest_hang

        __k14_guest_irq:
            movz x10, #0x0804, lsl #16
            ldr w11, [x10, #0x0c]
            and x5, x11, #0x03ff
            str w11, [x10, #0x10]
            dsb sy
            isb
            eret

        .global __k14_guest_el1
        __k14_guest_el1:
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            mov x6, #0x4934
            movk x6, #0x414C, lsl #16
            movk x6, #0x5332, lsl #32
            movk x6, #0x5331, lsl #48
            str x6, [x0]
            add x7, x0, #0x2000
            ldr x8, [x7]
            str xzr, [x0]
            cmp x8, x6
            cset x4, eq
            ldr x8, [x1]
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            mov x5, xzr
            msr daifclr, #2
            isb
            nop
            nop
            msr daifset, #2
            isb
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            orr x0, x5, x4, lsl #32
            hvc #8
            wfe
            b __k14_guest_el1

        .balign 2048
        .global __k15_guest_vectors
        __k15_guest_vectors:
            // Current EL with SP0
            b __k15_guest_hang
            .balign 128
            b __k15_guest_irq
            .balign 128
            b __k15_guest_hang
            .balign 128
            b __k15_guest_hang
            // Current EL with SPx
            .balign 128
            b __k15_guest_hang
            .balign 128
            b __k15_guest_irq
            .balign 128
            b __k15_guest_hang
            .balign 128
            b __k15_guest_hang
            // Lower EL using AArch64
            .balign 128
            b __k15_guest_sync_el0
            .balign 128
            b __k15_guest_hang
            .balign 128
            b __k15_guest_hang
            .balign 128
            b __k15_guest_hang
            // Lower EL using AArch32
            .balign 128
            b __k15_guest_hang
            .balign 128
            b __k15_guest_hang
            .balign 128
            b __k15_guest_hang
            .balign 128
            b __k15_guest_hang

        __k15_guest_hang:
            wfe
            b __k15_guest_hang

        __k15_guest_sync_el0:
            mrs x14, esr_el1
            lsr x15, x14, #26
            cmp x15, #0x15
            b.ne 30f
            and x15, x14, #0xFFFF
            cmp x15, #0x15
            b.ne 30f
            mov x15, #0x4B15
            cmp x0, x15
            b.ne 30f
            mov x12, #1
        30:
            msr elr_el1, x13
            mov x15, #0x3C5
            msr spsr_el1, x15
            isb
            eret

        __k15_guest_irq:
            movz x10, #0x0804, lsl #16
            ldr w11, [x10, #0x0c]
            and x5, x11, #0x03ff
            ldr w14, [x9, #0x60]
            cmp w14, #1
            b.ne 31f
            mov w14, #1
            str w14, [x9, #0x64]
            mov x6, #1
        31:
            str w11, [x10, #0x10]
            dsb sy
            isb
            eret

        .global __k15_guest_el1
        __k15_guest_el1:
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            msr elr_el1, x0
            msr sp_el0, x1
            mov x15, #0x3C0
            msr spsr_el1, x15
            mov x12, xzr
            adr x13, __k15_after_el0
            isb
            eret

        __k15_after_el0:
            movz x9, #0x8200, lsl #16
            mov x4, #1
            ldr w10, [x9, #0x00]
            mov w11, #0x6976
            movk w11, #0x7472, lsl #16
            cmp w10, w11
            csel x4, x4, xzr, eq
            ldr w10, [x9, #0x04]
            cmp w10, #2
            csel x4, x4, xzr, eq
            ldr w10, [x9, #0x08]
            cmp w10, #4
            csel x4, x4, xzr, eq
            mov w10, #0x0F
            str w10, [x9, #0x70]
            ldr w10, [x9, #0x70]
            cmp w10, #0x0F
            csel x4, x4, xzr, eq
            movz x14, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x14, #0x04]
            mov w10, #1
            str w10, [x14, #0x00]
            dsb sy
            isb
            mov x5, xzr
            mov x6, xzr
            mov w10, wzr
            str w10, [x9, #0x50]
            msr daifclr, #2
            isb
            nop
            nop
            msr daifset, #2
            isb
            and x4, x4, x6
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            orr x0, x5, x4, lsl #32
            orr x0, x0, x12, lsl #48
            hvc #8
            wfe
            b __k15_after_el0

        .balign 2048
        .global __k16_guest_vectors
        __k16_guest_vectors:
            // Current EL with SP0
            b __k16_guest_hang
            .balign 128
            b __k16_guest_irq
            .balign 128
            b __k16_guest_hang
            .balign 128
            b __k16_guest_hang
            // Current EL with SPx
            .balign 128
            b __k16_guest_hang
            .balign 128
            b __k16_guest_irq
            .balign 128
            b __k16_guest_hang
            .balign 128
            b __k16_guest_hang
            // Lower EL using AArch64
            .balign 128
            b __k16_guest_hang
            .balign 128
            b __k16_guest_hang
            .balign 128
            b __k16_guest_hang
            .balign 128
            b __k16_guest_hang
            // Lower EL using AArch32
            .balign 128
            b __k16_guest_hang
            .balign 128
            b __k16_guest_hang
            .balign 128
            b __k16_guest_hang
            .balign 128
            b __k16_guest_hang

        __k16_guest_hang:
            wfe
            b __k16_guest_hang

        __k16_guest_irq:
            movz x10, #0x0804, lsl #16
            ldr w11, [x10, #0x0c]
            and x5, x11, #0x03ff
            ldr w14, [x9, #0x60]
            cmp w14, #1
            b.ne 32f
            mov w14, #1
            str w14, [x9, #0x64]
            mov x6, #1
        32:
            str w11, [x10, #0x10]
            dsb sy
            isb
            eret

        .global __k16_guest_el1
        __k16_guest_el1:
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            // Desc[0]: rogue hypervisor `.text` IPA 0x4008_0000 (must be rejected by DMA guard).
            movz x10, #0x4008, lsl #16
            str x10, [x0, #0x00]
            mov w10, #32
            str w10, [x0, #0x08]
            mov w10, #2
            strh w10, [x0, #0x0c]
            strh wzr, [x0, #0x0e]
            // Desc[1]: authorized guest DMA buffer `x1` (32 bytes device-writable).
            str x1, [x0, #0x10]
            mov w10, #32
            str w10, [x0, #0x18]
            mov w10, #2
            strh w10, [x0, #0x1c]
            strh wzr, [x0, #0x1e]
            // Avail ring at +0x100: flags=0, idx=2, ring[0]=0, ring[1]=1.
            strh wzr, [x0, #0x100]
            mov w10, #2
            strh w10, [x0, #0x102]
            strh wzr, [x0, #0x104]
            mov w10, #1
            strh w10, [x0, #0x106]
            // Clear used ring header at +0x200.
            str xzr, [x0, #0x200]
            dsb ish
            // Configure VirtIO 1.2 split-virtqueue at IPA 0x8300_0000.
            movz x9, #0x8300, lsl #16
            mov x4, #1
            mov w10, wzr
            str w10, [x9, #0x30]
            ldr w10, [x9, #0x34]
            cmp w10, #16
            csel x4, x4, xzr, eq
            mov w10, #16
            str w10, [x9, #0x38]
            mov w10, w0
            str w10, [x9, #0x80]
            lsr x10, x0, #32
            str w10, [x9, #0x84]
            add x11, x0, #0x100
            mov w10, w11
            str w10, [x9, #0x90]
            lsr x10, x11, #32
            str w10, [x9, #0x94]
            add x11, x0, #0x200
            mov w10, w11
            str w10, [x9, #0xa0]
            lsr x10, x11, #32
            str w10, [x9, #0xa4]
            mov w10, #1
            str w10, [x9, #0x44]
            ldr w10, [x9, #0x44]
            cmp w10, #1
            csel x4, x4, xzr, eq
            mov w10, #0x0F
            str w10, [x9, #0x70]
            // Enable GICv2 virtual CPU interface.
            movz x14, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x14, #0x04]
            mov w10, #1
            str w10, [x14, #0x00]
            dsb sy
            isb
            mov x5, xzr
            mov x6, xzr
            mov w10, wzr
            str w10, [x9, #0x50]
            msr daifclr, #2
            isb
            nop
            nop
            msr daifset, #2
            isb
            // Verify used.idx == 2, used[0].len == 0 (rejected), used[1].len == 32, buf != 0.
            ldrh w10, [x0, #0x202]
            cmp w10, #2
            csel x4, x4, xzr, eq
            ldr w10, [x0, #0x208]
            cmp w10, #0
            csel x4, x4, xzr, eq
            ldr w10, [x0, #0x210]
            cmp w10, #32
            csel x4, x4, xzr, eq
            ldr x10, [x1]
            cmp x10, #0
            csel x4, x4, xzr, ne
            and x4, x4, x6
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            orr x0, x5, x4, lsl #32
            hvc #8
            wfe
            b __k16_guest_el1

        .global __k17_guest_el1
        __k17_guest_el1:
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            // Magic 64-bit sector pattern and its bitwise inverse.
            movz x12, #0x4C4B
            movk x12, #0x3742, lsl #16
            movk x12, #0x4B31, lsl #32
            movk x12, #0x4D4E, lsl #48
            mvn x13, x12
            // Header 0 (+0x000): VIRTIO_BLK_T_OUT (1), reserved=0, sector=1.
            mov w10, #1
            str w10, [x1, #0x00]
            str wzr, [x1, #0x04]
            mov x10, #1
            str x10, [x1, #0x08]
            // Header 1 (+0x020): VIRTIO_BLK_T_IN (0), reserved=0, sector=1.
            str wzr, [x1, #0x20]
            str wzr, [x1, #0x24]
            mov x10, #1
            str x10, [x1, #0x28]
            // Header 2 (+0x040): VIRTIO_BLK_T_IN (0), reserved=0, sector=9 (out-of-bounds).
            str wzr, [x1, #0x40]
            str wzr, [x1, #0x44]
            mov x10, #9
            str x10, [x1, #0x48]
            // Pre-poison status bytes (+0x100..=+0x102) with 0xFF.
            mov w10, #0xFF
            strb w10, [x1, #0x100]
            strb w10, [x1, #0x101]
            strb w10, [x1, #0x102]
            // Write sector payload (+0x200..+0x3FF).
            str x12, [x1, #0x200]
            str x13, [x1, #0x3f8]
            // Chain 0 (WRITE): Desc[0] hdr -> Desc[1] data(RO) -> Desc[2] status(RW).
            str x1, [x0, #0x00]
            mov w10, #16
            str w10, [x0, #0x08]
            mov w10, #1
            strh w10, [x0, #0x0c]
            mov w10, #1
            strh w10, [x0, #0x0e]
            add x11, x1, #0x200
            str x11, [x0, #0x10]
            mov w10, #512
            str w10, [x0, #0x18]
            mov w10, #1
            strh w10, [x0, #0x1c]
            mov w10, #2
            strh w10, [x0, #0x1e]
            add x11, x1, #0x100
            str x11, [x0, #0x20]
            mov w10, #1
            str w10, [x0, #0x28]
            mov w10, #2
            strh w10, [x0, #0x2c]
            strh wzr, [x0, #0x2e]
            // Chain 1 (READ): Desc[3] hdr -> Desc[4] data(RW) -> Desc[5] status(RW).
            add x11, x1, #0x020
            str x11, [x0, #0x30]
            mov w10, #16
            str w10, [x0, #0x38]
            mov w10, #1
            strh w10, [x0, #0x3c]
            mov w10, #4
            strh w10, [x0, #0x3e]
            add x11, x1, #0x400
            str x11, [x0, #0x40]
            mov w10, #512
            str w10, [x0, #0x48]
            mov w10, #3
            strh w10, [x0, #0x4c]
            mov w10, #5
            strh w10, [x0, #0x4e]
            add x11, x1, #0x101
            str x11, [x0, #0x50]
            mov w10, #1
            str w10, [x0, #0x58]
            mov w10, #2
            strh w10, [x0, #0x5c]
            strh wzr, [x0, #0x5e]
            // Chain 2 (OOB READ): Desc[6] hdr -> Desc[7] data(RW) -> Desc[8] status(RW).
            add x11, x1, #0x040
            str x11, [x0, #0x60]
            mov w10, #16
            str w10, [x0, #0x68]
            mov w10, #1
            strh w10, [x0, #0x6c]
            mov w10, #7
            strh w10, [x0, #0x6e]
            add x11, x1, #0x600
            str x11, [x0, #0x70]
            mov w10, #512
            str w10, [x0, #0x78]
            mov w10, #3
            strh w10, [x0, #0x7c]
            mov w10, #8
            strh w10, [x0, #0x7e]
            add x11, x1, #0x102
            str x11, [x0, #0x80]
            mov w10, #1
            str w10, [x0, #0x88]
            mov w10, #2
            strh w10, [x0, #0x8c]
            strh wzr, [x0, #0x8e]
            // Avail ring (+0x100): flags=0, idx=3, ring=[0, 3, 6].
            strh wzr, [x0, #0x100]
            mov w10, #3
            strh w10, [x0, #0x102]
            strh wzr, [x0, #0x104]
            mov w10, #3
            strh w10, [x0, #0x106]
            mov w10, #6
            strh w10, [x0, #0x108]
            // Clear used ring header (+0x200).
            str xzr, [x0, #0x200]
            dsb ish
            // Configure VirtIO-MMIO v2 virtio-blk at IPA 0x8400_0000.
            movz x9, #0x8400, lsl #16
            mov x4, #1
            ldr w10, [x9, #0x08]
            cmp w10, #2
            csel x4, x4, xzr, eq
            ldr w10, [x9, #0x100]
            cmp w10, #2
            csel x4, x4, xzr, eq
            mov w10, wzr
            str w10, [x9, #0x30]
            ldr w10, [x9, #0x34]
            cmp w10, #16
            csel x4, x4, xzr, eq
            mov w10, #16
            str w10, [x9, #0x38]
            mov w10, w0
            str w10, [x9, #0x80]
            lsr x10, x0, #32
            str w10, [x9, #0x84]
            add x11, x0, #0x100
            mov w10, w11
            str w10, [x9, #0x90]
            lsr x10, x11, #32
            str w10, [x9, #0x94]
            add x11, x0, #0x200
            mov w10, w11
            str w10, [x9, #0xa0]
            lsr x10, x11, #32
            str w10, [x9, #0xa4]
            mov w10, #1
            str w10, [x9, #0x44]
            ldr w10, [x9, #0x44]
            cmp w10, #1
            csel x4, x4, xzr, eq
            mov w10, #0x0F
            str w10, [x9, #0x70]
            // Enable GICv2 virtual CPU interface.
            movz x14, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x14, #0x04]
            mov w10, #1
            str w10, [x14, #0x00]
            dsb sy
            isb
            mov x5, xzr
            mov x6, xzr
            mov w10, wzr
            str w10, [x9, #0x50]
            msr daifclr, #2
            isb
            nop
            nop
            msr daifset, #2
            isb
            // Verify used.idx == 3, used lengths [1, 513, 1], statuses [0, 0, 1], and readback bytes.
            ldrh w10, [x0, #0x202]
            cmp w10, #3
            csel x4, x4, xzr, eq
            ldr w10, [x0, #0x208]
            cmp w10, #1
            csel x4, x4, xzr, eq
            ldr w10, [x0, #0x210]
            cmp w10, #513
            csel x4, x4, xzr, eq
            ldr w10, [x0, #0x218]
            cmp w10, #1
            csel x4, x4, xzr, eq
            ldrb w10, [x1, #0x100]
            cmp w10, #0
            csel x4, x4, xzr, eq
            ldrb w10, [x1, #0x101]
            cmp w10, #0
            csel x4, x4, xzr, eq
            ldrb w10, [x1, #0x102]
            cmp w10, #1
            csel x4, x4, xzr, eq
            ldr x10, [x1, #0x400]
            cmp x10, x12
            csel x4, x4, xzr, eq
            ldr x10, [x1, #0x5f8]
            cmp x10, x13
            csel x4, x4, xzr, eq
            and x4, x4, x6
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            orr x0, x5, x4, lsl #32
            hvc #8
            wfe
            b __k17_guest_el1

        .global __k18_guest_el1
        __k18_guest_el1:
            mov x8, x0
            mov x9, x1
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            mov x4, #1
            // Validate big-endian FDT v17 header handed in `x0` (`x8`).
            ldr w10, [x8, #0x00]
            rev w10, w10
            movz w11, #0xFEED
            movk w11, #0xD00D, lsl #16
            cmp w10, w11
            csel x4, x4, xzr, eq
            ldr w10, [x8, #0x04]
            rev w10, w10
            cmp w10, #40
            csel x4, x4, xzr, hi
            ldr w10, [x8, #0x14]
            rev w10, w10
            cmp w10, #17
            csel x4, x4, xzr, eq
            // Probe trapped virtual PL011 at `x9` (`0x8500_0000`) using `w10` (`srt < 20`).
            ldr w10, [x9, #0xfe0]
            cmp w10, #0x11
            csel x4, x4, xzr, eq
            ldr w10, [x9, #0x18]
            tst w10, #0x20
            csel x4, x4, xzr, eq
            // Write "MNK18\x1b\x07\n" (2 non-printable bytes must be dropped by vUART sanitizer).
            mov w10, #0x4D
            str w10, [x9, #0x00]
            mov w10, #0x4E
            str w10, [x9, #0x00]
            mov w10, #0x4B
            str w10, [x9, #0x00]
            mov w10, #0x31
            str w10, [x9, #0x00]
            mov w10, #0x38
            str w10, [x9, #0x00]
            mov w10, #0x1B
            str w10, [x9, #0x00]
            mov w10, #0x07
            str w10, [x9, #0x00]
            mov w10, #0x0A
            str w10, [x9, #0x00]
            // Query standard ARM PSCI 0.2 over `hvc #0`.
            movz x0, #0x8400, lsl #16
            hvc #0
            cmp x0, #2
            csel x4, x4, xzr, eq
            movz x0, #0x8400, lsl #16
            movk x0, #0x000A
            movz x1, #0x8400, lsl #16
            movk x1, #0x0008
            hvc #0
            cmp x0, #0
            csel x4, x4, xzr, eq
            movz x0, #0x8400, lsl #16
            movk x0, #0x000A
            movz x1, #0xDEAD
            hvc #0
            cmn x0, #1
            csel x4, x4, xzr, eq
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            // Request clean VM power-off via `PSCI_SYSTEM_OFF` with guest pass flag in `x1`.
            movz x0, #0x8400, lsl #16
            movk x0, #0x0008
            mov x1, x4
            hvc #0
            wfe
            b __k18_guest_el1

        .global __k19_guest_el1
        __k19_guest_el1:
            mov x9, x0
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            mov x4, #1
            // Verify virtual CPU IDs from `VPIDR_EL2` and `VMPIDR_EL2`.
            mrs x10, midr_el1
            movz x11, #0x0019
            movk x11, #0x4D0F, lsl #16
            cmp x10, x11
            csel x4, x4, xzr, eq
            mrs x10, mpidr_el1
            movz x11, #0x0003
            movk x11, #0x8000, lsl #16
            cmp x10, x11
            csel x4, x4, xzr, eq
            // Trigger `HCR_EL2.TID3` trap on `ID_AA64PFR0_EL1` (`rt = 10 < 20`).
            mrs x10, id_aa64pfr0_el1
            tst x10, #0xF0
            csel x4, x4, xzr, ne
            tst x10, #0xFF00
            csel x4, x4, xzr, eq
            // Probe trapped virtual `GICD` at `x9` (`0x8600_0000`) using `w10` (`srt < 20`).
            ldr w10, [x9, #0x04]
            cmp w10, #1
            csel x4, x4, xzr, eq
            ldr w10, [x9, #0x08]
            movz w11, #0x043B
            movk w11, #0x0001, lsl #16
            cmp w10, w11
            csel x4, x4, xzr, eq
            mov w10, #0x20
            str w10, [x9, #0x100]
            ldr w10, [x9, #0x100]
            cmp w10, #0x20
            csel x4, x4, xzr, eq
            mov w10, #1
            str w10, [x9, #0x00]
            // Enable `GICv2` virtual CPU interface (`0x0804_0000`).
            movz x14, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x14, #0x04]
            mov w10, #1
            str w10, [x14, #0x00]
            dsb sy
            isb
            mov x5, xzr
            movz w10, #0x0005
            movk w10, #0x0200, lsl #16
            str w10, [x9, #0xf00]
            msr daifclr, #2
            isb
            nop
            nop
            msr daifset, #2
            isb
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            orr x1, x5, x4, lsl #32
            movz x0, #0x8400, lsl #16
            movk x0, #0x0008
            hvc #0
            wfe
            b __k19_guest_el1

        .global __k20_guest_el1
        __k20_guest_el1:
            mov x8, x0
            mov x9, x1
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            mov x4, #1
            // Stage-2 RO proof: read succeeds, write traps and leaves memory unchanged.
            ldr x10, [x8]
            mvn x11, x10
            str x11, [x8]
            ldr x12, [x8]
            cmp x12, x10
            csel x4, x4, xzr, eq
            // Enable `GICv2` virtual CPU interface (`0x0804_0000`) and arm `CNTV` (`PPI 27`).
            movz x14, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x14, #0x04]
            mov w10, #1
            str w10, [x14, #0x00]
            dsb sy
            isb
            mov x5, xzr
            msr cntv_tval_el0, x9
            mov x10, #1
            msr cntv_ctl_el0, x10
            isb
            msr daifclr, #2
            isb
            mov x6, #64
        40:
            cbnz x5, 41f
            wfi
            subs x6, x6, #1
            b.ne 40b
        41:
            msr daifset, #2
            msr cntv_ctl_el0, xzr
            isb
            // Query `PSCI_FEATURES(PSCI_SYSTEM_RESET)`.
            movz x0, #0x8400, lsl #16
            movk x0, #0x000A
            movz x1, #0x8400, lsl #16
            movk x1, #0x0009
            hvc #0
            cmp x0, #0
            csel x4, x4, xzr, eq
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            // Exit via standard ARM `PSCI_SYSTEM_RESET` (`0x8400_0009`).
            orr x1, x5, x4, lsl #32
            movz x0, #0x8400, lsl #16
            movk x0, #0x0009
            hvc #0
            wfe
            b __k20_guest_el1

        .global __k24_driver_vm_el1
        __k24_driver_vm_el1:
            mov x19, x0
            mov x20, x1
            ldr x21, [x19, #0x300]
            ldr x22, [x19, #0x308]
            ldr x23, [x19, #0x310]
            ldr x24, [x19, #0x318]
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            // Enable `GICv2` virtual CPU interface (`0x0804_0000`).
            movz x14, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x14, #0x04]
            mov w10, #1
            str w10, [x14, #0x00]
            dsb sy
            isb
            // Reset and initialize modern `virtio-rng-pci` directly from `EL1` Driver VM.
            mov x4, #1
            strb wzr, [x21, #0x14]
            ldrb w10, [x21, #0x14]
            cmp w10, #0
            csel x4, x4, xzr, eq
            mov w10, #1
            strb w10, [x21, #0x14]
            mov w10, #3
            strb w10, [x21, #0x14]
            mov w10, #1
            str w10, [x21, #0x00]
            ldr w10, [x21, #0x04]
            and w10, w10, #3
            cmp w10, #3
            csel x4, x4, xzr, eq
            str wzr, [x21, #0x08]
            str wzr, [x21, #0x0C]
            mov w10, #1
            str w10, [x21, #0x08]
            mov w10, #3
            str w10, [x21, #0x0C]
            mov w10, #11
            strb w10, [x21, #0x14]
            ldrb w10, [x21, #0x14]
            tst w10, #8
            csel x4, x4, xzr, ne
            strh wzr, [x21, #0x16]
            ldrh w10, [x21, #0x18]
            cmp w10, #8
            csel x4, x4, xzr, hs
            mov w10, #8
            strh w10, [x21, #0x18]
            // Program split virtqueue 0 rings (`desc = x19`, `avail = x19 + 0x100`, `used = x19 + 0x200`).
            str w19, [x21, #0x20]
            lsr x10, x19, #32
            str w10, [x21, #0x24]
            add x11, x19, #0x100
            str w11, [x21, #0x28]
            lsr x10, x11, #32
            str w10, [x21, #0x2C]
            add x11, x19, #0x200
            str w11, [x21, #0x30]
            lsr x10, x11, #32
            str w10, [x21, #0x34]
            mov w10, #1
            strh w10, [x21, #0x1C]
            mov w10, #15
            strb w10, [x21, #0x14]
            dsb sy
            // Phase 1: authorized 32-byte DMA + real hardware PCIe `INTx` vIRQ (`SPI 36`).
            mov x5, xzr
            msr daifclr, #2
            isb
            str x20, [x19, #0x00]
            mov w10, #32
            str w10, [x19, #0x08]
            mov w10, #2
            strh w10, [x19, #0x0C]
            strh wzr, [x19, #0x0E]
            strh wzr, [x19, #0x104]
            dsb sy
            mov w10, #1
            strh w10, [x19, #0x102]
            dsb sy
            strh wzr, [x22]
            dsb sy
            movz x6, #0x8000, lsl #16
        50:
            dsb ish
            ldrh w10, [x19, #0x202]
            cbz x5, 51f
            cmp w10, #1
            b.hs 52f
        51:
            yield
            subs x6, x6, #1
            b.ne 50b
        52:
            msr daifset, #2
            isb
            cmp x5, x24
            csel x4, x4, xzr, eq
            ldr w10, [x19, #0x204]
            cmp w10, #0
            csel x4, x4, xzr, eq
            ldr w10, [x19, #0x208]
            cmp w10, #32
            csel x4, x4, xzr, eq
            mov x10, xzr
            mov x11, xzr
        53:
            ldrb w12, [x20, x11]
            orr x10, x10, x12
            add x11, x11, #1
            cmp x11, #32
            b.lt 53b
            cmp x10, #0
            csel x4, x4, xzr, ne
            // Phase 2: rogue DMA targeting unmapped `K8_PRIVATE_IPA` (`0x4100_0000`).
            str x23, [x19, #0x10]
            mov w10, #32
            str w10, [x19, #0x18]
            mov w10, #2
            strh w10, [x19, #0x1C]
            strh wzr, [x19, #0x1E]
            mov w10, #1
            strh w10, [x19, #0x106]
            dsb sy
            mov w10, #2
            strh w10, [x19, #0x102]
            dsb sy
            strh wzr, [x22]
            dsb sy
            mov x6, #4096
        54:
            subs x6, x6, #1
            b.ne 54b
            // Disable Guest `EL1` Stage-1 MMU and exit via `PSCI_SYSTEM_OFF`.
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            orr x1, x5, x4, lsl #32
            movz x0, #0x8400, lsl #16
            movk x0, #0x0008
            hvc #0
            wfe
            b __k24_driver_vm_el1

        .global __k25_drv_gen1_el1
        __k25_drv_gen1_el1:
            mov x19, x0
            mov x20, x1
            ldr x21, [x19, #0x300]
            ldr x22, [x19, #0x308]
            ldr x23, [x19, #0x310]
            ldr x24, [x19, #0x318]
            ldr x25, [x19, #0x320]
            ldr x26, [x19, #0x328]
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            movz x14, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x14, #0x04]
            mov w10, #1
            str w10, [x14, #0x00]
            dsb sy
            isb
            // Initialize `virtio-rng-pci` in Driver VM Generation 1 (`VMID 1`).
            strb wzr, [x21, #0x14]
            mov w10, #1
            strb w10, [x21, #0x14]
            mov w10, #3
            strb w10, [x21, #0x14]
            str wzr, [x21, #0x08]
            str wzr, [x21, #0x0C]
            mov w10, #1
            str w10, [x21, #0x08]
            mov w10, #3
            str w10, [x21, #0x0C]
            mov w10, #11
            strb w10, [x21, #0x14]
            strh wzr, [x21, #0x16]
            mov w10, #8
            strh w10, [x21, #0x18]
            str w19, [x21, #0x20]
            lsr x10, x19, #32
            str w10, [x21, #0x24]
            add x11, x19, #0x100
            str w11, [x21, #0x28]
            lsr x10, x11, #32
            str w10, [x21, #0x2C]
            add x11, x19, #0x200
            str w11, [x21, #0x30]
            lsr x10, x11, #32
            str w10, [x21, #0x34]
            mov w10, #1
            strh w10, [x21, #0x1C]
            mov w10, #15
            strb w10, [x21, #0x14]
            dsb sy
            // Fetch 32 bytes of hardware entropy and await `SPI 36`.
            mov x5, xzr
            msr daifclr, #2
            isb
            str x20, [x19, #0x00]
            mov w10, #32
            str w10, [x19, #0x08]
            mov w10, #2
            strh w10, [x19, #0x0C]
            strh wzr, [x19, #0x0E]
            strh wzr, [x19, #0x104]
            dsb sy
            mov w10, #1
            strh w10, [x19, #0x102]
            dsb sy
            strh wzr, [x22]
            dsb sy
            movz x6, #0x8000, lsl #16
        60:
            dsb ish
            ldrh w10, [x19, #0x202]
            cbz x5, 61f
            cmp w10, #1
            b.hs 62f
        61:
            yield
            subs x6, x6, #1
            b.ne 60b
        62:
            msr daifset, #2
            isb
            cmp x5, x24
            b.ne 63f
            ldr w10, [x19, #0x208]
            cmp w10, #32
            b.ne 63f
            ldr x27, [x20, #0x00]
            ldr x10, [x20, #0x08]
            eor x27, x27, x10
            ldr x10, [x20, #0x10]
            eor x27, x27, x10
            ldr x10, [x20, #0x18]
            eor x27, x27, x10
            cbz x27, 63f
            // Test attenuated capability denial (`cap_weak`), then send via `cap_tx`.
            mov x0, x25
            mov x1, x27
            hvc #0x25
            movz x10, #0x000E
            cmp x0, x10
            b.ne 63f
            mov x0, x26
            mov x1, x27
            hvc #0x25
        63:
            // Simulate a fatal driver fault at unmapped Stage-2 IPA `K25_CRASH_IPA`.
            ldr x10, [x23]
            wfe
            b __k25_drv_gen1_el1

        .global __k25_drv_gen2_el1
        __k25_drv_gen2_el1:
            mov x19, x0
            mov x20, x1
            ldr x21, [x19, #0x300]
            ldr x22, [x19, #0x308]
            ldr x24, [x19, #0x318]
            ldr x26, [x19, #0x328]
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            movz x14, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x14, #0x04]
            mov w10, #1
            str w10, [x14, #0x00]
            dsb sy
            isb
            // Receive Gen 1 entropy digest from `EL2` `CapRing`.
            mov x4, #1
            mov x0, x26
            hvc #0x26
            mov x27, x0
            cmp x27, #0
            csel x4, x4, xzr, ne
            // Re-initialize the same physical `virtio-rng-pci` under `VMID 2`.
            strb wzr, [x21, #0x14]
            mov w10, #1
            strb w10, [x21, #0x14]
            mov w10, #3
            strb w10, [x21, #0x14]
            str wzr, [x21, #0x08]
            str wzr, [x21, #0x0C]
            mov w10, #1
            str w10, [x21, #0x08]
            mov w10, #3
            str w10, [x21, #0x0C]
            mov w10, #11
            strb w10, [x21, #0x14]
            ldrb w10, [x21, #0x14]
            tst w10, #8
            csel x4, x4, xzr, ne
            strh wzr, [x21, #0x16]
            mov w10, #8
            strh w10, [x21, #0x18]
            str w19, [x21, #0x20]
            lsr x10, x19, #32
            str w10, [x21, #0x24]
            add x11, x19, #0x100
            str w11, [x21, #0x28]
            lsr x10, x11, #32
            str w10, [x21, #0x2C]
            add x11, x19, #0x200
            str w11, [x21, #0x30]
            lsr x10, x11, #32
            str w10, [x21, #0x34]
            mov w10, #1
            strh w10, [x21, #0x1C]
            mov w10, #15
            strb w10, [x21, #0x14]
            dsb sy
            // Fetch 32 fresh hardware entropy bytes under `VMID 2` and await `SPI 36`.
            mov x5, xzr
            msr daifclr, #2
            isb
            str x20, [x19, #0x00]
            mov w10, #32
            str w10, [x19, #0x08]
            mov w10, #2
            strh w10, [x19, #0x0C]
            strh wzr, [x19, #0x0E]
            strh wzr, [x19, #0x104]
            dsb sy
            mov w10, #1
            strh w10, [x19, #0x102]
            dsb sy
            strh wzr, [x22]
            dsb sy
            movz x6, #0x8000, lsl #16
        70:
            dsb ish
            ldrh w10, [x19, #0x202]
            cbz x5, 71f
            cmp w10, #1
            b.hs 72f
        71:
            yield
            subs x6, x6, #1
            b.ne 70b
        72:
            msr daifset, #2
            isb
            cmp x5, x24
            csel x4, x4, xzr, eq
            ldr w10, [x19, #0x204]
            cmp w10, #0
            csel x4, x4, xzr, eq
            ldr w10, [x19, #0x208]
            cmp w10, #32
            csel x4, x4, xzr, eq
            ldr x28, [x20, #0x00]
            ldr x10, [x20, #0x08]
            eor x28, x28, x10
            ldr x10, [x20, #0x10]
            eor x28, x28, x10
            ldr x10, [x20, #0x18]
            eor x28, x28, x10
            cmp x28, #0
            csel x4, x4, xzr, ne
            cmp x28, x27
            csel x4, x4, xzr, ne
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            orr x1, x5, x4, lsl #32
            movz x0, #0x8400, lsl #16
            movk x0, #0x0008
            hvc #0
            wfe
            b __k25_drv_gen2_el1

        .global __k27_rogue_drv_el1
        __k27_rogue_drv_el1:
            mov x19, x0
            ldr x21, [x19, #0x300]
            ldr x22, [x19, #0x308]
            ldr x23, [x19, #0x310]
            // Mask guest `EL1` IRQs to prove `EL2` hardware `SPI 106` preempts uncooperative guests.
            msr daifset, #2
            isb
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            // Initialize `virtio-rng-pci` and submit a hostile DMA write targeting hypervisor `.text`.
            strb wzr, [x21, #0x14]
            mov w10, #1
            strb w10, [x21, #0x14]
            mov w10, #3
            strb w10, [x21, #0x14]
            str wzr, [x21, #0x08]
            str wzr, [x21, #0x0C]
            mov w10, #1
            str w10, [x21, #0x08]
            mov w10, #3
            str w10, [x21, #0x0C]
            mov w10, #11
            strb w10, [x21, #0x14]
            strh wzr, [x21, #0x16]
            mov w10, #8
            strh w10, [x21, #0x18]
            str w19, [x21, #0x20]
            lsr x10, x19, #32
            str w10, [x21, #0x24]
            add x11, x19, #0x100
            str w11, [x21, #0x28]
            lsr x10, x11, #32
            str w10, [x21, #0x2C]
            add x11, x19, #0x200
            str w11, [x21, #0x30]
            lsr x10, x11, #32
            str w10, [x21, #0x34]
            mov w10, #1
            strh w10, [x21, #0x1C]
            mov w10, #15
            strb w10, [x21, #0x14]
            dsb sy
            str x23, [x19, #0x00]
            mov w10, #8
            str w10, [x19, #0x08]
            mov w10, #2
            strh w10, [x19, #0x0C]
            strh wzr, [x19, #0x0E]
            strh wzr, [x19, #0x104]
            dsb sy
            mov w10, #1
            strh w10, [x19, #0x102]
            dsb sy
            strh wzr, [x22]
            dsb sy
            // Never voluntarily exit; only `SMMUv3` `EVENTQ` `SPI 106` preemption recovers control.
        80:
            yield
            b 80b

        .global __k28_msix_drv_el1
        __k28_msix_drv_el1:
            mov x19, x0
            mov x20, x1
            ldr x21, [x19, #0x300]
            ldr x22, [x19, #0x308]
            ldr x24, [x19, #0x318]
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            movz x14, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x14, #0x04]
            mov w10, #1
            str w10, [x14, #0x00]
            dsb sy
            isb
            // Initialize `virtio-rng-pci` with `MSI-X` vector `0` bound to queue `0`.
            mov x4, #1
            strb wzr, [x21, #0x14]
            mov w10, #1
            strb w10, [x21, #0x14]
            mov w10, #3
            strb w10, [x21, #0x14]
            str wzr, [x21, #0x08]
            str wzr, [x21, #0x0C]
            mov w10, #1
            str w10, [x21, #0x08]
            mov w10, #3
            str w10, [x21, #0x0C]
            mov w10, #11
            strb w10, [x21, #0x14]
            ldrb w10, [x21, #0x14]
            tst w10, #8
            csel x4, x4, xzr, ne
            mov w10, #0xFFFF
            strh w10, [x21, #0x10]
            strh wzr, [x21, #0x16]
            mov w10, #8
            strh w10, [x21, #0x18]
            strh wzr, [x21, #0x1A]
            ldrh w10, [x21, #0x1A]
            cmp w10, #0
            csel x4, x4, xzr, eq
            str w19, [x21, #0x20]
            lsr x10, x19, #32
            str w10, [x21, #0x24]
            add x11, x19, #0x100
            str w11, [x21, #0x28]
            lsr x10, x11, #32
            str w10, [x21, #0x2C]
            add x11, x19, #0x200
            str w11, [x21, #0x30]
            lsr x10, x11, #32
            str w10, [x21, #0x34]
            mov w10, #1
            strh w10, [x21, #0x1C]
            mov w10, #15
            strb w10, [x21, #0x14]
            dsb sy
            // Fetch 32 bytes of hardware entropy and await `GICv2M` `MSI-X` `SPI 80`.
            mov x5, xzr
            msr daifclr, #2
            isb
            str x20, [x19, #0x00]
            mov w10, #32
            str w10, [x19, #0x08]
            mov w10, #2
            strh w10, [x19, #0x0C]
            strh wzr, [x19, #0x0E]
            strh wzr, [x19, #0x104]
            dsb sy
            mov w10, #1
            strh w10, [x19, #0x102]
            dsb sy
            strh wzr, [x22]
            dsb sy
            movz x6, #0x8000, lsl #16
        90:
            dsb ish
            ldrh w10, [x19, #0x202]
            cbz x5, 91f
            cmp w10, #1
            b.hs 92f
        91:
            yield
            subs x6, x6, #1
            b.ne 90b
        92:
            msr daifset, #2
            isb
            cmp x5, x24
            csel x4, x4, xzr, eq
            ldr w10, [x19, #0x204]
            cmp w10, #0
            csel x4, x4, xzr, eq
            ldr w10, [x19, #0x208]
            cmp w10, #32
            csel x4, x4, xzr, eq
            ldr x28, [x20, #0x00]
            ldr x10, [x20, #0x08]
            eor x28, x28, x10
            ldr x10, [x20, #0x10]
            eor x28, x28, x10
            ldr x10, [x20, #0x18]
            eor x28, x28, x10
            cmp x28, #0
            csel x4, x4, xzr, ne
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            orr x1, x5, x4, lsl #32
            movz x0, #0x8400, lsl #16
            movk x0, #0x0008
            hvc #0
            wfe
            b __k28_msix_drv_el1

        .global __k29_el2_cpu1_entry
        __k29_el2_cpu1_entry:
            mov sp, x0
            msr cptr_el2, xzr
            isb
            bl k29_el2_cpu1_main
        1:
            wfe
            b 1b

        .global __k29_drv_vm_el1
        __k29_drv_vm_el1:
            mov x19, x0
            mov x20, x1
            ldr x21, [x19, #0x300]
            ldr x22, [x19, #0x308]
            ldr x24, [x19, #0x318]
            ldr x25, [x19, #0x320]
            ldr x26, [x19, #0x328]
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            movz x14, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x14, #0x04]
            mov w10, #1
            str w10, [x14, #0x00]
            dsb sy
            isb
            // Initialize `virtio-rng-pci` with `MSI-X` vector `0` bound to queue `0`.
            mov x4, #1
            strb wzr, [x21, #0x14]
            mov w10, #1
            strb w10, [x21, #0x14]
            mov w10, #3
            strb w10, [x21, #0x14]
            str wzr, [x21, #0x08]
            str wzr, [x21, #0x0C]
            mov w10, #1
            str w10, [x21, #0x08]
            mov w10, #3
            str w10, [x21, #0x0C]
            mov w10, #11
            strb w10, [x21, #0x14]
            ldrb w10, [x21, #0x14]
            tst w10, #8
            csel x4, x4, xzr, ne
            mov w10, #0xFFFF
            strh w10, [x21, #0x10]
            strh wzr, [x21, #0x16]
            mov w10, #8
            strh w10, [x21, #0x18]
            strh wzr, [x21, #0x1A]
            ldrh w10, [x21, #0x1A]
            cmp w10, #0
            csel x4, x4, xzr, eq
            str w19, [x21, #0x20]
            lsr x10, x19, #32
            str w10, [x21, #0x24]
            add x11, x19, #0x100
            str w11, [x21, #0x28]
            lsr x10, x11, #32
            str w10, [x21, #0x2C]
            add x11, x19, #0x200
            str w11, [x21, #0x30]
            lsr x10, x11, #32
            str w10, [x21, #0x34]
            mov w10, #1
            strh w10, [x21, #0x1C]
            mov w10, #15
            strb w10, [x21, #0x14]
            dsb sy
            // Fetch 32 bytes of hardware entropy and await `GICv2M` `MSI-X` `SPI 80`.
            mov x5, xzr
            msr daifclr, #2
            isb
            str x20, [x19, #0x00]
            mov w10, #32
            str w10, [x19, #0x08]
            mov w10, #2
            strh w10, [x19, #0x0C]
            strh wzr, [x19, #0x0E]
            strh wzr, [x19, #0x104]
            dsb sy
            mov w10, #1
            strh w10, [x19, #0x102]
            dsb sy
            strh wzr, [x22]
            dsb sy
            movz x6, #0x8000, lsl #16
        95:
            dsb ish
            ldrh w10, [x19, #0x202]
            cbz x5, 96f
            cmp w10, #1
            b.hs 97f
        96:
            yield
            subs x6, x6, #1
            b.ne 95b
        97:
            msr daifset, #2
            isb
            cmp x5, x24
            csel x4, x4, xzr, eq
            ldr w10, [x19, #0x204]
            cmp w10, #0
            csel x4, x4, xzr, eq
            ldr w10, [x19, #0x208]
            cmp w10, #32
            csel x4, x4, xzr, eq
            ldr x27, [x20, #0x00]
            ldr x10, [x20, #0x08]
            eor x27, x27, x10
            ldr x10, [x20, #0x10]
            eor x27, x27, x10
            ldr x10, [x20, #0x18]
            eor x27, x27, x10
            cmp x27, #0
            csel x4, x4, xzr, ne
            // Verify attenuated capability denial, then relay digest and wake `pCPU 1` App VM.
            mov x0, x25
            mov x1, x27
            hvc #0x2a
            movz x10, #0x000E
            cmp x0, x10
            csel x4, x4, xzr, eq
            mov x0, x26
            mov x1, x27
            hvc #0x2a
            cmp x0, #1
            csel x4, x4, xzr, eq
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            orr x0, x5, x4, lsl #32
            hvc #0x2c
            wfe
            b __k29_drv_vm_el1

        .global __k29_app_vm_el1
        __k29_app_vm_el1:
            mov x19, x0
            mov x20, x1
            tlbi vmalle1
            dsb ish
            isb
            mrs x2, sctlr_el1
            mov x3, #0x1005
            movk x3, #0x0008, lsl #16
            orr x2, x2, x3
            msr sctlr_el1, x2
            isb
            movz x14, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x14, #0x04]
            mov w10, #1
            str w10, [x14, #0x00]
            dsb sy
            isb
            mov x4, #1
            mov x5, xzr
            msr daifclr, #2
            isb
            hvc #0x29
            movz x6, #0x8000, lsl #16
        98:
            cbnz x5, 99f
            yield
            subs x6, x6, #1
            b.ne 98b
        99:
            msr daifset, #2
            isb
            cmp x5, #2
            csel x4, x4, xzr, eq
            // Probe `BAR4` (`0x1000_0000`); `pCPU 1` Stage-2 must trap and skip this load.
            ldr w10, [x20]
            // Receive entropy digest relayed from the concurrent Driver VM on `pCPU 0`.
            mov x0, x19
            hvc #0x2b
            cmp x0, #0
            csel x4, x4, xzr, ne
            dsb ish
            mrs x2, sctlr_el1
            bic x2, x2, x3
            msr sctlr_el1, x2
            isb
            orr x0, x5, x4, lsl #32
            hvc #0x2c
            wfe
            b __k29_app_vm_el1

        .section .bss
        .balign 8
        __k32_saved_el2_sp:
            .quad 0

        .section .text.vectors.el2, "ax"
        .balign 2048
        .global __k32_vectors
        __k32_vectors:
            // Current EL with SP0
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            // Current EL with SPx
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            // Lower EL using AArch64
            .balign 128
            b __k32_sync_el1
            .balign 128
            b __k32_irq_el1
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            // Lower EL using AArch32
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang

        .text
        .macro K32_SAVE_CTX
            sub sp, sp, #16
            stp x9, x10, [sp]
            mrs x9, tpidr_el2
            stp x0, x1, [x9, #0]
            stp x2, x3, [x9, #16]
            stp x4, x5, [x9, #32]
            stp x6, x7, [x9, #48]
            str x8, [x9, #64]
            stp x11, x12, [x9, #88]
            stp x13, x14, [x9, #104]
            stp x15, x16, [x9, #120]
            stp x17, x18, [x9, #136]
            stp x19, x20, [x9, #152]
            stp x21, x22, [x9, #168]
            stp x23, x24, [x9, #184]
            stp x25, x26, [x9, #200]
            stp x27, x28, [x9, #216]
            stp x29, x30, [x9, #232]
            ldp x11, x12, [sp]
            stp x11, x12, [x9, #72]
            add sp, sp, #16
            mrs x10, sp_el1
            mrs x11, elr_el2
            stp x10, x11, [x9, #248]
            mrs x10, spsr_el2
            mrs x11, vttbr_el2
            stp x10, x11, [x9, #264]
            mrs x10, ttbr0_el1
            mrs x11, sctlr_el1
            stp x10, x11, [x9, #280]
            mrs x10, vbar_el1
            mrs x11, mair_el1
            stp x10, x11, [x9, #296]
            mrs x10, tcr_el1
            str x10, [x9, #312]
        .endm

        __k32_sync_el1:
            K32_SAVE_CTX
            mrs x0, esr_el2
            mrs x1, far_el2
            bl k32_sync_handler
            cmp x0, #2
            b.eq __k32_sched_return
            b __k32_restore_and_eret

        __k32_irq_el1:
            K32_SAVE_CTX
            bl k32_irq_handler
            cmp x0, #2
            b.eq __k32_sched_return
            b __k32_restore_and_eret

        .global k32_enter_sched
        k32_enter_sched:
            sub sp, sp, #96
            stp x19, x20, [sp, #0]
            stp x21, x22, [sp, #16]
            stp x23, x24, [sp, #32]
            stp x25, x26, [sp, #48]
            stp x27, x28, [sp, #64]
            stp x29, x30, [sp, #80]
            adrp x9, __k32_saved_el2_sp
            add x9, x9, :lo12:__k32_saved_el2_sp
            mov x10, sp
            str x10, [x9]

        __k32_restore_and_eret:
            mrs x9, tpidr_el2
            ldp x10, x11, [x9, #248]
            msr sp_el1, x10
            msr elr_el2, x11
            ldp x10, x11, [x9, #264]
            msr spsr_el2, x10
            msr vttbr_el2, x11
            ldp x10, x11, [x9, #280]
            msr ttbr0_el1, x10
            msr sctlr_el1, x11
            ldp x10, x11, [x9, #296]
            msr vbar_el1, x10
            msr mair_el1, x11
            ldr x10, [x9, #312]
            msr tcr_el1, x10
            dsb ish
            tlbi vmalls12e1
            dsb ish
            isb
            ldp x0, x1, [x9, #0]
            ldp x2, x3, [x9, #16]
            ldp x4, x5, [x9, #32]
            ldp x6, x7, [x9, #48]
            ldr x8, [x9, #64]
            ldp x10, x11, [x9, #80]
            ldp x12, x13, [x9, #96]
            ldp x14, x15, [x9, #112]
            ldp x16, x17, [x9, #128]
            ldr x18, [x9, #144]
            ldp x19, x20, [x9, #152]
            ldp x21, x22, [x9, #168]
            ldp x23, x24, [x9, #184]
            ldp x25, x26, [x9, #200]
            ldp x27, x28, [x9, #216]
            ldp x29, x30, [x9, #232]
            ldr x9, [x9, #72]
            eret

        __k32_sched_return:
            adrp x9, __k32_saved_el2_sp
            add x9, x9, :lo12:__k32_saved_el2_sp
            ldr x10, [x9]
            mov sp, x10
            ldp x29, x30, [sp, #80]
            ldp x27, x28, [sp, #64]
            ldp x25, x26, [sp, #48]
            ldp x23, x24, [sp, #32]
            ldp x21, x22, [sp, #16]
            ldp x19, x20, [sp, #0]
            add sp, sp, #96
            ret

        .global __k32_vm_a
        __k32_vm_a:
            mov x28, x0
            mov x20, x1
            // Seed unique VM A canaries in `x21..x26`, private `VBAR_EL1`, and stack canary.
            movz x21, #0x4156, lsl #48
            movk x21, #0x0001, lsl #32
            movk x21, #1
            add x22, x21, #1
            add x23, x21, #2
            add x24, x21, #3
            add x25, x21, #4
            add x26, x21, #5
            movz x10, #0x5354, lsl #48
            movk x10, #0x414B, lsl #32
            movk x10, #0x3332, lsl #16
            movk x10, #0x4131
            str x10, [sp, #-16]!
            adrp x11, __k14_guest_vectors
            add x11, x11, :lo12:__k14_guest_vectors
            msr vbar_el1, x11
            isb
            // Write VM A secret into private `VMID 1` IPA `0x4100_0000`.
            movz x12, #0x4B33, lsl #48
            movk x12, #0x3256, lsl #32
            movk x12, #0x4D41, lsl #16
            movk x12, #0x5345
            str x12, [x20]
            dsb ish
            mov x19, xzr
        103:
            mrs x27, cntpct_el0
        101:
            add x19, x19, #1
            mrs x9, cntpct_el0
            sub x9, x9, x27
            cmp x9, x28
            b.lo 101b
            hvc #0x320
            cbnz x9, 103b
            // Verify all VM A registers, `VBAR_EL1`, stack canary, and private secret survived preemption.
            mov x0, #1
            movz x10, #0x4156, lsl #48
            movk x10, #0x0001, lsl #32
            movk x10, #1
            cmp x21, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x22, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x23, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x24, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x25, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x26, x10
            csel x0, x0, xzr, eq
            mrs x10, vbar_el1
            adrp x11, __k14_guest_vectors
            add x11, x11, :lo12:__k14_guest_vectors
            cmp x10, x11
            csel x0, x0, xzr, eq
            ldr x10, [sp], #16
            movz x11, #0x5354, lsl #48
            movk x11, #0x414B, lsl #32
            movk x11, #0x3332, lsl #16
            movk x11, #0x4131
            cmp x10, x11
            csel x0, x0, xzr, eq
            ldr x10, [x20]
            str xzr, [x20]
            dsb ish
            movz x12, #0x4B33, lsl #48
            movk x12, #0x3256, lsl #32
            movk x12, #0x4D41, lsl #16
            movk x12, #0x5345
            mov x2, xzr
            cmp x10, x12
            cset x2, eq
            mov x1, x19
            hvc #0x2d
            wfe
            b __k32_vm_a

        .global __k32_vm_b
        __k32_vm_b:
            mov x28, x0
            mov x20, x1
            // Seed unique VM B canaries in `x21..x26`, distinct `VBAR_EL1`, and stack canary.
            movz x21, #0x4256, lsl #48
            movk x21, #0x0002, lsl #32
            movk x21, #1
            add x22, x21, #1
            add x23, x21, #2
            add x24, x21, #3
            add x25, x21, #4
            add x26, x21, #5
            movz x10, #0x5354, lsl #48
            movk x10, #0x414B, lsl #32
            movk x10, #0x3332, lsl #16
            movk x10, #0x4232
            str x10, [sp, #-16]!
            adrp x11, __k15_guest_vectors
            add x11, x11, :lo12:__k15_guest_vectors
            msr vbar_el1, x11
            isb
            // Probe `K8_PRIVATE_IPA`; `VMID 2` must trap Stage-2 fault and skip this load.
            ldr x10, [x20]
            mov x19, xzr
        104:
            mrs x27, cntpct_el0
        102:
            add x19, x19, #1
            mrs x9, cntpct_el0
            sub x9, x9, x27
            cmp x9, x28
            b.lo 102b
            hvc #0x320
            cbnz x9, 104b
            // Verify all VM B registers, `VBAR_EL1`, and stack canary survived preemption.
            mov x0, #1
            movz x10, #0x4256, lsl #48
            movk x10, #0x0002, lsl #32
            movk x10, #1
            cmp x21, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x22, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x23, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x24, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x25, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x26, x10
            csel x0, x0, xzr, eq
            mrs x10, vbar_el1
            adrp x11, __k15_guest_vectors
            add x11, x11, :lo12:__k15_guest_vectors
            cmp x10, x11
            csel x0, x0, xzr, eq
            ldr x10, [sp], #16
            movz x11, #0x5354, lsl #48
            movk x11, #0x414B, lsl #32
            movk x11, #0x3332, lsl #16
            movk x11, #0x4232
            cmp x10, x11
            csel x0, x0, xzr, eq
            mov x1, x19
            mov x2, xzr
            hvc #0x2d
            wfe
            b __k32_vm_b

        .section .bss
        .balign 8
        __k34_saved_el2_sp:
            .quad 0
            .quad 0

        .section .text.vectors.el2, "ax"
        .balign 2048
        .global __k34_vectors
        __k34_vectors:
            // Current EL with SP0
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            // Current EL with SPx
            .balign 128
            b __k7_hang
            .balign 128
            b __k34_el2_irq_spx
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            // Lower EL using AArch64
            .balign 128
            b __k34_sync_el1
            .balign 128
            b __k34_irq_el1
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            // Lower EL using AArch32
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang

        .text
        __k34_el2_irq_spx:
            sub sp, sp, #176
            stp x0, x1, [sp, #0]
            stp x2, x3, [sp, #16]
            stp x4, x5, [sp, #32]
            stp x6, x7, [sp, #48]
            stp x8, x9, [sp, #64]
            stp x10, x11, [sp, #80]
            stp x12, x13, [sp, #96]
            stp x14, x15, [sp, #112]
            stp x16, x17, [sp, #128]
            stp x18, x19, [sp, #144]
            stp x29, x30, [sp, #160]
            bl k34_el2_self_irq_handler
            ldp x29, x30, [sp, #160]
            ldp x18, x19, [sp, #144]
            ldp x16, x17, [sp, #128]
            ldp x14, x15, [sp, #112]
            ldp x12, x13, [sp, #96]
            ldp x10, x11, [sp, #80]
            ldp x8, x9, [sp, #64]
            ldp x6, x7, [sp, #48]
            ldp x4, x5, [sp, #32]
            ldp x2, x3, [sp, #16]
            ldp x0, x1, [sp, #0]
            add sp, sp, #176
            eret

        __k34_sync_el1:
            K32_SAVE_CTX
            mrs x0, esr_el2
            mrs x1, far_el2
            bl k34_sync_handler
            cmp x0, #2
            b.eq __k34_vcpu_return
            b __k32_restore_and_eret

        __k34_irq_el1:
            K32_SAVE_CTX
            bl k34_irq_handler
            cmp x0, #2
            b.eq __k34_vcpu_return
            b __k32_restore_and_eret

        .global k34_run_vcpu
        k34_run_vcpu:
            sub sp, sp, #96
            stp x19, x20, [sp, #0]
            stp x21, x22, [sp, #16]
            stp x23, x24, [sp, #32]
            stp x25, x26, [sp, #48]
            stp x27, x28, [sp, #64]
            stp x29, x30, [sp, #80]
            mrs x9, mpidr_el1
            and x9, x9, #0xFF
            lsl x9, x9, #3
            adrp x10, __k34_saved_el2_sp
            add x10, x10, :lo12:__k34_saved_el2_sp
            add x9, x10, x9
            mov x10, sp
            str x10, [x9]
            b __k32_restore_and_eret

        __k34_vcpu_return:
            mrs x9, mpidr_el1
            and x9, x9, #0xFF
            lsl x9, x9, #3
            adrp x10, __k34_saved_el2_sp
            add x10, x10, :lo12:__k34_saved_el2_sp
            add x9, x10, x9
            ldr x10, [x9]
            mov sp, x10
            ldp x29, x30, [sp, #80]
            ldp x27, x28, [sp, #64]
            ldp x25, x26, [sp, #48]
            ldp x23, x24, [sp, #32]
            ldp x21, x22, [sp, #16]
            ldp x19, x20, [sp, #0]
            add sp, sp, #96
            ret

        .global __k34_el2_cpu1_entry
        __k34_el2_cpu1_entry:
            mov sp, x0
            msr cptr_el2, xzr
            isb
            bl k34_el2_cpu1_main
        1:
            wfe
            b 1b

        .global __k34_migrating_guest
        __k34_migrating_guest:
            mov x28, x0
            mov x20, x1
            // Capture virtual `MPIDR_EL1` (`VMPIDR_EL2`) on source `pCPU 0`.
            mrs x18, mpidr_el1
            // Seed unique canaries in `x21..x26`, private `VBAR_EL1`, and stack canary.
            movz x21, #0x4B33, lsl #48
            movk x21, #0x3400, lsl #32
            movk x21, #1
            add x22, x21, #1
            add x23, x21, #2
            add x24, x21, #3
            add x25, x21, #4
            add x26, x21, #5
            movz x10, #0x5354, lsl #48
            movk x10, #0x414B, lsl #32
            movk x10, #0x3334, lsl #16
            movk x10, #0x4D49
            str x10, [sp, #-16]!
            adrp x11, __k14_guest_vectors
            add x11, x11, :lo12:__k14_guest_vectors
            msr vbar_el1, x11
            isb
            // Write private `VMID 1` secret on `pCPU 0` before preemption.
            movz x12, #0x4D49, lsl #48
            movk x12, #0x4752, lsl #32
            movk x12, #0x4154, lsl #16
            movk x12, #0x4534
            str x12, [x20]
            dsb ish
            mov x19, xzr
            mrs x27, cntpct_el0
        103:
            add x19, x19, #1
            mrs x9, cntpct_el0
            sub x9, x9, x27
            cmp x9, x28
            b.lo 103b
            // Capture virtual `MPIDR_EL1` (`VMPIDR_EL2`) after resuming on `pCPU 1`.
            mrs x3, mpidr_el1
            // Verify GPR canaries, `VBAR_EL1`, stack canary, and private secret survived migration.
            mov x0, #1
            movz x10, #0x4B33, lsl #48
            movk x10, #0x3400, lsl #32
            movk x10, #1
            cmp x21, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x22, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x23, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x24, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x25, x10
            csel x0, x0, xzr, eq
            add x10, x10, #1
            cmp x26, x10
            csel x0, x0, xzr, eq
            mrs x10, vbar_el1
            adrp x11, __k14_guest_vectors
            add x11, x11, :lo12:__k14_guest_vectors
            cmp x10, x11
            csel x0, x0, xzr, eq
            ldr x10, [sp], #16
            movz x11, #0x5354, lsl #48
            movk x11, #0x414B, lsl #32
            movk x11, #0x3334, lsl #16
            movk x11, #0x4D49
            cmp x10, x11
            csel x0, x0, xzr, eq
            ldr x10, [x20]
            str xzr, [x20]
            dsb ish
            movz x12, #0x4D49, lsl #48
            movk x12, #0x4752, lsl #32
            movk x12, #0x4154, lsl #16
            movk x12, #0x4534
            mov x2, xzr
            cmp x10, x12
            cset x2, eq
            mov x1, x18
            mov x4, x19
            hvc #0x2f
            wfe
            b __k34_migrating_guest

        .global __k35_branch_a_el1
        __k35_branch_a_el1:
            // Read shared parent snapshot words prior to CoW write fault.
            ldr x9, [x0]
            ldr x10, [x0, #8]
            mov x20, #1
            movz x14, #0x4241, lsl #48
            movk x14, #0x5345, lsl #32
            movk x14, #0x534E, lsl #16
            movk x14, #0x4150
            cmp x9, x14
            csel x20, x20, xzr, eq
            movz x15, #0x534E, lsl #48
            movk x15, #0x4150, lsl #32
            movk x15, #0x5348, lsl #16
            movk x15, #0x4F54
            cmp x10, x15
            csel x20, x20, xzr, eq
            // Trigger Stage-2 L3 RO fault; EL2 copies parent frame, promotes `L3[0]` RW, retries.
            movz x11, #0x434F, lsl #48
            movk x11, #0x574D, lsl #32
            movk x11, #0x5554, lsl #16
            movk x11, #0x4135
            str x11, [x0]
            dsb ish
            // Verify private mutation landed and sibling word copied intact.
            ldr x12, [x0]
            ldr x13, [x0, #8]
            cmp x12, x11
            csel x20, x20, xzr, eq
            cmp x13, x15
            csel x20, x20, xzr, eq
            // Exceed `K35_DIRTY_BUDGET` on second page; EL2 inspects `x0` and evicts fail-closed.
            mov x0, x20
            str xzr, [x1]
        1:
            wfe
            b 1b

        .global __k35_parent_verify_el1
        __k35_parent_verify_el1:
            ldr x9, [x0]
            ldr x10, [x0, #8]
            mov x0, #1
            movz x14, #0x4241, lsl #48
            movk x14, #0x5345, lsl #32
            movk x14, #0x534E, lsl #16
            movk x14, #0x4150
            cmp x9, x14
            csel x0, x0, xzr, eq
            movz x15, #0x534E, lsl #48
            movk x15, #0x4150, lsl #32
            movk x15, #0x5348, lsl #16
            movk x15, #0x4F54
            cmp x10, x15
            csel x0, x0, xzr, eq
            hvc #0x30
        1:
            wfe
            b 1b

        .section .bss
        .balign 8
        __k36_saved_el2_sp:
            .quad 0
        .balign 4
        __k36_fp_dirty:
            .word 0

        .section .text.vectors.el2, "ax"
        .balign 2048
        .global __k36_vectors
        __k36_vectors:
            // Current EL with SP0
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            // Current EL with SPx
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            // Lower EL using AArch64
            .balign 128
            b __k36_sync_el1
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            // Lower EL using AArch32
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang
            .balign 128
            b __k7_hang

        .text
        k36_fp_save_tpidr:
            mrs x9, tpidr_el2
            stp q0, q1, [x9, #0]
            stp q2, q3, [x9, #32]
            stp q4, q5, [x9, #64]
            stp q6, q7, [x9, #96]
            stp q8, q9, [x9, #128]
            stp q10, q11, [x9, #160]
            stp q12, q13, [x9, #192]
            stp q14, q15, [x9, #224]
            stp q16, q17, [x9, #256]
            stp q18, q19, [x9, #288]
            stp q20, q21, [x9, #320]
            stp q22, q23, [x9, #352]
            stp q24, q25, [x9, #384]
            stp q26, q27, [x9, #416]
            stp q28, q29, [x9, #448]
            stp q30, q31, [x9, #480]
            mrs x10, fpcr
            mrs x11, fpsr
            add x9, x9, #512
            stp x10, x11, [x9]
            ret

        .global k36_fp_restore_tpidr
        k36_fp_restore_tpidr:
            mrs x9, tpidr_el2
            ldp q0, q1, [x9, #0]
            ldp q2, q3, [x9, #32]
            ldp q4, q5, [x9, #64]
            ldp q6, q7, [x9, #96]
            ldp q8, q9, [x9, #128]
            ldp q10, q11, [x9, #160]
            ldp q12, q13, [x9, #192]
            ldp q14, q15, [x9, #224]
            ldp q16, q17, [x9, #256]
            ldp q18, q19, [x9, #288]
            ldp q20, q21, [x9, #320]
            ldp q22, q23, [x9, #352]
            ldp q24, q25, [x9, #384]
            ldp q26, q27, [x9, #416]
            ldp q28, q29, [x9, #448]
            ldp q30, q31, [x9, #480]
            add x9, x9, #512
            ldp x10, x11, [x9]
            msr fpcr, x10
            msr fpsr, x11
            isb
            ret

        __k36_sync_el1:
            msr cptr_el2, xzr
            isb
            sub sp, sp, #176
            stp x0, x1, [sp, #0]
            stp x2, x3, [sp, #16]
            stp x4, x5, [sp, #32]
            stp x6, x7, [sp, #48]
            stp x8, x9, [sp, #64]
            stp x10, x11, [sp, #80]
            stp x12, x13, [sp, #96]
            stp x14, x15, [sp, #112]
            stp x16, x17, [sp, #128]
            stp x18, x19, [sp, #144]
            stp x29, x30, [sp, #160]
            adrp x9, __k36_fp_dirty
            add x9, x9, :lo12:__k36_fp_dirty
            ldr w10, [x9]
            cbz w10, 31f
            bl k36_fp_save_tpidr
        31:
            mrs x0, esr_el2
            mrs x1, far_el2
            mov x2, sp
            bl k36_sync_handler
            cmp x0, #2
            b.eq __k36_el1_return
            cmp x0, #4
            b.ne __k7_hang
            bl k36_fp_restore_tpidr
            adrp x9, __k36_fp_dirty
            add x9, x9, :lo12:__k36_fp_dirty
            mov w10, #1
            str w10, [x9]
            ldp x29, x30, [sp, #160]
            ldp x18, x19, [sp, #144]
            ldp x16, x17, [sp, #128]
            ldp x14, x15, [sp, #112]
            ldp x12, x13, [sp, #96]
            ldp x10, x11, [sp, #80]
            ldp x8, x9, [sp, #64]
            ldp x6, x7, [sp, #48]
            ldp x4, x5, [sp, #32]
            ldp x2, x3, [sp, #16]
            ldp x0, x1, [sp, #0]
            add sp, sp, #176
            eret

        .global k36_enter_el1_with_tfp
        k36_enter_el1_with_tfp:
            sub sp, sp, #96
            stp x19, x20, [sp, #0]
            stp x21, x22, [sp, #16]
            stp x23, x24, [sp, #32]
            stp x25, x26, [sp, #48]
            stp x27, x28, [sp, #64]
            stp x29, x30, [sp, #80]
            adrp x9, __k36_saved_el2_sp
            add x9, x9, :lo12:__k36_saved_el2_sp
            mov x10, sp
            str x10, [x9]
            adrp x9, __k36_fp_dirty
            add x9, x9, :lo12:__k36_fp_dirty
            str wzr, [x9]
            msr elr_el2, x0
            msr sp_el1, x1
            msr spsr_el2, x4
            mov x0, x2
            mov x1, x3
            msr cptr_el2, x5
            isb
            eret

        __k36_el1_return:
            ldr x0, [sp, #0]
            adrp x9, __k36_saved_el2_sp
            add x9, x9, :lo12:__k36_saved_el2_sp
            ldr x10, [x9]
            mov sp, x10
            ldp x29, x30, [sp, #80]
            ldp x27, x28, [sp, #64]
            ldp x25, x26, [sp, #48]
            ldp x23, x24, [sp, #32]
            ldp x21, x22, [sp, #16]
            ldp x19, x20, [sp, #0]
            add sp, sp, #96
            ret

        .global __k36_int_only_el1
        __k36_int_only_el1:
            movz x9, #0x4B33, lsl #48
            movk x9, #0x3649, lsl #32
            movk x9, #0x4E54, lsl #16
            movk x9, #0x4F4B
            mov x0, x9
            hvc #0x31
        1:
            wfe
            b 1b

        .global __k36_vm_a_seed_el1
        __k36_vm_a_seed_el1:
            mov x9, x0
            add x10, x9, #1
            fmov d0, x9
            ins v0.d[1], x10
            add x9, x9, #2
            add x10, x9, #1
            fmov d1, x9
            ins v1.d[1], x10
            add x9, x9, #2
            add x10, x9, #1
            fmov d2, x9
            ins v2.d[1], x10
            add x9, x9, #2
            add x10, x9, #1
            fmov d3, x9
            ins v3.d[1], x10
            mov x0, #1
            hvc #0x31
        1:
            wfe
            b 1b

        .global __k36_vm_b_probe_el1
        __k36_vm_b_probe_el1:
            mov x12, x0
            // First `umov` traps `CPTR_EL2.TFP`; EL2 restores zeroed `K36_FP_CTX[1]` and retries.
            umov x9, v0.d[0]
            mov x11, x9
            umov x9, v0.d[1]
            orr x11, x11, x9
            umov x9, v1.d[0]
            orr x11, x11, x9
            umov x9, v1.d[1]
            orr x11, x11, x9
            umov x9, v2.d[0]
            orr x11, x11, x9
            umov x9, v2.d[1]
            orr x11, x11, x9
            umov x9, v3.d[0]
            orr x11, x11, x9
            umov x9, v3.d[1]
            orr x11, x11, x9
            // Write VM B's distinct vector pattern into `q0..q3`.
            mov x9, x12
            add x10, x9, #1
            fmov d0, x9
            ins v0.d[1], x10
            add x9, x9, #2
            add x10, x9, #1
            fmov d1, x9
            ins v1.d[1], x10
            add x9, x9, #2
            add x10, x9, #1
            fmov d2, x9
            ins v2.d[1], x10
            add x9, x9, #2
            add x10, x9, #1
            fmov d3, x9
            ins v3.d[1], x10
            cmp x11, xzr
            cset x0, eq
            hvc #0x31
        1:
            wfe
            b 1b

        .global __k36_vm_a_verify_el1
        __k36_vm_a_verify_el1:
            mov x12, x0
            mov x11, #1
            umov x9, v0.d[0]
            cmp x9, x12
            csel x11, x11, xzr, eq
            add x12, x12, #1
            umov x9, v0.d[1]
            cmp x9, x12
            csel x11, x11, xzr, eq
            add x12, x12, #1
            umov x9, v1.d[0]
            cmp x9, x12
            csel x11, x11, xzr, eq
            add x12, x12, #1
            umov x9, v1.d[1]
            cmp x9, x12
            csel x11, x11, xzr, eq
            add x12, x12, #1
            umov x9, v2.d[0]
            cmp x9, x12
            csel x11, x11, xzr, eq
            add x12, x12, #1
            umov x9, v2.d[1]
            cmp x9, x12
            csel x11, x11, xzr, eq
            add x12, x12, #1
            umov x9, v3.d[0]
            cmp x9, x12
            csel x11, x11, xzr, eq
            add x12, x12, #1
            umov x9, v3.d[1]
            cmp x9, x12
            csel x11, x11, xzr, eq
            mov x0, x11
            hvc #0x31
        1:
            wfe
            b 1b

        .global __k37_trapped_guest_el1
        __k37_trapped_guest_el1:
            mov x19, #1
            // Probe 1 (`HCR_EL2.TSC`): rogue `PSCI_SYSTEM_OFF` `SMC #0` must return `-1`.
            movz x0, #0x8400, lsl #16
            movk x0, #0x0008
            smc #0
            cmn x0, #1
            csel x19, x19, xzr, eq
            // Probe 2 (`MDCR_EL2.TPM`): `PMCCNTR_EL0` read must trap and return `0`.
            mov x10, #0xDEAD
            mrs x10, pmccntr_el0
            cmp x10, xzr
            csel x19, x19, xzr, eq
            // Probe 3 (`MDCR_EL2.TDA`): `MDSCR_EL1` read must trap and return `0`.
            mov x11, #0xBEEF
            mrs x11, mdscr_el1
            cmp x11, xzr
            csel x19, x19, xzr, eq
            // Probe 4 (`HCR_EL2.TVM`): `SCTLR_EL1` write with `WXN = 0` must receive `WXN = 1`.
            mov x12, #(1 << 12)
            msr sctlr_el1, x12
            isb
            mrs x13, sctlr_el1
            tst x13, #(1 << 19)
            csel x19, x19, xzr, ne
            mov x0, x19
            hvc #0x32
        1:
            wfe
            b 1b

        .balign 2048
        .global __k38_guest_vectors
        __k38_guest_vectors:
            // Current EL with SP0
            b __k38_guest_hang
            .balign 128
            b __k38_guest_irq
            .balign 128
            b __k38_guest_hang
            .balign 128
            b __k38_guest_hang
            // Current EL with SPx
            .balign 128
            b __k38_guest_hang
            .balign 128
            b __k38_guest_irq
            .balign 128
            b __k38_guest_hang
            .balign 128
            b __k38_guest_hang
            // Lower EL using AArch64
            .balign 128
            b __k38_guest_hang
            .balign 128
            b __k38_guest_hang
            .balign 128
            b __k38_guest_hang
            .balign 128
            b __k38_guest_hang
            // Lower EL using AArch32
            .balign 128
            b __k38_guest_hang
            .balign 128
            b __k38_guest_hang
            .balign 128
            b __k38_guest_hang
            .balign 128
            b __k38_guest_hang

        __k38_guest_hang:
            wfe
            b __k38_guest_hang

        __k38_guest_irq:
            movz x10, #0x0804, lsl #16
            ldr w11, [x10, #0x0c]
            and x12, x11, #0x03ff
            cmp x12, #1020
            b.hs 1f
            lsl x19, x19, #8
            orr x19, x19, x12
            add x20, x20, #1
            str w11, [x10, #0x10]
            dsb sy
            isb
        1:
            eret

        .global __k38_guest_el1
        __k38_guest_el1:
            mov x19, xzr
            mov x20, xzr
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            msr daifclr, #2
            isb
            movz x1, #0x4, lsl #16
        1:
            cmp x20, #3
            b.hs 2f
            subs x1, x1, #1
            b.ne 1b
        2:
            msr daifset, #2
            isb
            mov x0, x19
            mov x1, x20
            hvc #0x33
        3:
            wfe
            b 3b

        .global __k39_el2_cpu1_entry
        __k39_el2_cpu1_entry:
            mov sp, x0
            msr cptr_el2, xzr
            isb
            bl k39_el2_cpu1_main
        1:
            wfe
            b 1b

        .global __k39_guest_cpu1_el1
        __k39_guest_cpu1_el1:
            mov x19, #1
            movz x20, #0x4F4B
            movk x20, #0x4831, lsl #16
            movk x20, #0x3950, lsl #32
            movk x20, #0x4B33, lsl #48
            movz x21, #0x0039
            movk x21, #0xCAFE, lsl #16
            movk x21, #0xBEEF, lsl #32
            movk x21, #0xDEAD, lsl #48
            // Phase 1: prime `pCPU 1` local Stage-2 TLB as RW (zero local `tlbi`).
            str x20, [x0]
            dsb sy
            ldr x10, [x0]
            cmp x10, x20
            csel x19, x19, xzr, eq
            mov x11, #1
            stlr x11, [x1]
            add x12, x1, #8
            movz x13, #0x0200, lsl #16
        1:
            ldar x11, [x12]
            cmp x11, #1
            b.eq 2f
            subs x13, x13, #1
            b.ne 1b
            mov x19, xzr
        2:
            // Phase 2: write after `pCPU 0` downgrades `L3[0]` RW->RO + `TLBI VMALLS12E1IS`.
            str x21, [x0]
            dsb sy
            ldr x10, [x0]
            cmp x10, x20
            csel x19, x19, xzr, eq
            add x12, x1, #16
            mov x11, #1
            stlr x11, [x12]
            add x12, x1, #24
            movz x13, #0x0200, lsl #16
        3:
            ldar x11, [x12]
            cmp x11, #1
            b.eq 4f
            subs x13, x13, #1
            b.ne 3b
            mov x19, xzr
        4:
            // Phase 3: read after `pCPU 0` unmaps `L3[0]` + `TLBI IPAS2E1IS` + `TLBI VMALLE1IS`.
            mov x10, x21
            ldr x10, [x0]
            cmp x10, x21
            csel x19, x19, xzr, eq
            mov x0, x19
            hvc #0x34
        9:
            wfe
            b 9b

        .balign 2048
        .global __k40_guest_vectors
        __k40_guest_vectors:
            // Current EL with SP0
            b __k40_guest_hang
            .balign 128
            b __k40_guest_irq
            .balign 128
            b __k40_guest_fiq
            .balign 128
            b __k40_guest_serror
            // Current EL with SPx
            .balign 128
            b __k40_guest_hang
            .balign 128
            b __k40_guest_irq
            .balign 128
            b __k40_guest_fiq
            .balign 128
            b __k40_guest_serror
            // Lower EL using AArch64
            .balign 128
            b __k40_guest_hang
            .balign 128
            b __k40_guest_hang
            .balign 128
            b __k40_guest_hang
            .balign 128
            b __k40_guest_hang
            // Lower EL using AArch32
            .balign 128
            b __k40_guest_hang
            .balign 128
            b __k40_guest_hang
            .balign 128
            b __k40_guest_hang
            .balign 128
            b __k40_guest_hang

        __k40_guest_hang:
            wfe
            b __k40_guest_hang

        __k40_guest_irq:
            movz x10, #0x0804, lsl #16
            ldr w11, [x10, #0x0c]
            and x22, x11, #0x03ff
            str w11, [x10, #0x10]
            dsb sy
            isb
            eret

        __k40_guest_fiq:
            hvc #0x36
            orr x20, x20, #1
            eret

        __k40_guest_serror:
            mrs x10, esr_el1
            lsr x21, x10, #26
            and x21, x21, #0x3f
            hvc #0x35
            orr x20, x20, #2
            eret

        .global __k40_guest_el1
        __k40_guest_el1:
            mov x19, #1
            mov x20, xzr
            mov x21, xzr
            mov x22, xzr
            ldp x23, x24, [x0]
            // Virtual FIQ (`HCR_EL2.FMO | VF`) delivered while SError stays masked.
            msr daifclr, #1
            isb
            nop
            nop
            msr daifset, #1
            isb
            cmp x20, #1
            csel x19, x19, xzr, eq
            // Virtual SError (`HCR_EL2.AMO | VSE`) recording `ESR_EL1.EC == 47`.
            msr daifclr, #4
            isb
            nop
            nop
            msr daifset, #4
            isb
            cmp x20, #3
            csel x19, x19, xzr, eq
            cmp x21, #47
            csel x19, x19, xzr, eq
            // Enable `GICV`, bump `VMGENID`, receive `vSPI 55`, verify `gen2 != gen1`.
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            hvc #0x37
            msr daifclr, #2
            isb
            nop
            nop
            msr daifset, #2
            isb
            ldp x25, x26, [x0]
            eor x10, x25, x23
            eor x11, x26, x24
            orr x10, x10, x11
            cmp x10, xzr
            csel x19, x19, xzr, ne
            // Attempt hostile write to Stage-2 L3 `RO` `VMGENID` page.
            str xzr, [x0]
            ldr x10, [x0]
            cmp x10, x25
            csel x19, x19, xzr, eq
            mov x0, x19
            mov x1, x21
            mov x2, x22
            hvc #0x38
        1:
            wfe
            b 1b

        .global __k40_wedged_guest_el1
        __k40_wedged_guest_el1:
            msr daifset, #0xF
            isb
            mov x0, #0xDEAD
            mov x19, xzr
        1:
            add x19, x19, #1
            b 1b

        .global __k41_debug_guest_el1
        __k41_debug_guest_el1:
            mov x19, #1
            mov x20, xzr
            mov x21, xzr
            movz x22, #0x5401
            movk x22, #0x4E49, lsl #16
            movk x22, #0x3149, lsl #32
            movk x22, #0x4B34, lsl #48
            movz x23, #0x4F4B
            movk x23, #0x5054, lsl #16
            movk x23, #0x3157, lsl #32
            movk x23, #0x4B34, lsl #48
            // Probe 1: hardware instruction breakpoint (`DBGBVR0_EL1`).
        .global __k41_bpt_target
        __k41_bpt_target:
            add x21, x21, #11
            cmp x21, #11
            csel x19, x19, xzr, eq
            // Probe 2: store-only data watchpoint (`DBGWVR0_EL1`, `LSC = 0b10`).
            ldr x10, [x0]
            cmp x10, x22
            csel x19, x19, xzr, eq
            str x23, [x0]
            ldr x10, [x0]
            cmp x10, x23
            csel x19, x19, xzr, eq
            // Probe 3: hardware single-step (`MDSCR_EL1.SS` + `SPSR_EL2.SS`).
            hvc #0x39
        .global __k41_sstep_insn
        __k41_sstep_insn:
            add x20, x20, #7
        .global __k41_sstep_after
        __k41_sstep_after:
            add x20, x20, #5
            cmp x20, #12
            csel x19, x19, xzr, eq
            // Probe 4: software breakpoint `BRK #0x41` routed directly to `EL2`.
            brk #0x41
            mov x0, x19
            hvc #0x3a
        1:
            wfe
            b 1b

        .global __k42_cache_traps_guest_el1
        __k42_cache_traps_guest_el1:
            mov x19, #1
            movz x14, #0x4000
            movk x14, #0x4020, lsl #16
            movz x15, #0x4C42
            movk x15, #0x4149, lsl #16
            movk x15, #0x3254, lsl #32
            movk x15, #0x4B34, lsl #48
            // Probe 1 (`HCR_EL2.TRVM`): read `TTBR0_EL1` and confirm shadow value.
            mov x10, xzr
            mrs x10, ttbr0_el1
            cmp x10, x14
            csel x19, x19, xzr, eq
            // Probe 2 (`HCR_EL2.TDZ`): `DC ZVA` zeroes `block_bytes` and preserves tail canary.
            dc zva, x0
            dsb sy
            ldr x11, [x0]
            sub x12, x1, #8
            ldr x12, [x0, x12]
            orr x11, x11, x12
            cmp x11, xzr
            csel x19, x19, xzr, eq
            ldr x13, [x0, x1]
            cmp x13, x15
            csel x19, x19, xzr, eq
            // Probe 3 (`HCR_EL2.TPC`): `DC CIVAC` trapped and downgraded to `DC CVAC`.
            dc civac, x0
            dsb sy
            // Probe 4 (`HCR_EL2.TPU`): `IC IALLU` trapped and re-issued by `EL2`.
            ic iallu
            dsb ish
            isb
            mov x0, x19
            hvc #0x3b
        1:
            wfe
            b 1b

        .global __k43_hcr_traps_guest_el1
        __k43_hcr_traps_guest_el1:
            mov x19, #1
            // Probe 1 (`HCR_EL2.TWE`): `sevl` + `wfe` clears the event register so the second `wfe` traps.
            sevl
            wfe
            wfe
            // Probe 2 (`HCR_EL2.TACR`): write probe (WI) then read back (RAZ = 0).
            movz x10, #0xBEEF
            movk x10, #0xDEAD, lsl #16
            msr actlr_el1, x10
            mov x11, #-1
            mrs x11, actlr_el1
            cbz x11, 2f
            mov x19, #0
        2:
            // Probe 3 (`HCR_EL2.TSW`): destructive set/way cache op trapped and denied.
            mov x12, #0x40
            dc cisw, x12
            // Probe 4 (`HCR_EL2.TTLB`): `TLBI VMALLE1` and `TLBI VAE1` trapped and emulated.
            tlbi vmalle1
            movz x13, #0x0200
            movk x13, #0x0004, lsl #16
            tlbi vae1, x13
            dsb ish
            isb
            mov x0, x19
            hvc #0x3c
        1:
            wfe
            b 1b

        .global __k44_mmio_guest_el1
        __k44_mmio_guest_el1:
            mov x19, #1
            mov x1, #0x85
            movz x2, #0x80F1
            movz x3, #0xCAFE
            movk x3, #0x8000, lsl #16
            movz x4, #0x4F38
            movk x4, #0x4D49, lsl #16
            movk x4, #0x344D, lsl #32
            movk x4, #0x4B34, lsl #48
            // Probe 1: 1/2/4/8-byte trapped Stage-2 MMIO writes and unsigned reads.
            strb w1, [x0, #0]
            strh w2, [x0, #2]
            str w3, [x0, #4]
            str x4, [x0, #8]
            ldrb w5, [x0, #0]
            cmp x5, x1
            csel x19, x19, xzr, eq
            ldrh w6, [x0, #2]
            cmp x6, x2
            csel x19, x19, xzr, eq
            ldr w7, [x0, #4]
            cmp x7, x3
            csel x19, x19, xzr, eq
            ldr x8, [x0, #8]
            cmp x8, x4
            csel x19, x19, xzr, eq
            // Probe 2: hardware `SSE=1` sign-extending loads (`SF=0` 32-bit and `SF=1` 64-bit).
            ldrsb w9, [x0, #0]
            sxtb w15, w1
            cmp x9, x15
            csel x19, x19, xzr, eq
            ldrsb x10, [x0, #0]
            sxtb x15, w1
            cmp x10, x15
            csel x19, x19, xzr, eq
            ldrsh x11, [x0, #2]
            sxth x15, w2
            cmp x11, x15
            csel x19, x19, xzr, eq
            ldrsw x12, [x0, #4]
            sxtw x15, w3
            cmp x12, x15
            csel x19, x19, xzr, eq
            // Probe 3: `SRT=31` (`XZR`) zero-register store clears bytes `8..16` safely.
            str xzr, [x0, #8]
            ldr x13, [x0, #8]
            cmp x13, xzr
            csel x19, x19, xzr, eq
            // Probe 4: `STP` produces `ISV=0` Stage-2 abort; `EL2` rejects it without mutating byte 0.
            stp x1, x2, [x0, #0]
            ldrb w14, [x0, #0]
            cmp x14, x1
            csel x19, x19, xzr, eq
            mov x0, x19
            hvc #0x3d
        1:
            wfe
            b 1b

        .global __k45_psci_guest_el1
        __k45_psci_guest_el1:
            mov x16, x0
            mov x17, x1
            mov x19, #1
            // Enable GICv2 virtual CPU interface (`GICV` at `0x0804_0000`).
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            // Probe 1: `PSCI_VERSION` == `1.0` (`0x0001_0000`) and `PSCI_FEATURES(CPU_SUSPEND)` == `0`.
            movz x0, #0x0000
            movk x0, #0x8400, lsl #16
            hvc #0
            movz x14, #0x0001, lsl #16
            cmp x0, x14
            csel x19, x19, xzr, eq
            movz x0, #0x000A
            movk x0, #0x8400, lsl #16
            movz x1, #0x0001
            movk x1, #0xC400, lsl #16
            hvc #0
            cmp x0, xzr
            csel x19, x19, xzr, eq
            // Probe 2: `PSCI_CPU_SUSPEND` Standby woken by hardware `CNTV` `PPI 27`.
            mov x5, xzr
            msr cntv_tval_el0, x16
            mov x12, #1
            msr cntv_ctl_el0, x12
            isb
            movz x0, #0x0001
            movk x0, #0xC400, lsl #16
            mov x1, xzr
            mov x2, xzr
            mov x3, xzr
            hvc #0
            cmp x0, xzr
            csel x19, x19, xzr, eq
            msr daifclr, #2
            isb
            nop
            nop
            msr daifset, #2
            isb
            msr cntv_ctl_el0, xzr
            isb
            cmp x5, #27
            csel x19, x19, xzr, eq
            // Probe 3: `PSCI_CPU_SUSPEND` Powerdown with bad entry IPA returns `-9` (`INVALID_ADDRESS`).
            movz x0, #0x0001
            movk x0, #0xC400, lsl #16
            movz x1, #0x0001, lsl #16
            movz x2, #0x8000, lsl #16
            mov x3, xzr
            hvc #0
            movn x14, #8
            cmp x0, x14
            csel x19, x19, xzr, eq
            // Abort early if Probes 1-3 failed so `__k45_resume_entry` only runs on clean state.
            cbz x19, 2f
            // Probe 4: `PSCI_CPU_SUSPEND` Powerdown woken by `CNTV`, resuming at `__k45_resume_entry` with `K45_CONTEXT_ID`.
            msr cntv_tval_el0, x16
            mov x12, #1
            msr cntv_ctl_el0, x12
            isb
            movz x0, #0x0001
            movk x0, #0xC400, lsl #16
            movz x1, #0x0001, lsl #16
            mov x2, x17
            movz x3, #0x4D31
            movk x3, #0x4152, lsl #16
            movk x3, #0x3557, lsl #32
            movk x3, #0x4B34, lsl #48
            hvc #0
            // Fallthrough guard: powerdown must redirect to `__k45_resume_entry`, never here.
        2:
            mov x0, xzr
            hvc #0x3e
        1:
            wfe
            b 1b

        .global __k45_resume_entry
        __k45_resume_entry:
            movz x14, #0x4D31
            movk x14, #0x4152, lsl #16
            movk x14, #0x3557, lsl #32
            movk x14, #0x4B34, lsl #48
            cmp x0, x14
            cset x0, eq
            hvc #0x3e
        3:
            wfe
            b 3b

        .global __k46_el2_cpu1_entry
        __k46_el2_cpu1_entry:
            mov sp, x0
            msr cptr_el2, xzr
            isb
            bl k46_el2_cpu1_main
        1:
            wfe
            b 1b

        // Allow 500 ms for the other vCPU to run on a busy host. The IRQ
        // handler writes x5 and clobbers x10/x11. Bound a stopped clock too.
        .macro K46_WAIT_VSGI
            mrs x14, cntfrq_el0
            lsr x14, x14, #1
            isb
            mrs x15, cntvct_el0
            mov x12, #0x1000000
        1:
            cbnz x5, 2f
            isb
            mrs x16, cntvct_el0
            sub x16, x16, x15
            cmp x16, x14
            b.hs 2f
            subs x12, x12, #1
            b.ne 1b
        2:
            msr daifset, #2
            isb
        .endm

        .global __k46_vcpu1_el1
        __k46_vcpu1_el1:
            mov x19, #1
            mrs x12, mpidr_el1
            and x12, x12, #0xFF
            cmp x12, #1
            csel x19, x19, xzr, eq
            // Enable banked `GICV` virtual CPU interface (`0x0804_0000`).
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            mov x5, xzr
            msr daifclr, #2
            isb
            hvc #0x3f
            K46_WAIT_VSGI
            cmp x5, #6
            csel x19, x19, xzr, eq
            // Send `vSGI #7` back to `vCPU 0` via trapped `vGICD_SGIR`.
            movz w13, #7
            movk w13, #1, lsl #16
            str w13, [x0]
            mov x0, x5
            mov x1, x19
            hvc #0x40
        3:
            wfe
            b 3b

        .global __k46_vcpu0_el1
        __k46_vcpu0_el1:
            mov x19, #1
            mrs x12, mpidr_el1
            and x12, x12, #0xFF
            cmp x12, xzr
            csel x19, x19, xzr, eq
            // Enable banked `GICV` virtual CPU interface (`0x0804_0000`).
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            mov x5, xzr
            msr daifclr, #2
            isb
            // Send `vSGI #6` to `vCPU 1` via trapped `vGICD_SGIR`.
            movz w13, #6
            movk w13, #2, lsl #16
            str w13, [x0]
            K46_WAIT_VSGI
            cmp x5, #7
            csel x19, x19, xzr, eq
            // Probe invalid target `vCPU 3` (`target_mask = 0x08`, `vSGI #8`).
            movz w13, #8
            movk w13, #8, lsl #16
            str w13, [x0]
            mov x0, x5
            mov x1, x19
            hvc #0x40
        3:
            wfe
            b 3b

        .balign 2048
        .global __k47_vma_vectors
        __k47_vma_vectors:
            // Current EL with SP0
            b __k14_guest_hang
            .balign 128
            b __k47_vma_irq
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            // Current EL with SPx
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k47_vma_irq
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            // Lower EL using AArch64
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            // Lower EL using AArch32
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang
            .balign 128
            b __k14_guest_hang

        __k47_vma_irq:
            movz x10, #0x0804, lsl #16
            ldr w0, [x10, #0x0c]
            hvc #0x41
            // Resumed after `VMID 2` ran and `EL2` restored `GICH_VMCR/APR/LR0` + pended `vSPI 58`.
            movz x10, #0x0804, lsl #16
            ldr w11, [x10, #0x04]
            and w11, w11, #0xF8
            cmp w11, #0xF0
            cset x12, eq
            // Read `GICV_IAR` before EOI(56): restored `GICH_APR` must mask `vSPI 58` (`1023`).
            ldr w13, [x10, #0x0c]
            and w13, w13, #0x03ff
            cmp w13, #1023
            cset x14, eq
            // Deactivate `vSPI 56` via `GICV_EOIR`: clears `GICH_APR` bit 4 and `LR0` Active.
            str w0, [x10, #0x10]
            dsb sy
            isb
            // Read `GICV_IAR` after EOI(56): `vSPI 58` must now be delivered immediately.
            ldr w15, [x10, #0x0c]
            str w15, [x10, #0x10]
            dsb sy
            isb
            and x15, x15, #0x03ff
            and x11, x0, #0x03ff
            orr x11, x11, x15, lsl #16
            orr x11, x11, x12, lsl #32
            orr x0, x11, x14, lsl #33
            hvc #0x43
        1:
            wfe
            b 1b

        .global __k47_vma_el1
        __k47_vma_el1:
            movz x9, #0x0804, lsl #16
            mov w10, #0xF0
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            msr daifclr, #2
            isb
            nop
            nop
            nop
            msr daifset, #2
            isb
            mov x0, xzr
            hvc #0x43
        1:
            wfe
            b 1b

        .global __k47_vmb_el1
        __k47_vmb_el1:
            movz x9, #0x0804, lsl #16
            mov w10, #0xD0
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            mov x5, xzr
            msr daifclr, #2
            isb
            nop
            nop
            nop
            msr daifset, #2
            isb
            ldr w13, [x9, #0x0c]
            and w13, w13, #0x03ff
            cmp w13, #1023
            cset x14, eq
            orr x0, x5, x14, lsl #32
            hvc #0x42
        1:
            wfe
            b 1b

        .global __k48_vsock_guest_el1
        __k48_vsock_guest_el1:
            // Enable `GICV` virtual CPU interface (`0x0804_0000`).
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            bl k48_guest_el1_main
            hvc #0x44
        1:
            wfe
            b 1b

        .global k48_poll_virq
        k48_poll_virq:
            mov x5, xzr
            msr daifclr, #2
            isb
            nop
            nop
            msr daifset, #2
            isb
            mov x0, x5
            ret

        .global k48_mmio_rd
        k48_mmio_rd:
            add x0, x0, x1
            ldr w0, [x0]
            ret

        .global k48_mmio_wr
        k48_mmio_wr:
            add x0, x0, x1
            str w2, [x0]
            ret

        .global __k49_balloon_guest_el1
        __k49_balloon_guest_el1:
            // Enable `GICV` virtual CPU interface (`0x0804_0000`).
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            bl k49_guest_el1_main
            hvc #0x45
        1:
            wfe
            b 1b

        .global k49_probe_read_u64
        k49_probe_read_u64:
            ldr x0, [x0]
            ret

        .global __k50_fs_guest_el1
        __k50_fs_guest_el1:
            // Enable `GICV` virtual CPU interface (`0x0804_0000`).
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            bl k50_guest_el1_main
            hvc #0x46
        1:
            wfe
            b 1b

        .global __k51_con_guest_el1
        __k51_con_guest_el1:
            // Enable `GICV` virtual CPU interface (`0x0804_0000`).
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            bl k51_guest_el1_main
            hvc #0x47
        1:
            wfe
            b 1b

        .global __k53_net_guest_el1
        __k53_net_guest_el1:
            // Enable `GICV` virtual CPU interface (`0x0804_0000`).
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            stp x29, x30, [sp, #-16]!
            bl k53_guest_el1_main
            ldp x29, x30, [sp], #16
            hvc #0x4a
        1:
            wfe
            b 1b

        .global __k54_pager_guest_el1
        __k54_pager_guest_el1:
            // Phase 1: trigger read-missing Stage-2 L3 fault on page 0; EL2 verifies SHA-256
            // and maps `L3[0]` RO+XN before retry.
            ldr x9, [x0]
            ldr x10, [x0, #8]
            mov x20, #1
            movz x14, #0x4B35, lsl #48
            movk x14, #0x3450, lsl #32
            movk x14, #0x3057, lsl #16
            movk x14, #0x3031
            cmp x9, x14
            csel x20, x20, xzr, eq
            movz x15, #0x534E, lsl #48
            movk x15, #0x4150, lsl #32
            movk x15, #0x5041, lsl #16
            movk x15, #0x4745
            cmp x10, x15
            csel x20, x20, xzr, eq
            // Phase 2: trigger RO permission fault on page 0; EL2 copies to private frame,
            // promotes `L3[0]` RW+XN, and retries `str`.
            movz x11, #0x4B35, lsl #48
            movk x11, #0x3443, lsl #32
            movk x11, #0x4F57, lsl #16
            movk x11, #0x4F4B
            str x11, [x0]
            dsb ish
            ldr x12, [x0]
            ldr x13, [x0, #8]
            cmp x12, x11
            csel x20, x20, xzr, eq
            cmp x13, x15
            csel x20, x20, xzr, eq
            // Phase 3: read tampered page 2; EL2 captures x0 and evicts fail-closed.
            mov x0, x20
            ldr x14, [x1]
            mov x0, xzr
            hvc #0x4b
        1:
            wfe
            b 1b

        .global __k52_snap_guest_el1
        __k52_snap_guest_el1:
            mov x20, x0
            mov x21, x1
            // Enable `GICV` virtual CPU interface (`0x0804_0000`).
            movz x9, #0x0804, lsl #16
            mov w10, #0xFF
            str w10, [x9, #0x04]
            mov w10, #1
            str w10, [x9, #0x00]
            dsb sy
            isb
            adrp x11, __k14_guest_vectors
            add x11, x11, :lo12:__k14_guest_vectors
            msr vbar_el1, x11
            isb
            // Seed GPR canaries (`x22..=x27`), stack canary, data page, and initial `VMGENID`.
            movz x22, #0x0001
            movk x22, #0x3200, lsl #32
            movk x22, #0x4B35, lsl #48
            add x23, x22, #1
            add x24, x22, #2
            add x25, x22, #3
            add x26, x22, #4
            add x27, x22, #5
            movz x10, #0x3231
            movk x10, #0x4B35, lsl #16
            movk x10, #0x4150, lsl #32
            movk x10, #0x534E, lsl #48
            str x10, [sp, #-16]!
            movz x11, #0x3031
            movk x11, #0x5245, lsl #16
            movk x11, #0x3250, lsl #32
            movk x11, #0x4B35, lsl #48
            str x11, [x20]
            dsb sy
            ldp x28, x19, [x21]
            hvc #0x48
            // Resumed after cold restore into fresh `VMID 2` frames with `VMGENID` epoch 2.
            mov x15, #1
            movz x12, #0x0001
            movk x12, #0x3200, lsl #32
            movk x12, #0x4B35, lsl #48
            cmp x22, x12
            csel x15, x15, xzr, eq
            add x12, x12, #1
            cmp x23, x12
            csel x15, x15, xzr, eq
            add x12, x12, #1
            cmp x24, x12
            csel x15, x15, xzr, eq
            add x12, x12, #1
            cmp x25, x12
            csel x15, x15, xzr, eq
            add x12, x12, #1
            cmp x26, x12
            csel x15, x15, xzr, eq
            add x12, x12, #1
            cmp x27, x12
            csel x15, x15, xzr, eq
            ldr x10, [sp], #16
            movz x12, #0x3231
            movk x12, #0x4B35, lsl #16
            movk x12, #0x4150, lsl #32
            movk x12, #0x534E, lsl #48
            cmp x10, x12
            csel x15, x15, xzr, eq
            ldr x10, [x20]
            movz x12, #0x3031
            movk x12, #0x5245, lsl #16
            movk x12, #0x3250, lsl #32
            movk x12, #0x4B35, lsl #48
            cmp x10, x12
            csel x15, x15, xzr, eq
            movz x11, #0x5432
            movk x11, #0x4F53, lsl #16
            movk x11, #0x3250, lsl #32
            movk x11, #0x4B35, lsl #48
            str x11, [x20]
            dsb sy
            ldr x10, [x20]
            cmp x10, x11
            csel x15, x15, xzr, eq
            ldp x10, x11, [x21]
            eor x10, x10, x28
            eor x11, x11, x19
            orr x10, x10, x11
            cmp x10, xzr
            csel x15, x15, xzr, ne
            mov x5, xzr
            msr daifclr, #2
            isb
            nop
            nop
            msr daifset, #2
            isb
            cmp x5, #63
            csel x15, x15, xzr, eq
            mov x0, x15
            mov x1, x5
            hvc #0x49
        1:
            wfe
            b 1b
        "#
    );

    /// Handles synchronous EL1 exceptions captured by `__k1_vectors`.
    ///
    /// Returns `1` when the assembly trampoline should advance `ELR_EL1` by 4 bytes
    /// to step past a controlled K3 read-only write-fault probe instruction.
    #[unsafe(no_mangle)]
    pub extern "C" fn k1_sync_exception_handler(esr: u64, far: u64) -> u64 {
        if is_expected_k1_svc(esr) {
            SVC_ESR.store(esr, Ordering::SeqCst);
            SVC_SEEN.store(true, Ordering::SeqCst);
            return 0;
        }
        if DABT_ARMED.load(Ordering::SeqCst) && is_expected_k3_ro_write_fault(esr) {
            DABT_ARMED.store(false, Ordering::SeqCst);
            DABT_ESR.store(esr, Ordering::SeqCst);
            DABT_FAR.store(far, Ordering::SeqCst);
            DABT_SEEN.store(true, Ordering::SeqCst);
            return 1;
        }
        loop {
            // SAFETY: `wfe` parks the core on an unexpected synchronous exception.
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }

    /// Handles EL1 IRQ exceptions captured from `GICv2` (`GICC_IAR` / `GICC_EOIR`).
    #[unsafe(no_mangle)]
    pub extern "C" fn k2_irq_handler() {
        // SAFETY: `GICC_IAR` is identity-mapped Device-nGnRnE MMIO on QEMU `virt`.
        let iar = unsafe { read_volatile((GICC_BASE + GICC_IAR) as *const u32) };
        let intid = iar & 0x03FF;
        if intid == TIMER_PPI_INTID {
            // SAFETY: Disabling `CNTP_CTL_EL0` clears the timer interrupt line before EOI.
            unsafe {
                core::arch::asm!(
                    "msr cntp_ctl_el0, {zero}",
                    "isb",
                    zero = in(reg) 0u64,
                    options(nomem, nostack),
                );
            }
            TIMER_IRQ_ID.store(intid, Ordering::SeqCst);
            TIMER_IRQ_SEEN.store(true, Ordering::SeqCst);
        } else if intid == SGI_IPI_INTID && K9_IPI_MAILBOX.load(Ordering::SeqCst) == K9_IPI_TOKEN {
            CPU1_IPI_ID.store(intid, Ordering::SeqCst);
            CPU1_IPI_SEEN.store(true, Ordering::SeqCst);
        }
        if intid < mn_k::GIC_SPURIOUS_MIN {
            // SAFETY: Writing the acknowledged `iar` token completes interrupt handling on `GICv2`.
            unsafe {
                write_volatile((GICC_BASE + GICC_EOIR) as *mut u32, iar);
            }
        }
    }

    fn pl011_tx_full() -> bool {
        // SAFETY: K0/K1/K2 map the QEMU `virt` PL011 flag register at a fixed address.
        let fr = unsafe { read_volatile((PL011_BASE + PL011_FR) as *const u32) };
        (fr & PL011_FR_TXFF) != 0
    }

    fn pl011_write(byte: u8) {
        // SAFETY: K0/K1/K2 map the QEMU `virt` PL011 data register at a fixed address.
        unsafe {
            write_volatile((PL011_BASE + PL011_DR) as *mut u32, u32::from(byte));
        }
    }

    fn read_current_el() -> u8 {
        let raw: u64;
        // SAFETY: Reading `CurrentEL` is non-faulting at EL1 and has no memory side effects.
        unsafe {
            core::arch::asm!("mrs {el}, CurrentEL", el = out(reg) raw, options(nomem, nostack));
        }
        decode_current_el(raw)
    }

    fn install_vectors_and_verify() -> bool {
        let base = (&raw const __k1_vectors) as u64;
        let readback: u64;
        // SAFETY: `__k1_vectors` is 2048-byte aligned and lives permanently in `.text.vectors`.
        unsafe {
            core::arch::asm!(
                "msr vbar_el1, {base}",
                "isb",
                "mrs {out}, vbar_el1",
                base = in(reg) base,
                out = out(reg) readback,
                options(nomem, nostack),
            );
        }
        readback == base
    }

    fn trigger_k1_svc() -> bool {
        SVC_SEEN.store(false, Ordering::SeqCst);
        SVC_ESR.store(0, Ordering::SeqCst);
        // SAFETY: `vbar_el1` points to `__k1_vectors`, which saves registers, records `esr_el1`, and returns via `eret`.
        unsafe {
            core::arch::asm!("svc #1", options(nomem, nostack));
        }
        SVC_SEEN.load(Ordering::SeqCst) && is_expected_k1_svc(SVC_ESR.load(Ordering::SeqCst))
    }

    fn enable_stage1_mmu() -> (bool, bool) {
        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        let l1_pa = L1_TABLE.0.get() as u64;
        let l2_pa = L2_TABLE.0.get() as u64;
        let l3_pa = L3_TABLE.0.get() as u64;
        // SAFETY: Single-core EL1 initialization before MMU activation; references do not alias.
        let built = unsafe {
            let l1 = &mut *L1_TABLE.0.get();
            let l2 = &mut *L2_TABLE.0.get();
            let l3 = &mut *L3_TABLE.0.get();
            build_stage1_tables(layout, l1, l2, l3, l2_pa, l3_pa)
        };
        if !built {
            return (false, false);
        }

        let sctlr: u64;
        // SAFETY: Identity tables map MMIO as Device-nGnRnE and kernel sections as W^X Normal RAM.
        unsafe {
            core::arch::asm!(
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "msr ttbr0_el1, {ttbr}",
                "dsb ish",
                "isb",
                "tlbi vmalle1",
                "dsb ish",
                "isb",
                "mrs {sctlr}, sctlr_el1",
                "orr {sctlr}, {sctlr}, {flags}",
                "msr sctlr_el1, {sctlr}",
                "isb",
                "mrs {sctlr}, sctlr_el1",
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL1_VALUE,
                ttbr = in(reg) l1_pa,
                flags = in(reg) (SCTLR_M | SCTLR_C | SCTLR_I | SCTLR_WXN),
                sctlr = out(reg) sctlr,
            );
        }
        ((sctlr & SCTLR_M) != 0, (sctlr & SCTLR_WXN) != 0)
    }

    fn run_gicv2_timer_irq_test() -> (bool, u32) {
        TIMER_IRQ_SEEN.store(false, Ordering::SeqCst);
        TIMER_IRQ_ID.store(0, Ordering::SeqCst);
        // SAFETY: QEMU `virt` exposes `GICv2` Distributor and CPU Interface at fixed Device MMIO addresses.
        unsafe {
            write_volatile((GICD_BASE + GICD_IPRIORITYR7) as *mut u32, 0x8080_8080);
            write_volatile(
                (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                1u32 << TIMER_PPI_INTID,
            );
            write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
        }
        let freq: u64;
        // SAFETY: Reading `CNTFRQ_EL0` and arming `CNTP` physical timer are valid at EL1 on ARMv8.
        unsafe {
            core::arch::asm!("mrs {f}, cntfrq_el0", f = out(reg) freq, options(nomem, nostack));
            let ticks = u64::from(timer_countdown_ticks(freq));
            core::arch::asm!(
                "msr cntp_tval_el0, {ticks}",
                "msr cntp_ctl_el0, {enable}",
                "isb",
                "msr daifclr, #2",
                ticks = in(reg) ticks,
                enable = in(reg) 1u64,
                options(nomem, nostack),
            );
        }
        for _ in 0..16 {
            if TIMER_IRQ_SEEN.load(Ordering::SeqCst) {
                break;
            }
            // SAFETY: `wfi` waits for the armed `GICv2` generic timer PPI interrupt.
            unsafe {
                core::arch::asm!("wfi", options(nomem, nostack));
            }
        }
        // SAFETY: Re-mask IRQ delivery after completing the timer verification loop.
        unsafe {
            core::arch::asm!("msr daifset, #2", "isb", options(nomem, nostack));
        }
        (
            TIMER_IRQ_SEEN.load(Ordering::SeqCst),
            TIMER_IRQ_ID.load(Ordering::SeqCst),
        )
    }

    fn run_k3_frame_pool_test() -> usize {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return 0;
        };
        if alloc.total_frames() != FRAME_POOL_PAGES {
            return 0;
        }
        let mut frames = [0usize; FRAME_POOL_PAGES];
        for (idx, slot) in frames.iter_mut().enumerate() {
            let Some(pa) = alloc.alloc_frame() else {
                return 0;
            };
            let canary = 0x5A5A_0000_0000_A5A5u64 ^ (idx as u64);
            let last_word = (PAGE_SIZE / core::mem::size_of::<u64>()) - 1;
            // SAFETY: `pa` is a 4 KiB-aligned page inside RW-mapped `[__heap_frames_start .. __heap_frames_end)`.
            unsafe {
                write_volatile(pa as *mut u64, canary);
                write_volatile((pa as *mut u64).add(last_word), !canary);
                if read_volatile(pa as *const u64) != canary
                    || read_volatile((pa as *const u64).add(last_word)) != !canary
                {
                    return 0;
                }
            }
            *slot = pa;
        }
        if alloc.alloc_frame().is_some() {
            return 0;
        }

        let words = PAGE_SIZE / core::mem::size_of::<u64>();
        for pa in frames {
            for w in 0..words {
                // SAFETY: `pa` is an allocated 4 KiB frame in the RW-mapped pool; scrubbing zeroes all bytes.
                unsafe {
                    write_volatile((pa as *mut u64).add(w), 0);
                }
            }
            // SAFETY: Reading back offsets 0 and `PAGE_SIZE - 8` verifies the scrub before freeing.
            unsafe {
                if read_volatile(pa as *const u64) != 0
                    || read_volatile((pa as *const u64).add(words - 1)) != 0
                {
                    return 0;
                }
            }
            if !alloc.free_frame(pa) || alloc.free_frame(pa) {
                return 0;
            }
        }
        if alloc.free_frames() != FRAME_POOL_PAGES {
            return 0;
        }
        FRAME_POOL_PAGES
    }

    fn probe_wx_ro_fault() -> bool {
        let addr = (&raw const K3_RO_SENTINEL) as usize;
        DABT_SEEN.store(false, Ordering::SeqCst);
        DABT_ESR.store(0, Ordering::SeqCst);
        DABT_FAR.store(0, Ordering::SeqCst);
        DABT_ARMED.store(true, Ordering::SeqCst);
        // SAFETY: `K3_RO_SENTINEL` resides in RO-mapped `.rodata`; the single 4-byte `str` traps via
        // `k1_sync_exception_handler`, which records `ESR_EL1`/`FAR_EL1` and advances `ELR_EL1` by 4.
        unsafe {
            core::arch::asm!(
                "str xzr, [{addr}]",
                addr = in(reg) addr,
                options(nostack),
            );
        }
        DABT_ARMED.store(false, Ordering::SeqCst);
        // SAFETY: `K3_RO_SENTINEL` is valid readable `.rodata`; volatile read prevents folding.
        let sentinel = unsafe { read_volatile(&raw const K3_RO_SENTINEL) };
        DABT_SEEN.load(Ordering::SeqCst)
            && is_expected_k3_ro_write_fault(DABT_ESR.load(Ordering::SeqCst))
            && DABT_FAR.load(Ordering::SeqCst) == addr as u64
            && sentinel == K3_RO_SENTINEL_VALUE
    }

    /// Handles synchronous Lower-EL (`EL0`) traps captured at vector offset `0x400`.
    ///
    /// Returns `0` to `eret` back, `1` to skip a faulting 4-byte instruction, or `2` to return to `EL1`.
    #[unsafe(no_mangle)]
    pub extern "C" fn k4_el0_sync_handler(esr: u64, far: u64, regs: *mut u64) -> u64 {
        if is_k4_el0_svc(esr, K4_SVC_CAP_PING) {
            // SAFETY: `__k4_sync_el0` pushes `x0` at `[sp, #0]` and passes `sp` in `regs`.
            let arg0 = unsafe { read_volatile(regs) };
            if arg0 == K4_EL0_ARG_MAGIC {
                // SAFETY: Writing `K4_EL0_REPLY_MAGIC` updates saved `EL0` `x0` before `eret`.
                unsafe {
                    write_volatile(regs, K4_EL0_REPLY_MAGIC);
                }
                EL0_SVC_SEEN.store(true, Ordering::SeqCst);
                return 0;
            }
        }
        if is_k4_el0_svc(esr, K5_SVC_CAP_AUDIT) {
            // SAFETY: `__k4_sync_el0` pushes `x0` at `[sp, #0]` and passes `sp` in `regs`.
            let arg0 = unsafe { read_volatile(regs) };
            if arg0 == K5_DOM_A_SECRET && run_k5_live_svc_audit(1) {
                // SAFETY: Updating saved `EL0` `x0` returns `K5_SVC_AUDIT_REPLY` after `eret`.
                unsafe {
                    write_volatile(regs, K5_SVC_AUDIT_REPLY);
                }
                K5_SVC_AUDIT_OK.store(true, Ordering::SeqCst);
                return 0;
            }
        }
        if is_k4_el0_svc(esr, K6_SVC_IPC_SEND) {
            // SAFETY: `__k4_sync_el0` passes saved `EL0` `x0` at `regs`; single-core EL1 owns `K6_IPC`.
            let res = unsafe {
                let packed_cap = read_volatile(regs);
                match &mut *K6_IPC.0.get() {
                    Some(state) => state.handle_send(packed_cap, K6_IPC_MSG_MAGIC),
                    None => 0,
                }
            };
            // SAFETY: Updating saved `EL0` `x0` returns the IPC send status after `eret`.
            unsafe {
                write_volatile(regs, res);
            }
            return 0;
        }
        if is_k4_el0_svc(esr, K6_SVC_IPC_RECV) {
            // SAFETY: `__k4_sync_el0` passes saved `EL0` `x0` at `regs`; single-core EL1 owns `K6_IPC`.
            let res = unsafe {
                let packed_cap = read_volatile(regs);
                match &mut *K6_IPC.0.get() {
                    Some(state) => state.handle_recv(packed_cap, K6_IPC_MSG_MAGIC),
                    None => 0,
                }
            };
            // SAFETY: Updating saved `EL0` `x0` returns the received IPC payload after `eret`.
            unsafe {
                write_volatile(regs, res);
            }
            return 0;
        }
        if is_expected_k6_el0_uxn_fault(esr) {
            let uxn_far = K6_EXPECTED_UXN_FAR.load(Ordering::SeqCst);
            if uxn_far != 0 && far == uxn_far {
                K6_UXN_FAULT_SEEN.store(true, Ordering::SeqCst);
                return 3;
            }
        }
        let sentinel_addr = (&raw const K3_RO_SENTINEL) as u64;
        if is_expected_k4_el0_iso_fault(esr) {
            if far == sentinel_addr {
                EL0_ISO_FAULT_SEEN.store(true, Ordering::SeqCst);
                return 1;
            }
            let xdom_far = K5_EXPECTED_XDOM_FAR.load(Ordering::SeqCst);
            if xdom_far != 0 && far == xdom_far {
                K5_XDOM_ISO_SEEN.store(true, Ordering::SeqCst);
                return 1;
            }
        }
        if is_k4_el0_svc(esr, K4_SVC_EXIT) {
            EL0_EXITED.store(true, Ordering::SeqCst);
            return 2;
        }
        loop {
            // SAFETY: `wfe` parks the core on an unexpected Lower-EL synchronous exception.
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }

    /// Handles Lower-EL (`EL0`) IRQ preemption captured at vector offset `0x480`.
    ///
    /// Returns `1` when timer PPI `30` fires so `__k5_irq_el0` preempts back to `EL1`.
    #[unsafe(no_mangle)]
    pub extern "C" fn k5_el0_irq_handler() -> u64 {
        // SAFETY: `GICC_IAR` is identity-mapped Device-nGnRnE MMIO on QEMU `virt`.
        let iar = unsafe { read_volatile((GICC_BASE + GICC_IAR) as *const u32) };
        let intid = iar & 0x03FF;
        if intid == TIMER_PPI_INTID {
            // SAFETY: Masking `CNTP_CTL_EL0` clears the timer interrupt line before EOI.
            unsafe {
                core::arch::asm!(
                    "msr cntp_ctl_el0, {zero}",
                    "isb",
                    zero = in(reg) 0u64,
                    options(nomem, nostack),
                );
            }
            K5_PREEMPT_IRQ_ID.store(intid, Ordering::SeqCst);
            K5_PREEMPT_IRQ_SEEN.store(true, Ordering::SeqCst);
        }
        if intid < mn_k::GIC_SPURIOUS_MIN {
            // SAFETY: Writing `iar` completes interrupt handling on `GICv2`.
            unsafe {
                write_volatile((GICC_BASE + GICC_EOIR) as *mut u32, iar);
            }
        }
        if intid == TIMER_PPI_INTID { 1 } else { 0 }
    }

    fn remap_l3_page(pa: usize, desc: u64) -> bool {
        if !(RAM_L2_BASE..RAM_L2_BASE + RAM_L2_SIZE).contains(&pa) || !pa.is_multiple_of(PAGE_SIZE)
        {
            return false;
        }
        let idx = (pa - RAM_L2_BASE) / PAGE_SIZE;
        // SAFETY: Single-core EL1 owns `L3_TABLE`; we flush the TLB immediately after updating the entry.
        unsafe {
            (*L3_TABLE.0.get()).0[idx] = desc;
            core::arch::asm!(
                "dsb ish",
                "tlbi vmalle1",
                "dsb ish",
                "isb",
                options(nostack),
            );
        }
        true
    }

    fn zero_scrub_frame(pa: usize) {
        let words = PAGE_SIZE / core::mem::size_of::<u64>();
        for w in 0..words {
            // SAFETY: `pa` is a 4 KiB-aligned page inside RW-mapped `[__heap_frames_start .. __heap_frames_end)`.
            unsafe {
                write_volatile((pa as *mut u64).add(w), 0);
            }
        }
    }

    fn copy_el0_payload(dst_pa: usize, start: usize, end: usize) -> bool {
        let len = end.saturating_sub(start);
        if len == 0 || len > PAGE_SIZE {
            return false;
        }
        zero_scrub_frame(dst_pa);
        for i in 0..len {
            // SAFETY: Source lies inside `.rodata` payload bounds; destination lies inside RW-mapped `dst_pa`.
            unsafe {
                let byte = read_volatile((start + i) as *const u8);
                write_volatile((dst_pa + i) as *mut u8, byte);
            }
        }
        let mut off = 0usize;
        while off < len {
            // SAFETY: Clean D-cache to PoU and invalidate I-cache for copied EL0 instructions before `eret`.
            unsafe {
                core::arch::asm!(
                    "dc cvau, {addr}",
                    "dsb ish",
                    "ic ivau, {addr}",
                    "dsb ish",
                    "isb",
                    addr = in(reg) (dst_pa + off),
                    options(nostack),
                );
            }
            off += 64;
        }
        true
    }

    fn switch_ttbr0(ttbr0: u64, flush_all: bool) {
        if flush_all {
            // SAFETY: Switches `TTBR0_EL1` to a valid identity-plus-domain table and flushes TLB.
            unsafe {
                core::arch::asm!(
                    "msr ttbr0_el1, {val}",
                    "dsb ish",
                    "isb",
                    "tlbi vmalle1",
                    "dsb ish",
                    "isb",
                    val = in(reg) ttbr0,
                    options(nostack),
                );
            }
        } else {
            // SAFETY: Switches `TTBR0_EL1` to an ASID-tagged domain table; `DESC_NG` isolates entries.
            unsafe {
                core::arch::asm!(
                    "msr ttbr0_el1, {val}",
                    "isb",
                    val = in(reg) ttbr0,
                    options(nostack),
                );
            }
        }
    }

    fn run_k4_el0_sandbox_test() -> (bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, false, false);
        };
        let (Some(code_pa), Some(stack_pa)) = (alloc.alloc_frame(), alloc.alloc_frame()) else {
            return (false, false, false);
        };

        let payload_start = (&raw const __k4_el0_payload_start) as usize;
        let payload_end = (&raw const __k4_el0_payload_end) as usize;
        if !copy_el0_payload(code_pa, payload_start, payload_end) {
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(code_pa);
            return (false, false, false);
        }
        zero_scrub_frame(stack_pa);

        if !remap_l3_page(code_pa, l3_el0_code_desc(code_pa as u64))
            || !remap_l3_page(stack_pa, l3_el0_data_desc(stack_pa as u64))
        {
            let _ = remap_l3_page(code_pa, l3_page_desc(code_pa as u64, true, false));
            let _ = remap_l3_page(stack_pa, l3_page_desc(stack_pa as u64, true, false));
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(code_pa);
            return (false, false, false);
        }

        EL0_SVC_SEEN.store(false, Ordering::SeqCst);
        EL0_ISO_FAULT_SEEN.store(false, Ordering::SeqCst);
        EL0_EXITED.store(false, Ordering::SeqCst);

        let sentinel_addr = (&raw const K3_RO_SENTINEL) as u64;
        // SAFETY: `code_pa` is mapped EL0 RX with verified payload; `stack_pa` is mapped EL0 RW+XN;
        // `k4_enter_el0` returns to EL1 when the payload issues `svc #0x11`.
        let reply = unsafe {
            k4_enter_el0(
                code_pa as u64,
                (stack_pa + PAGE_SIZE) as u64,
                K4_EL0_ARG_MAGIC,
                sentinel_addr,
                SPSR_EL0T_DAIF_MASKED,
            )
        };

        let _ = remap_l3_page(code_pa, l3_page_desc(code_pa as u64, true, false));
        let _ = remap_l3_page(stack_pa, l3_page_desc(stack_pa as u64, true, false));
        zero_scrub_frame(code_pa);
        zero_scrub_frame(stack_pa);
        let freed_ok = alloc.free_frame(stack_pa) && alloc.free_frame(code_pa);

        let el0_ok = freed_ok && EL0_EXITED.load(Ordering::SeqCst) && reply == K4_EL0_REPLY_MAGIC;
        (
            el0_ok,
            EL0_SVC_SEEN.load(Ordering::SeqCst),
            EL0_ISO_FAULT_SEEN.load(Ordering::SeqCst),
        )
    }

    fn run_k5_multidomain_test() -> (usize, u32, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, 0, false, false);
        };
        let (Some(code_a), Some(pa_a), Some(code_b), Some(pa_b)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (0, 0, false, false);
        };

        let ok_a = copy_el0_payload(
            code_a,
            (&raw const __k5_dom_a_payload_start) as usize,
            (&raw const __k5_dom_a_payload_end) as usize,
        );
        let ok_b = copy_el0_payload(
            code_b,
            (&raw const __k5_dom_b_payload_start) as usize,
            (&raw const __k5_dom_b_payload_end) as usize,
        );
        zero_scrub_frame(pa_a);
        zero_scrub_frame(pa_b);

        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        let spec_a = DomainMapSpec {
            layout,
            code_pa: code_a,
            own_data_pa: pa_a,
            peer_data_pa: pa_b,
        };
        let spec_b = DomainMapSpec {
            layout,
            code_pa: code_b,
            own_data_pa: pa_b,
            peer_data_pa: pa_a,
        };
        let l1_a_pa = L1_DOM_A.0.get() as u64;
        let l1_b_pa = L1_DOM_B.0.get() as u64;
        // SAFETY: Single-core EL1 owns domain page tables prior to activating them via `TTBR0_EL1`.
        let tables_ok = ok_a
            && ok_b
            && unsafe {
                build_domain_tables(
                    spec_a,
                    &mut *L1_DOM_A.0.get(),
                    &mut *L2_DOM_A.0.get(),
                    &mut *L3_DOM_A.0.get(),
                    L2_DOM_A.0.get() as u64,
                    L3_DOM_A.0.get() as u64,
                ) && build_domain_tables(
                    spec_b,
                    &mut *L1_DOM_B.0.get(),
                    &mut *L2_DOM_B.0.get(),
                    &mut *L3_DOM_B.0.get(),
                    L2_DOM_B.0.get() as u64,
                    L3_DOM_B.0.get() as u64,
                )
            };
        if !tables_ok {
            let _ = alloc.free_frame(pa_b);
            let _ = alloc.free_frame(code_b);
            let _ = alloc.free_frame(pa_a);
            let _ = alloc.free_frame(code_a);
            return (0, 0, false, false);
        }

        K5_SVC_AUDIT_OK.store(false, Ordering::SeqCst);
        K5_PREEMPT_IRQ_SEEN.store(false, Ordering::SeqCst);
        K5_PREEMPT_IRQ_ID.store(0, Ordering::SeqCst);
        K5_EXPECTED_XDOM_FAR.store(0, Ordering::SeqCst);
        K5_XDOM_ISO_SEEN.store(false, Ordering::SeqCst);

        switch_ttbr0(ttbr0_with_asid(l1_a_pa, K5_ASID_DOM_A), true);
        let freq: u64;
        // SAFETY: Reading `CNTFRQ_EL0` and arming `CNTP` timer while EL1 IRQs stay masked is safe;
        // the IRQ fires once `eret` enters Domain A with `SPSR_EL0T_IRQ_ENABLED`.
        unsafe {
            core::arch::asm!("mrs {f}, cntfrq_el0", f = out(reg) freq, options(nomem, nostack));
            let ticks = u64::from(timer_countdown_ticks(freq));
            core::arch::asm!(
                "msr cntp_tval_el0, {ticks}",
                "msr cntp_ctl_el0, {enable}",
                "isb",
                ticks = in(reg) ticks,
                enable = in(reg) 1u64,
                options(nomem, nostack),
            );
        }
        // SAFETY: Domain A code/data pages are mapped EL0 RX/RW+XN under `ASID = 1`.
        let dom_a_ret = unsafe {
            k4_enter_el0(
                code_a as u64,
                (pa_a + PAGE_SIZE) as u64,
                K5_DOM_A_SECRET,
                0,
                SPSR_EL0T_IRQ_ENABLED,
            )
        };

        let secret_addr = (pa_a + PAGE_SIZE - 16) as u64;
        EL0_EXITED.store(false, Ordering::SeqCst);
        K5_EXPECTED_XDOM_FAR.store(secret_addr, Ordering::SeqCst);
        // Switch ASID 1 -> ASID 2 without `tlbi vmalle1` to prove hardware `DESC_NG` isolation.
        switch_ttbr0(ttbr0_with_asid(l1_b_pa, K5_ASID_DOM_B), false);
        // SAFETY: Domain B code/data pages are mapped EL0 RX/RW+XN under `ASID = 2`;
        // `pa_a` is mapped EL1-only with `DESC_NG` so Domain B traps cleanly.
        let dom_b_ret = unsafe {
            k4_enter_el0(
                code_b as u64,
                (pa_b + PAGE_SIZE) as u64,
                K5_DOM_B_ARG,
                secret_addr,
                SPSR_EL0T_DAIF_MASKED,
            )
        };
        K5_EXPECTED_XDOM_FAR.store(0, Ordering::SeqCst);
        switch_ttbr0(
            ttbr0_with_asid(L1_TABLE.0.get() as u64, K5_ASID_KERNEL),
            true,
        );

        // SAFETY: `secret_addr` resides in RW-mapped `pa_a`; volatile read checks Domain A write stayed intact.
        let secret_intact = unsafe { read_volatile(secret_addr as *const u64) } == K5_DOM_A_SECRET;

        zero_scrub_frame(code_a);
        zero_scrub_frame(pa_a);
        zero_scrub_frame(code_b);
        zero_scrub_frame(pa_b);
        let freed_ok = alloc.free_frame(pa_b)
            && alloc.free_frame(code_b)
            && alloc.free_frame(pa_a)
            && alloc.free_frame(code_a);

        let preempt_irq = K5_PREEMPT_IRQ_ID.load(Ordering::SeqCst);
        let svc_audit_ok = K5_SVC_AUDIT_OK.load(Ordering::SeqCst);
        let xdom_iso_ok = K5_XDOM_ISO_SEEN.load(Ordering::SeqCst);
        let dom_a_ok = dom_a_ret == K5_SVC_AUDIT_REPLY
            && K5_PREEMPT_IRQ_SEEN.load(Ordering::SeqCst)
            && preempt_irq == TIMER_PPI_INTID
            && svc_audit_ok;
        let dom_b_ok =
            dom_b_ret == K5_DOM_B_ARG && EL0_EXITED.load(Ordering::SeqCst) && xdom_iso_ok;
        let asid_count = if dom_a_ok && dom_b_ok && secret_intact && freed_ok {
            2
        } else {
            0
        };
        (asid_count, preempt_irq, xdom_iso_ok, svc_audit_ok)
    }

    fn run_k6_ipc_and_uxn_test() -> (bool, bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, false, false, false);
        };
        let (Some(code_a), Some(pa_a), Some(code_b), Some(pa_b)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (false, false, false, false);
        };

        let ok_a = copy_el0_payload(
            code_a,
            (&raw const __k6_dom_a_payload_start) as usize,
            (&raw const __k6_dom_a_payload_end) as usize,
        );
        let ok_b = copy_el0_payload(
            code_b,
            (&raw const __k6_dom_b_payload_start) as usize,
            (&raw const __k6_dom_b_payload_end) as usize,
        );
        zero_scrub_frame(pa_a);
        zero_scrub_frame(pa_b);

        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        let spec_a = DomainMapSpec {
            layout,
            code_pa: code_a,
            own_data_pa: pa_a,
            peer_data_pa: pa_b,
        };
        let spec_b = DomainMapSpec {
            layout,
            code_pa: code_b,
            own_data_pa: pa_b,
            peer_data_pa: pa_a,
        };
        let l1_a_pa = L1_DOM_A.0.get() as u64;
        let l1_b_pa = L1_DOM_B.0.get() as u64;
        // SAFETY: Single-core EL1 owns domain page tables prior to activating them via `TTBR0_EL1`.
        let tables_ok = ok_a
            && ok_b
            && unsafe {
                build_domain_tables(
                    spec_a,
                    &mut *L1_DOM_A.0.get(),
                    &mut *L2_DOM_A.0.get(),
                    &mut *L3_DOM_A.0.get(),
                    L2_DOM_A.0.get() as u64,
                    L3_DOM_A.0.get() as u64,
                ) && build_domain_tables(
                    spec_b,
                    &mut *L1_DOM_B.0.get(),
                    &mut *L2_DOM_B.0.get(),
                    &mut *L3_DOM_B.0.get(),
                    L2_DOM_B.0.get() as u64,
                    L3_DOM_B.0.get() as u64,
                )
            };
        let Some(ipc_state) = K6IpcState::new() else {
            let _ = alloc.free_frame(pa_b);
            let _ = alloc.free_frame(code_b);
            let _ = alloc.free_frame(pa_a);
            let _ = alloc.free_frame(code_a);
            return (false, false, false, false);
        };
        if !tables_ok {
            let _ = alloc.free_frame(pa_b);
            let _ = alloc.free_frame(code_b);
            let _ = alloc.free_frame(pa_a);
            let _ = alloc.free_frame(code_a);
            return (false, false, false, false);
        }

        let cap_weak_id = ipc_state.cap_weak_id();
        let cap_tx_id = ipc_state.cap_tx_id();
        let cap_rx_id = ipc_state.cap_rx_id();
        // SAFETY: Single-core EL1 initializes `K6_IPC` before entering Domain A.
        unsafe {
            *K6_IPC.0.get() = Some(ipc_state);
        }

        EL0_EXITED.store(false, Ordering::SeqCst);
        switch_ttbr0(ttbr0_with_asid(l1_a_pa, K5_ASID_DOM_A), true);
        // SAFETY: Domain A code/data pages are mapped EL0 RX/RW+XN under `ASID = 1`.
        let dom_a_ret = unsafe {
            k4_enter_el0(
                code_a as u64,
                (pa_a + PAGE_SIZE) as u64,
                cap_weak_id,
                cap_tx_id,
                SPSR_EL0T_DAIF_MASKED,
            )
        };
        let dom_a_exited = EL0_EXITED.load(Ordering::SeqCst);

        let uxn_target = (pa_b + PAGE_SIZE - 16) as u64;
        EL0_EXITED.store(false, Ordering::SeqCst);
        K6_UXN_FAULT_SEEN.store(false, Ordering::SeqCst);
        K6_EXPECTED_UXN_FAR.store(uxn_target, Ordering::SeqCst);
        // Switch ASID 1 -> ASID 2 without full TLB flush.
        switch_ttbr0(ttbr0_with_asid(l1_b_pa, K5_ASID_DOM_B), false);
        // SAFETY: Domain B code/data pages are mapped EL0 RX/RW+XN under `ASID = 2`;
        // `blr` to stack triggers an `EL0` `UXN` Instruction Abort recovered via saved `x30`.
        let dom_b_ret = unsafe {
            k4_enter_el0(
                code_b as u64,
                (pa_b + PAGE_SIZE) as u64,
                cap_rx_id,
                0,
                SPSR_EL0T_DAIF_MASKED,
            )
        };
        let dom_b_exited = EL0_EXITED.load(Ordering::SeqCst);
        K6_EXPECTED_UXN_FAR.store(0, Ordering::SeqCst);
        switch_ttbr0(
            ttbr0_with_asid(L1_TABLE.0.get() as u64, K5_ASID_KERNEL),
            true,
        );

        // SAFETY: Single-core EL1 owns `K6_IPC` after returning from `EL0` domains.
        let revoke_ok = unsafe {
            let slot = &mut *K6_IPC.0.get();
            let ok = slot.as_mut().is_some_and(K6IpcState::revoke_and_verify);
            *slot = None;
            ok
        };

        zero_scrub_frame(code_a);
        zero_scrub_frame(pa_a);
        zero_scrub_frame(code_b);
        zero_scrub_frame(pa_b);
        let freed_ok = alloc.free_frame(pa_b)
            && alloc.free_frame(code_b)
            && alloc.free_frame(pa_a)
            && alloc.free_frame(code_a);

        let expected_dom_a = (K6_IPC_ERR_DENIED << 32) | K6_IPC_OK;
        let cap_deny_ok = dom_a_exited && dom_a_ret == expected_dom_a;
        let ipc_xdom_ok = freed_ok && dom_b_exited && dom_b_ret == K6_IPC_MSG_MAGIC;
        let uxn_fault_ok = K6_UXN_FAULT_SEEN.load(Ordering::SeqCst);
        (ipc_xdom_ok, cap_deny_ok, uxn_fault_ok, revoke_ok)
    }

    /// Handles K7/K8/K10/K11/K12/K13/K14/K15/K16 `EL1` `HVC` and Stage-2 faults at `EL2`.
    ///
    /// Returns `0` to `ERET`, `1` to skip the faulting instruction, `2` to restore `EL2`,
    /// and `3` to recover `ELR_EL2` from saved guest `x30`.
    #[unsafe(no_mangle)]
    pub extern "C" fn k7_el2_sync_handler(esr: u64, far: u64, regs: *mut u64) -> u64 {
        if is_k7_hvc(esr, K7_HVC_PING) {
            K7_HVC_SEEN.store(true, Ordering::SeqCst);
            return 0;
        }
        if is_k7_hvc(esr, K8_HVC_PING) {
            K8_HVC_SEEN.store(true, Ordering::SeqCst);
            return 0;
        }
        if is_k7_hvc(esr, K12_HVC_IPC_SEND) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`; single-core `EL2` owns `K6_IPC`.
            let res = unsafe {
                let packed_cap = read_volatile(regs);
                match &mut *K6_IPC.0.get() {
                    Some(state) => state.handle_send(packed_cap, K6_IPC_MSG_MAGIC),
                    None => 0,
                }
            };
            // SAFETY: Return IPC send status to Guest `EL1` via saved `x0`.
            unsafe {
                write_volatile(regs, res);
            }
            if res == K6_IPC_OK {
                let freq: u64;
                // SAFETY: Reading `CNTFRQ_EL0` and arming `CNTHP` preempts the spinning VMID 1 guest.
                unsafe {
                    core::arch::asm!("mrs {f}, cntfrq_el0", f = out(reg) freq, options(nomem, nostack));
                    let ticks = u64::from(timer_countdown_ticks(freq));
                    core::arch::asm!(
                        "msr cnthp_tval_el2, {ticks}",
                        "msr cnthp_ctl_el2, {enable}",
                        "isb",
                        ticks = in(reg) ticks,
                        enable = in(reg) 1u64,
                        options(nomem, nostack),
                    );
                }
            }
            return 0;
        }
        if is_k7_hvc(esr, K12_HVC_IPC_RECV) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`; single-core `EL2` owns `K6_IPC`.
            let res = unsafe {
                let packed_cap = read_volatile(regs);
                match &mut *K6_IPC.0.get() {
                    Some(state) => state.handle_recv(packed_cap, K6_IPC_MSG_MAGIC),
                    None => 0,
                }
            };
            // SAFETY: Return received IPC payload to Guest `EL1` via saved `x0`.
            unsafe {
                write_volatile(regs, res);
            }
            return 0;
        }
        if is_k7_hvc(esr, K25_HVC_IPC_SEND) {
            // SAFETY: `__k7_sync_el1` saves guest `x0`/`x1` at `regs`; single-core `EL2` owns `K6_IPC`.
            let (packed_cap, msg) = unsafe { (read_volatile(regs), read_volatile(regs.add(1))) };
            // SAFETY: Single-core `EL2` owns `K6_IPC` during K25.
            let res = unsafe {
                match &mut *K6_IPC.0.get() {
                    Some(state) => state.handle_send(packed_cap, msg),
                    None => 0,
                }
            };
            if res == K6_IPC_OK {
                K25_IPC_DIGEST.store(msg, Ordering::SeqCst);
            }
            // SAFETY: Return IPC send status to Guest `EL1` via saved `x0`.
            unsafe {
                write_volatile(regs, res);
            }
            return 0;
        }
        if is_k7_hvc(esr, K25_HVC_IPC_RECV) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`; single-core `EL2` owns `K6_IPC`.
            let packed_cap = unsafe { read_volatile(regs) };
            let expected = K25_IPC_DIGEST.load(Ordering::SeqCst);
            // SAFETY: Single-core `EL2` owns `K6_IPC` during K25.
            let res = unsafe {
                match &mut *K6_IPC.0.get() {
                    Some(state) => state.handle_recv(packed_cap, expected),
                    None => 0,
                }
            };
            // SAFETY: Return received digest to Guest `EL1` via saved `x0`.
            unsafe {
                write_volatile(regs, res);
            }
            return 0;
        }
        if is_k7_hvc(esr, K29_HVC_APP_READY) {
            K29_APP_READY.store(true, Ordering::SeqCst);
            // SAFETY: Publish App VM readiness to `pCPU 0` waiting on startup.
            unsafe {
                core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
            }
            return 0;
        }
        if is_k7_hvc(esr, K29_HVC_IPC_SEND) {
            // SAFETY: `__k7_sync_el1` saves guest `x0`/`x1` at `regs`.
            let (packed_cap, msg) = unsafe { (read_volatile(regs), read_volatile(regs.add(1))) };
            K9_LOCK.lock();
            // SAFETY: `K9_LOCK` serializes `K6_IPC` across `pCPU 0` and `pCPU 1` during K29.
            let res = unsafe {
                match &mut *K6_IPC.0.get() {
                    Some(state) => state.handle_send(packed_cap, msg),
                    None => 0,
                }
            };
            if res == K6_IPC_OK {
                K29_IPC_DIGEST.store(msg, Ordering::SeqCst);
            }
            K9_LOCK.unlock();
            // SAFETY: Return IPC status in saved `x0`; on success wake `pCPU 1` via `GICv2` `SGI #2`.
            unsafe {
                write_volatile(regs, res);
                if res == K6_IPC_OK {
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                    write_volatile(
                        (GICD_BASE + GICD_SGIR) as *mut u32,
                        gicd_sgir_target_cpu(1, K29_IPI_SGI_ID as u8),
                    );
                }
            }
            return 0;
        }
        if is_k7_hvc(esr, K29_HVC_IPC_RECV) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let packed_cap = unsafe { read_volatile(regs) };
            let expected = K29_IPC_DIGEST.load(Ordering::SeqCst);
            K9_LOCK.lock();
            // SAFETY: `K9_LOCK` serializes `K6_IPC` across `pCPU 0` and `pCPU 1` during K29.
            let res = unsafe {
                match &mut *K6_IPC.0.get() {
                    Some(state) => state.handle_recv(packed_cap, expected),
                    None => 0,
                }
            };
            K9_LOCK.unlock();
            // SAFETY: Return received digest to App VM via saved `x0`.
            unsafe {
                write_volatile(regs, res);
            }
            return 0;
        }
        if is_k7_hvc(esr, K29_HVC_EXIT) {
            return 2;
        }
        if is_k7_hvc(esr, K10_HVC_VIRQ_EOI) {
            // SAFETY: Clearing `HCR_EL2.VI` acknowledges the injected virtual IRQ before `eret`.
            unsafe {
                let mut hcr: u64;
                core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                hcr &= !HCR_EL2_VI;
                core::arch::asm!(
                    "msr hcr_el2, {h}",
                    "isb",
                    h = in(reg) hcr,
                    options(nomem, nostack),
                );
            }
            K10_VIRQ_EOI_SEEN.store(true, Ordering::SeqCst);
            return 0;
        }
        if is_k7_hvc(esr, K11_HVC_CAP_CHECK) {
            // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; slots `0..=2` are in bounds.
            let (p0, v, p1) = unsafe {
                (
                    read_volatile(regs),
                    read_volatile(regs.add(1)),
                    read_volatile(regs.add(2)),
                )
            };
            let vcnt_ok = verify_virtual_counter_window(p0, v, p1, K11_CNTVOFF);
            let cap_ok = run_k5_live_svc_audit(2);
            K11_VCNT_OK.store(vcnt_ok, Ordering::SeqCst);
            K11_EL2_CAP_OK.store(cap_ok, Ordering::SeqCst);
            let reply = if vcnt_ok && cap_ok {
                K11_HVC_CAP_REPLY
            } else {
                0
            };
            // SAFETY: Returning status through saved guest `x0` at `regs`.
            unsafe {
                write_volatile(regs, reply);
            }
            return 0;
        }
        if is_k7_hvc(esr, K13_HVC_BARRIER) {
            let mpidr: u64;
            // SAFETY: Reading `MPIDR_EL1` is non-faulting at `EL2`.
            unsafe {
                core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) mpidr, options(nomem, nostack));
            }
            let aff0 = decode_mpidr_aff0(mpidr);
            K13_RENDEZVOUS.fetch_or(1u32 << (aff0 & 1), Ordering::SeqCst);
            let mut spins = 0u32;
            while K13_RENDEZVOUS.load(Ordering::SeqCst) != 0b11 && spins < 20_000_000 {
                core::hint::spin_loop();
                spins += 1;
            }
            increment_shared_counter(K9_LOCK_ITERS);
            let ok = u64::from(K13_RENDEZVOUS.load(Ordering::SeqCst) == 0b11);
            // SAFETY: Returning barrier result through saved guest `x0` at `regs`.
            unsafe {
                write_volatile(regs, ok);
            }
            return 0;
        }
        if is_k7_hvc(esr, K13_HVC_EXIT) {
            let mpidr: u64;
            // SAFETY: Reading `MPIDR_EL1` is non-faulting at `EL2`.
            unsafe {
                core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) mpidr, options(nomem, nostack));
            }
            let aff0 = decode_mpidr_aff0(mpidr);
            if aff0 == 0 {
                K13_CPU0_EXIT.store(true, Ordering::SeqCst);
            } else if aff0 == 1 {
                K13_CPU1_EXIT.store(true, Ordering::SeqCst);
            }
            return 2;
        }
        if is_k7_hvc(esr, K45_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K45_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if is_k7_hvc(esr, K46_HVC_VCPU1_READY) {
            K46_VCPU1_READY.store(true, Ordering::SeqCst);
            // SAFETY: Publish `vCPU 1` readiness to `pCPU 0`.
            unsafe {
                core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
            }
            return 0;
        }
        if is_k7_hvc(esr, K47_HVC_VMA_YIELD) {
            let ctx = k47_save_vgic();
            let elr_el2: u64;
            let spsr_el2: u64;
            let sp_el1: u64;
            let elr_el1: u64;
            let spsr_el1: u64;
            // SAFETY: Single-core `EL2` saves `K47_VMA_VGIC` and guest `EL1`/`EL2` sysregs.
            let iar_word = unsafe {
                *K47_VMA_VGIC.0.get() = ctx;
                core::arch::asm!(
                    "mrs {elr2}, elr_el2",
                    "mrs {spsr2}, spsr_el2",
                    "mrs {sp1}, sp_el1",
                    "mrs {elr1}, elr_el1",
                    "mrs {spsr1}, spsr_el1",
                    elr2 = out(reg) elr_el2,
                    spsr2 = out(reg) spsr_el2,
                    sp1 = out(reg) sp_el1,
                    elr1 = out(reg) elr_el1,
                    spsr1 = out(reg) spsr_el1,
                    options(nomem, nostack),
                );
                read_volatile(regs)
            };
            K47_VMA_ELR_EL2.store(elr_el2, Ordering::SeqCst);
            K47_VMA_SPSR_EL2.store(spsr_el2, Ordering::SeqCst);
            K47_VMA_SP_EL1.store(sp_el1, Ordering::SeqCst);
            K47_VMA_ELR_EL1.store(elr_el1, Ordering::SeqCst);
            K47_VMA_SPSR_EL1.store(spsr_el1, Ordering::SeqCst);
            K47_VMA_IAR_WORD.store(iar_word, Ordering::SeqCst);
            K47_VMA_YIELDED.store(true, Ordering::SeqCst);
            return 2;
        }
        if is_k7_hvc(esr, K47_HVC_VMB_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let res = unsafe { read_volatile(regs) };
            K47_VMB_RESULT.store(res, Ordering::SeqCst);
            return 2;
        }
        if is_k7_hvc(esr, K47_HVC_VMA_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let res = unsafe { read_volatile(regs) };
            K47_VMA_RESULT.store(res, Ordering::SeqCst);
            return 2;
        }
        if is_k7_hvc(esr, K48_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K48_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if K48_ACTIVE.load(Ordering::SeqCst)
            && (K48_VIRTIO_VSOCK_IPA..(K48_VIRTIO_VSOCK_IPA + K48_VIRTIO_VSOCK_SIZE)).contains(&far)
            && let Some(trap) = decode_s2_mmio_trap(esr)
            && trap.access_bytes == 4
            && usize::from(trap.srt) < 20
        {
            let offset = far - K48_VIRTIO_VSOCK_IPA;
            if trap.is_write {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`.
                let val = unsafe { read_volatile(regs.add(usize::from(trap.srt))) as u32 };
                // SAFETY: Single-core `EL2` exclusively owns `K48_VSOCK` while `K48_ACTIVE`.
                let notify = unsafe { (*K48_VSOCK.0.get()).mmio_write32(offset, val) };
                if let Some(true) = notify {
                    // SAFETY: Single-core `EL2` exclusively owns `K48_VSOCK` while `K48_ACTIVE`.
                    unsafe {
                        k48_service_vsock_queues(&mut *K48_VSOCK.0.get());
                    }
                }
                if notify.is_some() {
                    return 1;
                }
            } else {
                // SAFETY: Single-core `EL2` exclusively owns `K48_VSOCK` while `K48_ACTIVE`.
                let val = unsafe { (*K48_VSOCK.0.get()).mmio_read32(offset) };
                if let Some(word) = val {
                    if offset == 0x008 {
                        K48_DEV_ID_SEEN.store(word, Ordering::SeqCst);
                    }
                    // SAFETY: Return virtualized `virtio-vsock` MMIO register in saved guest reg.
                    unsafe {
                        write_volatile(regs.add(usize::from(trap.srt)), u64::from(word));
                    }
                    return 1;
                }
            }
        }
        if is_k7_hvc(esr, K49_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K49_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if K49_ACTIVE.load(Ordering::SeqCst)
            && is_k39_s2_l3_unmap_read_fault(esr)
            && far == K49_BALLOON_TARGET_IPA
        {
            let hpfar: u64;
            // SAFETY: Reading `HPFAR_EL2` is valid in an `EL2` Stage-2 translation fault.
            unsafe {
                core::arch::asm!("mrs {h}, hpfar_el2", h = out(reg) hpfar, options(nomem, nostack));
            }
            if decode_hpfar_ipa(hpfar) == K49_BALLOON_TARGET_IPA {
                K49_INFLATE_FAULT_SEEN.store(true, Ordering::SeqCst);
                // SAFETY: Returning `K49_FAULT_SENTINEL` in saved `x0` lets `k49_probe_read_u64`
                // return cleanly when `ELR_EL2` advances past `ldr x0, [x0]` to `ret`.
                unsafe {
                    write_volatile(regs, K49_FAULT_SENTINEL);
                }
                return 1;
            }
        }
        if K49_ACTIVE.load(Ordering::SeqCst)
            && (K49_VIRTIO_BALLOON_IPA..(K49_VIRTIO_BALLOON_IPA + K49_VIRTIO_BALLOON_SIZE))
                .contains(&far)
            && let Some(trap) = decode_s2_mmio_trap(esr)
            && trap.access_bytes == 4
            && usize::from(trap.srt) < 20
        {
            let offset = far - K49_VIRTIO_BALLOON_IPA;
            if trap.is_write {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`.
                let val = unsafe { read_volatile(regs.add(usize::from(trap.srt))) as u32 };
                // SAFETY: Single-core `EL2` exclusively owns `K49_BALLOON` while `K49_ACTIVE`.
                let notify = unsafe { (*K49_BALLOON.0.get()).mmio_write32(offset, val) };
                if let Some(Some(q_idx)) = notify {
                    // SAFETY: Single-core `EL2` exclusively owns `K49_BALLOON` while `K49_ACTIVE`.
                    unsafe {
                        k49_service_balloon_queue(&mut *K49_BALLOON.0.get(), q_idx);
                    }
                }
                if notify.is_some() {
                    return 1;
                }
            } else {
                // SAFETY: Single-core `EL2` exclusively owns `K49_BALLOON` while `K49_ACTIVE`.
                let val = unsafe { (*K49_BALLOON.0.get()).mmio_read32(offset) };
                if let Some(word) = val {
                    if offset == 0x008 {
                        K49_DEV_ID_SEEN.store(word, Ordering::SeqCst);
                    }
                    // SAFETY: Return virtualized `virtio-balloon` MMIO register in saved guest reg.
                    unsafe {
                        write_volatile(regs.add(usize::from(trap.srt)), u64::from(word));
                    }
                    return 1;
                }
            }
        }
        if is_k7_hvc(esr, K50_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K50_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if K50_ACTIVE.load(Ordering::SeqCst)
            && (K50_VIRTIO_FS_IPA..(K50_VIRTIO_FS_IPA + K50_VIRTIO_FS_SIZE)).contains(&far)
            && let Some(trap) = decode_s2_mmio_trap(esr)
            && trap.access_bytes == 4
            && usize::from(trap.srt) < 20
        {
            let offset = far - K50_VIRTIO_FS_IPA;
            if trap.is_write {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`.
                let val = unsafe { read_volatile(regs.add(usize::from(trap.srt))) as u32 };
                // SAFETY: Single-core `EL2` exclusively owns `K50_FS` while `K50_ACTIVE`.
                let notify = unsafe { (*K50_FS.0.get()).mmio_write32(offset, val) };
                if let Some(true) = notify {
                    // SAFETY: Single-core `EL2` exclusively owns `K50_FS` while `K50_ACTIVE`.
                    unsafe {
                        k50_service_fs_requestq(&mut *K50_FS.0.get());
                    }
                }
                if notify.is_some() {
                    return 1;
                }
            } else {
                // SAFETY: Single-core `EL2` exclusively owns `K50_FS` while `K50_ACTIVE`.
                let val = unsafe { (*K50_FS.0.get()).mmio_read32(offset) };
                if let Some(word) = val {
                    if offset == 0x008 {
                        K50_DEV_ID_SEEN.store(word, Ordering::SeqCst);
                    }
                    // SAFETY: Return virtualized `virtio-fs` MMIO register in saved guest reg.
                    unsafe {
                        write_volatile(regs.add(usize::from(trap.srt)), u64::from(word));
                    }
                    return 1;
                }
            }
        }
        if is_k7_hvc(esr, K51_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K51_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if K51_ACTIVE.load(Ordering::SeqCst)
            && (K51_VIRTIO_CON_IPA..(K51_VIRTIO_CON_IPA + K51_VIRTIO_CON_SIZE)).contains(&far)
            && let Some(trap) = decode_s2_mmio_trap(esr)
            && trap.access_bytes == 4
            && usize::from(trap.srt) < 20
        {
            let offset = far - K51_VIRTIO_CON_IPA;
            if trap.is_write {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`.
                let val = unsafe { read_volatile(regs.add(usize::from(trap.srt))) as u32 };
                // SAFETY: Single-core `EL2` exclusively owns `K51_CON` while `K51_ACTIVE`.
                let notify = unsafe { (*K51_CON.0.get()).mmio_write32(offset, val) };
                if let Some(Some(q_idx)) = notify {
                    // SAFETY: Single-core `EL2` exclusively owns `K51_CON` while `K51_ACTIVE`.
                    unsafe {
                        k51_service_console_queue(&mut *K51_CON.0.get(), q_idx);
                    }
                }
                if notify.is_some() {
                    return 1;
                }
            } else {
                // SAFETY: Single-core `EL2` exclusively owns `K51_CON` while `K51_ACTIVE`.
                let val = unsafe { (*K51_CON.0.get()).mmio_read32(offset) };
                if let Some(word) = val {
                    if offset == 0x008 {
                        K51_DEV_ID_SEEN.store(word, Ordering::SeqCst);
                    }
                    // SAFETY: Return virtualized `virtio-console` MMIO register in saved guest reg.
                    unsafe {
                        write_volatile(regs.add(usize::from(trap.srt)), u64::from(word));
                    }
                    return 1;
                }
            }
        }
        if is_k7_hvc(esr, K53_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K53_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if K53_ACTIVE.load(Ordering::SeqCst)
            && (K53_VIRTIO_NET_IPA..(K53_VIRTIO_NET_IPA + K53_VIRTIO_NET_SIZE)).contains(&far)
            && let Some(trap) = decode_s2_mmio_trap(esr)
            && trap.access_bytes == 4
            && usize::from(trap.srt) < 20
        {
            let offset = far - K53_VIRTIO_NET_IPA;
            if trap.is_write {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`.
                let val = unsafe { read_volatile(regs.add(usize::from(trap.srt))) as u32 };
                // SAFETY: Single-core `EL2` exclusively owns `K53_NET` while `K53_ACTIVE`.
                let notify = unsafe { (*K53_NET.0.get()).mmio_write32(offset, val) };
                if let Some(true) = notify {
                    // SAFETY: Single-core `EL2` exclusively owns `K53_NET` while `K53_ACTIVE`.
                    unsafe {
                        k53_service_net_tx(&mut *K53_NET.0.get());
                    }
                }
                if notify.is_some() {
                    return 1;
                }
            } else {
                // SAFETY: Single-core `EL2` exclusively owns `K53_NET` while `K53_ACTIVE`.
                let val = unsafe { (*K53_NET.0.get()).mmio_read32(offset) };
                if let Some(word) = val {
                    if offset == 0x008 {
                        K53_DEV_ID_SEEN.store(word, Ordering::SeqCst);
                    }
                    // SAFETY: Return virtualized `virtio-net` MMIO register in saved guest reg.
                    unsafe {
                        write_volatile(regs.add(usize::from(trap.srt)), u64::from(word));
                    }
                    return 1;
                }
            }
        }
        if is_k7_hvc(esr, K54_HVC_BYPASS) {
            K54_BYPASS_SEEN.store(true, Ordering::SeqCst);
            return 2;
        }
        if K54_ACTIVE.load(Ordering::SeqCst) {
            let hpfar: u64;
            // SAFETY: Reading `HPFAR_EL2` is valid in an `EL2` Stage-2 data abort.
            unsafe {
                core::arch::asm!("mrs {h}, hpfar_el2", h = out(reg) hpfar, options(nomem, nostack));
            }
            let fault_ipa = decode_hpfar_ipa(hpfar);
            if is_k39_s2_l3_unmap_read_fault(esr)
                && far == fault_ipa
                && let Some(slot) = k54_ipa_to_slot(fault_ipa)
            {
                if slot == 2 {
                    // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
                    let ok = unsafe { read_volatile(regs) } == 1;
                    K54_GUEST_PHASE12_OK.store(ok, Ordering::SeqCst);
                }
                let snap_pa = match slot {
                    0 => K54_SNAP0_PA.load(Ordering::Acquire),
                    1 => K54_SNAP1_PA.load(Ordering::Acquire),
                    2 => K54_SNAP2_PA.load(Ordering::Acquire),
                    _ => 0,
                };
                if snap_pa == 0 {
                    return 2;
                }
                // SAFETY: `snap_pa` points to an exclusively owned `4 KiB` snapshot frame.
                let actual_sha = unsafe { k54_hash_page(&*(snap_pa as *const [u8; PAGE_SIZE])) };
                // SAFETY: Single-core `EL2` exclusively owns `K54_PAGER` while `K54_ACTIVE`.
                let action = unsafe { (*K54_PAGER.0.get()).handle_read_missing(slot, &actual_sha) };
                match action {
                    K54FaultAction::MapReadOnly(idx) => {
                        // SAFETY: Single-core `EL2` updates `L2_STAGE2_B` `L3[idx]` to `RO+XN`,
                        // invalidates Stage-2 TLB, and returns `0` to retry the faulting `ldr`.
                        unsafe {
                            (*L2_STAGE2_B.0.get()).0[idx] = s2_l3_page(snap_pa, false, false);
                            core::arch::asm!(
                                "dsb ishst",
                                "tlbi vmalls12e1",
                                "dsb ish",
                                "isb",
                                options(nomem, nostack),
                            );
                        }
                        return 0;
                    }
                    K54FaultAction::EvictTamper => {
                        // SAFETY: Return tamper eviction token in saved `x0` and exit guest.
                        unsafe {
                            write_volatile(regs, K54_EVICT_TOKEN);
                        }
                        return 2;
                    }
                    _ => return 2,
                }
            }
            if is_k33_s2_l3_ro_write_fault(esr)
                && far == fault_ipa
                && let Some(slot) = k54_ipa_to_slot(fault_ipa)
                && slot == 0
            {
                // SAFETY: Single-core `EL2` exclusively owns `K54_PAGER` while `K54_ACTIVE`.
                let action = unsafe { (*K54_PAGER.0.get()).handle_write_protect(slot) };
                if action == K54FaultAction::CopyOnWrite(0) {
                    let src_pa = K54_SNAP0_PA.load(Ordering::Acquire) as usize;
                    let dst_pa = K54_PRIV0_PA.load(Ordering::Acquire) as usize;
                    if src_pa == 0 || dst_pa == 0 {
                        return 2;
                    }
                    // SAFETY: Single-core `EL2` owns `src_pa`, `dst_pa`, and `L2_STAGE2_B`.
                    // Copy `4 KiB`, promote `L3[0]` to `RW+XN`, flush TLB, and retry `str`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            src_pa as *const u8,
                            dst_pa as *mut u8,
                            PAGE_SIZE,
                        );
                        (*L2_STAGE2_B.0.get()).0[0] = s2_l3_page(dst_pa as u64, true, false);
                        core::arch::asm!(
                            "dsb ishst",
                            "tlbi vmalls12e1",
                            "dsb ish",
                            "isb",
                            options(nomem, nostack),
                        );
                    }
                    return 0;
                }
                return 2;
            }
        }
        if is_k7_hvc(esr, K46_HVC_DONE) {
            let mpidr: u64;
            // SAFETY: Reading `MPIDR_EL1` is non-faulting at `EL2`; `regs[0..2]` are saved `x0..x1`.
            let (got_vsgi, ok_flag) = unsafe {
                core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) mpidr, options(nomem, nostack));
                (read_volatile(regs) as u32, read_volatile(regs.add(1)))
            };
            if decode_mpidr_aff0(mpidr) == 0 {
                K46_VCPU0_GOT_VSGI.store(got_vsgi, Ordering::SeqCst);
                K46_VCPU0_OK.store(ok_flag == 1, Ordering::SeqCst);
            } else {
                K46_VCPU1_GOT_VSGI.store(got_vsgi, Ordering::SeqCst);
                K46_VCPU1_OK.store(ok_flag == 1, Ordering::SeqCst);
            }
            return 2;
        }
        if K46_ACTIVE.load(Ordering::SeqCst) && far == K46_VGICD_IPA + K46_VGICD_SGIR_OFFSET {
            if let Some(trap) = decode_s2_mmio_trap(esr)
                && trap.is_write
                && trap.access_bytes == 4
                && usize::from(trap.srt) < 20
            {
                let mpidr: u64;
                // SAFETY: Reading `MPIDR_EL1` is non-faulting; `trap.srt < 20` is in saved `regs`.
                let sgir = unsafe {
                    core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) mpidr, options(nomem, nostack));
                    read_volatile(regs.add(usize::from(trap.srt))) as u32
                };
                let aff0 = u32::from(decode_mpidr_aff0(mpidr));
                match k46_route_vgicd_sgir(sgir, aff0, 2) {
                    Some(route) => {
                        if route.target_vcpu == 1 && aff0 == 0 {
                            K46_PENDING_VSGI_CPU1.store(route.vsgi_id, Ordering::Release);
                            // SAFETY: `GICD_SGIR` is identity-mapped Device MMIO on QEMU `virt`.
                            unsafe {
                                write_volatile(
                                    (GICD_BASE + GICD_SGIR) as *mut u32,
                                    gicd_sgir_target_cpu(1, K46_PHYS_SGI_0TO1 as u8),
                                );
                                core::arch::asm!("dsb sy", options(nomem, nostack));
                            }
                        } else if route.target_vcpu == 0 && aff0 == 1 {
                            K46_PENDING_VSGI_CPU0.store(route.vsgi_id, Ordering::Release);
                            // SAFETY: `GICD_SGIR` is identity-mapped Device MMIO on QEMU `virt`.
                            unsafe {
                                write_volatile(
                                    (GICD_BASE + GICD_SGIR) as *mut u32,
                                    gicd_sgir_target_cpu(0, K46_PHYS_SGI_1TO0 as u8),
                                );
                                core::arch::asm!("dsb sy", options(nomem, nostack));
                            }
                        }
                    }
                    None => {
                        K46_BAD_TGT_REJ.store(true, Ordering::SeqCst);
                    }
                }
                return 1;
            }
            return 2;
        }
        if K45_ACTIVE.load(Ordering::SeqCst) && is_k7_hvc(esr, K18_HVC_PSCI) {
            // SAFETY: `__k7_sync_el1` saves guest `x0..x3` at `regs` offsets `0..4`.
            let (func_id, arg1, arg2, arg3) = unsafe {
                (
                    read_volatile(regs),
                    read_volatile(regs.add(1)),
                    read_volatile(regs.add(2)),
                    read_volatile(regs.add(3)),
                )
            };
            let text_start = (&raw const __text_start) as u64;
            let text_end = (&raw const __text_end) as u64;
            match k45_psci_dispatch(func_id, arg1, arg2, arg3, text_start, text_end) {
                K45PsciAction::Return(val) => {
                    if func_id == PSCI_0_2_FN_VERSION && val == PSCI_VERSION_1_0 {
                        K45_PSCI_VER_OK.store(true, Ordering::SeqCst);
                    } else if func_id == PSCI_1_0_FN_FEATURES
                        && arg1 == PSCI_0_2_FN64_CPU_SUSPEND
                        && val == PSCI_RET_SUCCESS
                    {
                        K45_PSCI_FEAT_OK.store(true, Ordering::SeqCst);
                    } else if func_id == PSCI_0_2_FN64_CPU_SUSPEND
                        && val == PSCI_RET_INVALID_ADDRESS
                    {
                        K45_BAD_EP_REJ.store(true, Ordering::SeqCst);
                    }
                    // SAFETY: Returning PSCI status through saved guest `x0` at `regs`.
                    unsafe {
                        write_volatile(regs, val);
                    }
                    return 0;
                }
                K45PsciAction::SuspendStandby => {
                    let irq = k45_wait_cntv_wakeup(true);
                    K45_STANDBY_IRQ.store(irq, Ordering::SeqCst);
                    // SAFETY: Returning `PSCI_RET_SUCCESS` through saved guest `x0` at `regs`.
                    unsafe {
                        write_volatile(regs, PSCI_RET_SUCCESS);
                    }
                    return 0;
                }
                K45PsciAction::SuspendPowerdown { entry, context_id } => {
                    let irq = k45_wait_cntv_wakeup(false);
                    K45_PWRDN_WAKE_OK.store(irq == VTIMER_PPI_INTID, Ordering::SeqCst);
                    // SAFETY: Cold/warm-reset guest entry state to `EL1h` at validated `entry`
                    // with `context_id` in saved guest `x0` (`ELR_EL2` already targets resume).
                    unsafe {
                        core::arch::asm!(
                            "msr sctlr_el1, xzr",
                            "msr elr_el2, {ep}",
                            "msr spsr_el2, {sp}",
                            "isb",
                            ep = in(reg) entry,
                            sp = in(reg) SPSR_EL2_EL1H_DAIF,
                            options(nomem, nostack),
                        );
                        write_volatile(regs, context_id);
                    }
                    return 0;
                }
            }
        }
        if is_k7_hvc(esr, K18_HVC_PSCI) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` and `x1` at `regs` offsets `0` and `1`.
            let (func_id, arg1) = unsafe { (read_volatile(regs), read_volatile(regs.add(1))) };
            match k18_psci_dispatch(func_id, arg1) {
                K18PsciAction::Return(val) => {
                    if func_id == PSCI_0_2_FN_VERSION && val == PSCI_VERSION_0_2 {
                        K18_PSCI_VER_SEEN.store(true, Ordering::SeqCst);
                    } else if func_id == PSCI_1_0_FN_FEATURES {
                        K18_PSCI_FEAT_CALLS.fetch_add(1, Ordering::SeqCst);
                    }
                    // SAFETY: Returning PSCI status through saved guest `x0` at `regs`.
                    unsafe {
                        write_volatile(regs, val);
                    }
                    return 0;
                }
                K18PsciAction::SystemOff => {
                    K18_PSCI_OFF_SEEN.store(true, Ordering::SeqCst);
                    // SAFETY: Returning guest pass flag in saved `x0` before `__k7_el1_return`.
                    unsafe {
                        write_volatile(regs, arg1);
                    }
                    return 2;
                }
                K18PsciAction::SystemReset => {
                    K20_PSCI_RESET_SEEN.store(true, Ordering::SeqCst);
                    // SAFETY: Returning guest pass flag in saved `x0` before `__k7_el1_return`.
                    unsafe {
                        write_volatile(regs, arg1);
                    }
                    return 2;
                }
            }
        }
        if is_k7_hvc(esr, K33_HVC_MEASURED_OK) {
            // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; slots `0..=1` are in bounds.
            let (witness, probe_pc) = unsafe { (read_volatile(regs), read_volatile(regs.add(1))) };
            K33_GUEST_RAN.store(true, Ordering::SeqCst);
            K33_GUEST_WITNESS_OK.store(
                witness == K33_GUEST_WITNESS
                    && probe_pc == K33_GUEST_CODE_IPA + K33_GUEST_RO_PROBE_OFFSET,
                Ordering::SeqCst,
            );
            return 2;
        }
        if is_k7_hvc(esr, K37_HVC_DONE) {
            return 2;
        }
        if is_k7_hvc(esr, K38_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; slots `0..=1` are in bounds.
            let (order, count) = unsafe { (read_volatile(regs), read_volatile(regs.add(1))) };
            K38_GUEST_ORDER.store(order, Ordering::SeqCst);
            K38_GUEST_COUNT.store(count as u32, Ordering::SeqCst);
            return 2;
        }
        if is_k7_hvc(esr, K39_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K39_CPU1_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if is_k7_hvc(esr, K40_HVC_CLEAR_VF) {
            // SAFETY: Clear `HCR_EL2.VF` after virtual FIQ delivery so `eret` does not re-enter.
            unsafe {
                let mut hcr: u64;
                core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                hcr &= !HCR_EL2_VF;
                core::arch::asm!(
                    "msr hcr_el2, {h}",
                    "isb",
                    h = in(reg) hcr,
                    options(nomem, nostack),
                );
            }
            K40_VFIQ_SEEN.store(true, Ordering::SeqCst);
            return 0;
        }
        if is_k7_hvc(esr, K40_HVC_CLEAR_VSE) {
            // SAFETY: Clear `HCR_EL2.VSE` after virtual SError delivery so `eret` does not loop.
            unsafe {
                let mut hcr: u64;
                core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                hcr &= !HCR_EL2_VSE;
                core::arch::asm!(
                    "msr hcr_el2, {h}",
                    "isb",
                    h = in(reg) hcr,
                    options(nomem, nostack),
                );
            }
            K40_VSERROR_SEEN.store(true, Ordering::SeqCst);
            return 0;
        }
        if is_k7_hvc(esr, K40_HVC_VMGEN_BUMP) {
            let vmgen_pa = K40_VMGEN_PA.load(Ordering::Acquire) as usize;
            if vmgen_pa != 0 {
                let gen2 = k40_vmgenid_for_epoch(2);
                // SAFETY: `vmgen_pa` is an owned `4 KiB` RAM frame mapped `RO` in Stage-2 and
                // `GICH_LR0` is Device-nGnRnE MMIO at `0x0803_0100`.
                unsafe {
                    write_volatile(vmgen_pa as *mut u64, gen2[0]);
                    write_volatile((vmgen_pa + 8) as *mut u64, gen2[1]);
                    core::arch::asm!("dsb ishst", options(nomem, nostack));
                    write_volatile(
                        (GICH_BASE + GICH_LR0) as *mut u32,
                        gich_lr_pending(K40_VMGEN_VSPI, 0x10),
                    );
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                }
                K40_VMGEN_BUMPED.store(true, Ordering::SeqCst);
            }
            return 0;
        }
        if is_k7_hvc(esr, K40_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0..x2` at `regs` offsets `0..=2`.
            let (flag, serr_ec, vmgen_irq) = unsafe {
                (
                    read_volatile(regs),
                    read_volatile(regs.add(1)),
                    read_volatile(regs.add(2)),
                )
            };
            K40_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            K40_GUEST_SERR_EC.store(serr_ec as u32, Ordering::SeqCst);
            K40_GUEST_VMGEN_IRQ.store(vmgen_irq as u32, Ordering::SeqCst);
            return 2;
        }
        if K40_ACTIVE.load(Ordering::SeqCst)
            && is_k33_s2_l3_ro_write_fault(esr)
            && far == K40_VMGEN_IPA
        {
            K40_VMGEN_RO_FAULT.store(true, Ordering::SeqCst);
            return 1;
        }
        if is_k7_hvc(esr, K41_HVC_ARM_SSTEP) {
            // SAFETY: Arm single-step for exactly one guest instruction at `ELR_EL2`.
            unsafe {
                let start_pc: u64;
                let mut spsr: u64;
                core::arch::asm!(
                    "mrs {elr}, elr_el2",
                    "mrs {s}, spsr_el2",
                    elr = out(reg) start_pc,
                    s = out(reg) spsr,
                    options(nomem, nostack),
                );
                K41_SSTEP_START_PC.store(start_pc, Ordering::SeqCst);
                let mdscr = MDSCR_EL1_SS | MDSCR_EL1_KDE | MDSCR_EL1_MDE;
                spsr = (spsr & !SPSR_D_BIT) | SPSR_SS_BIT;
                core::arch::asm!(
                    "msr mdscr_el1, {m}",
                    "msr spsr_el2, {s}",
                    "isb",
                    m = in(reg) mdscr,
                    s = in(reg) spsr,
                    options(nomem, nostack),
                );
            }
            return 0;
        }
        if is_k7_hvc(esr, K41_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K41_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if K41_ACTIVE.load(Ordering::SeqCst) {
            if is_k41_breakpoint_trap(esr) {
                let elr: u64;
                // SAFETY: Read `ELR_EL2` and disarm `DBGBCR0_EL1` so the guest retries cleanly.
                unsafe {
                    core::arch::asm!("mrs {e}, elr_el2", e = out(reg) elr, options(nomem, nostack));
                    core::arch::asm!("msr dbgbcr0_el1, xzr", "isb", options(nomem, nostack));
                }
                K41_BPT_PC_OK.store(
                    elr == (&raw const __k41_bpt_target) as u64,
                    Ordering::SeqCst,
                );
                K41_BPT_SEEN.store(true, Ordering::SeqCst);
                return 0;
            }
            if is_k41_store_watchpoint_trap(esr) {
                // SAFETY: Disarm `DBGWCR0_EL1` so the guest retries the watched store cleanly.
                unsafe {
                    core::arch::asm!("msr dbgwcr0_el1, xzr", "isb", options(nomem, nostack));
                }
                K41_WPT_COUNT.fetch_add(1, Ordering::SeqCst);
                K41_WPT_FAR_OK.store(far == K41_WATCH_IPA, Ordering::SeqCst);
                return 0;
            }
            if is_k41_softstep_trap(esr) {
                let elr: u64;
                let mut spsr: u64;
                // SAFETY: Read `ELR_EL2`/`SPSR_EL2`, disable single-step, and clear `PSTATE.SS`.
                unsafe {
                    core::arch::asm!(
                        "mrs {e}, elr_el2",
                        "mrs {s}, spsr_el2",
                        e = out(reg) elr,
                        s = out(reg) spsr,
                        options(nomem, nostack),
                    );
                    let mdscr = MDSCR_EL1_KDE | MDSCR_EL1_MDE;
                    spsr &= !SPSR_SS_BIT;
                    core::arch::asm!(
                        "msr mdscr_el1, {m}",
                        "msr spsr_el2, {s}",
                        "isb",
                        m = in(reg) mdscr,
                        s = in(reg) spsr,
                        options(nomem, nostack),
                    );
                }
                let start_pc = K41_SSTEP_START_PC.load(Ordering::SeqCst);
                K41_SSTEP_PC_OK.store(
                    elr == start_pc.wrapping_add(4)
                        && elr == (&raw const __k41_sstep_after) as u64
                        && start_pc == (&raw const __k41_sstep_insn) as u64,
                    Ordering::SeqCst,
                );
                K41_SSTEP_SEEN.store(true, Ordering::SeqCst);
                return 0;
            }
            if let Some(imm) = decode_k41_brk_imm(esr) {
                K41_BRK_IMM_SEEN.store(u32::from(imm), Ordering::SeqCst);
                return 1;
            }
        }
        if is_k7_hvc(esr, K42_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K42_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if K42_ACTIVE.load(Ordering::SeqCst)
            && let Some(sys) = decode_sysreg_trap(esr)
        {
            if sys.is_ttbr0_el1_read() {
                if usize::from(sys.rt) < 20 {
                    // SAFETY: Return virtualized `TTBR0_EL1` shadow token through saved guest reg.
                    unsafe {
                        write_volatile(regs.add(usize::from(sys.rt)), K42_SHADOW_TTBR0);
                    }
                }
                K42_TRVM_TRAPPED.store(true, Ordering::SeqCst);
                return 1;
            }
            if sys.is_dc_zva() {
                let va = if usize::from(sys.rt) < 20 {
                    // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`.
                    unsafe { read_volatile(regs.add(usize::from(sys.rt))) }
                } else {
                    0
                };
                let data_pa = K42_DATA_PA.load(Ordering::Acquire) as usize;
                let blk = K42_DCZVA_BYTES.load(Ordering::Acquire) as usize;
                if va == K42_DATA_IPA && data_pa != 0 && (4..=256).contains(&blk) {
                    // SAFETY: `data_pa` is an owned `4 KiB` RAM frame mapped in `EL2` Stage-1.
                    unsafe {
                        core::ptr::write_bytes(data_pa as *mut u8, 0, blk);
                        core::arch::asm!("dsb ishst", options(nomem, nostack));
                    }
                    K42_TDZ_TRAPPED.store(true, Ordering::SeqCst);
                }
                return 1;
            }
            if sys.is_dc_civac() {
                let va = if usize::from(sys.rt) < 20 {
                    // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`.
                    unsafe { read_volatile(regs.add(usize::from(sys.rt))) }
                } else {
                    0
                };
                let data_pa = K42_DATA_PA.load(Ordering::Acquire) as usize;
                if va == K42_DATA_IPA && data_pa != 0 {
                    // SAFETY: Downgrade guest `DC CIVAC` to clean-only `DC CVAC` on owned frame.
                    unsafe {
                        core::arch::asm!(
                            "dc cvac, {pa}",
                            "dsb ish",
                            pa = in(reg) data_pa,
                            options(nomem, nostack),
                        );
                    }
                    K42_TPC_TRAPPED.store(true, Ordering::SeqCst);
                }
                return 1;
            }
            if sys.is_ic_iallu() {
                // SAFETY: `IC IALLU` is a safe instruction-cache maintenance operation at `EL2`.
                unsafe {
                    core::arch::asm!("ic iallu", "dsb ish", "isb", options(nomem, nostack));
                }
                K42_TPU_TRAPPED.store(true, Ordering::SeqCst);
                return 1;
            }
        }
        if is_k7_hvc(esr, K43_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K43_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if K43_ACTIVE.load(Ordering::SeqCst) {
            if is_k43_trapped_wfe(esr) {
                K43_TWE_COUNT.fetch_add(1, Ordering::SeqCst);
                return 1;
            }
            if let Some(sys) = decode_sysreg_trap(esr) {
                if sys.is_actlr_el1_write() {
                    let val = if usize::from(sys.rt) < 20 {
                        // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`.
                        unsafe { read_volatile(regs.add(usize::from(sys.rt))) }
                    } else {
                        0
                    };
                    if val == K43_ACTLR_PROBE {
                        K43_TACR_WR_TRAPPED.store(true, Ordering::SeqCst);
                    }
                    return 1;
                }
                if sys.is_actlr_el1_read() {
                    if usize::from(sys.rt) < 20 {
                        // SAFETY: Return RAZ (`0`) for virtualized `ACTLR_EL1` reads.
                        unsafe {
                            write_volatile(regs.add(usize::from(sys.rt)), 0);
                        }
                    }
                    K43_TACR_RD_TRAPPED.store(true, Ordering::SeqCst);
                    return 1;
                }
                if sys.is_dc_cisw() {
                    let arg = if usize::from(sys.rt) < 20 {
                        // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`.
                        unsafe { read_volatile(regs.add(usize::from(sys.rt))) }
                    } else {
                        0
                    };
                    if arg == K43_DC_CISW_ARG {
                        // SAFETY: Deny destructive set/way cache maintenance; emit barrier only.
                        unsafe {
                            core::arch::asm!("dsb ish", options(nomem, nostack));
                        }
                        K43_TSW_TRAPPED.store(true, Ordering::SeqCst);
                    }
                    return 1;
                }
                if sys.is_tlbi_vmalle1() {
                    // SAFETY: Emulate `TLBI VMALLE1` safely at `EL2` without indexing `regs`.
                    unsafe {
                        core::arch::asm!("tlbi vmalle1", "dsb ish", "isb", options(nomem, nostack),);
                    }
                    K43_TTLB_VMALL_TRAPPED.store(true, Ordering::SeqCst);
                    return 1;
                }
                if sys.is_tlbi_vae1() {
                    let va = if usize::from(sys.rt) < 20 {
                        // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`.
                        unsafe { read_volatile(regs.add(usize::from(sys.rt))) }
                    } else {
                        0
                    };
                    if va == K43_TLBI_VA_ARG {
                        // SAFETY: Emulate `TLBI VAE1` for the guest token operand at `EL2`.
                        unsafe {
                            core::arch::asm!(
                                "tlbi vae1, {va}",
                                "dsb ish",
                                "isb",
                                va = in(reg) va,
                                options(nomem, nostack),
                            );
                        }
                        K43_TTLB_VA_TRAPPED.store(true, Ordering::SeqCst);
                    }
                    return 1;
                }
            }
        }
        if is_k7_hvc(esr, K44_HVC_DONE) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K44_GUEST_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if K44_ACTIVE.load(Ordering::SeqCst)
            && (K44_VMMIO_IPA..(K44_VMMIO_IPA + K44_VMMIO_SIZE)).contains(&far)
        {
            if is_k44_isv_zero_dabt(esr) {
                K44_ISV0_REJECTED.store(true, Ordering::SeqCst);
                return 1;
            }
            if let Some(trap) = decode_k44_mmio_trap(esr) {
                let offset = (far - K44_VMMIO_IPA) as usize;
                let wbit = trap.width_bit();
                if trap.is_write {
                    let val = if trap.srt == 31 {
                        K44_XZR_WR_SEEN.store(true, Ordering::SeqCst);
                        0
                    } else if usize::from(trap.srt) < 20 {
                        // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`.
                        unsafe { read_volatile(regs.add(usize::from(trap.srt))) }
                    } else {
                        return 2;
                    };
                    // SAFETY: Single-core `EL2` exclusively owns `K44_BANK` while `K44_ACTIVE`.
                    let ok = unsafe { (*K44_BANK.0.get()).write(offset, trap.access_bytes, val) };
                    if ok {
                        K44_WR_WIDTH_MASK.fetch_or(wbit, Ordering::SeqCst);
                        return 1;
                    }
                } else {
                    // SAFETY: Single-core `EL2` exclusively owns `K44_BANK` while `K44_ACTIVE`.
                    let read_val = unsafe {
                        (*K44_BANK.0.get()).read(
                            offset,
                            trap.access_bytes,
                            trap.sign_extend,
                            trap.is_64bit,
                        )
                    };
                    if let Some(val) = read_val {
                        if usize::from(trap.srt) < 20 {
                            // SAFETY: Return decoded MMIO value through saved guest register.
                            unsafe {
                                write_volatile(regs.add(usize::from(trap.srt)), val);
                            }
                        }
                        K44_RD_WIDTH_MASK.fetch_or(wbit, Ordering::SeqCst);
                        if trap.sign_extend {
                            let sbit = match (trap.is_64bit, trap.access_bytes) {
                                (false, 1) => 1u32,
                                (true, 1) => 2u32,
                                (true, 2) => 4u32,
                                (true, 4) => 8u32,
                                _ => 0u32,
                            };
                            K44_SSE_MASK.fetch_or(sbit, Ordering::SeqCst);
                        }
                        return 1;
                    }
                }
            }
        }
        if K39_ACTIVE.load(Ordering::SeqCst) {
            if is_k33_s2_l3_ro_write_fault(esr) && far == K39_TARGET_IPA {
                let mpidr: u64;
                let hpfar: u64;
                // SAFETY: Reading `MPIDR_EL1` and `HPFAR_EL2` is valid in an `EL2` Stage-2 abort.
                unsafe {
                    core::arch::asm!(
                        "mrs {m}, mpidr_el1",
                        "mrs {h}, hpfar_el2",
                        m = out(reg) mpidr,
                        h = out(reg) hpfar,
                        options(nomem, nostack),
                    );
                }
                if decode_hpfar_ipa(hpfar) == K39_TARGET_IPA {
                    K39_RO_FAULT_CPU.store(u32::from(decode_mpidr_aff0(mpidr)), Ordering::SeqCst);
                    K39_RO_FAULT_SEEN.store(true, Ordering::SeqCst);
                } else {
                    K39_UNEXPECTED_TRAP.store(true, Ordering::SeqCst);
                }
                return 1;
            }
            if is_k39_s2_l3_unmap_read_fault(esr) && far == K39_TARGET_IPA {
                let mpidr: u64;
                let hpfar: u64;
                // SAFETY: Reading `MPIDR_EL1` and `HPFAR_EL2` is valid in an `EL2` Stage-2 abort.
                unsafe {
                    core::arch::asm!(
                        "mrs {m}, mpidr_el1",
                        "mrs {h}, hpfar_el2",
                        m = out(reg) mpidr,
                        h = out(reg) hpfar,
                        options(nomem, nostack),
                    );
                }
                if decode_hpfar_ipa(hpfar) == K39_TARGET_IPA {
                    K39_UNMAP_FAULT_CPU
                        .store(u32::from(decode_mpidr_aff0(mpidr)), Ordering::SeqCst);
                    K39_UNMAP_FAULT_SEEN.store(true, Ordering::SeqCst);
                } else {
                    K39_UNEXPECTED_TRAP.store(true, Ordering::SeqCst);
                }
                return 1;
            }
        }
        if K37_ACTIVE.load(Ordering::SeqCst) && is_k37_smc_trap(esr) {
            // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; slot `0` is in bounds.
            let fn_id = unsafe { read_volatile(regs) };
            if fn_id == PSCI_0_2_FN_SYSTEM_OFF {
                K37_SMC_TRAPPED.store(true, Ordering::SeqCst);
            }
            // SAFETY: Deny rogue `SMC` with `PSCI_RET_NOT_SUPPORTED` (`-1`) and advance `ELR_EL2`.
            unsafe {
                write_volatile(regs, K37_SMC_DENIED_RET);
            }
            return 1;
        }
        if is_k7_hvc(esr, K35_HVC_PARENT_OK) {
            // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
            let flag = unsafe { read_volatile(regs) };
            K35_PARENT_VERIFY_OK.store(flag == 1, Ordering::SeqCst);
            return 2;
        }
        if K35_COW_ARMED.load(Ordering::SeqCst) && is_k33_s2_l3_ro_write_fault(esr) {
            if far == K35_COW_IPA {
                let dirty = K35_COW_FAULTS.load(Ordering::SeqCst);
                if k35_cow_budget_allows(dirty, K35_DIRTY_BUDGET) {
                    let base_pa = K35_BASE_PA.load(Ordering::SeqCst) as usize;
                    let cow_pa = K35_COW_PA.load(Ordering::SeqCst) as usize;
                    // SAFETY: Single-core `EL2` exclusively owns `base_pa`, `cow_pa`, and
                    // `L2_STAGE2_B`. Copy the `4 KiB` snapshot, promote `L3[0]` RW, flush Stage-2
                    // TLB, and return `0` so the CPU retries the faulting `str` instruction.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            base_pa as *const u8,
                            cow_pa as *mut u8,
                            PAGE_SIZE,
                        );
                        (*L2_STAGE2_B.0.get()).0[0] = s2_l3_page(cow_pa as u64, true, false);
                        core::arch::asm!(
                            "dsb ishst",
                            "tlbi vmalls12e1",
                            "dsb ish",
                            "isb",
                            options(nomem, nostack),
                        );
                    }
                    K35_COW_FAULTS.store(dirty.saturating_add(1), Ordering::SeqCst);
                    K35_COW_PROMOTED.store(true, Ordering::SeqCst);
                    return 0;
                }
            } else if far == K35_BUDGET_IPA {
                let dirty = K35_COW_FAULTS.load(Ordering::SeqCst);
                // SAFETY: `__k7_sync_el1` saves guest `x0` at `regs`.
                let branch_rw = unsafe { read_volatile(regs) } == 1;
                K35_BRANCH_RW_OK.store(branch_rw, Ordering::SeqCst);
                if !k35_cow_budget_allows(dirty, K35_DIRTY_BUDGET) {
                    K35_BUDGET_DENY.store(true, Ordering::SeqCst);
                    // SAFETY: Return eviction token in saved `x0` before `__k7_el1_return`.
                    unsafe {
                        write_volatile(regs, K35_BUDGET_DENIED_TOKEN);
                    }
                    return 2;
                }
            }
        }
        if is_k33_s2_l3_ro_write_fault(esr) && far == K33_GUEST_CODE_IPA + K33_GUEST_RO_PROBE_OFFSET
        {
            K33_CODE_RO_FAULT.store(true, Ordering::SeqCst);
            return 1;
        }
        if is_k7_hvc(esr, K7_HVC_EXIT) {
            K7_GUEST_DONE.store(true, Ordering::SeqCst);
            K8_GUEST_DONE.store(true, Ordering::SeqCst);
            return 2;
        }
        if is_k11_s2_xn_fault(esr) && far == K11_S2_NX_IPA {
            K11_S2_XN_FAULT_SEEN.store(true, Ordering::SeqCst);
            return 3;
        }
        if is_k11_trapped_wfi(esr) {
            K11_WFI_TRAP_SEEN.store(true, Ordering::SeqCst);
            return 1;
        }
        if is_k20_s2_ro_write_fault(esr) && far == K14_ALIAS_VA {
            K20_S2_RO_FAULT_SEEN.store(true, Ordering::SeqCst);
            return 1;
        }
        if is_k7_s2_data_abort(esr) && far == K7_UNMAPPED_IPA {
            K7_S2_FAULT_SEEN.store(true, Ordering::SeqCst);
            return 1;
        }
        if is_k7_s2_data_abort(esr) && far == K25_CRASH_IPA {
            K25_CRASH_FAULT_SEEN.store(true, Ordering::SeqCst);
            // SAFETY: Disable crashed guest Stage-1 MMU and return crash token in saved `x0`.
            unsafe {
                core::arch::asm!("msr sctlr_el1, xzr", "isb", options(nomem, nostack));
                write_volatile(regs, K25_CRASH_EXIT_CODE);
            }
            return 2;
        }
        if is_k7_s2_data_abort(esr) && far == K14_FAULT_VA {
            let hpfar: u64;
            // SAFETY: Reading `HPFAR_EL2` is valid during a Stage-2 translation fault at `EL2`.
            unsafe {
                core::arch::asm!("mrs {h}, hpfar_el2", h = out(reg) hpfar, options(nomem, nostack));
            }
            if decode_hpfar_ipa(hpfar) == K14_UNMAPPED_IPA {
                K14_HPFAR_FAULT_SEEN.store(true, Ordering::SeqCst);
            }
            return 1;
        }
        if is_k7_s2_data_abort(esr) && far == u64::from(PCIE_MMIO_BAR_BASE) {
            let mpidr: u64;
            // SAFETY: Reading `MPIDR_EL1` is non-faulting at `EL2`.
            unsafe {
                core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) mpidr, options(nomem, nostack));
            }
            if decode_mpidr_aff0(mpidr) == 1 {
                K29_BAR_ISO_FAULT_SEEN.store(true, Ordering::SeqCst);
                return 1;
            }
        }
        if is_k7_s2_data_abort(esr) && far == K8_PRIVATE_IPA {
            if K13_ACTIVE.load(Ordering::SeqCst) {
                K13_ISO_FAULT_SEEN.store(true, Ordering::SeqCst);
            } else {
                K8_ISO_FAULT_SEEN.store(true, Ordering::SeqCst);
            }
            return 1;
        }
        if let Some(trap) = decode_sysreg_trap(esr)
            && trap.is_id_aa64pfr0_read()
            && trap.rt < 20
        {
            let host_pfr0: u64;
            // SAFETY: Reading `ID_AA64PFR0_EL1` is non-faulting at `EL2`.
            unsafe {
                core::arch::asm!(
                    "mrs {p}, id_aa64pfr0_el1",
                    p = out(reg) host_pfr0,
                    options(nomem, nostack),
                );
            }
            let sanitized = sanitize_k19_id_aa64pfr0(host_pfr0);
            // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; `trap.rt < 20` is in bounds.
            unsafe {
                write_volatile(regs.add(usize::from(trap.rt)), sanitized);
            }
            K19_TID3_TRAP_SEEN.store(true, Ordering::SeqCst);
            return 1;
        }
        if K37_ACTIVE.load(Ordering::SeqCst)
            && let Some(trap) = decode_sysreg_trap(esr)
            && trap.rt < 20
        {
            if trap.is_pmccntr_el0_read() {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; `trap.rt < 20` is valid.
                unsafe {
                    write_volatile(regs.add(usize::from(trap.rt)), 0);
                }
                K37_PMU_TRAPPED.store(true, Ordering::SeqCst);
                return 1;
            }
            if trap.is_mdscr_el1_read() {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; `trap.rt < 20` is valid.
                unsafe {
                    write_volatile(regs.add(usize::from(trap.rt)), 0);
                }
                K37_DBG_TRAPPED.store(true, Ordering::SeqCst);
                return 1;
            }
            if trap.is_sctlr_el1_write() {
                // SAFETY: Read guest `SCTLR_EL1` attempt, enforce `SCTLR_WXN`, and write back.
                let (attempted, hardened) = unsafe {
                    let req = read_volatile(regs.add(usize::from(trap.rt)));
                    let enf = enforce_k37_sctlr_wxn(req);
                    core::arch::asm!(
                        "msr sctlr_el1, {val}",
                        "isb",
                        val = in(reg) enf,
                        options(nomem, nostack),
                    );
                    (req, enf)
                };
                K37_TVM_ENFORCED.store(
                    (attempted & SCTLR_WXN) == 0 && (hardened & SCTLR_WXN) != 0,
                    Ordering::SeqCst,
                );
                return 1;
            }
        }
        if (K19_VGICD_IPA..K19_VGICD_IPA + K19_VGICD_SIZE).contains(&far)
            && let Some(trap) = decode_s2_mmio_trap(esr)
            && trap.access_bytes == 4
            && trap.srt < 20
        {
            let offset = far - K19_VGICD_IPA;
            if trap.is_write {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; single-core `EL2` owns `K19_VGICD`.
                let res = unsafe {
                    let val = (read_volatile(regs.add(usize::from(trap.srt))) & 0xFFFF_FFFF) as u32;
                    (*K19_VGICD.0.get()).write32(offset, val)
                };
                if let Some(maybe_sgi) = res {
                    if let Some(sgi_id) = maybe_sgi {
                        // SAFETY: `GICH_LR0` is mapped at `0x0803_0100` on QEMU `virt,virtualization=on`.
                        unsafe {
                            write_volatile(
                                (GICH_BASE + GICH_LR0) as *mut u32,
                                gich_lr_pending(sgi_id, 0x10),
                            );
                        }
                    }
                    return 1;
                }
            } else {
                // SAFETY: Single-core `EL2` owns `K19_VGICD`; `trap.srt < 20` is in bounds of `regs`.
                let val = unsafe { (*K19_VGICD.0.get()).read32(offset) };
                if let Some(val) = val {
                    // SAFETY: Updating saved guest register `trap.srt` emulates the trapped MMIO read.
                    unsafe {
                        write_volatile(regs.add(usize::from(trap.srt)), u64::from(val));
                    }
                    return 1;
                }
            }
        }
        if (K18_VUART_IPA..K18_VUART_IPA + K18_VUART_SIZE).contains(&far)
            && let Some(trap) = decode_s2_mmio_trap(esr)
            && trap.access_bytes == 4
            && trap.srt < 20
        {
            let offset = far - K18_VUART_IPA;
            if trap.is_write {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; single-core `EL2` owns `K18_VUART`.
                let ok = unsafe {
                    let val = (read_volatile(regs.add(usize::from(trap.srt))) & 0xFFFF_FFFF) as u32;
                    (*K18_VUART.0.get()).write32(offset, val)
                };
                if ok {
                    return 1;
                }
            } else {
                // SAFETY: Single-core `EL2` owns `K18_VUART`; `trap.srt < 20` is in bounds of `regs`.
                let val = unsafe { (*K18_VUART.0.get()).read32(offset) };
                if let Some(val) = val {
                    // SAFETY: Updating saved guest register `trap.srt` emulates the trapped MMIO read.
                    unsafe {
                        write_volatile(regs.add(usize::from(trap.srt)), u64::from(val));
                    }
                    return 1;
                }
            }
        }
        if (K17_VIRTIO_BLK_IPA..K17_VIRTIO_BLK_IPA + K17_VIRTIO_BLK_SIZE).contains(&far)
            && let Some(trap) = decode_s2_mmio_trap(esr)
            && trap.access_bytes == 4
            && trap.srt < 20
        {
            let offset = far - K17_VIRTIO_BLK_IPA;
            if trap.is_write {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; single-core `EL2` owns `K17_VIRTIO`.
                let inject = unsafe {
                    let val = (read_volatile(regs.add(usize::from(trap.srt))) & 0xFFFF_FFFF) as u32;
                    let dev = &mut *K17_VIRTIO.0.get();
                    match dev.write32(offset, val) {
                        Some(true) => Some(process_k17_virtqueue(dev)),
                        Some(false) => Some(false),
                        None => None,
                    }
                };
                if let Some(inject_irq) = inject {
                    if inject_irq {
                        // SAFETY: `GICH_LR0` is mapped at `0x0803_0100` on QEMU `virt,virtualization=on`.
                        unsafe {
                            write_volatile(
                                (GICH_BASE + GICH_LR0) as *mut u32,
                                gich_lr_pending(K17_VIRTIO_BLK_IRQ_ID, 0x10),
                            );
                        }
                    }
                    return 1;
                }
            } else {
                // SAFETY: Single-core `EL2` owns `K17_VIRTIO`; `trap.srt < 20` is in bounds of `regs`.
                let val = unsafe { (*K17_VIRTIO.0.get()).read32(offset) };
                if let Some(val) = val {
                    // SAFETY: Updating saved guest register `trap.srt` emulates the trapped MMIO read.
                    unsafe {
                        write_volatile(regs.add(usize::from(trap.srt)), u64::from(val));
                    }
                    return 1;
                }
            }
        }
        if (K16_VIRTIO_MMIO_IPA..K16_VIRTIO_MMIO_IPA + K16_VIRTIO_MMIO_SIZE).contains(&far)
            && let Some(trap) = decode_s2_mmio_trap(esr)
            && trap.access_bytes == 4
            && trap.srt < 20
        {
            let offset = far - K16_VIRTIO_MMIO_IPA;
            if trap.is_write {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; single-core `EL2` owns `K16_VIRTIO`.
                let inject = unsafe {
                    let val = (read_volatile(regs.add(usize::from(trap.srt))) & 0xFFFF_FFFF) as u32;
                    let dev = &mut *K16_VIRTIO.0.get();
                    match dev.write32(offset, val) {
                        Some(true) => Some(process_k16_virtqueue(dev)),
                        Some(false) => Some(false),
                        None => None,
                    }
                };
                if let Some(inject_irq) = inject {
                    if inject_irq {
                        // SAFETY: `GICH_LR0` is mapped at `0x0803_0100` on QEMU `virt,virtualization=on`.
                        unsafe {
                            write_volatile(
                                (GICH_BASE + GICH_LR0) as *mut u32,
                                gich_lr_pending(K15_VIRTIO_IRQ_ID, 0x10),
                            );
                        }
                    }
                    return 1;
                }
            } else {
                // SAFETY: Single-core `EL2` owns `K16_VIRTIO`; `trap.srt < 20` is in bounds of `regs`.
                let val = unsafe { (*K16_VIRTIO.0.get()).read32(offset) };
                if let Some(val) = val {
                    // SAFETY: Updating saved guest register `trap.srt` emulates the trapped MMIO read.
                    unsafe {
                        write_volatile(regs.add(usize::from(trap.srt)), u64::from(val));
                    }
                    return 1;
                }
            }
        }
        if (K15_VIRTIO_MMIO_IPA..K15_VIRTIO_MMIO_IPA + K15_VIRTIO_MMIO_SIZE).contains(&far)
            && let Some(trap) = decode_s2_mmio_trap(esr)
            && trap.access_bytes == 4
            && trap.srt < 20
        {
            let offset = far - K15_VIRTIO_MMIO_IPA;
            if trap.is_write {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; single-core `EL2` owns `K15_VIRTIO`.
                let inject = unsafe {
                    let val = (read_volatile(regs.add(usize::from(trap.srt))) & 0xFFFF_FFFF) as u32;
                    (*K15_VIRTIO.0.get()).write32(offset, val)
                };
                if let Some(inject_irq) = inject {
                    if inject_irq {
                        // SAFETY: `GICH_LR0` is mapped at `0x0803_0100` on QEMU `virt,virtualization=on`.
                        unsafe {
                            write_volatile(
                                (GICH_BASE + GICH_LR0) as *mut u32,
                                gich_lr_pending(K15_VIRTIO_IRQ_ID, 0x10),
                            );
                        }
                    }
                    return 1;
                }
            } else {
                // SAFETY: Single-core `EL2` owns `K15_VIRTIO`; `trap.srt < 20` is in bounds of `regs`.
                let val = unsafe { (*K15_VIRTIO.0.get()).read32(offset) };
                if let Some(val) = val {
                    // SAFETY: Updating saved guest register `trap.srt` emulates the trapped MMIO read.
                    unsafe {
                        write_volatile(regs.add(usize::from(trap.srt)), u64::from(val));
                    }
                    return 1;
                }
            }
        }
        if far == K10_VDEV_MMIO_IPA
            && let Some(trap) = decode_s2_mmio_trap(esr)
            && trap.access_bytes == 4
            && trap.srt < 20
        {
            if trap.is_write {
                // SAFETY: `__k7_sync_el1` saves guest `x0..x19` at `regs`; `trap.srt < 20` is in bounds.
                let val = unsafe { read_volatile(regs.add(usize::from(trap.srt))) } & 0xFFFF_FFFF;
                if val == K10_VDEV_CMD {
                    K10_VDEV_REG.store(K10_VDEV_ACK, Ordering::SeqCst);
                    K10_VMMIO_WR_SEEN.store(true, Ordering::SeqCst);
                    return 1;
                }
            } else {
                let ack = K10_VDEV_REG.load(Ordering::SeqCst);
                // SAFETY: Updating saved guest register `trap.srt` emulates the trapped MMIO read.
                unsafe {
                    write_volatile(regs.add(usize::from(trap.srt)), ack);
                }
                K10_VMMIO_RD_SEEN.store(true, Ordering::SeqCst);
                return 1;
            }
        }
        loop {
            // SAFETY: `wfe` parks the core on an unexpected `EL2` synchronous exception.
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }

    fn run_k7_el2_stage2_test() -> (bool, bool, bool) {
        let vbar = (&raw const __k7_vectors) as u64;
        let readback: u64;
        // SAFETY: `__k7_vectors` is 2048-byte aligned and lives in `.text.vectors.el2`.
        unsafe {
            core::arch::asm!(
                "msr vbar_el2, {base}",
                "isb",
                "mrs {out}, vbar_el2",
                base = in(reg) vbar,
                out = out(reg) readback,
                options(nomem, nostack),
            );
        }
        if readback != vbar {
            return (false, false, false);
        }

        // SAFETY: Single-core `EL2` owns `L1_STAGE2` before enabling `HCR_EL2.VM`.
        let built = unsafe {
            let l1 = &mut *L1_STAGE2.0.get();
            build_stage2_identity(l1)
        };
        if !built {
            return (false, false, false);
        }
        let vttbr = L1_STAGE2.0.get() as u64;
        let hcr: u64;
        // SAFETY: Stage-2 tables identity-map Device MMIO and RAM; IPA `0x8000_0000` stays unmapped.
        unsafe {
            core::arch::asm!(
                "msr vtcr_el2, {vtcr}",
                "msr vttbr_el2, {vttbr}",
                "dsb ish",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "mrs {hcr}, hcr_el2",
                "orr {hcr}, {hcr}, {flags}",
                "msr hcr_el2, {hcr}",
                "isb",
                "mrs {hcr}, hcr_el2",
                vtcr = in(reg) VTCR_EL2_K7,
                vttbr = in(reg) vttbr,
                flags = in(reg) HCR_EL2_K7,
                hcr = out(reg) hcr,
            );
        }
        let stage2_on = (hcr & 1) != 0;
        if !stage2_on {
            return (false, false, false);
        }

        K7_HVC_SEEN.store(false, Ordering::SeqCst);
        K7_S2_FAULT_SEEN.store(false, Ordering::SeqCst);
        K7_GUEST_DONE.store(false, Ordering::SeqCst);
        let guest = (&raw const __k7_guest_el1) as u64;
        let stack_top = (&raw const __heap_frames_end) as u64;
        // SAFETY: Guest stub lives in identity-mapped RAM; `k7_enter_el1` returns after `HVC #8`.
        let _ = unsafe { k7_enter_el1(guest, stack_top, K7_UNMAPPED_IPA, SPSR_EL2_EL1H_DAIF) };
        (
            stage2_on,
            K7_HVC_SEEN.load(Ordering::SeqCst),
            K7_S2_FAULT_SEEN.load(Ordering::SeqCst) && K7_GUEST_DONE.load(Ordering::SeqCst),
        )
    }

    fn install_vttbr(vttbr: u64) {
        // SAFETY: Stage-2 is already enabled; the caller supplies a mapped table and VMID.
        unsafe {
            core::arch::asm!(
                "msr vttbr_el2, {vttbr}",
                "dsb ish",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                vttbr = in(reg) vttbr,
                options(nomem, nostack),
            );
        }
    }

    fn run_k8_vmid_isolation_test() -> (bool, bool) {
        // SAFETY: Single-core `EL2` owns the K8 Stage-2 tables before switching `VTTBR_EL2`.
        let built = unsafe {
            let l1_a = &mut *L1_STAGE2.0.get();
            let l2_a = &mut *L2_STAGE2_A.0.get();
            let l1_b = &mut *L1_STAGE2_B.0.get();
            let l2_b = &mut *L2_STAGE2_B.0.get();
            build_stage2_vmid(l1_a, l2_a, L2_STAGE2_A.0.get() as u64, false)
                && build_stage2_vmid(l1_b, l2_b, L2_STAGE2_B.0.get() as u64, true)
        };
        if !built {
            return (false, false);
        }

        let stack_top = (&raw const __heap_frames_end) as u64;
        K8_HVC_SEEN.store(false, Ordering::SeqCst);
        K8_ISO_FAULT_SEEN.store(false, Ordering::SeqCst);
        K8_GUEST_DONE.store(false, Ordering::SeqCst);
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));
        let guest_a = (&raw const __k8_guest_a) as u64;
        // SAFETY: Guest A stub and private IPA live in VMID 1 Stage-2 maps.
        let _ = unsafe { k7_enter_el1(guest_a, stack_top, K8_PRIVATE_IPA, SPSR_EL2_EL1H_DAIF) };
        let guest_a_ok = K8_HVC_SEEN.load(Ordering::SeqCst) && K8_GUEST_DONE.load(Ordering::SeqCst);

        K8_HVC_SEEN.store(false, Ordering::SeqCst);
        K8_GUEST_DONE.store(false, Ordering::SeqCst);
        install_vttbr(vttbr_with_vmid(L1_STAGE2_B.0.get() as u64, K8_VMID_B));
        let guest_b = (&raw const __k8_guest_b) as u64;
        // SAFETY: Guest B stub is mapped; private IPA `0x4100_0000` is hidden for VMID 2.
        let _ = unsafe { k7_enter_el1(guest_b, stack_top, K8_PRIVATE_IPA, SPSR_EL2_EL1H_DAIF) };
        let iso_fault_ok =
            K8_ISO_FAULT_SEEN.load(Ordering::SeqCst) && K8_GUEST_DONE.load(Ordering::SeqCst);
        let hvc_ok = guest_a_ok && K8_HVC_SEEN.load(Ordering::SeqCst);
        (iso_fault_ok, hvc_ok)
    }

    fn run_k10_vmmio_virq_test() -> (bool, bool, bool) {
        // SAFETY: Single-core `EL2` rebuilds `L1_STAGE2` before running the K10 guest.
        let built = unsafe { build_stage2_identity(&mut *L1_STAGE2.0.get()) };
        if !built {
            return (false, false, false);
        }
        install_vttbr(L1_STAGE2.0.get() as u64);

        K10_VDEV_REG.store(0, Ordering::SeqCst);
        K10_VMMIO_WR_SEEN.store(false, Ordering::SeqCst);
        K10_VMMIO_RD_SEEN.store(false, Ordering::SeqCst);
        K10_VIRQ_EOI_SEEN.store(false, Ordering::SeqCst);
        K7_GUEST_DONE.store(false, Ordering::SeqCst);

        // SAFETY: Setting `HCR_EL2.IMO | HCR_EL2.VI` injects a pending virtual IRQ into Guest `EL1`.
        unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr |= HCR_EL2_IMO | HCR_EL2_VI;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }

        let guest = (&raw const __k10_guest_el1) as u64;
        let stack_top = (&raw const __heap_frames_end) as u64;
        // SAFETY: Guest stub lives in identity-mapped RAM; `k7_enter_el1` returns guest `x0`.
        let guest_ret =
            unsafe { k7_enter_el1(guest, stack_top, K10_VDEV_MMIO_IPA, SPSR_EL2_EL1H_DAIF) };

        // SAFETY: Clear `HCR_EL2.IMO | HCR_EL2.VI` after completing the K10 virtual IRQ proof.
        unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !(HCR_EL2_IMO | HCR_EL2_VI);
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }

        let vmmio_wr_ok = K10_VMMIO_WR_SEEN.load(Ordering::SeqCst);
        let vmmio_rd_ok =
            K10_VMMIO_RD_SEEN.load(Ordering::SeqCst) && (guest_ret >> 32) == K10_VDEV_ACK;
        let virq_ok = K10_VIRQ_EOI_SEEN.load(Ordering::SeqCst)
            && (guest_ret & 0xFFFF_FFFF) == K10_VIRQ_ACK_MAGIC
            && K7_GUEST_DONE.load(Ordering::SeqCst);
        (vmmio_wr_ok, vmmio_rd_ok, virq_ok)
    }

    fn run_k11_el2_virt_test() -> (bool, bool, bool, bool) {
        // SAFETY: Single-core `EL2` rebuilds Stage-2 tables with `K11_S2_NX_IPA` marked `S2 XN`.
        let built = unsafe {
            build_stage2_k11(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
            )
        };
        if !built {
            return (false, false, false, false);
        }
        install_vttbr(L1_STAGE2.0.get() as u64);

        K11_S2_XN_FAULT_SEEN.store(false, Ordering::SeqCst);
        K11_WFI_TRAP_SEEN.store(false, Ordering::SeqCst);
        K11_VCNT_OK.store(false, Ordering::SeqCst);
        K11_EL2_CAP_OK.store(false, Ordering::SeqCst);
        K7_GUEST_DONE.store(false, Ordering::SeqCst);

        // SAFETY: Allow Guest `EL1` physical counter reads, apply `CNTVOFF_EL2`, and trap `WFI`.
        unsafe {
            let mut cnthctl: u64;
            core::arch::asm!(
                "mrs {c}, cnthctl_el2",
                c = out(reg) cnthctl,
                options(nomem, nostack),
            );
            cnthctl |= CNTHCTL_EL2_EL1PCTEN;
            core::arch::asm!(
                "msr cnthctl_el2, {c}",
                "msr cntvoff_el2, {off}",
                c = in(reg) cnthctl,
                off = in(reg) K11_CNTVOFF,
                options(nomem, nostack),
            );
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr |= HCR_EL2_TWI;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }

        let guest = (&raw const __k11_guest_el1) as u64;
        let stack_top = (&raw const __heap_frames_end) as u64;
        // SAFETY: Guest stub lives in executable Stage-2 RAM; `k7_enter_el1` returns guest `x0`.
        let guest_ret =
            unsafe { k7_enter_el1(guest, stack_top, K11_S2_NX_IPA, SPSR_EL2_EL1H_DAIF) };

        // SAFETY: Restore `HCR_EL2.TWI` and `CNTVOFF_EL2`, and scrub the probe word at `K11_S2_NX_IPA`.
        unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !HCR_EL2_TWI;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "msr cntvoff_el2, xzr",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
            write_volatile(K11_S2_NX_IPA as *mut u64, 0);
        }

        let done = guest_ret == K11_HVC_CAP_REPLY && K7_GUEST_DONE.load(Ordering::SeqCst);
        (
            done && K11_S2_XN_FAULT_SEEN.load(Ordering::SeqCst),
            done && K11_WFI_TRAP_SEEN.load(Ordering::SeqCst),
            done && K11_VCNT_OK.load(Ordering::SeqCst),
            done && K11_EL2_CAP_OK.load(Ordering::SeqCst),
        )
    }

    /// Handles Lower-EL (`EL1` guest) physical IRQs routed to `EL2` via `HCR_EL2.IMO`.
    ///
    /// Returns `1` when `CNTHP` PPI `26` fires so `__k12_irq_el1` preempts back to `EL2`.
    #[unsafe(no_mangle)]
    pub extern "C" fn k12_el2_irq_handler() -> u64 {
        // SAFETY: `GICC_IAR` is identity-mapped Device-nGnRnE MMIO on QEMU `virt`.
        let iar = unsafe { read_volatile((GICC_BASE + GICC_IAR) as *const u32) };
        let intid = iar & 0x03FF;
        if intid == EL2_TIMER_PPI_INTID {
            // SAFETY: Clearing `CNTHP_CTL_EL2` deasserts the `EL2` physical timer line before EOI.
            unsafe {
                core::arch::asm!("msr cnthp_ctl_el2, xzr", "isb", options(nomem, nostack),);
            }
            K12_PREEMPT_IRQ_ID.store(intid, Ordering::SeqCst);
            K12_PREEMPT_IRQ_SEEN.store(true, Ordering::SeqCst);
        } else if intid == VTIMER_PPI_INTID {
            // SAFETY: Mask `CNTV_CTL_EL0` (`IMASK | ENABLE`) to silence the physical line and
            // forward virtual PPI `27` into Guest `EL1` via `GICH_LR0`.
            unsafe {
                core::arch::asm!(
                    "msr cntv_ctl_el0, {masked}",
                    "isb",
                    masked = in(reg) 3u64,
                    options(nomem, nostack),
                );
                write_volatile(
                    (GICH_BASE + GICH_LR0) as *mut u32,
                    gich_lr_pending(VTIMER_PPI_INTID, 0x10),
                );
            }
            K20_VTIMER_FWD_SEEN.store(true, Ordering::SeqCst);
        } else if intid == K24_PCIE_INTX_SPI {
            let isr_addr = K24_ISR_MMIO_ADDR.load(Ordering::Acquire);
            // SAFETY: Reading VirtIO PCI ISR clears the level-triggered `INTx` line; masking
            // `SPI 36` prevents re-entry storms while injecting virtual `SPI 36` via `GICH_LR0`.
            unsafe {
                if isr_addr != 0 {
                    let _ = read_volatile(isr_addr as *const u8);
                }
                write_volatile((GICD_BASE + GICD_ICENABLER1) as *mut u32, K24_PCIE_INTX_BIT);
                write_volatile(
                    (GICH_BASE + GICH_LR0) as *mut u32,
                    gich_lr_pending(K24_PCIE_INTX_SPI, 0x10),
                );
            }
            K24_PCIE_IRQ_FWD_SEEN.store(true, Ordering::SeqCst);
        } else if intid == K28_MSIX_SPI {
            // SAFETY: Edge-triggered `GICv2M` `MSI-X` `SPI 80` forwards directly into `GICH_LR0`
            // without reading the legacy VirtIO ISR register.
            unsafe {
                write_volatile(
                    (GICH_BASE + GICH_LR0) as *mut u32,
                    gich_lr_pending(K28_MSIX_SPI, 0x10),
                );
            }
            K28_MSIX_FWD_SEEN.store(true, Ordering::SeqCst);
        } else if intid == K29_IPI_SGI_ID {
            // SAFETY: Forward hardware `GICv2` `SGI #2` into `pCPU 1`'s banked `GICH_LR0`.
            unsafe {
                write_volatile(
                    (GICH_BASE + GICH_LR0) as *mut u32,
                    gich_lr_pending(K29_IPI_SGI_ID, 0x10),
                );
            }
            K29_APP_IPI_FWD_SEEN.store(true, Ordering::SeqCst);
        } else if intid == K46_PHYS_SGI_0TO1 {
            let vsgi = K46_PENDING_VSGI_CPU1.load(Ordering::Acquire);
            // SAFETY: Forward relayed `vSGI` into `pCPU 1`'s banked `GICH_LR0`.
            unsafe {
                write_volatile(
                    (GICH_BASE + GICH_LR0) as *mut u32,
                    gich_lr_pending(vsgi, 0x10),
                );
            }
            K46_SGI_0TO1_FWD.store(true, Ordering::SeqCst);
        } else if intid == K46_PHYS_SGI_1TO0 {
            let vsgi = K46_PENDING_VSGI_CPU0.load(Ordering::Acquire);
            // SAFETY: Forward relayed `vSGI` into `pCPU 0`'s banked `GICH_LR0`.
            unsafe {
                write_volatile(
                    (GICH_BASE + GICH_LR0) as *mut u32,
                    gich_lr_pending(vsgi, 0x10),
                );
            }
            K46_SGI_1TO0_FWD.store(true, Ordering::SeqCst);
        } else if intid == GIC_MAINT_PPI_INTID {
            // SAFETY: `GICH_*` registers are mapped Device-nGnRnE at `0x0803_0000`.
            // Refill `LR1` once on `EOI` maintenance completion for K38, then clear `UIE`
            // so draining remaining list registers does not re-trigger `PPI 25`.
            unsafe {
                let misr = read_volatile((GICH_BASE + GICH_MISR) as *const u32);
                let eisr0 = read_volatile((GICH_BASE + GICH_EISR0) as *const u32);
                K38_MAINT_IRQ_ID.store(intid, Ordering::SeqCst);
                K38_MAINT_COUNT.fetch_add(1, Ordering::SeqCst);
                K38_MAINT_MISR.fetch_or(misr, Ordering::SeqCst);
                K38_MAINT_EISR0.fetch_or(eisr0, Ordering::SeqCst);
                if K38_REFILL_PENDING.swap(false, Ordering::SeqCst) && (eisr0 & (1u32 << 1)) != 0 {
                    write_volatile(
                        (GICH_BASE + gich_lr_offset(1)) as *mut u32,
                        gich_lr_pending(K38_VSPI_REFILL, K38_PRIO_MID),
                    );
                    write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
                    K38_REFILL_DONE.store(true, Ordering::SeqCst);
                } else {
                    write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
                    for idx in 0..4usize {
                        if (eisr0 & (1u32 << idx)) != 0 {
                            write_volatile((GICH_BASE + gich_lr_offset(idx)) as *mut u32, 0);
                        }
                    }
                }
                core::arch::asm!("dsb sy", options(nomem, nostack));
            }
        } else if intid == SMMU_EVENTQ_IRQ {
            let queues_pa = K27_QUEUES_PA.load(Ordering::Acquire) as usize;
            let target_pa = K27_TARGET_PA.load(Ordering::Acquire);
            // SAFETY: `SMMU_EVENTQ_*` and `GICD_ICENABLER3` are mapped Device-nGnRnE; `queues_pa`
            // is a live `4 KiB` frame owned by `EL2` whenever non-zero during K27.
            unsafe {
                core::arch::asm!("dsb ish", options(nomem, nostack));
                let ev_prod = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                if queues_pa != 0 && smmu_cmdq_cons_index(ev_prod, SMMU_QUEUE_LOG2SIZE) != 0 {
                    let ev0 = read_volatile((queues_pa + 0x400) as *const SmmuEvent);
                    K27_SMMU_IRQ_ID.store(intid, Ordering::SeqCst);
                    K27_SMMU_FAULT_CODE.store(u32::from(ev0.code()), Ordering::SeqCst);
                    let ok = ev0.code() == SMMU_EVT_F_TRANSLATION
                        && ev0.stream_id() == 8
                        && ev0.is_stage2()
                        && ev0.input_addr() == target_pa;
                    K27_SMMU_FAULT_OK.store(ok, Ordering::SeqCst);
                    write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, ev_prod);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                }
                write_volatile(
                    (GICD_BASE + GICD_ICENABLER3) as *mut u32,
                    SMMU_EVENTQ_IRQ_BIT,
                );
                core::arch::asm!("msr sctlr_el1, xzr", "isb", options(nomem, nostack));
            }
        }
        if intid < mn_k::GIC_SPURIOUS_MIN {
            // SAFETY: Writing `iar` completes interrupt handling on `GICv2`.
            unsafe {
                write_volatile((GICC_BASE + GICC_EOIR) as *mut u32, iar);
            }
        }
        if intid == EL2_TIMER_PPI_INTID || intid == SMMU_EVENTQ_IRQ {
            1
        } else {
            0
        }
    }

    /// Handles `EL2` self-IRQs at Current-EL-SPx (`SMMUv3` `CMD_SYNC` `SPI 108`).
    #[unsafe(no_mangle)]
    pub extern "C" fn k28_el2_self_irq_handler() {
        // SAFETY: `GICC_IAR` is identity-mapped Device-nGnRnE MMIO on QEMU `virt`.
        let iar = unsafe { read_volatile((GICC_BASE + GICC_IAR) as *const u32) };
        let intid = iar & 0x03FF;
        if intid == SMMU_CMDQ_SYNC_IRQ {
            K28_SYNC_IRQ_ID.store(intid, Ordering::SeqCst);
            K28_SYNC_IRQ_SEEN.store(true, Ordering::SeqCst);
            // SAFETY: Mask `SPI 108` after capturing the `CMD_SYNC` completion interrupt.
            unsafe {
                write_volatile(
                    (GICD_BASE + GICD_ICENABLER3) as *mut u32,
                    SMMU_CMDQ_SYNC_IRQ_BIT,
                );
            }
        } else if intid == SMMU_GERROR_IRQ {
            // SAFETY: Snapshot active `SMMU_GERROR ^ SMMU_GERRORN` bits and mask `SPI 109`.
            unsafe {
                let ge = read_volatile((SMMU_BASE + SMMU_GERROR) as *const u32);
                let gn = read_volatile((SMMU_BASE + SMMU_GERRORN) as *const u32);
                K30_GERROR_ACTIVE.store(smmu_gerror_active(ge, gn), Ordering::SeqCst);
                K30_GERROR_IRQ_ID.store(intid, Ordering::SeqCst);
                K30_GERROR_IRQ_SEEN.store(true, Ordering::SeqCst);
                write_volatile(
                    (GICD_BASE + GICD_ICENABLER3) as *mut u32,
                    SMMU_GERROR_IRQ_BIT,
                );
            }
        } else if intid == PL031_RTC_IRQ {
            // SAFETY: Read `PL031_RTCMIS`, clear the level-sensitive alarm line, and mask `SPI 34`
            // before `GICC_EOIR` to prevent an interrupt storm.
            unsafe {
                let mis = read_volatile((PL031_BASE + PL031_RTCMIS) as *const u32);
                write_volatile((PL031_BASE + PL031_RTCICR) as *mut u32, 1);
                write_volatile((PL031_BASE + PL031_RTCIMSC) as *mut u32, 0);
                core::arch::asm!("dsb sy", options(nomem, nostack));
                write_volatile((GICD_BASE + GICD_ICENABLER1) as *mut u32, PL031_RTC_IRQ_BIT);
                K33_RTC_MIS_OK.store((mis & 1) != 0, Ordering::SeqCst);
                K33_RTC_IRQ_ID.store(intid, Ordering::SeqCst);
                K33_RTC_IRQ_SEEN.store(true, Ordering::SeqCst);
            }
        }
        if intid < mn_k::GIC_SPURIOUS_MIN {
            // SAFETY: Writing `iar` completes interrupt handling on `GICv2`.
            unsafe {
                write_volatile((GICC_BASE + GICC_EOIR) as *mut u32, iar);
            }
        }
    }

    fn enable_el2_stage1_mmu() -> bool {
        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        let l1_pa = L1_TABLE.0.get() as u64;
        let l2_pa = L2_TABLE.0.get() as u64;
        let l3_pa = L3_TABLE.0.get() as u64;
        // SAFETY: Single-core `EL2` exclusively owns `L1_TABLE`/`L2_TABLE`/`L3_TABLE` before enabling MMU.
        let built = unsafe {
            build_stage1_el2_tables(
                layout,
                &mut *L1_TABLE.0.get(),
                &mut *L2_TABLE.0.get(),
                &mut *L3_TABLE.0.get(),
                l2_pa,
                l3_pa,
            )
        };
        if !built {
            return false;
        }
        let sctlr: u64;
        // SAFETY: `EL2` Stage-1 tables identity-map Device MMIO and `W^X` kernel RAM.
        unsafe {
            core::arch::asm!(
                "msr mair_el2, {mair}",
                "msr tcr_el2, {tcr}",
                "msr ttbr0_el2, {ttbr}",
                "dsb ish",
                "isb",
                "tlbi alle2",
                "dsb ish",
                "isb",
                "mrs {sctlr}, sctlr_el2",
                "orr {sctlr}, {sctlr}, {flags}",
                "msr sctlr_el2, {sctlr}",
                "isb",
                "mrs {sctlr}, sctlr_el2",
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL2_VALUE,
                ttbr = in(reg) l1_pa,
                flags = in(reg) (SCTLR_M | SCTLR_C | SCTLR_I | SCTLR_WXN),
                sctlr = out(reg) sctlr,
            );
        }
        (sctlr & (SCTLR_M | SCTLR_WXN)) == (SCTLR_M | SCTLR_WXN)
    }

    fn run_k12_el2_mmu_preempt_ipc_test() -> (bool, u32, bool, bool) {
        let el2_mmu_on = enable_el2_stage1_mmu();
        if !el2_mmu_on {
            return (false, 0, false, false);
        }

        // SAFETY: Single-core `EL2` owns VMID 1 and VMID 2 Stage-2 tables prior to switching `VTTBR_EL2`.
        let tables_ok = unsafe {
            build_stage2_vmid(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
                false,
            ) && build_stage2_vmid(
                &mut *L1_STAGE2_B.0.get(),
                &mut *L2_STAGE2_B.0.get(),
                L2_STAGE2_B.0.get() as u64,
                true,
            )
        };
        let Some(ipc_state) = K6IpcState::new() else {
            return (el2_mmu_on, 0, false, false);
        };
        if !tables_ok {
            return (el2_mmu_on, 0, false, false);
        }

        let cap_weak_id = ipc_state.cap_weak_id();
        let cap_tx_id = ipc_state.cap_tx_id();
        let cap_rx_id = ipc_state.cap_rx_id();
        // SAFETY: Single-core `EL2` initializes `K6_IPC` before entering VMID 1.
        unsafe {
            *K6_IPC.0.get() = Some(ipc_state);
        }

        // SAFETY: Enable `GICv2` `CNTHP` PPI `26` at fixed Device-nGnRnE MMIO offsets.
        unsafe {
            write_volatile((GICD_BASE + GICD_IPRIORITYR6) as *mut u32, 0x8080_8080);
            write_volatile(
                (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                1u32 << EL2_TIMER_PPI_INTID,
            );
            write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
        }

        K12_PREEMPT_IRQ_SEEN.store(false, Ordering::SeqCst);
        K12_PREEMPT_IRQ_ID.store(0, Ordering::SeqCst);
        K7_GUEST_DONE.store(false, Ordering::SeqCst);

        // SAFETY: Route physical IRQs (`CNTHP` PPI 26) to `EL2` via `HCR_EL2.IMO` with `VI` cleared.
        unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr = (hcr & !HCR_EL2_VI) | HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }

        let stack_top = (&raw const __heap_frames_end) as u64;
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));
        let guest_a = (&raw const __k12_guest_a) as u64;
        // SAFETY: VMID 1 guest runs in identity-mapped RAM; `CNTHP` PPI 26 preempts its spin loop.
        let vm_a_ret = unsafe {
            k12_enter_el1(
                guest_a,
                stack_top,
                cap_weak_id,
                cap_tx_id,
                SPSR_EL2_EL1H_DAIF,
            )
        };

        // SAFETY: Disable `HCR_EL2.IMO` and ensure `CNTHP` is stopped before entering VMID 2.
        unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !HCR_EL2_IMO;
            core::arch::asm!(
                "msr cnthp_ctl_el2, xzr",
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }

        install_vttbr(vttbr_with_vmid(L1_STAGE2_B.0.get() as u64, K8_VMID_B));
        let guest_b = (&raw const __k12_guest_b) as u64;
        // SAFETY: VMID 2 guest receives the IPC message via `HVC #0x0D` and exits via `HVC #8`.
        let vm_b_ret =
            unsafe { k12_enter_el1(guest_b, stack_top, cap_rx_id, 0, SPSR_EL2_EL1H_DAIF) };

        // SAFETY: Single-core `EL2` owns `K6_IPC` after both guests have returned.
        let revoke_ok = unsafe {
            let slot = &mut *K6_IPC.0.get();
            let ok = slot.as_mut().is_some_and(K6IpcState::revoke_and_verify);
            *slot = None;
            ok
        };

        let expected_a = (K6_IPC_ERR_DENIED << 32) | K6_IPC_OK;
        let preempt_irq = if K12_PREEMPT_IRQ_SEEN.load(Ordering::SeqCst) {
            K12_PREEMPT_IRQ_ID.load(Ordering::SeqCst)
        } else {
            0
        };
        let vm_ipc_ok = vm_a_ret == expected_a
            && vm_b_ret == K6_IPC_MSG_MAGIC
            && K12_PREEMPT_IRQ_SEEN.load(Ordering::SeqCst)
            && K7_GUEST_DONE.load(Ordering::SeqCst);
        (el2_mmu_on, preempt_irq, vm_ipc_ok, revoke_ok)
    }

    fn enable_mmu_on_secondary() -> bool {
        let l1_pa = L1_TABLE.0.get() as u64;
        let sctlr: u64;
        // SAFETY: `L1_TABLE` is immutable after CPU 0 initialization; secondary core shares
        // identity-mapped W^X tables before using Inner-Shareable atomics.
        unsafe {
            core::arch::asm!(
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "msr ttbr0_el1, {ttbr}",
                "dsb ish",
                "isb",
                "tlbi vmalle1",
                "dsb ish",
                "isb",
                "mrs {sctlr}, sctlr_el1",
                "orr {sctlr}, {sctlr}, {flags}",
                "msr sctlr_el1, {sctlr}",
                "isb",
                "mrs {sctlr}, sctlr_el1",
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL1_VALUE,
                ttbr = in(reg) l1_pa,
                flags = in(reg) (SCTLR_M | SCTLR_C | SCTLR_I | SCTLR_WXN),
                sctlr = out(reg) sctlr,
            );
        }
        (sctlr & (SCTLR_M | SCTLR_WXN)) == (SCTLR_M | SCTLR_WXN)
    }

    fn psci_cpu_on(target_cpu: u64, entry_pa: u64, context_id: u64) -> i64 {
        let ret: i64;
        // SAFETY: QEMU `virt` implements PSCI 0.2 `CPU_ON` over `hvc #0`.
        unsafe {
            core::arch::asm!(
                "hvc #0",
                in("x0") PSCI_0_2_FN64_CPU_ON,
                in("x1") target_cpu,
                in("x2") entry_pa,
                in("x3") context_id,
                lateout("x0") ret,
                options(nomem, nostack),
            );
        }
        ret
    }

    fn psci_cpu_off() -> ! {
        // SAFETY: QEMU `virt` implements PSCI 0.2 `CPU_OFF` over `hvc #0`.
        unsafe {
            core::arch::asm!(
                "hvc #0",
                in("x0") PSCI_0_2_FN_CPU_OFF,
                options(nomem, nostack),
            );
        }
        loop {
            // SAFETY: `wfe` parks the core if `CPU_OFF` unexpectedly returns.
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }

    fn psci_affinity_info(target_cpu: u64) -> i64 {
        let ret: i64;
        // SAFETY: QEMU `virt` implements PSCI 0.2 `AFFINITY_INFO` over `hvc #0`.
        unsafe {
            core::arch::asm!(
                "hvc #0",
                in("x0") PSCI_0_2_FN64_AFFINITY_INFO,
                in("x1") target_cpu,
                in("x2") 0u64,
                lateout("x0") ret,
                options(nomem, nostack),
            );
        }
        ret
    }

    fn increment_shared_counter(iters: u64) {
        for _ in 0..iters {
            K9_LOCK.lock();
            // SAFETY: `K9_LOCK` serializes all reads/writes to `K9_COUNTER` across CPUs.
            unsafe {
                let ptr = K9_COUNTER.0.get();
                let next = read_volatile(ptr).wrapping_add(1);
                write_volatile(ptr, next);
            }
            K9_LOCK.unlock();
        }
    }

    /// Rust entry for secondary core CPU 1 brought online via `PSCI CPU_ON`.
    #[unsafe(no_mangle)]
    pub extern "C" fn k9_cpu1_main() -> ! {
        let vbar_ok = install_vectors_and_verify();
        let mmu_ok = vbar_ok && enable_mmu_on_secondary();
        let mpidr: u64;
        // SAFETY: Reading `MPIDR_EL1` is non-faulting at EL1.
        unsafe {
            core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) mpidr, options(nomem, nostack));
        }
        let aff0 = u32::from(decode_mpidr_aff0(mpidr));
        // SAFETY: Banked `GICv2` CPU interface and SGI registers sit at fixed Device MMIO addresses.
        unsafe {
            write_volatile((GICD_BASE + GICD_IPRIORITYR0) as *mut u32, 0x8080_8080);
            write_volatile(
                (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                1u32 << SGI_IPI_INTID,
            );
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
        }
        CPU1_MPIDR.store(aff0, Ordering::SeqCst);
        CPU1_MMU_OK.store(mmu_ok, Ordering::SeqCst);
        CPU1_ONLINE.store(true, Ordering::SeqCst);
        // SAFETY: Publish online state and wake CPU 0 if waiting on an event.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }

        // SAFETY: Unmask IRQs on CPU 1 to receive `GICv2 SGI #1` from CPU 0.
        unsafe {
            core::arch::asm!("msr daifclr, #2", "isb", options(nomem, nostack));
        }
        for _ in 0..64 {
            if CPU1_IPI_SEEN.load(Ordering::SeqCst) {
                break;
            }
            // SAFETY: Wait for `SGI #1` from CPU 0.
            unsafe {
                core::arch::asm!("wfi", options(nomem, nostack));
            }
        }
        // SAFETY: Re-mask IRQs before completing the lock test and powering off.
        unsafe {
            core::arch::asm!("msr daifset, #2", "isb", options(nomem, nostack));
        }

        increment_shared_counter(K9_LOCK_ITERS);
        CPU1_DONE.store(true, Ordering::SeqCst);
        // SAFETY: Publish completion before powering off CPU 1 via PSCI.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }
        psci_cpu_off()
    }

    fn run_k9_smp_ipi_test() -> (usize, bool, u32, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (1, false, 0, false);
        };
        let Some(cpu1_stack_pa) = alloc.alloc_frame() else {
            return (1, false, 0, false);
        };
        zero_scrub_frame(cpu1_stack_pa);

        CPU1_ONLINE.store(false, Ordering::SeqCst);
        CPU1_MMU_OK.store(false, Ordering::SeqCst);
        CPU1_MPIDR.store(0, Ordering::SeqCst);
        K9_IPI_MAILBOX.store(0, Ordering::SeqCst);
        CPU1_IPI_SEEN.store(false, Ordering::SeqCst);
        CPU1_IPI_ID.store(0, Ordering::SeqCst);
        CPU1_DONE.store(false, Ordering::SeqCst);
        // SAFETY: CPU 1 is offline; CPU 0 exclusively initializes `K9_COUNTER`.
        unsafe {
            write_volatile(K9_COUNTER.0.get(), 0);
        }

        let entry_pa = (&raw const __k9_cpu1_entry) as u64;
        let psci_ret = psci_cpu_on(1, entry_pa, (cpu1_stack_pa + PAGE_SIZE) as u64);
        if psci_ret != 0 {
            zero_scrub_frame(cpu1_stack_pa);
            let _ = alloc.free_frame(cpu1_stack_pa);
            return (1, false, 0, false);
        }

        let mut spins = 0u32;
        while !CPU1_ONLINE.load(Ordering::SeqCst) && spins < 2_000_000 {
            core::hint::spin_loop();
            spins += 1;
        }
        let online_ok = CPU1_ONLINE.load(Ordering::SeqCst)
            && CPU1_MMU_OK.load(Ordering::SeqCst)
            && CPU1_MPIDR.load(Ordering::SeqCst) == 1;

        if online_ok {
            K9_IPI_MAILBOX.store(K9_IPI_TOKEN, Ordering::SeqCst);
            // SAFETY: Ensure mailbox token is visible before sending `GICv2 SGI #1` to CPU 1.
            unsafe {
                core::arch::asm!("dsb ish", options(nomem, nostack));
                write_volatile(
                    (GICD_BASE + GICD_SGIR) as *mut u32,
                    gicd_sgir_target_cpu(1, SGI_IPI_INTID as u8),
                );
            }
            let mut ipi_spins = 0u32;
            while !CPU1_IPI_SEEN.load(Ordering::SeqCst) && ipi_spins < 2_000_000 {
                core::hint::spin_loop();
                ipi_spins += 1;
            }
            increment_shared_counter(K9_LOCK_ITERS);
        }

        let mut done_spins = 0u32;
        while !CPU1_DONE.load(Ordering::SeqCst) && done_spins < 2_000_000 {
            core::hint::spin_loop();
            done_spins += 1;
        }
        let mut off_polls = 0u32;
        let mut cpu1_off = false;
        while off_polls < 100_000 {
            if psci_affinity_info(1) == PSCI_AFFINITY_OFF {
                cpu1_off = true;
                break;
            }
            core::hint::spin_loop();
            off_polls += 1;
        }

        let counter_val = if cpu1_off {
            // SAFETY: CPU 1 is confirmed powered off via `PSCI AFFINITY_INFO`.
            unsafe { read_volatile(K9_COUNTER.0.get()) }
        } else {
            0
        };
        let freed_ok = if cpu1_off {
            zero_scrub_frame(cpu1_stack_pa);
            alloc.free_frame(cpu1_stack_pa)
        } else {
            false
        };

        let sgi_ipi = if CPU1_IPI_SEEN.load(Ordering::SeqCst) {
            CPU1_IPI_ID.load(Ordering::SeqCst)
        } else {
            0
        };
        let lock_ok =
            cpu1_off && CPU1_DONE.load(Ordering::SeqCst) && counter_val == 2 * K9_LOCK_ITERS;
        let psci_cpu1_ok = online_ok && cpu1_off && freed_ok;
        let smp_cpus = if psci_cpu1_ok { 2 } else { 1 };
        (smp_cpus, psci_cpu1_ok, sgi_ipi, lock_ok)
    }

    fn psci_system_off() {
        // SAFETY: QEMU `virt` implements PSCI 0.2 `SYSTEM_OFF` via `hvc #0` at `EL1`.
        unsafe {
            core::arch::asm!(
                "hvc #0",
                in("x0") PSCI_0_2_FN_SYSTEM_OFF,
                options(nomem, nostack),
            );
        }
    }

    fn psci_el2_cpu_on(target_cpu: u64, entry_pa: u64, context_id: u64) -> i64 {
        let ret: i64;
        // SAFETY: QEMU `virt,virtualization=on` uses `smc #0` for PSCI 0.2 calls from `EL2`.
        unsafe {
            core::arch::asm!(
                "smc #0",
                in("x0") PSCI_0_2_FN64_CPU_ON,
                in("x1") target_cpu,
                in("x2") entry_pa,
                in("x3") context_id,
                lateout("x0") ret,
                options(nomem, nostack),
            );
        }
        ret
    }

    fn psci_el2_cpu_off() -> ! {
        // SAFETY: QEMU `virt,virtualization=on` uses `smc #0` for PSCI 0.2 `CPU_OFF` from `EL2`.
        unsafe {
            core::arch::asm!(
                "smc #0",
                in("x0") PSCI_0_2_FN_CPU_OFF,
                options(nomem, nostack),
            );
        }
        loop {
            // SAFETY: `wfe` parks the core if `CPU_OFF` unexpectedly returns.
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }

    fn psci_el2_affinity_info(target_cpu: u64) -> i64 {
        let ret: i64;
        // SAFETY: QEMU `virt,virtualization=on` uses `smc #0` for PSCI 0.2 `AFFINITY_INFO` from `EL2`.
        unsafe {
            core::arch::asm!(
                "smc #0",
                in("x0") PSCI_0_2_FN64_AFFINITY_INFO,
                in("x1") target_cpu,
                in("x2") 0u64,
                lateout("x0") ret,
                options(nomem, nostack),
            );
        }
        ret
    }

    fn psci_el2_system_off() -> ! {
        // SAFETY: QEMU `virt,virtualization=on` uses `smc #0` for PSCI 0.2 `SYSTEM_OFF` from `EL2`.
        unsafe {
            core::arch::asm!(
                "smc #0",
                in("x0") PSCI_0_2_FN_SYSTEM_OFF,
                options(nomem, nostack),
            );
        }
        loop {
            // SAFETY: Park the primary CPU if PSCI returns from SYSTEM_OFF.
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }

    fn enable_el2_stage1_mmu_on_secondary() -> bool {
        let l1_pa = L1_TABLE.0.get() as u64;
        let sctlr: u64;
        // SAFETY: `L1_TABLE` is immutable after CPU 0 initialized it in K12.
        unsafe {
            core::arch::asm!(
                "msr mair_el2, {mair}",
                "msr tcr_el2, {tcr}",
                "msr ttbr0_el2, {ttbr}",
                "dsb ish",
                "isb",
                "tlbi alle2",
                "dsb ish",
                "isb",
                "mrs {sctlr}, sctlr_el2",
                "orr {sctlr}, {sctlr}, {flags}",
                "msr sctlr_el2, {sctlr}",
                "isb",
                "mrs {sctlr}, sctlr_el2",
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL2_VALUE,
                ttbr = in(reg) l1_pa,
                flags = in(reg) (SCTLR_M | SCTLR_C | SCTLR_I | SCTLR_WXN),
                sctlr = out(reg) sctlr,
            );
        }
        (sctlr & (SCTLR_M | SCTLR_WXN)) == (SCTLR_M | SCTLR_WXN)
    }

    /// Rust entry for secondary `EL2` core CPU 1 brought online via `PSCI CPU_ON` (`smc #0`).
    #[unsafe(no_mangle)]
    pub extern "C" fn k13_el2_cpu1_main() -> ! {
        let el = u32::from(read_current_el());
        let mpidr: u64;
        let vbar = (&raw const __k7_vectors) as u64;
        let vbar_readback: u64;
        // SAFETY: Reading `MPIDR_EL1` and installing `VBAR_EL2` are valid at `EL2`.
        unsafe {
            core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) mpidr, options(nomem, nostack));
            core::arch::asm!(
                "msr vbar_el2, {base}",
                "isb",
                "mrs {out}, vbar_el2",
                base = in(reg) vbar,
                out = out(reg) vbar_readback,
                options(nomem, nostack),
            );
        }
        let aff0 = u32::from(decode_mpidr_aff0(mpidr));
        let mmu_ok = vbar_readback == vbar && enable_el2_stage1_mmu_on_secondary();
        let vttbr_b = vttbr_with_vmid(L1_STAGE2_B.0.get() as u64, K8_VMID_B);
        let hcr: u64;
        // SAFETY: CPU 0 finalized `L1_STAGE2_B` before issuing `PSCI CPU_ON`.
        unsafe {
            core::arch::asm!(
                "msr vtcr_el2, {vtcr}",
                "msr vttbr_el2, {vttbr}",
                "dsb ish",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "mrs {hcr}, hcr_el2",
                "orr {hcr}, {hcr}, {flags}",
                "msr hcr_el2, {hcr}",
                "isb",
                "mrs {hcr}, hcr_el2",
                vtcr = in(reg) VTCR_EL2_K7,
                vttbr = in(reg) vttbr_b,
                flags = in(reg) HCR_EL2_K7,
                hcr = out(reg) hcr,
            );
        }
        let s2_ok = (hcr & 1) != 0;
        K13_CPU1_EL.store(el, Ordering::SeqCst);
        K13_CPU1_MPIDR.store(aff0, Ordering::SeqCst);
        K13_CPU1_MMU_OK.store(mmu_ok && s2_ok, Ordering::SeqCst);
        K13_CPU1_ONLINE.store(true, Ordering::SeqCst);
        // SAFETY: Publish online state and wake CPU 0.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }

        let mut spins = 0u32;
        while !K13_START_PARALLEL.load(Ordering::SeqCst) && spins < 20_000_000 {
            core::hint::spin_loop();
            spins += 1;
        }
        if K13_START_PARALLEL.load(Ordering::SeqCst) {
            let guest_b = (&raw const __k13_guest_b) as u64;
            let guest_b_sp = K13_CPU1_GUEST_STACK.load(Ordering::SeqCst);
            // SAFETY: Guest B stub lives in executable RAM; `VMID 2` hides `K8_PRIVATE_IPA`.
            let vm_b_ret = unsafe {
                k12_enter_el1(
                    guest_b,
                    guest_b_sp,
                    K13_VM2_MAGIC,
                    K8_PRIVATE_IPA,
                    SPSR_EL2_EL1H_DAIF,
                )
            };
            K13_CPU1_VM_RET.store(vm_b_ret, Ordering::SeqCst);
        }
        K13_CPU1_DONE.store(true, Ordering::SeqCst);
        // SAFETY: Publish completion before powering off CPU 1 via PSCI.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }
        psci_el2_cpu_off()
    }

    fn run_k13_smp_el2_test() -> (usize, bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (1, false, false, false);
        };
        let (Some(cpu1_el2_stack_pa), Some(guest_a_stack_pa), Some(guest_b_stack_pa)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (1, false, false, false);
        };
        zero_scrub_frame(cpu1_el2_stack_pa);
        zero_scrub_frame(guest_a_stack_pa);
        zero_scrub_frame(guest_b_stack_pa);

        // SAFETY: CPU 1 is offline; CPU 0 exclusively rebuilds Stage-2 VMID 1 and VMID 2 tables.
        let tables_ok = unsafe {
            let ok = build_stage2_vmid(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
                false,
            ) && build_stage2_vmid(
                &mut *L1_STAGE2_B.0.get(),
                &mut *L2_STAGE2_B.0.get(),
                L2_STAGE2_B.0.get() as u64,
                true,
            );
            core::arch::asm!("dsb ish", options(nomem, nostack));
            ok
        };
        if !tables_ok {
            zero_scrub_frame(guest_b_stack_pa);
            zero_scrub_frame(guest_a_stack_pa);
            zero_scrub_frame(cpu1_el2_stack_pa);
            let _ = alloc.free_frame(guest_b_stack_pa);
            let _ = alloc.free_frame(guest_a_stack_pa);
            let _ = alloc.free_frame(cpu1_el2_stack_pa);
            return (1, false, false, false);
        }

        K13_CPU1_ONLINE.store(false, Ordering::SeqCst);
        K13_CPU1_MMU_OK.store(false, Ordering::SeqCst);
        K13_CPU1_EL.store(0, Ordering::SeqCst);
        K13_CPU1_MPIDR.store(0, Ordering::SeqCst);
        K13_CPU1_GUEST_STACK.store((guest_b_stack_pa + PAGE_SIZE) as u64, Ordering::SeqCst);
        K13_START_PARALLEL.store(false, Ordering::SeqCst);
        K13_RENDEZVOUS.store(0, Ordering::SeqCst);
        K13_ISO_FAULT_SEEN.store(false, Ordering::SeqCst);
        K13_CPU0_EXIT.store(false, Ordering::SeqCst);
        K13_CPU1_EXIT.store(false, Ordering::SeqCst);
        K13_CPU1_VM_RET.store(0, Ordering::SeqCst);
        K13_CPU1_DONE.store(false, Ordering::SeqCst);
        K13_ACTIVE.store(true, Ordering::SeqCst);
        // SAFETY: CPU 1 is offline; CPU 0 exclusively resets `K9_COUNTER`.
        unsafe {
            write_volatile(K9_COUNTER.0.get(), 0);
        }

        let entry_pa = (&raw const __k13_el2_cpu1_entry) as u64;
        let psci_ret = psci_el2_cpu_on(1, entry_pa, (cpu1_el2_stack_pa + PAGE_SIZE) as u64);
        if psci_ret != 0 {
            K13_ACTIVE.store(false, Ordering::SeqCst);
            zero_scrub_frame(guest_b_stack_pa);
            zero_scrub_frame(guest_a_stack_pa);
            zero_scrub_frame(cpu1_el2_stack_pa);
            let _ = alloc.free_frame(guest_b_stack_pa);
            let _ = alloc.free_frame(guest_a_stack_pa);
            let _ = alloc.free_frame(cpu1_el2_stack_pa);
            return (1, false, false, false);
        }

        let mut online_spins = 0u32;
        while !K13_CPU1_ONLINE.load(Ordering::SeqCst) && online_spins < 20_000_000 {
            core::hint::spin_loop();
            online_spins += 1;
        }
        let online_ok = K13_CPU1_ONLINE.load(Ordering::SeqCst)
            && K13_CPU1_EL.load(Ordering::SeqCst) == 2
            && K13_CPU1_MPIDR.load(Ordering::SeqCst) == 1
            && K13_CPU1_MMU_OK.load(Ordering::SeqCst);

        let vm_a_ret = if online_ok {
            install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));
            K13_START_PARALLEL.store(true, Ordering::SeqCst);
            // SAFETY: Release CPU 1 to launch `VMID 2` concurrently with `VMID 1`.
            unsafe {
                core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
            }
            let guest_a = (&raw const __k13_guest_a) as u64;
            // SAFETY: Guest A runs in `VMID 1`, where `K8_PRIVATE_IPA` is mapped read-write.
            unsafe {
                k12_enter_el1(
                    guest_a,
                    (guest_a_stack_pa + PAGE_SIZE) as u64,
                    K13_VM1_MAGIC,
                    K8_PRIVATE_IPA,
                    SPSR_EL2_EL1H_DAIF,
                )
            }
        } else {
            0
        };

        let mut done_spins = 0u32;
        while !K13_CPU1_DONE.load(Ordering::SeqCst) && done_spins < 20_000_000 {
            core::hint::spin_loop();
            done_spins += 1;
        }
        let mut off_polls = 0u32;
        let mut cpu1_off = false;
        while off_polls < 1_000_000 {
            if psci_el2_affinity_info(1) == PSCI_AFFINITY_OFF {
                cpu1_off = true;
                break;
            }
            core::hint::spin_loop();
            off_polls += 1;
        }
        K13_ACTIVE.store(false, Ordering::SeqCst);

        let counter_val = if cpu1_off {
            // SAFETY: CPU 1 is confirmed powered off via `PSCI AFFINITY_INFO`.
            unsafe { read_volatile(K9_COUNTER.0.get()) }
        } else {
            0
        };
        let freed_ok = if cpu1_off {
            zero_scrub_frame(guest_b_stack_pa);
            zero_scrub_frame(guest_a_stack_pa);
            zero_scrub_frame(cpu1_el2_stack_pa);
            alloc.free_frame(guest_b_stack_pa)
                && alloc.free_frame(guest_a_stack_pa)
                && alloc.free_frame(cpu1_el2_stack_pa)
        } else {
            false
        };

        let smp_el2 = if online_ok && cpu1_off && freed_ok {
            2
        } else {
            1
        };
        let vmid_par_ok = K13_RENDEZVOUS.load(Ordering::SeqCst) == 0b11
            && vm_a_ret == K13_VM1_MAGIC
            && K13_CPU1_VM_RET.load(Ordering::SeqCst) == K13_VM2_MAGIC
            && K13_CPU0_EXIT.load(Ordering::SeqCst)
            && K13_CPU1_EXIT.load(Ordering::SeqCst);
        let iso_par_ok = K13_ISO_FAULT_SEEN.load(Ordering::SeqCst);
        let lock_el2_ok = cpu1_off && counter_val == 2 * K9_LOCK_ITERS;
        (smp_el2, vmid_par_ok, iso_par_ok, lock_el2_ok)
    }

    fn run_k14_nested_mmu_vgic_test() -> (bool, bool, u32, bool) {
        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        let addrs = K14GuestTableAddrs {
            l2_pa: L2_DOM_A.0.get() as u64,
            l3_low_pa: L3_DOM_A.0.get() as u64,
            l3_high_pa: L3_DOM_B.0.get() as u64,
        };
        // SAFETY: Single-core `EL2` owns all unused domain/Stage-2 table buffers before launching guest.
        let tables_ok = unsafe {
            build_k14_guest_s1_tables(
                layout,
                addrs,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
                &mut *L3_DOM_B.0.get(),
            ) && build_stage2_k14(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
            )
        };
        if !tables_ok {
            return (false, false, 0, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        K14_HPFAR_FAULT_SEEN.store(false, Ordering::SeqCst);
        K7_GUEST_DONE.store(false, Ordering::SeqCst);

        // SAFETY: QEMU `virt,virtualization=on` maps `GICv2` `GICH` registers at `0x0803_0000`.
        let vtr_ok = unsafe {
            let vtr = read_volatile((GICH_BASE + GICH_VTR) as *const u32);
            if gich_vtr_list_regs(vtr) >= 1 {
                write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
                write_volatile(
                    (GICH_BASE + GICH_LR0) as *mut u32,
                    gich_lr_pending(K14_VGIC_SPI_ID, 0x10),
                );
                true
            } else {
                false
            }
        };
        if !vtr_ok {
            return (false, false, 0, false);
        }

        let guest_s1_l1 = L1_DOM_A.0.get() as u64;
        let guest_vbar = (&raw const __k14_guest_vectors) as u64;
        // SAFETY: Program Guest `EL1` Stage-1 registers, vector table, and enable `HCR_EL2.IMO`.
        unsafe {
            core::arch::asm!(
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "msr ttbr0_el1, {ttbr}",
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "isb",
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL1_VALUE,
                ttbr = in(reg) guest_s1_l1,
                vbar = in(reg) guest_vbar,
                options(nomem, nostack),
            );
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr = (hcr & !HCR_EL2_VI) | HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }

        let guest = (&raw const __k14_guest_el1) as u64;
        let stack_top = (&raw const __heap_frames_end) as u64;
        // SAFETY: Guest stub runs in identity-mapped executable RAM under nested S1+S2 translation.
        let guest_ret = unsafe {
            k12_enter_el1(
                guest,
                stack_top,
                K14_ALIAS_VA,
                K14_FAULT_VA,
                SPSR_EL2_EL1H_DAIF,
            )
        };

        // SAFETY: Disable `HCR_EL2.IMO`, sample `GICH_LR0` after guest EOI, and clear `GICH`.
        let lr0_after = unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
            let lr = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            lr
        };

        let done = K7_GUEST_DONE.load(Ordering::SeqCst);
        let s1_s2_on = done && (guest_ret >> 32) == 1;
        let hpfar_ok = done && K14_HPFAR_FAULT_SEEN.load(Ordering::SeqCst);
        let vgic_irq = (guest_ret & 0xFFFF_FFFF) as u32;
        let lr_eoi_ok =
            done && vtr_ok && vgic_irq == K14_VGIC_SPI_ID && gich_lr_state(lr0_after) == 0;
        (s1_s2_on, hpfar_ok, vgic_irq, lr_eoi_ok)
    }

    fn run_k15_el0_in_vm_virtio_test() -> (bool, bool, u32) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, false, 0);
        };
        let (Some(el0_code_pa), Some(el0_stack_pa)) = (alloc.alloc_frame(), alloc.alloc_frame())
        else {
            return (false, false, 0);
        };
        if !copy_el0_payload(
            el0_code_pa,
            (&raw const __k15_el0_payload_start) as usize,
            (&raw const __k15_el0_payload_end) as usize,
        ) {
            let _ = alloc.free_frame(el0_stack_pa);
            let _ = alloc.free_frame(el0_code_pa);
            return (false, false, 0);
        }
        zero_scrub_frame(el0_stack_pa);

        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        let spec = K15GuestMapSpec {
            layout,
            el0_code_pa,
            el0_stack_pa,
            l2_pa: L2_DOM_A.0.get() as u64,
            l3_pa: L3_DOM_A.0.get() as u64,
        };
        // SAFETY: Single-core `EL2` owns Guest Stage-1 and Stage-2 tables before launching K15 guest.
        let tables_ok = unsafe {
            build_k15_guest_s1_tables(
                spec,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
            ) && build_stage2_identity(&mut *L1_STAGE2.0.get())
        };
        if !tables_ok {
            zero_scrub_frame(el0_stack_pa);
            zero_scrub_frame(el0_code_pa);
            let _ = alloc.free_frame(el0_stack_pa);
            let _ = alloc.free_frame(el0_code_pa);
            return (false, false, 0);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Reset `K15_VIRTIO` and enable `GICH` with empty `LR0` (injected on `QueueNotify`).
        unsafe {
            *K15_VIRTIO.0.get() = K15VirtioMmioDev::new();
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
        }
        K7_GUEST_DONE.store(false, Ordering::SeqCst);

        let guest_s1_l1 = L1_DOM_A.0.get() as u64;
        let guest_vbar = (&raw const __k15_guest_vectors) as u64;
        // SAFETY: Program Guest `EL1` Stage-1 registers, vectors, and enable `HCR_EL2.IMO`.
        unsafe {
            core::arch::asm!(
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "msr ttbr0_el1, {ttbr}",
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "isb",
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL1_VALUE,
                ttbr = in(reg) guest_s1_l1,
                vbar = in(reg) guest_vbar,
                options(nomem, nostack),
            );
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr = (hcr & !HCR_EL2_VI) | HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }

        let guest = (&raw const __k15_guest_el1) as u64;
        let stack_top = (&raw const __heap_frames_end) as u64;
        // SAFETY: Guest `EL1` drops into `EL0`, runs `SVC #0x15`, then probes trapped `VirtIO-MMIO v2`.
        let guest_ret = unsafe {
            k12_enter_el1(
                guest,
                stack_top,
                el0_code_pa as u64,
                (el0_stack_pa + PAGE_SIZE) as u64,
                SPSR_EL2_EL1H_DAIF,
            )
        };

        // SAFETY: Disable `HCR_EL2.IMO`, sample `GICH_LR0`, clear `GICH`, and inspect `K15_VIRTIO`.
        let (lr0_after, handshake_ok) = unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
            let lr = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            let ok = (*K15_VIRTIO.0.get()).handshake_complete();
            (lr, ok)
        };

        zero_scrub_frame(el0_stack_pa);
        zero_scrub_frame(el0_code_pa);
        let freed_ok = alloc.free_frame(el0_stack_pa) && alloc.free_frame(el0_code_pa);

        let done = freed_ok && K7_GUEST_DONE.load(Ordering::SeqCst);
        let el0_in_vm_ok = done && ((guest_ret >> 48) & 0xFFFF) == 1;
        let virtio_irq = (guest_ret & 0xFFFF_FFFF) as u32;
        let virtio_mmio_ok = done
            && ((guest_ret >> 32) & 0xFFFF) == 1
            && handshake_ok
            && gich_lr_state(lr0_after) == 0;
        (el0_in_vm_ok, virtio_mmio_ok, virtio_irq)
    }

    fn process_k16_virtqueue(dev: &mut K16VirtioRngDev) -> bool {
        // SAFETY: `dev.is_queue_configured()` verified `avail_ipa` lies inside `ring_base..ring_base + ring_size`.
        let avail_idx = unsafe { read_volatile((dev.avail_ipa() + 2) as *const u16) };
        let mut steps = 0u32;
        while dev.last_avail_idx() != avail_idx && steps < K16_VIRTQ_SIZE {
            let slot = (dev.last_avail_idx() as usize) % (K16_VIRTQ_SIZE as usize);
            // SAFETY: `slot < K16_VIRTQ_SIZE`, and `avail_ipa`/`desc_ipa` are bounds-checked by `is_queue_configured`.
            let head =
                unsafe { read_volatile((dev.avail_ipa() + 4 + (slot as u64) * 2) as *const u16) };
            let written = if u32::from(head) < K16_VIRTQ_SIZE {
                // SAFETY: `head < K16_VIRTQ_SIZE` fits inside the 256-byte descriptor table window.
                let desc = unsafe {
                    read_volatile((dev.desc_ipa() + u64::from(head) * 16) as *const VirtqDesc)
                };
                if (desc.flags & VIRTQ_DESC_F_WRITE) != 0
                    && desc.len == K16_RNG_REQ_LEN
                    && k16_dma_range_allowed(desc.addr, desc.len, dev.dma_base(), dev.dma_size())
                {
                    let entropy = k16_rng_entropy_block(K16_RNG_SEED);
                    for (idx, &byte) in entropy.iter().enumerate() {
                        // SAFETY: `k16_dma_range_allowed` confirmed `[desc.addr .. +32)` lies inside `buf_pa`.
                        unsafe {
                            write_volatile((desc.addr + idx as u64) as *mut u8, byte);
                        }
                    }
                    dev.record_dma_write(K16_RNG_REQ_LEN);
                    K16_RNG_REQ_LEN
                } else {
                    dev.record_guard_reject();
                    0
                }
            } else {
                dev.record_guard_reject();
                0
            };
            // SAFETY: `used_ipa` is bounds-checked inside `ring_base..ring_base + ring_size`.
            unsafe {
                let used_idx = read_volatile((dev.used_ipa() + 2) as *const u16);
                let used_slot = (used_idx as usize) % (K16_VIRTQ_SIZE as usize);
                write_volatile(
                    (dev.used_ipa() + 4 + (used_slot as u64) * 8) as *mut VirtqUsedElem,
                    VirtqUsedElem {
                        id: u32::from(head),
                        len: written,
                    },
                );
                core::arch::asm!("dsb ish", options(nomem, nostack));
                write_volatile((dev.used_ipa() + 2) as *mut u16, used_idx.wrapping_add(1));
            }
            dev.advance_avail_idx();
            steps += 1;
        }
        // SAFETY: Publish updated used ring and DMA bytes before injecting virtual interrupt.
        unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
        }
        dev.raise_interrupt();
        true
    }

    fn run_k16_virtq_dma_test() -> (bool, u32, bool, u32) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, 0, false, 0);
        };
        let (Some(ring_pa), Some(buf_pa)) = (alloc.alloc_frame(), alloc.alloc_frame()) else {
            return (false, 0, false, 0);
        };
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(buf_pa);

        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        // SAFETY: Single-core `EL2` owns Guest Stage-1 and Stage-2 tables prior to entering guest.
        let tables_ok = unsafe {
            let ok = build_stage1_tables(
                layout,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
                L2_DOM_A.0.get() as u64,
                L3_DOM_A.0.get() as u64,
            ) && build_stage2_identity(&mut *L1_STAGE2.0.get());
            if ok {
                (*L1_DOM_A.0.get()).0[2] = device_l1_block(0x8000_0000);
            }
            ok
        };
        if !tables_ok {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            return (false, 0, false, 0);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Reset `K16_VIRTIO` and enable `GICH` with empty `LR0`.
        unsafe {
            *K16_VIRTIO.0.get() = K16VirtioRngDev::new(
                ring_pa as u64,
                PAGE_SIZE as u64,
                buf_pa as u64,
                PAGE_SIZE as u64,
            );
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
        }
        K7_GUEST_DONE.store(false, Ordering::SeqCst);

        let guest_s1_l1 = L1_DOM_A.0.get() as u64;
        let guest_vbar = (&raw const __k16_guest_vectors) as u64;
        // SAFETY: Program Guest `EL1` Stage-1 registers, vectors, and enable `HCR_EL2.IMO`.
        unsafe {
            core::arch::asm!(
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "msr ttbr0_el1, {ttbr}",
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "isb",
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL1_VALUE,
                ttbr = in(reg) guest_s1_l1,
                vbar = in(reg) guest_vbar,
                options(nomem, nostack),
            );
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr = (hcr & !HCR_EL2_VI) | HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }

        let guest = (&raw const __k16_guest_el1) as u64;
        let stack_top = (&raw const __heap_frames_end) as u64;
        // SAFETY: Guest `EL1` programs split-virtqueue rings in `ring_pa` and notifies `EL2`.
        let guest_ret = unsafe {
            k12_enter_el1(
                guest,
                stack_top,
                ring_pa as u64,
                buf_pa as u64,
                SPSR_EL2_EL1H_DAIF,
            )
        };

        // SAFETY: Disable `HCR_EL2.IMO`, sample `GICH_LR0`, clear `GICH`, and inspect `K16_VIRTIO`.
        let (lr0_after, guard_ok, dma_bytes, irq_acked) = unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
            let lr = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            let dev = &*K16_VIRTIO.0.get();
            (
                lr,
                dev.dma_guard_rejected(),
                dev.dma_bytes_written(),
                dev.irq_acked(),
            )
        };

        let expected = k16_rng_entropy_block(K16_RNG_SEED);
        let mut entropy_ok = true;
        for (idx, &want) in expected.iter().enumerate() {
            // SAFETY: `buf_pa` is a valid allocated `4 KiB` guest DMA frame.
            let got = unsafe { read_volatile((buf_pa + idx) as *const u8) };
            if got != want {
                entropy_ok = false;
            }
        }

        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ring_pa);
        let freed_ok = alloc.free_frame(buf_pa) && alloc.free_frame(ring_pa);

        let done = freed_ok && K7_GUEST_DONE.load(Ordering::SeqCst);
        let rng_irq = (guest_ret & 0xFFFF_FFFF) as u32;
        let virtq_ok = done
            && ((guest_ret >> 32) & 0xFFFF) == 1
            && entropy_ok
            && irq_acked
            && gich_lr_state(lr0_after) == 0;
        let dma_guard_ok = done && guard_ok;
        (virtq_ok, dma_bytes, dma_guard_ok, rng_irq)
    }

    fn process_k17_virtqueue(dev: &mut K17VirtioBlkDev) -> bool {
        // SAFETY: `dev.is_queue_configured()` verified `avail_ipa` lies inside `ring_base..ring_base + ring_size`.
        let avail_idx = unsafe { read_volatile((dev.avail_ipa() + 2) as *const u16) };
        let mut steps = 0u32;
        while dev.last_avail_idx() != avail_idx && steps < K16_VIRTQ_SIZE {
            let slot = (dev.last_avail_idx() as usize) % (K16_VIRTQ_SIZE as usize);
            // SAFETY: `slot < K16_VIRTQ_SIZE`, and `avail_ipa`/`desc_ipa` are bounds-checked by `is_queue_configured`.
            let head =
                unsafe { read_volatile((dev.avail_ipa() + 4 + (slot as u64) * 2) as *const u16) };
            let mut used_len = 0u32;
            if u32::from(head) < K16_VIRTQ_SIZE {
                // SAFETY: `head < K16_VIRTQ_SIZE` fits inside the 256-byte descriptor table window.
                let hdr_desc = unsafe {
                    read_volatile((dev.desc_ipa() + u64::from(head) * 16) as *const VirtqDesc)
                };
                let d1 = hdr_desc.next;
                if u32::from(d1) < K16_VIRTQ_SIZE && d1 != head {
                    // SAFETY: `d1 < K16_VIRTQ_SIZE` fits inside the 256-byte descriptor table window.
                    let data_desc = unsafe {
                        read_volatile((dev.desc_ipa() + u64::from(d1) * 16) as *const VirtqDesc)
                    };
                    let d2 = data_desc.next;
                    if u32::from(d2) < K16_VIRTQ_SIZE && d2 != head && d2 != d1 {
                        // SAFETY: `d2 < K16_VIRTQ_SIZE` fits inside the 256-byte descriptor table window.
                        let status_desc = unsafe {
                            read_volatile((dev.desc_ipa() + u64::from(d2) * 16) as *const VirtqDesc)
                        };
                        if k16_dma_range_allowed(hdr_desc.addr, 16, dev.dma_base(), dev.dma_size())
                        {
                            // SAFETY: `k16_dma_range_allowed` confirmed `[hdr_desc.addr .. +16)` lies inside `buf_pa`.
                            let hdr = unsafe {
                                read_volatile(hdr_desc.addr as *const VirtioBlkReqHeader)
                            };
                            if validate_k17_blk_chain(
                                hdr_desc,
                                data_desc,
                                status_desc,
                                hdr.req_type,
                                dev.dma_base(),
                                dev.dma_size(),
                            ) {
                                let mut sector_buf = [0u8; K17_BLK_SECTOR_SIZE];
                                if hdr.req_type == VIRTIO_BLK_T_OUT {
                                    for (idx, byte) in sector_buf.iter_mut().enumerate() {
                                        // SAFETY: `validate_k17_blk_chain` verified `[data_desc.addr .. +512)` is in `buf_pa`.
                                        *byte = unsafe {
                                            read_volatile(
                                                (data_desc.addr + idx as u64) as *const u8,
                                            )
                                        };
                                    }
                                }
                                let st =
                                    dev.execute_blk_op(hdr.req_type, hdr.sector, &mut sector_buf);
                                if hdr.req_type == VIRTIO_BLK_T_IN && st == VIRTIO_BLK_S_OK {
                                    for (idx, &byte) in sector_buf.iter().enumerate() {
                                        // SAFETY: `validate_k17_blk_chain` verified `[data_desc.addr .. +512)` is in `buf_pa`.
                                        unsafe {
                                            write_volatile(
                                                (data_desc.addr + idx as u64) as *mut u8,
                                                byte,
                                            );
                                        }
                                    }
                                    used_len = (K17_BLK_SECTOR_SIZE + 1) as u32;
                                } else {
                                    used_len = 1;
                                }
                                // SAFETY: `validate_k17_blk_chain` verified `status_desc.addr` is writable in `buf_pa`.
                                unsafe {
                                    write_volatile(status_desc.addr as *mut u8, st);
                                }
                            }
                        }
                    }
                }
            }
            // SAFETY: `used_ipa` is bounds-checked inside `ring_base..ring_base + ring_size`.
            unsafe {
                let used_idx = read_volatile((dev.used_ipa() + 2) as *const u16);
                let used_slot = (used_idx as usize) % (K16_VIRTQ_SIZE as usize);
                write_volatile(
                    (dev.used_ipa() + 4 + (used_slot as u64) * 8) as *mut VirtqUsedElem,
                    VirtqUsedElem {
                        id: u32::from(head),
                        len: used_len,
                    },
                );
                core::arch::asm!("dsb ish", options(nomem, nostack));
                write_volatile((dev.used_ipa() + 2) as *mut u16, used_idx.wrapping_add(1));
            }
            dev.advance_avail_idx();
            steps += 1;
        }
        // SAFETY: Publish updated used ring and DMA bytes before injecting virtual interrupt.
        unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
        }
        dev.raise_interrupt();
        true
    }

    fn run_k17_virtio_blk_test() -> (bool, bool, bool, u32) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, false, false, 0);
        };
        let (Some(ring_pa), Some(buf_pa)) = (alloc.alloc_frame(), alloc.alloc_frame()) else {
            return (false, false, false, 0);
        };
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(buf_pa);

        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        // SAFETY: Single-core `EL2` owns Guest Stage-1 and Stage-2 tables prior to entering guest.
        let tables_ok = unsafe {
            let ok = build_stage1_tables(
                layout,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
                L2_DOM_A.0.get() as u64,
                L3_DOM_A.0.get() as u64,
            ) && build_stage2_identity(&mut *L1_STAGE2.0.get());
            if ok {
                (*L1_DOM_A.0.get()).0[2] = device_l1_block(0x8000_0000);
            }
            ok
        };
        if !tables_ok {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            return (false, false, false, 0);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Reset `K17_VIRTIO` and enable `GICH` with empty `LR0`.
        unsafe {
            *K17_VIRTIO.0.get() = K17VirtioBlkDev::new(
                ring_pa as u64,
                PAGE_SIZE as u64,
                buf_pa as u64,
                PAGE_SIZE as u64,
            );
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
        }
        K7_GUEST_DONE.store(false, Ordering::SeqCst);

        let guest_s1_l1 = L1_DOM_A.0.get() as u64;
        let guest_vbar = (&raw const __k16_guest_vectors) as u64;
        // SAFETY: Program Guest `EL1` Stage-1 registers, vectors, and enable `HCR_EL2.IMO`.
        unsafe {
            core::arch::asm!(
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "msr ttbr0_el1, {ttbr}",
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "isb",
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL1_VALUE,
                ttbr = in(reg) guest_s1_l1,
                vbar = in(reg) guest_vbar,
                options(nomem, nostack),
            );
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr = (hcr & !HCR_EL2_VI) | HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }

        let guest = (&raw const __k17_guest_el1) as u64;
        let stack_top = (&raw const __heap_frames_end) as u64;
        // SAFETY: Guest `EL1` submits chained `virtio-blk` descriptors in `ring_pa` and notifies `EL2`.
        let guest_ret = unsafe {
            k12_enter_el1(
                guest,
                stack_top,
                ring_pa as u64,
                buf_pa as u64,
                SPSR_EL2_EL1H_DAIF,
            )
        };

        // SAFETY: Disable `HCR_EL2.IMO`, sample `GICH_LR0`, clear `GICH`, and inspect `K17_VIRTIO`.
        let (lr0_after, writes, reads, oob_errs, irq_acked) = unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
            let lr = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            let dev = &*K17_VIRTIO.0.get();
            (
                lr,
                dev.writes_completed(),
                dev.reads_completed(),
                dev.oob_errors(),
                dev.irq_acked(),
            )
        };

        let mut roundtrip_ok = true;
        let mut oob_zero_ok = true;
        for idx in 0..K17_BLK_SECTOR_SIZE {
            // SAFETY: `buf_pa` is a valid allocated `4 KiB` guest DMA frame; offsets `0x200..0x800` are in bounds.
            let (wr_b, rd_b, oob_b) = unsafe {
                (
                    read_volatile((buf_pa + 0x200 + idx) as *const u8),
                    read_volatile((buf_pa + 0x400 + idx) as *const u8),
                    read_volatile((buf_pa + 0x600 + idx) as *const u8),
                )
            };
            if rd_b != wr_b {
                roundtrip_ok = false;
            }
            if oob_b != 0 {
                oob_zero_ok = false;
            }
        }

        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ring_pa);
        let freed_ok = alloc.free_frame(buf_pa) && alloc.free_frame(ring_pa);

        let done = freed_ok && K7_GUEST_DONE.load(Ordering::SeqCst);
        let guest_ok = ((guest_ret >> 32) & 0xFFFF) == 1;
        let blk_irq = (guest_ret & 0xFFFF_FFFF) as u32;
        let blk_wr_ok = done && guest_ok && writes == 1;
        let blk_rd_ok = done
            && guest_ok
            && reads == 1
            && roundtrip_ok
            && irq_acked
            && gich_lr_state(lr0_after) == 0;
        let oob_err_ok = done && guest_ok && oob_errs == 1 && oob_zero_ok;
        (blk_wr_ok, blk_rd_ok, oob_err_ok, blk_irq)
    }

    fn run_k18_fdt_psci_vuart_test() -> (bool, bool, bool, u32) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, false, false, 0);
        };
        let Some(dtb_pa) = alloc.alloc_frame() else {
            return (false, false, false, 0);
        };
        zero_scrub_frame(dtb_pa);

        let mut dtb_buf = [0u8; 512];
        let Some(dtb_len) = build_k18_guest_dtb(
            &mut dtb_buf,
            RAM_L2_BASE as u64,
            RAM_L2_SIZE as u64,
            K18_VUART_IPA,
        ) else {
            zero_scrub_frame(dtb_pa);
            let _ = alloc.free_frame(dtb_pa);
            return (false, false, false, 0);
        };
        let fdt_valid = parse_k18_fdt_summary(&dtb_buf[..dtb_len])
            .is_some_and(|s| s.node_count == 4 && s.prop_count == 9 && s.has_psci && s.has_pl011);
        if !fdt_valid {
            zero_scrub_frame(dtb_pa);
            let _ = alloc.free_frame(dtb_pa);
            return (false, false, false, 0);
        }
        for (idx, &byte) in dtb_buf[..dtb_len].iter().enumerate() {
            // SAFETY: `dtb_pa` is a valid allocated `4 KiB` frame and `dtb_len <= 512`.
            unsafe {
                write_volatile((dtb_pa + idx) as *mut u8, byte);
            }
        }
        // SAFETY: Ensure DTB bytes are visible before Guest `EL1` enables its Stage-1 MMU.
        unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
        }

        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        // SAFETY: Single-core `EL2` owns Guest Stage-1 and Stage-2 tables prior to entering guest.
        let tables_ok = unsafe {
            let ok = build_stage1_tables(
                layout,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
                L2_DOM_A.0.get() as u64,
                L3_DOM_A.0.get() as u64,
            ) && build_stage2_identity(&mut *L1_STAGE2.0.get());
            if ok {
                (*L1_DOM_A.0.get()).0[2] = device_l1_block(0x8000_0000);
            }
            ok
        };
        if !tables_ok {
            zero_scrub_frame(dtb_pa);
            let _ = alloc.free_frame(dtb_pa);
            return (false, false, false, 0);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Single-core `EL2` resets `K18_VUART` before launching `__k18_guest_el1`.
        unsafe {
            *K18_VUART.0.get() = K18VirtualUart::new();
        }
        K18_PSCI_VER_SEEN.store(false, Ordering::SeqCst);
        K18_PSCI_FEAT_CALLS.store(0, Ordering::SeqCst);
        K18_PSCI_OFF_SEEN.store(false, Ordering::SeqCst);

        let guest_s1_l1 = L1_DOM_A.0.get() as u64;
        // SAFETY: Program Guest `EL1` Stage-1 registers prior to entering `__k18_guest_el1`.
        unsafe {
            core::arch::asm!(
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "msr ttbr0_el1, {ttbr}",
                "msr sctlr_el1, xzr",
                "isb",
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL1_VALUE,
                ttbr = in(reg) guest_s1_l1,
                options(nomem, nostack),
            );
        }

        let guest = (&raw const __k18_guest_el1) as u64;
        let stack_top = (&raw const __heap_frames_end) as u64;
        // SAFETY: Guest `EL1` receives `dtb_pa` in `x0` and `K18_VUART_IPA` in `x1`.
        let guest_ok = unsafe {
            k12_enter_el1(
                guest,
                stack_top,
                dtb_pa as u64,
                K18_VUART_IPA,
                SPSR_EL2_EL1H_DAIF,
            ) == 1
        };

        // SAFETY: Single-core `EL2` owns `K18_VUART` after Guest `EL1` exits via `PSCI_SYSTEM_OFF`.
        let (tx_ok, ansi_drop, fr_reads, id_reads) = unsafe {
            let vuart = &*K18_VUART.0.get();
            (
                vuart.tx_bytes() == K18_VUART_EXPECTED_TX,
                vuart.sanitized_drops(),
                vuart.fr_reads(),
                vuart.id_reads(),
            )
        };

        zero_scrub_frame(dtb_pa);
        let freed_ok = alloc.free_frame(dtb_pa);

        let fdt_ok = freed_ok && fdt_valid && guest_ok;
        let psci_ok = freed_ok
            && guest_ok
            && K18_PSCI_VER_SEEN.load(Ordering::SeqCst)
            && K18_PSCI_FEAT_CALLS.load(Ordering::SeqCst) == 2
            && K18_PSCI_OFF_SEEN.load(Ordering::SeqCst);
        let vuart_ok = freed_ok && guest_ok && tx_ok && fr_reads == 1 && id_reads == 1;
        (fdt_ok, psci_ok, vuart_ok, ansi_drop)
    }

    fn run_k19_vcpu_tid3_vgicd_test() -> (bool, bool, bool, u32) {
        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        // SAFETY: Single-core `EL2` owns Guest Stage-1 and Stage-2 tables prior to entering guest.
        let tables_ok = unsafe {
            let ok = build_stage1_tables(
                layout,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
                L2_DOM_A.0.get() as u64,
                L3_DOM_A.0.get() as u64,
            ) && build_stage2_identity(&mut *L1_STAGE2.0.get());
            if ok {
                (*L1_DOM_A.0.get()).0[2] = device_l1_block(0x8000_0000);
            }
            ok
        };
        if !tables_ok {
            return (false, false, false, 0);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Single-core `EL2` resets `K19_VGICD` and enables `GICH` with empty `LR0`.
        unsafe {
            *K19_VGICD.0.get() = K19VirtualGicd::new();
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
        }
        K19_TID3_TRAP_SEEN.store(false, Ordering::SeqCst);
        K18_PSCI_OFF_SEEN.store(false, Ordering::SeqCst);

        let saved_vpidr: u64;
        let saved_vmpidr: u64;
        let guest_s1_l1 = L1_DOM_A.0.get() as u64;
        let guest_vbar = (&raw const __k14_guest_vectors) as u64;
        // SAFETY: Save/override `VPIDR_EL2`/`VMPIDR_EL2`, program Guest `EL1` regs, and enable `IMO | TID3`.
        unsafe {
            core::arch::asm!(
                "mrs {vp}, vpidr_el2",
                "mrs {vm}, vmpidr_el2",
                "msr vpidr_el2, {nvp}",
                "msr vmpidr_el2, {nvm}",
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "msr ttbr0_el1, {ttbr}",
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "isb",
                vp = out(reg) saved_vpidr,
                vm = out(reg) saved_vmpidr,
                nvp = in(reg) K19_VPIDR_VALUE,
                nvm = in(reg) K19_VMPIDR_VALUE,
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL1_VALUE,
                ttbr = in(reg) guest_s1_l1,
                vbar = in(reg) guest_vbar,
                options(nomem, nostack),
            );
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr = (hcr & !HCR_EL2_VI) | HCR_EL2_IMO | HCR_EL2_TID3;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }

        let guest = (&raw const __k19_guest_el1) as u64;
        let stack_top = (&raw const __heap_frames_end) as u64;
        // SAFETY: Guest `EL1` verifies virtual IDs, triggers `TID3`, and sends `vGICD_SGIR` `SGI #5`.
        let guest_ret =
            unsafe { k12_enter_el1(guest, stack_top, K19_VGICD_IPA, 0, SPSR_EL2_EL1H_DAIF) };

        // SAFETY: Restore `HCR_EL2`, `VPIDR_EL2`, `VMPIDR_EL2`, sample `GICH_LR0`, and clear `GICH`.
        let (lr0_after, typer_reads, iidr_reads, sgi_count, last_sgi) = unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !(HCR_EL2_IMO | HCR_EL2_TID3);
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "msr vpidr_el2, {vp}",
                "msr vmpidr_el2, {vm}",
                "isb",
                h = in(reg) hcr,
                vp = in(reg) saved_vpidr,
                vm = in(reg) saved_vmpidr,
                options(nomem, nostack),
            );
            let lr = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            let gicd = &*K19_VGICD.0.get();
            (
                lr,
                gicd.typer_reads(),
                gicd.iidr_reads(),
                gicd.sgi_count(),
                gicd.last_sgi(),
            )
        };

        let guest_ok =
            ((guest_ret >> 32) & 0xFFFF) == 1 && K18_PSCI_OFF_SEEN.load(Ordering::SeqCst);
        let vsgi = (guest_ret & 0xFFFF_FFFF) as u32;
        let vpidr_ok = guest_ok;
        let tid3_el2_zero = guest_ok && K19_TID3_TRAP_SEEN.load(Ordering::SeqCst);
        let vgicd_ok = guest_ok
            && typer_reads == 1
            && iidr_reads == 1
            && sgi_count == 1
            && last_sgi == Some(K19_VSGI_ID)
            && gich_lr_state(lr0_after) == 0;
        (vpidr_ok, tid3_el2_zero, vgicd_ok, vsgi)
    }

    fn run_k20_vtimer_s2ro_reset_test() -> (u32, bool, bool) {
        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        let addrs = K14GuestTableAddrs {
            l2_pa: L2_DOM_A.0.get() as u64,
            l3_low_pa: L3_DOM_A.0.get() as u64,
            l3_high_pa: L3_DOM_B.0.get() as u64,
        };
        // SAFETY: Single-core `EL2` owns Guest Stage-1 and Stage-2 tables prior to entering guest.
        let tables_ok = unsafe {
            build_k14_guest_s1_tables(
                layout,
                addrs,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
                &mut *L3_DOM_B.0.get(),
            ) && build_stage2_k20_ro(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
            )
        };
        if !tables_ok {
            return (0, false, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        K20_VTIMER_FWD_SEEN.store(false, Ordering::SeqCst);
        K20_S2_RO_FAULT_SEEN.store(false, Ordering::SeqCst);
        K20_PSCI_RESET_SEEN.store(false, Ordering::SeqCst);

        // SAFETY: Enable `GICv2` `PPI 27` (`CNTV`) and `GICH` with empty `LR0`.
        unsafe {
            write_volatile((GICD_BASE + GICD_IPRIORITYR6) as *mut u32, 0x8080_8080);
            write_volatile(
                (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                1u32 << VTIMER_PPI_INTID,
            );
            write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
        }

        let freq: u64;
        let guest_s1_l1 = L1_DOM_A.0.get() as u64;
        let guest_vbar = (&raw const __k14_guest_vectors) as u64;
        // SAFETY: Sample `CNTFRQ_EL0`, clear `CNTV_CTL_EL0`, program Guest `EL1` regs, and set `IMO`.
        unsafe {
            core::arch::asm!(
                "mrs {f}, cntfrq_el0",
                "msr cntv_ctl_el0, xzr",
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "msr ttbr0_el1, {ttbr}",
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "isb",
                f = out(reg) freq,
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL1_VALUE,
                ttbr = in(reg) guest_s1_l1,
                vbar = in(reg) guest_vbar,
                options(nomem, nostack),
            );
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr = (hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }
        let ticks = u64::from(timer_countdown_ticks(freq));
        let guest = (&raw const __k20_guest_el1) as u64;
        let stack_top = (&raw const __heap_frames_end) as u64;
        // SAFETY: Guest `EL1` probes Stage-2 RO write fault, waits for `CNTV`, and calls `PSCI_SYSTEM_RESET`.
        let guest_ret =
            unsafe { k12_enter_el1(guest, stack_top, K14_ALIAS_VA, ticks, SPSR_EL2_EL1H_DAIF) };

        // SAFETY: Stop `CNTV`, disable `PPI 27`, clear `HCR_EL2.IMO`, sample `GICH_LR0`, and clear `GICH`.
        let lr0_after = unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !HCR_EL2_IMO;
            core::arch::asm!(
                "msr cntv_ctl_el0, xzr",
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );
            write_volatile(
                (GICD_BASE + GICD_ICENABLER0) as *mut u32,
                1u32 << VTIMER_PPI_INTID,
            );
            let lr = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            lr
        };

        let guest_ok = ((guest_ret >> 32) & 0xFFFF) == 1;
        let got_irq = (guest_ret & 0xFFFF_FFFF) as u32;
        let vtimer_irq = if guest_ok
            && K20_VTIMER_FWD_SEEN.load(Ordering::SeqCst)
            && gich_lr_state(lr0_after) == 0
        {
            got_irq
        } else {
            0
        };
        let s2_ro_ok = guest_ok && K20_S2_RO_FAULT_SEEN.load(Ordering::SeqCst);
        let psci_reset_ok = guest_ok && K20_PSCI_RESET_SEEN.load(Ordering::SeqCst);
        (vtimer_irq, s2_ro_ok, psci_reset_ok)
    }

    fn run_k21_smmuv3_iommu_test() -> (bool, bool, usize, u32) {
        // SAFETY: `SMMU_BASE` (`0x0905_0000`) is mapped Device-nGnRnE in `EL2` Stage-1 `L1[0]`
        // on QEMU `virt,virtualization=on,iommu=smmuv3`.
        let (idr0, idr5, iidr) = unsafe {
            (
                read_volatile((SMMU_BASE + SMMU_IDR0) as *const u32),
                read_volatile((SMMU_BASE + SMMU_IDR5) as *const u32),
                read_volatile((SMMU_BASE + SMMU_IIDR) as *const u32),
            )
        };
        if !smmu_caps_valid(idr0, idr5) || (iidr != 0 && !smmu_iidr_is_arm(iidr)) {
            return (false, false, 0, 0);
        }

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, false, 0, 0);
        };
        let (Some(strtab_pa), Some(queues_pa)) = (alloc.alloc_frame(), alloc.alloc_frame()) else {
            return (false, false, 0, 0);
        };
        zero_scrub_frame(strtab_pa);
        zero_scrub_frame(queues_pa);

        let (Some(strtab_base), Some(cmdq_base), Some(eventq_base)) = (
            smmu_strtab_base(strtab_pa as u64),
            smmu_queue_base(queues_pa as u64, SMMU_QUEUE_LOG2SIZE),
            smmu_queue_base((queues_pa + 0x400) as u64, SMMU_QUEUE_LOG2SIZE),
        ) else {
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (false, false, 0, 0);
        };

        for idx in 0..SMMU_STE_COUNT {
            // SAFETY: `strtab_pa` is a `4 KiB` frame holding `64` `64`-byte STEs.
            unsafe {
                write_volatile((strtab_pa + idx * 64) as *mut u64, SMMU_STE_ABORT_W0);
            }
        }
        let cmds = [
            SmmuCmd::cfgi_all(),
            SmmuCmd::tlbi_nsnh_all(),
            SmmuCmd::sync_none(),
        ];
        for (idx, cmd) in cmds.iter().enumerate() {
            // SAFETY: `queues_pa` is a `4 KiB` frame; `CMDQ` starts at offset `0` (`3 * 16 = 48 B`).
            unsafe {
                write_volatile((queues_pa + idx * 16) as *mut SmmuCmd, *cmd);
            }
        }
        // SAFETY: Publish STE and CMDQ writes before programming `SMMUv3` registers.
        unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
        }

        // SAFETY: Program ARM `SMMUv3` registers at `0x0905_0000` with fail-closed `GBPA.ABORT`.
        let (cr0_en_ok, gbpa_abort_ok, cons, cr0_dis_ok) = unsafe {
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }

            write_volatile(
                (SMMU_BASE + SMMU_GBPA) as *mut u32,
                SMMU_GBPA_UPDATE | SMMU_GBPA_ABORT,
            );
            spins = 0;
            let mut gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
            while (gbpa & SMMU_GBPA_UPDATE) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
                spins += 1;
            }
            let gbpa_ok = (gbpa & SMMU_GBPA_UPDATE) == 0 && (gbpa & SMMU_GBPA_ABORT) != 0;

            write_volatile((SMMU_BASE + SMMU_CR1) as *mut u32, SMMU_CR1_ISH_WB);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE) as *mut u64, strtab_base);
            write_volatile(
                (SMMU_BASE + SMMU_STRTAB_BASE_CFG) as *mut u32,
                SMMU_STRTAB_LOG2SIZE,
            );
            write_volatile((SMMU_BASE + SMMU_CMDQ_BASE) as *mut u64, cmdq_base);
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_BASE) as *mut u64, eventq_base);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, SMMU_CR0_ENABLE_MASK);
            spins = 0;
            let mut ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (ack & SMMU_CR0_ENABLE_MASK) != SMMU_CR0_ENABLE_MASK && spins < 1_000_000 {
                core::hint::spin_loop();
                ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            let en_ok = (ack & SMMU_CR0_ENABLE_MASK) == SMMU_CR0_ENABLE_MASK;

            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 3);
            spins = 0;
            let mut cons_val = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
            while smmu_cmdq_cons_index(cons_val, SMMU_QUEUE_LOG2SIZE) != 3
                && smmu_cmdq_cerror(cons_val) == 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                cons_val = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
                spins += 1;
            }

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            spins = 0;
            let mut dack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (dack & SMMU_CR0_ENABLE_MASK) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                dack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            let dis_ok = (dack & SMMU_CR0_ENABLE_MASK) == 0;
            (en_ok, gbpa_ok, cons_val, dis_ok)
        };

        zero_scrub_frame(queues_pa);
        zero_scrub_frame(strtab_pa);
        let freed_ok = alloc.free_frame(queues_pa) && alloc.free_frame(strtab_pa);
        let cerror = smmu_cmdq_cerror(cons);
        let consumed = smmu_cmdq_cons_index(cons, SMMU_QUEUE_LOG2SIZE);
        let smmu_v3_ok = freed_ok && cr0_en_ok && cr0_dis_ok && cerror == 0;
        let ste_count = if smmu_v3_ok { SMMU_STE_COUNT } else { 0 };
        let cmdq_cmds = if cerror == 0 { consumed } else { 0 };
        (smmu_v3_ok, gbpa_abort_ok, ste_count, cmdq_cmds)
    }

    fn run_k22_pcie_smmu_s2_bind_test() -> (usize, u32, bool, bool, u32) {
        let mut pcie_devs = 0usize;
        let mut host_bridge_ok = false;
        let mut rng_sid: Option<u32> = None;
        let mut bme_off = false;

        for dev in 0u8..32u8 {
            let Some(cfg_addr) = pcie_ecam_addr(0, dev, 0, 0) else {
                continue;
            };
            // SAFETY: `PCIE_ECAM_L1_BASE` (`0x40_0000_0000`) is mapped Device-nGnRnE in `EL2` `L1[256]`.
            let vd = unsafe { read_volatile(cfg_addr as *const u32) };
            let vendor = (vd & 0xFFFF) as u16;
            let device = (vd >> 16) as u16;
            if vendor == 0xFFFF {
                continue;
            }
            pcie_devs += 1;
            if dev == 0 && vendor == PCI_VENDOR_REDHAT && device == PCI_DEV_GPEX_HOST {
                host_bridge_ok = true;
            }
            if is_virtio_rng_pci(vendor, device) {
                rng_sid = Some(pcie_requester_id(0, dev, 0));
                if let Some(cmd_addr) = pcie_ecam_addr(0, dev, 0, PCI_CMD_OFFSET) {
                    // SAFETY: Valid PCIe ECAM header offset `0x04` for enumerated `virtio-rng-pci`.
                    let cmd_sts = unsafe { read_volatile(cmd_addr as *const u32) };
                    bme_off = ((cmd_sts as u16) & PCI_CMD_BME_BIT) == 0;
                }
            }
        }

        let Some(sid) = rng_sid else {
            return (pcie_devs, 0, bme_off, false, 0);
        };
        if !host_bridge_ok || (sid as usize) >= SMMU_STE_COUNT {
            return (pcie_devs, sid, bme_off, false, 0);
        }

        // SAFETY: Single-core `EL2` owns `L1_STAGE2` before binding it to `SMMUv3` `S2TTB`.
        let s2_ok = unsafe { build_stage2_identity(&mut *L1_STAGE2.0.get()) };
        let Some(s2_ste) = SmmuSte::stage2(K8_VMID_A as u16, L1_STAGE2.0.get() as u64) else {
            return (pcie_devs, sid, bme_off, false, 0);
        };
        if !s2_ok {
            return (pcie_devs, sid, bme_off, false, 0);
        }

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (pcie_devs, sid, bme_off, false, 0);
        };
        let (Some(strtab_pa), Some(queues_pa)) = (alloc.alloc_frame(), alloc.alloc_frame()) else {
            return (pcie_devs, sid, bme_off, false, 0);
        };
        zero_scrub_frame(strtab_pa);
        zero_scrub_frame(queues_pa);

        let (Some(strtab_base), Some(cmdq_base), Some(eventq_base)) = (
            smmu_strtab_base(strtab_pa as u64),
            smmu_queue_base(queues_pa as u64, SMMU_QUEUE_LOG2SIZE),
            smmu_queue_base((queues_pa + 0x400) as u64, SMMU_QUEUE_LOG2SIZE),
        ) else {
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (pcie_devs, sid, bme_off, false, 0);
        };

        for idx in 0..SMMU_STE_COUNT {
            let entry = if idx == sid as usize {
                s2_ste
            } else {
                SmmuSte::abort()
            };
            // SAFETY: `strtab_pa` is a `4 KiB` frame holding `64` `64`-byte `SmmuSte` entries.
            unsafe {
                write_volatile((strtab_pa + idx * 64) as *mut SmmuSte, entry);
            }
        }
        let cmds = [
            SmmuCmd::cfgi_ste(sid),
            SmmuCmd::tlbi_s12_vmall(K8_VMID_A as u16),
            SmmuCmd::prefetch_config(sid),
            SmmuCmd::sync_none(),
        ];
        for (idx, cmd) in cmds.iter().enumerate() {
            // SAFETY: `queues_pa` is a `4 KiB` frame; `CMDQ` starts at offset `0` (`4 * 16 = 64 B`).
            unsafe {
                write_volatile((queues_pa + idx * 16) as *mut SmmuCmd, *cmd);
            }
        }
        // SAFETY: Publish STE and CMDQ writes before programming `SMMUv3` registers.
        unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
        }

        // SAFETY: Bind `StreamID` `sid` to `VMID 1` Stage-2 and verify 4-command `CMDQ` completion.
        let (cr0_en_ok, gbpa_ok, cons, eventq_prod, cr0_dis_ok) = unsafe {
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }

            write_volatile(
                (SMMU_BASE + SMMU_GBPA) as *mut u32,
                SMMU_GBPA_UPDATE | SMMU_GBPA_ABORT,
            );
            spins = 0;
            let mut gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
            while (gbpa & SMMU_GBPA_UPDATE) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
                spins += 1;
            }
            let gbpa_ok = (gbpa & SMMU_GBPA_UPDATE) == 0 && (gbpa & SMMU_GBPA_ABORT) != 0;

            write_volatile((SMMU_BASE + SMMU_CR1) as *mut u32, SMMU_CR1_ISH_WB);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE) as *mut u64, strtab_base);
            write_volatile(
                (SMMU_BASE + SMMU_STRTAB_BASE_CFG) as *mut u32,
                SMMU_STRTAB_LOG2SIZE,
            );
            write_volatile((SMMU_BASE + SMMU_CMDQ_BASE) as *mut u64, cmdq_base);
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_BASE) as *mut u64, eventq_base);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, SMMU_CR0_ENABLE_MASK);
            spins = 0;
            let mut ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (ack & SMMU_CR0_ENABLE_MASK) != SMMU_CR0_ENABLE_MASK && spins < 1_000_000 {
                core::hint::spin_loop();
                ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            let en_ok = (ack & SMMU_CR0_ENABLE_MASK) == SMMU_CR0_ENABLE_MASK;

            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 4);
            spins = 0;
            let mut cons_val = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
            while smmu_cmdq_cons_index(cons_val, SMMU_QUEUE_LOG2SIZE) != 4
                && smmu_cmdq_cerror(cons_val) == 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                cons_val = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
                spins += 1;
            }
            let ev_prod = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            spins = 0;
            let mut dack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (dack & SMMU_CR0_ENABLE_MASK) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                dack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            let dis_ok = (dack & SMMU_CR0_ENABLE_MASK) == 0;
            (en_ok, gbpa_ok, cons_val, ev_prod, dis_ok)
        };

        zero_scrub_frame(queues_pa);
        zero_scrub_frame(strtab_pa);
        let freed_ok = alloc.free_frame(queues_pa) && alloc.free_frame(strtab_pa);
        let cerror = smmu_cmdq_cerror(cons);
        let consumed = smmu_cmdq_cons_index(cons, SMMU_QUEUE_LOG2SIZE);
        let s2_ste_ok = freed_ok
            && host_bridge_ok
            && cr0_en_ok
            && cr0_dis_ok
            && gbpa_ok
            && cerror == 0
            && eventq_prod == 0;
        let cmdq_cmds = if cerror == 0 { consumed } else { 0 };
        (pcie_devs, sid, bme_off, s2_ste_ok, cmdq_cmds)
    }

    fn pcie_read32(bus: u8, dev: u8, func: u8, offset: usize) -> Option<u32> {
        let addr = pcie_ecam_addr(bus, dev, func, offset)?;
        // SAFETY: `PCIE_ECAM_L1_BASE` (`0x40_0000_0000`) is mapped Device-nGnRnE in `EL2` `L1[256]`.
        Some(unsafe { read_volatile(addr as *const u32) })
    }

    fn pcie_write32(bus: u8, dev: u8, func: u8, offset: usize, val: u32) -> bool {
        let Some(addr) = pcie_ecam_addr(bus, dev, func, offset) else {
            return false;
        };
        // SAFETY: `PCIE_ECAM_L1_BASE` (`0x40_0000_0000`) is mapped Device-nGnRnE in `EL2` `L1[256]`.
        unsafe {
            write_volatile(addr as *mut u32, val);
        }
        true
    }

    fn discover_virtio_pci_caps(dev: u8) -> Option<VirtioPciCaps> {
        let cmd_sts = pcie_read32(0, dev, 0, PCI_CMD_OFFSET)?;
        if ((cmd_sts >> 16) as u16 & PCI_STATUS_CAP_LIST_BIT) == 0 {
            return None;
        }
        let mut ptr = (pcie_read32(0, dev, 0, PCI_CAP_PTR_OFFSET)? & 0xFC) as usize;
        let mut caps = VirtioPciCaps::new();
        for _ in 0..32 {
            if !(0x40..=0xFC).contains(&ptr) || !ptr.is_multiple_of(4) {
                break;
            }
            let w0 = pcie_read32(0, dev, 0, ptr)?;
            let cap_id = (w0 & 0xFF) as u8;
            let next = ((w0 >> 8) & 0xFC) as usize;
            let cfg_type = ((w0 >> 24) & 0xFF) as u8;
            if cap_id == PCI_CAP_ID_VNDR {
                let w1 = pcie_read32(0, dev, 0, ptr + 4)?;
                let bar = (w1 & 0xFF) as u8;
                let offset = pcie_read32(0, dev, 0, ptr + 8)?;
                let length = pcie_read32(0, dev, 0, ptr + 12)?;
                let notify_mult = if cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG {
                    pcie_read32(0, dev, 0, ptr + 16).unwrap_or(0)
                } else {
                    0
                };
                let _ = caps.record_cap(cfg_type, bar, offset, length, notify_mult);
            }
            if next == 0 || next == ptr {
                break;
            }
            ptr = next;
        }
        caps.is_complete().then_some(caps)
    }

    /// # Safety
    /// The caller owns an initialized, mapped split ring with one outstanding RNG request.
    unsafe fn rng_dma_used(ring_pa: usize) -> bool {
        // SAFETY: EL2 can read the physical counter. The used index is 16-bit aligned.
        // Order the notification before polling, and all device writes before reading the data.
        unsafe {
            let hz: u64;
            core::arch::asm!("dsb sy", "mrs {hz}, cntfrq_el0", hz = out(reg) hz, options(nostack));
            let ready = mn_k::wait_rng_used(
                hz,
                || {
                    let now: u64;
                    core::arch::asm!("isb", "mrs {now}, cntpct_el0", now = out(reg) now, options(nostack));
                    now
                },
                || read_volatile((ring_pa + 0x202) as *const u16),
            );
            core::arch::asm!("dmb oshld", options(nostack));
            ready
        }
    }

    fn run_k23_pcie_smmu_dma_test() -> (u32, u8, u32, bool) {
        let mut rng_dev: Option<(u8, u32)> = None;
        for dev in 0u8..32u8 {
            let Some(vd) = pcie_read32(0, dev, 0, 0) else {
                continue;
            };
            let vendor = (vd & 0xFFFF) as u16;
            let device = (vd >> 16) as u16;
            if vendor == 0xFFFF {
                continue;
            }
            if is_virtio_rng_pci(vendor, device) {
                rng_dev = Some((dev, pcie_requester_id(0, dev, 0)));
                break;
            }
        }
        let Some((dev, sid)) = rng_dev else {
            return (0, 0, 0, false);
        };
        if (sid as usize) >= SMMU_STE_COUNT {
            return (0, 0, sid, false);
        }
        let Some(caps) = discover_virtio_pci_caps(dev) else {
            return (0, 0, sid, false);
        };
        let (Some(common_loc), Some(_notify_loc)) = (caps.common, caps.notify) else {
            return (0, 0, sid, false);
        };
        let Some(bar_off) = pci_bar_offset(common_loc.bar) else {
            return (0, 0, sid, false);
        };
        let Some(orig_bar) = pcie_read32(0, dev, 0, bar_off) else {
            return (0, 0, sid, false);
        };
        if (orig_bar & 0x01) != 0 {
            return (0, 0, sid, false);
        }
        let is_64bit = (orig_bar & 0b110) == 0b100;
        if !pcie_write32(0, dev, 0, bar_off, PCIE_MMIO_BAR_BASE) {
            return (0, 0, sid, false);
        }
        if is_64bit && !pcie_write32(0, dev, 0, bar_off + 4, 0) {
            return (0, 0, sid, false);
        }
        let bar_rb = pcie_read32(0, dev, 0, bar_off).unwrap_or(0);
        if (bar_rb & !0x0F) != PCIE_MMIO_BAR_BASE {
            return (0, 0, sid, false);
        }

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, 0, sid, false);
        };
        let (Some(strtab_pa), Some(queues_pa), Some(ring_pa), Some(buf_pa)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (0, 0, sid, false);
        };
        zero_scrub_frame(strtab_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(buf_pa);

        // Map 0x4000_0000..0x40FF_FFFF (including `ring_pa`/`buf_pa`) and hide `K8_PRIVATE_IPA` (`0x4100_0000`).
        // SAFETY: Single-core `EL2` owns `L1_STAGE2` and `L2_STAGE2_A` before binding to `SMMUv3`.
        let s2_ok = unsafe {
            build_stage2_vmid(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
                true,
            )
        };
        let Some(s2_ste) = SmmuSte::stage2(K8_VMID_A as u16, L1_STAGE2.0.get() as u64) else {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (0, 0, sid, false);
        };
        let (Some(strtab_base), Some(cmdq_base), Some(eventq_base)) = (
            smmu_strtab_base(strtab_pa as u64),
            smmu_queue_base(queues_pa as u64, SMMU_QUEUE_LOG2SIZE),
            smmu_queue_base((queues_pa + 0x400) as u64, SMMU_QUEUE_LOG2SIZE),
        ) else {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (0, 0, sid, false);
        };
        if !s2_ok {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (0, 0, sid, false);
        }

        for idx in 0..SMMU_STE_COUNT {
            let entry = if idx == sid as usize {
                s2_ste
            } else {
                SmmuSte::abort()
            };
            // SAFETY: `strtab_pa` is a `4 KiB` frame holding `64` `64`-byte `SmmuSte` entries.
            unsafe {
                write_volatile((strtab_pa + idx * 64) as *mut SmmuSte, entry);
            }
        }
        let cmds = [
            SmmuCmd::cfgi_ste(sid),
            SmmuCmd::tlbi_s12_vmall(K8_VMID_A as u16),
            SmmuCmd::sync_none(),
        ];
        for (idx, cmd) in cmds.iter().enumerate() {
            // SAFETY: `queues_pa` is a `4 KiB` frame; `CMDQ` starts at offset `0` (`3 * 16 = 48 B`).
            unsafe {
                write_volatile((queues_pa + idx * 16) as *mut SmmuCmd, *cmd);
            }
        }
        // SAFETY: Publish STE and CMDQ writes before enabling `SMMUv3`.
        unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
        }

        // SAFETY: Arm `SMMUv3` fail-closed with Stage-2 `STE` for `sid` BEFORE enabling `PCI_CMD.BME`.
        let smmu_armed = unsafe {
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile(
                (SMMU_BASE + SMMU_GBPA) as *mut u32,
                SMMU_GBPA_UPDATE | SMMU_GBPA_ABORT,
            );
            spins = 0;
            let mut gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
            while (gbpa & SMMU_GBPA_UPDATE) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
                spins += 1;
            }
            let gbpa_ok = (gbpa & SMMU_GBPA_UPDATE) == 0 && (gbpa & SMMU_GBPA_ABORT) != 0;

            write_volatile((SMMU_BASE + SMMU_CR1) as *mut u32, SMMU_CR1_ISH_WB);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE) as *mut u64, strtab_base);
            write_volatile(
                (SMMU_BASE + SMMU_STRTAB_BASE_CFG) as *mut u32,
                SMMU_STRTAB_LOG2SIZE,
            );
            write_volatile((SMMU_BASE + SMMU_CMDQ_BASE) as *mut u64, cmdq_base);
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_BASE) as *mut u64, eventq_base);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, SMMU_CR0_ENABLE_MASK);
            spins = 0;
            let mut ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (ack & SMMU_CR0_ENABLE_MASK) != SMMU_CR0_ENABLE_MASK && spins < 1_000_000 {
                core::hint::spin_loop();
                ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            let en_ok = (ack & SMMU_CR0_ENABLE_MASK) == SMMU_CR0_ENABLE_MASK;

            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 3);
            spins = 0;
            let mut cons_val = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
            while smmu_cmdq_cons_index(cons_val, SMMU_QUEUE_LOG2SIZE) != 3
                && smmu_cmdq_cerror(cons_val) == 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                cons_val = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
                spins += 1;
            }
            gbpa_ok
                && en_ok
                && smmu_cmdq_cerror(cons_val) == 0
                && smmu_cmdq_cons_index(cons_val, SMMU_QUEUE_LOG2SIZE) == 3
        };

        let mut pci_dma = 0u32;
        let mut smmu_fault = 0u8;
        let mut smmu_sid = 0u32;
        let mut evq_ok = false;

        if smmu_armed {
            let cmd_val = (PCI_CMD_MEM_BIT | PCI_CMD_BME_BIT) as u32;
            if pcie_write32(0, dev, 0, PCI_CMD_OFFSET, cmd_val) {
                // SAFETY: Ensure `PCI_CMD.MEM | BME` is visible before BAR MMIO accesses.
                unsafe {
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                }
                let common_base = (PCIE_MMIO_BAR_BASE as usize) + (common_loc.offset as usize);
                // SAFETY: `BAR` is programmed at `PCIE_MMIO_BAR_BASE` (`0x1000_0000`), mapped
                // Device-nGnRnE in `EL2` `L1[0]`, and `common_loc.length >= 0x38`.
                let init_notify_off: Option<u16> = unsafe {
                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                    let st0 = read_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *const u8);
                    let st_ack = VIRTIO_STATUS_ACKNOWLEDGE;
                    let st_drv = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER;
                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, st_ack);
                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, st_drv);
                    write_volatile((common_base + VIRTIO_PCI_COMMON_DFSELECT) as *mut u32, 1);
                    let df1 = read_volatile((common_base + VIRTIO_PCI_COMMON_DF) as *const u32);
                    write_volatile((common_base + VIRTIO_PCI_COMMON_GFSELECT) as *mut u32, 0);
                    write_volatile((common_base + VIRTIO_PCI_COMMON_GF) as *mut u32, 0);
                    write_volatile((common_base + VIRTIO_PCI_COMMON_GFSELECT) as *mut u32, 1);
                    let req_f1 = VIRTIO_F_VERSION_1_WORD1_BIT | VIRTIO_F_ACCESS_PLATFORM_WORD1_BIT;
                    write_volatile((common_base + VIRTIO_PCI_COMMON_GF) as *mut u32, req_f1);
                    let st_feat = st_drv | VIRTIO_STATUS_FEATURES_OK;
                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, st_feat);
                    let feat_rb =
                        read_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *const u8);
                    write_volatile((common_base + VIRTIO_PCI_COMMON_Q_SELECT) as *mut u16, 0);
                    let max_q =
                        read_volatile((common_base + VIRTIO_PCI_COMMON_Q_SIZE) as *const u16);
                    if st0 == 0
                        && (df1 & req_f1) == req_f1
                        && (feat_rb & VIRTIO_STATUS_FEATURES_OK) != 0
                        && max_q >= K23_VIRTQ_SIZE
                    {
                        write_volatile(
                            (common_base + VIRTIO_PCI_COMMON_Q_SIZE) as *mut u16,
                            K23_VIRTQ_SIZE,
                        );
                        let q_notify_off = read_volatile(
                            (common_base + VIRTIO_PCI_COMMON_Q_NOTIFY_OFF) as *const u16,
                        );
                        let desc_pa = ring_pa as u64;
                        let avail_pa = (ring_pa + 0x100) as u64;
                        let used_pa = (ring_pa + 0x200) as u64;
                        write_volatile(
                            (common_base + VIRTIO_PCI_COMMON_Q_DESCLO) as *mut u32,
                            desc_pa as u32,
                        );
                        write_volatile(
                            (common_base + VIRTIO_PCI_COMMON_Q_DESCHI) as *mut u32,
                            (desc_pa >> 32) as u32,
                        );
                        write_volatile(
                            (common_base + VIRTIO_PCI_COMMON_Q_AVAILLO) as *mut u32,
                            avail_pa as u32,
                        );
                        write_volatile(
                            (common_base + VIRTIO_PCI_COMMON_Q_AVAILHI) as *mut u32,
                            (avail_pa >> 32) as u32,
                        );
                        write_volatile(
                            (common_base + VIRTIO_PCI_COMMON_Q_USEDLO) as *mut u32,
                            used_pa as u32,
                        );
                        write_volatile(
                            (common_base + VIRTIO_PCI_COMMON_Q_USEDHI) as *mut u32,
                            (used_pa >> 32) as u32,
                        );
                        write_volatile((common_base + VIRTIO_PCI_COMMON_Q_ENABLE) as *mut u16, 1);
                        write_volatile(
                            (common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8,
                            st_feat | VIRTIO_STATUS_DRIVER_OK,
                        );
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        Some(q_notify_off)
                    } else {
                        None
                    }
                };

                if let Some(q_notify_off) = init_notify_off
                    && let Some(notify_off) = caps.notify_offset(q_notify_off)
                {
                    let notify_addr = (PCIE_MMIO_BAR_BASE as usize) + (notify_off as usize);
                    // Phase 1: Authorized DMA through live `SMMUv3` Stage-2 into `buf_pa`.
                    // SAFETY: `ring_pa` and `buf_pa` are valid `4 KiB` frames mapped in `L1_STAGE2`.
                    let phase1_ok = unsafe {
                        write_volatile(
                            ring_pa as *mut VirtqDesc,
                            VirtqDesc {
                                addr: buf_pa as u64,
                                len: K23_RNG_DMA_LEN,
                                flags: VIRTQ_DESC_F_WRITE,
                                next: 0,
                            },
                        );
                        write_volatile((ring_pa + 0x104) as *mut u16, 0);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        write_volatile((ring_pa + 0x102) as *mut u16, 1);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        write_volatile(notify_addr as *mut u16, 0);

                        let ready = rng_dma_used(ring_pa);
                        let used = read_volatile((ring_pa + 0x204) as *const VirtqUsedElem);
                        let mut nonzero = false;
                        for idx in 0..(K23_RNG_DMA_LEN as usize) {
                            if read_volatile((buf_pa + idx) as *const u8) != 0 {
                                nonzero = true;
                            }
                        }
                        let ev_before = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        ready
                            && used.id == 0
                            && used.len == K23_RNG_DMA_LEN
                            && nonzero
                            && ev_before == 0
                    };
                    if phase1_ok {
                        pci_dma = K23_RNG_DMA_LEN;
                    }

                    // Phase 2: Rogue DMA targeting unmapped `K8_PRIVATE_IPA` (`0x4100_0000`).
                    // SAFETY: `K8_PRIVATE_IPA` is unmapped in `L2_STAGE2_A`, so `SMMUv3` must abort
                    // and record `F_TRANSLATION` in `EVENTQ` at `queues_pa + 0x400`.
                    let (ev_cnt, ev0) = unsafe {
                        write_volatile(
                            (ring_pa + 16) as *mut VirtqDesc,
                            VirtqDesc {
                                addr: K8_PRIVATE_IPA,
                                len: K23_RNG_DMA_LEN,
                                flags: VIRTQ_DESC_F_WRITE,
                                next: 0,
                            },
                        );
                        write_volatile((ring_pa + 0x106) as *mut u16, 1);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        write_volatile((ring_pa + 0x102) as *mut u16, 2);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        write_volatile(notify_addr as *mut u16, 0);

                        let mut spins = 0u32;
                        let mut ev_prod =
                            read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        while smmu_cmdq_cons_index(ev_prod, SMMU_QUEUE_LOG2SIZE) < 1
                            && spins < 2_000_000
                        {
                            core::arch::asm!("dsb ish", options(nomem, nostack));
                            core::hint::spin_loop();
                            ev_prod = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                            spins += 1;
                        }
                        core::arch::asm!("dsb ish", options(nomem, nostack));
                        let ev = read_volatile((queues_pa + 0x400) as *const SmmuEvent);
                        (smmu_cmdq_cons_index(ev_prod, SMMU_QUEUE_LOG2SIZE), ev)
                    };
                    if ev_cnt >= 1
                        && ev0.code() == SMMU_EVT_F_TRANSLATION
                        && ev0.stream_id() == sid
                        && ev0.is_stage2()
                        && ev0.input_addr() == K8_PRIVATE_IPA
                    {
                        evq_ok = true;
                        smmu_fault = ev0.code();
                        smmu_sid = ev0.stream_id();
                    }
                }

                // SAFETY: Reset `virtio-rng-pci` before disabling `PCI_CMD` and `SMMUv3`.
                unsafe {
                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                }
                let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
            }
        }

        // SAFETY: Disable `SMMUv3` and wait for `CR0ACK` before freeing queue and table frames.
        unsafe {
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
        }

        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(strtab_pa);
        let freed_ok = alloc.free_frame(buf_pa)
            && alloc.free_frame(ring_pa)
            && alloc.free_frame(queues_pa)
            && alloc.free_frame(strtab_pa);
        if !freed_ok {
            return (0, 0, 0, false);
        }
        (pci_dma, smmu_fault, smmu_sid, evq_ok)
    }

    fn run_k24_driver_vm_vfio_test() -> (bool, u32, u32, bool) {
        let mut rng_dev: Option<(u8, u32)> = None;
        for dev in 0u8..32u8 {
            let Some(vd) = pcie_read32(0, dev, 0, 0) else {
                continue;
            };
            let vendor = (vd & 0xFFFF) as u16;
            let device = (vd >> 16) as u16;
            if vendor == 0xFFFF {
                continue;
            }
            if is_virtio_rng_pci(vendor, device) {
                rng_dev = Some((dev, pcie_requester_id(0, dev, 0)));
                break;
            }
        }
        let Some((dev, sid)) = rng_dev else {
            return (false, 0, 0, false);
        };
        let Some(expected_irq) = pcie_intx_gic_irq(dev, 0) else {
            return (false, 0, 0, false);
        };
        if (sid as usize) >= SMMU_STE_COUNT {
            return (false, 0, 0, false);
        }
        let Some(caps) = discover_virtio_pci_caps(dev) else {
            return (false, 0, 0, false);
        };
        let (Some(common_loc), Some(isr_loc), Some(_notify_loc)) =
            (caps.common, caps.isr, caps.notify)
        else {
            return (false, 0, 0, false);
        };
        let Some(bar_off) = pci_bar_offset(common_loc.bar) else {
            return (false, 0, 0, false);
        };
        let Some(orig_bar) = pcie_read32(0, dev, 0, bar_off) else {
            return (false, 0, 0, false);
        };
        if (orig_bar & 0x01) != 0 {
            return (false, 0, 0, false);
        }
        let is_64bit = (orig_bar & 0b110) == 0b100;
        if !pcie_write32(0, dev, 0, bar_off, PCIE_MMIO_BAR_BASE) {
            return (false, 0, 0, false);
        }
        if is_64bit && !pcie_write32(0, dev, 0, bar_off + 4, 0) {
            return (false, 0, 0, false);
        }
        let bar_rb = pcie_read32(0, dev, 0, bar_off).unwrap_or(0);
        if (bar_rb & !0x0F) != PCIE_MMIO_BAR_BASE {
            return (false, 0, 0, false);
        }

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, 0, 0, false);
        };
        let (Some(strtab_pa), Some(queues_pa), Some(ring_pa), Some(buf_pa)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (false, 0, 0, false);
        };
        zero_scrub_frame(strtab_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(buf_pa);

        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        // SAFETY: Single-core `EL2` owns Guest Stage-1 and shared Stage-2 tables prior to launch.
        let tables_ok = unsafe {
            build_stage1_tables(
                layout,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
                L2_DOM_A.0.get() as u64,
                L3_DOM_A.0.get() as u64,
            ) && build_stage2_vmid(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
                true,
            )
        };
        let s2_ste = SmmuSte::stage2(K8_VMID_A as u16, L1_STAGE2.0.get() as u64);
        let strtab_base = smmu_strtab_base(strtab_pa as u64);
        let cmdq_base = smmu_queue_base(queues_pa as u64, SMMU_QUEUE_LOG2SIZE);
        let eventq_base = smmu_queue_base((queues_pa + 0x400) as u64, SMMU_QUEUE_LOG2SIZE);
        let (Some(s2_ste), Some(strtab_base), Some(cmdq_base), Some(eventq_base)) =
            (s2_ste, strtab_base, cmdq_base, eventq_base)
        else {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (false, 0, 0, false);
        };
        if !tables_ok {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (false, 0, 0, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        for idx in 0..SMMU_STE_COUNT {
            let entry = if idx == sid as usize {
                s2_ste
            } else {
                SmmuSte::abort()
            };
            // SAFETY: `strtab_pa` is a `4 KiB` frame holding `64` `64`-byte `SmmuSte` entries.
            unsafe {
                write_volatile((strtab_pa + idx * 64) as *mut SmmuSte, entry);
            }
        }
        let cmds = [
            SmmuCmd::cfgi_ste(sid),
            SmmuCmd::tlbi_s12_vmall(K8_VMID_A as u16),
            SmmuCmd::sync_none(),
        ];
        for (idx, cmd) in cmds.iter().enumerate() {
            // SAFETY: `queues_pa` is a `4 KiB` frame; `CMDQ` starts at offset `0`.
            unsafe {
                write_volatile((queues_pa + idx * 16) as *mut SmmuCmd, *cmd);
            }
        }
        // SAFETY: Publish STE and CMDQ writes before enabling `SMMUv3`.
        unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
        }

        // SAFETY: Arm `SMMUv3` fail-closed with Stage-2 `STE` for `sid` BEFORE enabling `PCI_CMD.BME`.
        let smmu_armed = unsafe {
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile(
                (SMMU_BASE + SMMU_GBPA) as *mut u32,
                SMMU_GBPA_UPDATE | SMMU_GBPA_ABORT,
            );
            spins = 0;
            let mut gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
            while (gbpa & SMMU_GBPA_UPDATE) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
                spins += 1;
            }
            let gbpa_ok = (gbpa & SMMU_GBPA_UPDATE) == 0 && (gbpa & SMMU_GBPA_ABORT) != 0;

            write_volatile((SMMU_BASE + SMMU_CR1) as *mut u32, SMMU_CR1_ISH_WB);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE) as *mut u64, strtab_base);
            write_volatile(
                (SMMU_BASE + SMMU_STRTAB_BASE_CFG) as *mut u32,
                SMMU_STRTAB_LOG2SIZE,
            );
            write_volatile((SMMU_BASE + SMMU_CMDQ_BASE) as *mut u64, cmdq_base);
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_BASE) as *mut u64, eventq_base);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, SMMU_CR0_ENABLE_MASK);
            spins = 0;
            let mut ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (ack & SMMU_CR0_ENABLE_MASK) != SMMU_CR0_ENABLE_MASK && spins < 1_000_000 {
                core::hint::spin_loop();
                ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            let en_ok = (ack & SMMU_CR0_ENABLE_MASK) == SMMU_CR0_ENABLE_MASK;

            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 3);
            spins = 0;
            let mut cons_val = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
            while smmu_cmdq_cons_index(cons_val, SMMU_QUEUE_LOG2SIZE) != 3
                && smmu_cmdq_cerror(cons_val) == 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                cons_val = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
                spins += 1;
            }
            gbpa_ok
                && en_ok
                && smmu_cmdq_cerror(cons_val) == 0
                && smmu_cmdq_cons_index(cons_val, SMMU_QUEUE_LOG2SIZE) == 3
        };

        let mut drv_vm_ok = false;
        let mut pci_dma = 0u32;
        let mut pci_irq = 0u32;
        let mut smmu_iso_ok = false;

        if smmu_armed
            && pcie_write32(
                0,
                dev,
                0,
                PCI_CMD_OFFSET,
                (PCI_CMD_MEM_BIT | PCI_CMD_BME_BIT) as u32,
            )
        {
            let common_base = (PCIE_MMIO_BAR_BASE as usize) + (common_loc.offset as usize);
            let isr_addr = (PCIE_MMIO_BAR_BASE as usize) + (isr_loc.offset as usize);
            // SAFETY: `BAR` is programmed at `PCIE_MMIO_BAR_BASE` (`0x1000_0000`), mapped
            // Device-nGnRnE in `EL2` `L1[0]`; read `queue_notify_off` for queue 0.
            let q_notify_off = unsafe {
                core::arch::asm!("dsb sy", options(nomem, nostack));
                write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                write_volatile((common_base + VIRTIO_PCI_COMMON_Q_SELECT) as *mut u16, 0);
                read_volatile((common_base + VIRTIO_PCI_COMMON_Q_NOTIFY_OFF) as *const u16)
            };

            if let Some(notify_off) = caps.notify_offset(q_notify_off) {
                let notify_addr = (PCIE_MMIO_BAR_BASE as usize) + (notify_off as usize);
                // SAFETY: `ring_pa` is a valid `4 KiB` frame; `K24_GUEST_CFG_OFFSET` (`0x300`) fits cleanly.
                unsafe {
                    write_volatile(
                        (ring_pa + K24_GUEST_CFG_OFFSET) as *mut K24GuestCfg,
                        K24GuestCfg {
                            common_base: common_base as u64,
                            notify_addr: notify_addr as u64,
                            rogue_ipa: K8_PRIVATE_IPA,
                            expected_irq: u64::from(expected_irq),
                        },
                    );
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                }

                K24_ISR_MMIO_ADDR.store(isr_addr as u64, Ordering::Release);
                K24_PCIE_IRQ_FWD_SEEN.store(false, Ordering::SeqCst);
                K18_PSCI_OFF_SEEN.store(false, Ordering::SeqCst);

                let guest_s1_l1 = L1_DOM_A.0.get() as u64;
                let guest_vbar = (&raw const __k14_guest_vectors) as u64;
                // SAFETY: Route hardware `SPI 36` to `EL2`, enable `GICH`, and configure Guest `EL1`.
                unsafe {
                    write_volatile((GICD_BASE + GICD_ICPENDR1) as *mut u32, K24_PCIE_INTX_BIT);
                    write_volatile((GICD_BASE + GICD_IPRIORITYR9) as *mut u32, 0x8080_8080);
                    write_volatile((GICD_BASE + GICD_ITARGETSR9) as *mut u32, 0x0101_0101);
                    write_volatile((GICD_BASE + GICD_ISENABLER1) as *mut u32, K24_PCIE_INTX_BIT);
                    write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
                    write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
                    write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
                    write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
                    write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);

                    core::arch::asm!(
                        "msr mair_el1, {mair}",
                        "msr tcr_el1, {tcr}",
                        "msr ttbr0_el1, {ttbr}",
                        "msr vbar_el1, {vbar}",
                        "msr sctlr_el1, xzr",
                        "isb",
                        mair = in(reg) MAIR_EL1_VALUE,
                        tcr = in(reg) TCR_EL1_VALUE,
                        ttbr = in(reg) guest_s1_l1,
                        vbar = in(reg) guest_vbar,
                        options(nomem, nostack),
                    );
                    let mut hcr: u64;
                    core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                    hcr = (hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_IMO;
                    core::arch::asm!(
                        "msr hcr_el2, {h}",
                        "isb",
                        h = in(reg) hcr,
                        options(nomem, nostack),
                    );
                }

                let guest = (&raw const __k24_driver_vm_el1) as u64;
                let stack_top = (&raw const __heap_frames_end) as u64;
                // SAFETY: Unprivileged `EL1` Driver VM directly drives `virtio-rng-pci` behind `SMMUv3`.
                let guest_ret = unsafe {
                    k12_enter_el1(
                        guest,
                        stack_top,
                        ring_pa as u64,
                        buf_pa as u64,
                        SPSR_EL2_EL1H_DAIF,
                    )
                };

                // SAFETY: Disarm `HCR_EL2.IMO`, mask `SPI 36`, clear `GICH`, poll `SMMUv3` `EVENTQ`,
                // verify DMA buffer bytes, and reset `virtio-rng-pci`.
                let (lr0_after, ev_cnt, ev0, buf_nonzero) = unsafe {
                    let mut hcr: u64;
                    core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                    hcr &= !HCR_EL2_IMO;
                    core::arch::asm!(
                        "msr hcr_el2, {h}",
                        "isb",
                        h = in(reg) hcr,
                        options(nomem, nostack),
                    );
                    write_volatile((GICD_BASE + GICD_ICENABLER1) as *mut u32, K24_PCIE_INTX_BIT);
                    write_volatile((GICD_BASE + GICD_ICPENDR1) as *mut u32, K24_PCIE_INTX_BIT);
                    let lr = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
                    write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
                    write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);

                    let mut spins = 0u32;
                    let mut ev_prod = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    while smmu_cmdq_cons_index(ev_prod, SMMU_QUEUE_LOG2SIZE) < 1
                        && spins < 2_000_000
                    {
                        core::arch::asm!("dsb ish", options(nomem, nostack));
                        core::hint::spin_loop();
                        ev_prod = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        spins += 1;
                    }
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                    let ev = read_volatile((queues_pa + 0x400) as *const SmmuEvent);

                    let mut nonzero = false;
                    for idx in 0..(K23_RNG_DMA_LEN as usize) {
                        if read_volatile((buf_pa + idx) as *const u8) != 0 {
                            nonzero = true;
                        }
                    }

                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    (
                        lr,
                        smmu_cmdq_cons_index(ev_prod, SMMU_QUEUE_LOG2SIZE),
                        ev,
                        nonzero,
                    )
                };
                K24_ISR_MMIO_ADDR.store(0, Ordering::Release);

                let guest_ok =
                    ((guest_ret >> 32) & 0xFFFF) == 1 && K18_PSCI_OFF_SEEN.load(Ordering::SeqCst);
                let got_irq = (guest_ret & 0xFFFF_FFFF) as u32;
                let irq_ok = K24_PCIE_IRQ_FWD_SEEN.load(Ordering::SeqCst)
                    && gich_lr_state(lr0_after) == 0
                    && got_irq == expected_irq;
                drv_vm_ok = guest_ok;
                if guest_ok && buf_nonzero {
                    pci_dma = K23_RNG_DMA_LEN;
                }
                if irq_ok {
                    pci_irq = got_irq;
                }
                smmu_iso_ok = ev_cnt >= 1
                    && ev0.code() == SMMU_EVT_F_TRANSLATION
                    && ev0.stream_id() == sid
                    && ev0.is_stage2()
                    && ev0.input_addr() == K8_PRIVATE_IPA;
            }
            let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
        }

        // SAFETY: Disable `SMMUv3` and wait for `CR0ACK` before freeing queue and table frames.
        unsafe {
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
        }

        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(strtab_pa);
        let freed_ok = alloc.free_frame(buf_pa)
            && alloc.free_frame(ring_pa)
            && alloc.free_frame(queues_pa)
            && alloc.free_frame(strtab_pa);
        if !freed_ok {
            return (false, 0, 0, false);
        }
        (drv_vm_ok, pci_dma, pci_irq, smmu_iso_ok)
    }

    fn smmu_submit_cmds(queues_pa: usize, prod: &mut u32, cmds: &[SmmuCmd]) -> bool {
        let mut idx = *prod;
        for cmd in cmds {
            let slot = (idx as usize) % (1usize << SMMU_QUEUE_LOG2SIZE);
            // SAFETY: `queues_pa` is a `4 KiB` frame holding the 16-entry `CMDQ` at offset `0`.
            unsafe {
                write_volatile((queues_pa + slot * 16) as *mut SmmuCmd, *cmd);
            }
            idx = idx.wrapping_add(1);
        }
        // SAFETY: Publish `CMDQ` entries, advance `SMMU_CMDQ_PROD`, and await `SMMU_CMDQ_CONS`.
        let cons = unsafe {
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, idx);
            let mut spins = 0u32;
            let mut c = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
            while smmu_cmdq_cons_index(c, SMMU_QUEUE_LOG2SIZE)
                != smmu_cmdq_cons_index(idx, SMMU_QUEUE_LOG2SIZE)
                && smmu_cmdq_cerror(c) == 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                c = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
                spins += 1;
            }
            c
        };
        *prod = idx;
        smmu_cmdq_cerror(cons) == 0
            && smmu_cmdq_cons_index(cons, SMMU_QUEUE_LOG2SIZE)
                == smmu_cmdq_cons_index(idx, SMMU_QUEUE_LOG2SIZE)
    }

    fn run_k25_driver_crash_recovery_test() -> (bool, u32, u32, bool) {
        let mut rng_dev: Option<(u8, u32)> = None;
        for dev in 0u8..32u8 {
            let Some(vd) = pcie_read32(0, dev, 0, 0) else {
                continue;
            };
            let vendor = (vd & 0xFFFF) as u16;
            let device = (vd >> 16) as u16;
            if vendor == 0xFFFF {
                continue;
            }
            if is_virtio_rng_pci(vendor, device) {
                rng_dev = Some((dev, pcie_requester_id(0, dev, 0)));
                break;
            }
        }
        let Some((dev, sid)) = rng_dev else {
            return (false, 0, 0, false);
        };
        let Some(expected_irq) = pcie_intx_gic_irq(dev, 0) else {
            return (false, 0, 0, false);
        };
        if (sid as usize) >= SMMU_STE_COUNT {
            return (false, 0, 0, false);
        }
        let Some(caps) = discover_virtio_pci_caps(dev) else {
            return (false, 0, 0, false);
        };
        let (Some(common_loc), Some(isr_loc), Some(_notify_loc)) =
            (caps.common, caps.isr, caps.notify)
        else {
            return (false, 0, 0, false);
        };
        let Some(bar_off) = pci_bar_offset(common_loc.bar) else {
            return (false, 0, 0, false);
        };
        let Some(orig_bar) = pcie_read32(0, dev, 0, bar_off) else {
            return (false, 0, 0, false);
        };
        if (orig_bar & 0x01) != 0 {
            return (false, 0, 0, false);
        }
        let is_64bit = (orig_bar & 0b110) == 0b100;
        if !pcie_write32(0, dev, 0, bar_off, PCIE_MMIO_BAR_BASE) {
            return (false, 0, 0, false);
        }
        if is_64bit && !pcie_write32(0, dev, 0, bar_off + 4, 0) {
            return (false, 0, 0, false);
        }
        let bar_rb = pcie_read32(0, dev, 0, bar_off).unwrap_or(0);
        if (bar_rb & !0x0F) != PCIE_MMIO_BAR_BASE {
            return (false, 0, 0, false);
        }

        let Some(ipc_state) = K6IpcState::new() else {
            return (false, 0, 0, false);
        };
        let cap_weak = ipc_state.cap_weak_id();
        let cap_tx = ipc_state.cap_tx_id();
        let cap_rx = ipc_state.cap_rx_id();
        // SAFETY: Single-core `EL2` owns `K6_IPC` during K25.
        unsafe {
            *K6_IPC.0.get() = Some(ipc_state);
        }
        K25_CRASH_FAULT_SEEN.store(false, Ordering::SeqCst);
        K25_IPC_DIGEST.store(0, Ordering::SeqCst);

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, 0, 0, false);
        };
        let (Some(strtab_pa), Some(queues_pa), Some(ring_pa), Some(buf_pa)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (false, 0, 0, false);
        };
        zero_scrub_frame(strtab_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(buf_pa);

        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        // SAFETY: Single-core `EL2` owns Guest Stage-1 and both Stage-2 tables prior to launch.
        let tables_ok = unsafe {
            let ok = build_stage1_tables(
                layout,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
                L2_DOM_A.0.get() as u64,
                L3_DOM_A.0.get() as u64,
            ) && build_stage2_vmid(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
                true,
            ) && build_stage2_vmid(
                &mut *L1_STAGE2_B.0.get(),
                &mut *L2_STAGE2_B.0.get(),
                L2_STAGE2_B.0.get() as u64,
                true,
            );
            if ok {
                // Map `0x8000_0000..0xBFFF_FFFF` in Guest Stage-1 so `K25_CRASH_IPA` faults Stage-2.
                (*L1_DOM_A.0.get()).0[2] = device_l1_block(0x8000_0000);
            }
            ok
        };
        let s2_ste_a = SmmuSte::stage2(K8_VMID_A as u16, L1_STAGE2.0.get() as u64);
        let s2_ste_b = SmmuSte::stage2(K8_VMID_B as u16, L1_STAGE2_B.0.get() as u64);
        let strtab_base = smmu_strtab_base(strtab_pa as u64);
        let cmdq_base = smmu_queue_base(queues_pa as u64, SMMU_QUEUE_LOG2SIZE);
        let eventq_base = smmu_queue_base((queues_pa + 0x400) as u64, SMMU_QUEUE_LOG2SIZE);
        let (Some(s2_ste_a), Some(s2_ste_b), Some(strtab_base), Some(cmdq_base), Some(eventq_base)) =
            (s2_ste_a, s2_ste_b, strtab_base, cmdq_base, eventq_base)
        else {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (false, 0, 0, false);
        };
        if !tables_ok {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (false, 0, 0, false);
        }

        for idx in 0..SMMU_STE_COUNT {
            let entry = if idx == sid as usize {
                s2_ste_a
            } else {
                SmmuSte::abort()
            };
            // SAFETY: `strtab_pa` is a `4 KiB` frame holding `64` `64`-byte `SmmuSte` entries.
            unsafe {
                write_volatile((strtab_pa + idx * 64) as *mut SmmuSte, entry);
            }
        }
        // SAFETY: Publish initial `STE` table and arm `SMMUv3` fail-closed before `PCI_CMD.BME`.
        let smmu_en = unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile(
                (SMMU_BASE + SMMU_GBPA) as *mut u32,
                SMMU_GBPA_UPDATE | SMMU_GBPA_ABORT,
            );
            spins = 0;
            let mut gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
            while (gbpa & SMMU_GBPA_UPDATE) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
                spins += 1;
            }
            let gbpa_ok = (gbpa & SMMU_GBPA_UPDATE) == 0 && (gbpa & SMMU_GBPA_ABORT) != 0;

            write_volatile((SMMU_BASE + SMMU_CR1) as *mut u32, SMMU_CR1_ISH_WB);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE) as *mut u64, strtab_base);
            write_volatile(
                (SMMU_BASE + SMMU_STRTAB_BASE_CFG) as *mut u32,
                SMMU_STRTAB_LOG2SIZE,
            );
            write_volatile((SMMU_BASE + SMMU_CMDQ_BASE) as *mut u64, cmdq_base);
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_BASE) as *mut u64, eventq_base);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, SMMU_CR0_ENABLE_MASK);
            spins = 0;
            let mut ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (ack & SMMU_CR0_ENABLE_MASK) != SMMU_CR0_ENABLE_MASK && spins < 1_000_000 {
                core::hint::spin_loop();
                ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            gbpa_ok && (ack & SMMU_CR0_ENABLE_MASK) == SMMU_CR0_ENABLE_MASK
        };

        let mut cmdq_prod = 0u32;
        let bind_a_ok = smmu_en
            && smmu_submit_cmds(
                queues_pa,
                &mut cmdq_prod,
                &[
                    SmmuCmd::cfgi_ste(sid),
                    SmmuCmd::tlbi_s12_vmall(K8_VMID_A as u16),
                    SmmuCmd::sync_none(),
                ],
            );

        let mut drv_crash_ok = false;
        let mut smmu_rebind = 0u32;
        let mut restart_dma = 0u32;
        let mut ipc_relay_ok = false;

        if bind_a_ok
            && pcie_write32(
                0,
                dev,
                0,
                PCI_CMD_OFFSET,
                (PCI_CMD_MEM_BIT | PCI_CMD_BME_BIT) as u32,
            )
        {
            let common_base = (PCIE_MMIO_BAR_BASE as usize) + (common_loc.offset as usize);
            let isr_addr = (PCIE_MMIO_BAR_BASE as usize) + (isr_loc.offset as usize);
            // SAFETY: Read queue 0 `notify_off` from mapped `BAR4` common config.
            let q_notify_off = unsafe {
                core::arch::asm!("dsb sy", options(nomem, nostack));
                write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                write_volatile((common_base + VIRTIO_PCI_COMMON_Q_SELECT) as *mut u16, 0);
                read_volatile((common_base + VIRTIO_PCI_COMMON_Q_NOTIFY_OFF) as *const u16)
            };

            if let Some(notify_off) = caps.notify_offset(q_notify_off) {
                let notify_addr = (PCIE_MMIO_BAR_BASE as usize) + (notify_off as usize);
                // --- Generation 1 (`VMID 1`): DMA -> CapRing relay -> Stage-2 crash ---
                install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));
                // SAFETY: Write Gen 1 `K25GuestCfg` at `ring_pa + 0x300`.
                unsafe {
                    write_volatile(
                        (ring_pa + K25_GUEST_CFG_OFFSET) as *mut K25GuestCfg,
                        K25GuestCfg {
                            common_base: common_base as u64,
                            notify_addr: notify_addr as u64,
                            crash_ipa: K25_CRASH_IPA,
                            expected_irq: u64::from(expected_irq),
                            cap_weak,
                            cap_primary: cap_tx,
                        },
                    );
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                }
                K24_ISR_MMIO_ADDR.store(isr_addr as u64, Ordering::Release);
                K24_PCIE_IRQ_FWD_SEEN.store(false, Ordering::SeqCst);
                let guest_s1_l1 = L1_DOM_A.0.get() as u64;
                let guest_vbar = (&raw const __k14_guest_vectors) as u64;
                // SAFETY: Arm `SPI 36`, `GICH`, and Guest `EL1` regs for Generation 1.
                unsafe {
                    write_volatile((GICD_BASE + GICD_ICPENDR1) as *mut u32, K24_PCIE_INTX_BIT);
                    write_volatile((GICD_BASE + GICD_IPRIORITYR9) as *mut u32, 0x8080_8080);
                    write_volatile((GICD_BASE + GICD_ITARGETSR9) as *mut u32, 0x0101_0101);
                    write_volatile((GICD_BASE + GICD_ISENABLER1) as *mut u32, K24_PCIE_INTX_BIT);
                    write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
                    write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
                    write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
                    write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
                    write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
                    core::arch::asm!(
                        "msr mair_el1, {mair}",
                        "msr tcr_el1, {tcr}",
                        "msr ttbr0_el1, {ttbr}",
                        "msr vbar_el1, {vbar}",
                        "msr sctlr_el1, xzr",
                        "isb",
                        mair = in(reg) MAIR_EL1_VALUE,
                        tcr = in(reg) TCR_EL1_VALUE,
                        ttbr = in(reg) guest_s1_l1,
                        vbar = in(reg) guest_vbar,
                        options(nomem, nostack),
                    );
                    let mut hcr: u64;
                    core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                    hcr = (hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_IMO;
                    core::arch::asm!("msr hcr_el2, {h}", "isb", h = in(reg) hcr, options(nomem, nostack));
                }
                let stack_top = (&raw const __heap_frames_end) as u64;
                // SAFETY: Run Driver VM Generation 1 under `VMID 1`.
                let gen1_ret = unsafe {
                    k12_enter_el1(
                        (&raw const __k25_drv_gen1_el1) as u64,
                        stack_top,
                        ring_pa as u64,
                        buf_pa as u64,
                        SPSR_EL2_EL1H_DAIF,
                    )
                };
                // SAFETY: Quarantine Gen 1, reset device, mask `SPI 36`, clear `GICH`, and clear `IMO`.
                let lr0_gen1 = unsafe {
                    let mut hcr: u64;
                    core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                    hcr &= !HCR_EL2_IMO;
                    core::arch::asm!("msr hcr_el2, {h}", "isb", h = in(reg) hcr, options(nomem, nostack));
                    write_volatile((GICD_BASE + GICD_ICENABLER1) as *mut u32, K24_PCIE_INTX_BIT);
                    write_volatile((GICD_BASE + GICD_ICPENDR1) as *mut u32, K24_PCIE_INTX_BIT);
                    let lr = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
                    write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
                    write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    lr
                };
                let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);

                drv_crash_ok = gen1_ret == K25_CRASH_EXIT_CODE
                    && K25_CRASH_FAULT_SEEN.load(Ordering::SeqCst)
                    && K24_PCIE_IRQ_FWD_SEEN.load(Ordering::SeqCst)
                    && gich_lr_state(lr0_gen1) == 0
                    && K25_IPC_DIGEST.load(Ordering::SeqCst) != 0;

                // --- Quarantine Rebind 1: `VMID 1 -> Abort` ---
                // SAFETY: `strtab_pa + sid * 64` is a valid `64`-byte `SmmuSte` slot.
                unsafe {
                    write_volatile(
                        (strtab_pa + (sid as usize) * 64) as *mut SmmuSte,
                        SmmuSte::abort(),
                    );
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                }
                if smmu_submit_cmds(
                    queues_pa,
                    &mut cmdq_prod,
                    &[
                        SmmuCmd::cfgi_ste(sid),
                        SmmuCmd::tlbi_s12_vmall(K8_VMID_A as u16),
                        SmmuCmd::sync_none(),
                    ],
                ) {
                    smmu_rebind += 1;
                }
                zero_scrub_frame(ring_pa);
                zero_scrub_frame(buf_pa);

                // --- Restart Rebind 2: `Abort -> VMID 2` ---
                // SAFETY: `strtab_pa + sid * 64` is a valid `64`-byte `SmmuSte` slot.
                unsafe {
                    write_volatile((strtab_pa + (sid as usize) * 64) as *mut SmmuSte, s2_ste_b);
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                }
                if smmu_submit_cmds(
                    queues_pa,
                    &mut cmdq_prod,
                    &[
                        SmmuCmd::cfgi_ste(sid),
                        SmmuCmd::tlbi_s12_vmall(K8_VMID_B as u16),
                        SmmuCmd::sync_none(),
                    ],
                ) {
                    smmu_rebind += 1;
                }

                // --- Generation 2 (`VMID 2`): Receive digest -> Fresh DMA -> Clean exit ---
                if drv_crash_ok
                    && smmu_rebind == 2
                    && pcie_write32(
                        0,
                        dev,
                        0,
                        PCI_CMD_OFFSET,
                        (PCI_CMD_MEM_BIT | PCI_CMD_BME_BIT) as u32,
                    )
                {
                    install_vttbr(vttbr_with_vmid(L1_STAGE2_B.0.get() as u64, K8_VMID_B));
                    // SAFETY: Write Gen 2 `K25GuestCfg` at `ring_pa + 0x300`.
                    unsafe {
                        write_volatile(
                            (ring_pa + K25_GUEST_CFG_OFFSET) as *mut K25GuestCfg,
                            K25GuestCfg {
                                common_base: common_base as u64,
                                notify_addr: notify_addr as u64,
                                crash_ipa: 0,
                                expected_irq: u64::from(expected_irq),
                                cap_weak: 0,
                                cap_primary: cap_rx,
                            },
                        );
                        core::arch::asm!("dsb ish", options(nomem, nostack));
                    }
                    K24_PCIE_IRQ_FWD_SEEN.store(false, Ordering::SeqCst);
                    K18_PSCI_OFF_SEEN.store(false, Ordering::SeqCst);
                    // SAFETY: Re-arm `SPI 36`, `GICH`, and Guest `EL1` regs for Generation 2.
                    unsafe {
                        write_volatile((GICD_BASE + GICD_ICPENDR1) as *mut u32, K24_PCIE_INTX_BIT);
                        write_volatile(
                            (GICD_BASE + GICD_ISENABLER1) as *mut u32,
                            K24_PCIE_INTX_BIT,
                        );
                        write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
                        write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
                        core::arch::asm!(
                            "msr ttbr0_el1, {ttbr}",
                            "msr sctlr_el1, xzr",
                            "isb",
                            ttbr = in(reg) guest_s1_l1,
                            options(nomem, nostack),
                        );
                        let mut hcr: u64;
                        core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                        hcr = (hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_IMO;
                        core::arch::asm!("msr hcr_el2, {h}", "isb", h = in(reg) hcr, options(nomem, nostack));
                    }
                    // SAFETY: Run restarted Driver VM Generation 2 under `VMID 2`.
                    let gen2_ret = unsafe {
                        k12_enter_el1(
                            (&raw const __k25_drv_gen2_el1) as u64,
                            stack_top,
                            ring_pa as u64,
                            buf_pa as u64,
                            SPSR_EL2_EL1H_DAIF,
                        )
                    };
                    // SAFETY: Disarm `IMO`, mask `SPI 36`, clear `GICH`, check `EVENTQ`, and reset device.
                    let (lr0_gen2, ev_prod, buf_nonzero) = unsafe {
                        let mut hcr: u64;
                        core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                        hcr &= !HCR_EL2_IMO;
                        core::arch::asm!("msr hcr_el2, {h}", "isb", h = in(reg) hcr, options(nomem, nostack));
                        write_volatile(
                            (GICD_BASE + GICD_ICENABLER1) as *mut u32,
                            K24_PCIE_INTX_BIT,
                        );
                        write_volatile((GICD_BASE + GICD_ICPENDR1) as *mut u32, K24_PCIE_INTX_BIT);
                        let lr = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
                        write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
                        write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
                        let evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        let mut nonzero = false;
                        for idx in 0..(K23_RNG_DMA_LEN as usize) {
                            if read_volatile((buf_pa + idx) as *const u8) != 0 {
                                nonzero = true;
                            }
                        }
                        write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        (lr, evp, nonzero)
                    };
                    let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);

                    let gen2_ok = ((gen2_ret >> 32) & 0xFFFF) == 1
                        && (gen2_ret & 0xFFFF_FFFF) as u32 == expected_irq
                        && K18_PSCI_OFF_SEEN.load(Ordering::SeqCst)
                        && K24_PCIE_IRQ_FWD_SEEN.load(Ordering::SeqCst)
                        && gich_lr_state(lr0_gen2) == 0
                        && ev_prod == 0;
                    if gen2_ok && buf_nonzero {
                        restart_dma = K23_RNG_DMA_LEN;
                    }
                    // SAFETY: Single-core `EL2` owns `K6_IPC`; cascade-revoke root and verify audit chain.
                    let revoked_ok = unsafe {
                        match &mut *K6_IPC.0.get() {
                            Some(state) => state.revoke_and_verify(),
                            None => false,
                        }
                    };
                    ipc_relay_ok = gen2_ok && revoked_ok;
                }
                K24_ISR_MMIO_ADDR.store(0, Ordering::Release);
            }
            let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
        }

        // SAFETY: Disable `SMMUv3` and wait for `CR0ACK` before freeing frames.
        unsafe {
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            *K6_IPC.0.get() = None;
        }

        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(strtab_pa);
        let freed_ok = alloc.free_frame(buf_pa)
            && alloc.free_frame(ring_pa)
            && alloc.free_frame(queues_pa)
            && alloc.free_frame(strtab_pa);
        if !freed_ok {
            return (false, 0, 0, false);
        }
        (drv_crash_ok, smmu_rebind, restart_dma, ipc_relay_ok)
    }

    fn k26_init_virtio_rng(common_base: usize, ring_pa: usize) -> Option<u16> {
        // SAFETY: `common_base` is mapped Device-nGnRnE inside `BAR4` (`0x1000_0000`).
        unsafe {
            write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
            let st0 = read_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *const u8);
            let st_drv = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER;
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8,
                VIRTIO_STATUS_ACKNOWLEDGE,
            );
            write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, st_drv);
            write_volatile((common_base + VIRTIO_PCI_COMMON_DFSELECT) as *mut u32, 1);
            let df1 = read_volatile((common_base + VIRTIO_PCI_COMMON_DF) as *const u32);
            let req_f1 = VIRTIO_F_VERSION_1_WORD1_BIT | VIRTIO_F_ACCESS_PLATFORM_WORD1_BIT;
            write_volatile((common_base + VIRTIO_PCI_COMMON_GFSELECT) as *mut u32, 0);
            write_volatile((common_base + VIRTIO_PCI_COMMON_GF) as *mut u32, 0);
            write_volatile((common_base + VIRTIO_PCI_COMMON_GFSELECT) as *mut u32, 1);
            write_volatile((common_base + VIRTIO_PCI_COMMON_GF) as *mut u32, req_f1);
            let st_feat = st_drv | VIRTIO_STATUS_FEATURES_OK;
            write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, st_feat);
            let feat_rb = read_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *const u8);
            write_volatile((common_base + VIRTIO_PCI_COMMON_Q_SELECT) as *mut u16, 0);
            let max_q = read_volatile((common_base + VIRTIO_PCI_COMMON_Q_SIZE) as *const u16);
            if st0 != 0
                || (df1 & req_f1) != req_f1
                || (feat_rb & VIRTIO_STATUS_FEATURES_OK) == 0
                || max_q < K23_VIRTQ_SIZE
            {
                return None;
            }
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_SIZE) as *mut u16,
                K23_VIRTQ_SIZE,
            );
            let q_notify_off =
                read_volatile((common_base + VIRTIO_PCI_COMMON_Q_NOTIFY_OFF) as *const u16);
            let desc_pa = ring_pa as u64;
            let avail_pa = (ring_pa + 0x100) as u64;
            let used_pa = (ring_pa + 0x200) as u64;
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_DESCLO) as *mut u32,
                desc_pa as u32,
            );
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_DESCHI) as *mut u32,
                (desc_pa >> 32) as u32,
            );
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_AVAILLO) as *mut u32,
                avail_pa as u32,
            );
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_AVAILHI) as *mut u32,
                (avail_pa >> 32) as u32,
            );
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_USEDLO) as *mut u32,
                used_pa as u32,
            );
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_USEDHI) as *mut u32,
                (used_pa >> 32) as u32,
            );
            write_volatile((common_base + VIRTIO_PCI_COMMON_Q_ENABLE) as *mut u16, 1);
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8,
                st_feat | VIRTIO_STATUS_DRIVER_OK,
            );
            core::arch::asm!("dsb sy", options(nomem, nostack));
            Some(q_notify_off)
        }
    }

    fn run_k26_smmu_l3_strict_test() -> (u32, u8, u8, bool) {
        let mut rng_dev: Option<(u8, u32)> = None;
        for dev in 0u8..32u8 {
            let Some(vd) = pcie_read32(0, dev, 0, 0) else {
                continue;
            };
            let vendor = (vd & 0xFFFF) as u16;
            let device = (vd >> 16) as u16;
            if vendor == 0xFFFF {
                continue;
            }
            if is_virtio_rng_pci(vendor, device) {
                rng_dev = Some((dev, pcie_requester_id(0, dev, 0)));
                break;
            }
        }
        let Some((dev, sid)) = rng_dev else {
            return (0, 0, 0, false);
        };
        if (sid as usize) >= SMMU_STE_COUNT {
            return (0, 0, 0, false);
        }
        let Some(caps) = discover_virtio_pci_caps(dev) else {
            return (0, 0, 0, false);
        };
        let (Some(common_loc), Some(_notify_loc)) = (caps.common, caps.notify) else {
            return (0, 0, 0, false);
        };
        let Some(bar_off) = pci_bar_offset(common_loc.bar) else {
            return (0, 0, 0, false);
        };
        let Some(orig_bar) = pcie_read32(0, dev, 0, bar_off) else {
            return (0, 0, 0, false);
        };
        if (orig_bar & 0x01) != 0 {
            return (0, 0, 0, false);
        }
        let is_64bit = (orig_bar & 0b110) == 0b100;
        if !pcie_write32(0, dev, 0, bar_off, PCIE_MMIO_BAR_BASE) {
            return (0, 0, 0, false);
        }
        if is_64bit && !pcie_write32(0, dev, 0, bar_off + 4, 0) {
            return (0, 0, 0, false);
        }
        let bar_rb = pcie_read32(0, dev, 0, bar_off).unwrap_or(0);
        if (bar_rb & !0x0F) != PCIE_MMIO_BAR_BASE {
            return (0, 0, 0, false);
        }

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, 0, 0, false);
        };
        let (Some(strtab_pa), Some(queues_pa), Some(ring_pa), Some(buf_pa), Some(ro_pa)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (0, 0, 0, false);
        };
        zero_scrub_frame(strtab_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ro_pa);

        // SAFETY: `ro_pa` is a valid allocated `4 KiB` frame; write sentinel before arming `SMMUv3`.
        unsafe {
            write_volatile(ro_pa as *mut u64, K26_RO_SENTINEL);
            core::arch::asm!("dsb ish", options(nomem, nostack));
        }

        let spec = K26SmmuL3Spec {
            l2_pa: L2_STAGE2_B.0.get() as u64,
            l3_pa: L3_DOM_B.0.get() as u64,
            ring_pa: ring_pa as u64,
            buf_pa: buf_pa as u64,
            ro_pa: ro_pa as u64,
        };
        // SAFETY: Single-core `EL2` exclusively owns `L1_STAGE2_B`, `L2_STAGE2_B`, and `L3_DOM_B`.
        let s2_ok = unsafe {
            build_stage2_smmu_l3_strict(
                spec,
                &mut *L1_STAGE2_B.0.get(),
                &mut *L2_STAGE2_B.0.get(),
                &mut *L3_DOM_B.0.get(),
            )
        };
        let s2_ste = SmmuSte::stage2(K8_VMID_B as u16, L1_STAGE2_B.0.get() as u64);
        let strtab_base = smmu_strtab_base(strtab_pa as u64);
        let cmdq_base = smmu_queue_base(queues_pa as u64, SMMU_QUEUE_LOG2SIZE);
        let eventq_base = smmu_queue_base((queues_pa + 0x400) as u64, SMMU_QUEUE_LOG2SIZE);
        let (Some(s2_ste), Some(strtab_base), Some(cmdq_base), Some(eventq_base)) =
            (s2_ste, strtab_base, cmdq_base, eventq_base)
        else {
            zero_scrub_frame(ro_pa);
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(ro_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (0, 0, 0, false);
        };
        if !s2_ok {
            zero_scrub_frame(ro_pa);
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(ro_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (0, 0, 0, false);
        }

        for idx in 0..SMMU_STE_COUNT {
            let entry = if idx == sid as usize {
                s2_ste
            } else {
                SmmuSte::abort()
            };
            // SAFETY: `strtab_pa` holds `64` `64`-byte `SmmuSte` entries.
            unsafe {
                write_volatile((strtab_pa + idx * 64) as *mut SmmuSte, entry);
            }
        }
        // SAFETY: Arm `SMMUv3` fail-closed with strict `4 KiB` L3 Stage-2 `STE` before `PCI_CMD.BME`.
        let smmu_en = unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile(
                (SMMU_BASE + SMMU_GBPA) as *mut u32,
                SMMU_GBPA_UPDATE | SMMU_GBPA_ABORT,
            );
            spins = 0;
            let mut gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
            while (gbpa & SMMU_GBPA_UPDATE) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
                spins += 1;
            }
            let gbpa_ok = (gbpa & SMMU_GBPA_UPDATE) == 0 && (gbpa & SMMU_GBPA_ABORT) != 0;

            write_volatile((SMMU_BASE + SMMU_CR1) as *mut u32, SMMU_CR1_ISH_WB);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE) as *mut u64, strtab_base);
            write_volatile(
                (SMMU_BASE + SMMU_STRTAB_BASE_CFG) as *mut u32,
                SMMU_STRTAB_LOG2SIZE,
            );
            write_volatile((SMMU_BASE + SMMU_CMDQ_BASE) as *mut u64, cmdq_base);
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_BASE) as *mut u64, eventq_base);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, SMMU_CR0_ENABLE_MASK);
            spins = 0;
            let mut ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (ack & SMMU_CR0_ENABLE_MASK) != SMMU_CR0_ENABLE_MASK && spins < 1_000_000 {
                core::hint::spin_loop();
                ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            gbpa_ok && (ack & SMMU_CR0_ENABLE_MASK) == SMMU_CR0_ENABLE_MASK
        };

        let mut cmdq_prod = 0u32;
        let bind_ok = smmu_en
            && smmu_submit_cmds(
                queues_pa,
                &mut cmdq_prod,
                &[
                    SmmuCmd::cfgi_ste(sid),
                    SmmuCmd::tlbi_s12_vmall(K8_VMID_B as u16),
                    SmmuCmd::sync_none(),
                ],
            );

        let mut dma_l3 = 0u32;
        let mut f_perm = 0u8;
        let mut f_kern = 0u8;
        let mut evq_drain_ok = false;

        if bind_ok
            && pcie_write32(
                0,
                dev,
                0,
                PCI_CMD_OFFSET,
                (PCI_CMD_MEM_BIT | PCI_CMD_BME_BIT) as u32,
            )
        {
            let common_base = (PCIE_MMIO_BAR_BASE as usize) + (common_loc.offset as usize);
            if let Some(q_notify_off) = k26_init_virtio_rng(common_base, ring_pa)
                && let Some(notify_off) = caps.notify_offset(q_notify_off)
            {
                let notify_addr = (PCIE_MMIO_BAR_BASE as usize) + (notify_off as usize);
                // Proof A: authorized 32-byte DMA over `4 KiB` L3 Stage-2 mapping.
                // SAFETY: `ring_pa` and `buf_pa` are mapped RW in `L3_DOM_B`.
                let proof_a_ok = unsafe {
                    write_volatile(
                        ring_pa as *mut VirtqDesc,
                        VirtqDesc {
                            addr: buf_pa as u64,
                            len: K23_RNG_DMA_LEN,
                            flags: VIRTQ_DESC_F_WRITE,
                            next: 0,
                        },
                    );
                    write_volatile((ring_pa + 0x104) as *mut u16, 0);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile((ring_pa + 0x102) as *mut u16, 1);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile(notify_addr as *mut u16, 0);

                    let ready = rng_dma_used(ring_pa);
                    let used = read_volatile((ring_pa + 0x204) as *const VirtqUsedElem);
                    let mut nonzero = false;
                    for idx in 0..(K23_RNG_DMA_LEN as usize) {
                        if read_volatile((buf_pa + idx) as *const u8) != 0 {
                            nonzero = true;
                        }
                    }
                    let ev_before = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    ready
                        && used.id == 0
                        && used.len == K23_RNG_DMA_LEN
                        && nonzero
                        && ev_before == 0
                };
                if proof_a_ok {
                    dma_l3 = K23_RNG_DMA_LEN;
                }

                // Proof B: DMA write targeting `S2AP=RO` `4 KiB` frame `ro_pa` -> `F_PERMISSION`.
                // SAFETY: `ro_pa` is mapped read-only in `L3_DOM_B`, so `SMMUv3` must abort writes
                // and preserve `K26_RO_SENTINEL`.
                let (ev_prod1, ev_perm, ro_after) = unsafe {
                    write_volatile(
                        (ring_pa + 16) as *mut VirtqDesc,
                        VirtqDesc {
                            addr: ro_pa as u64,
                            len: K26_FAULT_DMA_LEN,
                            flags: VIRTQ_DESC_F_WRITE,
                            next: 0,
                        },
                    );
                    write_volatile((ring_pa + 0x106) as *mut u16, 1);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile((ring_pa + 0x102) as *mut u16, 2);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile(notify_addr as *mut u16, 0);

                    let mut spins = 0u32;
                    let mut evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    while smmu_cmdq_cons_index(evp, SMMU_QUEUE_LOG2SIZE) == 0 && spins < 2_000_000 {
                        core::arch::asm!("dsb ish", options(nomem, nostack));
                        core::hint::spin_loop();
                        evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        spins += 1;
                    }
                    for _ in 0..4096 {
                        core::hint::spin_loop();
                    }
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                    evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    let slot0 = smmu_queue_slot(0, SMMU_QUEUE_LOG2SIZE);
                    let ev = read_volatile((queues_pa + 0x400 + slot0 * 32) as *const SmmuEvent);
                    let ro_val = read_volatile(ro_pa as *const u64);
                    write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, evp);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    (evp, ev, ro_val)
                };
                if smmu_cmdq_cons_index(ev_prod1, SMMU_QUEUE_LOG2SIZE) != 0
                    && ev_perm.code() == SMMU_EVT_F_PERMISSION
                    && ev_perm.stream_id() == sid
                    && ev_perm.is_stage2()
                    && ev_perm.input_addr() == ro_pa as u64
                    && ro_after == K26_RO_SENTINEL
                {
                    f_perm = ev_perm.code();
                }

                // Proof C: re-init device and attempt DMA write to unmapped hypervisor `.text`.
                zero_scrub_frame(ring_pa);
                if k26_init_virtio_rng(common_base, ring_pa).is_some() {
                    let kern_text_pa = (&raw const __text_start) as u64;
                    let idx1 = smmu_cmdq_cons_index(ev_prod1, SMMU_QUEUE_LOG2SIZE);
                    // SAFETY: `__text_start` is unmapped in `L3_DOM_B`, so `SMMUv3` must abort
                    // with `F_TRANSLATION` (`16`) and leave `SMMU_GERROR ^ SMMU_GERRORN == 0`.
                    let (ev_prod2, ev_kern, ev_prod_final, ev_cons_final, gerror, gerrorn) = unsafe {
                        write_volatile(
                            ring_pa as *mut VirtqDesc,
                            VirtqDesc {
                                addr: kern_text_pa,
                                len: K26_FAULT_DMA_LEN,
                                flags: VIRTQ_DESC_F_WRITE,
                                next: 0,
                            },
                        );
                        write_volatile((ring_pa + 0x104) as *mut u16, 0);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        write_volatile((ring_pa + 0x102) as *mut u16, 1);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        write_volatile(notify_addr as *mut u16, 0);

                        let mut spins = 0u32;
                        let mut evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        while smmu_cmdq_cons_index(evp, SMMU_QUEUE_LOG2SIZE) == idx1
                            && spins < 2_000_000
                        {
                            core::arch::asm!("dsb ish", options(nomem, nostack));
                            core::hint::spin_loop();
                            evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                            spins += 1;
                        }
                        for _ in 0..4096 {
                            core::hint::spin_loop();
                        }
                        core::arch::asm!("dsb ish", options(nomem, nostack));
                        evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        let slot_k = smmu_queue_slot(ev_prod1, SMMU_QUEUE_LOG2SIZE);
                        let ev =
                            read_volatile((queues_pa + 0x400 + slot_k * 32) as *const SmmuEvent);
                        write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, evp);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        let pf = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        let cf = read_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *const u32);
                        let ge = read_volatile((SMMU_BASE + SMMU_GERROR) as *const u32);
                        let gn = read_volatile((SMMU_BASE + SMMU_GERRORN) as *const u32);
                        (evp, ev, pf, cf, ge, gn)
                    };
                    if smmu_cmdq_cons_index(ev_prod2, SMMU_QUEUE_LOG2SIZE) != idx1
                        && ev_kern.code() == SMMU_EVT_F_TRANSLATION
                        && ev_kern.stream_id() == sid
                        && ev_kern.is_stage2()
                        && ev_kern.input_addr() == kern_text_pa
                    {
                        f_kern = ev_kern.code();
                    }
                    evq_drain_ok =
                        ev_prod_final == ev_cons_final && smmu_gerror_active(gerror, gerrorn) == 0;
                }

                // SAFETY: Reset `virtio-rng-pci` before disabling `PCI_CMD` and `SMMUv3`.
                unsafe {
                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                }
            }
            let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
        }

        // SAFETY: Disable `SMMUv3` and wait for `CR0ACK` before freeing frames.
        unsafe {
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
        }

        zero_scrub_frame(ro_pa);
        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(strtab_pa);
        let freed_ok = alloc.free_frame(ro_pa)
            && alloc.free_frame(buf_pa)
            && alloc.free_frame(ring_pa)
            && alloc.free_frame(queues_pa)
            && alloc.free_frame(strtab_pa);
        if !freed_ok {
            return (0, 0, 0, false);
        }
        (dma_l3, f_perm, f_kern, evq_drain_ok)
    }

    fn run_k27_smmu_irq_preempt_test() -> (u32, bool, u8, bool) {
        let mut rng_dev: Option<(u8, u32)> = None;
        for dev in 0u8..32u8 {
            let Some(vd) = pcie_read32(0, dev, 0, 0) else {
                continue;
            };
            let vendor = (vd & 0xFFFF) as u16;
            let device = (vd >> 16) as u16;
            if vendor == 0xFFFF {
                continue;
            }
            if is_virtio_rng_pci(vendor, device) {
                rng_dev = Some((dev, pcie_requester_id(0, dev, 0)));
                break;
            }
        }
        let Some((dev, sid)) = rng_dev else {
            return (0, false, 0, false);
        };
        if (sid as usize) >= SMMU_STE_COUNT {
            return (0, false, 0, false);
        }
        let Some(caps) = discover_virtio_pci_caps(dev) else {
            return (0, false, 0, false);
        };
        let (Some(common_loc), Some(_notify_loc)) = (caps.common, caps.notify) else {
            return (0, false, 0, false);
        };
        let Some(bar_off) = pci_bar_offset(common_loc.bar) else {
            return (0, false, 0, false);
        };
        let Some(orig_bar) = pcie_read32(0, dev, 0, bar_off) else {
            return (0, false, 0, false);
        };
        if (orig_bar & 0x01) != 0 {
            return (0, false, 0, false);
        }
        let is_64bit = (orig_bar & 0b110) == 0b100;
        if !pcie_write32(0, dev, 0, bar_off, PCIE_MMIO_BAR_BASE) {
            return (0, false, 0, false);
        }
        if is_64bit && !pcie_write32(0, dev, 0, bar_off + 4, 0) {
            return (0, false, 0, false);
        }
        let bar_rb = pcie_read32(0, dev, 0, bar_off).unwrap_or(0);
        if (bar_rb & !0x0F) != PCIE_MMIO_BAR_BASE {
            return (0, false, 0, false);
        }

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, 0, false);
        };
        let (Some(strtab_pa), Some(queues_pa), Some(ring_pa), Some(buf_pa), Some(ro_pa)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (0, false, 0, false);
        };
        zero_scrub_frame(strtab_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ro_pa);

        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        let spec = K26SmmuL3Spec {
            l2_pa: L2_STAGE2_B.0.get() as u64,
            l3_pa: L3_DOM_B.0.get() as u64,
            ring_pa: ring_pa as u64,
            buf_pa: buf_pa as u64,
            ro_pa: ro_pa as u64,
        };
        // SAFETY: Single-core `EL2` owns Guest Stage-1, CPU Stage-2, and strict DMA L3 Stage-2 tables.
        let tables_ok = unsafe {
            build_stage1_tables(
                layout,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
                L2_DOM_A.0.get() as u64,
                L3_DOM_A.0.get() as u64,
            ) && build_stage2_identity(&mut *L1_STAGE2.0.get())
                && build_stage2_smmu_l3_strict(
                    spec,
                    &mut *L1_STAGE2_B.0.get(),
                    &mut *L2_STAGE2_B.0.get(),
                    &mut *L3_DOM_B.0.get(),
                )
        };
        let s2_ste = SmmuSte::stage2(K8_VMID_B as u16, L1_STAGE2_B.0.get() as u64);
        let strtab_base = smmu_strtab_base(strtab_pa as u64);
        let cmdq_base = smmu_queue_base(queues_pa as u64, SMMU_QUEUE_LOG2SIZE);
        let eventq_base = smmu_queue_base((queues_pa + 0x400) as u64, SMMU_QUEUE_LOG2SIZE);
        let (Some(s2_ste), Some(strtab_base), Some(cmdq_base), Some(eventq_base)) =
            (s2_ste, strtab_base, cmdq_base, eventq_base)
        else {
            zero_scrub_frame(ro_pa);
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(ro_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (0, false, 0, false);
        };
        if !tables_ok {
            zero_scrub_frame(ro_pa);
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(ro_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (0, false, 0, false);
        }

        for idx in 0..SMMU_STE_COUNT {
            let entry = if idx == sid as usize {
                s2_ste
            } else {
                SmmuSte::abort()
            };
            // SAFETY: `strtab_pa` holds `64` `64`-byte `SmmuSte` entries.
            unsafe {
                write_volatile((strtab_pa + idx * 64) as *mut SmmuSte, entry);
            }
        }
        // SAFETY: Arm `SMMUv3` fail-closed and enable wired `EVENTQ | GERROR` interrupts (`SPI 106`).
        let smmu_en = unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile(
                (SMMU_BASE + SMMU_GBPA) as *mut u32,
                SMMU_GBPA_UPDATE | SMMU_GBPA_ABORT,
            );
            spins = 0;
            let mut gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
            while (gbpa & SMMU_GBPA_UPDATE) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
                spins += 1;
            }
            let gbpa_ok = (gbpa & SMMU_GBPA_UPDATE) == 0 && (gbpa & SMMU_GBPA_ABORT) != 0;

            write_volatile((SMMU_BASE + SMMU_CR1) as *mut u32, SMMU_CR1_ISH_WB);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE) as *mut u64, strtab_base);
            write_volatile(
                (SMMU_BASE + SMMU_STRTAB_BASE_CFG) as *mut u32,
                SMMU_STRTAB_LOG2SIZE,
            );
            write_volatile((SMMU_BASE + SMMU_CMDQ_BASE) as *mut u64, cmdq_base);
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_BASE) as *mut u64, eventq_base);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, SMMU_CR0_ENABLE_MASK);
            spins = 0;
            let mut ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (ack & SMMU_CR0_ENABLE_MASK) != SMMU_CR0_ENABLE_MASK && spins < 1_000_000 {
                core::hint::spin_loop();
                ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            let en_ok = (ack & SMMU_CR0_ENABLE_MASK) == SMMU_CR0_ENABLE_MASK;

            write_volatile((SMMU_BASE + SMMU_IRQ_CTRL) as *mut u32, SMMU_IRQ_CTRL_MASK);
            spins = 0;
            let mut iack = read_volatile((SMMU_BASE + SMMU_IRQ_CTRLACK) as *const u32);
            while !smmu_irq_ctrl_acked(iack, SMMU_IRQ_CTRL_MASK) && spins < 1_000_000 {
                core::hint::spin_loop();
                iack = read_volatile((SMMU_BASE + SMMU_IRQ_CTRLACK) as *const u32);
                spins += 1;
            }
            gbpa_ok && en_ok && smmu_irq_ctrl_acked(iack, SMMU_IRQ_CTRL_MASK)
        };

        let mut cmdq_prod = 0u32;
        let bind_ok = smmu_en
            && smmu_submit_cmds(
                queues_pa,
                &mut cmdq_prod,
                &[
                    SmmuCmd::cfgi_ste(sid),
                    SmmuCmd::tlbi_s12_vmall(K8_VMID_B as u16),
                    SmmuCmd::sync_none(),
                ],
            );

        let mut smmu_irq = 0u32;
        let mut preempt_ok = false;
        let mut fault_code = 0u8;
        let mut quarantine_ok = false;

        if bind_ok
            && pcie_write32(
                0,
                dev,
                0,
                PCI_CMD_OFFSET,
                (PCI_CMD_MEM_BIT | PCI_CMD_BME_BIT) as u32,
            )
        {
            let common_base = (PCIE_MMIO_BAR_BASE as usize) + (common_loc.offset as usize);
            // SAFETY: Read queue 0 `notify_off` from mapped `BAR4` common config.
            let q_notify_off = unsafe {
                core::arch::asm!("dsb sy", options(nomem, nostack));
                write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                write_volatile((common_base + VIRTIO_PCI_COMMON_Q_SELECT) as *mut u16, 0);
                read_volatile((common_base + VIRTIO_PCI_COMMON_Q_NOTIFY_OFF) as *const u16)
            };

            if let Some(notify_off) = caps.notify_offset(q_notify_off) {
                let notify_addr = (PCIE_MMIO_BAR_BASE as usize) + (notify_off as usize);
                let kern_text_pa = (&raw const __text_start) as u64;
                // SAFETY: Write rogue driver VM config block into `ring_pa + 0x300`.
                unsafe {
                    write_volatile(
                        (ring_pa + K24_GUEST_CFG_OFFSET) as *mut K24GuestCfg,
                        K24GuestCfg {
                            common_base: common_base as u64,
                            notify_addr: notify_addr as u64,
                            rogue_ipa: kern_text_pa,
                            expected_irq: u64::from(SMMU_EVENTQ_IRQ),
                        },
                    );
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                }

                K27_TARGET_PA.store(kern_text_pa, Ordering::Release);
                K27_QUEUES_PA.store(queues_pa as u64, Ordering::Release);
                K27_SMMU_IRQ_ID.store(0, Ordering::SeqCst);
                K27_SMMU_FAULT_CODE.store(0, Ordering::SeqCst);
                K27_SMMU_FAULT_OK.store(false, Ordering::SeqCst);

                install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));
                let guest_s1_l1 = L1_DOM_A.0.get() as u64;
                // SAFETY: Route edge-triggered `SMMUv3` `EVENTQ` `SPI 106` to `EL2` and enter
                // uncooperative rogue `EL1` Driver VM (`DAIF.I = 1`).
                unsafe {
                    write_volatile((GICD_BASE + GICD_ICPENDR3) as *mut u32, SMMU_EVENTQ_IRQ_BIT);
                    write_volatile((GICD_BASE + GICD_IPRIORITYR26) as *mut u32, 0x8080_8080);
                    write_volatile((GICD_BASE + GICD_ITARGETSR26) as *mut u32, 0x0101_0101);
                    let cfg = read_volatile((GICD_BASE + GICD_ICFGR6) as *const u32);
                    write_volatile(
                        (GICD_BASE + GICD_ICFGR6) as *mut u32,
                        cfg | SMMU_EVENTQ_ICFGR_EDGE_BIT,
                    );
                    write_volatile(
                        (GICD_BASE + GICD_ISENABLER3) as *mut u32,
                        SMMU_EVENTQ_IRQ_BIT,
                    );
                    write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
                    write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
                    write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);

                    core::arch::asm!(
                        "msr mair_el1, {mair}",
                        "msr tcr_el1, {tcr}",
                        "msr ttbr0_el1, {ttbr}",
                        "msr sctlr_el1, xzr",
                        "isb",
                        mair = in(reg) MAIR_EL1_VALUE,
                        tcr = in(reg) TCR_EL1_VALUE,
                        ttbr = in(reg) guest_s1_l1,
                        options(nomem, nostack),
                    );
                    let mut hcr: u64;
                    core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                    hcr = (hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_IMO;
                    core::arch::asm!(
                        "msr hcr_el2, {h}",
                        "isb",
                        h = in(reg) hcr,
                        options(nomem, nostack),
                    );
                }

                let stack_top = (&raw const __heap_frames_end) as u64;
                // SAFETY: Rogue `EL1` Driver VM spins forever after hostile DMA kick; only
                // `SMMUv3` `EVENTQ` `SPI 106` preempts back to `EL2`.
                let _ = unsafe {
                    k12_enter_el1(
                        (&raw const __k27_rogue_drv_el1) as u64,
                        stack_top,
                        ring_pa as u64,
                        common_base as u64,
                        SPSR_EL2_EL1H_DAIF,
                    )
                };

                // SAFETY: Disarm `HCR_EL2.IMO`, mask/clear `SPI 106`, and reset `virtio-rng-pci`.
                unsafe {
                    let mut hcr: u64;
                    core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                    hcr &= !HCR_EL2_IMO;
                    core::arch::asm!(
                        "msr hcr_el2, {h}",
                        "isb",
                        h = in(reg) hcr,
                        options(nomem, nostack),
                    );
                    write_volatile(
                        (GICD_BASE + GICD_ICENABLER3) as *mut u32,
                        SMMU_EVENTQ_IRQ_BIT,
                    );
                    write_volatile((GICD_BASE + GICD_ICPENDR3) as *mut u32, SMMU_EVENTQ_IRQ_BIT);
                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                }
                let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);

                // Quarantine `StreamID 8` to fail-closed `Abort` after preemption.
                // SAFETY: `strtab_pa + sid * 64` is a valid `64`-byte `SmmuSte` slot.
                unsafe {
                    write_volatile(
                        (strtab_pa + (sid as usize) * 64) as *mut SmmuSte,
                        SmmuSte::abort(),
                    );
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                }
                let q_cmd_ok = smmu_submit_cmds(
                    queues_pa,
                    &mut cmdq_prod,
                    &[
                        SmmuCmd::cfgi_ste(sid),
                        SmmuCmd::tlbi_s12_vmall(K8_VMID_B as u16),
                        SmmuCmd::sync_none(),
                    ],
                );
                // SAFETY: Drain trailing chunked `EVENTQ` entries and verify zero `GERROR`.
                let (ev_clean, gerr_clean) = unsafe {
                    let evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, evp);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    let pf = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    let cf = read_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *const u32);
                    let ge = read_volatile((SMMU_BASE + SMMU_GERROR) as *const u32);
                    let gn = read_volatile((SMMU_BASE + SMMU_GERRORN) as *const u32);
                    (pf == cf, smmu_gerror_active(ge, gn) == 0)
                };

                smmu_irq = K27_SMMU_IRQ_ID.load(Ordering::SeqCst);
                preempt_ok =
                    smmu_irq == SMMU_EVENTQ_IRQ && K27_SMMU_FAULT_OK.load(Ordering::SeqCst);
                fault_code = K27_SMMU_FAULT_CODE.load(Ordering::SeqCst) as u8;
                quarantine_ok = q_cmd_ok && ev_clean && gerr_clean;
            }
            let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
        }

        // SAFETY: Disable wired IRQs and `SMMUv3`, then clear `K27_QUEUES_PA` before freeing frames.
        unsafe {
            write_volatile((SMMU_BASE + SMMU_IRQ_CTRL) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_IRQ_CTRLACK) as *const u32) & SMMU_IRQ_CTRL_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            spins = 0;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
        }
        K27_QUEUES_PA.store(0, Ordering::Release);

        zero_scrub_frame(ro_pa);
        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(strtab_pa);
        let freed_ok = alloc.free_frame(ro_pa)
            && alloc.free_frame(buf_pa)
            && alloc.free_frame(ring_pa)
            && alloc.free_frame(queues_pa)
            && alloc.free_frame(strtab_pa);
        if !freed_ok {
            return (0, false, 0, false);
        }
        (smmu_irq, preempt_ok, fault_code, quarantine_ok)
    }

    fn discover_pci_msix_cap(dev: u8) -> Option<PciMsixCap> {
        let cmd_sts = pcie_read32(0, dev, 0, PCI_CMD_OFFSET)?;
        if ((cmd_sts >> 16) as u16 & PCI_STATUS_CAP_LIST_BIT) == 0 {
            return None;
        }
        let mut ptr = (pcie_read32(0, dev, 0, PCI_CAP_PTR_OFFSET)? & 0xFC) as usize;
        for _ in 0..32 {
            if !(0x40..=0xF4).contains(&ptr) || !ptr.is_multiple_of(4) {
                break;
            }
            let w0 = pcie_read32(0, dev, 0, ptr)?;
            let cap_id = (w0 & 0xFF) as u8;
            let next = ((w0 >> 8) & 0xFC) as usize;
            if cap_id == PCI_CAP_ID_MSIX {
                let w1 = pcie_read32(0, dev, 0, ptr + 4)?;
                return PciMsixCap::parse(ptr, w0, w1);
            }
            if next == 0 || next == ptr {
                break;
            }
            ptr = next;
        }
        None
    }

    fn program_pci_bar32(dev: u8, bar: u8, addr: u32) -> bool {
        let Some(bar_off) = pci_bar_offset(bar) else {
            return false;
        };
        let Some(orig_bar) = pcie_read32(0, dev, 0, bar_off) else {
            return false;
        };
        if (orig_bar & 0x01) != 0 {
            return false;
        }
        let is_64bit = (orig_bar & 0b110) == 0b100;
        if !pcie_write32(0, dev, 0, bar_off, addr) {
            return false;
        }
        if is_64bit && !pcie_write32(0, dev, 0, bar_off + 4, 0) {
            return false;
        }
        let bar_rb = pcie_read32(0, dev, 0, bar_off).unwrap_or(0);
        (bar_rb & !0x0F) == addr
    }

    fn run_k28_msix_gicv2m_smmu_sync_test() -> (u32, bool, u32, u32) {
        // SAFETY: `GICV2M_BASE` (`0x0802_0000`) is mapped Device-nGnRnE in `EL2` `L1[0]`.
        let typer = unsafe { read_volatile((GICV2M_BASE + GICV2M_MSI_TYPER) as *const u32) };
        if !gicv2m_spi_valid(typer, K28_MSIX_SPI) || gicv2m_base_spi(typer) != K28_MSIX_SPI {
            return (0, false, 0, 0);
        }

        let mut rng_dev: Option<(u8, u32)> = None;
        for dev in 0u8..32u8 {
            let Some(vd) = pcie_read32(0, dev, 0, 0) else {
                continue;
            };
            let vendor = (vd & 0xFFFF) as u16;
            let device = (vd >> 16) as u16;
            if vendor == 0xFFFF {
                continue;
            }
            if is_virtio_rng_pci(vendor, device) {
                rng_dev = Some((dev, pcie_requester_id(0, dev, 0)));
                break;
            }
        }
        let Some((dev, sid)) = rng_dev else {
            return (0, false, 0, 0);
        };
        if (sid as usize) >= SMMU_STE_COUNT {
            return (0, false, 0, 0);
        }
        let (Some(caps), Some(msix)) = (discover_virtio_pci_caps(dev), discover_pci_msix_cap(dev))
        else {
            return (0, false, 0, 0);
        };
        let (Some(common_loc), Some(_notify_loc)) = (caps.common, caps.notify) else {
            return (0, false, 0, 0);
        };
        let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
        if !program_pci_bar32(dev, common_loc.bar, PCIE_MMIO_BAR_BASE) {
            return (0, false, 0, 0);
        }
        let msix_bar_base = if msix.table_bir == common_loc.bar {
            PCIE_MMIO_BAR_BASE
        } else {
            if !program_pci_bar32(dev, msix.table_bir, PCIE_MSIX_BAR_BASE) {
                return (0, false, 0, 0);
            }
            PCIE_MSIX_BAR_BASE
        };

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, 0, 0);
        };
        let (Some(strtab_pa), Some(queues_pa), Some(ring_pa), Some(buf_pa)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (0, false, 0, 0);
        };
        zero_scrub_frame(strtab_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(buf_pa);

        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        let spec = K28SmmuMsiSpec {
            l2_pa: L2_STAGE2_B.0.get() as u64,
            l3_pa: L3_DOM_B.0.get() as u64,
            ring_pa: ring_pa as u64,
            buf_pa: buf_pa as u64,
            msi_iova: K28_MSI_IOVA,
            msi_pa: GICV2M_BASE as u64,
        };
        // SAFETY: Single-core `EL2` owns Guest Stage-1, CPU Stage-2, and strict DMA L3 Stage-2 tables.
        let tables_ok = unsafe {
            build_stage1_tables(
                layout,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
                L2_DOM_A.0.get() as u64,
                L3_DOM_A.0.get() as u64,
            ) && build_stage2_identity(&mut *L1_STAGE2.0.get())
                && build_stage2_smmu_l3_msi(
                    spec,
                    &mut *L1_STAGE2_B.0.get(),
                    &mut *L2_STAGE2_B.0.get(),
                    &mut *L3_DOM_B.0.get(),
                )
        };
        let s2_ste = SmmuSte::stage2(K8_VMID_B as u16, L1_STAGE2_B.0.get() as u64);
        let strtab_base = smmu_strtab_base(strtab_pa as u64);
        let cmdq_base = smmu_queue_base(queues_pa as u64, SMMU_QUEUE_LOG2SIZE);
        let eventq_base = smmu_queue_base((queues_pa + 0x400) as u64, SMMU_QUEUE_LOG2SIZE);
        let (Some(s2_ste), Some(strtab_base), Some(cmdq_base), Some(eventq_base)) =
            (s2_ste, strtab_base, cmdq_base, eventq_base)
        else {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (0, false, 0, 0);
        };
        if !tables_ok {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (0, false, 0, 0);
        }

        for idx in 0..SMMU_STE_COUNT {
            let entry = if idx == sid as usize {
                s2_ste
            } else {
                SmmuSte::abort()
            };
            // SAFETY: `strtab_pa` holds `64` `64`-byte `SmmuSte` entries.
            unsafe {
                write_volatile((strtab_pa + idx * 64) as *mut SmmuSte, entry);
            }
        }

        // SAFETY: Arm `SMMUv3` fail-closed and enable wired `EVENTQ | GERROR` interrupts.
        let smmu_en = unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile(
                (SMMU_BASE + SMMU_GBPA) as *mut u32,
                SMMU_GBPA_UPDATE | SMMU_GBPA_ABORT,
            );
            spins = 0;
            let mut gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
            while (gbpa & SMMU_GBPA_UPDATE) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
                spins += 1;
            }
            let gbpa_ok = (gbpa & SMMU_GBPA_UPDATE) == 0 && (gbpa & SMMU_GBPA_ABORT) != 0;

            write_volatile((SMMU_BASE + SMMU_CR1) as *mut u32, SMMU_CR1_ISH_WB);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE) as *mut u64, strtab_base);
            write_volatile(
                (SMMU_BASE + SMMU_STRTAB_BASE_CFG) as *mut u32,
                SMMU_STRTAB_LOG2SIZE,
            );
            write_volatile((SMMU_BASE + SMMU_CMDQ_BASE) as *mut u64, cmdq_base);
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_BASE) as *mut u64, eventq_base);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, SMMU_CR0_ENABLE_MASK);
            spins = 0;
            let mut ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (ack & SMMU_CR0_ENABLE_MASK) != SMMU_CR0_ENABLE_MASK && spins < 1_000_000 {
                core::hint::spin_loop();
                ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            let en_ok = (ack & SMMU_CR0_ENABLE_MASK) == SMMU_CR0_ENABLE_MASK;

            write_volatile((SMMU_BASE + SMMU_IRQ_CTRL) as *mut u32, SMMU_IRQ_CTRL_MASK);
            spins = 0;
            let mut iack = read_volatile((SMMU_BASE + SMMU_IRQ_CTRLACK) as *const u32);
            while !smmu_irq_ctrl_acked(iack, SMMU_IRQ_CTRL_MASK) && spins < 1_000_000 {
                core::hint::spin_loop();
                iack = read_volatile((SMMU_BASE + SMMU_IRQ_CTRLACK) as *const u32);
                spins += 1;
            }
            gbpa_ok && en_ok && smmu_irq_ctrl_acked(iack, SMMU_IRQ_CTRL_MASK)
        };

        let mut cmdq_prod = 0u32;
        let mut sync_irq = 0u32;
        let mut msix_spi = 0u32;
        let mut msi_remap_ok = false;
        let mut pci_dma = 0u32;

        // Proof A: ARM `SMMUv3` `CMD_SYNC(CS = SIG_IRQ)` raising wired `SPI 108` at `EL2`.
        let bind_ok = if smmu_en {
            K28_SYNC_IRQ_SEEN.store(false, Ordering::SeqCst);
            K28_SYNC_IRQ_ID.store(0, Ordering::SeqCst);
            // SAFETY: Enable edge-triggered `SPI 108` (`cmdq-sync`) on `GICv2`, route physical
            // IRQs to `EL2` via `HCR_EL2.IMO`, and unmask `EL2` IRQs.
            unsafe {
                write_volatile(
                    (GICD_BASE + GICD_ICPENDR3) as *mut u32,
                    SMMU_CMDQ_SYNC_IRQ_BIT,
                );
                write_volatile((GICD_BASE + GICD_IPRIORITYR27) as *mut u32, 0x8080_8080);
                write_volatile((GICD_BASE + GICD_ITARGETSR27) as *mut u32, 0x0101_0101);
                let cfg = read_volatile((GICD_BASE + GICD_ICFGR6) as *const u32);
                write_volatile(
                    (GICD_BASE + GICD_ICFGR6) as *mut u32,
                    cfg | SMMU_CMDQ_SYNC_ICFGR_EDGE_BIT,
                );
                write_volatile(
                    (GICD_BASE + GICD_ISENABLER3) as *mut u32,
                    SMMU_CMDQ_SYNC_IRQ_BIT,
                );
                write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
                write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
                write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
                let mut hcr: u64;
                core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                hcr |= HCR_EL2_IMO;
                core::arch::asm!(
                    "msr hcr_el2, {h}",
                    "isb",
                    "msr daifclr, #2",
                    "isb",
                    h = in(reg) hcr,
                    options(nomem, nostack),
                );
            }
            let ok = smmu_submit_cmds(
                queues_pa,
                &mut cmdq_prod,
                &[
                    SmmuCmd::cfgi_ste(sid),
                    SmmuCmd::tlbi_s12_vmall(K8_VMID_B as u16),
                    SmmuCmd::sync_irq(),
                ],
            );
            let mut spins = 0u32;
            while !K28_SYNC_IRQ_SEEN.load(Ordering::SeqCst) && spins < 1_000_000 {
                core::hint::spin_loop();
                spins += 1;
            }
            // SAFETY: Re-mask `EL2` IRQs, clear `HCR_EL2.IMO`, and disarm `SPI 108`.
            unsafe {
                let mut hcr: u64;
                core::arch::asm!("msr daifset, #2", "isb", options(nomem, nostack));
                core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                hcr &= !HCR_EL2_IMO;
                core::arch::asm!(
                    "msr hcr_el2, {h}",
                    "isb",
                    h = in(reg) hcr,
                    options(nomem, nostack),
                );
                write_volatile(
                    (GICD_BASE + GICD_ICENABLER3) as *mut u32,
                    SMMU_CMDQ_SYNC_IRQ_BIT,
                );
                write_volatile(
                    (GICD_BASE + GICD_ICPENDR3) as *mut u32,
                    SMMU_CMDQ_SYNC_IRQ_BIT,
                );
            }
            if ok && K28_SYNC_IRQ_SEEN.load(Ordering::SeqCst) {
                sync_irq = K28_SYNC_IRQ_ID.load(Ordering::SeqCst);
            }
            ok
        } else {
            false
        };

        // Proof B: Real `PCIe MSI-X` via `SMMUv3` Stage-2 remapped `GICv2M` doorbell (`SPI 80`).
        let cmd_val = (PCI_CMD_MEM_BIT | PCI_CMD_BME_BIT | PCI_CMD_INTX_DISABLE_BIT) as u32;
        if bind_ok && pcie_write32(0, dev, 0, PCI_CMD_OFFSET, cmd_val) {
            let common_base = (PCIE_MMIO_BAR_BASE as usize) + (common_loc.offset as usize);
            let msix_tbl_addr = (msix_bar_base as usize) + (msix.table_offset as usize);
            // SAFETY: Program MSI-X Table Entry 0 to the remapped `GICv2M` doorbell `IOVA`
            // (`0x401F_F040` -> `0x0802_0040`), unmasked, with data `K28_MSIX_SPI` (`80`).
            unsafe {
                core::arch::asm!("dsb sy", options(nomem, nostack));
                let msi_iova_doorbell = K28_MSI_IOVA + GICV2M_MSI_SETSPI_NS as u64;
                write_volatile(msix_tbl_addr as *mut u32, msi_iova_doorbell as u32);
                write_volatile(
                    (msix_tbl_addr + 4) as *mut u32,
                    (msi_iova_doorbell >> 32) as u32,
                );
                write_volatile((msix_tbl_addr + 8) as *mut u32, K28_MSIX_SPI);
                write_volatile((msix_tbl_addr + 12) as *mut u32, 0);
                core::arch::asm!("dsb sy", options(nomem, nostack));
            }
            let msix_w0 = pcie_read32(0, dev, 0, msix.cap_offset).unwrap_or(0);
            let msix_en_w0 = (msix_w0 | PCI_MSIX_CTRL_ENABLE_BIT) & !PCI_MSIX_CTRL_FMASK_BIT;
            let msix_armed = pcie_write32(0, dev, 0, msix.cap_offset, msix_en_w0)
                && (pcie_read32(0, dev, 0, msix.cap_offset).unwrap_or(0)
                    & (PCI_MSIX_CTRL_ENABLE_BIT | PCI_MSIX_CTRL_FMASK_BIT))
                    == PCI_MSIX_CTRL_ENABLE_BIT;
            // SAFETY: Read queue 0 `notify_off` from mapped `BAR4` common config.
            let q_notify_off = unsafe {
                write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                write_volatile((common_base + VIRTIO_PCI_COMMON_Q_SELECT) as *mut u16, 0);
                read_volatile((common_base + VIRTIO_PCI_COMMON_Q_NOTIFY_OFF) as *const u16)
            };

            if msix_armed && let Some(notify_off) = caps.notify_offset(q_notify_off) {
                let notify_addr = (PCIE_MMIO_BAR_BASE as usize) + (notify_off as usize);
                // SAFETY: Write Driver VM config block into `ring_pa + K24_GUEST_CFG_OFFSET`.
                unsafe {
                    write_volatile(
                        (ring_pa + K24_GUEST_CFG_OFFSET) as *mut K24GuestCfg,
                        K24GuestCfg {
                            common_base: common_base as u64,
                            notify_addr: notify_addr as u64,
                            rogue_ipa: 0,
                            expected_irq: u64::from(K28_MSIX_SPI),
                        },
                    );
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                }

                K24_PCIE_IRQ_FWD_SEEN.store(false, Ordering::SeqCst);
                K28_MSIX_FWD_SEEN.store(false, Ordering::SeqCst);
                K18_PSCI_OFF_SEEN.store(false, Ordering::SeqCst);

                install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));
                let guest_s1_l1 = L1_DOM_A.0.get() as u64;
                let guest_vbar = (&raw const __k14_guest_vectors) as u64;
                // SAFETY: Disable legacy `SPI 36`, enable edge-triggered `SPI 80`, arm `GICH`,
                // program Guest `EL1` regs, and enable `HCR_EL2.IMO`.
                unsafe {
                    write_volatile((GICD_BASE + GICD_ICENABLER1) as *mut u32, K24_PCIE_INTX_BIT);
                    write_volatile((GICD_BASE + GICD_ICPENDR1) as *mut u32, K24_PCIE_INTX_BIT);
                    write_volatile((GICD_BASE + GICD_ICPENDR2) as *mut u32, K28_MSIX_SPI_BIT);
                    write_volatile((GICD_BASE + GICD_IPRIORITYR20) as *mut u32, 0x8080_8080);
                    write_volatile((GICD_BASE + GICD_ITARGETSR20) as *mut u32, 0x0101_0101);
                    let cfg5 = read_volatile((GICD_BASE + GICD_ICFGR5) as *const u32);
                    write_volatile(
                        (GICD_BASE + GICD_ICFGR5) as *mut u32,
                        cfg5 | K28_MSIX_ICFGR_EDGE_BIT,
                    );
                    write_volatile((GICD_BASE + GICD_ISENABLER2) as *mut u32, K28_MSIX_SPI_BIT);
                    write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
                    write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
                    write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
                    write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
                    write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);

                    core::arch::asm!(
                        "msr mair_el1, {mair}",
                        "msr tcr_el1, {tcr}",
                        "msr ttbr0_el1, {ttbr}",
                        "msr vbar_el1, {vbar}",
                        "msr sctlr_el1, xzr",
                        "isb",
                        mair = in(reg) MAIR_EL1_VALUE,
                        tcr = in(reg) TCR_EL1_VALUE,
                        ttbr = in(reg) guest_s1_l1,
                        vbar = in(reg) guest_vbar,
                        options(nomem, nostack),
                    );
                    let mut hcr: u64;
                    core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                    hcr = (hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_IMO;
                    core::arch::asm!(
                        "msr hcr_el2, {h}",
                        "isb",
                        h = in(reg) hcr,
                        options(nomem, nostack),
                    );
                }

                let stack_top = (&raw const __heap_frames_end) as u64;
                // SAFETY: Driver VM runs `virtio-rng-pci` with `MSI-X` vector `0` and exits via
                // `PSCI_SYSTEM_OFF`.
                let guest_ret = unsafe {
                    k12_enter_el1(
                        (&raw const __k28_msix_drv_el1) as u64,
                        stack_top,
                        ring_pa as u64,
                        buf_pa as u64,
                        SPSR_EL2_EL1H_DAIF,
                    )
                };

                // SAFETY: Disarm `HCR_EL2.IMO`, mask `SPI 80`, sample `GICH_LR0`, check `EVENTQ`
                // and `GERROR`, verify `buf_pa`, and reset `virtio-rng-pci`.
                let (lr0_after, ev_prod, gerr_active, buf_nonzero) = unsafe {
                    let mut hcr: u64;
                    core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                    hcr &= !HCR_EL2_IMO;
                    core::arch::asm!(
                        "msr hcr_el2, {h}",
                        "isb",
                        h = in(reg) hcr,
                        options(nomem, nostack),
                    );
                    write_volatile((GICD_BASE + GICD_ICENABLER2) as *mut u32, K28_MSIX_SPI_BIT);
                    write_volatile((GICD_BASE + GICD_ICPENDR2) as *mut u32, K28_MSIX_SPI_BIT);
                    let lr = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
                    write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
                    write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
                    let evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    let ge = read_volatile((SMMU_BASE + SMMU_GERROR) as *const u32);
                    let gn = read_volatile((SMMU_BASE + SMMU_GERRORN) as *const u32);
                    let mut nonzero = false;
                    for idx in 0..(K23_RNG_DMA_LEN as usize) {
                        if read_volatile((buf_pa + idx) as *const u8) != 0 {
                            nonzero = true;
                        }
                    }
                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    (lr, evp, smmu_gerror_active(ge, gn), nonzero)
                };

                let guest_ok = ((guest_ret >> 32) & 0xFFFF) == 1;
                let got_irq = (guest_ret & 0xFFFF_FFFF) as u32;
                let no_faults = ev_prod == 0 && gerr_active == 0;
                if guest_ok
                    && got_irq == K28_MSIX_SPI
                    && K28_MSIX_FWD_SEEN.load(Ordering::SeqCst)
                    && !K24_PCIE_IRQ_FWD_SEEN.load(Ordering::SeqCst)
                    && K18_PSCI_OFF_SEEN.load(Ordering::SeqCst)
                    && gich_lr_state(lr0_after) == 0
                    && no_faults
                    && buf_nonzero
                {
                    msix_spi = got_irq;
                    msi_remap_ok = true;
                    pci_dma = K23_RNG_DMA_LEN;
                }
            }
            let _ = pcie_write32(
                0,
                dev,
                0,
                msix.cap_offset,
                msix_w0 & !PCI_MSIX_CTRL_ENABLE_BIT,
            );
            let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
        }

        // SAFETY: Disable wired IRQs and `SMMUv3` before freeing frames.
        unsafe {
            write_volatile((SMMU_BASE + SMMU_IRQ_CTRL) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_IRQ_CTRLACK) as *const u32) & SMMU_IRQ_CTRL_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            spins = 0;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
        }

        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(strtab_pa);
        let freed_ok = alloc.free_frame(buf_pa)
            && alloc.free_frame(ring_pa)
            && alloc.free_frame(queues_pa)
            && alloc.free_frame(strtab_pa);
        if !freed_ok {
            return (0, false, 0, 0);
        }
        (msix_spi, msi_remap_ok, pci_dma, sync_irq)
    }

    /// Rust entry for secondary `EL2` core CPU 1 running the isolated App VM during K29.
    #[unsafe(no_mangle)]
    pub extern "C" fn k29_el2_cpu1_main() -> ! {
        let el = u32::from(read_current_el());
        let mpidr: u64;
        let vbar = (&raw const __k7_vectors) as u64;
        let vbar_readback: u64;
        // SAFETY: Reading `MPIDR_EL1` and installing `VBAR_EL2` are valid at `EL2`.
        unsafe {
            core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) mpidr, options(nomem, nostack));
            core::arch::asm!(
                "msr vbar_el2, {base}",
                "isb",
                "mrs {out}, vbar_el2",
                base = in(reg) vbar,
                out = out(reg) vbar_readback,
                options(nomem, nostack),
            );
        }
        let aff0 = u32::from(decode_mpidr_aff0(mpidr));
        let mmu_ok = vbar_readback == vbar && enable_el2_stage1_mmu_on_secondary();
        let vttbr_app = vttbr_with_vmid(L1_DOM_B.0.get() as u64, K8_VMID_B);
        let guest_s1_l1 = L1_DOM_A.0.get() as u64;
        let guest_vbar = (&raw const __k14_guest_vectors) as u64;
        let hcr_after: u64;
        // SAFETY: CPU 0 finalized `L1_DOM_A` and `L1_DOM_B` before issuing `PSCI CPU_ON`.
        // Configure `pCPU 1` banked `GICv2` `SGI #2`, `GICH`, Stage-2 `VMID 2`, and Guest `EL1` regs.
        unsafe {
            write_volatile((GICD_BASE + GICD_IPRIORITYR0) as *mut u32, 0x8080_8080);
            write_volatile(
                (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                1u32 << K29_IPI_SGI_ID,
            );
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
            core::arch::asm!(
                "msr vtcr_el2, {vtcr}",
                "msr vttbr_el2, {vttbr}",
                "dsb ish",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "mrs {hcr}, hcr_el2",
                "bic {hcr}, {hcr}, {clr}",
                "orr {hcr}, {hcr}, {set}",
                "msr hcr_el2, {hcr}",
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "msr ttbr0_el1, {ttbr}",
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "isb",
                "mrs {hcr}, hcr_el2",
                vtcr = in(reg) VTCR_EL2_K7,
                vttbr = in(reg) vttbr_app,
                clr = in(reg) (HCR_EL2_VI | HCR_EL2_TWI),
                set = in(reg) (HCR_EL2_K7 | HCR_EL2_IMO),
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL1_VALUE,
                ttbr = in(reg) guest_s1_l1,
                vbar = in(reg) guest_vbar,
                hcr = out(reg) hcr_after,
            );
        }
        let s2_ok = (hcr_after & 1) != 0;
        K29_CPU1_EL.store(el, Ordering::SeqCst);
        K29_CPU1_MPIDR.store(aff0, Ordering::SeqCst);
        K29_CPU1_MMU_OK.store(mmu_ok && s2_ok, Ordering::SeqCst);
        K29_CPU1_ONLINE.store(true, Ordering::SeqCst);
        // SAFETY: Publish secondary online state to `pCPU 0`.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }

        let app_stack = K29_APP_GUEST_STACK.load(Ordering::Acquire);
        let cap_rx = K29_APP_CAP_RX.load(Ordering::Acquire);
        // SAFETY: App VM runs concurrently under `VMID 2` with `BAR4` unmapped in `L1_DOM_B`.
        let vm_ret = unsafe {
            k12_enter_el1(
                (&raw const __k29_app_vm_el1) as u64,
                app_stack,
                cap_rx,
                u64::from(PCIE_MMIO_BAR_BASE),
                SPSR_EL2_EL1H_DAIF,
            )
        };
        // SAFETY: Disarm `HCR_EL2.IMO`, sample `GICH_LR0`, disable `GICH`, and mask `SGI #2`.
        let lr0_after = unsafe {
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !HCR_EL2_IMO;
            core::arch::asm!("msr hcr_el2, {h}", "isb", h = in(reg) hcr, options(nomem, nostack));
            let lr = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile(
                (GICD_BASE + GICD_ICENABLER0) as *mut u32,
                1u32 << K29_IPI_SGI_ID,
            );
            lr
        };
        K29_APP_LR_CLEAN.store(gich_lr_state(lr0_after) == 0, Ordering::SeqCst);
        K29_CPU1_VM_RET.store(vm_ret, Ordering::SeqCst);
        K29_CPU1_DONE.store(true, Ordering::SeqCst);
        // SAFETY: Publish completion before powering off CPU 1 via PSCI.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }
        psci_el2_cpu_off()
    }

    fn run_k29_smp_driver_app_test() -> (usize, u32, u32, bool) {
        // SAFETY: `GICV2M_BASE` (`0x0802_0000`) is mapped Device-nGnRnE in `EL2` `L1[0]`.
        let typer = unsafe { read_volatile((GICV2M_BASE + GICV2M_MSI_TYPER) as *const u32) };
        if !gicv2m_spi_valid(typer, K28_MSIX_SPI) || gicv2m_base_spi(typer) != K28_MSIX_SPI {
            return (1, 0, 0, false);
        }

        let mut rng_dev: Option<(u8, u32)> = None;
        for dev in 0u8..32u8 {
            let Some(vd) = pcie_read32(0, dev, 0, 0) else {
                continue;
            };
            let vendor = (vd & 0xFFFF) as u16;
            let device = (vd >> 16) as u16;
            if vendor == 0xFFFF {
                continue;
            }
            if is_virtio_rng_pci(vendor, device) {
                rng_dev = Some((dev, pcie_requester_id(0, dev, 0)));
                break;
            }
        }
        let Some((dev, sid)) = rng_dev else {
            return (1, 0, 0, false);
        };
        if (sid as usize) >= SMMU_STE_COUNT {
            return (1, 0, 0, false);
        }
        let (Some(caps), Some(msix)) = (discover_virtio_pci_caps(dev), discover_pci_msix_cap(dev))
        else {
            return (1, 0, 0, false);
        };
        let (Some(common_loc), Some(_notify_loc)) = (caps.common, caps.notify) else {
            return (1, 0, 0, false);
        };
        let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
        if !program_pci_bar32(dev, common_loc.bar, PCIE_MMIO_BAR_BASE) {
            return (1, 0, 0, false);
        }
        let msix_bar_base = if msix.table_bir == common_loc.bar {
            PCIE_MMIO_BAR_BASE
        } else {
            if !program_pci_bar32(dev, msix.table_bir, PCIE_MSIX_BAR_BASE) {
                return (1, 0, 0, false);
            }
            PCIE_MSIX_BAR_BASE
        };

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (1, 0, 0, false);
        };
        let (
            Some(strtab_pa),
            Some(queues_pa),
            Some(ring_pa),
            Some(buf_pa),
            Some(cpu1_el2_stack_pa),
            Some(drv_el1_stack_pa),
            Some(app_el1_stack_pa),
        ) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        )
        else {
            return (1, 0, 0, false);
        };
        zero_scrub_frame(strtab_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(buf_pa);
        zero_scrub_frame(cpu1_el2_stack_pa);
        zero_scrub_frame(drv_el1_stack_pa);
        zero_scrub_frame(app_el1_stack_pa);

        let Some(ipc_state) = K6IpcState::new() else {
            return (1, 0, 0, false);
        };
        let cap_weak = ipc_state.cap_weak_id();
        let cap_tx = ipc_state.cap_tx_id();
        let cap_rx = ipc_state.cap_rx_id();
        // SAFETY: CPU 1 is offline; CPU 0 exclusively initializes `K6_IPC`.
        unsafe {
            *K6_IPC.0.get() = Some(ipc_state);
        }

        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        let spec = K28SmmuMsiSpec {
            l2_pa: L2_STAGE2_B.0.get() as u64,
            l3_pa: L3_DOM_B.0.get() as u64,
            ring_pa: ring_pa as u64,
            buf_pa: buf_pa as u64,
            msi_iova: K28_MSI_IOVA,
            msi_pa: GICV2M_BASE as u64,
        };
        // SAFETY: CPU 1 is offline; CPU 0 exclusively builds Guest S1, Driver S2, App S2, and
        // strict `4 KiB` L3 `SMMUv3` S2 tables.
        let tables_ok = unsafe {
            let ok = build_stage1_tables(
                layout,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
                L2_DOM_A.0.get() as u64,
                L3_DOM_A.0.get() as u64,
            ) && build_stage2_identity(&mut *L1_STAGE2.0.get())
                && build_stage2_app_no_pcie(
                    &mut *L1_DOM_B.0.get(),
                    &mut *L2_DOM_B.0.get(),
                    L2_DOM_B.0.get() as u64,
                )
                && build_stage2_smmu_l3_msi(
                    spec,
                    &mut *L1_STAGE2_B.0.get(),
                    &mut *L2_STAGE2_B.0.get(),
                    &mut *L3_DOM_B.0.get(),
                );
            core::arch::asm!("dsb ish", options(nomem, nostack));
            ok
        };
        let s2_ste = SmmuSte::stage2(K29_SMMU_VMID, L1_STAGE2_B.0.get() as u64);
        let strtab_base = smmu_strtab_base(strtab_pa as u64);
        let cmdq_base = smmu_queue_base(queues_pa as u64, SMMU_QUEUE_LOG2SIZE);
        let eventq_base = smmu_queue_base((queues_pa + 0x400) as u64, SMMU_QUEUE_LOG2SIZE);
        let (Some(s2_ste), Some(strtab_base), Some(cmdq_base), Some(eventq_base)) =
            (s2_ste, strtab_base, cmdq_base, eventq_base)
        else {
            return (1, 0, 0, false);
        };
        if !tables_ok {
            return (1, 0, 0, false);
        }

        for idx in 0..SMMU_STE_COUNT {
            let entry = if idx == sid as usize {
                s2_ste
            } else {
                SmmuSte::abort()
            };
            // SAFETY: `strtab_pa` holds `64` `64`-byte `SmmuSte` entries.
            unsafe {
                write_volatile((strtab_pa + idx * 64) as *mut SmmuSte, entry);
            }
        }
        // SAFETY: Arm `SMMUv3` fail-closed with `VMID 3` strict L3 table before `PCI_CMD.BME`.
        let smmu_en = unsafe {
            core::arch::asm!("dsb ish", options(nomem, nostack));
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile(
                (SMMU_BASE + SMMU_GBPA) as *mut u32,
                SMMU_GBPA_UPDATE | SMMU_GBPA_ABORT,
            );
            spins = 0;
            let mut gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
            while (gbpa & SMMU_GBPA_UPDATE) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
                spins += 1;
            }
            let gbpa_ok = (gbpa & SMMU_GBPA_UPDATE) == 0 && (gbpa & SMMU_GBPA_ABORT) != 0;

            write_volatile((SMMU_BASE + SMMU_CR1) as *mut u32, SMMU_CR1_ISH_WB);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE) as *mut u64, strtab_base);
            write_volatile(
                (SMMU_BASE + SMMU_STRTAB_BASE_CFG) as *mut u32,
                SMMU_STRTAB_LOG2SIZE,
            );
            write_volatile((SMMU_BASE + SMMU_CMDQ_BASE) as *mut u64, cmdq_base);
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_BASE) as *mut u64, eventq_base);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, SMMU_CR0_ENABLE_MASK);
            spins = 0;
            let mut ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (ack & SMMU_CR0_ENABLE_MASK) != SMMU_CR0_ENABLE_MASK && spins < 1_000_000 {
                core::hint::spin_loop();
                ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            gbpa_ok && (ack & SMMU_CR0_ENABLE_MASK) == SMMU_CR0_ENABLE_MASK
        };

        let mut cmdq_prod = 0u32;
        let bind_ok = smmu_en
            && smmu_submit_cmds(
                queues_pa,
                &mut cmdq_prod,
                &[
                    SmmuCmd::cfgi_ste(sid),
                    SmmuCmd::tlbi_s12_vmall(K29_SMMU_VMID),
                    SmmuCmd::sync_none(),
                ],
            );

        let cmd_val = (PCI_CMD_MEM_BIT | PCI_CMD_BME_BIT | PCI_CMD_INTX_DISABLE_BIT) as u32;
        let mut drv_app_smp = 1usize;
        let mut ipi_wake = 0u32;
        let mut xvm_dma = 0u32;
        let mut bar_iso_ok = false;

        if bind_ok && pcie_write32(0, dev, 0, PCI_CMD_OFFSET, cmd_val) {
            let common_base = (PCIE_MMIO_BAR_BASE as usize) + (common_loc.offset as usize);
            let msix_tbl_addr = (msix_bar_base as usize) + (msix.table_offset as usize);
            // SAFETY: Program MSI-X Table Entry 0 to remapped `GICv2M` doorbell `IOVA`.
            unsafe {
                core::arch::asm!("dsb sy", options(nomem, nostack));
                let msi_iova_doorbell = K28_MSI_IOVA + GICV2M_MSI_SETSPI_NS as u64;
                write_volatile(msix_tbl_addr as *mut u32, msi_iova_doorbell as u32);
                write_volatile(
                    (msix_tbl_addr + 4) as *mut u32,
                    (msi_iova_doorbell >> 32) as u32,
                );
                write_volatile((msix_tbl_addr + 8) as *mut u32, K28_MSIX_SPI);
                write_volatile((msix_tbl_addr + 12) as *mut u32, 0);
                write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
                core::arch::asm!("dsb sy", options(nomem, nostack));
            }
            let msix_w0 = pcie_read32(0, dev, 0, msix.cap_offset).unwrap_or(0);
            let msix_en_w0 = (msix_w0 | PCI_MSIX_CTRL_ENABLE_BIT) & !PCI_MSIX_CTRL_FMASK_BIT;
            let msix_armed = pcie_write32(0, dev, 0, msix.cap_offset, msix_en_w0)
                && (pcie_read32(0, dev, 0, msix.cap_offset).unwrap_or(0)
                    & (PCI_MSIX_CTRL_ENABLE_BIT | PCI_MSIX_CTRL_FMASK_BIT))
                    == PCI_MSIX_CTRL_ENABLE_BIT;
            // SAFETY: Read queue 0 `notify_off` from mapped `BAR4` common config.
            let q_notify_off = unsafe {
                write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                write_volatile((common_base + VIRTIO_PCI_COMMON_Q_SELECT) as *mut u16, 0);
                read_volatile((common_base + VIRTIO_PCI_COMMON_Q_NOTIFY_OFF) as *const u16)
            };

            if msix_armed && let Some(notify_off) = caps.notify_offset(q_notify_off) {
                let notify_addr = (PCIE_MMIO_BAR_BASE as usize) + (notify_off as usize);
                K24_PCIE_IRQ_FWD_SEEN.store(false, Ordering::SeqCst);
                K28_MSIX_FWD_SEEN.store(false, Ordering::SeqCst);
                K29_CPU1_ONLINE.store(false, Ordering::SeqCst);
                K29_CPU1_MMU_OK.store(false, Ordering::SeqCst);
                K29_CPU1_EL.store(0, Ordering::SeqCst);
                K29_CPU1_MPIDR.store(0, Ordering::SeqCst);
                K29_APP_READY.store(false, Ordering::SeqCst);
                K29_APP_IPI_FWD_SEEN.store(false, Ordering::SeqCst);
                K29_APP_LR_CLEAN.store(false, Ordering::SeqCst);
                K29_BAR_ISO_FAULT_SEEN.store(false, Ordering::SeqCst);
                K29_IPC_DIGEST.store(0, Ordering::SeqCst);
                K29_CPU1_VM_RET.store(0, Ordering::SeqCst);
                K29_CPU1_DONE.store(false, Ordering::SeqCst);
                K29_APP_GUEST_STACK.store((app_el1_stack_pa + PAGE_SIZE) as u64, Ordering::Release);
                K29_APP_CAP_RX.store(cap_rx, Ordering::Release);
                // SAFETY: Write Driver VM `K25GuestCfg` and publish shared state before `CPU_ON`.
                unsafe {
                    write_volatile(
                        (ring_pa + K25_GUEST_CFG_OFFSET) as *mut K25GuestCfg,
                        K25GuestCfg {
                            common_base: common_base as u64,
                            notify_addr: notify_addr as u64,
                            crash_ipa: 0,
                            expected_irq: u64::from(K28_MSIX_SPI),
                            cap_weak,
                            cap_primary: cap_tx,
                        },
                    );
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                }

                let psci_ret = psci_el2_cpu_on(
                    1,
                    (&raw const __k29_el2_cpu1_entry) as u64,
                    (cpu1_el2_stack_pa + PAGE_SIZE) as u64,
                );
                let mut spins = 0u32;
                while psci_ret == 0
                    && !(K29_CPU1_ONLINE.load(Ordering::SeqCst)
                        && K29_APP_READY.load(Ordering::SeqCst))
                    && spins < 20_000_000
                {
                    core::hint::spin_loop();
                    spins += 1;
                }
                let online_ok = psci_ret == 0
                    && K29_CPU1_ONLINE.load(Ordering::SeqCst)
                    && K29_CPU1_MMU_OK.load(Ordering::SeqCst)
                    && K29_CPU1_EL.load(Ordering::SeqCst) == 2
                    && K29_CPU1_MPIDR.load(Ordering::SeqCst) == 1
                    && K29_APP_READY.load(Ordering::SeqCst);

                let mut drv_ret = 0u64;
                let mut lr0_drv = 0u32;
                let mut ev_prod = 0u32;
                let mut gerr_active = 0u32;
                let mut buf_nonzero = false;

                if online_ok {
                    install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));
                    let guest_s1_l1 = L1_DOM_A.0.get() as u64;
                    let guest_vbar = (&raw const __k14_guest_vectors) as u64;
                    // SAFETY: Arm edge-triggered `SPI 80` on `pCPU 0`, mask `SPI 36`, enable `GICH`,
                    // program Guest `EL1` regs, and enable `HCR_EL2.IMO`.
                    unsafe {
                        write_volatile(
                            (GICD_BASE + GICD_ICENABLER1) as *mut u32,
                            K24_PCIE_INTX_BIT,
                        );
                        write_volatile((GICD_BASE + GICD_ICPENDR1) as *mut u32, K24_PCIE_INTX_BIT);
                        write_volatile((GICD_BASE + GICD_ICPENDR2) as *mut u32, K28_MSIX_SPI_BIT);
                        write_volatile((GICD_BASE + GICD_IPRIORITYR20) as *mut u32, 0x8080_8080);
                        write_volatile((GICD_BASE + GICD_ITARGETSR20) as *mut u32, 0x0101_0101);
                        let cfg5 = read_volatile((GICD_BASE + GICD_ICFGR5) as *const u32);
                        write_volatile(
                            (GICD_BASE + GICD_ICFGR5) as *mut u32,
                            cfg5 | K28_MSIX_ICFGR_EDGE_BIT,
                        );
                        write_volatile((GICD_BASE + GICD_ISENABLER2) as *mut u32, K28_MSIX_SPI_BIT);
                        write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
                        write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
                        write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
                        write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
                        core::arch::asm!(
                            "msr mair_el1, {mair}",
                            "msr tcr_el1, {tcr}",
                            "msr ttbr0_el1, {ttbr}",
                            "msr vbar_el1, {vbar}",
                            "msr sctlr_el1, xzr",
                            "isb",
                            mair = in(reg) MAIR_EL1_VALUE,
                            tcr = in(reg) TCR_EL1_VALUE,
                            ttbr = in(reg) guest_s1_l1,
                            vbar = in(reg) guest_vbar,
                            options(nomem, nostack),
                        );
                        let mut hcr: u64;
                        core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                        hcr = (hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_IMO;
                        core::arch::asm!(
                            "msr hcr_el2, {h}",
                            "isb",
                            h = in(reg) hcr,
                            options(nomem, nostack),
                        );
                    }
                    // SAFETY: Driver VM runs on `pCPU 0` concurrently with App VM on `pCPU 1`.
                    drv_ret = unsafe {
                        k12_enter_el1(
                            (&raw const __k29_drv_vm_el1) as u64,
                            (drv_el1_stack_pa + PAGE_SIZE) as u64,
                            ring_pa as u64,
                            buf_pa as u64,
                            SPSR_EL2_EL1H_DAIF,
                        )
                    };
                    // SAFETY: Disarm `HCR_EL2.IMO`, mask `SPI 80`, sample `GICH_LR0`, check
                    // `EVENTQ`/`GERROR`, verify `buf_pa`, and reset `virtio-rng-pci`.
                    unsafe {
                        let mut hcr: u64;
                        core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                        hcr &= !HCR_EL2_IMO;
                        core::arch::asm!(
                            "msr hcr_el2, {h}",
                            "isb",
                            h = in(reg) hcr,
                            options(nomem, nostack),
                        );
                        write_volatile((GICD_BASE + GICD_ICENABLER2) as *mut u32, K28_MSIX_SPI_BIT);
                        write_volatile((GICD_BASE + GICD_ICPENDR2) as *mut u32, K28_MSIX_SPI_BIT);
                        lr0_drv = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
                        write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
                        write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
                        ev_prod = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        let ge = read_volatile((SMMU_BASE + SMMU_GERROR) as *const u32);
                        let gn = read_volatile((SMMU_BASE + SMMU_GERRORN) as *const u32);
                        gerr_active = smmu_gerror_active(ge, gn);
                        for idx in 0..(K23_RNG_DMA_LEN as usize) {
                            if read_volatile((buf_pa + idx) as *const u8) != 0 {
                                buf_nonzero = true;
                            }
                        }
                        write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                    }
                }

                let mut done_spins = 0u32;
                while psci_ret == 0
                    && !K29_CPU1_DONE.load(Ordering::SeqCst)
                    && done_spins < 20_000_000
                {
                    core::hint::spin_loop();
                    done_spins += 1;
                }
                let mut off_polls = 0u32;
                let mut cpu1_off = psci_ret != 0;
                while psci_ret == 0 && off_polls < 100_000 {
                    if psci_el2_affinity_info(1) == PSCI_AFFINITY_OFF {
                        cpu1_off = true;
                        break;
                    }
                    core::hint::spin_loop();
                    off_polls += 1;
                }

                let app_ret = K29_CPU1_VM_RET.load(Ordering::SeqCst);
                let drv_ok = ((drv_ret >> 32) & 0xFFFF) == 1;
                let drv_irq = (drv_ret & 0xFFFF_FFFF) as u32;
                let app_ok = ((app_ret >> 32) & 0xFFFF) == 1;
                let app_irq = (app_ret & 0xFFFF_FFFF) as u32;
                let _ = pcie_write32(
                    0,
                    dev,
                    0,
                    msix.cap_offset,
                    msix_w0 & !PCI_MSIX_CTRL_ENABLE_BIT,
                );
                let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);

                // SAFETY: Disable `SMMUv3` before freeing frames.
                unsafe {
                    write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
                    let mut s = 0u32;
                    while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32)
                        & SMMU_CR0_ENABLE_MASK)
                        != 0
                        && s < 1_000_000
                    {
                        core::hint::spin_loop();
                        s += 1;
                    }
                }

                let revoked_ok = if cpu1_off {
                    // SAFETY: CPU 1 is confirmed powered off via `PSCI AFFINITY_INFO`.
                    unsafe {
                        let slot = &mut *K6_IPC.0.get();
                        let ok = slot.as_mut().is_some_and(K6IpcState::revoke_and_verify);
                        *slot = None;
                        ok
                    }
                } else {
                    false
                };

                let freed_ok = if cpu1_off {
                    zero_scrub_frame(app_el1_stack_pa);
                    zero_scrub_frame(drv_el1_stack_pa);
                    zero_scrub_frame(cpu1_el2_stack_pa);
                    zero_scrub_frame(buf_pa);
                    zero_scrub_frame(ring_pa);
                    zero_scrub_frame(queues_pa);
                    zero_scrub_frame(strtab_pa);
                    alloc.free_frame(app_el1_stack_pa)
                        && alloc.free_frame(drv_el1_stack_pa)
                        && alloc.free_frame(cpu1_el2_stack_pa)
                        && alloc.free_frame(buf_pa)
                        && alloc.free_frame(ring_pa)
                        && alloc.free_frame(queues_pa)
                        && alloc.free_frame(strtab_pa)
                } else {
                    false
                };

                let all_ok = online_ok
                    && cpu1_off
                    && drv_ok
                    && app_ok
                    && drv_irq == K28_MSIX_SPI
                    && app_irq == K29_IPI_SGI_ID
                    && K28_MSIX_FWD_SEEN.load(Ordering::SeqCst)
                    && !K24_PCIE_IRQ_FWD_SEEN.load(Ordering::SeqCst)
                    && K29_APP_IPI_FWD_SEEN.load(Ordering::SeqCst)
                    && K29_APP_LR_CLEAN.load(Ordering::SeqCst)
                    && K29_BAR_ISO_FAULT_SEEN.load(Ordering::SeqCst)
                    && gich_lr_state(lr0_drv) == 0
                    && ev_prod == 0
                    && gerr_active == 0
                    && buf_nonzero
                    && revoked_ok
                    && freed_ok;
                if all_ok {
                    drv_app_smp = 2;
                    ipi_wake = app_irq;
                    xvm_dma = K23_RNG_DMA_LEN;
                    bar_iso_ok = true;
                }
            }
        }
        (drv_app_smp, ipi_wake, xvm_dma, bar_iso_ok)
    }

    fn k30_init_virtio_rng_iova(common_base: usize, ring_iova: u64) -> Option<u16> {
        // SAFETY: `common_base` is mapped Device-nGnRnE inside `BAR4` (`0x1000_0000`).
        unsafe {
            write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
            let st0 = read_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *const u8);
            let st_drv = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER;
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8,
                VIRTIO_STATUS_ACKNOWLEDGE,
            );
            write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, st_drv);
            write_volatile((common_base + VIRTIO_PCI_COMMON_DFSELECT) as *mut u32, 1);
            let df1 = read_volatile((common_base + VIRTIO_PCI_COMMON_DF) as *const u32);
            let req_f1 = VIRTIO_F_VERSION_1_WORD1_BIT | VIRTIO_F_ACCESS_PLATFORM_WORD1_BIT;
            write_volatile((common_base + VIRTIO_PCI_COMMON_GFSELECT) as *mut u32, 0);
            write_volatile((common_base + VIRTIO_PCI_COMMON_GF) as *mut u32, 0);
            write_volatile((common_base + VIRTIO_PCI_COMMON_GFSELECT) as *mut u32, 1);
            write_volatile((common_base + VIRTIO_PCI_COMMON_GF) as *mut u32, req_f1);
            let st_feat = st_drv | VIRTIO_STATUS_FEATURES_OK;
            write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, st_feat);
            let feat_rb = read_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *const u8);
            write_volatile((common_base + VIRTIO_PCI_COMMON_Q_SELECT) as *mut u16, 0);
            let max_q = read_volatile((common_base + VIRTIO_PCI_COMMON_Q_SIZE) as *const u16);
            if st0 != 0
                || (df1 & req_f1) != req_f1
                || (feat_rb & VIRTIO_STATUS_FEATURES_OK) == 0
                || max_q < K23_VIRTQ_SIZE
            {
                return None;
            }
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_SIZE) as *mut u16,
                K23_VIRTQ_SIZE,
            );
            let q_notify_off =
                read_volatile((common_base + VIRTIO_PCI_COMMON_Q_NOTIFY_OFF) as *const u16);
            let desc_iova = ring_iova;
            let avail_iova = ring_iova + 0x100;
            let used_iova = ring_iova + 0x200;
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_DESCLO) as *mut u32,
                desc_iova as u32,
            );
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_DESCHI) as *mut u32,
                (desc_iova >> 32) as u32,
            );
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_AVAILLO) as *mut u32,
                avail_iova as u32,
            );
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_AVAILHI) as *mut u32,
                (avail_iova >> 32) as u32,
            );
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_USEDLO) as *mut u32,
                used_iova as u32,
            );
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_Q_USEDHI) as *mut u32,
                (used_iova >> 32) as u32,
            );
            write_volatile((common_base + VIRTIO_PCI_COMMON_Q_ENABLE) as *mut u16, 1);
            write_volatile(
                (common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8,
                st_feat | VIRTIO_STATUS_DRIVER_OK,
            );
            core::arch::asm!("dsb sy", options(nomem, nostack));
            Some(q_notify_off)
        }
    }

    fn run_k30_smmu_s1_and_gerror_test() -> (u32, u8, u32, bool) {
        let mut rng_dev: Option<(u8, u32)> = None;
        for dev in 0u8..32u8 {
            let Some(vd) = pcie_read32(0, dev, 0, 0) else {
                continue;
            };
            let vendor = (vd & 0xFFFF) as u16;
            let device = (vd >> 16) as u16;
            if vendor == 0xFFFF {
                continue;
            }
            if is_virtio_rng_pci(vendor, device) {
                rng_dev = Some((dev, pcie_requester_id(0, dev, 0)));
                break;
            }
        }
        let Some((dev, sid)) = rng_dev else {
            return (0, 0, 0, false);
        };
        if (sid as usize) >= SMMU_STE_COUNT {
            return (0, 0, 0, false);
        }
        let Some(caps) = discover_virtio_pci_caps(dev) else {
            return (0, 0, 0, false);
        };
        let (Some(common_loc), Some(_notify_loc)) = (caps.common, caps.notify) else {
            return (0, 0, 0, false);
        };
        let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
        if !program_pci_bar32(dev, common_loc.bar, PCIE_MMIO_BAR_BASE) {
            return (0, 0, 0, false);
        }

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, 0, 0, false);
        };
        let (Some(strtab_pa), Some(cd_pa), Some(queues_pa), Some(ring_pa), Some(buf_pa)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (0, 0, 0, false);
        };
        zero_scrub_frame(strtab_pa);
        zero_scrub_frame(cd_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(buf_pa);

        let spec = K30SmmuS1Spec {
            l2_pa: L2_DOM_A.0.get() as u64,
            l3_pa: L3_DOM_A.0.get() as u64,
            ring_pa: ring_pa as u64,
            buf_pa: buf_pa as u64,
        };
        // SAFETY: Single-core `EL2` exclusively owns `L1_DOM_A`, `L2_DOM_A`, and `L3_DOM_A`.
        let s1_ok = unsafe {
            build_stage1_smmu_dma_iova(
                spec,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
            )
        };
        let cd = SmmuCd::stage1_4k(K30_SMMU_ASID, L1_DOM_A.0.get() as u64);
        let s1_ste = SmmuSte::stage1(cd_pa as u64);
        let strtab_base = smmu_strtab_base(strtab_pa as u64);
        let cmdq_base = smmu_queue_base(queues_pa as u64, SMMU_QUEUE_LOG2SIZE);
        let eventq_base = smmu_queue_base((queues_pa + 0x400) as u64, SMMU_QUEUE_LOG2SIZE);
        let (Some(cd), Some(s1_ste), Some(strtab_base), Some(cmdq_base), Some(eventq_base)) =
            (cd, s1_ste, strtab_base, cmdq_base, eventq_base)
        else {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(cd_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(cd_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (0, 0, 0, false);
        };
        if !s1_ok {
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(cd_pa);
            zero_scrub_frame(strtab_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(cd_pa);
            let _ = alloc.free_frame(strtab_pa);
            return (0, 0, 0, false);
        }

        // SAFETY: `cd_pa` holds one `64`-byte `SmmuCd`; `strtab_pa` holds `64` `SmmuSte` entries.
        unsafe {
            write_volatile(cd_pa as *mut SmmuCd, cd);
            for idx in 0..SMMU_STE_COUNT {
                let entry = if idx == sid as usize {
                    s1_ste
                } else {
                    SmmuSte::abort()
                };
                write_volatile((strtab_pa + idx * 64) as *mut SmmuSte, entry);
            }
            core::arch::asm!("dsb ish", options(nomem, nostack));
        }

        // SAFETY: Arm `SMMUv3` fail-closed with Stage-1 `CD` `STE` and wired IRQ enables.
        let smmu_en = unsafe {
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile(
                (SMMU_BASE + SMMU_GBPA) as *mut u32,
                SMMU_GBPA_UPDATE | SMMU_GBPA_ABORT,
            );
            spins = 0;
            let mut gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
            while (gbpa & SMMU_GBPA_UPDATE) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
                spins += 1;
            }
            let gbpa_ok = (gbpa & SMMU_GBPA_UPDATE) == 0 && (gbpa & SMMU_GBPA_ABORT) != 0;

            write_volatile((SMMU_BASE + SMMU_CR1) as *mut u32, SMMU_CR1_ISH_WB);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE) as *mut u64, strtab_base);
            write_volatile(
                (SMMU_BASE + SMMU_STRTAB_BASE_CFG) as *mut u32,
                SMMU_STRTAB_LOG2SIZE,
            );
            write_volatile((SMMU_BASE + SMMU_CMDQ_BASE) as *mut u64, cmdq_base);
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_BASE) as *mut u64, eventq_base);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, SMMU_CR0_ENABLE_MASK);
            spins = 0;
            let mut ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (ack & SMMU_CR0_ENABLE_MASK) != SMMU_CR0_ENABLE_MASK && spins < 1_000_000 {
                core::hint::spin_loop();
                ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            let en_ok = (ack & SMMU_CR0_ENABLE_MASK) == SMMU_CR0_ENABLE_MASK;

            write_volatile((SMMU_BASE + SMMU_IRQ_CTRL) as *mut u32, SMMU_IRQ_CTRL_MASK);
            spins = 0;
            let mut iack = read_volatile((SMMU_BASE + SMMU_IRQ_CTRLACK) as *const u32);
            while !smmu_irq_ctrl_acked(iack, SMMU_IRQ_CTRL_MASK) && spins < 1_000_000 {
                core::hint::spin_loop();
                iack = read_volatile((SMMU_BASE + SMMU_IRQ_CTRLACK) as *const u32);
                spins += 1;
            }
            gbpa_ok && en_ok && smmu_irq_ctrl_acked(iack, SMMU_IRQ_CTRL_MASK)
        };

        let mut cmdq_prod = 0u32;
        let bind_ok = smmu_en
            && smmu_submit_cmds(
                queues_pa,
                &mut cmdq_prod,
                &[
                    SmmuCmd::cfgi_ste(sid),
                    SmmuCmd::cfgi_cd(sid),
                    SmmuCmd::tlbi_nh_asid(K30_SMMU_ASID),
                    SmmuCmd::sync_none(),
                ],
            );

        let mut s1_dma = 0u32;
        let mut s1_fault = 0u8;
        let mut gerr_irq = 0u32;
        let mut cmdq_rec_ok = false;

        // Proof A & B: Non-identity Stage-1 IOVA DMA (`32 B`) and Stage-1 (`S2=0`) fault.
        if bind_ok
            && pcie_write32(
                0,
                dev,
                0,
                PCI_CMD_OFFSET,
                (PCI_CMD_MEM_BIT | PCI_CMD_BME_BIT) as u32,
            )
        {
            let common_base = (PCIE_MMIO_BAR_BASE as usize) + (common_loc.offset as usize);
            if let Some(q_notify_off) = k30_init_virtio_rng_iova(common_base, K30_S1_RING_IOVA)
                && let Some(notify_off) = caps.notify_offset(q_notify_off)
            {
                let notify_addr = (PCIE_MMIO_BAR_BASE as usize) + (notify_off as usize);
                // SAFETY: `K30_S1_RING_IOVA` and `K30_S1_BUF_IOVA` translate to `ring_pa` and
                // `buf_pa` via `SmmuCd` (`ASID 7`) in `L1_DOM_A`.
                let proof_a_ok = unsafe {
                    write_volatile(
                        ring_pa as *mut VirtqDesc,
                        VirtqDesc {
                            addr: K30_S1_BUF_IOVA,
                            len: K23_RNG_DMA_LEN,
                            flags: VIRTQ_DESC_F_WRITE,
                            next: 0,
                        },
                    );
                    write_volatile((ring_pa + 0x104) as *mut u16, 0);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile((ring_pa + 0x102) as *mut u16, 1);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile(notify_addr as *mut u16, 0);

                    let ready = rng_dma_used(ring_pa);
                    let used = read_volatile((ring_pa + 0x204) as *const VirtqUsedElem);
                    let mut nonzero = false;
                    for idx in 0..(K23_RNG_DMA_LEN as usize) {
                        if read_volatile((buf_pa + idx) as *const u8) != 0 {
                            nonzero = true;
                        }
                    }
                    let ev_before = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    ready
                        && used.id == 0
                        && used.len == K23_RNG_DMA_LEN
                        && nonzero
                        && ev_before == 0
                };
                if proof_a_ok {
                    s1_dma = K23_RNG_DMA_LEN;
                }

                // SAFETY: `K30_S1_UNMAPPED_IOVA` is unmapped in `L3_DOM_A`, so `SMMUv3` must
                // record a Stage-1 (`S2 = 0`) `F_TRANSLATION` (`16`) event in `EVENTQ`.
                let (ev_prod, ev0) = unsafe {
                    write_volatile(
                        (ring_pa + 16) as *mut VirtqDesc,
                        VirtqDesc {
                            addr: K30_S1_UNMAPPED_IOVA,
                            len: K26_FAULT_DMA_LEN,
                            flags: VIRTQ_DESC_F_WRITE,
                            next: 0,
                        },
                    );
                    write_volatile((ring_pa + 0x106) as *mut u16, 1);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile((ring_pa + 0x102) as *mut u16, 2);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile(notify_addr as *mut u16, 0);

                    let mut spins = 0u32;
                    let mut evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    while smmu_cmdq_cons_index(evp, SMMU_QUEUE_LOG2SIZE) == 0 && spins < 2_000_000 {
                        core::arch::asm!("dsb ish", options(nomem, nostack));
                        core::hint::spin_loop();
                        evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        spins += 1;
                    }
                    for _ in 0..4096 {
                        core::hint::spin_loop();
                    }
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                    evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    let ev = read_volatile((queues_pa + 0x400) as *const SmmuEvent);
                    write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, evp);
                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    (evp, ev)
                };
                if smmu_cmdq_cons_index(ev_prod, SMMU_QUEUE_LOG2SIZE) != 0
                    && ev0.code() == SMMU_EVT_F_TRANSLATION
                    && ev0.stream_id() == sid
                    && !ev0.is_stage2()
                    && ev0.input_addr() == K30_S1_UNMAPPED_IOVA
                {
                    s1_fault = ev0.code();
                }
            }
            let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
        }

        // Proof C: Inject `SmmuCmd::illegal()`, catch wired `SPI 109`, recover `CMDQ` live.
        if bind_ok {
            K30_GERROR_IRQ_SEEN.store(false, Ordering::SeqCst);
            K30_GERROR_IRQ_ID.store(0, Ordering::SeqCst);
            K30_GERROR_ACTIVE.store(0, Ordering::SeqCst);
            let bad_slot = smmu_queue_slot(cmdq_prod, SMMU_QUEUE_LOG2SIZE);
            // SAFETY: Enable edge-triggered `SPI 109` (`gerror`), set `HCR_EL2.IMO`, unmask
            // `EL2` IRQs, and push an illegal opcode into `CMDQ`.
            unsafe {
                write_volatile((GICD_BASE + GICD_ICPENDR3) as *mut u32, SMMU_GERROR_IRQ_BIT);
                write_volatile((GICD_BASE + GICD_IPRIORITYR27) as *mut u32, 0x8080_8080);
                write_volatile((GICD_BASE + GICD_ITARGETSR27) as *mut u32, 0x0101_0101);
                let cfg = read_volatile((GICD_BASE + GICD_ICFGR6) as *const u32);
                write_volatile(
                    (GICD_BASE + GICD_ICFGR6) as *mut u32,
                    cfg | SMMU_GERROR_ICFGR_EDGE_BIT,
                );
                write_volatile(
                    (GICD_BASE + GICD_ISENABLER3) as *mut u32,
                    SMMU_GERROR_IRQ_BIT,
                );
                write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
                write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
                write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
                let mut hcr: u64;
                core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                hcr |= HCR_EL2_IMO;
                core::arch::asm!(
                    "msr hcr_el2, {h}",
                    "isb",
                    "msr daifclr, #2",
                    "isb",
                    h = in(reg) hcr,
                    options(nomem, nostack),
                );
                write_volatile(
                    (queues_pa + bad_slot * 16) as *mut SmmuCmd,
                    SmmuCmd::illegal(),
                );
                cmdq_prod = cmdq_prod.wrapping_add(1);
                core::arch::asm!("dsb sy", options(nomem, nostack));
                write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, cmdq_prod);
            }
            let mut spins = 0u32;
            while !K30_GERROR_IRQ_SEEN.load(Ordering::SeqCst) && spins < 1_000_000 {
                core::hint::spin_loop();
                spins += 1;
            }
            // SAFETY: Re-mask `EL2` IRQs, clear `HCR_EL2.IMO`, disarm `SPI 109`, inspect error
            // registers, overwrite the bad slot with `CMD_SYNC`, and acknowledge `SMMU_GERRORN`.
            let gerr_ok = unsafe {
                let mut hcr: u64;
                core::arch::asm!("msr daifset, #2", "isb", options(nomem, nostack));
                core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                hcr &= !HCR_EL2_IMO;
                core::arch::asm!(
                    "msr hcr_el2, {h}",
                    "isb",
                    h = in(reg) hcr,
                    options(nomem, nostack),
                );
                write_volatile(
                    (GICD_BASE + GICD_ICENABLER3) as *mut u32,
                    SMMU_GERROR_IRQ_BIT,
                );
                write_volatile((GICD_BASE + GICD_ICPENDR3) as *mut u32, SMMU_GERROR_IRQ_BIT);
                let ce = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
                let ge = read_volatile((SMMU_BASE + SMMU_GERROR) as *const u32);
                let irq_ok = K30_GERROR_IRQ_SEEN.load(Ordering::SeqCst)
                    && K30_GERROR_IRQ_ID.load(Ordering::SeqCst) == SMMU_GERROR_IRQ
                    && (K30_GERROR_ACTIVE.load(Ordering::SeqCst) & SMMU_GERROR_CMDQ_ERR) != 0
                    && smmu_cmdq_cerror(ce) == SMMU_CERROR_ILL;
                let fix_slot = smmu_queue_slot(ce, SMMU_QUEUE_LOG2SIZE);
                write_volatile(
                    (queues_pa + fix_slot * 16) as *mut SmmuCmd,
                    SmmuCmd::sync_none(),
                );
                core::arch::asm!("dsb sy", options(nomem, nostack));
                write_volatile((SMMU_BASE + SMMU_GERRORN) as *mut u32, ge);
                core::arch::asm!("dsb sy", options(nomem, nostack));
                irq_ok
            };
            // SAFETY: Wait for the repaired `CMD_SYNC` slot to consume, then enqueue follow-up
            // `TLBI_NH_ASID` + `CMD_SYNC` and verify `CMDQ_CONS` advances with zero active `GERROR`.
            let (repaired_consumed, resumed_consumed, ge_fin, gn_fin) = unsafe {
                let target1 = smmu_cmdq_cons_index(cmdq_prod, SMMU_QUEUE_LOG2SIZE);
                let mut spins = 0u32;
                let mut c = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
                while smmu_cmdq_cons_index(c, SMMU_QUEUE_LOG2SIZE) != target1 && spins < 1_000_000 {
                    core::hint::spin_loop();
                    c = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
                    spins += 1;
                }
                let rep_ok = smmu_cmdq_cons_index(c, SMMU_QUEUE_LOG2SIZE) == target1;

                let slot_a = smmu_queue_slot(cmdq_prod, SMMU_QUEUE_LOG2SIZE);
                let slot_b = smmu_queue_slot(cmdq_prod.wrapping_add(1), SMMU_QUEUE_LOG2SIZE);
                write_volatile(
                    (queues_pa + slot_a * 16) as *mut SmmuCmd,
                    SmmuCmd::tlbi_nh_asid(K30_SMMU_ASID),
                );
                write_volatile(
                    (queues_pa + slot_b * 16) as *mut SmmuCmd,
                    SmmuCmd::sync_none(),
                );
                cmdq_prod = cmdq_prod.wrapping_add(2);
                core::arch::asm!("dsb sy", options(nomem, nostack));
                write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, cmdq_prod);

                let target2 = smmu_cmdq_cons_index(cmdq_prod, SMMU_QUEUE_LOG2SIZE);
                spins = 0;
                c = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
                while smmu_cmdq_cons_index(c, SMMU_QUEUE_LOG2SIZE) != target2 && spins < 1_000_000 {
                    core::hint::spin_loop();
                    c = read_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *const u32);
                    spins += 1;
                }
                let res_ok = smmu_cmdq_cons_index(c, SMMU_QUEUE_LOG2SIZE) == target2;
                let ge = read_volatile((SMMU_BASE + SMMU_GERROR) as *const u32);
                let gn = read_volatile((SMMU_BASE + SMMU_GERRORN) as *const u32);
                (rep_ok, res_ok, ge, gn)
            };
            if gerr_ok {
                gerr_irq = K30_GERROR_IRQ_ID.load(Ordering::SeqCst);
            }
            cmdq_rec_ok = gerr_ok
                && repaired_consumed
                && resumed_consumed
                && smmu_gerror_active(ge_fin, gn_fin) == 0;
        }

        // SAFETY: Disable wired IRQs and `SMMUv3` before freeing frames.
        unsafe {
            write_volatile((SMMU_BASE + SMMU_IRQ_CTRL) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_IRQ_CTRLACK) as *const u32) & SMMU_IRQ_CTRL_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            spins = 0;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
        }

        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(cd_pa);
        zero_scrub_frame(strtab_pa);
        let freed_ok = alloc.free_frame(buf_pa)
            && alloc.free_frame(ring_pa)
            && alloc.free_frame(queues_pa)
            && alloc.free_frame(cd_pa)
            && alloc.free_frame(strtab_pa);
        if !freed_ok {
            return (0, 0, 0, false);
        }
        (s1_dma, s1_fault, gerr_irq, cmdq_rec_ok)
    }

    fn run_k31_smmu_2lvl_tlbi_va_asid_switch_test() -> (bool, u8, u16, u32) {
        let mut rng_dev: Option<(u8, u32)> = None;
        for dev in 0u8..32u8 {
            let Some(vd) = pcie_read32(0, dev, 0, 0) else {
                continue;
            };
            let vendor = (vd & 0xFFFF) as u16;
            let device = (vd >> 16) as u16;
            if vendor == 0xFFFF {
                continue;
            }
            if is_virtio_rng_pci(vendor, device) {
                rng_dev = Some((dev, pcie_requester_id(0, dev, 0)));
                break;
            }
        }
        let Some((dev, sid)) = rng_dev else {
            return (false, 0, 0, 0);
        };
        if (sid as usize) >= SMMU_STE_COUNT {
            return (false, 0, 0, 0);
        }
        // SAFETY: `SMMU_BASE + SMMU_IDR0` is mapped Device-nGnRnE in `EL2` Stage-1 `L1[0]`.
        let idr0 = unsafe { read_volatile((SMMU_BASE + SMMU_IDR0) as *const u32) };
        if !smmu_supports_2level_strtab(idr0) {
            return (false, 0, 0, 0);
        }
        let Some(caps) = discover_virtio_pci_caps(dev) else {
            return (false, 0, 0, 0);
        };
        let (Some(common_loc), Some(_notify_loc)) = (caps.common, caps.notify) else {
            return (false, 0, 0, 0);
        };
        let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
        if !program_pci_bar32(dev, common_loc.bar, PCIE_MMIO_BAR_BASE) {
            return (false, 0, 0, 0);
        }

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, 0, 0, 0);
        };
        let (
            Some(l1_strtab_pa),
            Some(l2_strtab_pa),
            Some(cd_pa),
            Some(queues_pa),
            Some(ring_pa),
            Some(buf_pa),
            Some(buf2_pa),
        ) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        )
        else {
            return (false, 0, 0, 0);
        };
        zero_scrub_frame(l1_strtab_pa);
        zero_scrub_frame(l2_strtab_pa);
        zero_scrub_frame(cd_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(buf_pa);
        zero_scrub_frame(buf2_pa);

        let spec_a = K30SmmuS1Spec {
            l2_pa: L2_DOM_A.0.get() as u64,
            l3_pa: L3_DOM_A.0.get() as u64,
            ring_pa: ring_pa as u64,
            buf_pa: buf_pa as u64,
        };
        let spec_b = K31SmmuS1Spec {
            l2_pa: L2_DOM_B.0.get() as u64,
            l3_pa: L3_DOM_B.0.get() as u64,
            ring_iova: K30_S1_RING_IOVA,
            ring_pa: ring_pa as u64,
            buf_iova: K31_S1_BUF2_IOVA,
            buf_pa: buf2_pa as u64,
        };
        // SAFETY: Single-core `EL2` exclusively owns `L1/L2/L3_DOM_A` and `L1/L2/L3_DOM_B`.
        let maps_ok = unsafe {
            build_stage1_smmu_dma_iova(
                spec_a,
                &mut *L1_DOM_A.0.get(),
                &mut *L2_DOM_A.0.get(),
                &mut *L3_DOM_A.0.get(),
            ) && build_stage1_smmu_dma_iova_pair(
                spec_b,
                &mut *L1_DOM_B.0.get(),
                &mut *L2_DOM_B.0.get(),
                &mut *L3_DOM_B.0.get(),
            )
        };
        let cd_a = SmmuCd::stage1_4k(K30_SMMU_ASID, L1_DOM_A.0.get() as u64);
        let cd_b = SmmuCd::stage1_4k(K31_SMMU_ASID_B, L1_DOM_B.0.get() as u64);
        let s1_ste = SmmuSte::stage1(cd_pa as u64);
        let l1std0 = smmu_l1std_valid(l2_strtab_pa as u64, K31_L1STD_SPAN_64);
        let strtab_cfg = smmu_strtab_cfg_2level(K31_STRTAB_LOG2SIZE, SMMU_STRTAB_SPLIT_6);
        let strtab_base = smmu_strtab_base(l1_strtab_pa as u64);
        let cmdq_base = smmu_queue_base(queues_pa as u64, SMMU_QUEUE_LOG2SIZE);
        let eventq_base = smmu_queue_base((queues_pa + 0x400) as u64, SMMU_QUEUE_LOG2SIZE);
        let (
            Some(cd_a),
            Some(cd_b),
            Some(s1_ste),
            Some(l1std0),
            Some(strtab_cfg),
            Some(strtab_base),
            Some(cmdq_base),
            Some(eventq_base),
        ) = (
            cd_a,
            cd_b,
            s1_ste,
            l1std0,
            strtab_cfg,
            strtab_base,
            cmdq_base,
            eventq_base,
        )
        else {
            zero_scrub_frame(buf2_pa);
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(cd_pa);
            zero_scrub_frame(l2_strtab_pa);
            zero_scrub_frame(l1_strtab_pa);
            let _ = alloc.free_frame(buf2_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(cd_pa);
            let _ = alloc.free_frame(l2_strtab_pa);
            let _ = alloc.free_frame(l1_strtab_pa);
            return (false, 0, 0, 0);
        };
        if !maps_ok {
            zero_scrub_frame(buf2_pa);
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(queues_pa);
            zero_scrub_frame(cd_pa);
            zero_scrub_frame(l2_strtab_pa);
            zero_scrub_frame(l1_strtab_pa);
            let _ = alloc.free_frame(buf2_pa);
            let _ = alloc.free_frame(buf_pa);
            let _ = alloc.free_frame(ring_pa);
            let _ = alloc.free_frame(queues_pa);
            let _ = alloc.free_frame(cd_pa);
            let _ = alloc.free_frame(l2_strtab_pa);
            let _ = alloc.free_frame(l1_strtab_pa);
            return (false, 0, 0, 0);
        }

        // SAFETY: `cd_pa` holds one `64`-byte `SmmuCd`; `l2_strtab_pa` holds `64` `SmmuSte`
        // entries; `l1_strtab_pa` holds `4` `8`-byte `L1STD` descriptors (`L1STD[1..4]` zero).
        unsafe {
            write_volatile(cd_pa as *mut SmmuCd, cd_a);
            for idx in 0..SMMU_STE_COUNT {
                let entry = if idx == sid as usize {
                    s1_ste
                } else {
                    SmmuSte::abort()
                };
                write_volatile((l2_strtab_pa + idx * 64) as *mut SmmuSte, entry);
            }
            write_volatile(l1_strtab_pa as *mut u64, l1std0);
            for idx in 1..4usize {
                write_volatile((l1_strtab_pa + idx * 8) as *mut u64, 0u64);
            }
            core::arch::asm!("dsb ish", options(nomem, nostack));
        }

        // SAFETY: Arm `SMMUv3` fail-closed with a 2-level Stream Table (`FMT = 0b01`).
        let smmu_en = unsafe {
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
            write_volatile(
                (SMMU_BASE + SMMU_GBPA) as *mut u32,
                SMMU_GBPA_UPDATE | SMMU_GBPA_ABORT,
            );
            spins = 0;
            let mut gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
            while (gbpa & SMMU_GBPA_UPDATE) != 0 && spins < 1_000_000 {
                core::hint::spin_loop();
                gbpa = read_volatile((SMMU_BASE + SMMU_GBPA) as *const u32);
                spins += 1;
            }
            let gbpa_ok = (gbpa & SMMU_GBPA_UPDATE) == 0 && (gbpa & SMMU_GBPA_ABORT) != 0;

            write_volatile((SMMU_BASE + SMMU_CR1) as *mut u32, SMMU_CR1_ISH_WB);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE) as *mut u64, strtab_base);
            write_volatile((SMMU_BASE + SMMU_STRTAB_BASE_CFG) as *mut u32, strtab_cfg);
            write_volatile((SMMU_BASE + SMMU_CMDQ_BASE) as *mut u64, cmdq_base);
            write_volatile((SMMU_BASE + SMMU_CMDQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_CMDQ_CONS) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_BASE) as *mut u64, eventq_base);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *mut u32, 0);
            write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));

            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, SMMU_CR0_ENABLE_MASK);
            spins = 0;
            let mut ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
            while (ack & SMMU_CR0_ENABLE_MASK) != SMMU_CR0_ENABLE_MASK && spins < 1_000_000 {
                core::hint::spin_loop();
                ack = read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32);
                spins += 1;
            }
            gbpa_ok && (ack & SMMU_CR0_ENABLE_MASK) == SMMU_CR0_ENABLE_MASK
        };

        let mut cmdq_prod = 0u32;
        let bind_ok = smmu_en
            && smmu_submit_cmds(
                queues_pa,
                &mut cmdq_prod,
                &[
                    SmmuCmd::cfgi_all(),
                    SmmuCmd::cfgi_cd(sid),
                    SmmuCmd::tlbi_nsnh_all(),
                    SmmuCmd::sync_none(),
                ],
            );

        let mut strtab_2lvl_ok = false;
        let mut tlbi_va_fault = 0u8;
        let mut asid_sw = 0u16;
        let mut s1_dma2 = 0u32;

        if bind_ok
            && pcie_write32(
                0,
                dev,
                0,
                PCI_CMD_OFFSET,
                (PCI_CMD_MEM_BIT | PCI_CMD_BME_BIT) as u32,
            )
        {
            let common_base = (PCIE_MMIO_BAR_BASE as usize) + (common_loc.offset as usize);
            if let Some(q_notify_off) = k30_init_virtio_rng_iova(common_base, K30_S1_RING_IOVA)
                && let Some(notify_off) = caps.notify_offset(q_notify_off)
            {
                let notify_addr = (PCIE_MMIO_BAR_BASE as usize) + (notify_off as usize);
                // Proof A: 2-level STRTAB + `ASID 7` `32`-byte DMA warming IOTLB.
                // SAFETY: `K30_S1_RING_IOVA` and `K30_S1_BUF_IOVA` translate through `L1STD[0]`
                // and `cd_a` (`ASID 7`).
                let proof_a_ok = unsafe {
                    write_volatile(
                        ring_pa as *mut VirtqDesc,
                        VirtqDesc {
                            addr: K30_S1_BUF_IOVA,
                            len: K23_RNG_DMA_LEN,
                            flags: VIRTQ_DESC_F_WRITE,
                            next: 0,
                        },
                    );
                    write_volatile((ring_pa + 0x104) as *mut u16, 0);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile((ring_pa + 0x102) as *mut u16, 1);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile(notify_addr as *mut u16, 0);

                    let ready = rng_dma_used(ring_pa);
                    let used = read_volatile((ring_pa + 0x204) as *const VirtqUsedElem);
                    let mut nonzero = false;
                    for idx in 0..(K23_RNG_DMA_LEN as usize) {
                        if read_volatile((buf_pa + idx) as *const u8) != 0 {
                            nonzero = true;
                        }
                    }
                    let ev_before = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    ready
                        && used.id == 0
                        && used.len == K23_RNG_DMA_LEN
                        && nonzero
                        && ev_before == 0
                };
                if proof_a_ok {
                    strtab_2lvl_ok = true;
                }

                // Proof B: Unmap only `K30_S1_BUF_IOVA`, run `CMD_TLBI_NH_VA`, verify fault and zero DMA write.
                let rev_idx = (K30_S1_BUF_IOVA / PAGE_SIZE as u64) as usize;
                // SAFETY: Single-core `EL2` owns `L3_DOM_A`; unmap `K30_S1_BUF_IOVA` only so
                // `K30_S1_RING_IOVA` stays mapped while `CMD_TLBI_NH_VA` revokes the buffer page.
                unsafe {
                    (*L3_DOM_A.0.get()).0[rev_idx] = 0;
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                }
                let tlbi_ok = smmu_submit_cmds(
                    queues_pa,
                    &mut cmdq_prod,
                    &[
                        SmmuCmd::tlbi_nh_va(K30_SMMU_ASID, K30_S1_BUF_IOVA, true),
                        SmmuCmd::sync_none(),
                    ],
                );
                zero_scrub_frame(buf_pa);
                // SAFETY: Publish scrubbed `buf_pa`, then submit DMA to the revoked `IOVA`.
                let (ev_prod, ev0, buf_still_zero) = unsafe {
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile(
                        (ring_pa + 16) as *mut VirtqDesc,
                        VirtqDesc {
                            addr: K30_S1_BUF_IOVA,
                            len: K26_FAULT_DMA_LEN,
                            flags: VIRTQ_DESC_F_WRITE,
                            next: 0,
                        },
                    );
                    write_volatile((ring_pa + 0x106) as *mut u16, 1);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile((ring_pa + 0x102) as *mut u16, 2);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    write_volatile(notify_addr as *mut u16, 0);

                    let mut spins = 0u32;
                    let mut evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    while smmu_cmdq_cons_index(evp, SMMU_QUEUE_LOG2SIZE) == 0 && spins < 2_000_000 {
                        core::arch::asm!("dsb ish", options(nomem, nostack));
                        core::hint::spin_loop();
                        evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        spins += 1;
                    }
                    for _ in 0..4096 {
                        core::hint::spin_loop();
                    }
                    core::arch::asm!("dsb ish", options(nomem, nostack));
                    evp = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                    let ev = read_volatile((queues_pa + 0x400) as *const SmmuEvent);
                    let mut all_zero = true;
                    for idx in 0..(K23_RNG_DMA_LEN as usize) {
                        if read_volatile((buf_pa + idx) as *const u8) != 0 {
                            all_zero = false;
                        }
                    }
                    write_volatile((SMMU_BASE + SMMU_EVENTQ_CONS) as *mut u32, evp);
                    write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                    core::arch::asm!("dsb sy", options(nomem, nostack));
                    (evp, ev, all_zero)
                };
                if tlbi_ok
                    && smmu_cmdq_cons_index(ev_prod, SMMU_QUEUE_LOG2SIZE) != 0
                    && ev0.code() == SMMU_EVT_F_TRANSLATION
                    && ev0.stream_id() == sid
                    && !ev0.is_stage2()
                    && ev0.input_addr() == K30_S1_BUF_IOVA
                    && buf_still_zero
                {
                    tlbi_va_fault = ev0.code();
                }
            }
            let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);

            // Proof C: Live `ASID 7 -> ASID 9` Context Switch and fresh `32`-byte DMA into `buf2_pa`.
            zero_scrub_frame(ring_pa);
            zero_scrub_frame(buf_pa);
            zero_scrub_frame(buf2_pa);
            // SAFETY: Swap `cd_pa` to `cd_b` (`ASID 9`, `L1_DOM_B`) while device bus mastering is off.
            unsafe {
                write_volatile(cd_pa as *mut SmmuCd, cd_b);
                core::arch::asm!("dsb sy", options(nomem, nostack));
            }
            let switch_ok = smmu_submit_cmds(
                queues_pa,
                &mut cmdq_prod,
                &[
                    SmmuCmd::cfgi_cd(sid),
                    SmmuCmd::tlbi_nh_asid(K30_SMMU_ASID),
                    SmmuCmd::tlbi_nh_asid(K31_SMMU_ASID_B),
                    SmmuCmd::sync_none(),
                ],
            );
            // SAFETY: Sample `EVENTQ_PROD` before starting `ASID 9` DMA.
            let ev_prod_before =
                unsafe { read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32) };
            if switch_ok
                && pcie_write32(
                    0,
                    dev,
                    0,
                    PCI_CMD_OFFSET,
                    (PCI_CMD_MEM_BIT | PCI_CMD_BME_BIT) as u32,
                )
            {
                if let Some(q_notify_off) = k30_init_virtio_rng_iova(common_base, K30_S1_RING_IOVA)
                    && let Some(notify_off) = caps.notify_offset(q_notify_off)
                {
                    let notify_addr = (PCIE_MMIO_BAR_BASE as usize) + (notify_off as usize);
                    // SAFETY: `K30_S1_RING_IOVA -> ring_pa` and `K31_S1_BUF2_IOVA -> buf2_pa`
                    // under `cd_b` (`ASID 9`).
                    let proof_c_ok = unsafe {
                        write_volatile(
                            ring_pa as *mut VirtqDesc,
                            VirtqDesc {
                                addr: K31_S1_BUF2_IOVA,
                                len: K23_RNG_DMA_LEN,
                                flags: VIRTQ_DESC_F_WRITE,
                                next: 0,
                            },
                        );
                        write_volatile((ring_pa + 0x104) as *mut u16, 0);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        write_volatile((ring_pa + 0x102) as *mut u16, 1);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        write_volatile(notify_addr as *mut u16, 0);

                        let ready = rng_dma_used(ring_pa);
                        let used = read_volatile((ring_pa + 0x204) as *const VirtqUsedElem);
                        let mut buf2_nonzero = false;
                        let mut buf1_zero = true;
                        for idx in 0..(K23_RNG_DMA_LEN as usize) {
                            if read_volatile((buf2_pa + idx) as *const u8) != 0 {
                                buf2_nonzero = true;
                            }
                            if read_volatile((buf_pa + idx) as *const u8) != 0 {
                                buf1_zero = false;
                            }
                        }
                        let ev_after = read_volatile((SMMU_BASE + SMMU_EVENTQ_PROD) as *const u32);
                        let ge = read_volatile((SMMU_BASE + SMMU_GERROR) as *const u32);
                        let gn = read_volatile((SMMU_BASE + SMMU_GERRORN) as *const u32);
                        write_volatile((common_base + VIRTIO_PCI_COMMON_STATUS) as *mut u8, 0);
                        core::arch::asm!("dsb sy", options(nomem, nostack));
                        ready
                            && used.id == 0
                            && used.len == K23_RNG_DMA_LEN
                            && buf2_nonzero
                            && buf1_zero
                            && ev_after == ev_prod_before
                            && smmu_gerror_active(ge, gn) == 0
                    };
                    if proof_c_ok {
                        asid_sw = K31_SMMU_ASID_B;
                        s1_dma2 = K23_RNG_DMA_LEN;
                    }
                }
                let _ = pcie_write32(0, dev, 0, PCI_CMD_OFFSET, 0);
            }
        }

        // SAFETY: Disable `SMMUv3` before zero-scrubbing and freeing all `7` frames.
        unsafe {
            write_volatile((SMMU_BASE + SMMU_CR0) as *mut u32, 0);
            let mut spins = 0u32;
            while (read_volatile((SMMU_BASE + SMMU_CR0ACK) as *const u32) & SMMU_CR0_ENABLE_MASK)
                != 0
                && spins < 1_000_000
            {
                core::hint::spin_loop();
                spins += 1;
            }
        }

        zero_scrub_frame(buf2_pa);
        zero_scrub_frame(buf_pa);
        zero_scrub_frame(ring_pa);
        zero_scrub_frame(queues_pa);
        zero_scrub_frame(cd_pa);
        zero_scrub_frame(l2_strtab_pa);
        zero_scrub_frame(l1_strtab_pa);
        let freed_ok = alloc.free_frame(buf2_pa)
            && alloc.free_frame(buf_pa)
            && alloc.free_frame(ring_pa)
            && alloc.free_frame(queues_pa)
            && alloc.free_frame(cd_pa)
            && alloc.free_frame(l2_strtab_pa)
            && alloc.free_frame(l1_strtab_pa);
        if !freed_ok {
            return (false, 0, 0, 0);
        }
        (strtab_2lvl_ok, tlbi_va_fault, asid_sw, s1_dma2)
    }

    fn k32_arm_timer(ticks: u64) {
        // SAFETY: Programming `CNTHP` physical timer registers is valid at `EL2` on ARMv8.
        unsafe {
            core::arch::asm!(
                "msr cnthp_tval_el2, {ticks}",
                "msr cnthp_ctl_el2, {enable}",
                "isb",
                ticks = in(reg) ticks,
                enable = in(reg) 1u64,
                options(nomem, nostack),
            );
        }
    }

    fn k32_disarm_timer() {
        // SAFETY: Clearing `CNTHP_CTL_EL2` stops and deasserts the `EL2` physical timer line.
        unsafe {
            core::arch::asm!("msr cnthp_ctl_el2, xzr", "isb", options(nomem, nostack));
        }
    }

    fn k32_set_current_vcpu(idx: u32) {
        let slot = (idx as usize) & 1;
        K32_CUR_VCPU.store(slot as u32, Ordering::SeqCst);
        let ptr = K32_VCPUS[slot].0.get() as u64;
        // SAFETY: `TPIDR_EL2` is private to `EL2`; `K32_VCPUS[slot]` is static and 16-byte aligned.
        unsafe {
            core::arch::asm!(
                "msr tpidr_el2, {ptr}",
                "isb",
                ptr = in(reg) ptr,
                options(nomem, nostack),
            );
        }
    }

    /// Handles `CNTHP` `PPI 26` preemption ticks during K32 timeslice scheduling.
    ///
    /// Returns `0` to restore and `eret` to `TPIDR_EL2`, or `2` to return to `EL2`.
    #[unsafe(no_mangle)]
    pub extern "C" fn k32_irq_handler() -> u64 {
        // SAFETY: `GICC_IAR` is identity-mapped Device-nGnRnE MMIO on QEMU `virt`.
        let iar = unsafe { read_volatile((GICC_BASE + GICC_IAR) as *const u32) };
        let intid = iar & 0x03FF;
        k32_disarm_timer();
        if intid < mn_k::GIC_SPURIOUS_MIN {
            // SAFETY: Writing `iar` completes interrupt handling on `GICv2`.
            unsafe {
                write_volatile((GICC_BASE + GICC_EOIR) as *mut u32, iar);
            }
        }
        if intid != EL2_TIMER_PPI_INTID {
            K32_UNEXPECTED_TRAP.store(true, Ordering::SeqCst);
            return 2;
        }
        let cur = (K32_CUR_VCPU.load(Ordering::SeqCst) as usize) & 1;
        K32_TICK_COUNTS[cur].fetch_add(1, Ordering::SeqCst);
        let total = K32_TOTAL_TICKS.fetch_add(1, Ordering::SeqCst) + 1;
        let done_mask = K32_DONE_MASK.load(Ordering::SeqCst);
        if total >= K32_MAX_TICKS || done_mask == 0b11 {
            return 2;
        }
        let peer = cur ^ 1;
        let next = if (done_mask & (1u32 << peer)) == 0 {
            peer
        } else {
            cur
        };
        if next != cur {
            K32_SWITCHES.fetch_add(1, Ordering::SeqCst);
            k32_set_current_vcpu(next as u32);
        }
        k32_arm_timer(K32_QUANTUM_TICKS.load(Ordering::SeqCst));
        0
    }

    /// Handles synchronous Lower-EL traps during K32 timeslice scheduling.
    ///
    /// Returns `0` to restore and `eret` to `TPIDR_EL2`, or `2` to return to `EL2`.
    #[unsafe(no_mangle)]
    pub extern "C" fn k32_sync_handler(esr: u64, far: u64) -> u64 {
        let cur = (K32_CUR_VCPU.load(Ordering::SeqCst) as usize) & 1;
        if decode_esr_ec(esr) == ESR_EC_DABT_LOWER && far == K8_PRIVATE_IPA && cur == 1 {
            K32_VMID_ISO_FAULT.store(true, Ordering::SeqCst);
            // SAFETY: Single-core `EL2` exclusively owns `K32_VCPUS[1]` inside the sync handler.
            unsafe {
                (*K32_VCPUS[1].0.get()).elr_el2 += 4;
            }
            return 0;
        }
        // This K32-only poll precedes the destructive stack and memory checks.
        // Keep the timer armed. A voluntary exit never counts as a tick.
        if is_k7_hvc(esr, 0x320) {
            let extend = mn_k::k32_needs_tick(
                K32_TICK_COUNTS[cur].load(Ordering::SeqCst),
                K32_EXTENSIONS[cur].load(Ordering::SeqCst),
            );
            if extend {
                K32_EXTENSIONS[cur].fetch_add(1, Ordering::SeqCst);
            }
            // SAFETY: EL2 owns this stopped guest context. Only x9 carries the poll result.
            unsafe {
                (*K32_VCPUS[cur].0.get()).gprs[9] = u64::from(extend);
            }
            return 0;
        }
        if is_k7_hvc(esr, K32_HVC_VM_DONE) {
            // SAFETY: Single-core `EL2` exclusively owns `K32_VCPUS[cur]` inside the sync handler.
            let (ctx_ok, progress, secret_ok) = unsafe {
                let g = &(*K32_VCPUS[cur].0.get()).gprs;
                (g[0] == 1, g[1], g[2] == 1)
            };
            K32_VM_CTX_OK[cur].store(ctx_ok, Ordering::SeqCst);
            K32_VM_PROGRESS[cur].store(progress, Ordering::SeqCst);
            if cur == 0 {
                K32_VM_A_SECRET_OK.store(secret_ok, Ordering::SeqCst);
            }
            let done_mask = K32_DONE_MASK.fetch_or(1u32 << cur, Ordering::SeqCst) | (1u32 << cur);
            if done_mask == 0b11 {
                k32_disarm_timer();
                return 2;
            }
            let peer = cur ^ 1;
            K32_SWITCHES.fetch_add(1, Ordering::SeqCst);
            k32_set_current_vcpu(peer as u32);
            k32_arm_timer(K32_QUANTUM_TICKS.load(Ordering::SeqCst));
            return 0;
        }
        K32_UNEXPECTED_TRAP.store(true, Ordering::SeqCst);
        k32_disarm_timer();
        2
    }

    fn run_k32_preempt_sched_test() -> (usize, bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, false, false);
        };
        let (Some(stack_a_pa), Some(stack_b_pa)) = (alloc.alloc_frame(), alloc.alloc_frame())
        else {
            return (0, false, false, false);
        };
        zero_scrub_frame(stack_a_pa);
        zero_scrub_frame(stack_b_pa);

        // SAFETY: Single-core `EL2` rebuilds VMID 1 and VMID 2 Stage-2 tables for K32.
        let built = unsafe {
            build_stage2_vmid(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
                false,
            ) && build_stage2_vmid(
                &mut *L1_STAGE2_B.0.get(),
                &mut *L2_STAGE2_B.0.get(),
                L2_STAGE2_B.0.get() as u64,
                true,
            )
        };
        if !built {
            zero_scrub_frame(stack_b_pa);
            zero_scrub_frame(stack_a_pa);
            let _ = alloc.free_frame(stack_b_pa);
            let _ = alloc.free_frame(stack_a_pa);
            return (0, false, false, false);
        }

        // SAFETY: Sample `CNTFRQ_EL0` before initializing vCPU contexts.
        let freq: u64 = unsafe {
            let f: u64;
            core::arch::asm!("mrs {f}, cntfrq_el0", f = out(reg) f, options(nomem, nostack));
            f
        };
        let quantum = u64::from(timer_countdown_ticks(freq));
        let wait_ticks = quantum.saturating_mul(3);

        // SAFETY: Single-core `EL2` owns `K32_VCPUS` prior to calling `k32_enter_sched`.
        unsafe {
            *K32_VCPUS[0].0.get() = K32VCpuCtx::init_el1(
                (&raw const __k32_vm_a) as u64,
                (stack_a_pa + PAGE_SIZE) as u64,
                vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A),
                wait_ticks,
                K8_PRIVATE_IPA,
            );
            *K32_VCPUS[1].0.get() = K32VCpuCtx::init_el1(
                (&raw const __k32_vm_b) as u64,
                (stack_b_pa + PAGE_SIZE) as u64,
                vttbr_with_vmid(L1_STAGE2_B.0.get() as u64, K8_VMID_B),
                wait_ticks,
                K8_PRIVATE_IPA,
            );
        }

        K32_DONE_MASK.store(0, Ordering::SeqCst);
        K32_TICK_COUNTS[0].store(0, Ordering::SeqCst);
        K32_TICK_COUNTS[1].store(0, Ordering::SeqCst);
        K32_EXTENSIONS[0].store(0, Ordering::SeqCst);
        K32_EXTENSIONS[1].store(0, Ordering::SeqCst);
        K32_SWITCHES.store(0, Ordering::SeqCst);
        K32_TOTAL_TICKS.store(0, Ordering::SeqCst);
        K32_QUANTUM_TICKS.store(quantum, Ordering::SeqCst);
        K32_VMID_ISO_FAULT.store(false, Ordering::SeqCst);
        K32_VM_CTX_OK[0].store(false, Ordering::SeqCst);
        K32_VM_CTX_OK[1].store(false, Ordering::SeqCst);
        K32_VM_PROGRESS[0].store(0, Ordering::SeqCst);
        K32_VM_PROGRESS[1].store(0, Ordering::SeqCst);
        K32_VM_A_SECRET_OK.store(false, Ordering::SeqCst);
        K32_UNEXPECTED_TRAP.store(false, Ordering::SeqCst);

        let saved_vbar: u64;
        // SAFETY: Enable `CNTHP` `PPI 26` on `GICv2`, switch `VBAR_EL2` to `__k32_vectors`,
        // route physical IRQs to `EL2` via `HCR_EL2.IMO`, and allow `EL1` physical counter reads.
        unsafe {
            write_volatile((GICD_BASE + GICD_IPRIORITYR6) as *mut u32, 0x8080_8080);
            write_volatile(
                (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                1u32 << EL2_TIMER_PPI_INTID,
            );
            write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);

            let mut cnthctl: u64;
            core::arch::asm!(
                "mrs {c}, cnthctl_el2",
                c = out(reg) cnthctl,
                options(nomem, nostack),
            );
            cnthctl |= CNTHCTL_EL2_EL1PCTEN;
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr = (hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_IMO;
            core::arch::asm!(
                "mrs {old}, vbar_el2",
                "msr vbar_el2, {new}",
                "msr cnthctl_el2, {c}",
                "msr hcr_el2, {h}",
                "isb",
                old = out(reg) saved_vbar,
                new = in(reg) (&raw const __k32_vectors) as u64,
                c = in(reg) cnthctl,
                h = in(reg) hcr,
                options(nomem, nostack),
            );
        }

        k32_set_current_vcpu(0);
        k32_arm_timer(quantum);
        // SAFETY: `K32_VCPUS[0]` and `K32_VCPUS[1]` are initialized with valid `EL1` entries,
        // private stacks, and Stage-2 maps; `k32_enter_sched` returns when both VMs complete.
        unsafe {
            k32_enter_sched();
        }
        k32_disarm_timer();

        // SAFETY: Mask `PPI 26`, clear `HCR_EL2.IMO` and `TPIDR_EL2`, and restore `VBAR_EL2`.
        unsafe {
            write_volatile(
                (GICD_BASE + GICD_ICENABLER0) as *mut u32,
                1u32 << EL2_TIMER_PPI_INTID,
            );
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "msr tpidr_el2, xzr",
                "msr vbar_el2, {old}",
                "isb",
                h = in(reg) hcr,
                old = in(reg) saved_vbar,
                options(nomem, nostack),
            );
        }

        zero_scrub_frame(stack_b_pa);
        zero_scrub_frame(stack_a_pa);
        let freed_ok = alloc.free_frame(stack_b_pa) && alloc.free_frame(stack_a_pa);

        let done_mask = K32_DONE_MASK.load(Ordering::SeqCst);
        let sched_vms = ((done_mask & 1) + ((done_mask >> 1) & 1)) as usize;
        let no_trap = !K32_UNEXPECTED_TRAP.load(Ordering::SeqCst) && freed_ok;
        let preempt_ok = no_trap
            && K32_TICK_COUNTS[0].load(Ordering::SeqCst) >= 1
            && K32_TICK_COUNTS[1].load(Ordering::SeqCst) >= 1
            && K32_SWITCHES.load(Ordering::SeqCst) >= 2
            && K32_VM_PROGRESS[0].load(Ordering::SeqCst) > 0
            && K32_VM_PROGRESS[1].load(Ordering::SeqCst) > 0;
        let ctx_iso_ok = no_trap
            && K32_VM_CTX_OK[0].load(Ordering::SeqCst)
            && K32_VM_CTX_OK[1].load(Ordering::SeqCst);
        let vmid_iso_ok = no_trap
            && K32_VM_A_SECRET_OK.load(Ordering::SeqCst)
            && K32_VMID_ISO_FAULT.load(Ordering::SeqCst);
        (sched_vms, preempt_ok, ctx_iso_ok, vmid_iso_ok)
    }

    fn run_k33_measured_boot_rtc_test() -> (bool, bool, bool, u32) {
        // Phase 1: Probe hardware `PL031` RTC identity and wall-clock epoch.
        // SAFETY: `PL031_BASE` (`0x0901_0000`) is mapped Device-nGnRnE in `EL2` Stage-1 `L1[0]`.
        let (rtc_id_ok, rtc_epoch) = unsafe {
            let id0 = read_volatile((PL031_BASE + PL031_PERIPH_ID0) as *const u32);
            let id1 = read_volatile((PL031_BASE + PL031_PERIPH_ID0 + 4) as *const u32);
            let id2 = read_volatile((PL031_BASE + PL031_PERIPH_ID0 + 8) as *const u32);
            let id3 = read_volatile((PL031_BASE + PL031_PERIPH_ID0 + 12) as *const u32);
            let epoch = read_volatile((PL031_BASE + PL031_RTCDR) as *const u32);
            (pl031_periph_id_valid(id0, id1, id2, id3), epoch)
        };
        let rtc_epoch_ok = rtc_id_ok && rtc_epoch >= K33_MIN_VALID_EPOCH;

        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, false, false, 0);
        };
        let (Some(code_pa), Some(stack_pa)) = (alloc.alloc_frame(), alloc.alloc_frame()) else {
            return (false, false, false, 0);
        };
        zero_scrub_frame(code_pa);
        zero_scrub_frame(stack_pa);

        let img_start = (&raw const __k33_measured_guest_start) as usize;
        let img_end = (&raw const __k33_measured_guest_end) as usize;
        let img_len = img_end.saturating_sub(img_start);
        if img_len == 0 || img_len > K33_MAX_IMAGE_BYTES {
            zero_scrub_frame(stack_pa);
            zero_scrub_frame(code_pa);
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(code_pa);
            return (false, false, false, 0);
        }

        // SAFETY: `__k33_measured_guest_start..end` is immutable `.text` inside `EL2` Stage-1.
        let template: &[u8] =
            unsafe { core::slice::from_raw_parts(img_start as *const u8, img_len) };
        let Some(expected_digest) =
            k33_measure_guest_image(K8_VMID_A as u16, K33_GUEST_CODE_IPA, template)
        else {
            zero_scrub_frame(stack_pa);
            zero_scrub_frame(code_pa);
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(code_pa);
            return (false, false, false, 0);
        };

        let Ok(mut audit_ring) = CapAuditRing::<8>::new() else {
            zero_scrub_frame(stack_pa);
            zero_scrub_frame(code_pa);
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(code_pa);
            return (false, false, false, 0);
        };

        let ts_base = u64::from(rtc_epoch).saturating_mul(1_000_000_000);
        let slot_tag = u32::from_le_bytes([
            expected_digest[0],
            expected_digest[1],
            expected_digest[2],
            expected_digest[3],
        ]);

        // Proof A: Flip one bit in RAM and confirm fail-closed rejection with zero execution.
        K33_GUEST_RAN.store(false, Ordering::SeqCst);
        K33_GUEST_WITNESS_OK.store(false, Ordering::SeqCst);
        K33_CODE_RO_FAULT.store(false, Ordering::SeqCst);
        // SAFETY: `code_pa` is a freshly allocated, exclusively owned `4 KiB` RAM frame.
        let tampered_mismatch = unsafe {
            core::ptr::copy_nonoverlapping(template.as_ptr(), code_pa as *mut u8, img_len);
            let first = read_volatile(code_pa as *const u8);
            write_volatile(code_pa as *mut u8, first ^ 0x01);
            let loaded = core::slice::from_raw_parts(code_pa as *const u8, img_len);
            match k33_measure_guest_image(K8_VMID_A as u16, K33_GUEST_CODE_IPA, loaded) {
                Some(digest) => !k33_ct_eq_32(&digest, &expected_digest),
                None => false,
            }
        };
        zero_scrub_frame(code_pa);
        let audit_rej_ok = audit_ring
            .append(CapAuditEvent {
                timestamp_ns: ts_base,
                domain_id: K8_VMID_A as u32,
                op: AbiOp::BlobSeal,
                outcome: AuditOutcome::DeniedQuarantined,
                cap_slot: slot_tag,
                cap_gen: 33,
            })
            .is_ok();
        let tamper_rej_ok = tampered_mismatch && !K33_GUEST_RAN.load(Ordering::SeqCst);

        // Proof B: Reload authentic image, verify SHA-256, sync I-cache, and run RO+X Stage-2 L3.
        // SAFETY: `code_pa` is an exclusively owned `4 KiB` RAM frame mapped in `EL2` Stage-1.
        let meas_match = unsafe {
            core::ptr::copy_nonoverlapping(template.as_ptr(), code_pa as *mut u8, img_len);
            let loaded = core::slice::from_raw_parts(code_pa as *const u8, img_len);
            match k33_measure_guest_image(K8_VMID_A as u16, K33_GUEST_CODE_IPA, loaded) {
                Some(digest) => k33_ct_eq_32(&digest, &expected_digest),
                None => false,
            }
        };

        let mut guest_ok = false;
        let mut s2_built = false;
        if meas_match {
            // SAFETY: Clean D-cache lines for `code_pa..code_pa + img_len` to PoU and invalidate
            // instruction cache so the guest executes the freshly written instructions.
            unsafe {
                let mut offset = 0usize;
                while offset < img_len {
                    let addr = code_pa + offset;
                    core::arch::asm!(
                        "dc cvau, {a}",
                        a = in(reg) addr,
                        options(nomem, nostack),
                    );
                    offset += 64;
                }
                core::arch::asm!(
                    "dsb ish",
                    "ic iallu",
                    "dsb ish",
                    "isb",
                    options(nomem, nostack)
                );
            }
            let spec = K33Stage2Spec {
                l2_pa: L2_STAGE2_A.0.get() as u64,
                l3_pa: L2_STAGE2_B.0.get() as u64,
                code_pa: code_pa as u64,
                stack_pa: stack_pa as u64,
            };
            // SAFETY: Single-core `EL2` exclusively owns `L1_STAGE2`, `L2_STAGE2_A`, and `L2_STAGE2_B`.
            s2_built = unsafe {
                build_stage2_k33_measured(
                    spec,
                    &mut *L1_STAGE2.0.get(),
                    &mut *L2_STAGE2_A.0.get(),
                    &mut *L2_STAGE2_B.0.get(),
                )
            };
            if s2_built {
                let vttbr = vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A);
                // SAFETY: Switch `VTTBR_EL2` to the strict 2-page Stage-2 table, flush Stage-2
                // TLB, disable guest `SCTLR_EL1`, and enter the measured `EL1` guest.
                let ret = unsafe {
                    core::arch::asm!(
                        "msr vttbr_el2, {v}",
                        "dsb ishst",
                        "tlbi vmalls12e1",
                        "dsb ish",
                        "isb",
                        "msr sctlr_el1, xzr",
                        "isb",
                        v = in(reg) vttbr,
                        options(nomem, nostack),
                    );
                    k12_enter_el1(
                        K33_GUEST_CODE_IPA,
                        K33_GUEST_STACK_IPA + PAGE_SIZE as u64,
                        K33_GUEST_WITNESS,
                        0,
                        SPSR_EL2_EL1H_DAIF,
                    )
                };
                guest_ok = ret == K33_GUEST_WITNESS
                    && K33_GUEST_RAN.load(Ordering::SeqCst)
                    && K33_GUEST_WITNESS_OK.load(Ordering::SeqCst);
            }
        }

        let audit_allow_ok = audit_ring
            .append(CapAuditEvent {
                timestamp_ns: ts_base.saturating_add(1),
                domain_id: K8_VMID_A as u32,
                op: AbiOp::BlobSeal,
                outcome: AuditOutcome::Allowed,
                cap_slot: slot_tag,
                cap_gen: 33,
            })
            .is_ok();
        let audit_chain_ok = audit_rej_ok
            && audit_allow_ok
            && matches!(audit_ring.verify_chain(), Ok(2))
            && audit_ring.stats() == (2, 0, 1);

        // Proof C: Arm hardware `PL031` RTC alarm and capture wired level-sensitive `SPI 34` at `EL2`.
        K33_RTC_IRQ_SEEN.store(false, Ordering::SeqCst);
        K33_RTC_IRQ_ID.store(0, Ordering::SeqCst);
        K33_RTC_MIS_OK.store(false, Ordering::SeqCst);
        // SAFETY: Clear and unmask `PL031` alarm IRQ, route level-sensitive `SPI 34` to `EL2`,
        // program `RTCMR`, and wait up to `2` seconds via `CNTPCT_EL0`/`wfi` if needed.
        let mis_cleared = unsafe {
            write_volatile((PL031_BASE + PL031_RTCICR) as *mut u32, 1);
            write_volatile((PL031_BASE + PL031_RTCIMSC) as *mut u32, 1);
            write_volatile((GICD_BASE + GICD_ICPENDR1) as *mut u32, PL031_RTC_IRQ_BIT);
            write_volatile((GICD_BASE + GICD_IPRIORITYR8) as *mut u32, 0x8080_8080);
            write_volatile((GICD_BASE + GICD_ITARGETSR8) as *mut u32, 0x0101_0101);
            let cfg = read_volatile((GICD_BASE + GICD_ICFGR2) as *const u32);
            write_volatile(
                (GICD_BASE + GICD_ICFGR2) as *mut u32,
                cfg & !PL031_RTC_ICFGR_EDGE_BIT,
            );
            write_volatile((GICD_BASE + GICD_ISENABLER1) as *mut u32, PL031_RTC_IRQ_BIT);
            write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);

            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr |= HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                "msr daifclr, #2",
                "isb",
                h = in(reg) hcr,
                options(nomem, nostack),
            );

            let t0 = read_volatile((PL031_BASE + PL031_RTCDR) as *const u32);
            write_volatile((PL031_BASE + PL031_RTCMR) as *mut u32, t0);
            core::arch::asm!("dsb sy", "isb", options(nomem, nostack));

            if !K33_RTC_IRQ_SEEN.load(Ordering::SeqCst) {
                let freq: u64;
                let start: u64;
                core::arch::asm!(
                    "mrs {f}, cntfrq_el0",
                    "mrs {s}, cntpct_el0",
                    f = out(reg) freq,
                    s = out(reg) start,
                    options(nomem, nostack),
                );
                let deadline = start.saturating_add(freq.saturating_mul(2));
                let mut target =
                    read_volatile((PL031_BASE + PL031_RTCDR) as *const u32).wrapping_add(1);
                write_volatile((PL031_BASE + PL031_RTCMR) as *mut u32, target);
                core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
                while !K33_RTC_IRQ_SEEN.load(Ordering::SeqCst) {
                    let now_cnt: u64;
                    core::arch::asm!("mrs {n}, cntpct_el0", n = out(reg) now_cnt, options(nomem, nostack));
                    if now_cnt >= deadline {
                        break;
                    }
                    let now_rtc = read_volatile((PL031_BASE + PL031_RTCDR) as *const u32);
                    if now_rtc > target {
                        target = now_rtc.wrapping_add(1);
                        write_volatile((PL031_BASE + PL031_RTCMR) as *mut u32, target);
                        core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
                    }
                    core::arch::asm!("wfi", options(nomem, nostack));
                }
            }

            core::arch::asm!("msr daifset, #2", "isb", options(nomem, nostack));
            let mut hcr_off: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr_off, options(nomem, nostack));
            hcr_off &= !HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr_off,
                options(nomem, nostack),
            );
            write_volatile((GICD_BASE + GICD_ICENABLER1) as *mut u32, PL031_RTC_IRQ_BIT);
            write_volatile((PL031_BASE + PL031_RTCIMSC) as *mut u32, 0);
            write_volatile((PL031_BASE + PL031_RTCICR) as *mut u32, 1);
            core::arch::asm!("dsb sy", options(nomem, nostack));
            read_volatile((PL031_BASE + PL031_RTCMIS) as *const u32) == 0
        };

        zero_scrub_frame(stack_pa);
        zero_scrub_frame(code_pa);
        let freed_ok = alloc.free_frame(stack_pa) && alloc.free_frame(code_pa);

        let meas_sha_ok = rtc_epoch_ok && meas_match && guest_ok && audit_chain_ok && freed_ok;
        let code_ro_ok = s2_built && guest_ok && K33_CODE_RO_FAULT.load(Ordering::SeqCst);
        let rtc_irq = if K33_RTC_IRQ_SEEN.load(Ordering::SeqCst)
            && K33_RTC_MIS_OK.load(Ordering::SeqCst)
            && mis_cleared
        {
            K33_RTC_IRQ_ID.load(Ordering::SeqCst)
        } else {
            0
        };
        (meas_sha_ok, tamper_rej_ok, code_ro_ok, rtc_irq)
    }

    /// Handles `EL2` self-IRQs at Current-EL-SPx during K34 (`SGI #3` wakeup on `pCPU 1`).
    #[unsafe(no_mangle)]
    pub extern "C" fn k34_el2_self_irq_handler() {
        // SAFETY: `GICC_IAR` is banked per-core Device-nGnRnE MMIO on QEMU `virt`.
        let iar = unsafe { read_volatile((GICC_BASE + GICC_IAR) as *const u32) };
        let intid = iar & 0x03FF;
        if intid == K34_IPI_SGI_ID {
            K34_CPU1_SGI_ID.store(intid, Ordering::SeqCst);
            K34_CPU1_SGI_SEEN.store(true, Ordering::SeqCst);
        }
        if intid < mn_k::GIC_SPURIOUS_MIN {
            // SAFETY: Writing `iar` completes interrupt handling on `GICv2`.
            unsafe {
                write_volatile((GICC_BASE + GICC_EOIR) as *mut u32, iar);
            }
        }
    }

    /// Handles lower-EL physical timer IRQ during K34 (`CNTHP` `PPI 26` preemption on `pCPU 0`).
    #[unsafe(no_mangle)]
    pub extern "C" fn k34_irq_handler() -> u64 {
        // SAFETY: Read `GICC_IAR` and physical `MPIDR_EL1` to identify preempting pCPU.
        let (iar, mpidr) = unsafe {
            let i = read_volatile((GICC_BASE + GICC_IAR) as *const u32);
            let m: u64;
            core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) m, options(nomem, nostack));
            (i, m)
        };
        let intid = iar & 0x03FF;
        let aff0 = u32::from(decode_mpidr_aff0(mpidr));
        if intid == EL2_TIMER_PPI_INTID {
            k32_disarm_timer();
            // SAFETY: Complete `GICv2` `PPI 26` handling before returning for migration handoff.
            unsafe {
                write_volatile((GICC_BASE + GICC_EOIR) as *mut u32, iar);
            }
            K34_PREEMPT_CPU.store(aff0, Ordering::SeqCst);
            K34_PREEMPT_SEEN.store(true, Ordering::SeqCst);
            return 2;
        }
        if intid < mn_k::GIC_SPURIOUS_MIN {
            // SAFETY: Acknowledge unexpected interrupt so `GICv2` does not hang.
            unsafe {
                write_volatile((GICC_BASE + GICC_EOIR) as *mut u32, iar);
            }
        }
        K34_UNEXPECTED_TRAP.store(true, Ordering::SeqCst);
        2
    }

    /// Handles lower-EL synchronous traps during K34 (`HVC #0x2F` completion on `pCPU 1`).
    #[unsafe(no_mangle)]
    pub extern "C" fn k34_sync_handler(esr: u64, _far: u64) -> u64 {
        // SAFETY: Read physical `MPIDR_EL1` at `EL2`.
        let mpidr: u64 = unsafe {
            let m: u64;
            core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) m, options(nomem, nostack));
            m
        };
        let aff0 = u32::from(decode_mpidr_aff0(mpidr));
        if K52_ACTIVE.load(Ordering::SeqCst) {
            if is_k7_hvc(esr, K52_HVC_CHECKPOINT) {
                K52_CHECKPOINT_SEEN.store(true, Ordering::SeqCst);
                return 2;
            }
            if is_k7_hvc(esr, K52_HVC_DONE) {
                // SAFETY: `__k34_sync_el1` saved guest `x0..x1` into `K34_MIGRATE_CTX`.
                let (ok_flag, irq_id) = unsafe {
                    let ctx = &*K34_MIGRATE_CTX.0.get();
                    (ctx.gprs[0], ctx.gprs[1])
                };
                K52_GUEST_OK.store(ok_flag == 1, Ordering::SeqCst);
                K52_VMGEN_IRQ_SEEN.store(irq_id as u32, Ordering::SeqCst);
                return 2;
            }
            K52_GUEST_OK.store(false, Ordering::SeqCst);
            return 2;
        }
        if is_k7_hvc(esr, K34_HVC_MIGRATED_DONE) {
            // SAFETY: `__k34_sync_el1` saved guest `x0..x4` into `K34_MIGRATE_CTX` before calling.
            let (ctx_flag, vmpidr_before, secret_flag, vmpidr_after, progress) = unsafe {
                let ctx = &*K34_MIGRATE_CTX.0.get();
                (
                    ctx.gprs[0],
                    ctx.gprs[1],
                    ctx.gprs[2],
                    ctx.gprs[3],
                    ctx.gprs[4],
                )
            };
            K34_FINISH_CPU.store(aff0, Ordering::SeqCst);
            K34_CTX_OK.store(ctx_flag == 1 && progress > 0, Ordering::SeqCst);
            K34_SECRET_OK.store(secret_flag == 1, Ordering::SeqCst);
            K34_VMPIDR_OK.store(
                k34_vmpidr_matches(vmpidr_before, vmpidr_after, K34_VMPIDR_VCPU0),
                Ordering::SeqCst,
            );
            K34_GUEST_DONE.store(true, Ordering::SeqCst);
            return 2;
        }
        K34_UNEXPECTED_TRAP.store(true, Ordering::SeqCst);
        2
    }

    /// Secondary `EL2` core entry receiving the preempted K34 vCPU over `SGI #3`.
    #[unsafe(no_mangle)]
    pub extern "C" fn k34_el2_cpu1_main() -> ! {
        let el = u32::from(read_current_el());
        let vbar = (&raw const __k34_vectors) as u64;
        let mpidr: u64;
        let vbar_readback: u64;
        // SAFETY: Reading `MPIDR_EL1` and installing `VBAR_EL2` are valid at `EL2`.
        unsafe {
            core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) mpidr, options(nomem, nostack));
            core::arch::asm!(
                "msr vbar_el2, {base}",
                "isb",
                "mrs {out}, vbar_el2",
                base = in(reg) vbar,
                out = out(reg) vbar_readback,
                options(nomem, nostack),
            );
        }
        let aff0 = u32::from(decode_mpidr_aff0(mpidr));
        let mmu_ok = vbar_readback == vbar && enable_el2_stage1_mmu_on_secondary();
        let freq: u64;
        let start: u64;
        // SAFETY: Configure `VTCR_EL2`, `VMPIDR_EL2`, `CNTHCTL_EL2.EL1PCTEN`, `HCR_EL2.IMO`,
        // and banked `GICv2` `SGI #3` on `pCPU 1`.
        unsafe {
            write_volatile((GICD_BASE + GICD_IPRIORITYR0) as *mut u32, 0x8080_8080);
            write_volatile(
                (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                1u32 << K34_IPI_SGI_ID,
            );
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
            let mut cnthctl: u64;
            core::arch::asm!("mrs {c}, cnthctl_el2", c = out(reg) cnthctl, options(nomem, nostack));
            cnthctl |= CNTHCTL_EL2_EL1PCTEN;
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr = (hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_IMO;
            core::arch::asm!(
                "msr vtcr_el2, {vtcr}",
                "msr vmpidr_el2, {vmpidr}",
                "msr cnthctl_el2, {c}",
                "msr hcr_el2, {h}",
                "isb",
                "mrs {f}, cntfrq_el0",
                "mrs {s}, cntpct_el0",
                vtcr = in(reg) VTCR_EL2_K7,
                vmpidr = in(reg) K34_VMPIDR_VCPU0,
                c = in(reg) cnthctl,
                h = in(reg) hcr,
                f = out(reg) freq,
                s = out(reg) start,
                options(nomem, nostack),
            );
        }
        K34_CPU1_EL.store(el, Ordering::SeqCst);
        K34_CPU1_MPIDR.store(aff0, Ordering::SeqCst);
        K34_CPU1_MMU_OK.store(mmu_ok, Ordering::SeqCst);
        K34_CPU1_ONLINE.store(true, Ordering::SeqCst);
        // SAFETY: Publish `pCPU 1` readiness to `pCPU 0`.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }

        let deadline = start.saturating_add(freq.saturating_mul(2));
        let handoff;
        // SAFETY: EL2 owns the timer and interrupt interface. Accept the SGI while
        // polling because an abort or the deadline need not deliver an interrupt.
        unsafe {
            core::arch::asm!("msr daifclr, #2", "isb", options(nomem, nostack));
            handoff = mn_k::k34_wait_handoff(deadline, || {
                let now: u64;
                core::arch::asm!("mrs {n}, cntpct_el0", n = out(reg) now, options(nomem, nostack));
                (
                    now,
                    K34_ABORT.load(Ordering::SeqCst),
                    K34_MIGRATE_READY.load(Ordering::Acquire),
                    K34_CPU1_SGI_SEEN.load(Ordering::SeqCst),
                )
            });
            core::arch::asm!("msr daifset, #2", "isb", options(nomem, nostack));
            write_volatile(
                (GICD_BASE + GICD_ICENABLER0) as *mut u32,
                1u32 << K34_IPI_SGI_ID,
            );
            let mut hcr: u64;
            core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
            hcr &= !HCR_EL2_IMO;
            core::arch::asm!("msr hcr_el2, {h}", "isb", h = in(reg) hcr, options(nomem, nostack));
        }

        if handoff
            && !K34_ABORT.load(Ordering::SeqCst)
            && K34_CPU1_SGI_SEEN.load(Ordering::SeqCst)
            && K34_MIGRATE_READY.load(Ordering::Acquire)
        {
            K9_LOCK.lock();
            let ready = K34_MIGRATE_READY.load(Ordering::Acquire);
            if ready {
                let ctx_ptr = K34_MIGRATE_CTX.0.get() as u64;
                // SAFETY: `K9_LOCK` + `K34_MIGRATE_READY` hand exclusive ownership of
                // `K34_MIGRATE_CTX` from `pCPU 0` to `pCPU 1`.
                unsafe {
                    core::arch::asm!(
                        "msr tpidr_el2, {p}",
                        "isb",
                        p = in(reg) ctx_ptr,
                        options(nomem, nostack),
                    );
                }
            }
            K9_LOCK.unlock();
            if ready {
                // SAFETY: Resume the preempted guest on `pCPU 1` with its saved `320`-byte context.
                unsafe {
                    k34_run_vcpu();
                    core::arch::asm!("msr tpidr_el2, xzr", "isb", options(nomem, nostack));
                }
            }
        }

        K34_CPU1_DONE.store(true, Ordering::SeqCst);
        // SAFETY: Publish completion before powering off `pCPU 1` via PSCI.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }
        psci_el2_cpu_off()
    }

    fn run_k34_smp_vcpu_migration_test() -> (u32, u32, u32, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, 0, 0, false, false);
        };
        let (Some(cpu1_el2_stack_pa), Some(guest_stack_pa)) =
            (alloc.alloc_frame(), alloc.alloc_frame())
        else {
            return (0, 0, 0, false, false);
        };
        zero_scrub_frame(cpu1_el2_stack_pa);
        zero_scrub_frame(guest_stack_pa);

        // SAFETY: Single-core `EL2` rebuilds `VMID 1` Stage-2 tables with private IPA mapped.
        let built = unsafe {
            build_stage2_vmid(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
                false,
            )
        };
        if !built {
            zero_scrub_frame(guest_stack_pa);
            zero_scrub_frame(cpu1_el2_stack_pa);
            let _ = alloc.free_frame(guest_stack_pa);
            let _ = alloc.free_frame(cpu1_el2_stack_pa);
            return (0, 0, 0, false, false);
        }

        // SAFETY: Sample `CNTFRQ_EL0` before initializing migrating vCPU context.
        let freq: u64 = unsafe {
            let f: u64;
            core::arch::asm!("mrs {f}, cntfrq_el0", f = out(reg) f, options(nomem, nostack));
            f
        };
        let quantum = u64::from(timer_countdown_ticks(freq));
        let wait_ticks = mn_k::k34_guest_work_ticks(freq, quantum);

        // SAFETY: `pCPU 1` has not booted yet; `pCPU 0` exclusively initializes `K34_MIGRATE_CTX`.
        unsafe {
            *K34_MIGRATE_CTX.0.get() = K32VCpuCtx::init_el1(
                (&raw const __k34_migrating_guest) as u64,
                (guest_stack_pa + PAGE_SIZE) as u64,
                vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A),
                wait_ticks,
                K8_PRIVATE_IPA,
            );
        }

        K34_CPU1_ONLINE.store(false, Ordering::SeqCst);
        K34_CPU1_MMU_OK.store(false, Ordering::SeqCst);
        K34_CPU1_EL.store(0, Ordering::SeqCst);
        K34_CPU1_MPIDR.store(0, Ordering::SeqCst);
        K34_CPU1_SGI_SEEN.store(false, Ordering::SeqCst);
        K34_CPU1_SGI_ID.store(0, Ordering::SeqCst);
        K34_MIGRATE_READY.store(false, Ordering::SeqCst);
        K34_ABORT.store(false, Ordering::SeqCst);
        K34_PREEMPT_SEEN.store(false, Ordering::SeqCst);
        K34_PREEMPT_CPU.store(u32::MAX, Ordering::SeqCst);
        K34_FINISH_CPU.store(u32::MAX, Ordering::SeqCst);
        K34_GUEST_DONE.store(false, Ordering::SeqCst);
        K34_CTX_OK.store(false, Ordering::SeqCst);
        K34_SECRET_OK.store(false, Ordering::SeqCst);
        K34_VMPIDR_OK.store(false, Ordering::SeqCst);
        K34_UNEXPECTED_TRAP.store(false, Ordering::SeqCst);
        K34_CPU1_DONE.store(false, Ordering::SeqCst);

        let psci_ret = psci_el2_cpu_on(
            1,
            (&raw const __k34_el2_cpu1_entry) as u64,
            (cpu1_el2_stack_pa + PAGE_SIZE) as u64,
        );
        let mut spins = 0u32;
        while psci_ret == 0 && !K34_CPU1_ONLINE.load(Ordering::SeqCst) && spins < 20_000_000 {
            core::hint::spin_loop();
            spins += 1;
        }
        let online_ok = psci_ret == 0
            && K34_CPU1_ONLINE.load(Ordering::SeqCst)
            && K34_CPU1_MMU_OK.load(Ordering::SeqCst)
            && K34_CPU1_EL.load(Ordering::SeqCst) == 2
            && K34_CPU1_MPIDR.load(Ordering::SeqCst) == 1;

        if online_ok {
            let saved_vbar: u64;
            let saved_vmpidr: u64;
            let ctx_ptr = K34_MIGRATE_CTX.0.get() as u64;
            // SAFETY: Configure `pCPU 0` `CNTHP` `PPI 26`, `VBAR_EL2`, `VMPIDR_EL2`,
            // `CNTHCTL_EL2.EL1PCTEN`, `HCR_EL2.IMO`, and `TPIDR_EL2` before launching the guest.
            unsafe {
                write_volatile((GICD_BASE + GICD_IPRIORITYR6) as *mut u32, 0x8080_8080);
                write_volatile(
                    (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                    1u32 << EL2_TIMER_PPI_INTID,
                );
                write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
                write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
                write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
                let mut cnthctl: u64;
                core::arch::asm!(
                    "mrs {c}, cnthctl_el2",
                    c = out(reg) cnthctl,
                    options(nomem, nostack),
                );
                cnthctl |= CNTHCTL_EL2_EL1PCTEN;
                let mut hcr: u64;
                core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                hcr = (hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_IMO;
                core::arch::asm!(
                    "mrs {old_v}, vbar_el2",
                    "mrs {old_m}, vmpidr_el2",
                    "msr vbar_el2, {new_v}",
                    "msr vmpidr_el2, {new_m}",
                    "msr cnthctl_el2, {c}",
                    "msr hcr_el2, {h}",
                    "msr tpidr_el2, {p}",
                    "isb",
                    old_v = out(reg) saved_vbar,
                    old_m = out(reg) saved_vmpidr,
                    new_v = in(reg) (&raw const __k34_vectors) as u64,
                    new_m = in(reg) K34_VMPIDR_VCPU0,
                    c = in(reg) cnthctl,
                    h = in(reg) hcr,
                    p = in(reg) ctx_ptr,
                    options(nomem, nostack),
                );
            }
            k32_arm_timer(quantum);
            // SAFETY: Run guest on `pCPU 0` until `CNTHP` `PPI 26` preempts and saves full context.
            unsafe {
                k34_run_vcpu();
            }
            k32_disarm_timer();
            // SAFETY: Mask `PPI 26`, clear `HCR_EL2.IMO` and `TPIDR_EL2`, and restore `VBAR_EL2`/`VMPIDR_EL2`.
            unsafe {
                write_volatile(
                    (GICD_BASE + GICD_ICENABLER0) as *mut u32,
                    1u32 << EL2_TIMER_PPI_INTID,
                );
                let mut hcr: u64;
                core::arch::asm!("mrs {h}, hcr_el2", h = out(reg) hcr, options(nomem, nostack));
                hcr &= !HCR_EL2_IMO;
                core::arch::asm!(
                    "msr hcr_el2, {h}",
                    "msr tpidr_el2, xzr",
                    "msr vbar_el2, {old_v}",
                    "msr vmpidr_el2, {old_m}",
                    "dsb ish",
                    "isb",
                    h = in(reg) hcr,
                    old_v = in(reg) saved_vbar,
                    old_m = in(reg) saved_vmpidr,
                    options(nomem, nostack),
                );
            }
        }

        if online_ok && K34_PREEMPT_SEEN.load(Ordering::SeqCst) {
            K9_LOCK.lock();
            K34_MIGRATE_READY.store(true, Ordering::Release);
            // SAFETY: Flush context writes before waking `pCPU 1` via `GICv2` `SGI #3`.
            unsafe {
                core::arch::asm!("dsb ish", options(nomem, nostack));
            }
            K9_LOCK.unlock();
            // SAFETY: Target `pCPU 1` with `GICv2` `SGI #3` via `GICD_SGIR`.
            unsafe {
                write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
                write_volatile(
                    (GICD_BASE + GICD_SGIR) as *mut u32,
                    gicd_sgir_target_cpu(1, K34_IPI_SGI_ID as u8),
                );
                core::arch::asm!("dsb sy", options(nomem, nostack));
            }
        } else {
            K34_ABORT.store(true, Ordering::SeqCst);
            // SAFETY: Wake `pCPU 1` so it exits cleanly if `pCPU 0` aborted before handoff.
            unsafe {
                core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
            }
        }

        let cpu1_off = if psci_ret == 0 {
            let now: u64;
            // SAFETY: Reading `CNTPCT_EL0` is non-faulting at `EL2`.
            unsafe {
                core::arch::asm!("mrs {n}, cntpct_el0", n = out(reg) now, options(nomem, nostack));
            }
            let done_deadline = now.saturating_add(freq.saturating_mul(2));
            let _ = mn_k::k34_wait_handoff(done_deadline, || {
                let cur: u64;
                // SAFETY: Reading `CNTPCT_EL0` is non-faulting at `EL2`.
                unsafe {
                    core::arch::asm!("mrs {n}, cntpct_el0", n = out(reg) cur, options(nomem, nostack));
                }
                let done = K34_CPU1_DONE.load(Ordering::SeqCst);
                (cur, false, done, done)
            });
            let off_now: u64;
            // SAFETY: Reading `CNTPCT_EL0` is non-faulting at `EL2`.
            unsafe {
                core::arch::asm!("mrs {n}, cntpct_el0", n = out(reg) off_now, options(nomem, nostack));
            }
            let off_deadline = off_now.saturating_add(freq);
            mn_k::k34_wait_handoff(off_deadline, || {
                let cur: u64;
                // SAFETY: Reading `CNTPCT_EL0` is non-faulting at `EL2`.
                unsafe {
                    core::arch::asm!("mrs {n}, cntpct_el0", n = out(reg) cur, options(nomem, nostack));
                }
                let is_off = psci_el2_affinity_info(1) == PSCI_AFFINITY_OFF;
                (cur, false, is_off, is_off)
            })
        } else {
            true
        };

        let freed_ok = if cpu1_off {
            zero_scrub_frame(guest_stack_pa);
            zero_scrub_frame(cpu1_el2_stack_pa);
            alloc.free_frame(guest_stack_pa) && alloc.free_frame(cpu1_el2_stack_pa)
        } else {
            false
        };

        let src_cpu = K34_PREEMPT_CPU.load(Ordering::SeqCst);
        let dst_cpu = K34_FINISH_CPU.load(Ordering::SeqCst);
        let no_trap = !K34_UNEXPECTED_TRAP.load(Ordering::SeqCst)
            && cpu1_off
            && freed_ok
            && online_ok
            && K34_PREEMPT_SEEN.load(Ordering::SeqCst)
            && K34_GUEST_DONE.load(Ordering::SeqCst)
            && k34_migration_cpus_valid(src_cpu, dst_cpu);
        let ipi_sgi = if K34_CPU1_SGI_SEEN.load(Ordering::SeqCst) {
            K34_CPU1_SGI_ID.load(Ordering::SeqCst)
        } else {
            0
        };
        let ctx_ok =
            no_trap && K34_CTX_OK.load(Ordering::SeqCst) && K34_SECRET_OK.load(Ordering::SeqCst);
        let vmpidr_ok = no_trap && K34_VMPIDR_OK.load(Ordering::SeqCst);
        (src_cpu, dst_cpu, ipi_sgi, ctx_ok, vmpidr_ok)
    }

    fn run_k35_stage2_cow_fork_test() -> (u32, bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, false, false);
        };
        let (Some(base_pa), Some(cow_pa), Some(stack_pa)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (0, false, false, false);
        };
        zero_scrub_frame(base_pa);
        zero_scrub_frame(cow_pa);
        zero_scrub_frame(stack_pa);

        // SAFETY: `base_pa` is a freshly allocated, exclusively owned `4 KiB` RAM frame.
        let base_hash = unsafe {
            write_volatile(base_pa as *mut u64, K35_BASE_WORD0);
            write_volatile((base_pa + 8) as *mut u64, K35_BASE_WORD1);
            write_volatile((base_pa + PAGE_SIZE - 8) as *mut u64, K35_TAIL_MARKER);
            let slice = core::slice::from_raw_parts(base_pa as *const u8, PAGE_SIZE);
            sha256_bytes(slice)
        };

        let spec = K35CowStage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            base_pa: base_pa as u64,
            stack_pa: stack_pa as u64,
        };
        // SAFETY: Single-core `EL2` exclusively owns `L1_STAGE2`, `L2_STAGE2_A`, and `L2_STAGE2_B`.
        let built = unsafe {
            build_stage2_k35_cow(
                spec,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            )
        };
        if !built {
            zero_scrub_frame(stack_pa);
            zero_scrub_frame(cow_pa);
            zero_scrub_frame(base_pa);
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(cow_pa);
            let _ = alloc.free_frame(base_pa);
            return (0, false, false, false);
        }

        K35_BASE_PA.store(base_pa as u64, Ordering::SeqCst);
        K35_COW_PA.store(cow_pa as u64, Ordering::SeqCst);
        K35_COW_FAULTS.store(0, Ordering::SeqCst);
        K35_COW_PROMOTED.store(false, Ordering::SeqCst);
        K35_BRANCH_RW_OK.store(false, Ordering::SeqCst);
        K35_BUDGET_DENY.store(false, Ordering::SeqCst);
        K35_PARENT_VERIFY_OK.store(false, Ordering::SeqCst);
        K35_COW_ARMED.store(true, Ordering::SeqCst);

        let vttbr_branch = vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_B);
        // SAFETY: Enter speculative Branch A under `VMID 2` with `K35_COW_IPA` armed RO.
        let branch_ret = unsafe {
            core::arch::asm!(
                "msr vttbr_el2, {v}",
                "dsb ishst",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "msr sctlr_el1, xzr",
                "isb",
                v = in(reg) vttbr_branch,
                options(nomem, nostack),
            );
            k12_enter_el1(
                (&raw const __k35_branch_a_el1) as u64,
                K35_STACK_IPA + PAGE_SIZE as u64,
                K35_COW_IPA,
                K35_BUDGET_IPA,
                SPSR_EL2_EL1H_DAIF,
            )
        };
        K35_COW_ARMED.store(false, Ordering::SeqCst);

        // SAFETY: Inspect private CoW frame and hash untouched parent `4 KiB` snapshot.
        let (cow_bytes_ok, parent_sha_match) = unsafe {
            let w0 = read_volatile(cow_pa as *const u64);
            let w1 = read_volatile((cow_pa + 8) as *const u64);
            let tail = read_volatile((cow_pa + PAGE_SIZE - 8) as *const u64);
            let after_slice = core::slice::from_raw_parts(base_pa as *const u8, PAGE_SIZE);
            let after_hash = sha256_bytes(after_slice);
            (
                w0 == K35_BRANCH_MUTATION && w1 == K35_BASE_WORD1 && tail == K35_TAIL_MARKER,
                k33_ct_eq_32(&after_hash, &base_hash),
            )
        };

        // Zero-leak rollback: scrub `cow_pa`, confirm zeroed, restore RO `base_pa` into `VMID 1`.
        zero_scrub_frame(cow_pa);
        // SAFETY: `cow_pa` is exclusively owned by `EL2`; verify full `4 KiB` scrub.
        let cow_scrubbed = unsafe {
            core::slice::from_raw_parts(cow_pa as *const u8, PAGE_SIZE)
                .iter()
                .all(|&b| b == 0)
        };
        let vttbr_parent = vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A);
        // SAFETY: Restore `L3[0]` to immutable `base_pa`, switch `VTTBR_EL2` to `VMID 1`,
        // flush Stage-2 TLB, and verify parent reads untouched snapshot words.
        unsafe {
            (*L2_STAGE2_B.0.get()).0[0] = s2_l3_page(base_pa as u64, false, false);
            core::arch::asm!(
                "msr vttbr_el2, {v}",
                "dsb ishst",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "msr sctlr_el1, xzr",
                "isb",
                v = in(reg) vttbr_parent,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k35_parent_verify_el1) as u64,
                K35_STACK_IPA + PAGE_SIZE as u64,
                K35_COW_IPA,
                0,
                SPSR_EL2_EL1H_DAIF,
            );
        }

        zero_scrub_frame(stack_pa);
        zero_scrub_frame(cow_pa);
        zero_scrub_frame(base_pa);
        let freed_ok =
            alloc.free_frame(stack_pa) && alloc.free_frame(cow_pa) && alloc.free_frame(base_pa);

        let cow_faults = K35_COW_FAULTS.load(Ordering::SeqCst);
        let cow_rw_ok = K35_COW_PROMOTED.load(Ordering::SeqCst)
            && K35_BRANCH_RW_OK.load(Ordering::SeqCst)
            && cow_bytes_ok
            && cow_scrubbed
            && freed_ok;
        let parent_sha_ok =
            parent_sha_match && K35_PARENT_VERIFY_OK.load(Ordering::SeqCst) && freed_ok;
        let budget_ok = K35_BUDGET_DENY.load(Ordering::SeqCst)
            && branch_ret == K35_BUDGET_DENIED_TOKEN
            && cow_faults == K35_DIRTY_BUDGET;
        (cow_faults, cow_rw_ok, parent_sha_ok, budget_ok)
    }

    /// Handles lower-EL synchronous traps during K36 (`CPTR_EL2.TFP` and `HVC #0x31`).
    #[unsafe(no_mangle)]
    pub extern "C" fn k36_sync_handler(esr: u64, _far: u64, _regs: *mut u64) -> u64 {
        if is_k36_fp_simd_trap(esr) {
            let prev = K36_TFP_TRAPS.load(Ordering::SeqCst);
            K36_TFP_TRAPS.store(prev.saturating_add(1), Ordering::SeqCst);
            return 4;
        }
        if is_k7_hvc(esr, K36_HVC_DONE) {
            return 2;
        }
        K36_UNEXPECTED_TRAP.store(true, Ordering::SeqCst);
        2
    }

    fn run_k36_lazy_fp_simd_test() -> (u32, bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, false, false);
        };
        let (Some(stack_a_pa), Some(stack_b_pa)) = (alloc.alloc_frame(), alloc.alloc_frame())
        else {
            return (0, false, false, false);
        };
        zero_scrub_frame(stack_a_pa);
        zero_scrub_frame(stack_b_pa);

        // SAFETY: Single-core `EL2` rebuilds `VMID 1` and `VMID 2` Stage-2 tables for K36.
        let built = unsafe {
            build_stage2_vmid(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
                false,
            ) && build_stage2_vmid(
                &mut *L1_STAGE2_B.0.get(),
                &mut *L2_STAGE2_B.0.get(),
                L2_STAGE2_B.0.get() as u64,
                true,
            )
        };
        if !built {
            zero_scrub_frame(stack_b_pa);
            zero_scrub_frame(stack_a_pa);
            let _ = alloc.free_frame(stack_b_pa);
            let _ = alloc.free_frame(stack_a_pa);
            return (0, false, false, false);
        }

        // SAFETY: Zero-initialize both VM `FP/SIMD` save areas prior to entering guests.
        unsafe {
            *K36_FP_CTX[0].0.get() = K36FpCtx::EMPTY;
            *K36_FP_CTX[1].0.get() = K36FpCtx::EMPTY;
        }
        K36_TFP_TRAPS.store(0, Ordering::SeqCst);
        K36_UNEXPECTED_TRAP.store(false, Ordering::SeqCst);

        let saved_vbar: u64;
        let saved_cpacr: u64;
        // SAFETY: Install `__k36_vectors` and enable `CPACR_EL1.FPEN = 0b11` so `CPTR_EL2.TFP`
        // traps lower-EL `FP/SIMD` instructions cleanly to `EL2`.
        unsafe {
            core::arch::asm!(
                "mrs {old_v}, vbar_el2",
                "mrs {old_c}, cpacr_el1",
                "msr vbar_el2, {new_v}",
                "msr cpacr_el1, {new_c}",
                "isb",
                old_v = out(reg) saved_vbar,
                old_c = out(reg) saved_cpacr,
                new_v = in(reg) (&raw const __k36_vectors) as u64,
                new_c = in(reg) CPACR_EL1_FPEN_FULL,
                options(nomem, nostack),
            );
        }

        let vttbr_a = vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A);
        let vttbr_b = vttbr_with_vmid(L1_STAGE2_B.0.get() as u64, K8_VMID_B);
        let ctx_a_ptr = K36_FP_CTX[0].0.get() as u64;
        let ctx_b_ptr = K36_FP_CTX[1].0.get() as u64;

        // Phase 1: Integer-only guest runs with `CPTR_EL2.TFP = 1` and triggers zero traps.
        // SAFETY: Switch `VTTBR_EL2`/`TPIDR_EL2` to `VMID 2` and enter `__k36_int_only_el1`.
        let int_ret = unsafe {
            core::arch::asm!(
                "msr vttbr_el2, {v}",
                "msr tpidr_el2, {p}",
                "dsb ishst",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "msr sctlr_el1, xzr",
                "isb",
                v = in(reg) vttbr_b,
                p = in(reg) ctx_b_ptr,
                options(nomem, nostack),
            );
            k36_enter_el1_with_tfp(
                (&raw const __k36_int_only_el1) as u64,
                (stack_b_pa + PAGE_SIZE) as u64,
                0,
                0,
                SPSR_EL2_EL1H_DAIF,
                CPTR_EL2_TFP,
            )
        };
        let lazy_skip_ok = int_ret == K36_INT_EXPECT && K36_TFP_TRAPS.load(Ordering::SeqCst) == 0;

        // Phase 2: `VMID 1` traps once and seeds `q0..q3`.
        // SAFETY: Switch `VTTBR_EL2`/`TPIDR_EL2` to `VMID 1` and enter `__k36_vm_a_seed_el1`.
        let seed_ret = unsafe {
            core::arch::asm!(
                "msr vttbr_el2, {v}",
                "msr tpidr_el2, {p}",
                "dsb ishst",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "msr sctlr_el1, xzr",
                "isb",
                v = in(reg) vttbr_a,
                p = in(reg) ctx_a_ptr,
                options(nomem, nostack),
            );
            k36_enter_el1_with_tfp(
                (&raw const __k36_vm_a_seed_el1) as u64,
                (stack_a_pa + PAGE_SIZE) as u64,
                K36_VM_A_Q_BASE,
                0,
                SPSR_EL2_EL1H_DAIF,
                CPTR_EL2_TFP,
            )
        };

        // Phase 3: `VMID 2` traps once, confirms zero-leak (`q0..q3 == 0`), and writes own lanes.
        // SAFETY: Switch `VTTBR_EL2`/`TPIDR_EL2` to `VMID 2` and enter `__k36_vm_b_probe_el1`.
        let probe_ret = unsafe {
            core::arch::asm!(
                "msr vttbr_el2, {v}",
                "msr tpidr_el2, {p}",
                "dsb ishst",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "msr sctlr_el1, xzr",
                "isb",
                v = in(reg) vttbr_b,
                p = in(reg) ctx_b_ptr,
                options(nomem, nostack),
            );
            k36_enter_el1_with_tfp(
                (&raw const __k36_vm_b_probe_el1) as u64,
                (stack_b_pa + PAGE_SIZE) as u64,
                K36_VM_B_Q_BASE,
                0,
                SPSR_EL2_EL1H_DAIF,
                CPTR_EL2_TFP,
            )
        };

        // Phase 4: `VMID 1` traps once and verifies all 8 lanes of `q0..q3` survived intact.
        // SAFETY: Switch `VTTBR_EL2`/`TPIDR_EL2` to `VMID 1` and enter `__k36_vm_a_verify_el1`.
        let verify_ret = unsafe {
            core::arch::asm!(
                "msr vttbr_el2, {v}",
                "msr tpidr_el2, {p}",
                "dsb ishst",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "msr sctlr_el1, xzr",
                "isb",
                v = in(reg) vttbr_a,
                p = in(reg) ctx_a_ptr,
                options(nomem, nostack),
            );
            k36_enter_el1_with_tfp(
                (&raw const __k36_vm_a_verify_el1) as u64,
                (stack_a_pa + PAGE_SIZE) as u64,
                K36_VM_A_Q_BASE,
                0,
                SPSR_EL2_EL1H_DAIF,
                CPTR_EL2_TFP,
            )
        };

        // SAFETY: Double-check saved `K36_FP_CTX` buffers, scrub hardware `Q0..Q31`,
        // and restore `CPTR_EL2`, `TPIDR_EL2`, `CPACR_EL1`, and `VBAR_EL2`.
        let ctx_lanes_ok = unsafe {
            let a_ok = k36_fp_lanes_match(&*K36_FP_CTX[0].0.get(), K36_VM_A_Q_BASE);
            let b_ok = k36_fp_lanes_match(&*K36_FP_CTX[1].0.get(), K36_VM_B_Q_BASE);
            *K36_FP_CTX[0].0.get() = K36FpCtx::EMPTY;
            *K36_FP_CTX[1].0.get() = K36FpCtx::EMPTY;
            k36_fp_restore_tpidr();
            core::arch::asm!(
                "msr cptr_el2, xzr",
                "msr tpidr_el2, xzr",
                "msr cpacr_el1, {old_c}",
                "msr vbar_el2, {old_v}",
                "isb",
                old_c = in(reg) saved_cpacr,
                old_v = in(reg) saved_vbar,
                options(nomem, nostack),
            );
            a_ok && b_ok
        };

        zero_scrub_frame(stack_b_pa);
        zero_scrub_frame(stack_a_pa);
        let freed_ok = alloc.free_frame(stack_b_pa) && alloc.free_frame(stack_a_pa);

        let tfp_traps = K36_TFP_TRAPS.load(Ordering::SeqCst);
        let no_trap = !K36_UNEXPECTED_TRAP.load(Ordering::SeqCst) && freed_ok;
        let fp_iso_ok = no_trap && seed_ret == 1 && verify_ret == 1 && ctx_lanes_ok;
        let zero_leak_ok = no_trap && probe_ret == 1;
        (tfp_traps, fp_iso_ok, zero_leak_ok, lazy_skip_ok && no_trap)
    }

    fn run_k37_trap_enforce_test() -> (bool, bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, false, false, false);
        };
        let Some(stack_pa) = alloc.alloc_frame() else {
            return (false, false, false, false);
        };
        zero_scrub_frame(stack_pa);

        // SAFETY: Single-core `EL2` rebuilds `VMID 1` Stage-2 table for K37.
        let built = unsafe {
            build_stage2_vmid(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
                false,
            )
        };
        if !built {
            zero_scrub_frame(stack_pa);
            let _ = alloc.free_frame(stack_pa);
            return (false, false, false, false);
        }

        K37_SMC_TRAPPED.store(false, Ordering::SeqCst);
        K37_PMU_TRAPPED.store(false, Ordering::SeqCst);
        K37_DBG_TRAPPED.store(false, Ordering::SeqCst);
        K37_TVM_ENFORCED.store(false, Ordering::SeqCst);
        K37_ACTIVE.store(true, Ordering::SeqCst);

        let vttbr = vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A);
        let saved_hcr: u64;
        let saved_mdcr: u64;
        // SAFETY: Enable `HCR_EL2.(TSC | TVM)` and `MDCR_EL2.(TPMCR | TPM | TDA)` before entering
        // the `VMID 1` probe guest, then restore original control registers after `HVC #0x32`.
        let ret = unsafe {
            core::arch::asm!(
                "mrs {old_h}, hcr_el2",
                "mrs {old_m}, mdcr_el2",
                old_h = out(reg) saved_hcr,
                old_m = out(reg) saved_mdcr,
                options(nomem, nostack),
            );
            let new_hcr =
                (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_TSC | HCR_EL2_TVM;
            let new_mdcr = saved_mdcr | MDCR_EL2_TPMCR | MDCR_EL2_TPM | MDCR_EL2_TDA;
            core::arch::asm!(
                "msr vttbr_el2, {v}",
                "msr hcr_el2, {h}",
                "msr mdcr_el2, {m}",
                "dsb ishst",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "msr sctlr_el1, xzr",
                "isb",
                v = in(reg) vttbr,
                h = in(reg) new_hcr,
                m = in(reg) new_mdcr,
                options(nomem, nostack),
            );
            k12_enter_el1(
                (&raw const __k37_trapped_guest_el1) as u64,
                (stack_pa + PAGE_SIZE) as u64,
                0,
                0,
                SPSR_EL2_EL1H_DAIF,
            )
        };
        K37_ACTIVE.store(false, Ordering::SeqCst);
        // SAFETY: Clear guest `SCTLR_EL1` and restore `MDCR_EL2` and `HCR_EL2`.
        unsafe {
            core::arch::asm!(
                "msr sctlr_el1, xzr",
                "msr mdcr_el2, {old_m}",
                "msr hcr_el2, {old_h}",
                "isb",
                old_m = in(reg) saved_mdcr,
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
        }

        zero_scrub_frame(stack_pa);
        let freed_ok = alloc.free_frame(stack_pa);
        let guest_ok = ret == 1 && freed_ok;
        (
            guest_ok && K37_SMC_TRAPPED.load(Ordering::SeqCst),
            guest_ok && K37_PMU_TRAPPED.load(Ordering::SeqCst),
            guest_ok && K37_DBG_TRAPPED.load(Ordering::SeqCst),
            guest_ok && K37_TVM_ENFORCED.load(Ordering::SeqCst),
        )
    }

    fn run_k38_gich_maint_priority_test() -> (u32, bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, false, false);
        };
        let Some(stack_pa) = alloc.alloc_frame() else {
            return (0, false, false, false);
        };
        zero_scrub_frame(stack_pa);

        // SAFETY: Single-core `EL2` rebuilds identity Stage-2 map for `VMID 1` in K38.
        let built = unsafe { build_stage2_identity(&mut *L1_STAGE2.0.get()) };
        if !built {
            zero_scrub_frame(stack_pa);
            let _ = alloc.free_frame(stack_pa);
            return (0, false, false, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        K38_MAINT_IRQ_ID.store(0, Ordering::SeqCst);
        K38_MAINT_COUNT.store(0, Ordering::SeqCst);
        K38_MAINT_MISR.store(0, Ordering::SeqCst);
        K38_MAINT_EISR0.store(0, Ordering::SeqCst);
        K38_REFILL_PENDING.store(true, Ordering::SeqCst);
        K38_REFILL_DONE.store(false, Ordering::SeqCst);
        K38_GUEST_ORDER.store(0, Ordering::SeqCst);
        K38_GUEST_COUNT.store(0, Ordering::SeqCst);

        // SAFETY: QEMU `virt,virtualization=on` maps `GICv2` `GICH` at `0x0803_0000`.
        // Verify at least four list registers, clear state, enable `PPI 25`, and preload
        // low-priority `vSPI 52` in `LR0` and high-priority `EOI`-marked `vSPI 53` in `LR1`.
        let list_regs = unsafe {
            let vtr = read_volatile((GICH_BASE + GICH_VTR) as *const u32);
            let n = gich_vtr_list_regs(vtr);
            if n < 4 {
                0
            } else {
                write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
                write_volatile((GICH_BASE + GICH_APR) as *mut u32, 0);
                for idx in 0..4usize {
                    write_volatile((GICH_BASE + gich_lr_offset(idx)) as *mut u32, 0);
                }
                write_volatile((GICD_BASE + GICD_IPRIORITYR6) as *mut u32, 0x8080_8080);
                write_volatile(
                    (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                    1u32 << GIC_MAINT_PPI_INTID,
                );
                write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
                write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
                write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
                write_volatile(
                    (GICH_BASE + gich_lr_offset(0)) as *mut u32,
                    gich_lr_pending(K38_VSPI_LOW, K38_PRIO_LOW),
                );
                write_volatile(
                    (GICH_BASE + gich_lr_offset(1)) as *mut u32,
                    gich_lr_pending_eoi(K38_VSPI_HIGH, K38_PRIO_HIGH),
                );
                write_volatile(
                    (GICH_BASE + GICH_HCR) as *mut u32,
                    GICH_HCR_EN | GICH_HCR_UIE,
                );
                core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
                n
            }
        };
        if list_regs < 4 {
            zero_scrub_frame(stack_pa);
            let _ = alloc.free_frame(stack_pa);
            return (0, false, false, false);
        }

        let guest_vbar = (&raw const __k38_guest_vectors) as u64;
        let saved_hcr: u64;
        // SAFETY: Configure guest `VBAR_EL1`, route physical `PPI 25` to `EL2` via `HCR_EL2.IMO`,
        // enter the K38 guest, and restore `HCR_EL2` and `VBAR_EL1` after `HVC #0x33`.
        let guest_ret = unsafe {
            core::arch::asm!(
                "mrs {old_h}, hcr_el2",
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "isb",
                old_h = out(reg) saved_hcr,
                vbar = in(reg) guest_vbar,
                options(nomem, nostack),
            );
            let new_hcr = (saved_hcr & !HCR_EL2_VI) | HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) new_hcr,
                options(nomem, nostack),
            );
            let ret = k12_enter_el1(
                (&raw const __k38_guest_el1) as u64,
                (stack_pa + PAGE_SIZE) as u64,
                0,
                0,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr hcr_el2, {old_h}",
                "msr vbar_el1, xzr",
                "isb",
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
            ret
        };

        // SAFETY: Mask `PPI 25`, sample `GICH_ELRSR0` and `LR0`/`LR1`, then clear `GICH` state.
        let (elrsr0, lr0_after, lr1_after) = unsafe {
            write_volatile(
                (GICD_BASE + GICD_ICENABLER0) as *mut u32,
                1u32 << GIC_MAINT_PPI_INTID,
            );
            let elrsr = read_volatile((GICH_BASE + GICH_ELRSR0) as *const u32);
            let lr0 = read_volatile((GICH_BASE + gich_lr_offset(0)) as *const u32);
            let lr1 = read_volatile((GICH_BASE + gich_lr_offset(1)) as *const u32);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_APR) as *mut u32, 0);
            for idx in 0..4usize {
                write_volatile((GICH_BASE + gich_lr_offset(idx)) as *mut u32, 0);
            }
            (elrsr, lr0, lr1)
        };

        zero_scrub_frame(stack_pa);
        let freed_ok = alloc.free_frame(stack_pa);

        let maint_irq = K38_MAINT_IRQ_ID.load(Ordering::SeqCst);
        let misr = K38_MAINT_MISR.load(Ordering::SeqCst);
        let eisr0 = K38_MAINT_EISR0.load(Ordering::SeqCst);
        let maint_count = K38_MAINT_COUNT.load(Ordering::SeqCst);
        let expected_order = k38_pack_irq_order(K38_VSPI_HIGH, K38_VSPI_REFILL, K38_VSPI_LOW);
        let prio_ord_ok = freed_ok
            && guest_ret == expected_order
            && K38_GUEST_ORDER.load(Ordering::SeqCst) == expected_order
            && K38_GUEST_COUNT.load(Ordering::SeqCst) == 3;
        let eoi_refill_ok = maint_irq == GIC_MAINT_PPI_INTID
            && (misr & GICH_MISR_EOI) != 0
            && (misr & GICH_MISR_U) != 0
            && eisr0 == (1u32 << 1)
            && maint_count == 1
            && K38_REFILL_DONE.load(Ordering::SeqCst);
        let lr_drain_ok = list_regs >= 4
            && gich_all_lrs_empty(elrsr0, list_regs)
            && gich_lr_state(lr0_after) == 0
            && gich_lr_state(lr1_after) == 0;
        (maint_irq, prio_ord_ok, eoi_refill_ok, lr_drain_ok)
    }

    /// Secondary `EL2` core entry for K39 dual-core Stage-2 TLB shootdown verification.
    #[unsafe(no_mangle)]
    pub extern "C" fn k39_el2_cpu1_main() -> ! {
        let el = u32::from(read_current_el());
        let vbar = (&raw const __k7_vectors) as u64;
        let mpidr: u64;
        let vbar_readback: u64;
        // SAFETY: Reading `MPIDR_EL1` and installing `VBAR_EL2` are valid at `EL2`.
        unsafe {
            core::arch::asm!("mrs {m}, mpidr_el1", m = out(reg) mpidr, options(nomem, nostack));
            core::arch::asm!(
                "msr vbar_el2, {base}",
                "isb",
                "mrs {out}, vbar_el2",
                base = in(reg) vbar,
                out = out(reg) vbar_readback,
                options(nomem, nostack),
            );
        }
        let aff0 = u32::from(decode_mpidr_aff0(mpidr));
        let mmu_ok = vbar_readback == vbar && enable_el2_stage1_mmu_on_secondary();
        let vttbr = vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A);
        let hcr: u64;
        // SAFETY: `pCPU 0` finalized `L1_STAGE2`/`L2_STAGE2_A`/`L2_STAGE2_B` before `PSCI CPU_ON`.
        unsafe {
            core::arch::asm!(
                "msr vtcr_el2, {vtcr}",
                "msr vttbr_el2, {vttbr}",
                "dsb ish",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "msr sctlr_el1, xzr",
                "mrs {hcr}, hcr_el2",
                "orr {hcr}, {hcr}, {flags}",
                "msr hcr_el2, {hcr}",
                "isb",
                "mrs {hcr}, hcr_el2",
                vtcr = in(reg) VTCR_EL2_K7,
                vttbr = in(reg) vttbr,
                flags = in(reg) HCR_EL2_K7,
                hcr = out(reg) hcr,
            );
        }
        let s2_ok = (hcr & 1) != 0;
        K39_CPU1_EL.store(el, Ordering::SeqCst);
        K39_CPU1_MPIDR.store(aff0, Ordering::SeqCst);
        K39_CPU1_MMU_OK.store(mmu_ok && s2_ok, Ordering::SeqCst);
        K39_CPU1_ONLINE.store(true, Ordering::SeqCst);
        // SAFETY: Publish online state and wake `pCPU 0`.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }

        if mmu_ok && s2_ok {
            // SAFETY: Guest code lives in `RO+X` `L2[0]`, stack and mailbox in `RW+XN` `L3[1..=2]`.
            let _ = unsafe {
                k12_enter_el1(
                    (&raw const __k39_guest_cpu1_el1) as u64,
                    K39_STACK_IPA + PAGE_SIZE as u64,
                    K39_TARGET_IPA,
                    K39_SYNC_IPA,
                    SPSR_EL2_EL1H_DAIF,
                )
            };
        }

        K39_CPU1_DONE.store(true, Ordering::SeqCst);
        // SAFETY: Publish completion before powering off `pCPU 1`.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }
        psci_el2_cpu_off();
    }

    fn run_k39_smp_tlb_shootdown_test() -> (u32, bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (1, false, false, false);
        };
        let Some(target_pa) = alloc.alloc_frame() else {
            return (1, false, false, false);
        };
        let Some(stack_pa) = alloc.alloc_frame() else {
            let _ = alloc.free_frame(target_pa);
            return (1, false, false, false);
        };
        let Some(sync_pa) = alloc.alloc_frame() else {
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(target_pa);
            return (1, false, false, false);
        };
        let Some(cpu1_el2_stack_pa) = alloc.alloc_frame() else {
            let _ = alloc.free_frame(sync_pa);
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(target_pa);
            return (1, false, false, false);
        };
        zero_scrub_frame(target_pa);
        zero_scrub_frame(stack_pa);
        zero_scrub_frame(sync_pa);
        zero_scrub_frame(cpu1_el2_stack_pa);

        let spec = K39Stage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            target_pa: target_pa as u64,
            stack_pa: stack_pa as u64,
            sync_pa: sync_pa as u64,
        };
        // SAFETY: Single-core `EL2` owns Stage-2 table buffers before booting `pCPU 1`.
        let built = unsafe {
            build_stage2_k39_shootdown(
                spec,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            )
        };
        if !built {
            zero_scrub_frame(cpu1_el2_stack_pa);
            zero_scrub_frame(sync_pa);
            zero_scrub_frame(stack_pa);
            zero_scrub_frame(target_pa);
            let _ = alloc.free_frame(cpu1_el2_stack_pa);
            let _ = alloc.free_frame(sync_pa);
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(target_pa);
            return (1, false, false, false);
        }

        // Load `VMID 1` on `pCPU 0` so `TLBI IPAS2E1IS` targets `pCPU 1`'s `VMID 1` TLB entries.
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        K39_CPU1_ONLINE.store(false, Ordering::SeqCst);
        K39_CPU1_MMU_OK.store(false, Ordering::SeqCst);
        K39_CPU1_EL.store(0, Ordering::SeqCst);
        K39_CPU1_MPIDR.store(u32::MAX, Ordering::SeqCst);
        K39_CPU1_GUEST_OK.store(false, Ordering::SeqCst);
        K39_CPU1_DONE.store(false, Ordering::SeqCst);
        K39_RO_FAULT_SEEN.store(false, Ordering::SeqCst);
        K39_RO_FAULT_CPU.store(u32::MAX, Ordering::SeqCst);
        K39_UNMAP_FAULT_SEEN.store(false, Ordering::SeqCst);
        K39_UNMAP_FAULT_CPU.store(u32::MAX, Ordering::SeqCst);
        K39_UNEXPECTED_TRAP.store(false, Ordering::SeqCst);
        K39_ACTIVE.store(true, Ordering::SeqCst);

        let psci_ret = psci_el2_cpu_on(
            1,
            (&raw const __k39_el2_cpu1_entry) as u64,
            (cpu1_el2_stack_pa + PAGE_SIZE) as u64,
        );
        let mut spins = 0u32;
        while psci_ret == 0 && !K39_CPU1_ONLINE.load(Ordering::SeqCst) && spins < 50_000_000 {
            core::hint::spin_loop();
            spins += 1;
        }
        let booted_ok = psci_ret == 0
            && K39_CPU1_ONLINE.load(Ordering::SeqCst)
            && K39_CPU1_MMU_OK.load(Ordering::SeqCst)
            && K39_CPU1_EL.load(Ordering::SeqCst) == 2
            && K39_CPU1_MPIDR.load(Ordering::SeqCst) == 1;

        let mut phase1_ok = false;
        let mut phase2_ok = false;
        if booted_ok {
            // SAFETY: `sync_pa` and `target_pa` are owned `4 KiB` RAM frames; `pCPU 1` updates
            // `sync_pa` mailboxes after each phase.
            unsafe {
                let mut s1 = 0u32;
                while read_volatile(sync_pa as *const u64) != 1 && s1 < 50_000_000 {
                    core::hint::spin_loop();
                    s1 += 1;
                }
                phase1_ok = read_volatile(sync_pa as *const u64) == 1
                    && read_volatile(target_pa as *const u64) == K39_PHASE1_MAGIC;

                // Phase 2: downgrade `L3[0]` RW -> RO and broadcast `TLBI VMALLS12E1IS`.
                write_volatile(
                    &raw mut (*L2_STAGE2_B.0.get()).0[0],
                    s2_l3_page(target_pa as u64, false, false),
                );
                core::arch::asm!(
                    "dsb ishst",
                    "tlbi vmalls12e1is",
                    "dsb ish",
                    "isb",
                    options(nomem, nostack),
                );
                write_volatile((sync_pa + 8) as *mut u64, 1);
                core::arch::asm!("dsb ish", "sev", options(nomem, nostack));

                let mut s2 = 0u32;
                while read_volatile((sync_pa + 16) as *const u64) != 1 && s2 < 50_000_000 {
                    core::hint::spin_loop();
                    s2 += 1;
                }
                phase2_ok = read_volatile((sync_pa + 16) as *const u64) == 1;

                // Phase 3: unmap `L3[0]` and broadcast surgical `TLBI IPAS2E1IS` + `TLBI VMALLE1IS`.
                write_volatile(&raw mut (*L2_STAGE2_B.0.get()).0[0], 0);
                let ipa_s12 = k39_tlbi_ipas2_arg(K39_TARGET_IPA);
                core::arch::asm!(
                    "dsb ishst",
                    "tlbi ipas2e1is, {ipa}",
                    "dsb ish",
                    "tlbi vmalle1is",
                    "dsb ish",
                    "isb",
                    ipa = in(reg) ipa_s12,
                    options(nomem, nostack),
                );
                write_volatile((sync_pa + 24) as *mut u64, 1);
                core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
            }
        }

        let mut done_spins = 0u32;
        while psci_ret == 0 && !K39_CPU1_DONE.load(Ordering::SeqCst) && done_spins < 50_000_000 {
            core::hint::spin_loop();
            done_spins += 1;
        }
        let Some((final_word, freed_ok)) = mn_k::k39_after_cpu_off(
            psci_ret,
            20_000_000,
            || psci_el2_affinity_info(1),
            || {
                K39_ACTIVE.store(false, Ordering::SeqCst);

                // SAFETY: `pCPU 1` is powered off before reading and scrubbing the shared frames.
                let final_word = unsafe { read_volatile(target_pa as *const u64) };
                zero_scrub_frame(cpu1_el2_stack_pa);
                zero_scrub_frame(sync_pa);
                zero_scrub_frame(stack_pa);
                zero_scrub_frame(target_pa);
                let freed_ok = alloc.free_frame(cpu1_el2_stack_pa)
                    && alloc.free_frame(sync_pa)
                    && alloc.free_frame(stack_pa)
                    && alloc.free_frame(target_pa);
                (final_word, freed_ok)
            },
        ) else {
            // Later tests rebuild the allocator and Stage-2 tables over the same memory.
            write_banner(
                b"Mandrh Substrate-K K39 cpu1_off=err\n",
                pl011_tx_full,
                pl011_write,
            );
            psci_el2_system_off();
        };

        let online_ok = booted_ok && K39_CPU1_DONE.load(Ordering::SeqCst);
        let smp_shoot = if online_ok { 2 } else { 1 };
        let no_trap =
            !K39_UNEXPECTED_TRAP.load(Ordering::SeqCst) && K39_CPU1_GUEST_OK.load(Ordering::SeqCst);
        let ro_is_ok = online_ok
            && no_trap
            && phase1_ok
            && K39_RO_FAULT_SEEN.load(Ordering::SeqCst)
            && K39_RO_FAULT_CPU.load(Ordering::SeqCst) == 1;
        let ipa_is_ok = online_ok
            && no_trap
            && phase2_ok
            && K39_UNMAP_FAULT_SEEN.load(Ordering::SeqCst)
            && K39_UNMAP_FAULT_CPU.load(Ordering::SeqCst) == 1;
        let no_leak_ok = online_ok && no_trap && final_word == K39_PHASE1_MAGIC && freed_ok;
        (smp_shoot, ro_is_ok, ipa_is_ok, no_leak_ok)
    }

    fn k40_observation_ns() -> Option<u64> {
        let ticks: u64;
        let freq: u64;
        // SAFETY: EL2 can read the physical counter and its 32-bit frequency at guest exit.
        unsafe {
            core::arch::asm!(
                "isb",
                "mrs {ticks}, cntpct_el0",
                "mrs {freq}, cntfrq_el0",
                ticks = out(reg) ticks,
                freq = out(reg) freq,
                options(nostack),
            );
        }
        let seconds = ticks.checked_div(freq)?;
        let ns = seconds.checked_mul(1_000_000_000)?;
        ns.checked_add((ticks % freq) * 1_000_000_000 / freq)
    }

    fn run_k40_vserr_vfiq_watchdog_vmgen_test() -> (u32, bool, u32, u32) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, 0, 0);
        };
        let Some(vmgen_pa) = alloc.alloc_frame() else {
            return (0, false, 0, 0);
        };
        let Some(stack_pa) = alloc.alloc_frame() else {
            let _ = alloc.free_frame(vmgen_pa);
            return (0, false, 0, 0);
        };
        zero_scrub_frame(vmgen_pa);
        zero_scrub_frame(stack_pa);

        let gen1 = k40_vmgenid_for_epoch(1);
        // SAFETY: `vmgen_pa` is a freshly allocated, exclusively owned `4 KiB` RAM frame.
        unsafe {
            write_volatile(vmgen_pa as *mut u64, gen1[0]);
            write_volatile((vmgen_pa + 8) as *mut u64, gen1[1]);
        }

        let spec = K40Stage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            vmgen_pa: vmgen_pa as u64,
            stack_pa: stack_pa as u64,
        };
        // SAFETY: Single-core `EL2` rebuilds Stage-2 tables for `VMID 1` in K40.
        let built = unsafe {
            build_stage2_k40_vmgen(
                spec,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            )
        };
        if !built {
            zero_scrub_frame(stack_pa);
            zero_scrub_frame(vmgen_pa);
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(vmgen_pa);
            return (0, false, 0, 0);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        K40_VMGEN_PA.store(vmgen_pa as u64, Ordering::Release);
        K40_VFIQ_SEEN.store(false, Ordering::SeqCst);
        K40_VSERROR_SEEN.store(false, Ordering::SeqCst);
        K40_VMGEN_BUMPED.store(false, Ordering::SeqCst);
        K40_VMGEN_RO_FAULT.store(false, Ordering::SeqCst);
        K40_GUEST_OK.store(false, Ordering::SeqCst);
        K40_GUEST_SERR_EC.store(0, Ordering::SeqCst);
        K40_GUEST_VMGEN_IRQ.store(0, Ordering::SeqCst);
        K40_ACTIVE.store(true, Ordering::SeqCst);

        // Phase A: Virtual FIQ, Virtual SError (`ESR_EL1.EC = 47`), `VMGENID` bump + `vSPI 55`,
        // and Stage-2 `L3` `RO` tamper fault.
        let saved_hcr: u64;
        let guest_vbar = (&raw const __k40_guest_vectors) as u64;
        // SAFETY: Program `GICH`, `VBAR_EL1`, and `HCR_EL2.(AMO | FMO | VF | VSE | IMO)` before
        // entering the K40 guest, then sample `GICH_LR0` and restore `HCR_EL2`.
        let lr0_after = unsafe {
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_APR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
            core::arch::asm!(
                "mrs {old_h}, hcr_el2",
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "isb",
                old_h = out(reg) saved_hcr,
                vbar = in(reg) guest_vbar,
                options(nomem, nostack),
            );
            let hcr_a = (saved_hcr & !HCR_EL2_VI)
                | HCR_EL2_K7
                | HCR_EL2_IMO
                | HCR_EL2_FMO
                | HCR_EL2_AMO
                | HCR_EL2_VF
                | HCR_EL2_VSE;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr_a,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k40_guest_el1) as u64,
                K40_STACK_IPA + PAGE_SIZE as u64,
                K40_VMGEN_IPA,
                0,
                SPSR_EL2_EL1H_DAIF,
            );
            let lr0 = read_volatile((GICH_BASE + GICH_LR0) as *const u32);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_APR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            core::arch::asm!(
                "msr hcr_el2, {old_h}",
                "msr vbar_el1, xzr",
                "isb",
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
            lr0
        };

        let guest_ok = K40_GUEST_OK.load(Ordering::SeqCst);
        let guest_irq = K40_GUEST_VMGEN_IRQ.load(Ordering::SeqCst);
        let audit = if guest_ok
            && K40_VMGEN_BUMPED.load(Ordering::SeqCst)
            && K40_VMGEN_RO_FAULT.load(Ordering::SeqCst)
            && gich_lr_state(lr0_after) == 0
        {
            // SAFETY: The guest has exited and EL2 still owns the VMGENID frame.
            let page = unsafe {
                [
                    read_volatile(vmgen_pa as *const u64),
                    read_volatile((vmgen_pa + 8) as *const u64),
                ]
            };
            k40_observation_ns().and_then(|ns| mn_k::K40Audit::observe_vmgen(ns, guest_irq, page))
        } else {
            None
        };
        let vmgen_irq = if audit.is_some() { guest_irq } else { 0 };

        // Phase B: Evict an uncooperative `DAIF = 0x3C0` infinite-loop guest via `CNTHP` `PPI 26`.
        K12_PREEMPT_IRQ_SEEN.store(false, Ordering::SeqCst);
        K12_PREEMPT_IRQ_ID.store(0, Ordering::SeqCst);
        // SAFETY: Enable `CNTHP` `PPI 26`, arm a `5 ms` countdown, enter the wedged guest,
        // then disarm timer, mask `PPI 26`, and restore `HCR_EL2`.
        unsafe {
            write_volatile((GICD_BASE + GICD_IPRIORITYR6) as *mut u32, 0x8080_8080);
            write_volatile(
                (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                1u32 << EL2_TIMER_PPI_INTID,
            );
            write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
            let hcr_b =
                (saved_hcr & !(HCR_EL2_VI | HCR_EL2_VF | HCR_EL2_VSE)) | HCR_EL2_K7 | HCR_EL2_IMO;
            core::arch::asm!(
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) hcr_b,
                options(nomem, nostack),
            );
            let freq: u64;
            core::arch::asm!("mrs {f}, cntfrq_el0", f = out(reg) freq, options(nomem, nostack));
            let ticks = u64::from(timer_countdown_ticks(freq));
            core::arch::asm!(
                "msr cnthp_tval_el2, {t}",
                "msr cnthp_ctl_el2, {en}",
                "isb",
                t = in(reg) ticks,
                en = in(reg) 1u64,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k40_wedged_guest_el1) as u64,
                K40_STACK_IPA + PAGE_SIZE as u64,
                0,
                0,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr cnthp_ctl_el2, xzr",
                "msr hcr_el2, {old_h}",
                "isb",
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
            write_volatile(
                (GICD_BASE + GICD_ICENABLER0) as *mut u32,
                1u32 << EL2_TIMER_PPI_INTID,
            );
        }

        K40_ACTIVE.store(false, Ordering::SeqCst);
        K40_VMGEN_PA.store(0, Ordering::Release);

        let timer_irq = K12_PREEMPT_IRQ_ID.load(Ordering::SeqCst);
        let audit_ok = K12_PREEMPT_IRQ_SEEN.load(Ordering::SeqCst)
            && audit
                .zip(k40_observation_ns())
                .is_some_and(|(ring, ns)| ring.observe_watchdog(ns, timer_irq));

        zero_scrub_frame(stack_pa);
        zero_scrub_frame(vmgen_pa);
        let freed_ok = alloc.free_frame(stack_pa) && alloc.free_frame(vmgen_pa);

        let vserr_ec = if guest_ok
            && K40_VSERROR_SEEN.load(Ordering::SeqCst)
            && K40_GUEST_SERR_EC.load(Ordering::SeqCst) == ESR_EC_SERROR
        {
            ESR_EC_SERROR
        } else {
            0
        };
        let vfiq_ok = guest_ok && K40_VFIQ_SEEN.load(Ordering::SeqCst);
        let wdog_irq = if audit_ok && freed_ok { timer_irq } else { 0 };
        (vserr_ec, vfiq_ok, wdog_irq, vmgen_irq)
    }

    fn run_k41_el2_debug_introspection_test() -> (bool, bool, bool, u16) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, false, false, 0);
        };
        let Some(watch_pa) = alloc.alloc_frame() else {
            return (false, false, false, 0);
        };
        let Some(stack_pa) = alloc.alloc_frame() else {
            let _ = alloc.free_frame(watch_pa);
            return (false, false, false, 0);
        };
        zero_scrub_frame(watch_pa);
        zero_scrub_frame(stack_pa);
        // SAFETY: `watch_pa` is a freshly allocated, exclusively owned `4 KiB` RAM frame.
        unsafe {
            write_volatile(watch_pa as *mut u64, K41_WATCH_INIT);
        }

        let spec = K41Stage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            watch_pa: watch_pa as u64,
            stack_pa: stack_pa as u64,
        };
        // SAFETY: Single-core `EL2` rebuilds Stage-2 tables for `VMID 1` in K41.
        let built = unsafe {
            build_stage2_k41_debug(
                spec,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            )
        };
        if !built {
            zero_scrub_frame(stack_pa);
            zero_scrub_frame(watch_pa);
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(watch_pa);
            return (false, false, false, 0);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        K41_BPT_SEEN.store(false, Ordering::SeqCst);
        K41_BPT_PC_OK.store(false, Ordering::SeqCst);
        K41_WPT_COUNT.store(0, Ordering::SeqCst);
        K41_WPT_FAR_OK.store(false, Ordering::SeqCst);
        K41_SSTEP_START_PC.store(0, Ordering::SeqCst);
        K41_SSTEP_SEEN.store(false, Ordering::SeqCst);
        K41_SSTEP_PC_OK.store(false, Ordering::SeqCst);
        K41_BRK_IMM_SEEN.store(0, Ordering::SeqCst);
        K41_GUEST_OK.store(false, Ordering::SeqCst);
        K41_ACTIVE.store(true, Ordering::SeqCst);

        let bpt_addr = (&raw const __k41_bpt_target) as u64;
        let saved_mdcr: u64;
        // SAFETY: Unlock OS Lock, route debug exceptions to `EL2` via `MDCR_EL2.TDE`, arm
        // breakpoint 0 and store-only watchpoint 0, run the guest with `PSTATE.D = 0`, then
        // clear all debug registers and restore `MDCR_EL2`.
        unsafe {
            core::arch::asm!(
                "msr oslar_el1, xzr",
                "isb",
                "mrs {old_m}, mdcr_el2",
                old_m = out(reg) saved_mdcr,
                options(nomem, nostack),
            );
            let new_mdcr = saved_mdcr | MDCR_EL2_TDE;
            let mdscr = MDSCR_EL1_MDE | MDSCR_EL1_KDE;
            core::arch::asm!(
                "msr mdcr_el2, {m}",
                "msr sctlr_el1, xzr",
                "msr dbgbvr0_el1, {bvr}",
                "msr dbgbcr0_el1, {bcr}",
                "msr dbgwvr0_el1, {wvr}",
                "msr dbgwcr0_el1, {wcr}",
                "msr mdscr_el1, {d}",
                "isb",
                m = in(reg) new_mdcr,
                bvr = in(reg) bpt_addr,
                bcr = in(reg) DBGBCR_EL1_ENABLE,
                wvr = in(reg) K41_WATCH_IPA,
                wcr = in(reg) DBGWCR_EL1_STORE_8B,
                d = in(reg) mdscr,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k41_debug_guest_el1) as u64,
                K41_STACK_IPA + PAGE_SIZE as u64,
                K41_WATCH_IPA,
                0,
                SPSR_EL2_EL1H_DEBUG_UNMASKED,
            );
            core::arch::asm!(
                "msr dbgbcr0_el1, xzr",
                "msr dbgbvr0_el1, xzr",
                "msr dbgwcr0_el1, xzr",
                "msr dbgwvr0_el1, xzr",
                "msr mdscr_el1, xzr",
                "msr mdcr_el2, {old_m}",
                "isb",
                old_m = in(reg) saved_mdcr,
                options(nomem, nostack),
            );
        }

        K41_ACTIVE.store(false, Ordering::SeqCst);
        // SAFETY: Guest has exited; verify watched store committed `K41_WATCH_MAGIC`.
        let watch_val = unsafe { read_volatile(watch_pa as *const u64) };
        zero_scrub_frame(stack_pa);
        zero_scrub_frame(watch_pa);
        let freed_ok = alloc.free_frame(stack_pa) && alloc.free_frame(watch_pa);

        let guest_ok = K41_GUEST_OK.load(Ordering::SeqCst) && freed_ok;
        let bpt_ok =
            guest_ok && K41_BPT_SEEN.load(Ordering::SeqCst) && K41_BPT_PC_OK.load(Ordering::SeqCst);
        let wpt_ok = guest_ok
            && K41_WPT_COUNT.load(Ordering::SeqCst) == 1
            && K41_WPT_FAR_OK.load(Ordering::SeqCst)
            && watch_val == K41_WATCH_MAGIC;
        let sstep_ok = guest_ok
            && K41_SSTEP_SEEN.load(Ordering::SeqCst)
            && K41_SSTEP_PC_OK.load(Ordering::SeqCst);
        let brk_imm = if guest_ok {
            K41_BRK_IMM_SEEN.load(Ordering::SeqCst) as u16
        } else {
            0
        };
        (bpt_ok, wpt_ok, sstep_ok, brk_imm)
    }

    fn run_k42_cache_mem_traps_test() -> (bool, usize, bool, bool) {
        let dczid: u64;
        // SAFETY: Reading `DCZID_EL0` is non-faulting at `EL2`.
        unsafe {
            core::arch::asm!("mrs {d}, dczid_el0", d = out(reg) dczid, options(nomem, nostack));
        }
        let Some(block_bytes) = decode_dczid_block_bytes(dczid) else {
            return (false, 0, false, false);
        };
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, 0, false, false);
        };
        let Some(data_pa) = alloc.alloc_frame() else {
            return (false, 0, false, false);
        };
        let Some(stack_pa) = alloc.alloc_frame() else {
            let _ = alloc.free_frame(data_pa);
            return (false, 0, false, false);
        };
        zero_scrub_frame(data_pa);
        zero_scrub_frame(stack_pa);
        // SAFETY: `data_pa` is a freshly allocated, exclusively owned `4 KiB` RAM frame.
        unsafe {
            core::ptr::write_bytes(data_pa as *mut u8, 0xA5, block_bytes);
            write_volatile((data_pa + block_bytes) as *mut u64, K42_TAIL_CANARY);
        }

        let spec = K41Stage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            watch_pa: data_pa as u64,
            stack_pa: stack_pa as u64,
        };
        // SAFETY: Single-core `EL2` reuses `build_stage2_k41_debug` for `VMID 1` in K42.
        let built = unsafe {
            build_stage2_k41_debug(
                spec,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            )
        };
        if !built {
            zero_scrub_frame(stack_pa);
            zero_scrub_frame(data_pa);
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(data_pa);
            return (false, 0, false, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        K42_DATA_PA.store(data_pa as u64, Ordering::Release);
        K42_DCZVA_BYTES.store(block_bytes as u32, Ordering::Release);
        K42_TRVM_TRAPPED.store(false, Ordering::SeqCst);
        K42_TDZ_TRAPPED.store(false, Ordering::SeqCst);
        K42_TPC_TRAPPED.store(false, Ordering::SeqCst);
        K42_TPU_TRAPPED.store(false, Ordering::SeqCst);
        K42_GUEST_OK.store(false, Ordering::SeqCst);
        K42_ACTIVE.store(true, Ordering::SeqCst);

        let saved_hcr: u64;
        // SAFETY: Enable `HCR_EL2.(TRVM | TDZ | TPC | TPU)`, enter K42 guest with real
        // `TTBR0_EL1 = 0`, then restore `HCR_EL2`.
        unsafe {
            core::arch::asm!("mrs {old_h}, hcr_el2", old_h = out(reg) saved_hcr, options(nomem, nostack));
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI))
                | HCR_EL2_K7
                | HCR_EL2_TRVM
                | HCR_EL2_TDZ
                | HCR_EL2_TPC
                | HCR_EL2_TPU;
            core::arch::asm!(
                "msr sctlr_el1, xzr",
                "msr ttbr0_el1, xzr",
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) new_hcr,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k42_cache_traps_guest_el1) as u64,
                K42_STACK_IPA + PAGE_SIZE as u64,
                K42_DATA_IPA,
                block_bytes as u64,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr hcr_el2, {old_h}",
                "isb",
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
        }

        K42_ACTIVE.store(false, Ordering::SeqCst);
        K42_DATA_PA.store(0, Ordering::Release);

        // SAFETY: Guest has exited; verify exact `block_bytes` zeroed and canary intact.
        let zero_span_ok = unsafe {
            let bytes = core::slice::from_raw_parts(data_pa as *const u8, block_bytes);
            let tail = read_volatile((data_pa + block_bytes) as *const u64);
            bytes.iter().all(|&b| b == 0) && tail == K42_TAIL_CANARY
        };

        zero_scrub_frame(stack_pa);
        zero_scrub_frame(data_pa);
        let freed_ok = alloc.free_frame(stack_pa) && alloc.free_frame(data_pa);

        let guest_ok = K42_GUEST_OK.load(Ordering::SeqCst) && freed_ok;
        let trvm_ok = guest_ok && K42_TRVM_TRAPPED.load(Ordering::SeqCst);
        let tdz_bytes = if guest_ok && K42_TDZ_TRAPPED.load(Ordering::SeqCst) && zero_span_ok {
            block_bytes
        } else {
            0
        };
        let tpc_ok = guest_ok && K42_TPC_TRAPPED.load(Ordering::SeqCst);
        let tpu_ok = guest_ok && K42_TPU_TRAPPED.load(Ordering::SeqCst);
        (trvm_ok, tdz_bytes, tpc_ok, tpu_ok)
    }

    fn run_k43_hcr_trap_matrix_test() -> (bool, bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, false, false, false);
        };
        let Some(stack_pa) = alloc.alloc_frame() else {
            return (false, false, false, false);
        };
        zero_scrub_frame(stack_pa);

        // SAFETY: Single-core `EL2` reuses `L1_STAGE2` identity map for `VMID 1` in K43.
        let built = unsafe { build_stage2_identity(&mut *L1_STAGE2.0.get()) };
        if !built {
            zero_scrub_frame(stack_pa);
            let _ = alloc.free_frame(stack_pa);
            return (false, false, false, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        K43_TWE_COUNT.store(0, Ordering::SeqCst);
        K43_TTLB_VMALL_TRAPPED.store(false, Ordering::SeqCst);
        K43_TTLB_VA_TRAPPED.store(false, Ordering::SeqCst);
        K43_TSW_TRAPPED.store(false, Ordering::SeqCst);
        K43_TACR_WR_TRAPPED.store(false, Ordering::SeqCst);
        K43_TACR_RD_TRAPPED.store(false, Ordering::SeqCst);
        K43_GUEST_OK.store(false, Ordering::SeqCst);
        K43_ACTIVE.store(true, Ordering::SeqCst);

        let saved_hcr: u64;
        // SAFETY: Enable `HCR_EL2.(TWE | TACR | TSW | TTLB)`, enter K43 guest, then restore `HCR_EL2`.
        unsafe {
            core::arch::asm!("mrs {old_h}, hcr_el2", old_h = out(reg) saved_hcr, options(nomem, nostack));
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI))
                | HCR_EL2_K7
                | HCR_EL2_TWE
                | HCR_EL2_TACR
                | HCR_EL2_TSW
                | HCR_EL2_TTLB;
            core::arch::asm!(
                "msr sctlr_el1, xzr",
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) new_hcr,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k43_hcr_traps_guest_el1) as u64,
                (stack_pa + PAGE_SIZE) as u64,
                0,
                0,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr hcr_el2, {old_h}",
                "isb",
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
        }

        K43_ACTIVE.store(false, Ordering::SeqCst);
        zero_scrub_frame(stack_pa);
        let freed_ok = alloc.free_frame(stack_pa);

        let guest_ok = K43_GUEST_OK.load(Ordering::SeqCst) && freed_ok;
        let twe_ok = guest_ok && K43_TWE_COUNT.load(Ordering::SeqCst) >= 1;
        let ttlb_ok = guest_ok
            && K43_TTLB_VMALL_TRAPPED.load(Ordering::SeqCst)
            && K43_TTLB_VA_TRAPPED.load(Ordering::SeqCst);
        let tsw_ok = guest_ok && K43_TSW_TRAPPED.load(Ordering::SeqCst);
        let tacr_ok = guest_ok
            && K43_TACR_WR_TRAPPED.load(Ordering::SeqCst)
            && K43_TACR_RD_TRAPPED.load(Ordering::SeqCst);
        (twe_ok, ttlb_ok, tsw_ok, tacr_ok)
    }

    fn run_k44_vmmio_widths_sext_test() -> (u8, bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, false, false);
        };
        let Some(stack_pa) = alloc.alloc_frame() else {
            return (0, false, false, false);
        };
        zero_scrub_frame(stack_pa);

        // SAFETY: Single-core `EL2` reuses `L1_STAGE2` identity map for `VMID 1` in K44.
        let built = unsafe { build_stage2_identity(&mut *L1_STAGE2.0.get()) };
        if !built {
            zero_scrub_frame(stack_pa);
            let _ = alloc.free_frame(stack_pa);
            return (0, false, false, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Single-core `EL2` exclusively owns `K44_BANK` before enabling `K44_ACTIVE`.
        unsafe {
            (*K44_BANK.0.get()).reset();
        }
        K44_WR_WIDTH_MASK.store(0, Ordering::SeqCst);
        K44_RD_WIDTH_MASK.store(0, Ordering::SeqCst);
        K44_SSE_MASK.store(0, Ordering::SeqCst);
        K44_XZR_WR_SEEN.store(false, Ordering::SeqCst);
        K44_ISV0_REJECTED.store(false, Ordering::SeqCst);
        K44_GUEST_OK.store(false, Ordering::SeqCst);
        K44_ACTIVE.store(true, Ordering::SeqCst);

        let saved_hcr: u64;
        // SAFETY: Enter K44 guest with `HCR_EL2_K7` Stage-2 enabled and restore `HCR_EL2`.
        unsafe {
            core::arch::asm!("mrs {old_h}, hcr_el2", old_h = out(reg) saved_hcr, options(nomem, nostack));
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7;
            core::arch::asm!(
                "msr sctlr_el1, xzr",
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) new_hcr,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k44_mmio_guest_el1) as u64,
                (stack_pa + PAGE_SIZE) as u64,
                K44_VMMIO_IPA,
                0,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr hcr_el2, {old_h}",
                "isb",
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
        }

        K44_ACTIVE.store(false, Ordering::SeqCst);
        zero_scrub_frame(stack_pa);
        let freed_ok = alloc.free_frame(stack_pa);

        let guest_ok = K44_GUEST_OK.load(Ordering::SeqCst) && freed_ok;
        let both_widths =
            K44_WR_WIDTH_MASK.load(Ordering::SeqCst) & K44_RD_WIDTH_MASK.load(Ordering::SeqCst);
        let widths = if guest_ok {
            (both_widths & 0xF).count_ones() as u8
        } else {
            0
        };
        let sext_ok = guest_ok && K44_SSE_MASK.load(Ordering::SeqCst) == 0xF;
        let xzr_ok = guest_ok && K44_XZR_WR_SEEN.load(Ordering::SeqCst);
        let isv0_rej_ok = guest_ok && K44_ISV0_REJECTED.load(Ordering::SeqCst);
        (widths, sext_ok, xzr_ok, isv0_rej_ok)
    }

    fn k45_wait_cntv_wakeup(forward_vppi: bool) -> u32 {
        // SAFETY: `GICH_LR0` is identity-mapped Device-nGnRnE MMIO on QEMU `virt`.
        let lr0 = unsafe { read_volatile((GICH_BASE + GICH_LR0) as *const u32) };
        if gich_lr_state(lr0) != 0 {
            if !forward_vppi {
                // SAFETY: Clear prior forwarded `vPPI` and disable `CNTV` on powerdown resume.
                unsafe {
                    write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
                    core::arch::asm!("msr cntv_ctl_el0, xzr", "isb", options(nomem, nostack));
                }
            }
            return VTIMER_PPI_INTID;
        }
        let mut fired = false;
        for _ in 0..50_000_000u32 {
            let ctl: u64;
            // SAFETY: Reading `CNTV_CTL_EL0` is non-faulting at `EL2`.
            unsafe {
                core::arch::asm!("mrs {c}, cntv_ctl_el0", c = out(reg) ctl, options(nomem, nostack));
            }
            if (ctl & (1u64 << 2)) != 0 {
                fired = true;
                break;
            }
            core::hint::spin_loop();
        }
        if fired {
            // SAFETY: Synchronize `CNTV` ISTATUS before polling `GICC_IAR` while `DAIF.I = 1`.
            unsafe {
                core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
            }
            for _ in 0..1_000_000u32 {
                // SAFETY: `GICC_IAR` is identity-mapped Device-nGnRnE MMIO on QEMU `virt`.
                let iar = unsafe { read_volatile((GICC_BASE + GICC_IAR) as *const u32) };
                let intid = iar & 0x03FF;
                if intid == VTIMER_PPI_INTID {
                    let ctl_val = if forward_vppi { 0b11u64 } else { 0u64 };
                    // SAFETY: Mask/stop `CNTV`, EOI physical `PPI 27`, and optionally pend `vPPI 27`.
                    unsafe {
                        core::arch::asm!(
                            "msr cntv_ctl_el0, {c}",
                            "isb",
                            c = in(reg) ctl_val,
                            options(nomem, nostack),
                        );
                        write_volatile((GICC_BASE + GICC_EOIR) as *mut u32, iar);
                        let lr = if forward_vppi {
                            gich_lr_pending(VTIMER_PPI_INTID, 0x10)
                        } else {
                            0
                        };
                        write_volatile((GICH_BASE + GICH_LR0) as *mut u32, lr);
                    }
                    return VTIMER_PPI_INTID;
                }
                if intid != 0x03FF {
                    // SAFETY: Ack any unexpected spurious/other IRQ cleanly.
                    unsafe {
                        write_volatile((GICC_BASE + GICC_EOIR) as *mut u32, iar);
                    }
                }
                core::hint::spin_loop();
            }
        }
        // SAFETY: Disable `CNTV` on wakeup timeout so no stale IRQ lingers.
        unsafe {
            core::arch::asm!("msr cntv_ctl_el0, xzr", "isb", options(nomem, nostack));
        }
        0
    }

    fn run_k45_psci_suspend_wakeup_test() -> (bool, u32, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, 0, false, false);
        };
        let Some(stack_pa) = alloc.alloc_frame() else {
            return (false, 0, false, false);
        };
        zero_scrub_frame(stack_pa);

        // SAFETY: Single-core `EL2` reuses `L1_STAGE2` identity map for `VMID 1` in K45.
        let built = unsafe { build_stage2_identity(&mut *L1_STAGE2.0.get()) };
        if !built {
            zero_scrub_frame(stack_pa);
            let _ = alloc.free_frame(stack_pa);
            return (false, 0, false, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Enable `GICv2` `PPI 27` (`CNTV`) and `GICH` with empty `LR0`.
        unsafe {
            write_volatile((GICD_BASE + GICD_IPRIORITYR6) as *mut u32, 0x8080_8080);
            write_volatile(
                (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                1u32 << VTIMER_PPI_INTID,
            );
            write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
        }

        let freq: u64;
        // SAFETY: Reading `CNTFRQ_EL0` is non-faulting at `EL2`.
        unsafe {
            core::arch::asm!("mrs {f}, cntfrq_el0", f = out(reg) freq, options(nomem, nostack));
        }
        let ticks = u64::from(timer_countdown_ticks(freq));

        K45_PSCI_VER_OK.store(false, Ordering::SeqCst);
        K45_PSCI_FEAT_OK.store(false, Ordering::SeqCst);
        K45_STANDBY_IRQ.store(0, Ordering::SeqCst);
        K45_PWRDN_WAKE_OK.store(false, Ordering::SeqCst);
        K45_BAD_EP_REJ.store(false, Ordering::SeqCst);
        K45_GUEST_OK.store(false, Ordering::SeqCst);
        K45_ACTIVE.store(true, Ordering::SeqCst);

        let saved_hcr: u64;
        let guest_vbar = (&raw const __k14_guest_vectors) as u64;
        // SAFETY: Configure Guest `EL1` vectors, `CNTV`, and `HCR_EL2.IMO`, enter K45 guest,
        // then clean up `CNTV`, `GICv2` `PPI 27`, `GICH`, and `HCR_EL2`.
        unsafe {
            core::arch::asm!("mrs {old_h}, hcr_el2", old_h = out(reg) saved_hcr, options(nomem, nostack));
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_IMO;
            core::arch::asm!(
                "msr cntv_ctl_el0, xzr",
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "msr hcr_el2, {h}",
                "isb",
                vbar = in(reg) guest_vbar,
                h = in(reg) new_hcr,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k45_psci_guest_el1) as u64,
                (stack_pa + PAGE_SIZE) as u64,
                ticks,
                (&raw const __k45_resume_entry) as u64,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr cntv_ctl_el0, xzr",
                "msr hcr_el2, {old_h}",
                "isb",
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
            write_volatile(
                (GICD_BASE + GICD_ICENABLER0) as *mut u32,
                1u32 << VTIMER_PPI_INTID,
            );
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
        }

        K45_ACTIVE.store(false, Ordering::SeqCst);
        zero_scrub_frame(stack_pa);
        let freed_ok = alloc.free_frame(stack_pa);

        let guest_ok = K45_GUEST_OK.load(Ordering::SeqCst) && freed_ok;
        let psci_v1_ok = guest_ok
            && K45_PSCI_VER_OK.load(Ordering::SeqCst)
            && K45_PSCI_FEAT_OK.load(Ordering::SeqCst);
        let standby_irq = if guest_ok {
            K45_STANDBY_IRQ.load(Ordering::SeqCst)
        } else {
            0
        };
        let pwrdn_ok = guest_ok && K45_PWRDN_WAKE_OK.load(Ordering::SeqCst);
        let bad_ep_rej = guest_ok && K45_BAD_EP_REJ.load(Ordering::SeqCst);
        (psci_v1_ok, standby_irq, pwrdn_ok, bad_ep_rej)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn k46_el2_cpu1_main() -> ! {
        let vbar = (&raw const __k7_vectors) as u64;
        // SAFETY: Installing `VBAR_EL2` on secondary `EL2` core is valid before enabling MMU.
        let vbar_ok = unsafe {
            let readback: u64;
            core::arch::asm!(
                "msr vbar_el2, {base}",
                "isb",
                "mrs {out}, vbar_el2",
                base = in(reg) vbar,
                out = out(reg) readback,
                options(nomem, nostack),
            );
            readback == vbar
        };
        let mmu_ok = vbar_ok && enable_el2_stage1_mmu_on_secondary();
        let vttbr = vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A);
        let guest_vbar = (&raw const __k14_guest_vectors) as u64;
        let sgi_mask = (1u32 << K46_PHYS_SGI_0TO1) | (1u32 << K46_PHYS_SGI_1TO0);
        let saved_hcr: u64;
        let saved_vmpidr: u64;
        // SAFETY: `pCPU 0` finalized `L1_STAGE2` before `PSCI CPU_ON`; program banked `GICv2`
        // SGI `4`/`5` priorities, enables, `GICH`, `VMPIDR_EL2`, and `HCR_EL2.IMO` locally.
        unsafe {
            core::arch::asm!(
                "mrs {old_h}, hcr_el2",
                "mrs {old_vm}, vmpidr_el2",
                "msr vtcr_el2, {vtcr}",
                "msr vttbr_el2, {vttbr}",
                "dsb ish",
                "tlbi vmalls12e1",
                "dsb ish",
                "isb",
                "msr vmpidr_el2, {vmpidr}",
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "msr hcr_el2, {hcr}",
                "isb",
                old_h = out(reg) saved_hcr,
                old_vm = out(reg) saved_vmpidr,
                vtcr = in(reg) VTCR_EL2_K7,
                vttbr = in(reg) vttbr,
                vmpidr = in(reg) K46_VMPIDR_CPU1,
                vbar = in(reg) guest_vbar,
                hcr = in(reg) HCR_EL2_K7 | HCR_EL2_IMO,
                options(nomem, nostack),
            );
            write_volatile((GICD_BASE + GICD_IPRIORITYR1) as *mut u32, 0x8080_8080);
            write_volatile((GICD_BASE + GICD_ISENABLER0) as *mut u32, sgi_mask);
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
        }
        K46_CPU1_ONLINE.store(mmu_ok, Ordering::SeqCst);
        // SAFETY: Publish online status and wake `pCPU 0`.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }
        if mmu_ok {
            let stack_top = K46_VCPU1_STACK_TOP.load(Ordering::Acquire);
            // SAFETY: `stack_top` points to an owned scrubbed `4 KiB` stack frame for `vCPU 1`.
            let _ = unsafe {
                k12_enter_el1(
                    (&raw const __k46_vcpu1_el1) as u64,
                    stack_top,
                    K46_VGICD_IPA + K46_VGICD_SGIR_OFFSET,
                    0,
                    SPSR_EL2_EL1H_DAIF,
                )
            };
        }
        // SAFETY: Clean up `pCPU 1` banked `GICH`, `GICD` SGI enables, `VMPIDR_EL2`, and `HCR_EL2`.
        unsafe {
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICD_BASE + GICD_ICENABLER0) as *mut u32, sgi_mask);
            core::arch::asm!(
                "msr vmpidr_el2, {old_vm}",
                "msr hcr_el2, {old_h}",
                "isb",
                old_vm = in(reg) saved_vmpidr,
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
        }
        K46_CPU1_DONE.store(true, Ordering::SeqCst);
        // SAFETY: Publish completion before powering off `pCPU 1`.
        unsafe {
            core::arch::asm!("dsb ish", "sev", options(nomem, nostack));
        }
        psci_el2_cpu_off();
    }

    fn run_k46_smp_vgicd_sgi_test() -> K46BootSummary {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return K46BootSummary::from_relay(false, 0, 0, false);
        };
        let Some(stack0_pa) = alloc.alloc_frame() else {
            return K46BootSummary::from_relay(false, 0, 0, false);
        };
        let Some(stack1_pa) = alloc.alloc_frame() else {
            let _ = alloc.free_frame(stack0_pa);
            return K46BootSummary::from_relay(false, 0, 0, false);
        };
        let Some(cpu1_el2_stack_pa) = alloc.alloc_frame() else {
            let _ = alloc.free_frame(stack1_pa);
            let _ = alloc.free_frame(stack0_pa);
            return K46BootSummary::from_relay(false, 0, 0, false);
        };
        zero_scrub_frame(stack0_pa);
        zero_scrub_frame(stack1_pa);
        zero_scrub_frame(cpu1_el2_stack_pa);

        // SAFETY: Single-core `EL2` finalizes `L1_STAGE2` before booting `pCPU 1`.
        let built = unsafe { build_stage2_identity(&mut *L1_STAGE2.0.get()) };
        if !built {
            zero_scrub_frame(cpu1_el2_stack_pa);
            zero_scrub_frame(stack1_pa);
            zero_scrub_frame(stack0_pa);
            let _ = alloc.free_frame(cpu1_el2_stack_pa);
            let _ = alloc.free_frame(stack1_pa);
            let _ = alloc.free_frame(stack0_pa);
            return K46BootSummary::from_relay(false, 0, 0, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        K46_VCPU1_STACK_TOP.store((stack1_pa + PAGE_SIZE) as u64, Ordering::Release);
        K46_CPU1_ONLINE.store(false, Ordering::SeqCst);
        K46_VCPU1_READY.store(false, Ordering::SeqCst);
        K46_CPU1_DONE.store(false, Ordering::SeqCst);
        K46_PENDING_VSGI_CPU1.store(0, Ordering::SeqCst);
        K46_PENDING_VSGI_CPU0.store(0, Ordering::SeqCst);
        K46_SGI_0TO1_FWD.store(false, Ordering::SeqCst);
        K46_SGI_1TO0_FWD.store(false, Ordering::SeqCst);
        K46_VCPU1_GOT_VSGI.store(0, Ordering::SeqCst);
        K46_VCPU0_GOT_VSGI.store(0, Ordering::SeqCst);
        K46_BAD_TGT_REJ.store(false, Ordering::SeqCst);
        K46_VCPU0_OK.store(false, Ordering::SeqCst);
        K46_VCPU1_OK.store(false, Ordering::SeqCst);
        K46_ACTIVE.store(true, Ordering::SeqCst);

        let sgi_mask = (1u32 << K46_PHYS_SGI_0TO1) | (1u32 << K46_PHYS_SGI_1TO0);
        // SAFETY: Program `pCPU 0` banked `GICv2` SGI `4`/`5` priorities, enables, and `GICH`.
        unsafe {
            write_volatile((GICD_BASE + GICD_IPRIORITYR1) as *mut u32, 0x8080_8080);
            write_volatile((GICD_BASE + GICD_ISENABLER0) as *mut u32, sgi_mask);
            write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 1);
            core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
        }

        let psci_ret = psci_el2_cpu_on(
            1,
            (&raw const __k46_el2_cpu1_entry) as u64,
            (cpu1_el2_stack_pa + PAGE_SIZE) as u64,
        );
        let mut ready_spins = 0u32;
        while psci_ret == 0 && !K46_VCPU1_READY.load(Ordering::SeqCst) && ready_spins < 50_000_000 {
            core::hint::spin_loop();
            ready_spins += 1;
        }

        if psci_ret == 0 && K46_VCPU1_READY.load(Ordering::SeqCst) {
            let saved_hcr: u64;
            let saved_vmpidr: u64;
            let guest_vbar = (&raw const __k14_guest_vectors) as u64;
            // SAFETY: Enter `vCPU 0` on `pCPU 0` with `VMPIDR_EL2` and `HCR_EL2.IMO`, then restore.
            unsafe {
                core::arch::asm!(
                    "mrs {old_h}, hcr_el2",
                    "mrs {old_vm}, vmpidr_el2",
                    old_h = out(reg) saved_hcr,
                    old_vm = out(reg) saved_vmpidr,
                    options(nomem, nostack),
                );
                let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_IMO;
                core::arch::asm!(
                    "msr vmpidr_el2, {vmpidr}",
                    "msr vbar_el1, {vbar}",
                    "msr sctlr_el1, xzr",
                    "msr hcr_el2, {h}",
                    "isb",
                    vmpidr = in(reg) K46_VMPIDR_CPU0,
                    vbar = in(reg) guest_vbar,
                    h = in(reg) new_hcr,
                    options(nomem, nostack),
                );
                let _ = k12_enter_el1(
                    (&raw const __k46_vcpu0_el1) as u64,
                    (stack0_pa + PAGE_SIZE) as u64,
                    K46_VGICD_IPA + K46_VGICD_SGIR_OFFSET,
                    0,
                    SPSR_EL2_EL1H_DAIF,
                );
                core::arch::asm!(
                    "msr vmpidr_el2, {old_vm}",
                    "msr hcr_el2, {old_h}",
                    "isb",
                    old_vm = in(reg) saved_vmpidr,
                    old_h = in(reg) saved_hcr,
                    options(nomem, nostack),
                );
            }
        }

        // SAFETY: Disable `pCPU 0` `GICH` and SGI `4`/`5` enables after `vCPU 0` completes.
        unsafe {
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICD_BASE + GICD_ICENABLER0) as *mut u32, sgi_mask);
        }

        let mut done_spins = 0u32;
        while psci_ret == 0 && !K46_CPU1_DONE.load(Ordering::SeqCst) && done_spins < 50_000_000 {
            core::hint::spin_loop();
            done_spins += 1;
        }
        let mut off_spins = 0u32;
        let mut cpu1_off = psci_ret != 0;
        while psci_ret == 0 && off_spins < 20_000_000 {
            if psci_el2_affinity_info(1) == PSCI_AFFINITY_OFF {
                cpu1_off = true;
                break;
            }
            core::hint::spin_loop();
            off_spins += 1;
        }
        K46_ACTIVE.store(false, Ordering::SeqCst);

        let freed_ok = if cpu1_off {
            zero_scrub_frame(cpu1_el2_stack_pa);
            zero_scrub_frame(stack1_pa);
            zero_scrub_frame(stack0_pa);
            alloc.free_frame(cpu1_el2_stack_pa)
                && alloc.free_frame(stack1_pa)
                && alloc.free_frame(stack0_pa)
        } else {
            false
        };

        let all_ok = freed_ok
            && K46_CPU1_ONLINE.load(Ordering::SeqCst)
            && K46_CPU1_DONE.load(Ordering::SeqCst)
            && K46_VCPU0_OK.load(Ordering::SeqCst)
            && K46_VCPU1_OK.load(Ordering::SeqCst)
            && K46_SGI_0TO1_FWD.load(Ordering::SeqCst)
            && K46_SGI_1TO0_FWD.load(Ordering::SeqCst);
        K46BootSummary::from_relay(
            all_ok,
            K46_VCPU1_GOT_VSGI.load(Ordering::SeqCst),
            K46_VCPU0_GOT_VSGI.load(Ordering::SeqCst),
            K46_BAD_TGT_REJ.load(Ordering::SeqCst),
        )
    }

    fn k47_save_vgic() -> K47VgicCtx {
        // SAFETY: `GICH_*` registers are identity-mapped Device-nGnRnE MMIO on QEMU `virt`.
        unsafe {
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
            let vmcr = read_volatile((GICH_BASE + GICH_VMCR) as *const u32);
            let apr = read_volatile((GICH_BASE + GICH_APR) as *const u32);
            let lr = [
                read_volatile((GICH_BASE + gich_lr_offset(0)) as *const u32),
                read_volatile((GICH_BASE + gich_lr_offset(1)) as *const u32),
                read_volatile((GICH_BASE + gich_lr_offset(2)) as *const u32),
                read_volatile((GICH_BASE + gich_lr_offset(3)) as *const u32),
            ];
            K47VgicCtx { vmcr, apr, lr }
        }
    }

    fn k47_restore_vgic(ctx: &K47VgicCtx) {
        // SAFETY: `GICH_*` registers are identity-mapped Device-nGnRnE MMIO on QEMU `virt`.
        unsafe {
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_VMCR) as *mut u32, ctx.vmcr);
            write_volatile((GICH_BASE + GICH_APR) as *mut u32, ctx.apr);
            for (idx, &lr) in ctx.lr.iter().enumerate() {
                write_volatile((GICH_BASE + gich_lr_offset(idx)) as *mut u32, lr);
            }
            core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
        }
    }

    fn run_k47_vgic_ctx_switch_test() -> (u32, u32, u32, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, 0, 0, false);
        };
        let Some(stack_a_pa) = alloc.alloc_frame() else {
            return (0, 0, 0, false);
        };
        let Some(stack_b_pa) = alloc.alloc_frame() else {
            let _ = alloc.free_frame(stack_a_pa);
            return (0, 0, 0, false);
        };
        zero_scrub_frame(stack_a_pa);
        zero_scrub_frame(stack_b_pa);

        // SAFETY: Single-core `EL2` rebuilds VMID 1 and VMID 2 Stage-2 maps for K47.
        let built = unsafe {
            build_stage2_vmid(
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                L2_STAGE2_A.0.get() as u64,
                false,
            ) && build_stage2_vmid(
                &mut *L1_STAGE2_B.0.get(),
                &mut *L2_STAGE2_B.0.get(),
                L2_STAGE2_B.0.get() as u64,
                true,
            )
        };
        if !built {
            zero_scrub_frame(stack_b_pa);
            zero_scrub_frame(stack_a_pa);
            let _ = alloc.free_frame(stack_b_pa);
            let _ = alloc.free_frame(stack_a_pa);
            return (0, 0, 0, false);
        }

        // SAFETY: Single-core `EL2` resets `K47_VMA_VGIC` before Phase 1.
        unsafe {
            *K47_VMA_VGIC.0.get() = K47VgicCtx::EMPTY;
        }
        K47_VMA_YIELDED.store(false, Ordering::SeqCst);
        K47_VMA_ELR_EL2.store(0, Ordering::SeqCst);
        K47_VMA_SPSR_EL2.store(0, Ordering::SeqCst);
        K47_VMA_SP_EL1.store(0, Ordering::SeqCst);
        K47_VMA_ELR_EL1.store(0, Ordering::SeqCst);
        K47_VMA_SPSR_EL1.store(0, Ordering::SeqCst);
        K47_VMA_IAR_WORD.store(0, Ordering::SeqCst);
        K47_VMB_RESULT.store(0, Ordering::SeqCst);
        K47_VMA_RESULT.store(0, Ordering::SeqCst);

        let saved_hcr: u64;
        // SAFETY: Save `HCR_EL2` and enable `HCR_EL2_K7 | HCR_EL2_IMO` for K47 phases.
        unsafe {
            core::arch::asm!("mrs {old_h}, hcr_el2", old_h = out(reg) saved_hcr, options(nomem, nostack));
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_IMO;
            core::arch::asm!("msr hcr_el2, {h}", "isb", h = in(reg) new_hcr, options(nomem, nostack));
        }

        // Phase 1: Enter `VMID 1` with pending `vSPI 56` (`prio5 = 0x04`); yield mid-ISR on `HVC #0x41`.
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));
        k47_restore_vgic(&K47VgicCtx::EMPTY);
        // SAFETY: Configure `VMID 1` vector base, pend `vSPI 56` in `LR0`, and enable `GICH`.
        unsafe {
            core::arch::asm!(
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "isb",
                vbar = in(reg) (&raw const __k47_vma_vectors) as u64,
                options(nomem, nostack),
            );
            write_volatile(
                (GICH_BASE + gich_lr_offset(0)) as *mut u32,
                gich_lr_pending(K47_VMA_VSPI, K47_VMA_PRIO5),
            );
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
            core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
            let _ = k12_enter_el1(
                (&raw const __k47_vma_el1) as u64,
                (stack_a_pa + PAGE_SIZE) as u64,
                0,
                0,
                SPSR_EL2_EL1H_DAIF,
            );
        }

        // SAFETY: Single-core `EL2` reads saved `VMID 1` `GICH` snapshot.
        let saved_vgic = unsafe { *K47_VMA_VGIC.0.get() };
        let saved_act_id = saved_vgic.active_lr0_id().unwrap_or_default();
        let saved_vmcr_ok = saved_vgic.vmcr_pmr_byte() == K47_VMA_PMR;

        // Phase 2: Scrub `GICH` and run `VMID 2` with `vSPI 57` (`prio5 = 0x08`).
        k47_restore_vgic(&K47VgicCtx::EMPTY);
        install_vttbr(vttbr_with_vmid(L1_STAGE2_B.0.get() as u64, K8_VMID_B));
        // SAFETY: Configure `VMID 2` vector base, pend `vSPI 57` in `LR0`, and enable `GICH`.
        let (vmb_apr_after, vmb_lr0_after) = unsafe {
            core::arch::asm!(
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "isb",
                vbar = in(reg) (&raw const __k14_guest_vectors) as u64,
                options(nomem, nostack),
            );
            write_volatile(
                (GICH_BASE + gich_lr_offset(0)) as *mut u32,
                gich_lr_pending(K47_VMB_VSPI, K47_VMB_PRIO5),
            );
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
            core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
            let _ = k12_enter_el1(
                (&raw const __k47_vmb_el1) as u64,
                (stack_b_pa + PAGE_SIZE) as u64,
                0,
                0,
                SPSR_EL2_EL1H_DAIF,
            );
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
            (
                read_volatile((GICH_BASE + GICH_APR) as *const u32),
                read_volatile((GICH_BASE + gich_lr_offset(0)) as *const u32),
            )
        };

        // Phase 3: Restore `VMID 1` mid-ISR + `K47_VMA_VGIC` + lower-prio `vSPI 58` in `LR1`.
        let (vma_apr_after, vma_elrsr_after) = if K47_VMA_YIELDED.load(Ordering::SeqCst) {
            install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));
            k47_restore_vgic(&saved_vgic);
            // SAFETY: Restore `VMID 1` `EL1` state, pend `vSPI 58` in `LR1`, and resume mid-ISR.
            unsafe {
                core::arch::asm!(
                    "msr vbar_el1, {vbar}",
                    "msr elr_el1, {elr1}",
                    "msr spsr_el1, {spsr1}",
                    "msr sctlr_el1, xzr",
                    "isb",
                    vbar = in(reg) (&raw const __k47_vma_vectors) as u64,
                    elr1 = in(reg) K47_VMA_ELR_EL1.load(Ordering::SeqCst),
                    spsr1 = in(reg) K47_VMA_SPSR_EL1.load(Ordering::SeqCst),
                    options(nomem, nostack),
                );
                write_volatile(
                    (GICH_BASE + gich_lr_offset(1)) as *mut u32,
                    gich_lr_pending(K47_VMA_LOWER_VSPI, K47_VMA_LOWER_PRIO5),
                );
                write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
                core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
                let _ = k12_enter_el1(
                    K47_VMA_ELR_EL2.load(Ordering::SeqCst),
                    K47_VMA_SP_EL1.load(Ordering::SeqCst),
                    K47_VMA_IAR_WORD.load(Ordering::SeqCst),
                    0,
                    K47_VMA_SPSR_EL2.load(Ordering::SeqCst),
                );
                write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
                core::arch::asm!("dsb sy", "isb", options(nomem, nostack));
                (
                    read_volatile((GICH_BASE + GICH_APR) as *const u32),
                    read_volatile((GICH_BASE + GICH_ELRSR0) as *const u32),
                )
            }
        } else {
            (u32::MAX, 0)
        };

        k47_restore_vgic(&K47VgicCtx::EMPTY);
        // SAFETY: Restore `HCR_EL2`.
        unsafe {
            core::arch::asm!(
                "msr hcr_el2, {old_h}",
                "isb",
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
        }

        zero_scrub_frame(stack_b_pa);
        zero_scrub_frame(stack_a_pa);
        let freed_ok = alloc.free_frame(stack_b_pa) && alloc.free_frame(stack_a_pa);

        let vmb_res = K47_VMB_RESULT.load(Ordering::SeqCst);
        let vmb_irq = (vmb_res & 0x03FF) as u32;
        let vmb_no_leak = ((vmb_res >> 32) & 1) == 1;

        let vma_res = K47_VMA_RESULT.load(Ordering::SeqCst);
        let vma_first = (vma_res & 0x03FF) as u32;
        let vma_second = ((vma_res >> 16) & 0x03FF) as u32;
        let vma_pmr_ok = ((vma_res >> 32) & 1) == 1;
        let vma_masked_ok = ((vma_res >> 33) & 1) == 1;

        let drained_ok = freed_ok
            && vmb_apr_after == 0
            && gich_lr_state(vmb_lr0_after) == 0
            && vma_apr_after == 0
            && gich_all_lrs_empty(vma_elrsr_after, 4);

        let act_save = if drained_ok && vma_first == K47_VMA_VSPI {
            saved_act_id
        } else {
            0
        };
        let vm2_iso = if drained_ok && vmb_no_leak {
            vmb_irq
        } else {
            0
        };
        let apr_mask = if drained_ok && vma_masked_ok {
            vma_second
        } else {
            0
        };
        let vmcr_ok = drained_ok && saved_vmcr_ok && vma_pmr_ok;
        (act_save, vm2_iso, apr_mask, vmcr_ok)
    }

    fn k48_write_bytes_volatile(dst: u64, src: &[u8]) {
        for (i, &b) in src.iter().enumerate() {
            // SAFETY: Caller verified `[dst, dst + src.len())` sits in owned DMA RAM.
            unsafe {
                write_volatile((dst as *mut u8).add(i), b);
            }
        }
    }

    fn k48_read_bytes_volatile(src: u64, dst: &mut [u8]) {
        for (i, slot) in dst.iter_mut().enumerate() {
            // SAFETY: Caller verified `[src, src + dst.len())` sits in owned DMA RAM.
            *slot = unsafe { read_volatile((src as *const u8).add(i)) };
        }
    }

    fn k48_write_desc(desc_base: u64, slot: u16, addr: u64, len: u32, flags: u16) {
        let base = desc_base + u64::from(slot) * 16;
        // SAFETY: `base` is 16-byte aligned inside the owned K48 DMA frame.
        unsafe {
            write_volatile(base as *mut u64, addr);
            write_volatile((base + 8) as *mut u32, len);
            write_volatile((base + 12) as *mut u16, flags);
            write_volatile((base + 14) as *mut u16, 0);
        }
    }

    fn k48_push_avail(avail_base: u64, idx: u16, slot: u16) {
        let ring_entry = avail_base + 4 + u64::from(idx % K48_VIRTQ_SIZE) * 2;
        // SAFETY: `avail_base` and `ring_entry` are naturally aligned inside the K48 DMA frame.
        unsafe {
            write_volatile(ring_entry as *mut u16, slot);
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile((avail_base + 2) as *mut u16, idx.wrapping_add(1));
            core::arch::asm!("dsb sy", options(nomem, nostack));
        }
    }

    fn k48_guest_exchange(
        mmio: u64,
        dma: u64,
        slot: u16,
        hdr: VirtioVsockHdr,
        payload: &[u8],
    ) -> Option<(u64, VirtioVsockHdr, [u8; 64])> {
        let rx_buf = dma + 0x200 + u64::from(slot) * 0x80;
        let tx_buf = dma + 0x400 + u64::from(slot) * 0x80;
        k48_write_bytes_volatile(tx_buf, &hdr.encode());
        k48_write_bytes_volatile(tx_buf + K48_VSOCK_HDR_LEN as u64, payload);
        let tx_len = (K48_VSOCK_HDR_LEN + payload.len()) as u32;
        k48_write_desc(dma, slot, rx_buf, 128, VIRTQ_DESC_F_WRITE);
        k48_push_avail(dma + 0x040, slot, slot);
        k48_write_desc(dma + 0x100, slot, tx_buf, tx_len, 0);
        k48_push_avail(dma + 0x140, slot, slot);
        // SAFETY: `k48_mmio_wr` keeps `SRT = 2`, and `k48_poll_virq` safely handles one IRQ.
        let irq = unsafe {
            k48_mmio_wr(mmio, 0x050, 1);
            let got = k48_poll_virq();
            k48_mmio_wr(mmio, 0x064, 1);
            got
        };
        let mut raw_hdr = [0u8; K48_VSOCK_HDR_LEN];
        k48_read_bytes_volatile(rx_buf, &mut raw_hdr);
        let reply = VirtioVsockHdr::decode(&raw_hdr);
        let mut echo = [0u8; 64];
        let copy_len = (reply.len as usize).min(64);
        k48_read_bytes_volatile(rx_buf + K48_VSOCK_HDR_LEN as u64, &mut echo[..copy_len]);
        Some((irq, reply, echo))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn k48_guest_el1_main(mmio: u64, dma: u64) -> u64 {
        // SAFETY: `k48_mmio_rd`/`k48_mmio_wr` keep `SRT` in `0..=2` inside saved `regs`.
        unsafe {
            if k48_mmio_rd(mmio, 0x000) != 0x7472_6976
                || k48_mmio_rd(mmio, 0x004) != 2
                || k48_mmio_rd(mmio, 0x008) != K48_VIRTIO_DEV_VSOCK
                || k48_mmio_rd(mmio, 0x100) != K48_GUEST_CID as u32
                || k48_mmio_rd(mmio, 0x104) != 0
            {
                return 0;
            }
            k48_mmio_wr(mmio, 0x070, 0x0F);
            for (q, off) in [(0u32, 0x000u64), (1u32, 0x100u64)] {
                k48_mmio_wr(mmio, 0x030, q);
                k48_mmio_wr(mmio, 0x038, u32::from(K48_VIRTQ_SIZE));
                k48_mmio_wr(mmio, 0x080, (dma + off) as u32);
                k48_mmio_wr(mmio, 0x084, ((dma + off) >> 32) as u32);
                k48_mmio_wr(mmio, 0x090, (dma + off + 0x40) as u32);
                k48_mmio_wr(mmio, 0x094, ((dma + off + 0x40) >> 32) as u32);
                k48_mmio_wr(mmio, 0x0A0, (dma + off + 0x80) as u32);
                k48_mmio_wr(mmio, 0x0A4, ((dma + off + 0x80) >> 32) as u32);
                k48_mmio_wr(mmio, 0x044, 1);
            }
        }

        let base_hdr = VirtioVsockHdr {
            src_cid: K48_GUEST_CID,
            dst_cid: K48_HOST_CID,
            src_port: 5000,
            dst_port: 7000,
            len: 0,
            sock_type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VIRTIO_VSOCK_OP_REQUEST,
            flags: 0,
            buf_alloc: 64,
            fwd_cnt: 0,
        };
        let spoof = VirtioVsockHdr {
            src_cid: K48_SPOOF_CID,
            ..base_hdr
        };
        let Some((irq0, r0, _)) = k48_guest_exchange(mmio, dma, 0, spoof, &[]) else {
            return 0;
        };
        let p1_ok = irq0 == u64::from(K48_VIRTIO_VSOCK_IRQ_ID)
            && r0.op == VIRTIO_VSOCK_OP_RST
            && r0.src_cid == K48_HOST_CID
            && r0.dst_cid == K48_GUEST_CID;

        let Some((irq1, r1, _)) = k48_guest_exchange(mmio, dma, 1, base_hdr, &[]) else {
            return 0;
        };
        let p2_ok = irq1 == u64::from(K48_VIRTIO_VSOCK_IRQ_ID)
            && r1.op == VIRTIO_VSOCK_OP_RESPONSE
            && r1.buf_alloc == K48_HOST_BUF_ALLOC;

        let rw_hdr = VirtioVsockHdr {
            op: VIRTIO_VSOCK_OP_RW,
            len: K48_STREAM_PAYLOAD.len() as u32,
            ..base_hdr
        };
        let Some((irq2, r2, echo)) = k48_guest_exchange(mmio, dma, 2, rw_hdr, K48_STREAM_PAYLOAD)
        else {
            return 0;
        };
        let p3_ok = irq2 == u64::from(K48_VIRTIO_VSOCK_IRQ_ID)
            && r2.op == VIRTIO_VSOCK_OP_RW
            && r2.len == 16
            && r2.fwd_cnt == 16
            && &echo[..16] == K48_STREAM_PAYLOAD;

        let ovf_hdr = VirtioVsockHdr {
            op: VIRTIO_VSOCK_OP_RW,
            len: K48_OVERFLOW_LEN,
            ..base_hdr
        };
        let ovf_payload = [0x5Au8; K48_OVERFLOW_LEN as usize];
        let Some((irq3, r3, _)) = k48_guest_exchange(mmio, dma, 3, ovf_hdr, &ovf_payload) else {
            return 0;
        };
        let p4_ok = irq3 == u64::from(K48_VIRTIO_VSOCK_IRQ_ID) && r3.op == VIRTIO_VSOCK_OP_RST;

        u64::from(p1_ok && p2_ok && p3_ok && p4_ok)
    }

    fn k48_service_vsock_queues(dev: &mut K48VirtioVsockDev) {
        let rx_q = dev.rx_queue();
        let tx_q = dev.tx_queue();
        if !dev.dma_range_ok(tx_q.avail_ipa, 16)
            || !dev.dma_range_ok(rx_q.avail_ipa, 16)
            || !dev.dma_range_ok(tx_q.desc_ipa, 64)
            || !dev.dma_range_ok(rx_q.desc_ipa, 64)
            || !dev.dma_range_ok(tx_q.used_ipa, 36)
            || !dev.dma_range_ok(rx_q.used_ipa, 36)
        {
            return;
        }
        // SAFETY: All queue ring pointers were validated against `dev.dma_range_ok`.
        let (tx_idx, rx_idx) = unsafe {
            (
                read_volatile((tx_q.avail_ipa + 2) as *const u16),
                read_volatile((rx_q.avail_ipa + 2) as *const u16),
            )
        };
        if tx_idx == tx_q.last_avail_idx || rx_idx == rx_q.last_avail_idx {
            return;
        }
        let tx_slot_addr = tx_q.avail_ipa + 4 + u64::from(tx_q.last_avail_idx % K48_VIRTQ_SIZE) * 2;
        let rx_slot_addr = rx_q.avail_ipa + 4 + u64::from(rx_q.last_avail_idx % K48_VIRTQ_SIZE) * 2;
        // SAFETY: Slot indices reside inside validated `avail` rings.
        let (tx_head, rx_head) = unsafe {
            (
                read_volatile(tx_slot_addr as *const u16),
                read_volatile(rx_slot_addr as *const u16),
            )
        };
        if tx_head >= K48_VIRTQ_SIZE || rx_head >= K48_VIRTQ_SIZE {
            return;
        }
        let tx_desc_addr = tx_q.desc_ipa + u64::from(tx_head) * 16;
        let rx_desc_addr = rx_q.desc_ipa + u64::from(rx_head) * 16;
        // SAFETY: Descriptor entries reside inside validated `desc` tables.
        let (tx_buf, tx_len, rx_buf, rx_len) = unsafe {
            (
                read_volatile(tx_desc_addr as *const u64),
                read_volatile((tx_desc_addr + 8) as *const u32),
                read_volatile(rx_desc_addr as *const u64),
                read_volatile((rx_desc_addr + 8) as *const u32),
            )
        };
        if (tx_len as usize) < K48_VSOCK_HDR_LEN
            || (rx_len as usize) < K48_VSOCK_HDR_LEN
            || !dev.dma_range_ok(tx_buf, tx_len)
            || !dev.dma_range_ok(rx_buf, rx_len)
        {
            return;
        }
        let mut raw_hdr = [0u8; K48_VSOCK_HDR_LEN];
        k48_read_bytes_volatile(tx_buf, &mut raw_hdr);
        let tx_hdr = VirtioVsockHdr::decode(&raw_hdr);
        let payload_len = (tx_len as usize - K48_VSOCK_HDR_LEN).min(64);
        let mut payload = [0u8; 64];
        k48_read_bytes_volatile(
            tx_buf + K48_VSOCK_HDR_LEN as u64,
            &mut payload[..payload_len],
        );
        let (reply_hdr, echo_len) = dev.process_tx_packet(tx_hdr, &payload[..payload_len]);
        let rx_written = K48_VSOCK_HDR_LEN + echo_len;
        if rx_written <= rx_len as usize {
            k48_write_bytes_volatile(rx_buf, &reply_hdr.encode());
            if echo_len > 0 {
                k48_write_bytes_volatile(rx_buf + K48_VSOCK_HDR_LEN as u64, &payload[..echo_len]);
            }
        }
        let tx_used_slot = tx_q.used_ipa + 4 + u64::from(tx_q.last_avail_idx % K48_VIRTQ_SIZE) * 8;
        let rx_used_slot = rx_q.used_ipa + 4 + u64::from(rx_q.last_avail_idx % K48_VIRTQ_SIZE) * 8;
        // SAFETY: Used ring entries and `GICH_LR0` are validated/mapped addresses.
        unsafe {
            write_volatile(tx_used_slot as *mut u32, u32::from(tx_head));
            write_volatile((tx_used_slot + 4) as *mut u32, 0);
            write_volatile(rx_used_slot as *mut u32, u32::from(rx_head));
            write_volatile((rx_used_slot + 4) as *mut u32, rx_written as u32);
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile(
                (tx_q.used_ipa + 2) as *mut u16,
                tx_q.last_avail_idx.wrapping_add(1),
            );
            write_volatile(
                (rx_q.used_ipa + 2) as *mut u16,
                rx_q.last_avail_idx.wrapping_add(1),
            );
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile(
                (GICH_BASE + GICH_LR0) as *mut u32,
                gich_lr_pending(K48_VIRTIO_VSOCK_IRQ_ID, 0x10),
            );
        }
        dev.advance_tx_avail();
        dev.advance_rx_avail();
        dev.raise_irq();
    }

    fn run_k48_virtio_vsock_test() -> (u32, bool, u32, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, 0, false);
        };
        let Some(stack_pa) = alloc.alloc_frame() else {
            return (0, false, 0, false);
        };
        let Some(dma_pa) = alloc.alloc_frame() else {
            let _ = alloc.free_frame(stack_pa);
            return (0, false, 0, false);
        };
        zero_scrub_frame(stack_pa);
        zero_scrub_frame(dma_pa);

        // SAFETY: Single-core `EL2` reuses `L1_STAGE2` identity map for `VMID 1` in K48.
        let built = unsafe { build_stage2_identity(&mut *L1_STAGE2.0.get()) };
        if !built {
            zero_scrub_frame(dma_pa);
            zero_scrub_frame(stack_pa);
            let _ = alloc.free_frame(dma_pa);
            let _ = alloc.free_frame(stack_pa);
            return (0, false, 0, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Single-core `EL2` initializes `K48_VSOCK` before enabling `K48_ACTIVE`.
        unsafe {
            *K48_VSOCK.0.get() = K48VirtioVsockDev::new(dma_pa as u64, PAGE_SIZE as u64);
        }
        K48_GUEST_OK.store(false, Ordering::SeqCst);
        K48_DEV_ID_SEEN.store(0, Ordering::SeqCst);
        K48_ACTIVE.store(true, Ordering::SeqCst);

        let saved_hcr: u64;
        let saved_cpacr: u64;
        // SAFETY: Enable `GICH`, `CPACR_EL1.FPEN = 0b11` (Rust guest uses NEON/FP), clear
        // `CPTR_EL2`, activate `HCR_EL2_K7 | HCR_EL2_IMO`, run K48 guest, then restore.
        unsafe {
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
            core::arch::asm!(
                "mrs {old_h}, hcr_el2",
                "mrs {old_c}, cpacr_el1",
                old_h = out(reg) saved_hcr,
                old_c = out(reg) saved_cpacr,
                options(nomem, nostack),
            );
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_IMO;
            core::arch::asm!(
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "msr cptr_el2, xzr",
                "msr cpacr_el1, {fpen}",
                "msr hcr_el2, {h}",
                "isb",
                vbar = in(reg) (&raw const __k14_guest_vectors) as u64,
                fpen = in(reg) CPACR_EL1_FPEN_FULL,
                h = in(reg) new_hcr,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k48_vsock_guest_el1) as u64,
                (stack_pa + PAGE_SIZE) as u64,
                K48_VIRTIO_VSOCK_IPA,
                dma_pa as u64,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr cpacr_el1, {old_c}",
                "msr hcr_el2, {old_h}",
                "isb",
                old_c = in(reg) saved_cpacr,
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
        }

        K48_ACTIVE.store(false, Ordering::SeqCst);
        // SAFETY: Single-core `EL2` reads final `K48_VSOCK` counters after guest exit.
        let (spoof_cnt, stream_bytes, credit_cnt) = unsafe {
            let dev = &*K48_VSOCK.0.get();
            (
                dev.spoof_rst_count(),
                dev.stream_bytes(),
                dev.credit_rej_count(),
            )
        };
        zero_scrub_frame(dma_pa);
        zero_scrub_frame(stack_pa);
        let freed_ok = alloc.free_frame(dma_pa) && alloc.free_frame(stack_pa);

        let guest_ok = K48_GUEST_OK.load(Ordering::SeqCst) && freed_ok;
        let dev_id = if guest_ok {
            K48_DEV_ID_SEEN.load(Ordering::SeqCst)
        } else {
            0
        };
        let cid_spoof_rst = guest_ok && spoof_cnt == 1;
        let out_bytes = if guest_ok { stream_bytes } else { 0 };
        let credit_rej_ok = guest_ok && credit_cnt == 1;
        (dev_id, cid_spoof_rst, out_bytes, credit_rej_ok)
    }

    fn k49_submit_pfn(mmio: u64, dma_ipa: u64, queue_idx: u32, slot: u16, pfn: u32) -> u64 {
        let q_off = u64::from(queue_idx) * 0x100;
        let buf_ipa = dma_ipa + 0x200 + q_off + u64::from(slot) * 0x10;
        k48_write_bytes_volatile(buf_ipa, &pfn.to_le_bytes());
        k48_write_desc(dma_ipa + q_off, slot, buf_ipa, 4, 0);
        k48_push_avail(dma_ipa + q_off + 0x40, slot, slot);
        // SAFETY: `k48_mmio_wr` keeps `SRT = 2`, and `k48_poll_virq` handles one vIRQ cleanly.
        unsafe {
            k48_mmio_wr(mmio, 0x050, queue_idx);
            let irq = k48_poll_virq();
            k48_mmio_wr(mmio, 0x064, 1);
            irq
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn k49_guest_el1_main(mmio: u64, dma_ipa: u64) -> u64 {
        // SAFETY: `k48_mmio_rd`/`k48_mmio_wr` keep `SRT` in `0..=2` inside saved `regs`.
        unsafe {
            if k48_mmio_rd(mmio, 0x000) != 0x7472_6976
                || k48_mmio_rd(mmio, 0x004) != 2
                || k48_mmio_rd(mmio, 0x008) != K49_VIRTIO_DEV_BALLOON
                || k48_mmio_rd(mmio, 0x100) != 1
                || k48_mmio_rd(mmio, 0x104) != 0
            {
                return 0;
            }
            k48_mmio_wr(mmio, 0x070, 0x0F);
            for (q, off) in [(0u32, 0x000u64), (1u32, 0x100u64)] {
                k48_mmio_wr(mmio, 0x030, q);
                k48_mmio_wr(mmio, 0x038, u32::from(K49_VIRTQ_SIZE));
                k48_mmio_wr(mmio, 0x080, (dma_ipa + off) as u32);
                k48_mmio_wr(mmio, 0x084, ((dma_ipa + off) >> 32) as u32);
                k48_mmio_wr(mmio, 0x090, (dma_ipa + off + 0x40) as u32);
                k48_mmio_wr(mmio, 0x094, ((dma_ipa + off + 0x40) >> 32) as u32);
                k48_mmio_wr(mmio, 0x0A0, (dma_ipa + off + 0x80) as u32);
                k48_mmio_wr(mmio, 0x0A4, ((dma_ipa + off + 0x80) >> 32) as u32);
                k48_mmio_wr(mmio, 0x044, 1);
            }
        }

        // Probe 1: write canary, inflate target PFN, confirm unmapped Stage-2 L3 read traps.
        // SAFETY: `K49_BALLOON_TARGET_IPA` is mapped `RW+XN` before inflate and probed safely after.
        let p1_ok = unsafe {
            write_volatile(K49_BALLOON_TARGET_IPA as *mut u64, K49_SECRET_CANARY);
            let before = k49_probe_read_u64(K49_BALLOON_TARGET_IPA);
            let irq0 = k49_submit_pfn(mmio, dma_ipa, 0, 0, K49_TARGET_PFN);
            let actual0 = k48_mmio_rd(mmio, 0x104);
            let after = k49_probe_read_u64(K49_BALLOON_TARGET_IPA);
            before == K49_SECRET_CANARY
                && irq0 == u64::from(K49_VIRTIO_BALLOON_IRQ_ID)
                && actual0 == 1
                && after == K49_FAULT_SENTINEL
        };

        // Probe 2: attempt hostile inflate targeting hypervisor `.text` PFN.
        // SAFETY: `k48_mmio_rd` reads virtualized `actual` config register.
        let p2_ok = unsafe {
            let irq1 = k49_submit_pfn(mmio, dma_ipa, 0, 1, K49_ROGUE_PFN);
            let actual1 = k48_mmio_rd(mmio, 0x104);
            irq1 == u64::from(K49_VIRTIO_BALLOON_IRQ_ID) && actual1 == 1
        };

        // Probe 3: deflate target PFN, confirm zero-scrubbed page, write post-deflate magic.
        // SAFETY: Deflate remaps `K49_BALLOON_TARGET_IPA` back to `RW+XN` after zero scrubbing.
        let p3_ok = unsafe {
            let irq2 = k49_submit_pfn(mmio, dma_ipa, 1, 0, K49_TARGET_PFN);
            let actual2 = k48_mmio_rd(mmio, 0x104);
            let scrubbed = k49_probe_read_u64(K49_BALLOON_TARGET_IPA);
            write_volatile(K49_BALLOON_TARGET_IPA as *mut u64, K49_POST_DEFLATE_MAGIC);
            let readback = k49_probe_read_u64(K49_BALLOON_TARGET_IPA);
            irq2 == u64::from(K49_VIRTIO_BALLOON_IRQ_ID)
                && actual2 == 0
                && scrubbed == 0
                && readback == K49_POST_DEFLATE_MAGIC
        };

        u64::from(p1_ok && p2_ok && p3_ok)
    }

    fn k49_service_balloon_queue(dev: &mut K49VirtioBalloonDev, queue_idx: usize) {
        let dma_pa = K49_DMA_PA.load(Ordering::Acquire);
        let target_pa = K49_TARGET_PA.load(Ordering::Acquire) as usize;
        if dma_pa == 0 || target_pa == 0 {
            return;
        }
        let Some(q) = dev.queue(queue_idx) else {
            return;
        };
        let (Some(desc_pa), Some(avail_pa), Some(used_pa)) = (
            dev.dma_ipa_to_pa(q.desc_ipa, 64, dma_pa),
            dev.dma_ipa_to_pa(q.avail_ipa, 16, dma_pa),
            dev.dma_ipa_to_pa(q.used_ipa, 36, dma_pa),
        ) else {
            return;
        };
        // SAFETY: Queue ring pointers were validated and translated inside owned `dma_pa`.
        let avail_idx = unsafe { read_volatile((avail_pa + 2) as *const u16) };
        if avail_idx == q.last_avail_idx {
            return;
        }
        let slot_addr = avail_pa + 4 + u64::from(q.last_avail_idx % K49_VIRTQ_SIZE) * 2;
        // SAFETY: Slot index sits inside the validated `avail` ring in `dma_pa`.
        let head = unsafe { read_volatile(slot_addr as *const u16) };
        if head >= K49_VIRTQ_SIZE {
            return;
        }
        let desc_addr = desc_pa + u64::from(head) * 16;
        // SAFETY: Descriptor entry sits inside the validated `desc` table in `dma_pa`.
        let (buf_ipa, buf_len) = unsafe {
            (
                read_volatile(desc_addr as *const u64),
                read_volatile((desc_addr + 8) as *const u32),
            )
        };
        if buf_len < 4 {
            return;
        }
        let Some(buf_pa) = dev.dma_ipa_to_pa(buf_ipa, 4, dma_pa) else {
            return;
        };
        let mut raw_pfn = [0u8; 4];
        k48_read_bytes_volatile(buf_pa, &mut raw_pfn);
        let pfn = u32::from_le_bytes(raw_pfn);
        match dev.process_pfn(queue_idx, pfn) {
            K49BalloonAction::InflateReclaim => {
                zero_scrub_frame(target_pa);
                // SAFETY: Single-core `EL2` exclusively owns `L2_STAGE2_B` (`L3[0]`) and flushes
                // Stage-2 TLB immediately after unmapping the reclaimed target page.
                unsafe {
                    (*L2_STAGE2_B.0.get()).0[0] = 0;
                    core::arch::asm!(
                        "dsb ishst",
                        "tlbi vmalls12e1",
                        "dsb ish",
                        "isb",
                        options(nomem, nostack),
                    );
                }
            }
            K49BalloonAction::DeflateRemap => {
                // SAFETY: Single-core `EL2` exclusively owns `L2_STAGE2_B` (`L3[0]`) and flushes
                // Stage-2 TLB immediately after remapping the zero-scrubbed target page.
                unsafe {
                    (*L2_STAGE2_B.0.get()).0[0] = s2_l3_page(target_pa as u64, true, false);
                    core::arch::asm!(
                        "dsb ishst",
                        "tlbi vmalls12e1",
                        "dsb ish",
                        "isb",
                        options(nomem, nostack),
                    );
                }
            }
            K49BalloonAction::RejectRogue => {}
        }
        let used_slot = used_pa + 4 + u64::from(q.last_avail_idx % K49_VIRTQ_SIZE) * 8;
        // SAFETY: Used ring entry and `GICH_LR0` are validated/mapped addresses.
        unsafe {
            write_volatile(used_slot as *mut u32, u32::from(head));
            write_volatile((used_slot + 4) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile((used_pa + 2) as *mut u16, q.last_avail_idx.wrapping_add(1));
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile(
                (GICH_BASE + GICH_LR0) as *mut u32,
                gich_lr_pending(K49_VIRTIO_BALLOON_IRQ_ID, 0x10),
            );
        }
        dev.advance_avail(queue_idx);
        dev.raise_irq();
    }

    fn run_k49_virtio_balloon_test() -> (u32, bool, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, false, false);
        };
        let (Some(target_pa), Some(stack_pa), Some(dma_pa)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (0, false, false, false);
        };
        zero_scrub_frame(target_pa);
        zero_scrub_frame(stack_pa);
        zero_scrub_frame(dma_pa);

        let spec = K49Stage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            target_pa: target_pa as u64,
            stack_pa: stack_pa as u64,
            dma_pa: dma_pa as u64,
        };
        // SAFETY: Single-core `EL2` exclusively owns `L1_STAGE2`, `L2_STAGE2_A`, and `L2_STAGE2_B`.
        let built = unsafe {
            build_stage2_k49_balloon(
                spec,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            )
        };
        if !built {
            zero_scrub_frame(dma_pa);
            zero_scrub_frame(stack_pa);
            zero_scrub_frame(target_pa);
            let _ = alloc.free_frame(dma_pa);
            let _ = alloc.free_frame(stack_pa);
            let _ = alloc.free_frame(target_pa);
            return (0, false, false, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Single-core `EL2` initializes `K49_BALLOON` before enabling `K49_ACTIVE`.
        unsafe {
            *K49_BALLOON.0.get() =
                K49VirtioBalloonDev::new(K49_DMA_IPA, PAGE_SIZE as u64, K49_TARGET_PFN);
        }
        K49_TARGET_PA.store(target_pa as u64, Ordering::Release);
        K49_DMA_PA.store(dma_pa as u64, Ordering::Release);
        K49_GUEST_OK.store(false, Ordering::SeqCst);
        K49_DEV_ID_SEEN.store(0, Ordering::SeqCst);
        K49_INFLATE_FAULT_SEEN.store(false, Ordering::SeqCst);
        K49_ACTIVE.store(true, Ordering::SeqCst);

        let saved_hcr: u64;
        let saved_cpacr: u64;
        // SAFETY: Enable `GICH`, `CPACR_EL1.FPEN = 0b11` (Rust guest uses NEON/FP), clear
        // `CPTR_EL2`, activate `HCR_EL2_K7 | HCR_EL2_IMO`, run K49 guest, then restore.
        unsafe {
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
            core::arch::asm!(
                "mrs {old_h}, hcr_el2",
                "mrs {old_c}, cpacr_el1",
                old_h = out(reg) saved_hcr,
                old_c = out(reg) saved_cpacr,
                options(nomem, nostack),
            );
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_IMO;
            core::arch::asm!(
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "msr cptr_el2, xzr",
                "msr cpacr_el1, {fpen}",
                "msr hcr_el2, {h}",
                "isb",
                vbar = in(reg) (&raw const __k14_guest_vectors) as u64,
                fpen = in(reg) CPACR_EL1_FPEN_FULL,
                h = in(reg) new_hcr,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k49_balloon_guest_el1) as u64,
                K49_STACK_IPA + PAGE_SIZE as u64,
                K49_VIRTIO_BALLOON_IPA,
                K49_DMA_IPA,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr cpacr_el1, {old_c}",
                "msr hcr_el2, {old_h}",
                "isb",
                old_c = in(reg) saved_cpacr,
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
        }

        K49_ACTIVE.store(false, Ordering::SeqCst);
        K49_TARGET_PA.store(0, Ordering::Release);
        K49_DMA_PA.store(0, Ordering::Release);
        // SAFETY: Single-core `EL2` owns `target_pa` and `K49_BALLOON` after guest exit.
        let (post_deflate_ok, inflate_cnt, rogue_cnt, deflate_cnt, still_inflated) = unsafe {
            let dev = &*K49_BALLOON.0.get();
            (
                read_volatile(target_pa as *const u64) == K49_POST_DEFLATE_MAGIC,
                dev.inflate_count(),
                dev.rogue_pfn_count(),
                dev.deflate_count(),
                dev.is_inflated(),
            )
        };
        zero_scrub_frame(dma_pa);
        zero_scrub_frame(stack_pa);
        zero_scrub_frame(target_pa);
        let freed_ok =
            alloc.free_frame(dma_pa) && alloc.free_frame(stack_pa) && alloc.free_frame(target_pa);

        let guest_ok = K49_GUEST_OK.load(Ordering::SeqCst) && freed_ok && !still_inflated;
        let dev_id = if guest_ok {
            K49_DEV_ID_SEEN.load(Ordering::SeqCst)
        } else {
            0
        };
        let inflate_flt_ok =
            guest_ok && inflate_cnt == 1 && K49_INFLATE_FAULT_SEEN.load(Ordering::SeqCst);
        let rogue_pfn_rej = guest_ok && rogue_cnt == 1;
        let deflate_zero_ok = guest_ok && deflate_cnt == 1 && post_deflate_ok;
        (dev_id, inflate_flt_ok, rogue_pfn_rej, deflate_zero_ok)
    }

    fn k50_write_desc_next(desc_base: u64, slot: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let base = desc_base + u64::from(slot) * 16;
        // SAFETY: `base` is 16-byte aligned inside the owned K50 DMA frame.
        unsafe {
            write_volatile(base as *mut u64, addr);
            write_volatile((base + 8) as *mut u32, len);
            write_volatile((base + 12) as *mut u16, flags);
            write_volatile((base + 14) as *mut u16, next);
        }
    }

    fn k50_push_avail(avail_base: u64, idx: u16, head: u16) {
        let ring_entry = avail_base + 4 + u64::from(idx % K50_VIRTQ_SIZE) * 2;
        // SAFETY: `avail_base` and `ring_entry` are aligned inside the owned K50 DMA frame.
        unsafe {
            write_volatile(ring_entry as *mut u16, head);
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile((avail_base + 2) as *mut u16, idx.wrapping_add(1));
            core::arch::asm!("dsb sy", options(nomem, nostack));
        }
    }

    fn k50_fuse_exchange(
        mmio: u64,
        dma_ipa: u64,
        seq: u16,
        hdr: FuseInHdr,
        in_payload: &[u8],
    ) -> (u64, FuseOutHdr, [u8; 32]) {
        let pair = seq % 4;
        let head = pair * 2;
        let next = head + 1;
        let in_buf = dma_ipa + 0x200 + u64::from(pair) * 0x100;
        let out_buf = in_buf + 0x80;
        k48_write_bytes_volatile(in_buf, &hdr.encode());
        k48_write_bytes_volatile(in_buf + K50_FUSE_IN_HDR_LEN as u64, in_payload);
        let in_len = (K50_FUSE_IN_HDR_LEN + in_payload.len()) as u32;
        k50_write_desc_next(dma_ipa, head, in_buf, in_len, VIRTQ_DESC_F_NEXT, next);
        k50_write_desc_next(dma_ipa, next, out_buf, 48, VIRTQ_DESC_F_WRITE, 0);
        k50_push_avail(dma_ipa + 0x080, seq, head);
        // SAFETY: `k48_mmio_wr` keeps `SRT = 2`, and `k48_poll_virq` handles one vIRQ cleanly.
        let irq = unsafe {
            k48_mmio_wr(mmio, 0x050, 1);
            let got = k48_poll_virq();
            k48_mmio_wr(mmio, 0x064, 1);
            got
        };
        let mut raw_out = [0u8; K50_FUSE_OUT_HDR_LEN];
        k48_read_bytes_volatile(out_buf, &mut raw_out);
        let out_hdr = FuseOutHdr::decode(&raw_out);
        let mut data = [0u8; 32];
        let copy_len = (out_hdr.len as usize)
            .saturating_sub(K50_FUSE_OUT_HDR_LEN)
            .min(32);
        if copy_len > 0 {
            k48_read_bytes_volatile(out_buf + K50_FUSE_OUT_HDR_LEN as u64, &mut data[..copy_len]);
        }
        (irq, out_hdr, data)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn k50_guest_el1_main(mmio: u64, dma_ipa: u64) -> u64 {
        // SAFETY: `k48_mmio_rd`/`k48_mmio_wr` keep `SRT` in `0..=2` inside saved `regs`.
        unsafe {
            if k48_mmio_rd(mmio, 0x000) != 0x7472_6976
                || k48_mmio_rd(mmio, 0x004) != 2
                || k48_mmio_rd(mmio, 0x008) != K50_VIRTIO_DEV_FS
                || k48_mmio_rd(mmio, 0x100) != u32::from_le_bytes(*b"mand")
                || k48_mmio_rd(mmio, 0x104) != u32::from_le_bytes(*b"rh-w")
                || k48_mmio_rd(mmio, 0x108) != u32::from_le_bytes(*b"s\0\0\0")
                || k48_mmio_rd(mmio, 0x124) != 1
            {
                return 0;
            }
            k48_mmio_wr(mmio, 0x070, 0x0F);
            k48_mmio_wr(mmio, 0x030, 1);
            k48_mmio_wr(mmio, 0x038, u32::from(K50_VIRTQ_SIZE));
            k48_mmio_wr(mmio, 0x080, dma_ipa as u32);
            k48_mmio_wr(mmio, 0x084, (dma_ipa >> 32) as u32);
            k48_mmio_wr(mmio, 0x090, (dma_ipa + 0x080) as u32);
            k48_mmio_wr(mmio, 0x094, ((dma_ipa + 0x080) >> 32) as u32);
            k48_mmio_wr(mmio, 0x0A0, (dma_ipa + 0x0A0) as u32);
            k48_mmio_wr(mmio, 0x0A4, ((dma_ipa + 0x0A0) >> 32) as u32);
            k48_mmio_wr(mmio, 0x044, 1);
        }

        let want_irq = u64::from(K50_VIRTIO_FS_IRQ_ID);
        let base_hdr = FuseInHdr {
            len: 0,
            opcode: 0,
            unique: 0,
            nodeid: 0,
            uid: 0,
            gid: 0,
            pid: 1,
            padding: 0,
        };
        let init_payload = [7, 0, 0, 0, 31, 0, 0, 0];
        let (irq0, r0, d0) = k50_fuse_exchange(
            mmio,
            dma_ipa,
            0,
            FuseInHdr {
                len: (K50_FUSE_IN_HDR_LEN + init_payload.len()) as u32,
                opcode: FUSE_OP_INIT,
                unique: 1,
                ..base_hdr
            },
            &init_payload,
        );
        let p0_ok = irq0 == want_irq
            && r0.error == 0
            && d0[..4] == 7u32.to_le_bytes()
            && d0[4..8] == 31u32.to_le_bytes();

        let (irq1, r1, _) = k50_fuse_exchange(
            mmio,
            dma_ipa,
            1,
            FuseInHdr {
                len: (K50_FUSE_IN_HDR_LEN + K50_TRAV_FILE_NAME.len()) as u32,
                opcode: FUSE_OP_LOOKUP,
                unique: 2,
                nodeid: K50_ROOT_NODEID,
                ..base_hdr
            },
            K50_TRAV_FILE_NAME,
        );
        let p1_ok = irq1 == want_irq && r1.error == FUSE_ERR_EACCES;

        let (irq2, r2, d2) = k50_fuse_exchange(
            mmio,
            dma_ipa,
            2,
            FuseInHdr {
                len: (K50_FUSE_IN_HDR_LEN + K50_RO_FILE_NAME.len()) as u32,
                opcode: FUSE_OP_LOOKUP,
                unique: 3,
                nodeid: K50_ROOT_NODEID,
                ..base_hdr
            },
            K50_RO_FILE_NAME,
        );
        let p2_ok = irq2 == want_irq && r2.error == 0 && d2[..8] == K50_RO_NODEID.to_le_bytes();

        let mut rd_in = [0u8; 20];
        rd_in[16..20].copy_from_slice(&16u32.to_le_bytes());
        let rd_hdr = FuseInHdr {
            len: (K50_FUSE_IN_HDR_LEN + rd_in.len()) as u32,
            opcode: FUSE_OP_READ,
            unique: 4,
            nodeid: K50_RO_NODEID,
            ..base_hdr
        };
        let (irq3, r3, d3) = k50_fuse_exchange(mmio, dma_ipa, 3, rd_hdr, &rd_in);
        let p3_ok = irq3 == want_irq
            && r3.error == 0
            && r3.len == (K50_FUSE_OUT_HDR_LEN + 16) as u32
            && &d3[..16] == K50_RO_FILE_DATA;

        let tamper = b"TAMPER!";
        let (irq4, r4, _) = k50_fuse_exchange(
            mmio,
            dma_ipa,
            4,
            FuseInHdr {
                len: (K50_FUSE_IN_HDR_LEN + tamper.len()) as u32,
                opcode: FUSE_OP_WRITE,
                unique: 5,
                nodeid: K50_RO_NODEID,
                ..base_hdr
            },
            tamper,
        );
        let p4_ok = irq4 == want_irq && r4.error == FUSE_ERR_EROFS;

        let (irq5, r5, _) = k50_fuse_exchange(mmio, dma_ipa, 5, rd_hdr, &rd_in);
        let p5_ok = irq5 == want_irq && r5.error == FUSE_ERR_EINVAL;

        u64::from(p0_ok && p1_ok && p2_ok && p3_ok && p4_ok && p5_ok)
    }

    fn k50_service_fs_requestq(dev: &mut K50VirtioFsDev) {
        let dma_pa = K50_DMA_PA.load(Ordering::Acquire);
        if dma_pa == 0 {
            return;
        }
        let q = dev.req_queue();
        let (Some(desc_pa), Some(avail_pa), Some(used_pa)) = (
            dev.dma_ipa_to_pa(q.desc_ipa, 128, dma_pa),
            dev.dma_ipa_to_pa(q.avail_ipa, 20, dma_pa),
            dev.dma_ipa_to_pa(q.used_ipa, 68, dma_pa),
        ) else {
            return;
        };
        // SAFETY: Ring pointers were validated and translated inside owned `dma_pa`.
        let avail_idx = unsafe { read_volatile((avail_pa + 2) as *const u16) };
        if avail_idx == q.last_avail_idx {
            return;
        }
        let slot_addr = avail_pa + 4 + u64::from(q.last_avail_idx % K50_VIRTQ_SIZE) * 2;
        // SAFETY: Slot index resides inside the validated `avail` ring.
        let head = unsafe { read_volatile(slot_addr as *const u16) };
        if head >= K50_VIRTQ_SIZE {
            return;
        }
        let d0 = desc_pa + u64::from(head) * 16;
        // SAFETY: Descriptor 0 resides inside the validated `desc` table.
        let (in_ipa, in_len, d0_flags, next) = unsafe {
            (
                read_volatile(d0 as *const u64),
                read_volatile((d0 + 8) as *const u32),
                read_volatile((d0 + 12) as *const u16),
                read_volatile((d0 + 14) as *const u16),
            )
        };
        if (d0_flags & VIRTQ_DESC_F_NEXT) == 0
            || (d0_flags & VIRTQ_DESC_F_WRITE) != 0
            || next >= K50_VIRTQ_SIZE
            || next == head
        {
            return;
        }
        let d1 = desc_pa + u64::from(next) * 16;
        // SAFETY: Descriptor 1 resides inside the validated `desc` table.
        let (out_ipa, out_len, d1_flags) = unsafe {
            (
                read_volatile(d1 as *const u64),
                read_volatile((d1 + 8) as *const u32),
                read_volatile((d1 + 12) as *const u16),
            )
        };
        if (d1_flags & VIRTQ_DESC_F_WRITE) == 0 || (d1_flags & VIRTQ_DESC_F_NEXT) != 0 {
            return;
        }
        if !(K50_FUSE_IN_HDR_LEN as u32..=104).contains(&in_len)
            || out_len < (K50_FUSE_OUT_HDR_LEN as u32 + 32)
        {
            return;
        }
        let (Some(in_pa), Some(out_pa)) = (
            dev.dma_ipa_to_pa(in_ipa, in_len, dma_pa),
            dev.dma_ipa_to_pa(out_ipa, out_len, dma_pa),
        ) else {
            return;
        };
        let mut raw_in = [0u8; K50_FUSE_IN_HDR_LEN];
        k48_read_bytes_volatile(in_pa, &mut raw_in);
        let hdr = FuseInHdr::decode(&raw_in);
        let payload_len = (in_len as usize - K50_FUSE_IN_HDR_LEN).min(64);
        let mut in_payload = [0u8; 64];
        k48_read_bytes_volatile(
            in_pa + K50_FUSE_IN_HDR_LEN as u64,
            &mut in_payload[..payload_len],
        );
        let mut out_payload = [0u8; 32];
        let (out_hdr, out_data_len) =
            dev.process_fuse_request(hdr, &in_payload[..payload_len], &mut out_payload);
        k48_write_bytes_volatile(out_pa, &out_hdr.encode());
        if out_data_len > 0 {
            k48_write_bytes_volatile(
                out_pa + K50_FUSE_OUT_HDR_LEN as u64,
                &out_payload[..out_data_len],
            );
        }
        let used_slot = used_pa + 4 + u64::from(q.last_avail_idx % K50_VIRTQ_SIZE) * 8;
        // SAFETY: Used ring entry and `GICH_LR0` are validated/mapped addresses.
        unsafe {
            write_volatile(used_slot as *mut u32, u32::from(head));
            write_volatile((used_slot + 4) as *mut u32, out_hdr.len);
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile((used_pa + 2) as *mut u16, q.last_avail_idx.wrapping_add(1));
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile(
                (GICH_BASE + GICH_LR0) as *mut u32,
                gich_lr_pending(K50_VIRTIO_FS_IRQ_ID, 0x10),
            );
        }
        dev.advance_req_avail();
        dev.raise_irq();
    }

    fn run_k50_virtio_fs_test() -> (u32, bool, u32, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, 0, false, false);
        };
        let (Some(stack_pa), Some(dma_pa)) = (alloc.alloc_frame(), alloc.alloc_frame()) else {
            return (0, false, 0, false, false);
        };
        zero_scrub_frame(stack_pa);
        zero_scrub_frame(dma_pa);

        let spec = K50Stage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            stack_pa: stack_pa as u64,
            dma_pa: dma_pa as u64,
        };
        // SAFETY: Single-core `EL2` exclusively owns `L1_STAGE2`, `L2_STAGE2_A`, and `L2_STAGE2_B`.
        let built = unsafe {
            build_stage2_k50_fs(
                spec,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            )
        };
        if !built {
            zero_scrub_frame(dma_pa);
            zero_scrub_frame(stack_pa);
            let _ = alloc.free_frame(dma_pa);
            let _ = alloc.free_frame(stack_pa);
            return (0, false, 0, false, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Single-core `EL2` initializes `K50_FS` before enabling `K50_ACTIVE`.
        unsafe {
            *K50_FS.0.get() = K50VirtioFsDev::new(K50_DMA_IPA, PAGE_SIZE as u64);
        }
        K50_DMA_PA.store(dma_pa as u64, Ordering::Release);
        K50_GUEST_OK.store(false, Ordering::SeqCst);
        K50_DEV_ID_SEEN.store(0, Ordering::SeqCst);
        K50_ACTIVE.store(true, Ordering::SeqCst);

        let saved_hcr: u64;
        let saved_cpacr: u64;
        // SAFETY: Enable `GICH`, `CPACR_EL1.FPEN = 0b11` (Rust guest uses NEON/FP), clear
        // `CPTR_EL2`, activate `HCR_EL2_K7 | HCR_EL2_IMO`, run K50 guest, then restore.
        unsafe {
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
            core::arch::asm!(
                "mrs {old_h}, hcr_el2",
                "mrs {old_c}, cpacr_el1",
                old_h = out(reg) saved_hcr,
                old_c = out(reg) saved_cpacr,
                options(nomem, nostack),
            );
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_IMO;
            core::arch::asm!(
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "msr cptr_el2, xzr",
                "msr cpacr_el1, {fpen}",
                "msr hcr_el2, {h}",
                "isb",
                vbar = in(reg) (&raw const __k14_guest_vectors) as u64,
                fpen = in(reg) CPACR_EL1_FPEN_FULL,
                h = in(reg) new_hcr,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k50_fs_guest_el1) as u64,
                K50_STACK_IPA + PAGE_SIZE as u64,
                K50_VIRTIO_FS_IPA,
                K50_DMA_IPA,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr cpacr_el1, {old_c}",
                "msr hcr_el2, {old_h}",
                "isb",
                old_c = in(reg) saved_cpacr,
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
        }

        K50_ACTIVE.store(false, Ordering::SeqCst);
        K50_DMA_PA.store(0, Ordering::Release);
        // SAFETY: Single-core `EL2` reads final `K50_FS` counters after guest exit.
        let (trav_cnt, read_bytes, ro_cnt, replay_cnt) = unsafe {
            let dev = &*K50_FS.0.get();
            (
                dev.trav_rej_count(),
                dev.read_bytes(),
                dev.ro_deny_count(),
                dev.replay_rej_count(),
            )
        };
        zero_scrub_frame(dma_pa);
        zero_scrub_frame(stack_pa);
        let freed_ok = alloc.free_frame(dma_pa) && alloc.free_frame(stack_pa);

        let guest_ok = K50_GUEST_OK.load(Ordering::SeqCst) && freed_ok;
        let dev_id = if guest_ok {
            K50_DEV_ID_SEEN.load(Ordering::SeqCst)
        } else {
            0
        };
        let trav_rej_ok = guest_ok && trav_cnt == 1;
        let out_read = if guest_ok { read_bytes } else { 0 };
        let ro_deny_ok = guest_ok && ro_cnt == 1;
        let replay_rej_ok = guest_ok && replay_cnt == 1;
        (dev_id, trav_rej_ok, out_read, ro_deny_ok, replay_rej_ok)
    }

    fn k51_ctrl_exchange(
        mmio: u64,
        dma_ipa: u64,
        slot: u16,
        req: VirtioConsoleCtrl,
    ) -> (u64, VirtioConsoleCtrl) {
        let tx_buf = dma_ipa + 0x400 + u64::from(slot) * 0x40;
        let rx_buf = dma_ipa + 0x500 + u64::from(slot) * 0x40;
        k48_write_bytes_volatile(tx_buf, &req.encode());
        k48_write_desc(
            dma_ipa + 0x200,
            slot,
            rx_buf,
            K51_CTRL_HDR_LEN as u32,
            VIRTQ_DESC_F_WRITE,
        );
        k48_push_avail(dma_ipa + 0x240, slot, slot);
        k48_write_desc(dma_ipa + 0x300, slot, tx_buf, K51_CTRL_HDR_LEN as u32, 0);
        k48_push_avail(dma_ipa + 0x340, slot, slot);
        // SAFETY: `k48_mmio_wr` keeps `SRT = 2`, and `k48_poll_virq` handles one vIRQ cleanly.
        let irq = unsafe {
            k48_mmio_wr(mmio, 0x050, 3);
            let got = k48_poll_virq();
            k48_mmio_wr(mmio, 0x064, 1);
            got
        };
        let mut raw = [0u8; K51_CTRL_HDR_LEN];
        k48_read_bytes_volatile(rx_buf, &mut raw);
        (irq, VirtioConsoleCtrl::decode(&raw))
    }

    fn k51_data_exchange(
        mmio: u64,
        dma_ipa: u64,
        slot: u16,
        payload: &[u8],
    ) -> (u64, u32, [u8; 64]) {
        let tx_buf = dma_ipa + 0x600 + u64::from(slot) * 0x40;
        let rx_buf = dma_ipa + 0x700 + u64::from(slot) * 0x40;
        k48_write_bytes_volatile(tx_buf, payload);
        k48_write_desc(dma_ipa, slot, rx_buf, 64, VIRTQ_DESC_F_WRITE);
        k48_push_avail(dma_ipa + 0x040, slot, slot);
        k48_write_desc(dma_ipa + 0x100, slot, tx_buf, payload.len() as u32, 0);
        k48_push_avail(dma_ipa + 0x140, slot, slot);
        // SAFETY: `k48_mmio_wr` keeps `SRT = 2`, and `k48_poll_virq` handles one vIRQ cleanly.
        let irq = unsafe {
            k48_mmio_wr(mmio, 0x050, 1);
            let got = k48_poll_virq();
            k48_mmio_wr(mmio, 0x064, 1);
            got
        };
        let used_len_addr = dma_ipa + 0x080 + 4 + u64::from(slot % K51_VIRTQ_SIZE) * 8 + 4;
        // SAFETY: `used_len_addr` resides inside the guest DMA page (`Q0` used ring).
        let used_len = unsafe { read_volatile(used_len_addr as *const u32) };
        let mut out = [0u8; 64];
        let copy_len = (used_len as usize).min(64);
        if copy_len > 0 {
            k48_read_bytes_volatile(rx_buf, &mut out[..copy_len]);
        }
        (irq, used_len, out)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn k51_guest_el1_main(mmio: u64, dma_ipa: u64) -> u64 {
        // SAFETY: `k48_mmio_rd`/`k48_mmio_wr` keep `SRT` in `0..=2` inside saved `regs`.
        unsafe {
            if k48_mmio_rd(mmio, 0x000) != 0x7472_6976
                || k48_mmio_rd(mmio, 0x004) != 2
                || k48_mmio_rd(mmio, 0x008) != K51_VIRTIO_DEV_CONSOLE
                || k48_mmio_rd(mmio, 0x100) != 0x0018_0050
                || k48_mmio_rd(mmio, 0x104) != K51_MAX_PORTS
            {
                return 0;
            }
            k48_mmio_wr(mmio, 0x070, 0x0F);
            for q in 0u32..4 {
                let off = u64::from(q) * 0x100;
                k48_mmio_wr(mmio, 0x030, q);
                k48_mmio_wr(mmio, 0x038, u32::from(K51_VIRTQ_SIZE));
                k48_mmio_wr(mmio, 0x080, (dma_ipa + off) as u32);
                k48_mmio_wr(mmio, 0x084, ((dma_ipa + off) >> 32) as u32);
                k48_mmio_wr(mmio, 0x090, (dma_ipa + off + 0x40) as u32);
                k48_mmio_wr(mmio, 0x094, ((dma_ipa + off + 0x40) >> 32) as u32);
                k48_mmio_wr(mmio, 0x0A0, (dma_ipa + off + 0x80) as u32);
                k48_mmio_wr(mmio, 0x0A4, ((dma_ipa + off + 0x80) >> 32) as u32);
                k48_mmio_wr(mmio, 0x044, 1);
            }
        }

        let want_irq = u64::from(K51_VIRTIO_CON_IRQ_ID);
        let (irq0, r0) = k51_ctrl_exchange(
            mmio,
            dma_ipa,
            0,
            VirtioConsoleCtrl {
                id: 0,
                event: VIRTIO_CON_DEVICE_READY,
                value: 1,
            },
        );
        let (irq1, r1) = k51_ctrl_exchange(
            mmio,
            dma_ipa,
            1,
            VirtioConsoleCtrl {
                id: 0,
                event: VIRTIO_CON_PORT_OPEN,
                value: 1,
            },
        );
        let p1_ok = irq0 == want_irq
            && r0.event == VIRTIO_CON_PORT_ADD
            && r0.value == 1
            && irq1 == want_irq
            && r1.event == VIRTIO_CON_PORT_OPEN
            && r1.value == 1;

        let (irq2, r2) = k51_ctrl_exchange(
            mmio,
            dma_ipa,
            2,
            VirtioConsoleCtrl {
                id: 9,
                event: VIRTIO_CON_PORT_OPEN,
                value: 1,
            },
        );
        let p2_ok =
            irq2 == want_irq && r2.id == 9 && r2.event == VIRTIO_CON_PORT_REMOVE && r2.value == 0;

        let (irq3, len3, out3) = k51_data_exchange(mmio, dma_ipa, 0, K51_DIRTY_PAYLOAD);
        let p3_ok = irq3 == want_irq
            && len3 == K51_CLEAN_PAYLOAD.len() as u32
            && &out3[..6] == K51_CLEAN_PAYLOAD;

        let flood = [b'X'; K51_FLOOD_LEN];
        let (irq4, len4, _) = k51_data_exchange(mmio, dma_ipa, 1, &flood);
        let p4_ok = irq4 == want_irq && len4 == 0;

        u64::from(p1_ok && p2_ok && p3_ok && p4_ok)
    }

    fn k51_service_console_queue(dev: &mut K51VirtioConsoleDev, tx_q_idx: usize) {
        let dma_pa = K51_DMA_PA.load(Ordering::Acquire);
        if dma_pa == 0 {
            return;
        }
        let rx_q_idx = match tx_q_idx {
            1 => 0,
            3 => 2,
            _ => return,
        };
        let (Some(rx_q), Some(tx_q)) = (dev.queue(rx_q_idx), dev.queue(tx_q_idx)) else {
            return;
        };
        let (
            Some(tx_desc_pa),
            Some(tx_avail_pa),
            Some(tx_used_pa),
            Some(rx_desc_pa),
            Some(rx_avail_pa),
            Some(rx_used_pa),
        ) = (
            dev.dma_ipa_to_pa(tx_q.desc_ipa, 64, dma_pa),
            dev.dma_ipa_to_pa(tx_q.avail_ipa, 12, dma_pa),
            dev.dma_ipa_to_pa(tx_q.used_ipa, 36, dma_pa),
            dev.dma_ipa_to_pa(rx_q.desc_ipa, 64, dma_pa),
            dev.dma_ipa_to_pa(rx_q.avail_ipa, 12, dma_pa),
            dev.dma_ipa_to_pa(rx_q.used_ipa, 36, dma_pa),
        )
        else {
            return;
        };
        // SAFETY: Queue ring pointers were validated and translated inside owned `dma_pa`.
        let (tx_idx, rx_idx) = unsafe {
            (
                read_volatile((tx_avail_pa + 2) as *const u16),
                read_volatile((rx_avail_pa + 2) as *const u16),
            )
        };
        if tx_idx == tx_q.last_avail_idx || rx_idx == rx_q.last_avail_idx {
            return;
        }
        let tx_slot_addr = tx_avail_pa + 4 + u64::from(tx_q.last_avail_idx % K51_VIRTQ_SIZE) * 2;
        let rx_slot_addr = rx_avail_pa + 4 + u64::from(rx_q.last_avail_idx % K51_VIRTQ_SIZE) * 2;
        // SAFETY: Slot indices reside inside validated `avail` rings.
        let (tx_head, rx_head) = unsafe {
            (
                read_volatile(tx_slot_addr as *const u16),
                read_volatile(rx_slot_addr as *const u16),
            )
        };
        if tx_head >= K51_VIRTQ_SIZE || rx_head >= K51_VIRTQ_SIZE {
            return;
        }
        let tx_desc = tx_desc_pa + u64::from(tx_head) * 16;
        let rx_desc = rx_desc_pa + u64::from(rx_head) * 16;
        // SAFETY: Descriptor entries reside inside validated `desc` tables.
        let (tx_ipa, tx_len, rx_ipa, rx_len) = unsafe {
            (
                read_volatile(tx_desc as *const u64),
                read_volatile((tx_desc + 8) as *const u32),
                read_volatile(rx_desc as *const u64),
                read_volatile((rx_desc + 8) as *const u32),
            )
        };
        let (Some(tx_pa), Some(rx_pa)) = (
            dev.dma_ipa_to_pa(tx_ipa, tx_len, dma_pa),
            dev.dma_ipa_to_pa(rx_ipa, rx_len, dma_pa),
        ) else {
            return;
        };
        let rx_written = if tx_q_idx == 3 {
            if tx_len < K51_CTRL_HDR_LEN as u32 || rx_len < K51_CTRL_HDR_LEN as u32 {
                return;
            }
            let mut raw = [0u8; K51_CTRL_HDR_LEN];
            k48_read_bytes_volatile(tx_pa, &mut raw);
            let reply = dev.process_ctrl(VirtioConsoleCtrl::decode(&raw));
            k48_write_bytes_volatile(rx_pa, &reply.encode());
            K51_CTRL_HDR_LEN
        } else {
            let in_len = (tx_len as usize).min(64);
            let mut in_buf = [0u8; 64];
            k48_read_bytes_volatile(tx_pa, &mut in_buf[..in_len]);
            let mut clean = [0u8; 64];
            let written = dev.process_port0_tx(&in_buf[..in_len], &mut clean);
            if written > 0 && written <= rx_len as usize {
                k48_write_bytes_volatile(rx_pa, &clean[..written]);
            }
            written
        };
        let tx_used_slot = tx_used_pa + 4 + u64::from(tx_q.last_avail_idx % K51_VIRTQ_SIZE) * 8;
        let rx_used_slot = rx_used_pa + 4 + u64::from(rx_q.last_avail_idx % K51_VIRTQ_SIZE) * 8;
        // SAFETY: Used ring entries and `GICH_LR0` are validated/mapped addresses.
        unsafe {
            write_volatile(tx_used_slot as *mut u32, u32::from(tx_head));
            write_volatile((tx_used_slot + 4) as *mut u32, 0);
            write_volatile(rx_used_slot as *mut u32, u32::from(rx_head));
            write_volatile((rx_used_slot + 4) as *mut u32, rx_written as u32);
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile(
                (tx_used_pa + 2) as *mut u16,
                tx_q.last_avail_idx.wrapping_add(1),
            );
            write_volatile(
                (rx_used_pa + 2) as *mut u16,
                rx_q.last_avail_idx.wrapping_add(1),
            );
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile(
                (GICH_BASE + GICH_LR0) as *mut u32,
                gich_lr_pending(K51_VIRTIO_CON_IRQ_ID, 0x10),
            );
        }
        dev.advance_avail(tx_q_idx);
        dev.advance_avail(rx_q_idx);
        dev.raise_irq();
    }

    fn run_k51_virtio_console_test() -> (u32, bool, u32, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, false, 0, false, false);
        };
        let (Some(stack_pa), Some(dma_pa)) = (alloc.alloc_frame(), alloc.alloc_frame()) else {
            return (0, false, 0, false, false);
        };
        zero_scrub_frame(stack_pa);
        zero_scrub_frame(dma_pa);

        let spec = K50Stage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            stack_pa: stack_pa as u64,
            dma_pa: dma_pa as u64,
        };
        // SAFETY: Single-core `EL2` exclusively owns `L1_STAGE2`, `L2_STAGE2_A`, and `L2_STAGE2_B`.
        let built = unsafe {
            build_stage2_k50_fs(
                spec,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            )
        };
        if !built {
            zero_scrub_frame(dma_pa);
            zero_scrub_frame(stack_pa);
            let _ = alloc.free_frame(dma_pa);
            let _ = alloc.free_frame(stack_pa);
            return (0, false, 0, false, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Single-core `EL2` initializes `K51_CON` before enabling `K51_ACTIVE`.
        unsafe {
            *K51_CON.0.get() = K51VirtioConsoleDev::new(K50_DMA_IPA, PAGE_SIZE as u64);
        }
        K51_DMA_PA.store(dma_pa as u64, Ordering::Release);
        K51_GUEST_OK.store(false, Ordering::SeqCst);
        K51_DEV_ID_SEEN.store(0, Ordering::SeqCst);
        K51_ACTIVE.store(true, Ordering::SeqCst);

        let saved_hcr: u64;
        let saved_cpacr: u64;
        // SAFETY: Enable `GICH`, `CPACR_EL1.FPEN = 0b11` (Rust guest uses NEON/FP), clear
        // `CPTR_EL2`, activate `HCR_EL2_K7 | HCR_EL2_IMO`, run K51 guest, then restore.
        unsafe {
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
            core::arch::asm!(
                "mrs {old_h}, hcr_el2",
                "mrs {old_c}, cpacr_el1",
                old_h = out(reg) saved_hcr,
                old_c = out(reg) saved_cpacr,
                options(nomem, nostack),
            );
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_IMO;
            core::arch::asm!(
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "msr cptr_el2, xzr",
                "msr cpacr_el1, {fpen}",
                "msr hcr_el2, {h}",
                "isb",
                vbar = in(reg) (&raw const __k14_guest_vectors) as u64,
                fpen = in(reg) CPACR_EL1_FPEN_FULL,
                h = in(reg) new_hcr,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k51_con_guest_el1) as u64,
                K50_STACK_IPA + PAGE_SIZE as u64,
                K51_VIRTIO_CON_IPA,
                K50_DMA_IPA,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr cpacr_el1, {old_c}",
                "msr hcr_el2, {old_h}",
                "isb",
                old_c = in(reg) saved_cpacr,
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
        }

        K51_ACTIVE.store(false, Ordering::SeqCst);
        K51_DMA_PA.store(0, Ordering::Release);
        // SAFETY: Single-core `EL2` reads final `K51_CON` counters after guest exit.
        let (ctrl_cnt, san_drop, port_rej, flood_cnt) = unsafe {
            let dev = &*K51_CON.0.get();
            (
                dev.ctrl_ok_count(),
                dev.san_drop_count(),
                dev.bad_port_rej_count(),
                dev.flood_cap_count(),
            )
        };
        zero_scrub_frame(dma_pa);
        zero_scrub_frame(stack_pa);
        let freed_ok = alloc.free_frame(dma_pa) && alloc.free_frame(stack_pa);

        let guest_ok = K51_GUEST_OK.load(Ordering::SeqCst) && freed_ok;
        let dev_id = if guest_ok {
            K51_DEV_ID_SEEN.load(Ordering::SeqCst)
        } else {
            0
        };
        let ctrl_ok = guest_ok && ctrl_cnt == 2;
        let out_drop = if guest_ok { san_drop } else { 0 };
        let port_rej_ok = guest_ok && port_rej == 1;
        let flood_cap_ok = guest_ok && flood_cnt == 1;
        (dev_id, ctrl_ok, out_drop, port_rej_ok, flood_cap_ok)
    }

    fn run_k52_snapshot_restore_test() -> (bool, bool, u32, u32) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (false, false, 0, 0);
        };
        let (
            Some(vm_a_data_pa),
            Some(vm_a_stack_pa),
            Some(vmgen_pa),
            Some(snap_data_pa),
            Some(snap_stack_pa),
            Some(vm_b_data_pa),
            Some(vm_b_stack_pa),
        ) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        )
        else {
            return (false, false, 0, 0);
        };
        let all_frames = [
            vm_a_data_pa,
            vm_a_stack_pa,
            vmgen_pa,
            snap_data_pa,
            snap_stack_pa,
            vm_b_data_pa,
            vm_b_stack_pa,
        ];
        for pa in all_frames {
            zero_scrub_frame(pa);
        }

        let gen1 = k40_vmgenid_for_epoch(1);
        // SAFETY: `vmgen_pa` is an owned `4 KiB` RAM frame mapped `RO+XN` in Stage-2.
        unsafe {
            write_volatile(vmgen_pa as *mut u64, gen1[0]);
            write_volatile((vmgen_pa + 8) as *mut u64, gen1[1]);
        }

        let spec_a = K52Stage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            data_pa: vm_a_data_pa as u64,
            stack_pa: vm_a_stack_pa as u64,
            vmgen_pa: vmgen_pa as u64,
        };
        // SAFETY: Single-core `EL2` exclusively owns `L1_STAGE2`, `L2_STAGE2_A`, and `L2_STAGE2_B`.
        let built_a = unsafe {
            build_stage2_k52_snap(
                spec_a,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            )
        };
        if !built_a {
            for pa in all_frames {
                let _ = alloc.free_frame(pa);
            }
            return (false, false, 0, 0);
        }

        // SAFETY: Single-core `EL2` owns `K34_MIGRATE_CTX` after K34 completes.
        unsafe {
            *K34_MIGRATE_CTX.0.get() = K32VCpuCtx::init_el1(
                (&raw const __k52_snap_guest_el1) as u64,
                K52_STACK_IPA + PAGE_SIZE as u64,
                vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A),
                K52_DATA_IPA,
                K52_VMGEN_IPA,
            );
        }
        K52_CHECKPOINT_SEEN.store(false, Ordering::SeqCst);
        K52_GUEST_OK.store(false, Ordering::SeqCst);
        K52_VMGEN_IRQ_SEEN.store(0, Ordering::SeqCst);
        K52_ACTIVE.store(true, Ordering::SeqCst);

        let saved_vbar: u64;
        let saved_hcr: u64;
        let ctx_ptr = K34_MIGRATE_CTX.0.get() as u64;
        // SAFETY: Install `__k34_vectors`, `TPIDR_EL2`, `GICH`, and `HCR_EL2_K7 | HCR_EL2_IMO`.
        unsafe {
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
            core::arch::asm!(
                "mrs {old_v}, vbar_el2",
                "mrs {old_h}, hcr_el2",
                old_v = out(reg) saved_vbar,
                old_h = out(reg) saved_hcr,
                options(nomem, nostack),
            );
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_IMO;
            core::arch::asm!(
                "msr vbar_el2, {new_v}",
                "msr hcr_el2, {h}",
                "msr tpidr_el2, {p}",
                "isb",
                new_v = in(reg) (&raw const __k34_vectors) as u64,
                h = in(reg) new_hcr,
                p = in(reg) ctx_ptr,
                options(nomem, nostack),
            );
            // Phase 1: run `VMID 1` until `hvc #0x48` checkpoint trap saves full context.
            k34_run_vcpu();
        }

        let ckpt_ok = K52_CHECKPOINT_SEEN.load(Ordering::SeqCst);
        // SAFETY: Single-core `EL2` reads saved context and copies `VMID 1` pages to snapshot.
        let (saved_ctx, seal, snap_ok, tamper_rej_ok) = unsafe {
            let ctx = *K34_MIGRATE_CTX.0.get();
            core::ptr::copy_nonoverlapping(
                vm_a_data_pa as *const u8,
                snap_data_pa as *mut u8,
                PAGE_SIZE,
            );
            core::ptr::copy_nonoverlapping(
                vm_a_stack_pa as *const u8,
                snap_stack_pa as *mut u8,
                PAGE_SIZE,
            );
            let snap_d = core::slice::from_raw_parts(snap_data_pa as *const u8, PAGE_SIZE);
            let snap_s = core::slice::from_raw_parts(snap_stack_pa as *const u8, PAGE_SIZE);
            let digest = k52_seal_snapshot(&ctx, snap_d, snap_s);
            let clean_ok = k52_verify_snapshot(&ctx, snap_d, snap_s, &digest);
            let mut tampered = ctx;
            tampered.gprs[22] ^= 1;
            let rej_ok = !k52_verify_snapshot(&tampered, snap_d, snap_s, &digest);
            (ctx, digest, clean_ok, rej_ok)
        };

        // Tear down `VMID 1` host frames and clear active context before cold restore.
        zero_scrub_frame(vm_a_data_pa);
        zero_scrub_frame(vm_a_stack_pa);
        // SAFETY: Single-core `EL2` clears `K34_MIGRATE_CTX` between Phase 1 and Phase 3.
        unsafe {
            *K34_MIGRATE_CTX.0.get() = K32VCpuCtx::EMPTY;
        }

        // Phase 3: hydrate fresh `VMID 2` frames, bump `VMGENID`, verify seal, inject `vSPI 63`.
        let spec_b = K52Stage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            data_pa: vm_b_data_pa as u64,
            stack_pa: vm_b_stack_pa as u64,
            vmgen_pa: vmgen_pa as u64,
        };
        let gen2 = k40_vmgenid_for_epoch(2);
        // SAFETY: Rebuild Stage-2 for fresh `VMID 2` frames, hydrate snapshot, verify, resume.
        let restored_and_verified = unsafe {
            let built_b = build_stage2_k52_snap(
                spec_b,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            );
            core::ptr::copy_nonoverlapping(
                snap_data_pa as *const u8,
                vm_b_data_pa as *mut u8,
                PAGE_SIZE,
            );
            core::ptr::copy_nonoverlapping(
                snap_stack_pa as *const u8,
                vm_b_stack_pa as *mut u8,
                PAGE_SIZE,
            );
            write_volatile(vmgen_pa as *mut u64, gen2[0]);
            write_volatile((vmgen_pa + 8) as *mut u64, gen2[1]);
            core::arch::asm!("dsb ishst", options(nomem, nostack));
            let mut restore_ctx = saved_ctx;
            restore_ctx.vttbr_el2 = vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_B);
            let vm_b_d = core::slice::from_raw_parts(vm_b_data_pa as *const u8, PAGE_SIZE);
            let vm_b_s = core::slice::from_raw_parts(vm_b_stack_pa as *const u8, PAGE_SIZE);
            let pre_ok =
                built_b && ckpt_ok && k52_verify_snapshot(&restore_ctx, vm_b_d, vm_b_s, &seal);
            if pre_ok {
                *K34_MIGRATE_CTX.0.get() = restore_ctx;
                write_volatile(
                    (GICH_BASE + GICH_LR0) as *mut u32,
                    gich_lr_pending(K52_VMGEN_VSPI, 0x10),
                );
                k34_run_vcpu();
            }
            pre_ok
        };

        // Restore `EL2` state before reading postconditions.
        // SAFETY: Restore `TPIDR_EL2`, `VBAR_EL2`, `HCR_EL2`, and disable `GICH`.
        unsafe {
            core::arch::asm!(
                "msr tpidr_el2, xzr",
                "msr vbar_el2, {old_v}",
                "msr hcr_el2, {old_h}",
                "dsb ish",
                "isb",
                old_v = in(reg) saved_vbar,
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
        }
        K52_ACTIVE.store(false, Ordering::SeqCst);

        // SAFETY: Single-core `EL2` verifies postconditions on owned frames before scrubbing.
        let (vm_a_zero, vm_b_post_ok, snap_immutable) = unsafe {
            let a_d = core::slice::from_raw_parts(vm_a_data_pa as *const u8, PAGE_SIZE);
            let a_s = core::slice::from_raw_parts(vm_a_stack_pa as *const u8, PAGE_SIZE);
            let snap_d = core::slice::from_raw_parts(snap_data_pa as *const u8, PAGE_SIZE);
            let snap_s = core::slice::from_raw_parts(snap_stack_pa as *const u8, PAGE_SIZE);
            (
                a_d.iter().all(|&b| b == 0) && a_s.iter().all(|&b| b == 0),
                read_volatile(vm_b_data_pa as *const u64) == K52_DATA_POST,
                k52_verify_snapshot(&saved_ctx, snap_d, snap_s, &seal),
            )
        };
        let distinct_frames = vm_b_data_pa != vm_a_data_pa && vm_b_stack_pa != vm_a_stack_pa;
        let mut freed_ok = true;
        for pa in all_frames {
            zero_scrub_frame(pa);
            freed_ok &= alloc.free_frame(pa);
        }

        let all_ok = freed_ok
            && distinct_frames
            && vm_a_zero
            && vm_b_post_ok
            && snap_immutable
            && restored_and_verified
            && K52_GUEST_OK.load(Ordering::SeqCst);
        let snap_sha_ok = snap_ok && snap_immutable && freed_ok;
        let restore_vmid = if all_ok { K8_VMID_B as u32 } else { 0 };
        let vmgen_irq = if all_ok {
            K52_VMGEN_IRQ_SEEN.load(Ordering::SeqCst)
        } else {
            0
        };
        (snap_sha_ok, tamper_rej_ok, restore_vmid, vmgen_irq)
    }

    fn k53_push_avail(avail_base: u64, idx: u16, slot: u16) {
        let ring_entry = avail_base + 4 + u64::from(idx % K53_VIRTQ_SIZE) * 2;
        // SAFETY: `avail_base` and `ring_entry` are aligned inside the owned K53 DMA frame.
        unsafe {
            write_volatile(ring_entry as *mut u16, slot);
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile((avail_base + 2) as *mut u16, idx.wrapping_add(1));
            core::arch::asm!("dsb sy", options(nomem, nostack));
        }
    }

    fn k53_tx_probe(mmio: u64, dma_ipa: u64, slot: u16, frame: &[u8]) -> (u64, u16, u16) {
        let tx_buf = dma_ipa + 0x200 + u64::from(slot) * 0x100;
        k48_write_bytes_volatile(tx_buf, frame);
        k48_write_desc(dma_ipa + 0x100, slot, tx_buf, frame.len() as u32, 0);
        k53_push_avail(dma_ipa + 0x180, slot, slot);
        // SAFETY: `k48_mmio_wr` keeps `SRT = 2`, and `k48_poll_virq` handles one vIRQ cleanly.
        let irq = unsafe {
            k48_mmio_wr(mmio, 0x050, 1);
            let got = k48_poll_virq();
            k48_mmio_wr(mmio, 0x064, 1);
            got
        };
        // SAFETY: `used.idx` fields sit at aligned offsets inside the K53 guest DMA page.
        let (tx_idx, rx_idx) = unsafe {
            (
                read_volatile((dma_ipa + 0x1A2) as *const u16),
                read_volatile((dma_ipa + 0x0A2) as *const u16),
            )
        };
        (irq, tx_idx, rx_idx)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn k53_guest_el1_main(mmio: u64, dma_ipa: u64) -> u64 {
        let want_mac0 = u32::from_le_bytes([
            K53_GUEST_MAC[0],
            K53_GUEST_MAC[1],
            K53_GUEST_MAC[2],
            K53_GUEST_MAC[3],
        ]);
        let want_mac1 = u32::from_le_bytes([
            K53_GUEST_MAC[4],
            K53_GUEST_MAC[5],
            K53_NET_STATUS_LINK_UP as u8,
            (K53_NET_STATUS_LINK_UP >> 8) as u8,
        ]);
        let want_mtu = u32::from_le_bytes([1, 0, K53_NET_MTU as u8, (K53_NET_MTU >> 8) as u8]);
        // SAFETY: `k48_mmio_rd`/`k48_mmio_wr` keep `SRT` in `0..=2` inside saved `regs`.
        unsafe {
            if k48_mmio_rd(mmio, 0x000) != 0x7472_6976
                || k48_mmio_rd(mmio, 0x004) != 2
                || k48_mmio_rd(mmio, 0x008) != K53_VIRTIO_DEV_NET
                || k48_mmio_rd(mmio, 0x100) != want_mac0
                || k48_mmio_rd(mmio, 0x104) != want_mac1
                || k48_mmio_rd(mmio, 0x108) != want_mtu
            {
                return 0;
            }
            k48_mmio_wr(mmio, 0x070, 0x0F);
            for q in 0u32..2 {
                let off = u64::from(q) * 0x100;
                k48_mmio_wr(mmio, 0x030, q);
                k48_mmio_wr(mmio, 0x038, u32::from(K53_VIRTQ_SIZE));
                k48_mmio_wr(mmio, 0x080, (dma_ipa + off) as u32);
                k48_mmio_wr(mmio, 0x084, ((dma_ipa + off) >> 32) as u32);
                k48_mmio_wr(mmio, 0x090, (dma_ipa + off + 0x80) as u32);
                k48_mmio_wr(mmio, 0x094, ((dma_ipa + off + 0x80) >> 32) as u32);
                k48_mmio_wr(mmio, 0x0A0, (dma_ipa + off + 0xA0) as u32);
                k48_mmio_wr(mmio, 0x0A4, ((dma_ipa + off + 0xA0) >> 32) as u32);
                k48_mmio_wr(mmio, 0x044, 1);
            }
        }

        let rx_buf_ipa = dma_ipa + 0x800;
        k48_write_desc(dma_ipa, 0, rx_buf_ipa, 128, VIRTQ_DESC_F_WRITE);
        k53_push_avail(dma_ipa + 0x080, 0, 0);

        let want_irq = u64::from(K53_VIRTIO_NET_IRQ_ID);
        let base_spec = K53FrameSpec {
            src_mac: K53_GUEST_MAC,
            dst_mac: K53_GW_MAC,
            ethertype: K53_ETHERTYPE_IPV4,
            src_ip: K53_GUEST_IP,
            dst_ip: K53_ALLOW_DST_IP,
            src_port: K53_SRC_PORT,
            dst_port: K53_ALLOW_DST_PORT,
        };
        let mut frame = [0u8; 128];

        let Some(n0) = k53_build_net_frame(
            K53FrameSpec {
                src_mac: K53_SPOOF_MAC,
                ..base_spec
            },
            K53_ECHO_PAYLOAD,
            &mut frame,
        ) else {
            return 0;
        };
        let (irq0, tx0, rx0) = k53_tx_probe(mmio, dma_ipa, 0, &frame[..n0]);
        let p0_ok = irq0 == want_irq && tx0 == 1 && rx0 == 0;

        let Some(n1) = k53_build_net_frame(
            K53FrameSpec {
                ethertype: K53_ETHERTYPE_VLAN,
                ..base_spec
            },
            K53_ECHO_PAYLOAD,
            &mut frame,
        ) else {
            return 0;
        };
        let (irq1, tx1, rx1) = k53_tx_probe(mmio, dma_ipa, 1, &frame[..n1]);
        let p1_ok = irq1 == want_irq && tx1 == 2 && rx1 == 0;

        let Some(n2) = k53_build_net_frame(
            K53FrameSpec {
                dst_ip: K53_IMDS_IP,
                ..base_spec
            },
            K53_ECHO_PAYLOAD,
            &mut frame,
        ) else {
            return 0;
        };
        let (irq2, tx2, rx2) = k53_tx_probe(mmio, dma_ipa, 2, &frame[..n2]);
        let p2_ok = irq2 == want_irq && tx2 == 3 && rx2 == 0;

        let Some(n3) = k53_build_net_frame(base_spec, K53_ECHO_PAYLOAD, &mut frame) else {
            return 0;
        };
        let (irq3, tx3, rx3) = k53_tx_probe(mmio, dma_ipa, 3, &frame[..n3]);
        // SAFETY: `rx_used_len` sits at aligned `Q0.used.ring[0].len` inside the guest DMA page.
        let rx_used_len = unsafe { read_volatile((dma_ipa + 0x0A8) as *const u32) };
        let mut rx_copy = [0u8; 70];
        k48_read_bytes_volatile(rx_buf_ipa, &mut rx_copy);
        let p3_ok = irq3 == want_irq
            && tx3 == 4
            && rx3 == 1
            && rx_used_len == 70
            && rx_copy[10..12] == 1u16.to_le_bytes()
            && rx_copy[12..18] == K53_GUEST_MAC
            && rx_copy[18..24] == K53_GW_MAC
            && rx_copy[38..42] == K53_ALLOW_DST_IP
            && rx_copy[42..46] == K53_GUEST_IP
            && rx_copy[46..48] == K53_ALLOW_DST_PORT.to_be_bytes()
            && rx_copy[48..50] == K53_SRC_PORT.to_be_bytes()
            && rx_copy[54..70] == *K53_ECHO_PAYLOAD;

        let Some(n4) = k53_build_net_frame(
            K53FrameSpec {
                src_ip: K53_SPOOF_IP,
                ..base_spec
            },
            K53_ECHO_PAYLOAD,
            &mut frame,
        ) else {
            return 0;
        };
        let (irq4, tx4, rx4) = k53_tx_probe(mmio, dma_ipa, 4, &frame[..n4]);
        let p4_ok = irq4 == want_irq && tx4 == 5 && rx4 == 1;

        u64::from(p0_ok && p1_ok && p2_ok && p3_ok && p4_ok)
    }

    fn k53_service_net_tx(dev: &mut K53VirtioNetDev) {
        let dma_pa = K53_DMA_PA.load(Ordering::Acquire);
        if dma_pa == 0 {
            return;
        }
        let Some(tx_q) = dev.queue(1) else {
            return;
        };
        let (Some(tx_desc_pa), Some(tx_avail_pa), Some(tx_used_pa)) = (
            dev.dma_ipa_to_pa(tx_q.desc_ipa, 128, dma_pa),
            dev.dma_ipa_to_pa(tx_q.avail_ipa, 20, dma_pa),
            dev.dma_ipa_to_pa(tx_q.used_ipa, 68, dma_pa),
        ) else {
            return;
        };
        // SAFETY: `tx_avail_pa` was validated and translated inside owned `dma_pa`.
        let tx_idx = unsafe { read_volatile((tx_avail_pa + 2) as *const u16) };
        if tx_idx == tx_q.last_avail_idx {
            return;
        }
        let tx_slot_addr = tx_avail_pa + 4 + u64::from(tx_q.last_avail_idx % K53_VIRTQ_SIZE) * 2;
        // SAFETY: Slot index resides inside validated `Q1` `avail` ring.
        let tx_head = unsafe { read_volatile(tx_slot_addr as *const u16) };
        if tx_head >= K53_VIRTQ_SIZE {
            return;
        }
        let tx_desc = tx_desc_pa + u64::from(tx_head) * 16;
        // SAFETY: Descriptor resides inside validated `Q1` `desc` table.
        let (tx_ipa, tx_len) = unsafe {
            (
                read_volatile(tx_desc as *const u64),
                read_volatile((tx_desc + 8) as *const u32),
            )
        };
        if tx_len == 0 || tx_len > 128 {
            return;
        }
        let Some(tx_pa) = dev.dma_ipa_to_pa(tx_ipa, tx_len, dma_pa) else {
            return;
        };
        let mut tx_buf = [0u8; 128];
        let mut rx_buf = [0u8; 128];
        let len = tx_len as usize;
        k48_read_bytes_volatile(tx_pa, &mut tx_buf[..len]);
        if let K53NetVerdict::AdmitEcho(reply_len) =
            dev.process_tx_frame(&tx_buf[..len], &mut rx_buf)
            && let Some(rx_q) = dev.queue(0)
            && let (Some(rx_desc_pa), Some(rx_avail_pa), Some(rx_used_pa)) = (
                dev.dma_ipa_to_pa(rx_q.desc_ipa, 128, dma_pa),
                dev.dma_ipa_to_pa(rx_q.avail_ipa, 20, dma_pa),
                dev.dma_ipa_to_pa(rx_q.used_ipa, 68, dma_pa),
            )
        {
            // SAFETY: `rx_avail_pa` was validated and translated inside owned `dma_pa`.
            let rx_idx = unsafe { read_volatile((rx_avail_pa + 2) as *const u16) };
            if rx_idx != rx_q.last_avail_idx {
                let rx_slot_addr =
                    rx_avail_pa + 4 + u64::from(rx_q.last_avail_idx % K53_VIRTQ_SIZE) * 2;
                // SAFETY: Slot index resides inside validated `Q0` `avail` ring.
                let rx_head = unsafe { read_volatile(rx_slot_addr as *const u16) };
                if rx_head < K53_VIRTQ_SIZE {
                    let rx_desc = rx_desc_pa + u64::from(rx_head) * 16;
                    // SAFETY: Descriptor resides inside validated `Q0` `desc` table.
                    let (rx_ipa, rx_len, rx_flags) = unsafe {
                        (
                            read_volatile(rx_desc as *const u64),
                            read_volatile((rx_desc + 8) as *const u32),
                            read_volatile((rx_desc + 12) as *const u16),
                        )
                    };
                    if (rx_flags & VIRTQ_DESC_F_WRITE) != 0
                        && rx_len as usize >= reply_len
                        && let Some(rx_pa) = dev.dma_ipa_to_pa(rx_ipa, rx_len, dma_pa)
                    {
                        k48_write_bytes_volatile(rx_pa, &rx_buf[..reply_len]);
                        let rx_used_slot =
                            rx_used_pa + 4 + u64::from(rx_q.last_avail_idx % K53_VIRTQ_SIZE) * 8;
                        // SAFETY: `rx_used_slot` and `rx_used_pa + 2` reside inside validated `Q0` `used` ring.
                        unsafe {
                            write_volatile(rx_used_slot as *mut u32, u32::from(rx_head));
                            write_volatile((rx_used_slot + 4) as *mut u32, reply_len as u32);
                            core::arch::asm!("dsb sy", options(nomem, nostack));
                            write_volatile(
                                (rx_used_pa + 2) as *mut u16,
                                rx_q.last_avail_idx.wrapping_add(1),
                            );
                        }
                        dev.advance_avail(0);
                    }
                }
            }
        }
        let tx_used_slot = tx_used_pa + 4 + u64::from(tx_q.last_avail_idx % K53_VIRTQ_SIZE) * 8;
        // SAFETY: `tx_used_slot`, `tx_used_pa + 2`, and `GICH_LR0` are validated/mapped addresses.
        unsafe {
            write_volatile(tx_used_slot as *mut u32, u32::from(tx_head));
            write_volatile((tx_used_slot + 4) as *mut u32, 0);
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile(
                (tx_used_pa + 2) as *mut u16,
                tx_q.last_avail_idx.wrapping_add(1),
            );
            core::arch::asm!("dsb sy", options(nomem, nostack));
            write_volatile(
                (GICH_BASE + GICH_LR0) as *mut u32,
                gich_lr_pending(K53_VIRTIO_NET_IRQ_ID, 0x10),
            );
        }
        dev.advance_avail(1);
        dev.raise_irq();
    }

    fn run_k53_virtio_net_test() -> (u32, u32, u32, u32, u32) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, 0, 0, 0, 0);
        };
        let (Some(stack_pa), Some(dma_pa)) = (alloc.alloc_frame(), alloc.alloc_frame()) else {
            return (0, 0, 0, 0, 0);
        };
        zero_scrub_frame(stack_pa);
        zero_scrub_frame(dma_pa);

        let spec = K50Stage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            stack_pa: stack_pa as u64,
            dma_pa: dma_pa as u64,
        };
        // SAFETY: Single-core `EL2` exclusively owns `L1_STAGE2`, `L2_STAGE2_A`, and `L2_STAGE2_B`.
        let built = unsafe {
            build_stage2_k50_fs(
                spec,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            )
        };
        if !built {
            zero_scrub_frame(dma_pa);
            zero_scrub_frame(stack_pa);
            let _ = alloc.free_frame(dma_pa);
            let _ = alloc.free_frame(stack_pa);
            return (0, 0, 0, 0, 0);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Single-core `EL2` initializes `K53_NET` before enabling `K53_ACTIVE`.
        unsafe {
            *K53_NET.0.get() = K53VirtioNetDev::new(K50_DMA_IPA, PAGE_SIZE as u64);
        }
        K53_DMA_PA.store(dma_pa as u64, Ordering::Release);
        K53_GUEST_OK.store(false, Ordering::SeqCst);
        K53_DEV_ID_SEEN.store(0, Ordering::SeqCst);
        K53_ACTIVE.store(true, Ordering::SeqCst);

        let saved_hcr: u64;
        let saved_cpacr: u64;
        // SAFETY: Enable `GICH`, `CPACR_EL1.FPEN = 0b11` (Rust guest uses NEON/FP), clear
        // `CPTR_EL2`, activate `HCR_EL2_K7 | HCR_EL2_IMO`, run K53 guest, then restore.
        unsafe {
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, GICH_HCR_EN);
            core::arch::asm!(
                "mrs {old_h}, hcr_el2",
                "mrs {old_c}, cpacr_el1",
                old_h = out(reg) saved_hcr,
                old_c = out(reg) saved_cpacr,
                options(nomem, nostack),
            );
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7 | HCR_EL2_IMO;
            core::arch::asm!(
                "msr vbar_el1, {vbar}",
                "msr sctlr_el1, xzr",
                "msr cptr_el2, xzr",
                "msr cpacr_el1, {fpen}",
                "msr hcr_el2, {h}",
                "isb",
                vbar = in(reg) (&raw const __k14_guest_vectors) as u64,
                fpen = in(reg) CPACR_EL1_FPEN_FULL,
                h = in(reg) new_hcr,
                options(nomem, nostack),
            );
            let _ = k12_enter_el1(
                (&raw const __k53_net_guest_el1) as u64,
                K50_STACK_IPA + PAGE_SIZE as u64,
                K53_VIRTIO_NET_IPA,
                K50_DMA_IPA,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr cpacr_el1, {old_c}",
                "msr hcr_el2, {old_h}",
                "isb",
                old_c = in(reg) saved_cpacr,
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
            write_volatile((GICH_BASE + GICH_HCR) as *mut u32, 0);
            write_volatile((GICH_BASE + GICH_LR0) as *mut u32, 0);
        }

        K53_ACTIVE.store(false, Ordering::SeqCst);
        K53_DMA_PA.store(0, Ordering::Release);
        // SAFETY: Single-core `EL2` reads final `K53_NET` counters after guest exit.
        let (spoof_drop, vlan_drop, ssrf_drop, echo_bytes) = unsafe {
            let dev = &*K53_NET.0.get();
            (
                dev.spoof_drop_count(),
                dev.vlan_drop_count(),
                dev.ssrf_drop_count(),
                dev.echo_bytes(),
            )
        };
        zero_scrub_frame(dma_pa);
        zero_scrub_frame(stack_pa);
        let freed_ok = alloc.free_frame(dma_pa) && alloc.free_frame(stack_pa);

        let guest_ok = K53_GUEST_OK.load(Ordering::SeqCst) && freed_ok;
        if !guest_ok {
            return (0, 0, 0, 0, 0);
        }
        (
            K53_DEV_ID_SEEN.load(Ordering::SeqCst),
            spoof_drop,
            vlan_drop,
            ssrf_drop,
            echo_bytes,
        )
    }

    fn run_k54_demand_pager_test() -> (u32, u32, bool, bool) {
        let base = (&raw const __heap_frames_start) as usize;
        let end = (&raw const __heap_frames_end) as usize;
        let Some(mut alloc) = PhysFrameAllocator::new(base, end) else {
            return (0, 0, false, false);
        };
        let (Some(snap0_pa), Some(snap1_pa), Some(snap2_pa), Some(priv0_pa), Some(stack_pa)) = (
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
            alloc.alloc_frame(),
        ) else {
            return (0, 0, false, false);
        };
        let frames = [snap0_pa, snap1_pa, snap2_pa, priv0_pa, stack_pa];
        for pa in frames {
            zero_scrub_frame(pa);
        }

        // SAFETY: All three snapshot frames are exclusively owned `4 KiB` RAM pages.
        let expected_sha = unsafe {
            write_volatile(snap0_pa as *mut u64, K54_PAGE0_WORD0);
            write_volatile((snap0_pa + 8) as *mut u64, K54_PAGE0_WORD1);
            write_volatile((snap0_pa + PAGE_SIZE - 8) as *mut u64, K54_TAIL_CANARY);
            write_volatile(snap1_pa as *mut u64, K54_PAGE1_WORD0);
            write_volatile(snap2_pa as *mut u64, K54_PAGE2_WORD0);
            let h0 = k54_hash_page(&*(snap0_pa as *const [u8; PAGE_SIZE]));
            let h1 = k54_hash_page(&*(snap1_pa as *const [u8; PAGE_SIZE]));
            let h2 = k54_hash_page(&*(snap2_pa as *const [u8; PAGE_SIZE]));
            // Corrupt one bit in snapshot page 2 after sealing the expected digest.
            let b = read_volatile(snap2_pa as *const u8);
            write_volatile(snap2_pa as *mut u8, b ^ 0x80);
            [h0, h1, h2]
        };

        let spec = K54Stage2Spec {
            l2_pa: L2_STAGE2_A.0.get() as u64,
            l3_pa: L2_STAGE2_B.0.get() as u64,
            stack_pa: stack_pa as u64,
        };
        // SAFETY: Single-core `EL2` exclusively owns `L1_STAGE2`, `L2_STAGE2_A`, and `L2_STAGE2_B`.
        let built = unsafe {
            build_stage2_k54_pager(
                spec,
                &mut *L1_STAGE2.0.get(),
                &mut *L2_STAGE2_A.0.get(),
                &mut *L2_STAGE2_B.0.get(),
            )
        };
        if !built {
            for pa in frames {
                zero_scrub_frame(pa);
                let _ = alloc.free_frame(pa);
            }
            return (0, 0, false, false);
        }
        install_vttbr(vttbr_with_vmid(L1_STAGE2.0.get() as u64, K8_VMID_A));

        // SAFETY: Single-core `EL2` initializes `K54_PAGER` before setting `K54_ACTIVE`.
        unsafe {
            *K54_PAGER.0.get() = K54DemandPager::new(expected_sha);
        }
        K54_SNAP0_PA.store(snap0_pa as u64, Ordering::Release);
        K54_SNAP1_PA.store(snap1_pa as u64, Ordering::Release);
        K54_SNAP2_PA.store(snap2_pa as u64, Ordering::Release);
        K54_PRIV0_PA.store(priv0_pa as u64, Ordering::Release);
        K54_GUEST_PHASE12_OK.store(false, Ordering::SeqCst);
        K54_BYPASS_SEEN.store(false, Ordering::SeqCst);
        K54_ACTIVE.store(true, Ordering::SeqCst);

        let saved_hcr: u64;
        // SAFETY: Enter assembly K54 guest with `HCR_EL2_K7` Stage-2 enabled and restore `HCR_EL2`.
        let guest_ret = unsafe {
            core::arch::asm!("mrs {old_h}, hcr_el2", old_h = out(reg) saved_hcr, options(nomem, nostack));
            let new_hcr = (saved_hcr & !(HCR_EL2_VI | HCR_EL2_TWI)) | HCR_EL2_K7;
            core::arch::asm!(
                "msr sctlr_el1, xzr",
                "msr hcr_el2, {h}",
                "isb",
                h = in(reg) new_hcr,
                options(nomem, nostack),
            );
            let ret = k12_enter_el1(
                (&raw const __k54_pager_guest_el1) as u64,
                K54_STACK_IPA + PAGE_SIZE as u64,
                K54_PAGE0_IPA,
                K54_PAGE2_IPA,
                SPSR_EL2_EL1H_DAIF,
            );
            core::arch::asm!(
                "msr hcr_el2, {old_h}",
                "isb",
                old_h = in(reg) saved_hcr,
                options(nomem, nostack),
            );
            ret
        };

        K54_ACTIVE.store(false, Ordering::SeqCst);
        K54_SNAP0_PA.store(0, Ordering::Release);
        K54_SNAP1_PA.store(0, Ordering::Release);
        K54_SNAP2_PA.store(0, Ordering::Release);
        K54_PRIV0_PA.store(0, Ordering::Release);

        // SAFETY: Guest has exited; inspect `L3`, base snapshot hash, private copy, and pager state.
        let (l3_0, l3_1, l3_2, base0_ok, priv0_ok, read_f, cow_f, tamper_e, sealed) = unsafe {
            let l3 = &*L2_STAGE2_B.0.get();
            let h0_after = k54_hash_page(&*(snap0_pa as *const [u8; PAGE_SIZE]));
            let mut0 = read_volatile(priv0_pa as *const u64);
            let tail0 = read_volatile((priv0_pa + PAGE_SIZE - 8) as *const u64);
            let p = &*K54_PAGER.0.get();
            (
                l3.0[0],
                l3.0[1],
                l3.0[2],
                k33_ct_eq_32(&h0_after, &expected_sha[0]),
                mut0 == K54_PAGE0_MUT && tail0 == K54_TAIL_CANARY,
                p.read_faults(),
                p.cow_faults(),
                p.tamper_evicts(),
                p.is_sealed(),
            )
        };

        let mut freed_ok = true;
        for pa in frames {
            zero_scrub_frame(pa);
            freed_ok &= alloc.free_frame(pa);
        }

        let phase_ok = freed_ok
            && guest_ret == K54_EVICT_TOKEN
            && K54_GUEST_PHASE12_OK.load(Ordering::SeqCst)
            && !K54_BYPASS_SEEN.load(Ordering::SeqCst)
            && base0_ok
            && priv0_ok
            && l3_0 == s2_l3_page(priv0_pa as u64, true, false);
        let cold_unmap_ok = phase_ok && l3_1 == 0;
        let tamper_evict_ok = phase_ok && l3_2 == 0 && tamper_e == 1 && sealed;
        if !phase_ok {
            return (0, 0, false, false);
        }
        (read_f, cow_f, cold_unmap_ok, tamper_evict_ok)
    }

    /// Rust entry after the assembly stub initializes the stack and zeroes `.bss`.
    #[unsafe(no_mangle)]
    pub extern "C" fn kmain() -> ! {
        write_banner(K0_BANNER, pl011_tx_full, pl011_write);
        let el = read_current_el();
        if el == 2 {
            let (stage2_on, hvc_ok, s2_fault_ok) = run_k7_el2_stage2_test();
            let mut line = [0u8; 96];
            let len = format_k7_line(
                K7BootSummary {
                    el,
                    stage2_on,
                    hvc_ok,
                    s2_fault_ok,
                },
                &mut line,
            );
            write_banner(&line[..len], pl011_tx_full, pl011_write);
            let (iso_fault_ok, k8_hvc_ok) = if stage2_on && hvc_ok && s2_fault_ok {
                run_k8_vmid_isolation_test()
            } else {
                (false, false)
            };
            let k8_len = format_k8_line(
                K8BootSummary {
                    vmid_count: 2,
                    iso_fault_ok,
                    hvc_ok: k8_hvc_ok,
                },
                &mut line,
            );
            write_banner(&line[..k8_len], pl011_tx_full, pl011_write);
            let (vmmio_wr_ok, vmmio_rd_ok, virq_ok) = if stage2_on && hvc_ok && s2_fault_ok {
                run_k10_vmmio_virq_test()
            } else {
                (false, false, false)
            };
            let k10_len = format_k10_line(
                K10BootSummary {
                    vmmio_wr_ok,
                    vmmio_rd_ok,
                    virq_ok,
                },
                &mut line,
            );
            write_banner(&line[..k10_len], pl011_tx_full, pl011_write);
            let (s2_xn_ok, twi_ok, vcnt_ok, el2_cap_ok) = if stage2_on && hvc_ok && s2_fault_ok {
                run_k11_el2_virt_test()
            } else {
                (false, false, false, false)
            };
            let k11_len = format_k11_line(
                K11BootSummary {
                    s2_xn_ok,
                    twi_ok,
                    vcnt_ok,
                    el2_cap_ok,
                },
                &mut line,
            );
            write_banner(&line[..k11_len], pl011_tx_full, pl011_write);
            let (el2_mmu_on, preempt_irq, vm_ipc_ok, revoke_ok) =
                if stage2_on && hvc_ok && s2_fault_ok {
                    run_k12_el2_mmu_preempt_ipc_test()
                } else {
                    (false, 0, false, false)
                };
            let k12_len = format_k12_line(
                K12BootSummary {
                    el2_mmu_on,
                    preempt_irq,
                    vm_ipc_ok,
                    revoke_ok,
                },
                &mut line,
            );
            write_banner(&line[..k12_len], pl011_tx_full, pl011_write);
            let (smp_el2, vmid_par_ok, iso_par_ok, lock_el2_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k13_smp_el2_test()
                } else {
                    (1, false, false, false)
                };
            let k13_len = format_k13_line(
                K13BootSummary {
                    smp_el2,
                    vmid_par_ok,
                    iso_par_ok,
                    lock_el2_ok,
                },
                &mut line,
            );
            write_banner(&line[..k13_len], pl011_tx_full, pl011_write);
            let (s1_s2_on, hpfar_ok, vgic_irq, lr_eoi_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k14_nested_mmu_vgic_test()
                } else {
                    (false, false, 0, false)
                };
            let k14_len = format_k14_line(
                K14BootSummary {
                    s1_s2_on,
                    hpfar_ok,
                    vgic_irq,
                    lr_eoi_ok,
                },
                &mut line,
            );
            write_banner(&line[..k14_len], pl011_tx_full, pl011_write);
            let (el0_in_vm_ok, virtio_mmio_ok, virtio_irq) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k15_el0_in_vm_virtio_test()
                } else {
                    (false, false, 0)
                };
            let k15_len = format_k15_line(
                K15BootSummary {
                    el0_in_vm_ok,
                    virtio_mmio_ok,
                    virtio_irq,
                },
                &mut line,
            );
            write_banner(&line[..k15_len], pl011_tx_full, pl011_write);
            let (virtq_ok, dma_bytes, dma_guard_ok, rng_irq) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k16_virtq_dma_test()
                } else {
                    (false, 0, false, 0)
                };
            let k16_len = format_k16_line(
                K16BootSummary {
                    virtq_ok,
                    dma_bytes,
                    dma_guard_ok,
                    rng_irq,
                },
                &mut line,
            );
            write_banner(&line[..k16_len], pl011_tx_full, pl011_write);
            let (blk_wr_ok, blk_rd_ok, oob_err_ok, blk_irq) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k17_virtio_blk_test()
                } else {
                    (false, false, false, 0)
                };
            let k17_len = format_k17_line(
                K17BootSummary {
                    blk_wr_ok,
                    blk_rd_ok,
                    oob_err_ok,
                    blk_irq,
                },
                &mut line,
            );
            write_banner(&line[..k17_len], pl011_tx_full, pl011_write);
            let (fdt_ok, psci_ok, vuart_ok, ansi_drop) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k18_fdt_psci_vuart_test()
                } else {
                    (false, false, false, 0)
                };
            let k18_len = format_k18_line(
                K18BootSummary {
                    fdt_ok,
                    psci_ok,
                    vuart_ok,
                    ansi_drop,
                },
                &mut line,
            );
            write_banner(&line[..k18_len], pl011_tx_full, pl011_write);
            let (vpidr_ok, tid3_el2_zero, vgicd_ok, vsgi) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k19_vcpu_tid3_vgicd_test()
                } else {
                    (false, false, false, 0)
                };
            let k19_len = format_k19_line(
                K19BootSummary {
                    vpidr_ok,
                    tid3_el2_zero,
                    vgicd_ok,
                    vsgi,
                },
                &mut line,
            );
            write_banner(&line[..k19_len], pl011_tx_full, pl011_write);
            let (vtimer_irq, s2_ro_ok, psci_reset_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k20_vtimer_s2ro_reset_test()
                } else {
                    (0, false, false)
                };
            let k20_len = format_k20_line(
                K20BootSummary {
                    vtimer_irq,
                    s2_ro_ok,
                    psci_reset_ok,
                },
                &mut line,
            );
            write_banner(&line[..k20_len], pl011_tx_full, pl011_write);
            let (smmu_v3_ok, gbpa_abort_ok, ste_count, cmdq_cmds) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k21_smmuv3_iommu_test()
                } else {
                    (false, false, 0, 0)
                };
            let k21_len = format_k21_line(
                K21BootSummary {
                    smmu_v3_ok,
                    gbpa_abort_ok,
                    ste_count,
                    cmdq_cmds,
                },
                &mut line,
            );
            write_banner(&line[..k21_len], pl011_tx_full, pl011_write);
            let (pcie_devs, sid, bme_off, s2_ste_ok, k22_cmdq) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k22_pcie_smmu_s2_bind_test()
                } else {
                    (0, 0, false, false, 0)
                };
            let k22_len = format_k22_line(
                K22BootSummary {
                    pcie_devs,
                    sid,
                    bme_off,
                    s2_ste_ok,
                    cmdq_cmds: k22_cmdq,
                },
                &mut line,
            );
            write_banner(&line[..k22_len], pl011_tx_full, pl011_write);
            let (pci_dma, smmu_fault, smmu_sid, evq_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k23_pcie_smmu_dma_test()
                } else {
                    (0, 0, 0, false)
                };
            let k23_len = format_k23_line(
                K23BootSummary {
                    pci_dma,
                    smmu_fault,
                    smmu_sid,
                    evq_ok,
                },
                &mut line,
            );
            write_banner(&line[..k23_len], pl011_tx_full, pl011_write);
            let (drv_vm_ok, k24_dma, pci_irq, smmu_iso_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k24_driver_vm_vfio_test()
                } else {
                    (false, 0, 0, false)
                };
            let k24_len = format_k24_line(
                K24BootSummary {
                    drv_vm_ok,
                    pci_dma: k24_dma,
                    pci_irq,
                    smmu_iso_ok,
                },
                &mut line,
            );
            write_banner(&line[..k24_len], pl011_tx_full, pl011_write);
            let (drv_crash_ok, smmu_rebind, restart_dma, ipc_relay_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k25_driver_crash_recovery_test()
                } else {
                    (false, 0, 0, false)
                };
            let k25_len = format_k25_line(
                K25BootSummary {
                    drv_crash_ok,
                    smmu_rebind,
                    restart_dma,
                    ipc_relay_ok,
                },
                &mut line,
            );
            write_banner(&line[..k25_len], pl011_tx_full, pl011_write);
            let (dma_l3, f_perm, f_kern, evq_drain_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k26_smmu_l3_strict_test()
                } else {
                    (0, 0, 0, false)
                };
            let k26_len = format_k26_line(
                K26BootSummary {
                    dma_l3,
                    f_perm,
                    f_kern,
                    evq_drain_ok,
                },
                &mut line,
            );
            write_banner(&line[..k26_len], pl011_tx_full, pl011_write);
            let (smmu_irq, preempt_ok, fault_code, quarantine_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k27_smmu_irq_preempt_test()
                } else {
                    (0, false, 0, false)
                };
            let k27_len = format_k27_line(
                K27BootSummary {
                    smmu_irq,
                    preempt_ok,
                    fault_code,
                    quarantine_ok,
                },
                &mut line,
            );
            write_banner(&line[..k27_len], pl011_tx_full, pl011_write);
            let (msix_spi, msi_remap_ok, k28_dma, sync_irq) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k28_msix_gicv2m_smmu_sync_test()
                } else {
                    (0, false, 0, 0)
                };
            let k28_len = format_k28_line(
                K28BootSummary {
                    msix_spi,
                    msi_remap_ok,
                    pci_dma: k28_dma,
                    sync_irq,
                },
                &mut line,
            );
            write_banner(&line[..k28_len], pl011_tx_full, pl011_write);
            let (drv_app_smp, ipi_wake, xvm_dma, bar_iso_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k29_smp_driver_app_test()
                } else {
                    (1, 0, 0, false)
                };
            let k29_len = format_k29_line(
                K29BootSummary {
                    drv_app_smp,
                    ipi_wake,
                    xvm_dma,
                    bar_iso_ok,
                },
                &mut line,
            );
            write_banner(&line[..k29_len], pl011_tx_full, pl011_write);
            let (s1_dma, s1_fault, gerr_irq, cmdq_rec_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k30_smmu_s1_and_gerror_test()
                } else {
                    (0, 0, 0, false)
                };
            let k30_len = format_k30_line(
                K30BootSummary {
                    s1_dma,
                    s1_fault,
                    gerr_irq,
                    cmdq_rec_ok,
                },
                &mut line,
            );
            write_banner(&line[..k30_len], pl011_tx_full, pl011_write);
            let (strtab_2lvl_ok, tlbi_va_fault, asid_sw, s1_dma2) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k31_smmu_2lvl_tlbi_va_asid_switch_test()
                } else {
                    (false, 0, 0, 0)
                };
            let k31_len = format_k31_line(
                K31BootSummary {
                    strtab_2lvl_ok,
                    tlbi_va_fault,
                    asid_sw,
                    s1_dma2,
                },
                &mut line,
            );
            write_banner(&line[..k31_len], pl011_tx_full, pl011_write);
            let (sched_vms, preempt_ok, ctx_iso_ok, vmid_iso_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k32_preempt_sched_test()
                } else {
                    (0, false, false, false)
                };
            let k32_len = format_k32_line(
                K32BootSummary {
                    sched_vms,
                    preempt_ok,
                    ctx_iso_ok,
                    vmid_iso_ok,
                },
                &mut line,
            );
            write_banner(&line[..k32_len], pl011_tx_full, pl011_write);
            let (meas_sha_ok, tamper_rej_ok, code_ro_ok, rtc_irq) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k33_measured_boot_rtc_test()
                } else {
                    (false, false, false, 0)
                };
            let k33_len = format_k33_line(
                K33BootSummary {
                    meas_sha_ok,
                    tamper_rej_ok,
                    code_ro_ok,
                    rtc_irq,
                },
                &mut line,
            );
            write_banner(&line[..k33_len], pl011_tx_full, pl011_write);
            let (src_cpu, dst_cpu, ipi_sgi, ctx_ok, vmpidr_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k34_smp_vcpu_migration_test()
                } else {
                    (0, 0, 0, false, false)
                };
            let k34_len = format_k34_line(
                K34BootSummary {
                    src_cpu,
                    dst_cpu,
                    ipi_sgi,
                    ctx_ok,
                    vmpidr_ok,
                },
                &mut line,
            );
            write_banner(&line[..k34_len], pl011_tx_full, pl011_write);
            let (cow_faults, cow_rw_ok, parent_sha_ok, budget_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k35_stage2_cow_fork_test()
                } else {
                    (0, false, false, false)
                };
            let k35_len = format_k35_line(
                K35BootSummary {
                    cow_faults,
                    cow_rw_ok,
                    parent_sha_ok,
                    budget_ok,
                },
                &mut line,
            );
            write_banner(&line[..k35_len], pl011_tx_full, pl011_write);
            let (tfp_traps, fp_iso_ok, zero_leak_ok, lazy_skip_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k36_lazy_fp_simd_test()
                } else {
                    (0, false, false, false)
                };
            let k36_len = format_k36_line(
                K36BootSummary {
                    tfp_traps,
                    fp_iso_ok,
                    zero_leak_ok,
                    lazy_skip_ok,
                },
                &mut line,
            );
            write_banner(&line[..k36_len], pl011_tx_full, pl011_write);
            let (smc_trap_ok, pmu_trap_ok, dbg_trap_ok, tvm_wxn_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k37_trap_enforce_test()
                } else {
                    (false, false, false, false)
                };
            let k37_len = format_k37_line(
                K37BootSummary {
                    smc_trap_ok,
                    pmu_trap_ok,
                    dbg_trap_ok,
                    tvm_wxn_ok,
                },
                &mut line,
            );
            write_banner(&line[..k37_len], pl011_tx_full, pl011_write);
            let (maint_irq, prio_ord_ok, eoi_refill_ok, lr_drain_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k38_gich_maint_priority_test()
                } else {
                    (0, false, false, false)
                };
            let k38_len = format_k38_line(
                K38BootSummary {
                    maint_irq,
                    prio_ord_ok,
                    eoi_refill_ok,
                    lr_drain_ok,
                },
                &mut line,
            );
            write_banner(&line[..k38_len], pl011_tx_full, pl011_write);
            let (smp_shoot, ro_is_ok, ipa_is_ok, no_leak_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k39_smp_tlb_shootdown_test()
                } else {
                    (1, false, false, false)
                };
            let k39_len = format_k39_line(
                K39BootSummary {
                    smp_shoot,
                    ro_is_ok,
                    ipa_is_ok,
                    no_leak_ok,
                },
                &mut line,
            );
            write_banner(&line[..k39_len], pl011_tx_full, pl011_write);
            let (vserr_ec, vfiq_ok, wdog_irq, vmgen_irq) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k40_vserr_vfiq_watchdog_vmgen_test()
                } else {
                    (0, false, 0, 0)
                };
            let k40_len = format_k40_line(
                K40BootSummary {
                    vserr_ec,
                    vfiq_ok,
                    wdog_irq,
                    vmgen_irq,
                },
                &mut line,
            );
            write_banner(&line[..k40_len], pl011_tx_full, pl011_write);
            let (bpt_ok, wpt_ok, sstep_ok, brk_imm) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k41_el2_debug_introspection_test()
                } else {
                    (false, false, false, 0)
                };
            let k41_len = format_k41_line(
                K41BootSummary {
                    bpt_ok,
                    wpt_ok,
                    sstep_ok,
                    brk_imm,
                },
                &mut line,
            );
            write_banner(&line[..k41_len], pl011_tx_full, pl011_write);
            let (trvm_ok, tdz_bytes, tpc_ok, tpu_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k42_cache_mem_traps_test()
                } else {
                    (false, 0, false, false)
                };
            let k42_len = format_k42_line(
                K42BootSummary {
                    trvm_ok,
                    tdz_bytes,
                    tpc_ok,
                    tpu_ok,
                },
                &mut line,
            );
            write_banner(&line[..k42_len], pl011_tx_full, pl011_write);
            let (twe_ok, ttlb_ok, tsw_ok, tacr_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k43_hcr_trap_matrix_test()
                } else {
                    (false, false, false, false)
                };
            let k43_len = format_k43_line(
                K43BootSummary {
                    twe_ok,
                    ttlb_ok,
                    tsw_ok,
                    tacr_ok,
                },
                &mut line,
            );
            write_banner(&line[..k43_len], pl011_tx_full, pl011_write);
            let (widths, sext_ok, xzr_ok, isv0_rej_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k44_vmmio_widths_sext_test()
                } else {
                    (0, false, false, false)
                };
            let k44_len = format_k44_line(
                K44BootSummary {
                    widths,
                    sext_ok,
                    xzr_ok,
                    isv0_rej_ok,
                },
                &mut line,
            );
            write_banner(&line[..k44_len], pl011_tx_full, pl011_write);
            let (psci_v1_ok, standby_irq, pwrdn_ok, bad_ep_rej) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k45_psci_suspend_wakeup_test()
                } else {
                    (false, 0, false, false)
                };
            let k45_len = format_k45_line(
                K45BootSummary {
                    psci_v1_ok,
                    standby_irq,
                    pwrdn_ok,
                    bad_ep_rej,
                },
                &mut line,
            );
            write_banner(&line[..k45_len], pl011_tx_full, pl011_write);
            let k46 = if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                run_k46_smp_vgicd_sgi_test()
            } else {
                K46BootSummary::from_relay(false, 0, 0, false)
            };
            let k46_len = format_k46_line(k46, &mut line);
            write_banner(&line[..k46_len], pl011_tx_full, pl011_write);
            let (act_save, vm2_iso, apr_mask, vmcr_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k47_vgic_ctx_switch_test()
                } else {
                    (0, 0, 0, false)
                };
            let k47_len = format_k47_line(
                K47BootSummary {
                    act_save,
                    vm2_iso,
                    apr_mask,
                    vmcr_ok,
                },
                &mut line,
            );
            write_banner(&line[..k47_len], pl011_tx_full, pl011_write);
            let (dev_id, cid_spoof_rst, stream_bytes, credit_rej_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k48_virtio_vsock_test()
                } else {
                    (0, false, 0, false)
                };
            let k48_len = format_k48_line(
                K48BootSummary {
                    dev_id,
                    cid_spoof_rst,
                    stream_bytes,
                    credit_rej_ok,
                },
                &mut line,
            );
            write_banner(&line[..k48_len], pl011_tx_full, pl011_write);
            let (dev_id, inflate_flt_ok, rogue_pfn_rej, deflate_zero_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k49_virtio_balloon_test()
                } else {
                    (0, false, false, false)
                };
            let k49_len = format_k49_line(
                K49BootSummary {
                    dev_id,
                    inflate_flt_ok,
                    rogue_pfn_rej,
                    deflate_zero_ok,
                },
                &mut line,
            );
            write_banner(&line[..k49_len], pl011_tx_full, pl011_write);
            let (dev_id, trav_rej_ok, read_bytes, ro_deny_ok, replay_rej_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k50_virtio_fs_test()
                } else {
                    (0, false, 0, false, false)
                };
            let k50_len = format_k50_line(
                K50BootSummary {
                    dev_id,
                    trav_rej_ok,
                    read_bytes,
                    ro_deny_ok,
                    replay_rej_ok,
                },
                &mut line,
            );
            write_banner(&line[..k50_len], pl011_tx_full, pl011_write);
            let (dev_id, ctrl_ok, san_drop, port_rej_ok, flood_cap_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k51_virtio_console_test()
                } else {
                    (0, false, 0, false, false)
                };
            let k51_len = format_k51_line(
                K51BootSummary {
                    dev_id,
                    ctrl_ok,
                    san_drop,
                    port_rej_ok,
                    flood_cap_ok,
                },
                &mut line,
            );
            write_banner(&line[..k51_len], pl011_tx_full, pl011_write);
            let (snap_sha_ok, tamper_rej_ok, restore_vmid, vmgen_irq) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k52_snapshot_restore_test()
                } else {
                    (false, false, 0, 0)
                };
            let k52_len = format_k52_line(
                K52BootSummary {
                    snap_sha_ok,
                    tamper_rej_ok,
                    restore_vmid,
                    vmgen_irq,
                },
                &mut line,
            );
            write_banner(&line[..k52_len], pl011_tx_full, pl011_write);
            let (dev_id, spoof_drop, vlan_drop, ssrf_drop, echo_bytes) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k53_virtio_net_test()
                } else {
                    (0, 0, 0, 0, 0)
                };
            let k53_len = format_k53_line(
                K53BootSummary {
                    dev_id,
                    spoof_drop,
                    vlan_drop,
                    ssrf_drop,
                    echo_bytes,
                },
                &mut line,
            );
            write_banner(&line[..k53_len], pl011_tx_full, pl011_write);
            let (page_in, cow, cold_unmap_ok, tamper_evict_ok) =
                if el2_mmu_on && stage2_on && hvc_ok && s2_fault_ok {
                    run_k54_demand_pager_test()
                } else {
                    (0, 0, false, false)
                };
            let k54_len = format_k54_line(
                K54BootSummary {
                    page_in,
                    cow,
                    cold_unmap_ok,
                    tamper_evict_ok,
                },
                &mut line,
            );
            write_banner(&line[..k54_len], pl011_tx_full, pl011_write);
            psci_el2_system_off();
        }
        let (vbar_ok, svc_ok) = if el == 1 {
            let vbar = install_vectors_and_verify();
            let svc = if vbar { trigger_k1_svc() } else { false };
            (vbar, svc)
        } else {
            (false, false)
        };
        let abi = run_k1_abi_selftest();
        let mut line = [0u8; 96];
        let len = format_k1_line(
            K1BootSummary {
                el,
                vbar_ok,
                svc_ok,
                abi_ops: abi.abi_ops,
                tlv_ok: abi.all_passed,
            },
            &mut line,
        );
        write_banner(&line[..len], pl011_tx_full, pl011_write);

        let (mmu_on, wxn_on) = if el == 1 && vbar_ok {
            enable_stage1_mmu()
        } else {
            (false, false)
        };
        let (gic_v2, timer_irq) = if mmu_on {
            run_gicv2_timer_irq_test()
        } else {
            (false, 0)
        };
        let k2_len = format_k2_line(
            K2BootSummary {
                mmu_on,
                wxn_on,
                gic_v2,
                timer_irq,
            },
            &mut line,
        );
        write_banner(&line[..k2_len], pl011_tx_full, pl011_write);

        let (frames, wx_fault_ok, ring0_cap_ok, ring0_quota_ok) = if mmu_on && wxn_on {
            let frames = run_k3_frame_pool_test();
            let wx_fault_ok = probe_wx_ro_fault();
            let ring0 = run_k3_ring0_selftest();
            (frames, wx_fault_ok, ring0.cap_table_ok, ring0.quota_ok)
        } else {
            (0, false, false, false)
        };
        let k3_len = format_k3_line(
            K3BootSummary {
                frames,
                wx_fault_ok,
                cap_table_ok: ring0_cap_ok,
                quota_ok: ring0_quota_ok,
            },
            &mut line,
        );
        write_banner(&line[..k3_len], pl011_tx_full, pl011_write);

        let (el0_ok, svc_el0_ok, el0_iso_fault_ok, cap_ring_ok, cap_audit_ok) = if mmu_on && wxn_on
        {
            let (el0_ok, svc_el0_ok, el0_iso_fault_ok) = run_k4_el0_sandbox_test();
            let k4_ring0 = run_k4_ring0_selftest();
            (
                el0_ok,
                svc_el0_ok,
                el0_iso_fault_ok,
                k4_ring0.cap_ring_ok,
                k4_ring0.cap_audit_ok,
            )
        } else {
            (false, false, false, false, false)
        };
        let k4_len = format_k4_line(
            K4BootSummary {
                el0_ok,
                svc_el0_ok,
                el0_iso_fault_ok,
                cap_ring_ok,
                cap_audit_ok,
            },
            &mut line,
        );
        write_banner(&line[..k4_len], pl011_tx_full, pl011_write);

        let (asid_count, preempt_irq, xdom_iso_ok, svc_audit_ok) = if mmu_on && wxn_on {
            run_k5_multidomain_test()
        } else {
            (0, 0, false, false)
        };
        let k5_len = format_k5_line(
            K5BootSummary {
                asid_count,
                preempt_irq,
                xdom_iso_ok,
                svc_audit_ok,
            },
            &mut line,
        );
        write_banner(&line[..k5_len], pl011_tx_full, pl011_write);

        let (ipc_xdom_ok, cap_deny_ok, uxn_fault_ok, revoke_ok) = if mmu_on && wxn_on {
            run_k6_ipc_and_uxn_test()
        } else {
            (false, false, false, false)
        };
        let k6_len = format_k6_line(
            K6BootSummary {
                ipc_xdom_ok,
                cap_deny_ok,
                uxn_fault_ok,
                revoke_ok,
            },
            &mut line,
        );
        write_banner(&line[..k6_len], pl011_tx_full, pl011_write);

        let (smp_cpus, psci_cpu1_ok, sgi_ipi, lock_ok) = if mmu_on && wxn_on {
            run_k9_smp_ipi_test()
        } else {
            (1, false, 0, false)
        };
        let k9_len = format_k9_line(
            K9BootSummary {
                smp_cpus,
                psci_cpu1_ok,
                sgi_ipi,
                lock_ok,
            },
            &mut line,
        );
        write_banner(&line[..k9_len], pl011_tx_full, pl011_write);

        psci_system_off();
        loop {
            // SAFETY: `wfe` is a wait-for-event hint with no memory operands.
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo<'_>) -> ! {
        loop {
            // SAFETY: `wfe` is a wait-for-event hint with no memory operands.
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }
}

#[cfg(not(target_os = "none"))]
fn main() {}
