# Mandrh Gate MN-3 Sub-Gate Verification Receipt

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Measured (Sub-Gate `MN-3.1`)
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-27`

This receipt records the measured verification results for Mandrh sub-gate `MN-3.1` with zero external runtime dependencies.

## Gate Results

| Gate | Scope | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `MN-3` | Bare-metal `#![no_std]` stable-Rust Type-1 hypervisor (`Substrate-K`) | **Planned** | Pending bare-metal boot with hardware `VT-d`, `AMD-Vi`, or `SMMU` `IOMMU` tables |
| `MN-3.1` | Zero Track A dependency and `#![no_std]` stable-Rust Ring-0 boundary | **Measured** | `crates/mn-sim/src/ring0.rs` and `crates/mn-xtask/src/ring0.rs` |

## Measured Checks

* `crates/mn-abi` and `crates/mn-sim` compile strictly under `#![no_std]` with zero `std` imports outside tests and zero `unsafe` code.
* `SubstrateKModel` reuses the exact `12`-op `mn-abi-v1` micro-core and isolates Linux and FreeBSD driver VMs behind exclusive `PCI` `BDF`, `IOMMU` domain, and non-overlapping `DMA` windows.
* Fault injection revokes a crashed driver VM capability handle, restarts up to `3` times with higher-generation handles, preserves sibling driver VMs, and quarantines repeated failures.
* `crates/mn-xtask/src/ring0.rs` confirms stable Rust (zero nightly attributes), zero `.sn` Shulni sources under `crates/`, `Apache-2.0` licensing, `unsafe_code = "forbid"`, and zero Track A dependency edges.
* `mn ring0-sim --json` and `mn doctor --json` both report `all_passed=true` and `ring0_sim_ok=true`.
* `mn sched-check --json` verifies `#![no_std]` zero-alloc IRQ domain exclusivity, bounded-quantum fairness, and fault quarantine descheduling.
* `mn mmio-check --json` verifies `#![no_std]` zero-alloc Stage-2 `W^X` page tables, disjoint HPA ownership, and `virtio-mmio` aperture isolation.
* `mn vcpu-check --json` verifies `#![no_std]` zero-alloc VM-exit dispatch, `12`-op hypercall checks, domain isolation, and privileged-trap quarantine.
* `mn iommu-check --json`: `page_and_span_translation_ok=true`, `pasid_and_domain_isolation_enforced=true`, `hpa_cross_domain_aliasing_blocked=true`, `dma_after_free_blocked_until_iotlb_flush=true`, `write_to_ro_and_bad_perms_rejected=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn timer-check --json`: `virtual_offset_and_coarsening_enforced=true`, `clock_rollback_rejected=true`, `deterministic_deadline_ordering_ok=true`, `cross_compartment_cancel_blocked=true`, `quarantine_purges_armed_timers_ok=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn irq-check --json`: `msi_remap_and_priority_eoi_ok=true`, `cross_domain_msi_spoof_blocked=true`, `reserved_vector_and_duplicate_remap_rejected=true`, `irq_storm_throttled_without_sibling_impact=true`, `quarantine_masks_irt_and_purges_pending_irqs=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn arena-check --json`: `alloc_free_and_disjoint_ownership_ok=true`, `per_domain_quota_enforced=true`, `scrub_on_free_prevents_cross_domain_leak=true`, `wrong_domain_free_and_double_free_rejected=true`, `reclaim_domain_scrubs_and_recovers_all_frames=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn uart-check --json`: `thr_line_framing_and_lsr_ready_ok=true`, `ansi_escape_and_ctrl_injection_sanitized=true`, `dlab_register_tamper_blocked=true`, `domain_flood_throttled_without_sibling_loss=true`, `quarantine_seals_tx_and_preserves_audit_lines=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn dmar-check --json`: `encode_parse_and_checksum_ok=true`, `checksum_and_reserved_tamper_rejected=true`, `missing_intr_remap_and_x2apic_opt_out_rejected=true`, `unaligned_drhd_and_missing_include_all_rejected=true`, `rmrr_overlap_with_drhd_mmio_rejected=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn pci-check --json`: `owner_read_and_cap_walk_ok=true`, `cross_domain_bdf_access_blocked=true`, `bus_master_blocked_until_iommu_armed=true`, `ro_register_and_bad_bar_write_rejected=true`, `repeated_violations_quarantine_domain_and_clear_bme=true`, `header_codec_and_flr_reset_ok=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn msr-check --json`: `allowed_rw_and_domain_isolation_ok=true`, `vmx_debug_and_unlisted_msrs_denied=true`, `spec_ctrl_and_efer_downgrade_blocked=true`, `non_canonical_and_bad_pat_rejected=true`, `repeated_violations_quarantine_domain_without_sibling_impact=true`, `header_codec_verified_ok=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn apic-check --json`: `tsc_deadline_fire_and_eoi_ok=true`, `mode_switch_disarms_and_irq_coalescing_ok=true`, `reserved_vector_mode_and_ro_wo_rejected=true`, `nonzero_spurious_eoi_and_tsc_rollback_rejected=true`, `repeated_faults_quarantine_without_sibling_impact=true`, `header_codec_verified_ok=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn cpuid-check --json`: `nested_virt_tsx_sgx_stripped_ok=true`, `hv_signature_and_virtual_apic_id_isolated_ok=true`, `missing_host_mitigation_fails_closed_ok=true`, `forbidden_leaf_probes_quarantine_without_sibling_impact=true`, `header_codec_verified_ok=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `cargo xtask k0` boots `K0`–`K30` on QEMU. The path covers `EL2` Stage-2, driver VMs, and `SMMUv3` Stage-1 `CD` plus `GERROR` `SPI 109` recovery. `MN-3` stays `planned`.

## Primary Gate Status

Primary gate `MN-3` stays `planned`. It advances only when bare-metal `Substrate-K` boots real Linux or FreeBSD driver VMs behind hardware `IOMMU` tables.

## Reproduce Locally

```sh
cargo xtask mn3
cargo xtask docs check
cargo xtask gates check
```
