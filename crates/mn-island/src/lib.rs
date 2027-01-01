#![forbid(unsafe_code)]
//! Pure-Rust event-driven WASM Mandrh OS Compartment Studio.
//!
//! Runs real `#![no_std]` `mn-abi`, `mn-sim`, `mn-vmm`, `mn-attest`, and `mn-init`
//! invariants inside `wasm32-unknown-unknown` with zero external dependencies.

pub mod boot;

use mn_abi::{
    AbiOp, AttestTier, BranchBudget, HardwareTrustAttrs, MemSafety,
    cap_ring::run_cap_ring_conformance, cap_table::run_cap_table_conformance,
    codec::run_abi_codec_conformance,
};
use mn_attest::{
    AttestError, QuoteBinding, audit_chain::run_audit_chain_conformance,
    cert_chain_model::run_cert_chain_conformance, compute_binding_digest,
    keywrap::run_keywrap_conformance, kv_pool::run_kv_pool_conformance, mesh::run_mesh_conformance,
    migration::run_migration_conformance, pairing_transcript::run_pairing_transcript_conformance,
    policy::run_policy_conformance, quote_format::run_quote_format_conformance,
    ratchet_session::run_ratchet_session_conformance, revocation::run_crl_conformance,
    run_mn2_attest_conformance, tcb_policy::run_tcb_policy_conformance, verify_quote,
};
use mn_init::{
    BootPhase, Pcr11Ratchet, SoftwareTpmPcr11, boot_entries::run_boot_entries_conformance,
    breakglass::run_breakglass_conformance, erofs::run_erofs_conformance,
    gpt_layout::run_gpt_layout_conformance, initrd_cpio::run_initrd_cpio_conformance,
    nv_counter::run_nv_counter_conformance, pairing::run_pairing_conformance,
    pe_uki::run_pe_uki_conformance, run_mn1_init_conformance, sshsig::run_sshsig_codec_conformance,
    state_aead::run_state_aead_codec_conformance, tpm_eventlog::run_tpm_log_conformance,
    verity::run_verity_conformance,
};
use mn_sim::{
    acpi_dmar::run_mn3_acpi_dmar_conformance, iommu_pt::run_mn3_iommu_pt_conformance,
    ipc::run_mn0_ipc_conformance, irq_router::run_mn3_irq_router_conformance,
    mem_arena::run_mn3_mem_arena_conformance, mmio::run_mn3_mmio_conformance,
    ring0::run_mn3_ring0_conformance, run_mn0_conformance, sched::run_mn3_sched_conformance,
    timer::run_mn3_timer_conformance, uart_console::run_mn3_uart_console_conformance,
    vcpu::run_mn3_vcpu_conformance,
};
use mn_vmm::{
    PixmanWaylandCaps, cgroup_limits::run_cgroup_conformance, gui_vfio::run_gui_vfio_conformance,
    membrane::run_membrane_conformance, net_tap::run_net_tap_conformance,
    proxy_airlock::run_proxy_airlock_conformance, run_vmm_launch_conformance,
    scene::run_scene_conformance, seccomp::run_seccomp_conformance,
    snapshot::run_snapshot_conformance, tiles::run_tile_conformance,
    uffd_pager::run_uffd_pager_conformance, virtio_blk::run_virtio_blk_conformance,
    virtio_ring::run_virtio_ring_conformance, vsock::run_vsock_conformance,
    watchdog::run_watchdog_conformance,
};
use std::collections::BTreeMap;

/// Maximum UTF-8 parameter input buffer size accepted by the studio.
pub const MAX_INPUT_BYTES: usize = 8_192;

fn has_disallowed_source_char(src: &str) -> bool {
    src.chars().any(|c| {
        c == '\0'
            || matches!(
                c,
                '\u{061C}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
            )
    })
}

fn parse_kv(src: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in src.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            if !key.is_empty() {
                map.insert(key, val);
            }
        }
    }
    map
}

fn get_bool(map: &BTreeMap<String, String>, key: &str, default: bool) -> bool {
    match map.get(key).map(String::as_str) {
        Some("true" | "1" | "yes") => true,
        Some("false" | "0" | "no") => false,
        _ => default,
    }
}

fn parse_tier(val: Option<&str>, default: AttestTier) -> AttestTier {
    match val {
        Some("none" | "0") => AttestTier::None,
        Some("measured" | "measured_boot" | "1") => AttestTier::MeasuredBoot,
        Some("tee" | "confidential" | "confidential_ram" | "2") => AttestTier::ConfidentialRam,
        _ => default,
    }
}

fn tier_name(tier: AttestTier) -> &'static str {
    match tier {
        AttestTier::None => "None",
        AttestTier::MeasuredBoot => "MeasuredBoot",
        AttestTier::ConfidentialRam => "ConfidentialRam",
    }
}

fn phase_name(phase: BootPhase) -> &'static str {
    match phase {
        BootPhase::Initramfs => "Initramfs",
        BootPhase::Pcr11Locked => "Pcr11Locked",
        BootPhase::StateMounted => "StateMounted",
        BootPhase::RecoveryLocked => "RecoveryLocked",
        BootPhase::DaemonRunning => "DaemonRunning",
    }
}

fn attest_err_name(err: AttestError) -> &'static str {
    match err {
        AttestError::BindingMismatch => "BindingMismatch",
        AttestError::TierDowngradeRejected => "TierDowngradeRejected",
        AttestError::MissingHwCapability => "MissingHwCapability",
        AttestError::UnknownPeer => "UnknownPeer",
        AttestError::InvalidTlvFrame => "InvalidTlvFrame",
        AttestError::SemanticFrontierTooLarge { .. } => "SemanticFrontierTooLarge",
        AttestError::CollateralExpired { .. } => "CollateralExpired",
        AttestError::InvalidDepotManifest => "InvalidDepotManifest",
        AttestError::CollateralDigestMismatch => "CollateralDigestMismatch",
        AttestError::CrlEpochRollback { .. } => "CrlEpochRollback",
    }
}

/// Event-driven Mandrh OS Compartment Studio engine with a fixed input buffer.
#[derive(Debug, Clone)]
pub struct CompartmentStudio {
    input: Vec<u8>,
    output: Vec<u8>,
    status: Vec<u8>,
}

impl Default for CompartmentStudio {
    fn default() -> Self {
        Self::new()
    }
}

impl CompartmentStudio {
    #[must_use]
    pub fn new() -> Self {
        Self {
            input: vec![0u8; MAX_INPUT_BYTES],
            output: Vec::new(),
            status: Vec::new(),
        }
    }

    pub fn input_mut_ptr(&mut self) -> *mut u8 {
        self.input.as_mut_ptr()
    }

    #[must_use]
    pub fn input_cap(&self) -> usize {
        self.input.len()
    }

    #[must_use]
    pub fn output_ptr(&self) -> *const u8 {
        self.output.as_ptr()
    }

    #[must_use]
    pub fn output_len(&self) -> usize {
        self.output.len()
    }

    #[must_use]
    pub fn status_ptr(&self) -> *const u8 {
        self.status.as_ptr()
    }

    #[must_use]
    pub fn status_len(&self) -> usize {
        self.status.len()
    }

    /// Evaluates a Mandrh OS invariant probe using `in_len` UTF-8 bytes from `input`.
    ///
    /// Modes:
    /// - `0`: `MN-0` capability micro-core (`mn-abi-v1` + `mn-sim`)
    /// - `1`: `MN-1` unconditional `PCR 11` boot ratchet (`mn-init`)
    /// - `2`: `MN-2` channel-bound `MN-ATTEST-V1` quote verifier (`mn-attest`)
    /// - `3`: `MN-3` `#![no_std]` Ring-0 IOMMU isolation (`mn-sim::ring0`)
    /// - `4`: `BranchBudget` + `PixmanWaylandCaps` policy check (`mn-abi` + `mn-vmm`)
    /// - `5`: Full `MN-0..MN-3` doctor report
    ///
    /// Returns `1` on pass, `2` on expected security/policy rejection, `0` on bad input.
    pub fn compile(&mut self, in_len: usize, out_mode: u32) -> u32 {
        if out_mode > 5 {
            self.set_result(
                "Unsupported studio mode (expected 0..=5).".to_owned(),
                "ERROR (unsupported mode) · 0 Hz idle".to_owned(),
            );
            return 0;
        }
        if in_len > self.input.len() {
            self.set_result(
                format!("Input exceeds {MAX_INPUT_BYTES} B cap."),
                "ERROR (input too large) · 0 Hz idle".to_owned(),
            );
            return 0;
        }
        let Ok(src) = std::str::from_utf8(&self.input[..in_len]) else {
            self.set_result(
                "Input is not valid UTF-8.".to_owned(),
                "ERROR (invalid UTF-8) · 0 Hz idle".to_owned(),
            );
            return 0;
        };
        if has_disallowed_source_char(src) {
            self.set_result(
                "Input contains disallowed NUL or BiDi control characters.".to_owned(),
                "ERROR (disallowed control character) · 0 Hz idle".to_owned(),
            );
            return 0;
        }
        let kv = parse_kv(src);
        match out_mode {
            0 => self.run_mn0(),
            1 => self.run_mn1(&kv),
            2 => self.run_mn2(&kv),
            3 => self.run_mn3(),
            4 => self.run_budget(&kv),
            _ => self.run_doctor(),
        }
    }

    /// Convenience helper for host builds and static fallback rendering.
    pub fn eval_str(&mut self, cfg: &str, out_mode: u32) -> (u32, String, String) {
        let bytes = cfg.as_bytes();
        let copy_len = bytes.len().min(self.input.len());
        self.input[..copy_len].copy_from_slice(&bytes[..copy_len]);
        let code = self.compile(copy_len, out_mode);
        let out = String::from_utf8_lossy(&self.output).into_owned();
        let status = String::from_utf8_lossy(&self.status).into_owned();
        (code, out, status)
    }

    fn set_result(&mut self, out: String, status: String) {
        self.output = out.into_bytes();
        self.status = status.into_bytes();
    }

    fn run_mn0(&mut self) -> u32 {
        match run_mn0_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 1 } else { 2 };
                let out = format!(
                    "{{\n  \"gate\": \"MN-0\",\n  \"abi\": \"mn-abi-v1\",\n  \"abi_ops\": {},\n  \"ops_verified\": {},\n  \"slots_tested\": {},\n  \"generation_reuse_ok\": {},\n  \"cascade_revocations\": {},\n  \"reseed_barrier_enforced\": {},\n  \"tlv_entries_walked\": {},\n  \"all_passed\": {}\n}}",
                    AbiOp::ALL.len(),
                    report.ops_verified,
                    report.slots_tested,
                    report.generation_reuse_ok,
                    report.cascade_revocations,
                    report.reseed_barrier_enforced,
                    report.tlv_entries_walked,
                    report.all_passed
                );
                let status = if report.all_passed {
                    format!(
                        "OK: MN-0 passed ({}/12 ops, cascade={}) · 0 Hz idle",
                        report.ops_verified, report.cascade_revocations
                    )
                } else {
                    "REJECT: MN-0 conformance failed · 0 Hz idle".to_owned()
                };
                self.set_result(out, status);
                code
            }
            Err(err) => {
                self.set_result(
                    format!("{{\n  \"gate\": \"MN-0\",\n  \"error\": \"{err:?}\"\n}}"),
                    "ERROR: MN-0 simulator failed · 0 Hz idle".to_owned(),
                );
                2
            }
        }
    }

    fn run_mn1(&mut self, kv: &BTreeMap<String, String>) -> u32 {
        let mount_ok = get_bool(kv, "mount_ok", false);
        let tpm_fault = get_bool(kv, "tpm_fault", false);
        let mut tpm = SoftwareTpmPcr11::new();
        tpm.set_fail_next_extend(tpm_fault);
        let mut ratchet = Pcr11Ratchet::new();
        let phase = ratchet.finish_mount_with_tpm(&mut tpm, mount_ok);
        let srxd_allowed = ratchet.start_srxd().is_ok();
        let suite_ok = run_mn1_init_conformance().is_ok_and(|r| r.all_passed);
        let out = format!(
            "{{\n  \"gate\": \"MN-1\",\n  \"mount_ok\": {mount_ok},\n  \"tpm_fault\": {tpm_fault},\n  \"boot_phase\": \"{}\",\n  \"pcr11_locked\": {},\n  \"srxd_allowed\": {srxd_allowed},\n  \"mn1_suite_passed\": {suite_ok}\n}}",
            phase_name(phase),
            ratchet.is_locked()
        );
        if phase == BootPhase::RecoveryLocked {
            self.set_result(
                out,
                "LOCKED: MN_PCR11_LOCKED (RecoveryLocked, srxd blocked) · 0 Hz idle".to_owned(),
            );
            2
        } else {
            self.set_result(
                out,
                "OK: MN-1 StateMounted (PCR 11 locked unconditionally) · 0 Hz idle".to_owned(),
            );
            1
        }
    }

    fn run_mn2(&mut self, kv: &BTreeMap<String, String>) -> u32 {
        let tamper = get_bool(kv, "tamper", true);
        let tier = parse_tier(kv.get("tier").map(String::as_str), AttestTier::MeasuredBoot);
        let min_tier = parse_tier(
            kv.get("min_tier").map(String::as_str),
            AttestTier::MeasuredBoot,
        );
        let require_hw_cap = get_bool(kv, "require_hw_cap", false);
        let binding_a = QuoteBinding {
            verifier_nonce: [1u8; 32],
            peer_iroh_node_id: [2u8; 32],
            tls_exporter_key: [3u8; 32],
        };
        let binding_b = if tamper {
            QuoteBinding {
                verifier_nonce: [9u8; 32],
                peer_iroh_node_id: [2u8; 32],
                tls_exporter_key: [3u8; 32],
            }
        } else {
            binding_a
        };
        let digest = compute_binding_digest(&binding_b);
        let attrs = HardwareTrustAttrs {
            attest: tier,
            mem_safety: if require_hw_cap {
                MemSafety::ProbabilisticTag
            } else {
                MemSafety::None
            },
        };
        let verdict = verify_quote(&binding_a, &digest, attrs, min_tier, require_hw_cap);
        let suite_ok = run_mn2_attest_conformance().is_ok_and(|r| r.all_passed);
        match verdict {
            Ok(ratcheted) => {
                let out = format!(
                    "{{\n  \"gate\": \"MN-2\",\n  \"tamper\": {tamper},\n  \"peer_tier\": \"{}\",\n  \"min_tier\": \"{}\",\n  \"result\": \"accepted\",\n  \"ratcheted_min_tier\": \"{}\",\n  \"mn2_suite_passed\": {suite_ok}\n}}",
                    tier_name(tier),
                    tier_name(min_tier),
                    tier_name(ratcheted)
                );
                self.set_result(
                    out,
                    format!(
                        "OK: MN-2 quote accepted (min_tier={}) · 0 Hz idle",
                        tier_name(ratcheted)
                    ),
                );
                1
            }
            Err(err) => {
                let out = format!(
                    "{{\n  \"gate\": \"MN-2\",\n  \"tamper\": {tamper},\n  \"peer_tier\": \"{}\",\n  \"min_tier\": \"{}\",\n  \"require_hw_cap\": {require_hw_cap},\n  \"result\": \"rejected\",\n  \"error\": \"{}\",\n  \"mn2_suite_passed\": {suite_ok}\n}}",
                    tier_name(tier),
                    tier_name(min_tier),
                    attest_err_name(err)
                );
                self.set_result(
                    out,
                    format!(
                        "REJECT: MN_ATTEST_BINDING ({}) · 0 Hz idle",
                        attest_err_name(err)
                    ),
                );
                2
            }
        }
    }

    fn run_mn3(&mut self) -> u32 {
        match run_mn3_ring0_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 1 } else { 2 };
                let out = format!(
                    "{{\n  \"gate\": \"MN-3\",\n  \"substrate\": \"Substrate-K\",\n  \"no_std_core_verified\": {},\n  \"iommu_isolation_verified\": {},\n  \"unprivileged_driver_enforced\": {},\n  \"crash_restart_quarantine_ok\": {},\n  \"abi_ops_verified\": {},\n  \"all_passed\": {}\n}}",
                    report.no_std_core_verified,
                    report.iommu_isolation_verified,
                    report.unprivileged_driver_enforced,
                    report.crash_restart_quarantine_ok,
                    report.abi_ops_verified,
                    report.all_passed
                );
                let status = if report.all_passed {
                    format!(
                        "OK: MN-3 Ring-0 IOMMU passed ({}/12 ops) · 0 Hz idle",
                        report.abi_ops_verified
                    )
                } else {
                    "REJECT: MN-3 conformance failed · 0 Hz idle".to_owned()
                };
                self.set_result(out, status);
                code
            }
            Err(err) => {
                self.set_result(
                    format!("{{\n  \"gate\": \"MN-3\",\n  \"error\": \"{err:?}\"\n}}"),
                    "ERROR: MN-3 simulator failed · 0 Hz idle".to_owned(),
                );
                2
            }
        }
    }

    fn run_budget(&mut self, kv: &BTreeMap<String, String>) -> u32 {
        let mut budget = BranchBudget::laptop_16gib_default();
        if let Some(v) = kv.get("branches").and_then(|s| s.parse::<u8>().ok()) {
            budget.max_branches = v;
        }
        let mut caps = PixmanWaylandCaps::quarantined_default();
        if let Some(v) = kv.get("pixman_ram_mib").and_then(|s| s.parse::<u16>().ok()) {
            caps.max_compositor_ram_mib = v;
        }
        if let Some(v) = kv.get("max_width").and_then(|s| s.parse::<u16>().ok()) {
            caps.max_width = v;
        }
        if let Some(v) = kv.get("max_height").and_then(|s| s.parse::<u16>().ok()) {
            caps.max_height = v;
        }
        if let Some(v) = kv.get("max_fps").and_then(|s| s.parse::<u8>().ok()) {
            caps.max_active_fps = v;
        }
        caps.use_llvmpipe = get_bool(kv, "use_llvmpipe", false);

        let budget_ok = budget.validate() && budget.max_branches <= 4;
        let pixman_ok = caps.validate();
        let all_ok = budget_ok && pixman_ok;
        let out = format!(
            "{{\n  \"gate\": \"MN-0.2/MN-0.3\",\n  \"max_branches\": {},\n  \"branch_cap_ok\": {budget_ok},\n  \"pixman_ram_mib\": {},\n  \"max_width\": {},\n  \"max_height\": {},\n  \"max_active_fps\": {},\n  \"use_llvmpipe\": {},\n  \"pixman_cap_ok\": {pixman_ok},\n  \"accepted\": {all_ok}\n}}",
            budget.max_branches,
            caps.max_compositor_ram_mib,
            caps.max_width,
            caps.max_height,
            caps.max_active_fps,
            caps.use_llvmpipe
        );
        if all_ok {
            self.set_result(
                out,
                format!(
                    "OK: Budget and pixman caps accepted (branches={}, ram={} MiB) · 0 Hz idle",
                    budget.max_branches, caps.max_compositor_ram_mib
                ),
            );
            1
        } else {
            self.set_result(
                out,
                "REJECT: Exceeds 16 GiB branch or pixman Wayland policy · 0 Hz idle".to_owned(),
            );
            2
        }
    }

    fn run_doctor(&mut self) -> u32 {
        let budget_ok = BranchBudget::laptop_16gib_default().validate();
        let abi_codec_ok = run_abi_codec_conformance().is_ok_and(|r| r.all_passed);
        let acpi_dmar_ok = run_mn3_acpi_dmar_conformance().is_ok_and(|r| r.all_passed);
        let cap_ring_ok = run_cap_ring_conformance().is_ok_and(|r| r.all_passed);
        let cap_table_ok = run_cap_table_conformance().is_ok_and(|r| r.all_passed);
        // Codec only: linking Ed25519 exceeds the WASM budget. `mn sshsig-check` verifies.
        let sshsig_codec_ok = run_sshsig_codec_conformance().is_ok_and(|ok| ok);
        let pixman_ok = PixmanWaylandCaps::quarantined_default().validate();
        let mut ratchet = Pcr11Ratchet::new();
        let locked_phase = ratchet.finish_mount_attempt(false);
        let pcr11_ok = locked_phase == BootPhase::RecoveryLocked
            && ratchet.is_locked()
            && ratchet.start_srxd().is_err();
        let binding_a = QuoteBinding {
            verifier_nonce: [1u8; 32],
            peer_iroh_node_id: [2u8; 32],
            tls_exporter_key: [3u8; 32],
        };
        let binding_b = QuoteBinding {
            verifier_nonce: [9u8; 32],
            peer_iroh_node_id: [2u8; 32],
            tls_exporter_key: [3u8; 32],
        };
        let cuckoo_rejected = verify_quote(
            &binding_a,
            &compute_binding_digest(&binding_b),
            HardwareTrustAttrs {
                attest: AttestTier::MeasuredBoot,
                mem_safety: MemSafety::None,
            },
            AttestTier::MeasuredBoot,
            false,
        ) == Err(AttestError::BindingMismatch);
        let mn0_ok = run_mn0_conformance().is_ok_and(|r| r.all_passed);
        let ipc_ok = run_mn0_ipc_conformance().is_ok_and(|r| r.all_passed);
        let irq_router_ok = run_mn3_irq_router_conformance().is_ok_and(|r| r.all_passed);
        let mem_arena_ok = run_mn3_mem_arena_conformance().is_ok_and(|r| r.all_passed);
        let net_tap_ok = run_net_tap_conformance().is_ok_and(|r| r.all_passed);
        let nv_counter_ok = run_nv_counter_conformance().is_ok_and(|r| r.all_passed);
        let tcb_policy_ok = run_tcb_policy_conformance().is_ok_and(|r| r.all_passed);
        let uart_console_ok = run_mn3_uart_console_conformance().is_ok_and(|r| r.all_passed);
        let virtio_blk_ok = run_virtio_blk_conformance().is_ok_and(|r| r.all_passed);
        let mn1_ok = run_mn1_init_conformance().is_ok_and(|r| r.all_passed);
        let gpt_layout_ok = run_gpt_layout_conformance().is_ok_and(|r| r.all_passed);
        let initrd_cpio_ok = run_initrd_cpio_conformance().is_ok_and(|r| r.all_passed);
        let iommu_pt_ok = run_mn3_iommu_pt_conformance().is_ok_and(|r| r.all_passed);
        let mn2_ok = run_mn2_attest_conformance().is_ok_and(|r| r.all_passed);
        let crl_ok = run_crl_conformance().is_ok_and(|r| r.all_passed);
        let quote_ok = run_quote_format_conformance().is_ok_and(|r| r.all_passed);
        let enroll_ok = run_pairing_transcript_conformance().is_ok_and(|r| r.all_passed);
        let cert_chain_ok = run_cert_chain_conformance().is_ok_and(|r| r.all_passed);
        let ratchet_ok = run_ratchet_session_conformance().is_ok_and(|r| r.all_passed);
        let uffd_pager_ok = run_uffd_pager_conformance().is_ok_and(|r| r.all_passed);
        let mn3_ok = run_mn3_ring0_conformance().is_ok_and(|r| r.all_passed);
        let sched_ok = run_mn3_sched_conformance().is_ok_and(|r| r.all_passed);
        let timer_ok = run_mn3_timer_conformance().is_ok_and(|r| r.all_passed);
        let mmio_ok = run_mn3_mmio_conformance().is_ok_and(|r| r.all_passed);
        let vcpu_ok = run_mn3_vcpu_conformance().is_ok_and(|r| r.all_passed);
        let verity_ok = run_verity_conformance().is_ok_and(|r| r.all_passed);
        let erofs_ok = run_erofs_conformance().is_ok_and(|r| r.all_passed);
        // Codec/policy only: linking XChaCha20-Poly1305 exceeds the WASM budget. `mn state-check` verifies AEAD.
        let state_aead_codec_ok = run_state_aead_codec_conformance().is_ok_and(|ok| ok);
        let tpm_log_ok = run_tpm_log_conformance().is_ok_and(|r| r.all_passed);
        let vmm_check_ok = run_vmm_launch_conformance().all_passed;
        let vring_ok = run_virtio_ring_conformance().is_ok_and(|r| r.all_passed);
        let vsock_ok = run_vsock_conformance().is_ok_and(|r| r.all_passed);
        let watchdog_ok = run_watchdog_conformance().all_passed;
        let membrane_ok = run_membrane_conformance().all_passed;
        let gui_vfio_ok = run_gui_vfio_conformance().all_passed;
        let proxy_airlock_ok = run_proxy_airlock_conformance().all_passed;
        let scene_ok = run_scene_conformance().all_passed;
        let seccomp_ok = run_seccomp_conformance().is_ok_and(|r| r.all_passed);
        let snapshot_ok = run_snapshot_conformance().is_ok_and(|r| r.all_passed);
        let tile_ok = run_tile_conformance().all_passed;
        let kv_pool_ok = run_kv_pool_conformance().all_passed;
        let keywrap_ok = run_keywrap_conformance().is_ok_and(|r| r.all_passed);
        let migration_ok = run_migration_conformance().all_passed;
        let audit_chain_ok = run_audit_chain_conformance().all_passed;
        let policy_ok = run_policy_conformance().all_passed;
        let mesh_ok = run_mesh_conformance().is_ok_and(|r| r.all_passed);
        let pairing_ok = run_pairing_conformance().all_passed;
        let pe_uki_ok = run_pe_uki_conformance().is_ok_and(|r| r.all_passed);
        let breakglass_ok = run_breakglass_conformance().is_ok_and(|r| r.all_passed);
        let boot_entries_ok = run_boot_entries_conformance().is_ok_and(|r| r.all_passed);
        let cgroup_ok = run_cgroup_conformance().is_ok_and(|r| r.all_passed);
        let ok = budget_ok
            && abi_codec_ok
            && acpi_dmar_ok
            && cap_ring_ok
            && cap_table_ok
            && sshsig_codec_ok
            && pixman_ok
            && pcr11_ok
            && cuckoo_rejected
            && mn0_ok
            && ipc_ok
            && irq_router_ok
            && mem_arena_ok
            && net_tap_ok
            && nv_counter_ok
            && tcb_policy_ok
            && uart_console_ok
            && virtio_blk_ok
            && mn1_ok
            && gpt_layout_ok
            && initrd_cpio_ok
            && iommu_pt_ok
            && mn2_ok
            && crl_ok
            && quote_ok
            && enroll_ok
            && cert_chain_ok
            && ratchet_ok
            && uffd_pager_ok
            && mn3_ok
            && sched_ok
            && timer_ok
            && mmio_ok
            && vcpu_ok
            && verity_ok
            && erofs_ok
            && state_aead_codec_ok
            && tpm_log_ok
            && vmm_check_ok
            && vring_ok
            && vsock_ok
            && watchdog_ok
            && membrane_ok
            && gui_vfio_ok
            && proxy_airlock_ok
            && scene_ok
            && seccomp_ok
            && snapshot_ok
            && tile_ok
            && kv_pool_ok
            && keywrap_ok
            && migration_ok
            && audit_chain_ok
            && policy_ok
            && mesh_ok
            && pairing_ok
            && pe_uki_ok
            && breakglass_ok
            && boot_entries_ok
            && cgroup_ok;
        let out = format!(
            "{{\n  \"ok\": {ok},\n  \"abi_ops\": {},\n  \"abi_codec_ok\": {abi_codec_ok},\n  \"acpi_dmar_ok\": {acpi_dmar_ok},\n  \"cap_ring_ok\": {cap_ring_ok},\n  \"cap_table_ok\": {cap_table_ok},\n  \"sshsig_codec_ok\": {sshsig_codec_ok},\n  \"pcr11_unconditional\": {pcr11_ok},\n  \"pixman_cap_ok\": {pixman_ok},\n  \"cuckoo_rejected\": {cuckoo_rejected},\n  \"mn0_sim_ok\": {mn0_ok},\n  \"ipc_ok\": {ipc_ok},\n  \"irq_router_ok\": {irq_router_ok},\n  \"mem_arena_ok\": {mem_arena_ok},\n  \"net_tap_ok\": {net_tap_ok},\n  \"nv_counter_ok\": {nv_counter_ok},\n  \"tcb_policy_ok\": {tcb_policy_ok},\n  \"uart_console_ok\": {uart_console_ok},\n  \"virtio_blk_ok\": {virtio_blk_ok},\n  \"mn1_init_sim_ok\": {mn1_ok},\n  \"gpt_layout_ok\": {gpt_layout_ok},\n  \"initrd_cpio_ok\": {initrd_cpio_ok},\n  \"iommu_pt_ok\": {iommu_pt_ok},\n  \"mn2_attest_sim_ok\": {mn2_ok},\n  \"crl_ok\": {crl_ok},\n  \"quote_ok\": {quote_ok},\n  \"enroll_ok\": {enroll_ok},\n  \"cert_chain_ok\": {cert_chain_ok},\n  \"ratchet_ok\": {ratchet_ok},\n  \"uffd_pager_ok\": {uffd_pager_ok},\n  \"mn3_ring0_sim_ok\": {mn3_ok},\n  \"sched_ok\": {sched_ok},\n  \"timer_ok\": {timer_ok},\n  \"mmio_ok\": {mmio_ok},\n  \"vcpu_ok\": {vcpu_ok},\n  \"verity_ok\": {verity_ok},\n  \"erofs_ok\": {erofs_ok},\n  \"state_aead_codec_ok\": {state_aead_codec_ok},\n  \"tpm_log_ok\": {tpm_log_ok},\n  \"vmm_check_ok\": {vmm_check_ok},\n  \"vring_ok\": {vring_ok},\n  \"vsock_ok\": {vsock_ok},\n  \"watchdog_ok\": {watchdog_ok},\n  \"membrane_ok\": {membrane_ok},\n  \"gui_vfio_ok\": {gui_vfio_ok},\n  \"proxy_airlock_ok\": {proxy_airlock_ok},\n  \"scene_ok\": {scene_ok},\n  \"seccomp_ok\": {seccomp_ok},\n  \"snapshot_ok\": {snapshot_ok},\n  \"tile_ok\": {tile_ok},\n  \"kv_pool_ok\": {kv_pool_ok},\n  \"keywrap_ok\": {keywrap_ok},\n  \"migration_ok\": {migration_ok},\n  \"audit_chain_ok\": {audit_chain_ok},\n  \"policy_ok\": {policy_ok},\n  \"mesh_ok\": {mesh_ok},\n  \"pairing_ok\": {pairing_ok},\n  \"pe_uki_ok\": {pe_uki_ok},\n  \"breakglass_ok\": {breakglass_ok},\n  \"boot_entries_ok\": {boot_entries_ok},\n  \"cgroup_ok\": {cgroup_ok},\n  \"max_branches_16gib\": {},\n  \"max_compositor_ram_mib\": {}\n}}",
            AbiOp::ALL.len(),
            BranchBudget::laptop_16gib_default().max_branches,
            PixmanWaylandCaps::quarantined_default().max_compositor_ram_mib
        );
        if ok {
            self.set_result(
                out,
                "OK: MN-0..MN-3 + doctor invariants passed · 0 Hz idle".to_owned(),
            );
            1
        } else {
            self.set_result(out, "ERROR: Doctor check failed · 0 Hz idle".to_owned());
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_six_modes_execute_deterministically() {
        let mut s = CompartmentStudio::new();
        assert_eq!(s.eval_str("", 0).0, 1);
        assert_eq!(s.eval_str("mount_ok=false\n", 1).0, 2);
        assert_eq!(s.eval_str("mount_ok=true\n", 1).0, 1);
        assert_eq!(s.eval_str("tamper=true\n", 2).0, 2);
        assert_eq!(s.eval_str("tamper=false\ntier=tee\n", 2).0, 1);
        assert_eq!(s.eval_str("", 3).0, 1);
        assert_eq!(s.eval_str("branches=1\npixman_ram_mib=256\n", 4).0, 1);
        assert_eq!(s.eval_str("branches=9\n", 4).0, 2);
        let (code, out, status) = s.eval_str("", 5);
        assert_eq!(code, 1);
        assert!(out.contains("\"ok\": true"));
        for key in [
            "\"abi_codec_ok\": true",
            "\"acpi_dmar_ok\": true",
            "\"cap_ring_ok\": true",
            "\"cap_table_ok\": true",
            "\"sshsig_codec_ok\": true",
            "\"cert_chain_ok\": true",
            "\"gpt_layout_ok\": true",
            "\"initrd_cpio_ok\": true",
            "\"irq_router_ok\": true",
            "\"mem_arena_ok\": true",
            "\"net_tap_ok\": true",
            "\"nv_counter_ok\": true",
            "\"tcb_policy_ok\": true",
            "\"uart_console_ok\": true",
            "\"virtio_blk_ok\": true",
            "\"ratchet_ok\": true",
            "\"uffd_pager_ok\": true",
            "\"crl_ok\": true",
            "\"iommu_pt_ok\": true",
            "\"quote_ok\": true",
            "\"enroll_ok\": true",
            "\"timer_ok\": true",
            "\"ipc_ok\": true",
            "\"sched_ok\": true",
            "\"mmio_ok\": true",
            "\"vcpu_ok\": true",
            "\"verity_ok\": true",
            "\"erofs_ok\": true",
            "\"state_aead_codec_ok\": true",
            "\"tpm_log_ok\": true",
            "\"vmm_check_ok\": true",
            "\"vsock_ok\": true",
            "\"watchdog_ok\": true",
            "\"membrane_ok\": true",
            "\"gui_vfio_ok\": true",
            "\"proxy_airlock_ok\": true",
            "\"scene_ok\": true",
            "\"seccomp_ok\": true",
            "\"snapshot_ok\": true",
            "\"tile_ok\": true",
            "\"kv_pool_ok\": true",
            "\"keywrap_ok\": true",
            "\"migration_ok\": true",
            "\"audit_chain_ok\": true",
            "\"policy_ok\": true",
            "\"mesh_ok\": true",
            "\"pairing_ok\": true",
            "\"pe_uki_ok\": true",
            "\"vring_ok\": true",
            "\"breakglass_ok\": true",
            "\"boot_entries_ok\": true",
            "\"cgroup_ok\": true",
        ] {
            assert!(out.contains(key), "missing {key} in doctor output: {out}");
        }
        assert!(status.contains("MN-0..MN-3"));
    }

    #[test]
    fn rejects_invalid_mode_oversize_bidi_and_bad_utf8() {
        let mut s = CompartmentStudio::new();
        assert_eq!(s.compile(0, 99), 0);
        assert_eq!(s.compile(MAX_INPUT_BYTES + 1, 0), 0);
        assert_eq!(s.eval_str("a=\u{202E}b", 1).0, 0);
        s.input[0] = 0xFF;
        assert_eq!(s.compile(1, 0), 0);
    }

    #[test]
    fn mte_does_not_satisfy_hardware_cap_policy() {
        let mut s = CompartmentStudio::new();
        let (code, out, _) = s.eval_str("tamper=false\nrequire_hw_cap=true\n", 2);
        assert_eq!(code, 2);
        assert!(out.contains("MissingHwCapability"));
    }
}
