//! Mandrh host-OS lifecycle CLI (`mn`).

mod operator;

use mn_abi::{
    AbiOp, AttestTier, BranchBudget, HardwareTrustAttrs, IntentPatch, MemSafety,
    cap_audit::run_cap_audit_conformance, cap_ring::run_cap_ring_conformance,
    cap_table::run_cap_table_conformance, codec::run_abi_codec_conformance,
    quota_ledger::run_quota_ledger_conformance,
};
use mn_attest::{
    AttestError, AttestWirePayload, QuoteBinding, attest_token::run_attest_token_conformance,
    audit_chain::run_audit_chain_conformance, cert_chain_model::run_cert_chain_conformance,
    compute_binding_digest, eat_claims::run_eat_claims_conformance,
    keywrap::run_keywrap_conformance, kv_pool::run_kv_pool_conformance,
    mac_envelope::run_envelope_conformance, mesh::run_mesh_conformance,
    mesh_live::run_mesh_live_conformance, migration::run_migration_conformance,
    pairing_transcript::run_pairing_transcript_conformance, policy::run_policy_conformance,
    quote_cache::run_quote_cache_conformance, quote_format::run_quote_format_conformance,
    ratchet_session::run_ratchet_session_conformance, revocation::run_crl_conformance,
    run_mn2_attest_conformance, tcb_policy::run_tcb_policy_conformance, verify_quote,
};
use mn_cli::rpc_router::{
    HostRpcReply, HostRpcRequest, ViewportRpcReply, ViewportRpcRequest, call_unix_socket,
    call_viewport_unix_socket, run_rpc_conformance, run_viewport_rpc_conformance,
    serve_viewport_unix_socket,
};
use mn_init::{
    BootPhase, Pcr11Ratchet, RollbackOutcome, UkSlot,
    boot_entries::run_boot_entries_conformance,
    breakglass::run_breakglass_conformance,
    cmdline_policy::run_cmdline_policy_conformance,
    dm_live::run_dm_live_conformance,
    erofs::run_erofs_conformance,
    gpt_layout::run_gpt_layout_conformance,
    initrd_cpio::run_initrd_cpio_conformance,
    lockfile::{
        LockError, lockfile_summary, parse_and_validate_allowed_signers, parse_signed_lockfile,
        verify_binary_bytes,
    },
    luks2_header::run_luks2_header_conformance,
    nv_counter::run_nv_counter_conformance,
    pairing::run_pairing_conformance,
    pe_uki::run_pe_uki_conformance,
    run_mn1_init_conformance,
    secureboot_db::run_secureboot_db_conformance,
    sshsig::run_sshsig_conformance,
    state_aead::run_state_aead_conformance,
    state_nv_live::run_state_nv_live_conformance,
    swtpm_live::run_swtpm_live_conformance,
    sysctl_policy::run_sysctl_policy_conformance,
    tpm_eventlog::run_tpm_log_conformance,
    tpm_live::run_tpm_live_conformance,
    uki::{build_uki_plan, parse_and_validate_uki_recipe},
    uki_pe_assemble::run_uki_pe_assemble,
    vacuum::run_vacuum_conformance,
    validate_seed_yaml,
    verity::run_verity_conformance,
};
use mn_sim::{
    acpi_dmar::run_mn3_acpi_dmar_conformance, apic_timer::run_mn3_apic_timer_conformance,
    cpuid_filter::run_mn3_cpuid_filter_conformance, iommu_pt::run_mn3_iommu_pt_conformance,
    ipc::run_mn0_ipc_conformance, irq_router::run_mn3_irq_router_conformance,
    mem_arena::run_mn3_mem_arena_conformance, mmio::run_mn3_mmio_conformance,
    msr_filter::run_mn3_msr_filter_conformance, pci_ecam::run_mn3_pci_ecam_conformance,
    ring0::run_mn3_ring0_conformance, run_mn0_conformance, sched::run_mn3_sched_conformance,
    timer::run_mn3_timer_conformance, uart_console::run_mn3_uart_console_conformance,
    vcpu::run_mn3_vcpu_conformance,
};
use mn_vmm::{
    MIN_FIRECRACKER_VERSION, MicroVmLaunchSpec, PixmanWaylandCaps, VirtioTransport,
    cgroup_limits::run_cgroup_conformance,
    cloud_hypervisor::{CloudHypervisorVfioSpec, build_cloud_hypervisor_vfio_plan, parse_pci_bdf},
    fc_launch::{GuestReadiness, run_fc_launch_conformance, run_fc_launch_with_readiness},
    firecracker::build_firecracker_config,
    gui_vfio::run_gui_vfio_conformance,
    membrane::run_membrane_conformance,
    net_tap::run_net_tap_conformance,
    prng_reseed::run_prng_reseed_conformance,
    proxy_airlock::run_proxy_airlock_conformance,
    run_vmm_launch_conformance,
    scene::run_scene_conformance,
    seccomp::run_seccomp_conformance,
    snapshot::run_snapshot_conformance,
    tiles::run_tile_conformance,
    uffd_pager::run_uffd_pager_conformance,
    viewport_vsock::{
        DEFAULT_VIEWPORT_FPS, DEFAULT_VIEWPORT_HEIGHT, DEFAULT_VIEWPORT_WIDTH, ViewportActor,
        ViewportInputKind, ViewportTakeoverState, run_viewport_vsock_conformance,
    },
    virtio_balloon::run_virtio_balloon_conformance,
    virtio_blk::run_virtio_blk_conformance,
    virtio_console::run_virtio_console_conformance,
    virtio_fs::run_virtio_fs_conformance,
    virtio_ring::run_virtio_ring_conformance,
    virtio_rng::run_virtio_rng_conformance,
    vsock::run_vsock_conformance,
    watchdog::run_watchdog_conformance,
};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

const MAX_CLI_ARGS: usize = 64;
const MAX_CLI_ARG_BYTES: usize = 4_096;

fn parse_args_os(raw_args: impl IntoIterator<Item = OsString>) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    for raw in raw_args {
        if args.len() >= MAX_CLI_ARGS {
            return Err(format!(
                "Too many command-line arguments (max {MAX_CLI_ARGS})."
            ));
        }
        let s = raw
            .into_string()
            .map_err(|_| "Command-line argument must be valid UTF-8.".to_owned())?;
        if s.len() > MAX_CLI_ARG_BYTES {
            return Err(format!(
                "Command-line argument exceeds {MAX_CLI_ARG_BYTES} bytes."
            ));
        }
        if s.chars()
            .any(|c| c.is_control() || mn_cli::terminal::is_invisible_or_bidi(c))
        {
            return Err(
                "Command-line argument contains forbidden control or invisible characters."
                    .to_owned(),
            );
        }
        args.push(s);
    }
    Ok(args)
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || mn_cli::terminal::is_invisible_or_bidi(c) => {}
            c => out.push(c),
        }
    }
    out
}

struct DoctorReport {
    ok: bool,
    abi_codec_ok: bool,
    acpi_dmar_ok: bool,
    apic_timer_ok: bool,
    attest_token_ok: bool,
    cap_audit_ok: bool,
    cap_ring_ok: bool,
    cap_table_ok: bool,
    cert_chain_ok: bool,
    cmdline_policy_ok: bool,
    mac_envelope_ok: bool,
    cpuid_filter_ok: bool,
    eat_claims_ok: bool,
    gpt_layout_ok: bool,
    initrd_cpio_ok: bool,
    irq_router_ok: bool,
    luks2_header_ok: bool,
    mem_arena_ok: bool,
    msr_filter_ok: bool,
    net_tap_ok: bool,
    nv_counter_ok: bool,
    pci_ecam_ok: bool,
    ratchet_ok: bool,
    quote_cache_ok: bool,
    quota_ledger_ok: bool,
    secureboot_db_ok: bool,
    sshsig_ok: bool,
    sysctl_policy_ok: bool,
    tcb_policy_ok: bool,
    uart_console_ok: bool,
    uffd_pager_ok: bool,
    virtio_balloon_ok: bool,
    virtio_blk_ok: bool,
    virtio_console_ok: bool,
    virtio_fs_ok: bool,
    virtio_rng_ok: bool,
    pixman_ok: bool,
    pcr11_ok: bool,
    cuckoo_rejected: bool,
    sim_ok: bool,
    ipc_ok: bool,
    init_sim_ok: bool,
    iommu_pt_ok: bool,
    attest_sim_ok: bool,
    crl_ok: bool,
    quote_ok: bool,
    enroll_ok: bool,
    ring0_sim_ok: bool,
    sched_ok: bool,
    timer_ok: bool,
    mmio_ok: bool,
    vcpu_ok: bool,
    verity_ok: bool,
    erofs_ok: bool,
    state_aead_ok: bool,
    tpm_log_ok: bool,
    vmm_check_ok: bool,
    vmm_plan_ok: bool,
    vfio_plan_ok: bool,
    vring_ok: bool,
    vsock_ok: bool,
    watchdog_ok: bool,
    membrane_ok: bool,
    migration_ok: bool,
    pairing_ok: bool,
    pe_uki_ok: bool,
    kv_pool_ok: bool,
    keywrap_ok: bool,
    audit_chain_ok: bool,
    policy_ok: bool,
    mesh_ok: bool,
    gui_vfio_ok: bool,
    proxy_airlock_ok: bool,
    scene_ok: bool,
    seccomp_ok: bool,
    snapshot_ok: bool,
    tile_ok: bool,
    breakglass_ok: bool,
    boot_entries_ok: bool,
    cgroup_ok: bool,
    rpc_sim_ok: bool,
    rpc_stream_ok: bool,
    viewport_vsock_ok: bool,
    viewport_rpc_ok: bool,
    max_branches: u8,
}

fn run_doctor_checks() -> DoctorReport {
    let budget_ok = BranchBudget::laptop_16gib_default().validate();
    let abi_codec_ok = run_abi_codec_conformance().is_ok_and(|r| r.all_passed);
    let acpi_dmar_ok = run_mn3_acpi_dmar_conformance().is_ok_and(|r| r.all_passed);
    let apic_timer_ok = run_mn3_apic_timer_conformance().is_ok_and(|r| r.all_passed);
    let attest_token_ok = run_attest_token_conformance().is_ok_and(|r| r.all_passed);
    let cap_audit_ok = run_cap_audit_conformance().is_ok_and(|r| r.all_passed);
    let cap_ring_ok = run_cap_ring_conformance().is_ok_and(|r| r.all_passed);
    let cap_table_ok = run_cap_table_conformance().is_ok_and(|r| r.all_passed);
    let cert_chain_ok = run_cert_chain_conformance().is_ok_and(|r| r.all_passed);
    let cmdline_policy_ok = run_cmdline_policy_conformance().is_ok_and(|r| r.all_passed);
    let mac_envelope_ok = run_envelope_conformance().is_ok_and(|r| r.all_passed);
    let cpuid_filter_ok = run_mn3_cpuid_filter_conformance().is_ok_and(|r| r.all_passed);
    let eat_claims_ok = run_eat_claims_conformance().is_ok_and(|r| r.all_passed);
    let gpt_layout_ok = run_gpt_layout_conformance().is_ok_and(|r| r.all_passed);
    let initrd_cpio_ok = run_initrd_cpio_conformance().is_ok_and(|r| r.all_passed);
    let irq_router_ok = run_mn3_irq_router_conformance().is_ok_and(|r| r.all_passed);
    let luks2_header_ok = run_luks2_header_conformance().is_ok_and(|r| r.all_passed);
    let mem_arena_ok = run_mn3_mem_arena_conformance().is_ok_and(|r| r.all_passed);
    let msr_filter_ok = run_mn3_msr_filter_conformance().is_ok_and(|r| r.all_passed);
    let net_tap_ok = run_net_tap_conformance().is_ok_and(|r| r.all_passed);
    let nv_counter_ok = run_nv_counter_conformance().is_ok_and(|r| r.all_passed);
    let pci_ecam_ok = run_mn3_pci_ecam_conformance().is_ok_and(|r| r.all_passed);
    let ratchet_ok = run_ratchet_session_conformance().is_ok_and(|r| r.all_passed);
    let quote_cache_ok = run_quote_cache_conformance().is_ok_and(|r| r.all_passed);
    let quota_ledger_ok = run_quota_ledger_conformance().is_ok_and(|r| r.all_passed);
    let secureboot_db_ok = run_secureboot_db_conformance().is_ok_and(|r| r.all_passed);
    let sshsig_ok = run_sshsig_conformance().is_ok_and(|r| r.all_passed);
    let sysctl_policy_ok = run_sysctl_policy_conformance().is_ok_and(|r| r.all_passed);
    let tcb_policy_ok = run_tcb_policy_conformance().is_ok_and(|r| r.all_passed);
    let uart_console_ok = run_mn3_uart_console_conformance().is_ok_and(|r| r.all_passed);
    let uffd_pager_ok = run_uffd_pager_conformance().is_ok_and(|r| r.all_passed);
    let virtio_balloon_ok = run_virtio_balloon_conformance().is_ok_and(|r| r.all_passed);
    let virtio_blk_ok = run_virtio_blk_conformance().is_ok_and(|r| r.all_passed);
    let virtio_console_ok = run_virtio_console_conformance().is_ok_and(|r| r.all_passed);
    let virtio_fs_ok = run_virtio_fs_conformance().is_ok_and(|r| r.all_passed);
    let virtio_rng_ok = run_virtio_rng_conformance().is_ok_and(|r| r.all_passed);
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
    let digest_b = compute_binding_digest(&binding_b);
    let attrs = HardwareTrustAttrs {
        attest: AttestTier::MeasuredBoot,
        mem_safety: MemSafety::None,
    };
    let cuckoo_rejected = verify_quote(
        &binding_a,
        &digest_b,
        attrs,
        AttestTier::MeasuredBoot,
        false,
    ) == Err(AttestError::BindingMismatch);
    let sim_report = run_mn0_conformance().ok();
    let sim_ok = sim_report.is_some_and(|r| r.all_passed);
    let ipc_ok = run_mn0_ipc_conformance().is_ok_and(|r| r.all_passed);
    let init_sim_ok = run_mn1_init_conformance().is_ok_and(|r| r.all_passed);
    let iommu_pt_ok = run_mn3_iommu_pt_conformance().is_ok_and(|r| r.all_passed);
    let attest_sim_ok = run_mn2_attest_conformance().is_ok_and(|r| r.all_passed);
    let crl_ok = run_crl_conformance().is_ok_and(|r| r.all_passed);
    let quote_ok = run_quote_format_conformance().is_ok_and(|r| r.all_passed);
    let enroll_ok = run_pairing_transcript_conformance().is_ok_and(|r| r.all_passed);
    let ring0_sim_ok = run_mn3_ring0_conformance().is_ok_and(|r| r.all_passed);
    let sched_ok = run_mn3_sched_conformance().is_ok_and(|r| r.all_passed);
    let timer_ok = run_mn3_timer_conformance().is_ok_and(|r| r.all_passed);
    let mmio_ok = run_mn3_mmio_conformance().is_ok_and(|r| r.all_passed);
    let vcpu_ok = run_mn3_vcpu_conformance().is_ok_and(|r| r.all_passed);
    let verity_ok = run_verity_conformance().is_ok_and(|r| r.all_passed);
    let erofs_ok = run_erofs_conformance().is_ok_and(|r| r.all_passed);
    let state_aead_ok = run_state_aead_conformance().is_ok_and(|r| r.all_passed);
    let tpm_log_ok = run_tpm_log_conformance().is_ok_and(|r| r.all_passed);
    let vmm_check_ok = run_vmm_launch_conformance().all_passed;
    let default_spec = MicroVmLaunchSpec {
        firecracker_version: MIN_FIRECRACKER_VERSION,
        transport: VirtioTransport::Mmio,
        allow_audited_pci: false,
        has_kvm: true,
        uffd_enabled: true,
        vmgenid_enabled: true,
        vcpu_count: 2,
        mem_mib: 512,
        wayland_caps: PixmanWaylandCaps::quarantined_default(),
    };
    let vmm_plan_ok = build_firecracker_config(
        &default_spec,
        "/boot/mandrh-vmlinux",
        "/var/lib/mandrh/rootfs.erofs",
        "/run/mandrh/vsock.sock",
        3,
    )
    .is_ok();
    let vfio_plan_ok = build_cloud_hypervisor_vfio_plan(&CloudHypervisorVfioSpec {
        iommu_group: 12,
        pci_bdf: (0x03, 0x00, 0x00),
        kernel_image_path: "/boot/mandrh-vmlinux".to_owned(),
        rootfs_path: "/var/lib/mandrh/rootfs.erofs".to_owned(),
        vsock_uds_path: "/run/mandrh/vfio-vsock.sock".to_owned(),
        guest_cid: 4,
        vcpu_count: 4,
        mem_mib: 2048,
        allow_fork: false,
        allow_live_migration: false,
        host_driver_unbound: true,
        flr_reset_done: true,
    })
    .is_ok();
    let vring_ok = run_virtio_ring_conformance().is_ok_and(|r| r.all_passed);
    let vsock_ok = run_vsock_conformance().is_ok_and(|r| r.all_passed);
    let watchdog_ok = run_watchdog_conformance().all_passed;
    let membrane_ok = run_membrane_conformance().all_passed;
    let migration_ok = run_migration_conformance().all_passed;
    let pairing_ok = run_pairing_conformance().all_passed;
    let pe_uki_ok = run_pe_uki_conformance().is_ok_and(|r| r.all_passed);
    let kv_pool_ok = run_kv_pool_conformance().all_passed;
    let keywrap_ok = run_keywrap_conformance().is_ok_and(|r| r.all_passed);
    let audit_chain_ok = run_audit_chain_conformance().all_passed;
    let policy_ok = run_policy_conformance().all_passed;
    let mesh_ok = run_mesh_conformance().is_ok_and(|r| r.all_passed);
    let gui_vfio_ok = run_gui_vfio_conformance().all_passed;
    let proxy_airlock_ok = run_proxy_airlock_conformance().all_passed;
    let scene_ok = run_scene_conformance().all_passed;
    let seccomp_ok = run_seccomp_conformance().is_ok_and(|r| r.all_passed);
    let snapshot_ok = run_snapshot_conformance().is_ok_and(|r| r.all_passed);
    let tile_ok = run_tile_conformance().all_passed;
    let breakglass_ok = run_breakglass_conformance().is_ok_and(|r| r.all_passed);
    let boot_entries_ok = run_boot_entries_conformance().is_ok_and(|r| r.all_passed);
    let cgroup_ok = run_cgroup_conformance().is_ok_and(|r| r.all_passed);
    let rpc_report = run_rpc_conformance().ok();
    let rpc_sim_ok = rpc_report.is_some_and(|r| r.all_passed);
    let rpc_stream_ok = rpc_report.is_some_and(|r| r.stream_frame_roundtrip_ok);
    let viewport_vsock_ok = run_viewport_vsock_conformance().is_ok_and(|r| r.all_passed);
    let viewport_rpc_ok = run_viewport_rpc_conformance().unwrap_or(false);
    let max_branches = BranchBudget::laptop_16gib_default().max_branches;
    let ok = budget_ok
        && abi_codec_ok
        && acpi_dmar_ok
        && apic_timer_ok
        && attest_token_ok
        && cap_audit_ok
        && cap_ring_ok
        && cap_table_ok
        && cert_chain_ok
        && cmdline_policy_ok
        && mac_envelope_ok
        && cpuid_filter_ok
        && eat_claims_ok
        && gpt_layout_ok
        && initrd_cpio_ok
        && irq_router_ok
        && luks2_header_ok
        && mem_arena_ok
        && msr_filter_ok
        && net_tap_ok
        && nv_counter_ok
        && pci_ecam_ok
        && ratchet_ok
        && quote_cache_ok
        && quota_ledger_ok
        && secureboot_db_ok
        && sshsig_ok
        && sysctl_policy_ok
        && tcb_policy_ok
        && uart_console_ok
        && uffd_pager_ok
        && virtio_balloon_ok
        && virtio_blk_ok
        && virtio_console_ok
        && virtio_fs_ok
        && virtio_rng_ok
        && pixman_ok
        && pcr11_ok
        && cuckoo_rejected
        && sim_ok
        && ipc_ok
        && init_sim_ok
        && iommu_pt_ok
        && attest_sim_ok
        && crl_ok
        && quote_ok
        && enroll_ok
        && ring0_sim_ok
        && sched_ok
        && timer_ok
        && mmio_ok
        && vcpu_ok
        && verity_ok
        && erofs_ok
        && state_aead_ok
        && tpm_log_ok
        && vmm_check_ok
        && vmm_plan_ok
        && vfio_plan_ok
        && vring_ok
        && vsock_ok
        && watchdog_ok
        && membrane_ok
        && migration_ok
        && pairing_ok
        && pe_uki_ok
        && kv_pool_ok
        && keywrap_ok
        && audit_chain_ok
        && policy_ok
        && mesh_ok
        && gui_vfio_ok
        && proxy_airlock_ok
        && scene_ok
        && seccomp_ok
        && snapshot_ok
        && tile_ok
        && breakglass_ok
        && boot_entries_ok
        && cgroup_ok
        && rpc_sim_ok
        && rpc_stream_ok
        && viewport_vsock_ok
        && viewport_rpc_ok;
    DoctorReport {
        ok,
        abi_codec_ok,
        acpi_dmar_ok,
        apic_timer_ok,
        attest_token_ok,
        cap_audit_ok,
        cap_ring_ok,
        cap_table_ok,
        cert_chain_ok,
        cmdline_policy_ok,
        mac_envelope_ok,
        cpuid_filter_ok,
        eat_claims_ok,
        gpt_layout_ok,
        initrd_cpio_ok,
        irq_router_ok,
        luks2_header_ok,
        mem_arena_ok,
        msr_filter_ok,
        net_tap_ok,
        nv_counter_ok,
        pci_ecam_ok,
        ratchet_ok,
        quote_cache_ok,
        quota_ledger_ok,
        secureboot_db_ok,
        sshsig_ok,
        sysctl_policy_ok,
        tcb_policy_ok,
        uart_console_ok,
        uffd_pager_ok,
        virtio_balloon_ok,
        virtio_blk_ok,
        virtio_console_ok,
        virtio_fs_ok,
        virtio_rng_ok,
        pixman_ok,
        pcr11_ok,
        cuckoo_rejected,
        sim_ok,
        ipc_ok,
        init_sim_ok,
        iommu_pt_ok,
        attest_sim_ok,
        crl_ok,
        quote_ok,
        enroll_ok,
        ring0_sim_ok,
        sched_ok,
        timer_ok,
        mmio_ok,
        vcpu_ok,
        verity_ok,
        erofs_ok,
        state_aead_ok,
        tpm_log_ok,
        vmm_check_ok,
        vmm_plan_ok,
        vfio_plan_ok,
        vring_ok,
        vsock_ok,
        watchdog_ok,
        membrane_ok,
        migration_ok,
        pairing_ok,
        pe_uki_ok,
        kv_pool_ok,
        keywrap_ok,
        audit_chain_ok,
        policy_ok,
        mesh_ok,
        gui_vfio_ok,
        proxy_airlock_ok,
        scene_ok,
        seccomp_ok,
        snapshot_ok,
        tile_ok,
        breakglass_ok,
        boot_entries_ok,
        cgroup_ok,
        rpc_sim_ok,
        rpc_stream_ok,
        viewport_vsock_ok,
        viewport_rpc_ok,
        max_branches,
    }
}

fn parse_hex_32(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err("expected 64 hex characters".to_owned());
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for idx in 0..32 {
        let hi = match bytes[idx * 2] {
            b'0'..=b'9' => bytes[idx * 2] - b'0',
            b'a'..=b'f' => bytes[idx * 2] - b'a' + 10,
            b'A'..=b'F' => bytes[idx * 2] - b'A' + 10,
            _ => return Err("non-hex character".to_owned()),
        };
        let lo = match bytes[idx * 2 + 1] {
            b'0'..=b'9' => bytes[idx * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[idx * 2 + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[idx * 2 + 1] - b'A' + 10,
            _ => return Err("non-hex character".to_owned()),
        };
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].as_str())
}

fn validate_confirm_disk(path: &str) -> Result<(), &'static str> {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed == "/"
        || trimmed == "/dev"
        || trimmed == "/dev/"
        || trimmed.contains("..")
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err("ERR: invalid --confirm-disk target path.");
    }
    Ok(())
}

fn tool_in_path(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var).any(|dir| dir.join(name).is_file())
}

fn resolve_allowed_signers_path(
    lock_path: &Path,
    allowed_signers: &str,
) -> Result<PathBuf, String> {
    if allowed_signers.is_empty()
        || allowed_signers.contains('\\')
        || allowed_signers
            .chars()
            .any(|c| c.is_control() || mn_cli::terminal::is_invisible_or_bidi(c))
    {
        return Err("allowed_signers path contains unsafe characters.".to_owned());
    }
    let rel = Path::new(allowed_signers);
    if rel.is_absolute() {
        return Err("allowed_signers path must be relative.".to_owned());
    }
    if rel.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err("allowed_signers path must not traverse directories.".to_owned());
    }
    if let Some(parent) = lock_path.parent() {
        let candidate = parent.join(rel);
        if mn_cli::fsio::is_real_file(&candidate) {
            return Ok(candidate);
        }
    }
    if mn_cli::fsio::is_real_file(rel) {
        return Ok(rel.to_path_buf());
    }
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel))
}

pub fn run_cli(args: &[String]) -> (i32, String) {
    operator::dispatch(args, run_cli_compat)
}

fn run_cli_compat(args: &[String]) -> (i32, String) {
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    let json = args.iter().any(|a| a == "--json");
    match cmd {
        "status" => {
            if json {
                (
                    0,
                    format!(
                        "{{\"name\":\"mandrh\",\"version\":\"0.0.1\",\"stage\":\"pre_ga\",\"abi_ops\":{},\"substrate\":\"Substrate-U\",\"pcr11_policy\":\"unconditional\",\"gui_max_ram_mib\":{}}}",
                        AbiOp::ALL.len(),
                        PixmanWaylandCaps::quarantined_default().max_compositor_ram_mib
                    ),
                )
            } else {
                (
                    0,
                    format!(
                        "mandrh 0.0.1 (pre_ga) | substrate=Substrate-U | abi_ops={}",
                        AbiOp::ALL.len()
                    ),
                )
            }
        }
        "doctor" => {
            let report = run_doctor_checks();
            let code = if report.ok { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"ok\":{},\"abi_codec_ok\":{},\"acpi_dmar_ok\":{},\"apic_timer_ok\":{},\"attest_token_ok\":{},\"cap_audit_ok\":{},\"cap_ring_ok\":{},\"cap_table_ok\":{},\"cert_chain_ok\":{},\"cmdline_policy_ok\":{},\"mac_envelope_ok\":{},\"cpuid_filter_ok\":{},\"eat_claims_ok\":{},\"gpt_layout_ok\":{},\"initrd_cpio_ok\":{},\"irq_router_ok\":{},\"luks2_header_ok\":{},\"mem_arena_ok\":{},\"msr_filter_ok\":{},\"net_tap_ok\":{},\"nv_counter_ok\":{},\"pci_ecam_ok\":{},\"ratchet_ok\":{},\"quote_cache_ok\":{},\"quota_ledger_ok\":{},\"secureboot_db_ok\":{},\"sshsig_ok\":{},\"sysctl_policy_ok\":{},\"tcb_policy_ok\":{},\"uart_console_ok\":{},\"uffd_pager_ok\":{},\"virtio_balloon_ok\":{},\"virtio_blk_ok\":{},\"virtio_console_ok\":{},\"virtio_fs_ok\":{},\"virtio_rng_ok\":{},\"pcr11_unconditional\":{},\"pixman_cap_ok\":{},\"cuckoo_rejected\":{},\"sim_ok\":{},\"ipc_ok\":{},\"init_sim_ok\":{},\"iommu_pt_ok\":{},\"attest_sim_ok\":{},\"crl_ok\":{},\"quote_ok\":{},\"enroll_ok\":{},\"ring0_sim_ok\":{},\"sched_ok\":{},\"timer_ok\":{},\"mmio_ok\":{},\"vcpu_ok\":{},\"verity_ok\":{},\"erofs_ok\":{},\"state_aead_ok\":{},\"tpm_log_ok\":{},\"vmm_check_ok\":{},\"vmm_plan_ok\":{},\"vfio_plan_ok\":{},\"vring_ok\":{},\"vsock_ok\":{},\"watchdog_ok\":{},\"membrane_ok\":{},\"migration_ok\":{},\"pairing_ok\":{},\"pe_uki_ok\":{},\"kv_pool_ok\":{},\"keywrap_ok\":{},\"audit_chain_ok\":{},\"policy_ok\":{},\"mesh_ok\":{},\"gui_vfio_ok\":{},\"proxy_airlock_ok\":{},\"scene_ok\":{},\"seccomp_ok\":{},\"snapshot_ok\":{},\"tile_ok\":{},\"breakglass_ok\":{},\"boot_entries_ok\":{},\"cgroup_ok\":{},\"rpc_sim_ok\":{},\"rpc_stream_ok\":{},\"viewport_vsock_ok\":{},\"viewport_rpc_ok\":{},\"max_branches_16gib\":{}}}",
                    report.ok,
                    report.abi_codec_ok,
                    report.acpi_dmar_ok,
                    report.apic_timer_ok,
                    report.attest_token_ok,
                    report.cap_audit_ok,
                    report.cap_ring_ok,
                    report.cap_table_ok,
                    report.cert_chain_ok,
                    report.cmdline_policy_ok,
                    report.mac_envelope_ok,
                    report.cpuid_filter_ok,
                    report.eat_claims_ok,
                    report.gpt_layout_ok,
                    report.initrd_cpio_ok,
                    report.irq_router_ok,
                    report.luks2_header_ok,
                    report.mem_arena_ok,
                    report.msr_filter_ok,
                    report.net_tap_ok,
                    report.nv_counter_ok,
                    report.pci_ecam_ok,
                    report.ratchet_ok,
                    report.quote_cache_ok,
                    report.quota_ledger_ok,
                    report.secureboot_db_ok,
                    report.sshsig_ok,
                    report.sysctl_policy_ok,
                    report.tcb_policy_ok,
                    report.uart_console_ok,
                    report.uffd_pager_ok,
                    report.virtio_balloon_ok,
                    report.virtio_blk_ok,
                    report.virtio_console_ok,
                    report.virtio_fs_ok,
                    report.virtio_rng_ok,
                    report.pcr11_ok,
                    report.pixman_ok,
                    report.cuckoo_rejected,
                    report.sim_ok,
                    report.ipc_ok,
                    report.init_sim_ok,
                    report.iommu_pt_ok,
                    report.attest_sim_ok,
                    report.crl_ok,
                    report.quote_ok,
                    report.enroll_ok,
                    report.ring0_sim_ok,
                    report.sched_ok,
                    report.timer_ok,
                    report.mmio_ok,
                    report.vcpu_ok,
                    report.verity_ok,
                    report.erofs_ok,
                    report.state_aead_ok,
                    report.tpm_log_ok,
                    report.vmm_check_ok,
                    report.vmm_plan_ok,
                    report.vfio_plan_ok,
                    report.vring_ok,
                    report.vsock_ok,
                    report.watchdog_ok,
                    report.membrane_ok,
                    report.migration_ok,
                    report.pairing_ok,
                    report.pe_uki_ok,
                    report.kv_pool_ok,
                    report.keywrap_ok,
                    report.audit_chain_ok,
                    report.policy_ok,
                    report.mesh_ok,
                    report.gui_vfio_ok,
                    report.proxy_airlock_ok,
                    report.scene_ok,
                    report.seccomp_ok,
                    report.snapshot_ok,
                    report.tile_ok,
                    report.breakglass_ok,
                    report.boot_entries_ok,
                    report.cgroup_ok,
                    report.rpc_sim_ok,
                    report.rpc_stream_ok,
                    report.viewport_vsock_ok,
                    report.viewport_rpc_ok,
                    report.max_branches
                )
            } else {
                format!(
                    "OK: mn doctor | abi_codec_ok={} | acpi_dmar_ok={} | apic_timer_ok={} | attest_token_ok={} | cap_audit_ok={} | cap_ring_ok={} | cap_table_ok={} | cert_chain_ok={} | cmdline_policy_ok={} | mac_envelope_ok={} | cpuid_filter_ok={} | eat_claims_ok={} | gpt_layout_ok={} | initrd_cpio_ok={} | irq_router_ok={} | luks2_header_ok={} | mem_arena_ok={} | msr_filter_ok={} | net_tap_ok={} | nv_counter_ok={} | pci_ecam_ok={} | ratchet_ok={} | quote_cache_ok={} | quota_ledger_ok={} | secureboot_db_ok={} | sshsig_ok={} | sysctl_policy_ok={} | tcb_policy_ok={} | uart_console_ok={} | uffd_pager_ok={} | virtio_balloon_ok={} | virtio_blk_ok={} | virtio_console_ok={} | virtio_fs_ok={} | virtio_rng_ok={} | pcr11_locked={} | 16gib_max_branches={} | pixman_cap_ok={} | cuckoo_rejected={} | sim_ok={} | ipc_ok={} | init_sim_ok={} | iommu_pt_ok={} | attest_sim_ok={} | crl_ok={} | quote_ok={} | enroll_ok={} | ring0_sim_ok={} | sched_ok={} | timer_ok={} | mmio_ok={} | vcpu_ok={} | verity_ok={} | erofs_ok={} | state_aead_ok={} | tpm_log_ok={} | vmm_check_ok={} | vmm_plan_ok={} | vfio_plan_ok={} | vring_ok={} | vsock_ok={} | watchdog_ok={} | membrane_ok={} | migration_ok={} | pairing_ok={} | pe_uki_ok={} | kv_pool_ok={} | keywrap_ok={} | audit_chain_ok={} | policy_ok={} | mesh_ok={} | gui_vfio_ok={} | proxy_airlock_ok={} | scene_ok={} | seccomp_ok={} | snapshot_ok={} | tile_ok={} | breakglass_ok={} | boot_entries_ok={} | cgroup_ok={} | rpc_sim_ok={} | rpc_stream_ok={} | viewport_vsock_ok={} | viewport_rpc_ok={}",
                    report.abi_codec_ok,
                    report.acpi_dmar_ok,
                    report.apic_timer_ok,
                    report.attest_token_ok,
                    report.cap_audit_ok,
                    report.cap_ring_ok,
                    report.cap_table_ok,
                    report.cert_chain_ok,
                    report.cmdline_policy_ok,
                    report.mac_envelope_ok,
                    report.cpuid_filter_ok,
                    report.eat_claims_ok,
                    report.gpt_layout_ok,
                    report.initrd_cpio_ok,
                    report.irq_router_ok,
                    report.luks2_header_ok,
                    report.mem_arena_ok,
                    report.msr_filter_ok,
                    report.net_tap_ok,
                    report.nv_counter_ok,
                    report.pci_ecam_ok,
                    report.ratchet_ok,
                    report.quote_cache_ok,
                    report.quota_ledger_ok,
                    report.secureboot_db_ok,
                    report.sshsig_ok,
                    report.sysctl_policy_ok,
                    report.tcb_policy_ok,
                    report.uart_console_ok,
                    report.uffd_pager_ok,
                    report.virtio_balloon_ok,
                    report.virtio_blk_ok,
                    report.virtio_console_ok,
                    report.virtio_fs_ok,
                    report.virtio_rng_ok,
                    report.pcr11_ok,
                    report.max_branches,
                    report.pixman_ok,
                    report.cuckoo_rejected,
                    report.sim_ok,
                    report.ipc_ok,
                    report.init_sim_ok,
                    report.iommu_pt_ok,
                    report.attest_sim_ok,
                    report.crl_ok,
                    report.quote_ok,
                    report.enroll_ok,
                    report.ring0_sim_ok,
                    report.sched_ok,
                    report.timer_ok,
                    report.mmio_ok,
                    report.vcpu_ok,
                    report.verity_ok,
                    report.erofs_ok,
                    report.state_aead_ok,
                    report.tpm_log_ok,
                    report.vmm_check_ok,
                    report.vmm_plan_ok,
                    report.vfio_plan_ok,
                    report.vring_ok,
                    report.vsock_ok,
                    report.watchdog_ok,
                    report.membrane_ok,
                    report.migration_ok,
                    report.pairing_ok,
                    report.pe_uki_ok,
                    report.kv_pool_ok,
                    report.keywrap_ok,
                    report.audit_chain_ok,
                    report.policy_ok,
                    report.mesh_ok,
                    report.gui_vfio_ok,
                    report.proxy_airlock_ok,
                    report.scene_ok,
                    report.seccomp_ok,
                    report.snapshot_ok,
                    report.tile_ok,
                    report.breakglass_ok,
                    report.boot_entries_ok,
                    report.cgroup_ok,
                    report.rpc_sim_ok,
                    report.rpc_stream_ok,
                    report.viewport_vsock_ok,
                    report.viewport_rpc_ok
                )
            };
            (code, out)
        }
        "sim" => match run_mn0_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"ops_verified\":{},\"slots_tested\":{},\"generation_reuse_ok\":{},\"cascade_revocations\":{},\"reseed_barrier_enforced\":{},\"tlv_entries_walked\":{},\"all_passed\":{}}}",
                        report.ops_verified,
                        report.slots_tested,
                        report.generation_reuse_ok,
                        report.cascade_revocations,
                        report.reseed_barrier_enforced,
                        report.tlv_entries_walked,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn sim | ops={}/12 | slots={} | cascade={} | tlv={} | all_passed={}",
                        report.ops_verified,
                        report.slots_tested,
                        report.cascade_revocations,
                        report.tlv_entries_walked,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn sim failed: {err:?}")),
        },
        "init-sim" => match run_mn1_init_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"pcr11_locked_on_error\":{},\"pcr11_locked_on_tpm_fault\":{},\"rollback_detected\":{},\"ab_rollback_verified\":{},\"seed_rejects_secrets\":{},\"breakglass_ttl_enforced\":{},\"all_passed\":{}}}",
                        report.pcr11_locked_on_error,
                        report.pcr11_locked_on_tpm_fault,
                        report.rollback_detected,
                        report.ab_rollback_verified,
                        report.seed_rejects_secrets,
                        report.breakglass_ttl_enforced,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn init-sim | pcr11_err={} | pcr11_fault={} | rollback={} | ab={} | seed={} | ttl={} | all_passed={}",
                        report.pcr11_locked_on_error,
                        report.pcr11_locked_on_tpm_fault,
                        report.rollback_detected,
                        report.ab_rollback_verified,
                        report.seed_rejects_secrets,
                        report.breakglass_ttl_enforced,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn init-sim failed: {err:?}")),
        },
        "qcache-check" => match run_quote_cache_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"insert_hit_and_ttl_expiry_ok\":{},\"clock_rollback_and_ttl_cap_rejected\":{},\"crl_epoch_advance_evicts_stale_entries\":{},\"peer_revocation_and_tier_ratchet_enforced\":{},\"deterministic_eviction_and_header_codec_ok\":{},\"all_passed\":{}}}",
                        report.insert_hit_and_ttl_expiry_ok,
                        report.clock_rollback_and_ttl_cap_rejected,
                        report.crl_epoch_advance_evicts_stale_entries,
                        report.peer_revocation_and_tier_ratchet_enforced,
                        report.deterministic_eviction_and_header_codec_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn qcache-check | hit_ttl={} | clk_cap={} | crl_evict={} | rev_tier={} | evict_hdr={} | all_passed={}",
                        report.insert_hit_and_ttl_expiry_ok,
                        report.clock_rollback_and_ttl_cap_rejected,
                        report.crl_epoch_advance_evicts_stale_entries,
                        report.peer_revocation_and_tier_ratchet_enforced,
                        report.deterministic_eviction_and_header_codec_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn qcache-check failed: {err:?}")),
        },
        "rng-check" => match run_virtio_rng_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"header_codec_and_normal_read_ok\":{},\"fork_epoch_blocks_read_until_reseed\":{},\"fork_branches_diverge_after_reseed\":{},\"token_bucket_throttles_flood_and_refills\":{},\"oversize_zero_and_clock_rollback_rejected\":{},\"all_passed\":{}}}",
                        report.header_codec_and_normal_read_ok,
                        report.fork_epoch_blocks_read_until_reseed,
                        report.fork_branches_diverge_after_reseed,
                        report.token_bucket_throttles_flood_and_refills,
                        report.oversize_zero_and_clock_rollback_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn rng-check | hdr_read={} | fork_gate={} | diverge={} | throttle={} | bounds_clk={} | all_passed={}",
                        report.header_codec_and_normal_read_ok,
                        report.fork_epoch_blocks_read_until_reseed,
                        report.fork_branches_diverge_after_reseed,
                        report.token_bucket_throttles_flood_and_refills,
                        report.oversize_zero_and_clock_rollback_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn rng-check failed: {err:?}")),
        },
        "quota-check" => match run_quota_ledger_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"register_charge_and_release_ok\":{},\"epoch_reset_preserves_resident_frames_ok\":{},\"ceiling_tighten_and_widen_rejected_ok\":{},\"repeated_overage_quarantines_without_sibling_impact\":{},\"reclaim_and_header_codec_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.register_charge_and_release_ok,
                        report.epoch_reset_preserves_resident_frames_ok,
                        report.ceiling_tighten_and_widen_rejected_ok,
                        report.repeated_overage_quarantines_without_sibling_impact,
                        report.reclaim_and_header_codec_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn quota-check | charge_rel={} | epoch={} | tighten={} | quarantine={} | reclaim_hdr={} | no_std={} | all_passed={}",
                        report.register_charge_and_release_ok,
                        report.epoch_reset_preserves_resident_frames_ok,
                        report.ceiling_tighten_and_widen_rejected_ok,
                        report.repeated_overage_quarantines_without_sibling_impact,
                        report.reclaim_and_header_codec_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn quota-check failed: {err:?}")),
        },
        "sb-check" => match run_secureboot_db_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"esl_codec_round_trip_ok\":{},\"weak_sha1_and_malformed_esl_rejected\":{},\"setup_mode_and_missing_pk_rejected\":{},\"dbx_overrides_db_for_image_and_signer\":{},\"dbx_monotonic_revocation_enforced\":{},\"all_passed\":{}}}",
                        report.esl_codec_round_trip_ok,
                        report.weak_sha1_and_malformed_esl_rejected,
                        report.setup_mode_and_missing_pk_rejected,
                        report.dbx_overrides_db_for_image_and_signer,
                        report.dbx_monotonic_revocation_enforced,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn sb-check | esl_rt={} | weak_esl={} | lock={} | dbx_override={} | dbx_mono={} | all_passed={}",
                        report.esl_codec_round_trip_ok,
                        report.weak_sha1_and_malformed_esl_rejected,
                        report.setup_mode_and_missing_pk_rejected,
                        report.dbx_overrides_db_for_image_and_signer,
                        report.dbx_monotonic_revocation_enforced,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn sb-check failed: {err:?}")),
        },
        "apic-check" => match run_mn3_apic_timer_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"tsc_deadline_fire_and_eoi_ok\":{},\"mode_switch_disarms_and_irq_coalescing_ok\":{},\"reserved_vector_mode_and_ro_wo_rejected\":{},\"nonzero_spurious_eoi_and_tsc_rollback_rejected\":{},\"repeated_faults_quarantine_without_sibling_impact\":{},\"header_codec_verified_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.tsc_deadline_fire_and_eoi_ok,
                        report.mode_switch_disarms_and_irq_coalescing_ok,
                        report.reserved_vector_mode_and_ro_wo_rejected,
                        report.nonzero_spurious_eoi_and_tsc_rollback_rejected,
                        report.repeated_faults_quarantine_without_sibling_impact,
                        report.header_codec_verified_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn apic-check | fire_eoi={} | mode_irr={} | resv_rowo={} | eoi_tsc={} | quarantine={} | hdr={} | no_std={} | all_passed={}",
                        report.tsc_deadline_fire_and_eoi_ok,
                        report.mode_switch_disarms_and_irq_coalescing_ok,
                        report.reserved_vector_mode_and_ro_wo_rejected,
                        report.nonzero_spurious_eoi_and_tsc_rollback_rejected,
                        report.repeated_faults_quarantine_without_sibling_impact,
                        report.header_codec_verified_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn apic-check failed: {err:?}")),
        },
        "console-check" => match run_virtio_console_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"control_codec_and_port_lifecycle_ok\":{},\"ansi_bidi_and_ctrl_sanitized_ok\":{},\"invalid_utf8_and_oversize_rejected\":{},\"per_port_flood_throttled_without_sibling_impact\":{},\"vmgenid_fences_stale_epoch_and_header_codec_ok\":{},\"all_passed\":{}}}",
                        report.control_codec_and_port_lifecycle_ok,
                        report.ansi_bidi_and_ctrl_sanitized_ok,
                        report.invalid_utf8_and_oversize_rejected,
                        report.per_port_flood_throttled_without_sibling_impact,
                        report.vmgenid_fences_stale_epoch_and_header_codec_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn console-check | ctrl_ports={} | sanitize={} | utf8_size={} | flood={} | vmgenid_hdr={} | all_passed={}",
                        report.control_codec_and_port_lifecycle_ok,
                        report.ansi_bidi_and_ctrl_sanitized_ok,
                        report.invalid_utf8_and_oversize_rejected,
                        report.per_port_flood_throttled_without_sibling_impact,
                        report.vmgenid_fences_stale_epoch_and_header_codec_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn console-check failed: {err:?}")),
        },
        "eat-check" => match run_eat_claims_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"sign_verify_and_cbor_round_trip_ok\":{},\"secboot_false_and_debug_enabled_rejected\":{},\"nonce_aud_profile_and_aad_mismatch_rejected\":{},\"ttl_expiry_and_not_yet_valid_rejected\":{},\"unsorted_keys_bad_ueid_and_trailing_bytes_rejected\":{},\"all_passed\":{}}}",
                        report.sign_verify_and_cbor_round_trip_ok,
                        report.secboot_false_and_debug_enabled_rejected,
                        report.nonce_aud_profile_and_aad_mismatch_rejected,
                        report.ttl_expiry_and_not_yet_valid_rejected,
                        report.unsorted_keys_bad_ueid_and_trailing_bytes_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn eat-check | rt_ver={} | sb_dbg={} | bind={} | ttl={} | cbor={} | all_passed={}",
                        report.sign_verify_and_cbor_round_trip_ok,
                        report.secboot_false_and_debug_enabled_rejected,
                        report.nonce_aud_profile_and_aad_mismatch_rejected,
                        report.ttl_expiry_and_not_yet_valid_rejected,
                        report.unsorted_keys_bad_ueid_and_trailing_bytes_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn eat-check failed: {err:?}")),
        },
        "luks-check" => match run_luks2_header_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"encode_decode_and_sha256_csum_ok\":{},\"single_bit_tamper_and_reserved_bytes_rejected\":{},\"weak_cipher_sector_and_kdf_rejected\":{},\"dual_header_torn_write_recovery_ok\":{},\"seqid_rollback_and_uuid_mismatch_rejected\":{},\"all_passed\":{}}}",
                        report.encode_decode_and_sha256_csum_ok,
                        report.single_bit_tamper_and_reserved_bytes_rejected,
                        report.weak_cipher_sector_and_kdf_rejected,
                        report.dual_header_torn_write_recovery_ok,
                        report.seqid_rollback_and_uuid_mismatch_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn luks-check | csum_rt={} | tamper_resv={} | policy={} | torn_rec={} | rollback_uuid={} | all_passed={}",
                        report.encode_decode_and_sha256_csum_ok,
                        report.single_bit_tamper_and_reserved_bytes_rejected,
                        report.weak_cipher_sector_and_kdf_rejected,
                        report.dual_header_torn_write_recovery_ok,
                        report.seqid_rollback_and_uuid_mismatch_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn luks-check failed: {err:?}")),
        },
        "cpuid-check" => match run_mn3_cpuid_filter_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"nested_virt_tsx_sgx_stripped_ok\":{},\"hv_signature_and_virtual_apic_id_isolated_ok\":{},\"missing_host_mitigation_fails_closed_ok\":{},\"forbidden_leaf_probes_quarantine_without_sibling_impact\":{},\"header_codec_verified_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.nested_virt_tsx_sgx_stripped_ok,
                        report.hv_signature_and_virtual_apic_id_isolated_ok,
                        report.missing_host_mitigation_fails_closed_ok,
                        report.forbidden_leaf_probes_quarantine_without_sibling_impact,
                        report.header_codec_verified_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn cpuid-check | stripped={} | hv_iso={} | host_mit={} | quarantine={} | hdr={} | no_std={} | all_passed={}",
                        report.nested_virt_tsx_sgx_stripped_ok,
                        report.hv_signature_and_virtual_apic_id_isolated_ok,
                        report.missing_host_mitigation_fails_closed_ok,
                        report.forbidden_leaf_probes_quarantine_without_sibling_impact,
                        report.header_codec_verified_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn cpuid-check failed: {err:?}")),
        },
        "fs-check" => match run_virtio_fs_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"fuse_header_codec_and_lookup_read_ok\":{},\"traversal_symlink_and_mknod_blocked\":{},\"read_only_mount_blocks_all_mutations\":{},\"writable_cow_enforces_dirty_budget_and_unlink_ok\":{},\"vmgenid_replay_and_header_codec_ok\":{},\"all_passed\":{}}}",
                        report.fuse_header_codec_and_lookup_read_ok,
                        report.traversal_symlink_and_mknod_blocked,
                        report.read_only_mount_blocks_all_mutations,
                        report.writable_cow_enforces_dirty_budget_and_unlink_ok,
                        report.vmgenid_replay_and_header_codec_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn fs-check | fuse_rd={} | jail={} | ro_block={} | cow_budget={} | vmgenid_hdr={} | all_passed={}",
                        report.fuse_header_codec_and_lookup_read_ok,
                        report.traversal_symlink_and_mknod_blocked,
                        report.read_only_mount_blocks_all_mutations,
                        report.writable_cow_enforces_dirty_budget_and_unlink_ok,
                        report.vmgenid_replay_and_header_codec_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn fs-check failed: {err:?}")),
        },
        "envelope-check" => match run_envelope_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"encode_decode_and_blake3_verify_ok\":{},\"payload_header_and_aad_tamper_rejected\":{},\"non_canonical_and_indefinite_cbor_rejected\":{},\"unprotected_alg_and_weak_alg_rejected\":{},\"mac_input_deterministic_ok\":{},\"all_passed\":{}}}",
                        report.encode_decode_and_blake3_verify_ok,
                        report.payload_header_and_aad_tamper_rejected,
                        report.non_canonical_and_indefinite_cbor_rejected,
                        report.unprotected_alg_and_weak_alg_rejected,
                        report.mac_input_deterministic_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn envelope-check | rt_ver={} | tamper={} | cbor={} | alg={} | mac_input={} | all_passed={}",
                        report.encode_decode_and_blake3_verify_ok,
                        report.payload_header_and_aad_tamper_rejected,
                        report.non_canonical_and_indefinite_cbor_rejected,
                        report.unprotected_alg_and_weak_alg_rejected,
                        report.mac_input_deterministic_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn envelope-check failed: {err:?}")),
        },
        "msr-check" => match run_mn3_msr_filter_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"allowed_rw_and_domain_isolation_ok\":{},\"vmx_debug_and_unlisted_msrs_denied\":{},\"spec_ctrl_and_efer_downgrade_blocked\":{},\"non_canonical_and_bad_pat_rejected\":{},\"repeated_violations_quarantine_domain_without_sibling_impact\":{},\"header_codec_verified_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.allowed_rw_and_domain_isolation_ok,
                        report.vmx_debug_and_unlisted_msrs_denied,
                        report.spec_ctrl_and_efer_downgrade_blocked,
                        report.non_canonical_and_bad_pat_rejected,
                        report.repeated_violations_quarantine_domain_without_sibling_impact,
                        report.header_codec_verified_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn msr-check | rw_iso={} | deny={} | mit_efer={} | canon_pat={} | quar={} | hdr={} | no_std={} | all_passed={}",
                        report.allowed_rw_and_domain_isolation_ok,
                        report.vmx_debug_and_unlisted_msrs_denied,
                        report.spec_ctrl_and_efer_downgrade_blocked,
                        report.non_canonical_and_bad_pat_rejected,
                        report.repeated_violations_quarantine_domain_without_sibling_impact,
                        report.header_codec_verified_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn msr-check failed: {err:?}")),
        },
        "balloon-check" => match run_virtio_balloon_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"inflate_deflate_and_header_codec_ok\":{},\"target_above_safe_floor_rejected\":{},\"rogue_deflate_below_host_target_blocked\":{},\"duplicate_oob_and_uninflated_pfn_rejected\":{},\"fork_epoch_fences_stale_free_page_hints\":{},\"all_passed\":{}}}",
                        report.inflate_deflate_and_header_codec_ok,
                        report.target_above_safe_floor_rejected,
                        report.rogue_deflate_below_host_target_blocked,
                        report.duplicate_oob_and_uninflated_pfn_rejected,
                        report.fork_epoch_fences_stale_free_page_hints,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn balloon-check | codec={} | floor={} | def_tgt={} | pfn={} | hint_ep={} | all_passed={}",
                        report.inflate_deflate_and_header_codec_ok,
                        report.target_above_safe_floor_rejected,
                        report.rogue_deflate_below_host_target_blocked,
                        report.duplicate_oob_and_uninflated_pfn_rejected,
                        report.fork_epoch_fences_stale_free_page_hints,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn balloon-check failed: {err:?}")),
        },
        "sysctl-check" => match run_sysctl_policy_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"hardened_profile_validates_and_hashes_ok\":{},\"duplicate_last_wins_override_rejected\":{},\"missing_and_weakened_hardening_rejected\":{},\"core_pattern_pipe_and_modprobe_helper_rejected\":{},\"traversal_key_and_bidi_char_rejected\":{},\"all_passed\":{}}}",
                        report.hardened_profile_validates_and_hashes_ok,
                        report.duplicate_last_wins_override_rejected,
                        report.missing_and_weakened_hardening_rejected,
                        report.core_pattern_pipe_and_modprobe_helper_rejected,
                        report.traversal_key_and_bidi_char_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn sysctl-check | hash={} | dup={} | req={} | pipe_mod={} | key_bidi={} | all_passed={}",
                        report.hardened_profile_validates_and_hashes_ok,
                        report.duplicate_last_wins_override_rejected,
                        report.missing_and_weakened_hardening_rejected,
                        report.core_pattern_pipe_and_modprobe_helper_rejected,
                        report.traversal_key_and_bidi_char_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn sysctl-check failed: {err:?}")),
        },
        "pci-check" => match run_mn3_pci_ecam_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"owner_read_and_cap_walk_ok\":{},\"cross_domain_bdf_access_blocked\":{},\"bus_master_blocked_until_iommu_armed\":{},\"ro_register_and_bad_bar_write_rejected\":{},\"repeated_violations_quarantine_domain_and_clear_bme\":{},\"header_codec_and_flr_reset_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.owner_read_and_cap_walk_ok,
                        report.cross_domain_bdf_access_blocked,
                        report.bus_master_blocked_until_iommu_armed,
                        report.ro_register_and_bad_bar_write_rejected,
                        report.repeated_violations_quarantine_domain_and_clear_bme,
                        report.header_codec_and_flr_reset_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn pci-check | read_cap={} | cross={} | bme_iommu={} | ro_bar={} | quar_bme={} | hdr_flr={} | no_std={} | all_passed={}",
                        report.owner_read_and_cap_walk_ok,
                        report.cross_domain_bdf_access_blocked,
                        report.bus_master_blocked_until_iommu_armed,
                        report.ro_register_and_bad_bar_write_rejected,
                        report.repeated_violations_quarantine_domain_and_clear_bme,
                        report.header_codec_and_flr_reset_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn pci-check failed: {err:?}")),
        },
        "token-check" => match run_attest_token_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"mint_encode_decode_and_verify_ok\":{},\"tamper_channel_swap_and_audience_mismatch_rejected\":{},\"attenuation_narrows_and_blocks_escalation_ok\":{},\"expiry_crl_epoch_and_revocation_enforced\":{},\"key_rotation_and_mte_hw_cap_orthogonality_ok\":{},\"all_passed\":{}}}",
                        report.mint_encode_decode_and_verify_ok,
                        report.tamper_channel_swap_and_audience_mismatch_rejected,
                        report.attenuation_narrows_and_blocks_escalation_ok,
                        report.expiry_crl_epoch_and_revocation_enforced,
                        report.key_rotation_and_mte_hw_cap_orthogonality_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn token-check | mint_ver={} | ch_aud={} | atten={} | exp_crl_rev={} | rot_mte={} | all_passed={}",
                        report.mint_encode_decode_and_verify_ok,
                        report.tamper_channel_swap_and_audience_mismatch_rejected,
                        report.attenuation_narrows_and_blocks_escalation_ok,
                        report.expiry_crl_epoch_and_revocation_enforced,
                        report.key_rotation_and_mte_hw_cap_orthogonality_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn token-check failed: {err:?}")),
        },
        "cap-audit-check" => match run_cap_audit_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"append_and_sha256_chain_verify_ok\":{},\"single_bit_record_tamper_rejected\":{},\"clock_rollback_and_post_seal_append_rejected\":{},\"ring_wrap_preserves_anchor_chain_ok\":{},\"wire_record_and_header_codec_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.append_and_sha256_chain_verify_ok,
                        report.single_bit_record_tamper_rejected,
                        report.clock_rollback_and_post_seal_append_rejected,
                        report.ring_wrap_preserves_anchor_chain_ok,
                        report.wire_record_and_header_codec_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn cap-audit-check | chain={} | tamper={} | clk_seal={} | wrap={} | codec={} | no_std={} | all_passed={}",
                        report.append_and_sha256_chain_verify_ok,
                        report.single_bit_record_tamper_rejected,
                        report.clock_rollback_and_post_seal_append_rejected,
                        report.ring_wrap_preserves_anchor_chain_ok,
                        report.wire_record_and_header_codec_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn cap-audit-check failed: {err:?}")),
        },
        "cmdline-check" => match run_cmdline_policy_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"hardened_cmdline_validates_and_canonicalizes_ok\":{},\"shell_and_debug_escapes_rejected\":{},\"last_wins_override_and_rw_rejected\":{},\"missing_mandatory_hardening_rejected\":{},\"bidi_ctrl_and_unclosed_quote_rejected\":{},\"all_passed\":{}}}",
                        report.hardened_cmdline_validates_and_canonicalizes_ok,
                        report.shell_and_debug_escapes_rejected,
                        report.last_wins_override_and_rw_rejected,
                        report.missing_mandatory_hardening_rejected,
                        report.bidi_ctrl_and_unclosed_quote_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn cmdline-check | canon={} | esc={} | ovr_rw={} | req={} | bidi_q={} | all_passed={}",
                        report.hardened_cmdline_validates_and_canonicalizes_ok,
                        report.shell_and_debug_escapes_rejected,
                        report.last_wins_override_and_rw_rejected,
                        report.missing_mandatory_hardening_rejected,
                        report.bidi_ctrl_and_unclosed_quote_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn cmdline-check failed: {err:?}")),
        },
        "cpio-check" => match run_initrd_cpio_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"encode_decode_reproducible_ok\":{},\"traversal_and_unsorted_rejected\":{},\"suid_symlink_and_nonzero_uid_rejected\":{},\"padding_tamper_and_trailing_garbage_rejected\":{},\"missing_init_executable_rejected\":{},\"all_passed\":{}}}",
                        report.encode_decode_reproducible_ok,
                        report.traversal_and_unsorted_rejected,
                        report.suid_symlink_and_nonzero_uid_rejected,
                        report.padding_tamper_and_trailing_garbage_rejected,
                        report.missing_init_executable_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn cpio-check | rt={} | trav_sort={} | suid_sym_uid={} | pad_trail={} | init_exec={} | all_passed={}",
                        report.encode_decode_reproducible_ok,
                        report.traversal_and_unsorted_rejected,
                        report.suid_symlink_and_nonzero_uid_rejected,
                        report.padding_tamper_and_trailing_garbage_rejected,
                        report.missing_init_executable_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn cpio-check failed: {err:?}")),
        },
        "dmar-check" => match run_mn3_acpi_dmar_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"encode_parse_and_checksum_ok\":{},\"checksum_and_reserved_tamper_rejected\":{},\"missing_intr_remap_and_x2apic_opt_out_rejected\":{},\"unaligned_drhd_and_missing_include_all_rejected\":{},\"rmrr_overlap_with_drhd_mmio_rejected\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.encode_parse_and_checksum_ok,
                        report.checksum_and_reserved_tamper_rejected,
                        report.missing_intr_remap_and_x2apic_opt_out_rejected,
                        report.unaligned_drhd_and_missing_include_all_rejected,
                        report.rmrr_overlap_with_drhd_mmio_rejected,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn dmar-check | rt_sum={} | tamper={} | ir_x2apic={} | drhd={} | rmrr_ovl={} | no_std={} | all_passed={}",
                        report.encode_parse_and_checksum_ok,
                        report.checksum_and_reserved_tamper_rejected,
                        report.missing_intr_remap_and_x2apic_opt_out_rejected,
                        report.unaligned_drhd_and_missing_include_all_rejected,
                        report.rmrr_overlap_with_drhd_mmio_rejected,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn dmar-check failed: {err:?}")),
        },
        "cert-check" => match run_cert_chain_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"der_codec_and_ber_malleability_rejected_ok\":{},\"three_level_chain_verified_ok\":{},\"non_ca_issuer_and_path_len_enforced\":{},\"expired_and_untrusted_root_rejected\":{},\"intermediate_crl_revocation_cascades_ok\":{},\"all_passed\":{}}}",
                        report.der_codec_and_ber_malleability_rejected_ok,
                        report.three_level_chain_verified_ok,
                        report.non_ca_issuer_and_path_len_enforced,
                        report.expired_and_untrusted_root_rejected,
                        report.intermediate_crl_revocation_cascades_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn cert-check | der={} | chain={} | ca_path={} | exp_root={} | crl_cascade={} | all_passed={}",
                        report.der_codec_and_ber_malleability_rejected_ok,
                        report.three_level_chain_verified_ok,
                        report.non_ca_issuer_and_path_len_enforced,
                        report.expired_and_untrusted_root_rejected,
                        report.intermediate_crl_revocation_cascades_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn cert-check failed: {err:?}")),
        },
        "ring-check" => match run_cap_ring_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"header_codec_and_corrupt_index_rejected_ok\":{},\"fifo_and_u32_wrap_around_ok\":{},\"capability_rights_enforced\":{},\"backpressure_preserves_unread_slots_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.header_codec_and_corrupt_index_rejected_ok,
                        report.fifo_and_u32_wrap_around_ok,
                        report.capability_rights_enforced,
                        report.backpressure_preserves_unread_slots_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn ring-check | hdr={} | fifo_wrap={} | rights={} | backpressure={} | no_std={} | all_passed={}",
                        report.header_codec_and_corrupt_index_rejected_ok,
                        report.fifo_and_u32_wrap_around_ok,
                        report.capability_rights_enforced,
                        report.backpressure_preserves_unread_slots_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn ring-check failed: {err:?}")),
        },
        "gpt-check" => match run_gpt_layout_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"protective_mbr_and_gpt_round_trip_ok\":{},\"header_and_array_crc32_tamper_rejected\":{},\"overlap_and_unaligned_partition_rejected\":{},\"swap_and_writable_rootfs_rejected\":{},\"mandatory_ab_partitions_enforced\":{},\"all_passed\":{}}}",
                        report.protective_mbr_and_gpt_round_trip_ok,
                        report.header_and_array_crc32_tamper_rejected,
                        report.overlap_and_unaligned_partition_rejected,
                        report.swap_and_writable_rootfs_rejected,
                        report.mandatory_ab_partitions_enforced,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn gpt-check | rt={} | crc={} | ovl_align={} | swap_ro={} | mandatory={} | all_passed={}",
                        report.protective_mbr_and_gpt_round_trip_ok,
                        report.header_and_array_crc32_tamper_rejected,
                        report.overlap_and_unaligned_partition_rejected,
                        report.swap_and_writable_rootfs_rejected,
                        report.mandatory_ab_partitions_enforced,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn gpt-check failed: {err:?}")),
        },
        "irq-check" => match run_mn3_irq_router_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"msi_remap_and_priority_eoi_ok\":{},\"cross_domain_msi_spoof_blocked\":{},\"reserved_vector_and_duplicate_remap_rejected\":{},\"irq_storm_throttled_without_sibling_impact\":{},\"quarantine_masks_irt_and_purges_pending_irqs\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.msi_remap_and_priority_eoi_ok,
                        report.cross_domain_msi_spoof_blocked,
                        report.reserved_vector_and_duplicate_remap_rejected,
                        report.irq_storm_throttled_without_sibling_impact,
                        report.quarantine_masks_irt_and_purges_pending_irqs,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn irq-check | remap={} | spoof={} | vec_dup={} | storm={} | quarantine={} | no_std={} | all_passed={}",
                        report.msi_remap_and_priority_eoi_ok,
                        report.cross_domain_msi_spoof_blocked,
                        report.reserved_vector_and_duplicate_remap_rejected,
                        report.irq_storm_throttled_without_sibling_impact,
                        report.quarantine_masks_irt_and_purges_pending_irqs,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn irq-check failed: {err:?}")),
        },
        "ratchet-check" => match run_ratchet_session_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"bidirectional_encrypt_decrypt_round_trip_ok\":{},\"forward_secrecy_advances_chain_key_ok\":{},\"out_of_order_and_replay_window_enforced\":{},\"tamper_reflection_and_wrong_aad_rejected\":{},\"epoch_rekey_and_close_zeroize_ok\":{},\"all_passed\":{}}}",
                        report.bidirectional_encrypt_decrypt_round_trip_ok,
                        report.forward_secrecy_advances_chain_key_ok,
                        report.out_of_order_and_replay_window_enforced,
                        report.tamper_reflection_and_wrong_aad_rejected,
                        report.epoch_rekey_and_close_zeroize_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn ratchet-check | rt={} | fs={} | ooo_replay={} | tamper_refl={} | rekey_zero={} | all_passed={}",
                        report.bidirectional_encrypt_decrypt_round_trip_ok,
                        report.forward_secrecy_advances_chain_key_ok,
                        report.out_of_order_and_replay_window_enforced,
                        report.tamper_reflection_and_wrong_aad_rejected,
                        report.epoch_rekey_and_close_zeroize_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn ratchet-check failed: {err:?}")),
        },
        "uffd-check" => match run_uffd_pager_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"lazy_ro_and_cow_materialization_ok\":{},\"base_snapshot_immutability_verified\":{},\"dirty_ram_budget_and_oob_rejected\":{},\"reseed_barrier_and_stall_deadline_enforced\":{},\"sealed_branch_blocks_new_faults_ok\":{},\"all_passed\":{}}}",
                        report.lazy_ro_and_cow_materialization_ok,
                        report.base_snapshot_immutability_verified,
                        report.dirty_ram_budget_and_oob_rejected,
                        report.reseed_barrier_and_stall_deadline_enforced,
                        report.sealed_branch_blocks_new_faults_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn uffd-check | cow={} | base_imm={} | budget_oob={} | reseed_stall={} | sealed={} | all_passed={}",
                        report.lazy_ro_and_cow_materialization_ok,
                        report.base_snapshot_immutability_verified,
                        report.dirty_ram_budget_and_oob_rejected,
                        report.reseed_barrier_and_stall_deadline_enforced,
                        report.sealed_branch_blocks_new_faults_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn uffd-check failed: {err:?}")),
        },
        "vacuum-check" => match run_vacuum_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"sqlite3_present\":{},\"live_vacuum_into_ok\":{},\"slot_b_mutation_restored_ok\":{},\"tamper_rejected\":{},\"sqlite_header_enforced\":{},\"path_injection_rejected\":{},\"all_passed\":{}}}",
                        report.sqlite3_present,
                        report.live_vacuum_into_ok,
                        report.slot_b_mutation_restored_ok,
                        report.tamper_rejected,
                        report.sqlite_header_enforced,
                        report.path_injection_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn vacuum-check | sqlite3={} | live={} | restore={} | tamper={} | header={} | path={} | all_passed={}",
                        report.sqlite3_present,
                        report.live_vacuum_into_ok,
                        report.slot_b_mutation_restored_ok,
                        report.tamper_rejected,
                        report.sqlite_header_enforced,
                        report.path_injection_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn vacuum-check failed: {err:?}")),
        },
        "fc-launch" => {
            let execute = args.iter().any(|a| a == "--execute");
            let kernel = flag_value(args, "--kernel").map(Path::new);
            let rootfs = flag_value(args, "--rootfs").map(Path::new);
            let require_mandrh = args.iter().any(|a| a == "--require-mandrh");
            let result = if execute {
                let readiness = if require_mandrh {
                    GuestReadiness::Mandrh
                } else {
                    GuestReadiness::Generic
                };
                run_fc_launch_with_readiness(true, kernel, rootfs, readiness)
            } else if require_mandrh {
                return (2, "ERR: --require-mandrh requires --execute".to_owned());
            } else {
                Ok(run_fc_launch_conformance())
            };
            match result {
                Ok(report) => {
                    let code = if report.all_passed { 0 } else { 1 };
                    let boot_ms = report.boot_ms.map(|ms| ms.to_string());
                    let fc_version = report
                        .firecracker_version
                        .map(|(major, minor, patch)| format!("{major}.{minor}.{patch}"));
                    let out = if json {
                        format!(
                            "{{\"os_linux\":{},\"kvm_present\":{},\"userfaultfd_present\":{},\"firecracker_present\":{},\"firecracker_version_ok\":{},\"firecracker_version\":{},\"boot_ms\":{},\"launch_fail_closed\":{},\"launched\":{},\"guest_ready\":{},\"mandrh_marker_required\":{require_mandrh},\"uffd_restore_ok\":{},\"backend\":\"{}\",\"mn1_kvm_ready\":{},\"all_passed\":{}}}",
                            report.os_linux,
                            report.kvm_present,
                            report.userfaultfd_present,
                            report.firecracker_present,
                            report.firecracker_version_ok,
                            fc_version
                                .as_ref()
                                .map_or_else(|| "null".to_owned(), |v| format!("\"{v}\"")),
                            boot_ms.as_deref().unwrap_or("null"),
                            report.launch_fail_closed,
                            report.launched,
                            report.guest_ready,
                            report.uffd_restore_ok,
                            report.backend_name(),
                            report.mn1_kvm_ready,
                            report.all_passed
                        )
                    } else {
                        format!(
                            "OK: mn fc-launch | linux={} | kvm={} | uffd={} | fc={} | ver={} | fc_version={} | boot_ms={} | fail_closed={} | launched={} | guest_ready={} | kvm_ready={} | all_passed={}",
                            report.os_linux,
                            report.kvm_present,
                            report.userfaultfd_present,
                            report.firecracker_present,
                            report.firecracker_version_ok,
                            fc_version.as_deref().unwrap_or("none"),
                            boot_ms.as_deref().unwrap_or("none"),
                            report.launch_fail_closed,
                            report.launched,
                            report.guest_ready,
                            report.mn1_kvm_ready,
                            report.all_passed
                        )
                    };
                    (code, out)
                }
                Err(err) => (1, format!("ERR: mn fc-launch failed: {err:?}")),
            }
        }
        "tpm-live-check" => match run_tpm_live_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"tpmrm0_present\":{},\"tpm2_pcrread_present\":{},\"swtpm_present\":{},\"host_tpm_untouched\":{},\"software_lock_on_success\":{},\"software_lock_on_error\":{},\"software_lock_on_fault\":{},\"all_passed\":{}}}",
                        report.tpmrm0_present,
                        report.tpm2_pcrread_present,
                        report.swtpm_present,
                        report.host_tpm_untouched,
                        report.software_lock_on_success,
                        report.software_lock_on_error,
                        report.software_lock_on_fault,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn tpm-live-check | tpmrm0={} | tpm2={} | swtpm={} | untouched={} | success={} | error={} | fault={} | all_passed={}",
                        report.tpmrm0_present,
                        report.tpm2_pcrread_present,
                        report.swtpm_present,
                        report.host_tpm_untouched,
                        report.software_lock_on_success,
                        report.software_lock_on_error,
                        report.software_lock_on_fault,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn tpm-live-check failed: {err:?}")),
        },
        "swtpm-check" => {
            let report = run_swtpm_live_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"swtpm_present\":{},\"live_session_ok\":{},\"getrandom_ok\":{},\"pcr11_extend_ok\":{},\"pcr11_lock_separator_ok\":{},\"live_nv_ok\":{},\"nv_increment_ok\":{},\"host_tpm_untouched\":{},\"fail_closed\":{},\"all_passed\":{}}}",
                    report.swtpm_present,
                    report.live_session_ok,
                    report.getrandom_ok,
                    report.pcr11_extend_ok,
                    report.pcr11_lock_separator_ok,
                    report.live_nv_ok,
                    report.nv_increment_ok,
                    report.host_tpm_untouched,
                    report.fail_closed,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn swtpm-check | swtpm={} | live={} | random={} | extend={} | lock={} | nv={} | untouched={} | fail_closed={} | all_passed={}",
                    report.swtpm_present,
                    report.live_session_ok,
                    report.getrandom_ok,
                    report.pcr11_extend_ok,
                    report.pcr11_lock_separator_ok,
                    report.live_nv_ok,
                    report.host_tpm_untouched,
                    report.fail_closed,
                    report.all_passed
                )
            };
            (code, out)
        }
        "dm-live-check" => {
            let report = run_dm_live_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"os_linux\":{},\"cryptsetup_present\":{},\"integritysetup_present\":{},\"losetup_present\":{},\"root_capable\":{},\"live_integrity_ok\":{},\"tamper_rejected\":{},\"live_crypt_ok\":{},\"wrong_key_rejected\":{},\"live_stack_ok\":{},\"stack_tamper_rejected\":{},\"stack_wrong_key_rejected\":{},\"fail_closed\":{},\"all_passed\":{}}}",
                    report.os_linux,
                    report.cryptsetup_present,
                    report.integritysetup_present,
                    report.losetup_present,
                    report.root_capable,
                    report.live_integrity_ok,
                    report.tamper_rejected,
                    report.live_crypt_ok,
                    report.wrong_key_rejected,
                    report.live_stack_ok,
                    report.stack_tamper_rejected,
                    report.stack_wrong_key_rejected,
                    report.fail_closed,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn dm-live-check | linux={} | cryptsetup={} | integritysetup={} | losetup={} | root={} | integrity={} | tamper={} | crypt={} | wrong_key={} | stack={} | stack_tamper={} | stack_wrong_key={} | fail_closed={} | all_passed={}",
                    report.os_linux,
                    report.cryptsetup_present,
                    report.integritysetup_present,
                    report.losetup_present,
                    report.root_capable,
                    report.live_integrity_ok,
                    report.tamper_rejected,
                    report.live_crypt_ok,
                    report.wrong_key_rejected,
                    report.live_stack_ok,
                    report.stack_tamper_rejected,
                    report.stack_wrong_key_rejected,
                    report.fail_closed,
                    report.all_passed
                )
            };
            (code, out)
        }
        "prng-reseed-check" => {
            let report = run_prng_reseed_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"host_entropy_ok\":{},\"fork_blocks_until_reseed\":{},\"branches_diverge_after_reseed\":{},\"stale_epoch_rejected\":{},\"userspace_barriers_enforced\":{},\"identical_snapshot_clone_diverges\":{},\"all_passed\":{}}}",
                    report.host_entropy_ok,
                    report.fork_blocks_until_reseed,
                    report.branches_diverge_after_reseed,
                    report.stale_epoch_rejected,
                    report.userspace_barriers_enforced,
                    report.identical_snapshot_clone_diverges,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn prng-reseed-check | entropy={} | fork_block={} | diverge={} | stale={} | userspace={} | clone_diverge={} | all_passed={}",
                    report.host_entropy_ok,
                    report.fork_blocks_until_reseed,
                    report.branches_diverge_after_reseed,
                    report.stale_epoch_rejected,
                    report.userspace_barriers_enforced,
                    report.identical_snapshot_clone_diverges,
                    report.all_passed
                )
            };
            (code, out)
        }
        "mesh-live-check" => {
            let report = run_mesh_live_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"iroh_present\":{},\"vfio_present\":{},\"swtpm_present\":{},\"hardware_quote_verified\":{},\"mn2_hw_ready\":{},\"fail_closed\":{},\"all_passed\":{}}}",
                    report.iroh_present,
                    report.vfio_present,
                    report.swtpm_present,
                    report.hardware_quote_verified,
                    report.mn2_hw_ready,
                    report.fail_closed,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn mesh-live-check | iroh={} | vfio={} | swtpm={} | quote={} | hw_ready={} | fail_closed={} | all_passed={}",
                    report.iroh_present,
                    report.vfio_present,
                    report.swtpm_present,
                    report.hardware_quote_verified,
                    report.mn2_hw_ready,
                    report.fail_closed,
                    report.all_passed
                )
            };
            (code, out)
        }
        "cap-check" => match run_cap_table_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"mint_derive_and_attenuation_enforced\":{},\"escalation_and_depth_limit_rejected\":{},\"iterative_cascade_revocation_complete\":{},\"slot_reuse_blocks_stale_generation_handle\":{},\"snapshot_header_codec_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.mint_derive_and_attenuation_enforced,
                        report.escalation_and_depth_limit_rejected,
                        report.iterative_cascade_revocation_complete,
                        report.slot_reuse_blocks_stale_generation_handle,
                        report.snapshot_header_codec_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn cap-check | atten={} | esc_depth={} | cascade={} | stale_gen={} | hdr={} | no_std={} | all_passed={}",
                        report.mint_derive_and_attenuation_enforced,
                        report.escalation_and_depth_limit_rejected,
                        report.iterative_cascade_revocation_complete,
                        report.slot_reuse_blocks_stale_generation_handle,
                        report.snapshot_header_codec_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn cap-check failed: {err:?}")),
        },
        "sshsig-check" => match run_sshsig_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"armor_and_sshsig_v1_round_trip_ok\":{},\"signing_preimage_sha256_deterministic_ok\":{},\"weak_key_and_bad_namespace_rejected\":{},\"unknown_signer_and_tamper_rejected\":{},\"non_empty_reserved_and_bad_base64_rejected\":{},\"all_passed\":{}}}",
                        report.armor_and_sshsig_v1_round_trip_ok,
                        report.signing_preimage_sha256_deterministic_ok,
                        report.weak_key_and_bad_namespace_rejected,
                        report.unknown_signer_and_tamper_rejected,
                        report.non_empty_reserved_and_bad_base64_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn sshsig-check | armor={} | preimage={} | weak_ns={} | signer_tamper={} | res_b64={} | all_passed={}",
                        report.armor_and_sshsig_v1_round_trip_ok,
                        report.signing_preimage_sha256_deterministic_ok,
                        report.weak_key_and_bad_namespace_rejected,
                        report.unknown_signer_and_tamper_rejected,
                        report.non_empty_reserved_and_bad_base64_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn sshsig-check failed: {err:?}")),
        },
        "arena-check" => match run_mn3_mem_arena_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"alloc_free_and_disjoint_ownership_ok\":{},\"per_domain_quota_enforced\":{},\"scrub_on_free_prevents_cross_domain_leak\":{},\"wrong_domain_free_and_double_free_rejected\":{},\"reclaim_domain_scrubs_and_recovers_all_frames\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.alloc_free_and_disjoint_ownership_ok,
                        report.per_domain_quota_enforced,
                        report.scrub_on_free_prevents_cross_domain_leak,
                        report.wrong_domain_free_and_double_free_rejected,
                        report.reclaim_domain_scrubs_and_recovers_all_frames,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn arena-check | alloc={} | quota={} | scrub={} | own_dbl={} | reclaim={} | no_std={} | all_passed={}",
                        report.alloc_free_and_disjoint_ownership_ok,
                        report.per_domain_quota_enforced,
                        report.scrub_on_free_prevents_cross_domain_leak,
                        report.wrong_domain_free_and_double_free_rejected,
                        report.reclaim_domain_scrubs_and_recovers_all_frames,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn arena-check failed: {err:?}")),
        },
        "net-check" => match run_net_tap_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"eth_ipv4_codec_and_allowlisted_egress_ok\":{},\"airgap_mode_blocks_all_egress\":{},\"imds_rfc1918_and_loopback_blocked\":{},\"mac_ip_spoof_and_vlan_tag_rejected\":{},\"rate_limit_and_unlisted_port_blocked\":{},\"all_passed\":{}}}",
                        report.eth_ipv4_codec_and_allowlisted_egress_ok,
                        report.airgap_mode_blocks_all_egress,
                        report.imds_rfc1918_and_loopback_blocked,
                        report.mac_ip_spoof_and_vlan_tag_rejected,
                        report.rate_limit_and_unlisted_port_blocked,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn net-check | eth={} | airgap={} | priv_imds={} | spoof_vlan={} | rate_port={} | all_passed={}",
                        report.eth_ipv4_codec_and_allowlisted_egress_ok,
                        report.airgap_mode_blocks_all_egress,
                        report.imds_rfc1918_and_loopback_blocked,
                        report.mac_ip_spoof_and_vlan_tag_rejected,
                        report.rate_limit_and_unlisted_port_blocked,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn net-check failed: {err:?}")),
        },
        "nv-check" => match run_nv_counter_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"nv_record_codec_and_increment_ok\":{},\"write_lock_blocks_post_boot_increment\":{},\"handle_range_and_overflow_guarded\":{},\"dual_slot_torn_write_recovery_ok\":{},\"disk_behind_tpm_rollback_rejected\":{},\"all_passed\":{}}}",
                        report.nv_record_codec_and_increment_ok,
                        report.write_lock_blocks_post_boot_increment,
                        report.handle_range_and_overflow_guarded,
                        report.dual_slot_torn_write_recovery_ok,
                        report.disk_behind_tpm_rollback_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn nv-check | codec_inc={} | wlock={} | range_ovf={} | torn_rec={} | rollback={} | all_passed={}",
                        report.nv_record_codec_and_increment_ok,
                        report.write_lock_blocks_post_boot_increment,
                        report.handle_range_and_overflow_guarded,
                        report.dual_slot_torn_write_recovery_ok,
                        report.disk_behind_tpm_rollback_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn nv-check failed: {err:?}")),
        },
        "tcb-check" => match run_tcb_policy_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"all_three_vendors_pass_at_floor_ok\":{},\"single_component_ucode_downgrade_rejected\":{},\"debug_and_smt_policy_enforced\":{},\"monotonic_floor_ratchet_blocks_relaxation\":{},\"wire_codec_round_trip_and_tamper_rejected\":{},\"all_passed\":{}}}",
                        report.all_three_vendors_pass_at_floor_ok,
                        report.single_component_ucode_downgrade_rejected,
                        report.debug_and_smt_policy_enforced,
                        report.monotonic_floor_ratchet_blocks_relaxation,
                        report.wire_codec_round_trip_and_tamper_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn tcb-check | vendors={} | ucode_svn={} | dbg_smt={} | ratchet={} | wire={} | all_passed={}",
                        report.all_three_vendors_pass_at_floor_ok,
                        report.single_component_ucode_downgrade_rejected,
                        report.debug_and_smt_policy_enforced,
                        report.monotonic_floor_ratchet_blocks_relaxation,
                        report.wire_codec_round_trip_and_tamper_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn tcb-check failed: {err:?}")),
        },
        "blk-check" => match run_virtio_blk_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"req_header_codec_and_reserved_check_ok\":{},\"read_only_device_blocks_write_and_discard\":{},\"cow_overlay_writes_preserve_base_sectors\":{},\"dirty_sector_budget_and_oob_rejected\":{},\"flush_and_alignment_rules_enforced\":{},\"all_passed\":{}}}",
                        report.req_header_codec_and_reserved_check_ok,
                        report.read_only_device_blocks_write_and_discard,
                        report.cow_overlay_writes_preserve_base_sectors,
                        report.dirty_sector_budget_and_oob_rejected,
                        report.flush_and_alignment_rules_enforced,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn blk-check | hdr={} | ro={} | cow={} | budget_oob={} | flush_align={} | all_passed={}",
                        report.req_header_codec_and_reserved_check_ok,
                        report.read_only_device_blocks_write_and_discard,
                        report.cow_overlay_writes_preserve_base_sectors,
                        report.dirty_sector_budget_and_oob_rejected,
                        report.flush_and_alignment_rules_enforced,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn blk-check failed: {err:?}")),
        },
        "uart-check" => match run_mn3_uart_console_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"thr_line_framing_and_lsr_ready_ok\":{},\"ansi_escape_and_ctrl_injection_sanitized\":{},\"dlab_register_tamper_blocked\":{},\"domain_flood_throttled_without_sibling_loss\":{},\"quarantine_seals_tx_and_preserves_audit_lines\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.thr_line_framing_and_lsr_ready_ok,
                        report.ansi_escape_and_ctrl_injection_sanitized,
                        report.dlab_register_tamper_blocked,
                        report.domain_flood_throttled_without_sibling_loss,
                        report.quarantine_seals_tx_and_preserves_audit_lines,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn uart-check | thr_lsr={} | sanitize={} | dlab={} | flood={} | quarantine={} | no_std={} | all_passed={}",
                        report.thr_line_framing_and_lsr_ready_ok,
                        report.ansi_escape_and_ctrl_injection_sanitized,
                        report.dlab_register_tamper_blocked,
                        report.domain_flood_throttled_without_sibling_loss,
                        report.quarantine_seals_tx_and_preserves_audit_lines,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn uart-check failed: {err:?}")),
        },
        "boot-check" => match run_boot_entries_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"filename_codec_round_trip_ok\":{},\"trial_exhaustion_falls_back_to_blessed_slot\":{},\"bless_strips_trial_counter_ok\":{},\"hardened_loader_conf_enforced\":{},\"traversal_and_editor_yes_rejected\":{},\"all_passed\":{}}}",
                        report.filename_codec_round_trip_ok,
                        report.trial_exhaustion_falls_back_to_blessed_slot,
                        report.bless_strips_trial_counter_ok,
                        report.hardened_loader_conf_enforced,
                        report.traversal_and_editor_yes_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn boot-check | codec={} | fallback={} | bless={} | loader={} | reject={} | all_passed={}",
                        report.filename_codec_round_trip_ok,
                        report.trial_exhaustion_falls_back_to_blessed_slot,
                        report.bless_strips_trial_counter_ok,
                        report.hardened_loader_conf_enforced,
                        report.traversal_and_editor_yes_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn boot-check failed: {err:?}")),
        },
        "cgroup-check" => match run_cgroup_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"budget_derivation_and_round_trip_ok\":{},\"swap_and_unbounded_max_rejected\":{},\"traversal_compartment_id_rejected\":{},\"memory_high_and_pids_bounds_enforced\":{},\"all_passed\":{}}}",
                        report.budget_derivation_and_round_trip_ok,
                        report.swap_and_unbounded_max_rejected,
                        report.traversal_compartment_id_rejected,
                        report.memory_high_and_pids_bounds_enforced,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn cgroup-check | derive={} | swap_max={} | id={} | mem_pids={} | all_passed={}",
                        report.budget_derivation_and_round_trip_ok,
                        report.swap_and_unbounded_max_rejected,
                        report.traversal_compartment_id_rejected,
                        report.memory_high_and_pids_bounds_enforced,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn cgroup-check failed: {err:?}")),
        },
        "enroll-check" => match run_pairing_transcript_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"transcript_and_key_schedule_ok\":{},\"mutual_confirmation_establishes_shared_key\":{},\"reflection_attack_rejected\":{},\"identity_swap_changes_transcript_and_sas\":{},\"zero_share_and_bad_context_rejected\":{},\"all_passed\":{}}}",
                        report.transcript_and_key_schedule_ok,
                        report.mutual_confirmation_establishes_shared_key,
                        report.reflection_attack_rejected,
                        report.identity_swap_changes_transcript_and_sas,
                        report.zero_share_and_bad_context_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn enroll-check | tt={} | k_shared={} | reflect={} | swap={} | zero_ctx={} | all_passed={}",
                        report.transcript_and_key_schedule_ok,
                        report.mutual_confirmation_establishes_shared_key,
                        report.reflection_attack_rejected,
                        report.identity_swap_changes_transcript_and_sas,
                        report.zero_share_and_bad_context_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn enroll-check failed: {err:?}")),
        },
        "timer-check" => match run_mn3_timer_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"virtual_offset_and_coarsening_enforced\":{},\"clock_rollback_rejected\":{},\"deterministic_deadline_ordering_ok\":{},\"cross_compartment_cancel_blocked\":{},\"quarantine_purges_armed_timers_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.virtual_offset_and_coarsening_enforced,
                        report.clock_rollback_rejected,
                        report.deterministic_deadline_ordering_ok,
                        report.cross_compartment_cancel_blocked,
                        report.quarantine_purges_armed_timers_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn timer-check | offset_coarse={} | rollback={} | order={} | cancel={} | purge={} | no_std={} | all_passed={}",
                        report.virtual_offset_and_coarsening_enforced,
                        report.clock_rollback_rejected,
                        report.deterministic_deadline_ordering_ok,
                        report.cross_compartment_cancel_blocked,
                        report.quarantine_purges_armed_timers_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn timer-check failed: {err:?}")),
        },
        "pe-uki-check" => match run_pe_uki_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"assemble_and_verify_round_trip_ok\":{},\"authenticode_ignores_checksum_and_detects_tamper\":{},\"wx_section_rejected\":{},\"forbidden_debug_cmdline_rejected\":{},\"missing_mandatory_section_rejected\":{},\"all_passed\":{}}}",
                        report.assemble_and_verify_round_trip_ok,
                        report.authenticode_ignores_checksum_and_detects_tamper,
                        report.wx_section_rejected,
                        report.forbidden_debug_cmdline_rejected,
                        report.missing_mandatory_section_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn pe-uki-check | asm_rt={} | auth_sha256={} | wx={} | cmd={} | sec={} | all_passed={}",
                        report.assemble_and_verify_round_trip_ok,
                        report.authenticode_ignores_checksum_and_detects_tamper,
                        report.wx_section_rejected,
                        report.forbidden_debug_cmdline_rejected,
                        report.missing_mandatory_section_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn pe-uki-check failed: {err:?}")),
        },
        "vring-check" => match run_virtio_ring_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"desc_codec_and_valid_chain_ok\":{},\"cyclic_descriptor_loop_blocked\":{},\"read_after_write_order_blocked\":{},\"oob_dma_and_indirect_blocked\":{},\"avail_spoof_and_used_overreport_blocked\":{},\"all_passed\":{}}}",
                        report.desc_codec_and_valid_chain_ok,
                        report.cyclic_descriptor_loop_blocked,
                        report.read_after_write_order_blocked,
                        report.oob_dma_and_indirect_blocked,
                        report.avail_spoof_and_used_overreport_blocked,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn vring-check | desc={} | loop={} | raw={} | oob_ind={} | spoof_used={} | all_passed={}",
                        report.desc_codec_and_valid_chain_ok,
                        report.cyclic_descriptor_loop_blocked,
                        report.read_after_write_order_blocked,
                        report.oob_dma_and_indirect_blocked,
                        report.avail_spoof_and_used_overreport_blocked,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn vring-check failed: {err:?}")),
        },
        "iommu-check" => match run_mn3_iommu_pt_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"page_and_span_translation_ok\":{},\"pasid_and_domain_isolation_enforced\":{},\"hpa_cross_domain_aliasing_blocked\":{},\"dma_after_free_blocked_until_iotlb_flush\":{},\"write_to_ro_and_bad_perms_rejected\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.page_and_span_translation_ok,
                        report.pasid_and_domain_isolation_enforced,
                        report.hpa_cross_domain_aliasing_blocked,
                        report.dma_after_free_blocked_until_iotlb_flush,
                        report.write_to_ro_and_bad_perms_rejected,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn iommu-check | xlate={} | pasid={} | alias={} | iotlb={} | perms={} | no_std={} | all_passed={}",
                        report.page_and_span_translation_ok,
                        report.pasid_and_domain_isolation_enforced,
                        report.hpa_cross_domain_aliasing_blocked,
                        report.dma_after_free_blocked_until_iotlb_flush,
                        report.write_to_ro_and_bad_perms_rejected,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn iommu-check failed: {err:?}")),
        },
        "quote-check" => match run_quote_format_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"sev_snp_v2_verified\":{},\"tdx_v4_verified\":{},\"cca_realm_verified\":{},\"debug_and_padding_tamper_rejected\":{},\"tcb_rollback_and_crl_revocation_rejected\":{},\"all_passed\":{}}}",
                        report.sev_snp_v2_verified,
                        report.tdx_v4_verified,
                        report.cca_realm_verified,
                        report.debug_and_padding_tamper_rejected,
                        report.tcb_rollback_and_crl_revocation_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn quote-check | snp={} | tdx={} | cca={} | dbg_pad={} | tcb_crl={} | all_passed={}",
                        report.sev_snp_v2_verified,
                        report.tdx_v4_verified,
                        report.cca_realm_verified,
                        report.debug_and_padding_tamper_rejected,
                        report.tcb_rollback_and_crl_revocation_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn quote-check failed: {err:?}")),
        },
        "abi-check" => match run_abi_codec_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"cap_handle_round_trip_ok\":{},\"branch_budget_round_trip_ok\":{},\"intent_patch_round_trip_ok\":{},\"hw_trust_round_trip_ok\":{},\"fail_closed_rejections_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.cap_handle_round_trip_ok,
                        report.branch_budget_round_trip_ok,
                        report.intent_patch_round_trip_ok,
                        report.hw_trust_round_trip_ok,
                        report.fail_closed_rejections_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn abi-check | cap={} | budget={} | intent={} | hw={} | reject={} | no_std={} | all_passed={}",
                        report.cap_handle_round_trip_ok,
                        report.branch_budget_round_trip_ok,
                        report.intent_patch_round_trip_ok,
                        report.hw_trust_round_trip_ok,
                        report.fail_closed_rejections_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn abi-check failed: {err:?}")),
        },
        "crl-check" => match run_crl_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"round_trip_ok\":{},\"rollback_rejected\":{},\"revoked_key_rejected\":{},\"stale_epoch_rejected\":{},\"monotonic_union_ok\":{},\"tamper_and_order_rejected\":{},\"monotonic_epoch_enforced\":{},\"all_passed\":{}}}",
                        report.round_trip_ok,
                        report.rollback_rejected,
                        report.revoked_key_rejected,
                        report.stale_epoch_rejected,
                        report.monotonic_union_ok,
                        report.tamper_and_order_rejected,
                        report.rollback_rejected && report.monotonic_union_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn crl-check | rt={} | rollback={} | revoked={} | stale={} | union={} | tamper_order={} | all_passed={}",
                        report.round_trip_ok,
                        report.rollback_rejected,
                        report.revoked_key_rejected,
                        report.stale_epoch_rejected,
                        report.monotonic_union_ok,
                        report.tamper_and_order_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn crl-check failed: {err:?}")),
        },
        "attest-sim" => match run_mn2_attest_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"blake3_binding_verified\":{},\"cuckoo_relay_rejected\":{},\"monotonic_tier_ratchet_ok\":{},\"mte_orthogonal_to_hw_cap\":{},\"ext_tlv_and_jcs_verified\":{},\"migration_and_collateral_ok\":{},\"all_passed\":{}}}",
                        report.blake3_binding_verified,
                        report.cuckoo_relay_rejected,
                        report.monotonic_tier_ratchet_ok,
                        report.mte_orthogonal_to_hw_cap,
                        report.ext_tlv_and_jcs_verified,
                        report.migration_and_collateral_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn attest-sim | blake3={} | cuckoo={} | ratchet={} | mte_orth={} | tlv_jcs={} | mig_col={} | all_passed={}",
                        report.blake3_binding_verified,
                        report.cuckoo_relay_rejected,
                        report.monotonic_tier_ratchet_ok,
                        report.mte_orthogonal_to_hw_cap,
                        report.ext_tlv_and_jcs_verified,
                        report.migration_and_collateral_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn attest-sim failed: {err:?}")),
        },
        "ring0-sim" => match run_mn3_ring0_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"no_std_core_verified\":{},\"iommu_isolation_verified\":{},\"unprivileged_driver_enforced\":{},\"crash_restart_quarantine_ok\":{},\"abi_ops_verified\":{},\"all_passed\":{}}}",
                        report.no_std_core_verified,
                        report.iommu_isolation_verified,
                        report.unprivileged_driver_enforced,
                        report.crash_restart_quarantine_ok,
                        report.abi_ops_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn ring0-sim | no_std={} | iommu={} | unpriv={} | quarantine={} | ops={}/12 | all_passed={}",
                        report.no_std_core_verified,
                        report.iommu_isolation_verified,
                        report.unprivileged_driver_enforced,
                        report.crash_restart_quarantine_ok,
                        report.abi_ops_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn ring0-sim failed: {err:?}")),
        },
        "lock-check" => {
            let explicit_path = flag_value(args, "--path").map(PathBuf::from);
            let lock_path = match explicit_path {
                Some(p) => p,
                None if mn_cli::fsio::is_real_file(Path::new("sharbh-binaries.lock")) => {
                    PathBuf::from("sharbh-binaries.lock")
                }
                None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sharbh-binaries.lock"),
            };
            let mut signature_path = lock_path.clone().into_os_string();
            signature_path.push(".sig");
            let sig_path = PathBuf::from(signature_path);
            let signature = match fs::symlink_metadata(&sig_path) {
                Ok(meta) => {
                    if mn_cli::fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                        return (
                            1,
                            "ERR: sharbh-binaries.lock.sig must be a regular non-symlink file."
                                .to_owned(),
                        );
                    }
                    mn_cli::fsio::read_regular_utf8_capped(
                        &sig_path,
                        mn_cli::fsio::MAX_CLI_FILE_BYTES,
                        "sharbh-binaries.lock.sig",
                    )
                    .ok()
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => None,
            };
            match mn_cli::fsio::read_regular_utf8_capped(
                &lock_path,
                mn_cli::fsio::MAX_CLI_FILE_BYTES,
                "sharbh-binaries.lock",
            ) {
                Ok(raw) => match parse_signed_lockfile(&raw, signature.as_deref()) {
                    Ok(lock) => {
                        let (total, pending, pinned) = lockfile_summary(&lock);
                        let fail_closed_pending = pending == 0
                            || lock
                                .binaries
                                .iter()
                                .filter(|p| p.status.starts_with("pending_"))
                                .all(|p| {
                                    verify_binary_bytes(&lock, &p.name, b"probe")
                                        == Err(LockError::PendingBinaryBlocked)
                                });
                        let (allowed_signers_ok, signers_count, signers_err) =
                            match resolve_allowed_signers_path(&lock_path, &lock.allowed_signers) {
                                Ok(signers_path) => match mn_cli::fsio::read_regular_utf8_capped(
                                    &signers_path,
                                    mn_cli::fsio::MAX_CLI_FILE_BYTES,
                                    "allowed_signers",
                                ) {
                                    Ok(signers_raw) => {
                                        match parse_and_validate_allowed_signers(&signers_raw) {
                                            Ok(list) => (true, list.len(), None),
                                            Err(err) => (
                                                false,
                                                0,
                                                Some(format!(
                                                    "ERR: invalid allowed_signers: {err:?}"
                                                )),
                                            ),
                                        }
                                    }
                                    Err(err) => (false, 0, Some(format!("ERR: {err}"))),
                                },
                                Err(err) => (
                                    false,
                                    0,
                                    Some(format!("ERR: invalid allowed_signers path: {err}")),
                                ),
                            };
                        let ok = fail_closed_pending && allowed_signers_ok;
                        let code = if ok { 0 } else { 1 };
                        let out = if json {
                            format!(
                                "{{\"ok\":{ok},\"signature_ok\":true,\"binaries\":{total},\"pending\":{pending},\"pinned\":{pinned},\"fail_closed_pending\":{fail_closed_pending},\"allowed_signers_ok\":{allowed_signers_ok},\"signers\":{signers_count}}}"
                            )
                        } else if let Some(err) = signers_err {
                            err
                        } else {
                            format!(
                                "OK: mn lock-check | signature_ok=true | binaries={total} | pending={pending} | pinned={pinned} | fail_closed_pending={fail_closed_pending} | allowed_signers_ok={allowed_signers_ok} | signers={signers_count}"
                            )
                        };
                        (code, out)
                    }
                    Err(err) => (1, format!("ERR: invalid sharbh-binaries.lock: {err:?}")),
                },
                Err(err) => (1, format!("ERR: {err}")),
            }
        }
        "rpc-serve" => {
            let Some(socket) = flag_value(args, "--socket") else {
                return (2, "ERR: --socket <path> is required for rpc-serve.".to_owned());
            };
            let max_requests = match flag_value(args, "--max-requests") {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(v) => v,
                    Err(_) => {
                        return (2, format!("ERR: invalid --max-requests value '{raw}'."));
                    }
                },
                None => 0,
            };
            let peer_id = match flag_value(args, "--peer-id") {
                Some(raw) => match parse_hex_32(raw) {
                    Ok(id) => Some(id),
                    Err(msg) => return (2, format!("ERR: invalid --peer-id: {msg}")),
                },
                None => None,
            };
            let serve_res = mn_cli::rpc_router::serve_unix_socket_with_peer(
                Path::new(socket),
                max_requests,
                peer_id,
            );
            match serve_res {
                Ok(served) => {
                    let out = if json {
                        let sock_esc = json_escape(socket);
                        format!("{{\"ok\":true,\"socket\":\"{sock_esc}\",\"served\":{served}}}")
                    } else {
                        let sock_safe = mn_cli::terminal::sanitize_terminal_text(socket);
                        format!("OK: mn rpc-serve | socket={sock_safe} | served={served}")
                    };
                    (0, out)
                }
                Err(err) => (2, format!("ERR: mn rpc-serve failed: {err:?}")),
            }
        }
        "rpc-call" => {
            let Some(socket) = flag_value(args, "--socket") else {
                return (2, "ERR: --socket <path> is required for rpc-call.".to_owned());
            };
            let op_name = flag_value(args, "--op").unwrap_or("status");
            let req = match op_name {
                "status" => HostRpcRequest::HostStatus,
                "status-v2" => HostRpcRequest::HostStatusV2,
                "fork-v2" => {
                    let fork_tier = match flag_value(args, "--fork-tier") {
                        Some("a") | Some("tier-a") | Some("0") => 0u8,
                        Some("b") | Some("tier-b") | Some("1") | None => 1u8,
                        Some(other) => {
                            return (
                                2,
                                format!("ERR: invalid --fork-tier value '{other}'; use a or b."),
                            );
                        }
                    };
                    let depth = match flag_value(args, "--depth") {
                        Some(raw) => match raw.parse::<u8>() {
                            Ok(v) => v,
                            Err(_) => return (2, format!("ERR: invalid --depth value '{raw}'.")),
                        },
                        None => 1,
                    };
                    let dirty_ram_mib = match flag_value(args, "--dirty-ram") {
                        Some(raw) => match raw.parse::<u32>() {
                            Ok(v) => v,
                            Err(_) => {
                                return (2, format!("ERR: invalid --dirty-ram value '{raw}'."));
                            }
                        },
                        None => 256,
                    };
                    let dirty_disk_mib = match flag_value(args, "--dirty-disk") {
                        Some(raw) => match raw.parse::<u32>() {
                            Ok(v) => v,
                            Err(_) => {
                                return (2, format!("ERR: invalid --dirty-disk value '{raw}'."));
                            }
                        },
                        None => 128,
                    };
                    HostRpcRequest::WorldForkV2 {
                        fork_tier,
                        depth,
                        dirty_ram_mib,
                        dirty_disk_mib,
                    }
                }
                "uki-status" => HostRpcRequest::UkiStatus,
                "fork" => {
                    let depth = match flag_value(args, "--depth") {
                        Some(raw) => match raw.parse::<u8>() {
                            Ok(v) => v,
                            Err(_) => return (2, format!("ERR: invalid --depth value '{raw}'.")),
                        },
                        None => 1,
                    };
                    let dirty_ram_mib = match flag_value(args, "--dirty-ram") {
                        Some(raw) => match raw.parse::<u32>() {
                            Ok(v) => v,
                            Err(_) => {
                                return (2, format!("ERR: invalid --dirty-ram value '{raw}'."));
                            }
                        },
                        None => 256,
                    };
                    let dirty_disk_mib = match flag_value(args, "--dirty-disk") {
                        Some(raw) => match raw.parse::<u32>() {
                            Ok(v) => v,
                            Err(_) => {
                                return (2, format!("ERR: invalid --dirty-disk value '{raw}'."));
                            }
                        },
                        None => 128,
                    };
                    HostRpcRequest::WorldFork {
                        depth,
                        dirty_ram_mib,
                        dirty_disk_mib,
                    }
                }
                "commit" => {
                    let promote_winner = args.iter().any(|a| a == "--promote");
                    HostRpcRequest::WorldCommit {
                        promote_winner,
                        patch: IntentPatch {
                            branch_id: [1u8; 16],
                            action_kind: 0x0027,
                            expected_tree_oid: Some([7u8; 32]),
                            etag_digest: Some([8u8; 32]),
                            payload_cas: [9u8; 32],
                            trace_ctx: [0u8; 24],
                        },
                        current_tree_oid: Some([7u8; 32]),
                        current_etag: Some([8u8; 32]),
                    }
                }
                "attest" => {
                    let (attest, require_hw_cap, mem_safety) = match flag_value(args, "--tier") {
                        Some("measured") => (AttestTier::MeasuredBoot, false, MemSafety::None),
                        Some("tee") | None => {
                            (AttestTier::ConfidentialRam, true, MemSafety::HardwareCap)
                        }
                        Some(other) => {
                            return (
                                2,
                                format!("ERR: invalid --tier value '{other}'; use measured or tee."),
                            );
                        }
                    };
                    let Some(peer_hex) = flag_value(args, "--peer-id") else {
                        return (
                            2,
                            "ERR: --peer-id <64-hex> is required for --op attest.".to_owned(),
                        );
                    };
                    let peer_iroh_node_id = match parse_hex_32(peer_hex) {
                        Ok(id) => id,
                        Err(msg) => return (2, format!("ERR: invalid --peer-id: {msg}")),
                    };
                    let binding = QuoteBinding {
                        verifier_nonce: [0x22u8; 32],
                        peer_iroh_node_id,
                        tls_exporter_key: [0x33u8; 32],
                    };
                    let reported_digest = compute_binding_digest(&binding);
                    HostRpcRequest::AttestQuote {
                        binding,
                        reported_digest,
                        attrs: HardwareTrustAttrs { attest, mem_safety },
                        require_hw_cap,
                    }
                }
                "uki-bless" => {
                    let parse_bool = |name: &str| -> Result<bool, String> {
                        match flag_value(args, name) {
                            Some("true") | None => Ok(true),
                            Some("false") => Ok(false),
                            Some(other) => Err(format!(
                                "ERR: invalid {name} value '{other}'; use true or false."
                            )),
                        }
                    };
                    let srxd_healthy = match parse_bool("--healthy") {
                        Ok(v) => v,
                        Err(msg) => return (2, msg),
                    };
                    let db_schema_ok = match parse_bool("--schema-ok") {
                        Ok(v) => v,
                        Err(msg) => return (2, msg),
                    };
                    let Some(backup_label) = flag_value(args, "--backup") else {
                        return (
                            2,
                            "ERR: --backup <non-empty> is required for --op uki-bless.".to_owned(),
                        );
                    };
                    if backup_label.is_empty() {
                        return (
                            2,
                            "ERR: --backup value must not be empty for --op uki-bless.".to_owned(),
                        );
                    }
                    HostRpcRequest::UkiBless {
                        srxd_healthy,
                        db_schema_ok,
                        slot_a_backup: backup_label.as_bytes().to_vec(),
                    }
                }
                "abort" => {
                    let dirty_ram_mib = match flag_value(args, "--dirty-ram") {
                        Some(raw) => match raw.parse::<u32>() {
                            Ok(v) => v,
                            Err(_) => {
                                return (2, format!("ERR: invalid --dirty-ram value '{raw}'."));
                            }
                        },
                        None => 256,
                    };
                    let dirty_disk_mib = match flag_value(args, "--dirty-disk") {
                        Some(raw) => match raw.parse::<u32>() {
                            Ok(v) => v,
                            Err(_) => {
                                return (2, format!("ERR: invalid --dirty-disk value '{raw}'."));
                            }
                        },
                        None => 128,
                    };
                    HostRpcRequest::WorldAbort {
                        dirty_ram_mib,
                        dirty_disk_mib,
                    }
                }
                other => {
                    return (
                        2,
                        format!(
                            "ERR: invalid --op value '{other}'; use status, uki-status, fork, commit, abort, attest, or uki-bless."
                        ),
                    );
                }
            };
            let seq = match flag_value(args, "--seq") {
                Some(raw) => match raw.parse::<u32>() {
                    Ok(v) => v,
                    Err(_) => return (2, format!("ERR: invalid --seq value '{raw}'.")),
                },
                None => 1,
            };
            match call_unix_socket(Path::new(socket), seq, &req) {
                Ok(HostRpcReply::HostStatus {
                    abi_ops,
                    pcr11_locked,
                    gui_max_ram_mib,
                    active_branches,
                }) => {
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"status\",\"abi_ops\":{abi_ops},\"pcr11_locked\":{pcr11_locked},\"gui_max_ram_mib\":{gui_max_ram_mib},\"active_branches\":{active_branches}}}"
                        )
                    } else {
                        format!(
                            "OK: mn rpc-call | op=status | abi_ops={abi_ops} | pcr11_locked={pcr11_locked} | gui_max_ram_mib={gui_max_ram_mib} | active_branches={active_branches}"
                        )
                    };
                    (0, out)
                }
                Ok(HostRpcReply::UkiStatus {
                    active_slot,
                    pending_slot,
                    tries_left,
                    pcr11_locked,
                }) => {
                    let slot_label = |s: UkSlot| match s {
                        UkSlot::SlotA => "SlotA",
                        UkSlot::SlotB => "SlotB",
                    };
                    let active_str = slot_label(active_slot);
                    let pending_json = match pending_slot {
                        Some(s) => format!("\"{}\"", slot_label(s)),
                        None => "null".to_owned(),
                    };
                    let pending_txt = match pending_slot {
                        Some(s) => slot_label(s),
                        None => "none",
                    };
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"uki-status\",\"active_slot\":\"{active_str}\",\"pending_slot\":{pending_json},\"tries_left\":{tries_left},\"pcr11_locked\":{pcr11_locked}}}"
                        )
                    } else {
                        format!(
                            "OK: mn rpc-call | op=uki-status | active_slot={active_str} | pending_slot={pending_txt} | tries_left={tries_left} | pcr11_locked={pcr11_locked}"
                        )
                    };
                    (0, out)
                }
                Ok(HostRpcReply::WorldForked { active_branches }) => {
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"fork\",\"active_branches\":{active_branches}}}"
                        )
                    } else {
                        format!("OK: mn rpc-call | op=fork | active_branches={active_branches}")
                    };
                    (0, out)
                }
                Ok(HostRpcReply::WorldCommitted) => {
                    let out = if json {
                        "{\"ok\":true,\"op\":\"commit\",\"committed\":true}".to_owned()
                    } else {
                        "OK: mn rpc-call | op=commit | committed=true".to_owned()
                    };
                    (0, out)
                }
                Ok(HostRpcReply::AttestQuoted {
                    next_tier,
                    ext_tlv_frame,
                }) => {
                    let tier_str = match next_tier {
                        AttestTier::None => "none",
                        AttestTier::MeasuredBoot => "measured_boot",
                        AttestTier::ConfidentialRam => "confidential_ram",
                    };
                    let tlv_bytes = ext_tlv_frame.len();
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"attest\",\"next_tier\":\"{tier_str}\",\"tlv_bytes\":{tlv_bytes}}}"
                        )
                    } else {
                        format!(
                            "OK: mn rpc-call | op=attest | next_tier={tier_str} | tlv_bytes={tlv_bytes}"
                        )
                    };
                    (0, out)
                }
                Ok(HostRpcReply::UkiBlessed { outcome }) => {
                    let (outcome_str, tries_left) = match outcome {
                        RollbackOutcome::BlessedActiveSlot => ("blessed_active_slot", 0),
                        RollbackOutcome::RollbackRestoreSlotADb => {
                            ("rollback_restore_slot_a_db", 0)
                        }
                        RollbackOutcome::RetryNextBoot { tries_left } => {
                            ("retry_next_boot", tries_left)
                        }
                    };
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"uki-bless\",\"outcome\":\"{outcome_str}\",\"tries_left\":{tries_left}}}"
                        )
                    } else {
                        format!(
                            "OK: mn rpc-call | op=uki-bless | outcome={outcome_str} | tries_left={tries_left}"
                        )
                    };
                    (0, out)
                }
                Ok(HostRpcReply::WorldAborted { active_branches }) => {
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"abort\",\"active_branches\":{active_branches}}}"
                        )
                    } else {
                        format!("OK: mn rpc-call | op=abort | active_branches={active_branches}")
                    };
                    (0, out)
                }
                Ok(HostRpcReply::HostStatusV2 {
                    vm_boot_ms,
                    vm_uffd_fault_p99_us,
                    vm_oom_kills_total,
                    prng_reseed_verified,
                    stderr_tail,
                }) => {
                    let tail_len = stderr_tail.len();
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"status-v2\",\"vm_boot_ms\":{vm_boot_ms},\"vm_uffd_fault_p99_us\":{vm_uffd_fault_p99_us},\"vm_oom_kills_total\":{vm_oom_kills_total},\"prng_reseed_verified\":{prng_reseed_verified},\"stderr_tail_bytes\":{tail_len}}}"
                        )
                    } else {
                        format!(
                            "OK: mn rpc-call | op=status-v2 | vm_boot_ms={vm_boot_ms} | prng_reseed_verified={prng_reseed_verified} | stderr_tail_bytes={tail_len}"
                        )
                    };
                    (0, out)
                }
                Ok(HostRpcReply::WorldForkedV2 {
                    active_branches,
                    fork_tier,
                }) => {
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"fork-v2\",\"active_branches\":{active_branches},\"fork_tier\":{fork_tier}}}"
                        )
                    } else {
                        format!(
                            "OK: mn rpc-call | op=fork-v2 | active_branches={active_branches} | fork_tier={fork_tier}"
                        )
                    };
                    (0, out)
                }
                Err(err) => (2, format!("ERR: mn rpc-call failed: {err:?}")),
            }
        }
        "rpc-sim" => match run_rpc_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"cap_negotiation_enforced\":{},\"ops_dispatched\":{},\"fork_commit_abort_ok\":{},\"attest_tlv_roundtrip_ok\":{},\"uki_bless_guard_ok\":{},\"stream_frame_roundtrip_ok\":{},\"all_passed\":{}}}",
                        report.cap_negotiation_enforced,
                        report.ops_dispatched,
                        report.fork_commit_abort_ok,
                        report.attest_tlv_roundtrip_ok,
                        report.uki_bless_guard_ok,
                        report.stream_frame_roundtrip_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn rpc-sim | cap_gate={} | ops={}/9 | fork_flow={} | tlv={} | uki_guard={} | stream={} | all_passed={}",
                        report.cap_negotiation_enforced,
                        report.ops_dispatched,
                        report.fork_commit_abort_ok,
                        report.attest_tlv_roundtrip_ok,
                        report.uki_bless_guard_ok,
                        report.stream_frame_roundtrip_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn rpc-sim failed: {err:?}")),
        },
        "hw-probe" => {
            let os = env::consts::OS;
            let arch = env::consts::ARCH;
            let kvm = Path::new("/dev/kvm").exists();
            let tpmrm0 = Path::new("/dev/tpmrm0").exists();
            let firecracker = tool_in_path("firecracker");
            let mkfs_erofs = tool_in_path("mkfs.erofs");
            let veritysetup = tool_in_path("veritysetup");
            let sbsign = tool_in_path("sbsign");
            let swtpm = tool_in_path("swtpm");
            let mn1_hw_ready = os == "linux" && kvm && firecracker && mkfs_erofs && veritysetup && sbsign;
            let mn2_hw_ready = mn1_hw_ready && tpmrm0;
            let mn3_hw_ready = false;
            let out = if json {
                format!(
                    "{{\"os\":\"{os}\",\"arch\":\"{arch}\",\"kvm\":{kvm},\"tpmrm0\":{tpmrm0},\"firecracker\":{firecracker},\"mkfs_erofs\":{mkfs_erofs},\"veritysetup\":{veritysetup},\"sbsign\":{sbsign},\"swtpm\":{swtpm},\"mn1_hw_ready\":{mn1_hw_ready},\"mn2_hw_ready\":{mn2_hw_ready},\"mn3_hw_ready\":{mn3_hw_ready}}}"
                )
            } else {
                format!(
                    "OK: mn hw-probe | os={os} | arch={arch} | kvm={kvm} | tpmrm0={tpmrm0} | firecracker={firecracker} | mkfs_erofs={mkfs_erofs} | veritysetup={veritysetup} | sbsign={sbsign} | swtpm={swtpm} | mn1_hw_ready={mn1_hw_ready} | mn2_hw_ready={mn2_hw_ready} | mn3_hw_ready={mn3_hw_ready}"
                )
            };
            (0, out)
        }
        "audit-check" => {
            let report = run_audit_chain_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"schema_freeze_enforced\":{},\"chain_verified\":{},\"timestamp_monotonic_enforced\":{},\"tamper_detected\":{},\"entries_verified\":{},\"all_passed\":{}}}",
                    report.schema_freeze_enforced,
                    report.chain_verified,
                    report.timestamp_monotonic_enforced,
                    report.tamper_detected,
                    report.entries_verified,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn audit-check | freeze={} | chain={} | mono_time={} | tamper={} | entries={} | all_passed={}",
                    report.schema_freeze_enforced,
                    report.chain_verified,
                    report.timestamp_monotonic_enforced,
                    report.tamper_detected,
                    report.entries_verified,
                    report.all_passed
                )
            };
            (code, out)
        }
        "gui-check" => {
            let report = run_gui_vfio_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"xwayland_isolated\":{},\"ram_and_fps_capped\":{},\"host_unbind_enforced\":{},\"flr_reset_enforced\":{},\"all_passed\":{}}}",
                    report.xwayland_isolated,
                    report.ram_and_fps_capped,
                    report.host_unbind_enforced,
                    report.flr_reset_enforced,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn gui-check | xwayland={} | ram_fps={} | unbind={} | flr={} | all_passed={}",
                    report.xwayland_isolated,
                    report.ram_and_fps_capped,
                    report.host_unbind_enforced,
                    report.flr_reset_enforced,
                    report.all_passed
                )
            };
            (code, out)
        }
        "membrane-check" => {
            let report = run_membrane_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"sealed_egress_blocked\":{},\"aria_injection_blocked\":{},\"precondition_enforced\":{},\"duplicate_replay_blocked\":{},\"promoted_lanes_allowed\":{},\"all_passed\":{}}}",
                    report.sealed_egress_blocked,
                    report.aria_injection_blocked,
                    report.precondition_enforced,
                    report.duplicate_replay_blocked,
                    report.promoted_lanes_allowed,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn membrane-check | sealed={} | aria={} | precond={} | dedup={} | promoted={} | all_passed={}",
                    report.sealed_egress_blocked,
                    report.aria_injection_blocked,
                    report.precondition_enforced,
                    report.duplicate_replay_blocked,
                    report.promoted_lanes_allowed,
                    report.all_passed
                )
            };
            (code, out)
        }
        "migration-check" => {
            let report = run_migration_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"warm_class_enforced\":{},\"rewrap_before_attest_blocked\":{},\"origin_key_zeroized\":{},\"semantic_frontier_cap_enforced\":{},\"all_passed\":{}}}",
                    report.warm_class_enforced,
                    report.rewrap_before_attest_blocked,
                    report.origin_key_zeroized,
                    report.semantic_frontier_cap_enforced,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn migration-check | warm={} | rewrap_guard={} | zeroize={} | frontier_cap={} | all_passed={}",
                    report.warm_class_enforced,
                    report.rewrap_before_attest_blocked,
                    report.origin_key_zeroized,
                    report.semantic_frontier_cap_enforced,
                    report.all_passed
                )
            };
            (code, out)
        }
        "pair-check" => {
            let report = run_pairing_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"lan_listeners_blocked\":{},\"tofu_blocked\":{},\"lockout_enforced\":{},\"valid_sas_paired\":{},\"all_passed\":{}}}",
                    report.lan_listeners_blocked,
                    report.tofu_blocked,
                    report.lockout_enforced,
                    report.valid_sas_paired,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn pair-check | zero_lan={} | zero_tofu={} | lockout={} | sas={} | all_passed={}",
                    report.lan_listeners_blocked,
                    report.tofu_blocked,
                    report.lockout_enforced,
                    report.valid_sas_paired,
                    report.all_passed
                )
            };
            (code, out)
        }
        "kv-check" => {
            let report = run_kv_pool_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"exceeds_two_slots\":{},\"cross_lineage_isolated\":{},\"ifc_lattice_enforced\":{},\"epoch_pinning_enforced\":{},\"read_only_and_timing_hidden\":{},\"all_passed\":{}}}",
                    report.exceeds_two_slots,
                    report.cross_lineage_isolated,
                    report.ifc_lattice_enforced,
                    report.epoch_pinning_enforced,
                    report.read_only_and_timing_hidden,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn kv-check | gt2={} | lineage={} | ifc={} | epoch={} | ro_hidden={} | all_passed={}",
                    report.exceeds_two_slots,
                    report.cross_lineage_isolated,
                    report.ifc_lattice_enforced,
                    report.epoch_pinning_enforced,
                    report.read_only_and_timing_hidden,
                    report.all_passed
                )
            };
            (code, out)
        }
        "watchdog-check" => {
            let report = run_watchdog_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"vmgenid_monotonic_enforced\":{},\"prng_barriers_enforced\":{},\"stalled_branch_reaped\":{},\"active_branch_survived\":{},\"budget_reclaimed_ok\":{},\"all_passed\":{}}}",
                    report.vmgenid_monotonic_enforced,
                    report.prng_barriers_enforced,
                    report.stalled_branch_reaped,
                    report.active_branch_survived,
                    report.budget_reclaimed_ok,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn watchdog-check | vmgenid={} | prng={} | reaped={} | alive={} | reclaimed={} | all_passed={}",
                    report.vmgenid_monotonic_enforced,
                    report.prng_barriers_enforced,
                    report.stalled_branch_reaped,
                    report.active_branch_survived,
                    report.budget_reclaimed_ok,
                    report.all_passed
                )
            };
            (code, out)
        }
        "breakglass-check" => match run_breakglass_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"algorithm_enforced\":{},\"replay_rejected\":{},\"revoked_epoch_rejected\":{},\"ttl_enforced\":{},\"disabled_without_verifier\":{},\"all_passed\":{}}}",
                        report.algorithm_enforced,
                        report.replay_rejected,
                        report.revoked_epoch_rejected,
                        report.ttl_enforced,
                        report.disabled_without_verifier,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn breakglass-check | alg={} | replay={} | epoch={} | ttl={} | disabled_without_verifier={} | all_passed={}",
                        report.algorithm_enforced,
                        report.replay_rejected,
                        report.revoked_epoch_rejected,
                        report.ttl_enforced,
                        report.disabled_without_verifier,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn breakglass-check failed: {err:?}")),
        },
        "policy-check" => {
            let report = run_policy_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"default_deny_enforced\":{},\"forbid_overrides_permit\":{},\"mte_orthogonal_to_cheri\":{},\"pcr11_and_airgap_forbids_enforced\":{},\"monotonic_floor_enforced\":{},\"all_passed\":{}}}",
                    report.default_deny_enforced,
                    report.forbid_overrides_permit,
                    report.mte_orthogonal_to_cheri,
                    report.pcr11_and_airgap_forbids_enforced,
                    report.monotonic_floor_enforced,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn policy-check | default_deny={} | forbid={} | mte_orth={} | pcr11_airgap={} | floor={} | all_passed={}",
                    report.default_deny_enforced,
                    report.forbid_overrides_permit,
                    report.mte_orthogonal_to_cheri,
                    report.pcr11_and_airgap_forbids_enforced,
                    report.monotonic_floor_enforced,
                    report.all_passed
                )
            };
            (code, out)
        }
        "proxy-check" => {
            let report = run_proxy_airlock_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"ambient_env_blocked\":{},\"airgap_sealed_blocked\":{},\"ssrf_and_host_allowlist_enforced\":{},\"header_smuggling_blocked\":{},\"response_secret_redacted\":{},\"all_passed\":{}}}",
                    report.ambient_env_blocked,
                    report.airgap_sealed_blocked,
                    report.ssrf_and_host_allowlist_enforced,
                    report.header_smuggling_blocked,
                    report.response_secret_redacted,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn proxy-check | env={} | sealed={} | ssrf={} | smuggle={} | redact={} | all_passed={}",
                    report.ambient_env_blocked,
                    report.airgap_sealed_blocked,
                    report.ssrf_and_host_allowlist_enforced,
                    report.header_smuggling_blocked,
                    report.response_secret_redacted,
                    report.all_passed
                )
            };
            (code, out)
        }
        "sched-check" => match run_mn3_sched_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"irq_exclusivity_enforced\":{},\"quantum_fairness_enforced\":{},\"quarantine_deschedules_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.irq_exclusivity_enforced,
                        report.quantum_fairness_enforced,
                        report.quarantine_deschedules_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn sched-check | irq={} | quantum={} | quarantine={} | no_std={} | all_passed={}",
                        report.irq_exclusivity_enforced,
                        report.quantum_fairness_enforced,
                        report.quarantine_deschedules_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn sched-check failed: {err:?}")),
        },
        "mesh-check" => match run_mesh_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"mutual_handshake_ratchets_and_audits_ok\":{},\"policy_forbid_and_mte_guard_ok\":{},\"vfio_non_forkable_placement_enforced\":{},\"migration_class_routing_ok\":{},\"deterministic_node_selection_ok\":{},\"all_passed\":{}}}",
                        report.mutual_handshake_ratchets_and_audits_ok,
                        report.policy_forbid_and_mte_guard_ok,
                        report.vfio_non_forkable_placement_enforced,
                        report.migration_class_routing_ok,
                        report.deterministic_node_selection_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn mesh-check | handshake={} | policy_mte={} | vfio_pin={} | migrate={} | select={} | all_passed={}",
                        report.mutual_handshake_ratchets_and_audits_ok,
                        report.policy_forbid_and_mte_guard_ok,
                        report.vfio_non_forkable_placement_enforced,
                        report.migration_class_routing_ok,
                        report.deterministic_node_selection_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn mesh-check failed: {err:?}")),
        },
        "mmio-check" => match run_mn3_mmio_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"wx_invariant_enforced\":{},\"page_alignment_and_disjoint_domains_ok\":{},\"mmio_magic_and_ro_registers_enforced\":{},\"cross_domain_mmio_blocked\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.wx_invariant_enforced,
                        report.page_alignment_and_disjoint_domains_ok,
                        report.mmio_magic_and_ro_registers_enforced,
                        report.cross_domain_mmio_blocked,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn mmio-check | wx={} | align_disjoint={} | ro_regs={} | cross_dom={} | no_std={} | all_passed={}",
                        report.wx_invariant_enforced,
                        report.page_alignment_and_disjoint_domains_ok,
                        report.mmio_magic_and_ro_registers_enforced,
                        report.cross_domain_mmio_blocked,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn mmio-check failed: {err:?}")),
        },
        "ipc-check" => match run_mn0_ipc_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"blob_seal_and_ro_map_ok\":{},\"cap_send_recv_fifo_ok\":{},\"cap_transfer_attenuated_and_revoked_ok\":{},\"backpressure_and_poll_deadline_ok\":{},\"endpoint_revoke_purges_queue_ok\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.blob_seal_and_ro_map_ok,
                        report.cap_send_recv_fifo_ok,
                        report.cap_transfer_attenuated_and_revoked_ok,
                        report.backpressure_and_poll_deadline_ok,
                        report.endpoint_revoke_purges_queue_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn ipc-check | blob_ro={} | fifo={} | cap_xfer={} | backpressure={} | ep_revoke={} | no_std={} | all_passed={}",
                        report.blob_seal_and_ro_map_ok,
                        report.cap_send_recv_fifo_ok,
                        report.cap_transfer_attenuated_and_revoked_ok,
                        report.backpressure_and_poll_deadline_ok,
                        report.endpoint_revoke_purges_queue_ok,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn ipc-check failed: {err:?}")),
        },
        "state-nv-live-check" => {
            let report = run_state_nv_live_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"swtpm_present\":{},\"live_nv_ok\":{},\"mount_ok\":{},\"commit_ok\":{},\"rollback_rejected\":{},\"desync_ahead_rejected\":{},\"wrong_key_rejected\":{},\"host_tpm_untouched\":{},\"fail_closed\":{},\"all_passed\":{}}}",
                    report.swtpm_present,
                    report.live_nv_ok,
                    report.mount_ok,
                    report.commit_ok,
                    report.rollback_rejected,
                    report.desync_ahead_rejected,
                    report.wrong_key_rejected,
                    report.host_tpm_untouched,
                    report.fail_closed,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn state-nv-live-check | swtpm={} | nv={} | mount={} | commit={} | rollback={} | desync={} | wrong_key={} | untouched={} | fail_closed={} | all_passed={}",
                    report.swtpm_present,
                    report.live_nv_ok,
                    report.mount_ok,
                    report.commit_ok,
                    report.rollback_rejected,
                    report.desync_ahead_rejected,
                    report.wrong_key_rejected,
                    report.host_tpm_untouched,
                    report.fail_closed,
                    report.all_passed
                )
            };
            (code, out)
        }
        "state-check" => match run_state_aead_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"hkdf_domain_separation_ok\":{},\"aead_roundtrip_and_tamper_rejected\":{},\"wrong_kind_aad_rejected\":{},\"epoch_rollback_and_replay_rejected\":{},\"fork_reseed_and_nonce_uniqueness_ok\":{},\"legacy_v1_rejected\":{},\"all_passed\":{}}}",
                        report.hkdf_domain_separation_ok,
                        report.aead_roundtrip_and_tamper_rejected,
                        report.wrong_kind_aad_rejected,
                        report.epoch_rollback_and_replay_rejected,
                        report.fork_reseed_and_nonce_uniqueness_ok,
                        report.legacy_v1_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn state-check | hkdf={} | aead_rt={} | aad={} | epoch_replay={} | fork_nonce={} | v1_rejected={} | all_passed={}",
                        report.hkdf_domain_separation_ok,
                        report.aead_roundtrip_and_tamper_rejected,
                        report.wrong_kind_aad_rejected,
                        report.epoch_rollback_and_replay_rejected,
                        report.fork_reseed_and_nonce_uniqueness_ok,
                        report.legacy_v1_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn state-check failed: {err:?}")),
        },
        "erofs-check" => match run_erofs_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"magic_and_crc32c_verified\":{},\"block_size_4k_enforced\":{},\"reproducible_zero_timestamp_enforced\":{},\"tampered_superblock_rejected\":{},\"verity_pairing_verified\":{},\"all_passed\":{}}}",
                        report.magic_and_crc32c_verified,
                        report.block_size_4k_enforced,
                        report.reproducible_zero_timestamp_enforced,
                        report.tampered_superblock_rejected,
                        report.verity_pairing_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn erofs-check | crc32c={} | blk4k={} | zero_ts={} | tamper={} | verity={} | all_passed={}",
                        report.magic_and_crc32c_verified,
                        report.block_size_4k_enforced,
                        report.reproducible_zero_timestamp_enforced,
                        report.tampered_superblock_rejected,
                        report.verity_pairing_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn erofs-check failed: {err:?}")),
        },
        "keywrap-check" => match run_keywrap_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"wrap_unwrap_roundtrip_and_zeroize_ok\":{},\"wrong_destination_and_quote_rejected\":{},\"single_bit_tamper_rejected\":{},\"wire_frame_codec_verified\":{},\"all_passed\":{}}}",
                        report.wrap_unwrap_roundtrip_and_zeroize_ok,
                        report.wrong_destination_and_quote_rejected,
                        report.single_bit_tamper_rejected,
                        report.wire_frame_codec_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn keywrap-check | rt_zeroize={} | dst_quote={} | tamper={} | codec={} | all_passed={}",
                        report.wrap_unwrap_roundtrip_and_zeroize_ok,
                        report.wrong_destination_and_quote_rejected,
                        report.single_bit_tamper_rejected,
                        report.wire_frame_codec_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn keywrap-check failed: {err:?}")),
        },
        "seccomp-check" => match run_seccomp_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"arch_confusion_killed\":{},\"forbidden_syscalls_rejected_at_compile\":{},\"allowlist_and_default_kill_verified\":{},\"bpf_bytecode_encoding_verified\":{},\"all_passed\":{}}}",
                        report.arch_confusion_killed,
                        report.forbidden_syscalls_rejected_at_compile,
                        report.allowlist_and_default_kill_verified,
                        report.bpf_bytecode_encoding_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn seccomp-check | arch={} | banned={} | allow_kill={} | bytecode={} | all_passed={}",
                        report.arch_confusion_killed,
                        report.forbidden_syscalls_rejected_at_compile,
                        report.allowlist_and_default_kill_verified,
                        report.bpf_bytecode_encoding_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn seccomp-check failed: {err:?}")),
        },
        "vcpu-check" => match run_mn3_vcpu_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"hypercall_12_op_boundary_enforced\":{},\"mmio_and_stage2_exits_isolated\":{},\"irq_exit_domain_enforced\":{},\"privileged_trap_quarantines_vcpu\":{},\"no_std_zero_alloc_verified\":{},\"all_passed\":{}}}",
                        report.hypercall_12_op_boundary_enforced,
                        report.mmio_and_stage2_exits_isolated,
                        report.irq_exit_domain_enforced,
                        report.privileged_trap_quarantines_vcpu,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn vcpu-check | hc12={} | mmio_s2={} | irq={} | quarantine={} | no_std={} | all_passed={}",
                        report.hypercall_12_op_boundary_enforced,
                        report.mmio_and_stage2_exits_isolated,
                        report.irq_exit_domain_enforced,
                        report.privileged_trap_quarantines_vcpu,
                        report.no_std_zero_alloc_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn vcpu-check failed: {err:?}")),
        },
        "verity-check" => match run_verity_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"merkle_root_deterministic\":{},\"all_blocks_verified\":{},\"single_bit_tamper_rejected\":{},\"salt_mismatch_rejected\":{},\"odd_block_count_verified\":{},\"all_passed\":{}}}",
                        report.merkle_root_deterministic,
                        report.all_blocks_verified,
                        report.single_bit_tamper_rejected,
                        report.salt_mismatch_rejected,
                        report.odd_block_count_verified,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn verity-check | det={} | blocks={} | tamper={} | salt={} | odd={} | all_passed={}",
                        report.merkle_root_deterministic,
                        report.all_blocks_verified,
                        report.single_bit_tamper_rejected,
                        report.salt_mismatch_rejected,
                        report.odd_block_count_verified,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn verity-check failed: {err:?}")),
        },
        "snap-check" => match run_snapshot_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"quiesce_and_reseed_barriers_ok\":{},\"sparse_cow_delta_roundtrip_ok\":{},\"single_bit_frame_tamper_rejected\":{},\"dirty_budget_and_base_immutability_ok\":{},\"all_passed\":{}}}",
                        report.quiesce_and_reseed_barriers_ok,
                        report.sparse_cow_delta_roundtrip_ok,
                        report.single_bit_frame_tamper_rejected,
                        report.dirty_budget_and_base_immutability_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn snap-check | barriers={} | cow_rt={} | tamper={} | budget_immut={} | all_passed={}",
                        report.quiesce_and_reseed_barriers_ok,
                        report.sparse_cow_delta_roundtrip_ok,
                        report.single_bit_frame_tamper_rejected,
                        report.dirty_budget_and_base_immutability_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn snap-check failed: {err:?}")),
        },
        "scene-check" => {
            let report = run_scene_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"zero_pixel_snapshot_ok\":{},\"hidden_aria_blocked\":{},\"bidi_injection_blocked\":{},\"depth_and_bounds_enforced\":{},\"untrusted_action_gated\":{},\"all_passed\":{}}}",
                    report.zero_pixel_snapshot_ok,
                    report.hidden_aria_blocked,
                    report.bidi_injection_blocked,
                    report.depth_and_bounds_enforced,
                    report.untrusted_action_gated,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn scene-check | zero_px={} | aria={} | bidi={} | bounds={} | gated={} | all_passed={}",
                    report.zero_pixel_snapshot_ok,
                    report.hidden_aria_blocked,
                    report.bidi_injection_blocked,
                    report.depth_and_bounds_enforced,
                    report.untrusted_action_gated,
                    report.all_passed
                )
            };
            (code, out)
        }
        "tpm-log-check" => match run_tpm_log_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"round_trip_and_replay_ok\":{},\"pcr_mismatch_rejected\":{},\"core_separators_enforced\":{},\"pcr11_lock_before_srxd_enforced\":{},\"malformed_and_missing_sha256_rejected\":{},\"all_passed\":{}}}",
                        report.round_trip_and_replay_ok,
                        report.pcr_mismatch_rejected,
                        report.core_separators_enforced,
                        report.pcr11_lock_before_srxd_enforced,
                        report.malformed_and_missing_sha256_rejected,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn tpm-log-check | rt_replay={} | mismatch={} | sep={} | pcr11_order={} | malformed={} | all_passed={}",
                        report.round_trip_and_replay_ok,
                        report.pcr_mismatch_rejected,
                        report.core_separators_enforced,
                        report.pcr11_lock_before_srxd_enforced,
                        report.malformed_and_missing_sha256_rejected,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn tpm-log-check failed: {err:?}")),
        },
        "viewport-serve" => {
            let Some(socket) = flag_value(args, "--socket") else {
                return (
                    2,
                    "ERR: --socket <path> is required for viewport-serve.".to_owned(),
                );
            };
            let allowlist: Vec<String> = flag_value(args, "--allowlist")
                .map(|raw| {
                    raw.split(',')
                        .map(|h| h.trim().to_owned())
                        .filter(|h| !h.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let min_tier = match flag_value(args, "--min-tier") {
                Some("measured") | None => AttestTier::MeasuredBoot,
                Some("tee") => AttestTier::ConfidentialRam,
                Some(other) => {
                    return (
                        2,
                        format!("ERR: invalid --min-tier value '{other}'; use measured or tee."),
                    );
                }
            };
            let max_requests = match flag_value(args, "--max-requests") {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(v) => v,
                    Err(_) => {
                        return (2, format!("ERR: invalid --max-requests value '{raw}'."));
                    }
                },
                None => 0,
            };
            match serve_viewport_unix_socket(Path::new(socket), allowlist, min_tier, max_requests) {
                Ok(served) => {
                    let out = if json {
                        let sock_esc = json_escape(socket);
                        format!("{{\"ok\":true,\"socket\":\"{sock_esc}\",\"served\":{served}}}")
                    } else {
                        let sock_safe = mn_cli::terminal::sanitize_terminal_text(socket);
                        format!("OK: mn viewport-serve | socket={sock_safe} | served={served}")
                    };
                    (0, out)
                }
                Err(err) => (2, format!("ERR: mn viewport-serve failed: {err:?}")),
            }
        }
        "viewport-call" => {
            let Some(socket) = flag_value(args, "--socket") else {
                return (
                    2,
                    "ERR: --socket <path> is required for viewport-call.".to_owned(),
                );
            };
            let op_name = flag_value(args, "--op").unwrap_or("pull");
            let session_id = flag_value(args, "--session").unwrap_or("vp-1").to_owned();
            let seq = match flag_value(args, "--seq") {
                Some(raw) => match raw.parse::<u32>() {
                    Ok(v) => v,
                    Err(_) => return (2, format!("ERR: invalid --seq value '{raw}'.")),
                },
                None => 1,
            };
            let now_ns = match flag_value(args, "--now-ns") {
                Some(raw) => match raw.parse::<u64>() {
                    Ok(v) => v,
                    Err(_) => return (2, format!("ERR: invalid --now-ns value '{raw}'.")),
                },
                None => 1_000,
            };
            let req = match op_name {
                "open" => {
                    let url = flag_value(args, "--url")
                        .unwrap_or("https://portal.example.invalid/")
                        .to_owned();
                    let width = match flag_value(args, "--width") {
                        Some(raw) => match raw.parse::<u16>() {
                            Ok(v) => v,
                            Err(_) => return (2, format!("ERR: invalid --width value '{raw}'.")),
                        },
                        None => DEFAULT_VIEWPORT_WIDTH,
                    };
                    let height = match flag_value(args, "--height") {
                        Some(raw) => match raw.parse::<u16>() {
                            Ok(v) => v,
                            Err(_) => return (2, format!("ERR: invalid --height value '{raw}'.")),
                        },
                        None => DEFAULT_VIEWPORT_HEIGHT,
                    };
                    let target_fps = match flag_value(args, "--fps") {
                        Some(raw) => match raw.parse::<u8>() {
                            Ok(v) => v,
                            Err(_) => return (2, format!("ERR: invalid --fps value '{raw}'.")),
                        },
                        None => DEFAULT_VIEWPORT_FPS,
                    };
                    let guest_port = match flag_value(args, "--guest-port") {
                        Some(raw) => match raw.parse::<u32>() {
                            Ok(v) => v,
                            Err(_) => {
                                return (2, format!("ERR: invalid --guest-port value '{raw}'."));
                            }
                        },
                        None => 54_000,
                    };
                    let (attest_tier, mem_safety) = match flag_value(args, "--tier") {
                        Some("measured") | None => (AttestTier::MeasuredBoot, MemSafety::None),
                        Some("tee") => (AttestTier::ConfidentialRam, MemSafety::HardwareCap),
                        Some(other) => {
                            return (
                                2,
                                format!("ERR: invalid --tier value '{other}'; use measured or tee."),
                            );
                        }
                    };
                    let Some(peer_hex) = flag_value(args, "--peer-id") else {
                        return (
                            2,
                            "ERR: --peer-id <64-hex> is required for viewport-call --op open."
                                .to_owned(),
                        );
                    };
                    let peer_iroh_node_id = match parse_hex_32(peer_hex) {
                        Ok(id) => id,
                        Err(msg) => return (2, format!("ERR: invalid --peer-id: {msg}")),
                    };
                    let binding = QuoteBinding {
                        verifier_nonce: [0x22u8; 32],
                        peer_iroh_node_id,
                        tls_exporter_key: [0x33u8; 32],
                    };
                    let report_data_blake3 = compute_binding_digest(&binding);
                    let attest_tlv_frame = AttestWirePayload {
                        report_data_blake3,
                        attest_tier,
                        mem_safety,
                        schema_version: 1,
                    }
                    .encode_ext_tlv();
                    ViewportRpcRequest::SessionOpen {
                        session_id,
                        guest_port,
                        url,
                        width,
                        height,
                        target_fps,
                        now_ns,
                        attest_tlv_frame,
                    }
                }
                "pull" => ViewportRpcRequest::FramePull { session_id, now_ns },
                "input" => {
                    let actor = match flag_value(args, "--actor") {
                        Some("agent") | None => ViewportActor::Agent,
                        Some("human") => ViewportActor::Human,
                        Some(other) => {
                            return (
                                2,
                                format!("ERR: invalid --actor value '{other}'; use agent or human."),
                            );
                        }
                    };
                    let kind_raw = flag_value(args, "--kind").unwrap_or("click");
                    let kind = match ViewportInputKind::parse(kind_raw) {
                        Ok(k) => k,
                        Err(_) => {
                            return (
                                2,
                                format!(
                                    "ERR: invalid --kind value '{kind_raw}'; use click, move, scroll, key, text, or navigate."
                                ),
                            );
                        }
                    };
                    let payload = flag_value(args, "--payload").unwrap_or("{}").to_owned();
                    ViewportRpcRequest::InputSend {
                        session_id,
                        actor,
                        kind,
                        payload,
                        now_ns,
                    }
                }
                "takeover" => ViewportRpcRequest::TakeoverRequest {
                    session_id,
                    accept: args.iter().any(|a| a == "--accept"),
                    now_ns,
                },
                "resume" => ViewportRpcRequest::TakeoverResume { session_id, now_ns },
                "close" => ViewportRpcRequest::SessionClose { session_id },
                other => {
                    return (
                        2,
                        format!(
                            "ERR: invalid --op value '{other}'; use open, pull, input, takeover, resume, or close."
                        ),
                    );
                }
            };
            let state_label = |s: ViewportTakeoverState| match s {
                ViewportTakeoverState::AgentActive => "agent_active",
                ViewportTakeoverState::HumanTakeoverRequested { .. } => "human_takeover_requested",
                ViewportTakeoverState::HumanTakeoverActive => "human_takeover_active",
                ViewportTakeoverState::Closed => "closed",
            };
            match call_viewport_unix_socket(Path::new(socket), seq, &req) {
                Ok(ViewportRpcReply::SessionOpened(s)) => {
                    let st = state_label(s.state);
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"open\",\"session_id\":\"{}\",\"origin\":\"{}\",\"width\":{},\"height\":{},\"state\":\"{st}\"}}",
                            s.session_id, s.origin, s.width, s.height
                        )
                    } else {
                        format!(
                            "OK: mn viewport-call | op=open | session={} | state={st}",
                            s.session_id
                        )
                    };
                    (0, out)
                }
                Ok(ViewportRpcReply::FramePulled {
                    session,
                    frame,
                    tiles,
                }) => {
                    let st = state_label(session.state);
                    let tile_count = tiles.len();
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"pull\",\"session_id\":\"{}\",\"frame_seq\":{},\"dirty_rect_count\":{},\"tile_count\":{tile_count},\"total_bytes\":{},\"state\":\"{st}\"}}",
                            session.session_id,
                            frame.frame_seq,
                            frame.dirty_rect_count,
                            frame.total_bytes
                        )
                    } else {
                        format!(
                            "OK: mn viewport-call | op=pull | session={} | frame_seq={} | rects={} | tiles={tile_count} | bytes={} | state={st}",
                            session.session_id,
                            frame.frame_seq,
                            frame.dirty_rect_count,
                            frame.total_bytes
                        )
                    };
                    (0, out)
                }
                Ok(ViewportRpcReply::InputAccepted(s)) => {
                    let st = state_label(s.state);
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"input\",\"session_id\":\"{}\",\"state\":\"{st}\"}}",
                            s.session_id
                        )
                    } else {
                        format!(
                            "OK: mn viewport-call | op=input | session={} | state={st}",
                            s.session_id
                        )
                    };
                    (0, out)
                }
                Ok(ViewportRpcReply::TakeoverUpdated(s)) => {
                    let st = state_label(s.state);
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"takeover\",\"session_id\":\"{}\",\"state\":\"{st}\"}}",
                            s.session_id
                        )
                    } else {
                        format!(
                            "OK: mn viewport-call | op=takeover | session={} | state={st}",
                            s.session_id
                        )
                    };
                    (0, out)
                }
                Ok(ViewportRpcReply::TakeoverResumed(s)) => {
                    let st = state_label(s.state);
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"resume\",\"session_id\":\"{}\",\"state\":\"{st}\"}}",
                            s.session_id
                        )
                    } else {
                        format!(
                            "OK: mn viewport-call | op=resume | session={} | state={st}",
                            s.session_id
                        )
                    };
                    (0, out)
                }
                Ok(ViewportRpcReply::SessionClosed(c)) => {
                    let out = if json {
                        format!(
                            "{{\"ok\":true,\"op\":\"close\",\"session_id\":\"{}\",\"disposable_rootfs_wiped\":{},\"zeroed_buffer_bytes\":{},\"vsock_rst_sent\":{}}}",
                            c.session_id,
                            c.disposable_rootfs_wiped,
                            c.zeroed_buffer_bytes,
                            c.vsock_rst_sent
                        )
                    } else {
                        format!(
                            "OK: mn viewport-call | op=close | session={} | wiped={} | zeroed={} | rst={}",
                            c.session_id,
                            c.disposable_rootfs_wiped,
                            c.zeroed_buffer_bytes,
                            c.vsock_rst_sent
                        )
                    };
                    (0, out)
                }
                Err(err) => (2, format!("ERR: mn viewport-call failed: {err:?}")),
            }
        }
        "viewport-check" => {
            let rpc_ok = run_viewport_rpc_conformance().unwrap_or(false);
            match run_viewport_vsock_conformance() {
                Ok(report) => {
                    let all_passed = report.all_passed && rpc_ok;
                    let code = if all_passed { 0 } else { 1 };
                    let out = if json {
                        format!(
                            "{{\"attest_and_cap_enforced\":{},\"ssrf_and_vault_blocked\":{},\"qoi_dirty_rects_and_vsock_ok\":{},\"bandwidth_and_session_caps_enforced\":{},\"takeover_shortcuts_and_idle_reap_ok\":{},\"disposable_teardown_zeroed_ok\":{},\"viewport_rpc_roundtrip_ok\":{},\"all_passed\":{}}}",
                            report.attest_and_cap_enforced,
                            report.ssrf_and_vault_blocked,
                            report.qoi_dirty_rects_and_vsock_ok,
                            report.bandwidth_and_session_caps_enforced,
                            report.takeover_shortcuts_and_idle_reap_ok,
                            report.disposable_teardown_zeroed_ok,
                            rpc_ok,
                            all_passed
                        )
                    } else {
                        format!(
                            "OK: mn viewport-check | attest_cap={} | ssrf_vault={} | qoi_vsock={} | bw_cap={} | takeover_reap={} | zeroed={} | rpc={} | all_passed={}",
                            report.attest_and_cap_enforced,
                            report.ssrf_and_vault_blocked,
                            report.qoi_dirty_rects_and_vsock_ok,
                            report.bandwidth_and_session_caps_enforced,
                            report.takeover_shortcuts_and_idle_reap_ok,
                            report.disposable_teardown_zeroed_ok,
                            rpc_ok,
                            all_passed
                        )
                    };
                    (code, out)
                }
                Err(err) => (1, format!("ERR: mn viewport-check failed: {err:?}")),
            }
        }
        "vsock-check" => match run_vsock_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"hdr_codec_round_trip_ok\":{},\"mux_handshake_and_smuggling_rejected_ok\":{},\"port_allowlist_and_cid_enforced\":{},\"credit_flow_control_and_overrun_blocked\":{},\"conn_limit_and_reset_reclaim_ok\":{},\"all_passed\":{}}}",
                        report.hdr_codec_round_trip_ok,
                        report.mux_handshake_and_smuggling_rejected_ok,
                        report.port_allowlist_and_cid_enforced,
                        report.credit_flow_control_and_overrun_blocked,
                        report.conn_limit_and_reset_reclaim_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn vsock-check | hdr={} | mux={} | allow_cid={} | credit={} | cap_rst={} | all_passed={}",
                        report.hdr_codec_round_trip_ok,
                        report.mux_handshake_and_smuggling_rejected_ok,
                        report.port_allowlist_and_cid_enforced,
                        report.credit_flow_control_and_overrun_blocked,
                        report.conn_limit_and_reset_reclaim_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn vsock-check failed: {err:?}")),
        },
        "tile-check" => {
            let report = run_tile_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"qoi_roundtrip_verified\":{},\"caps_bounds_enforced\":{},\"idle_zero_fps_enforced\":{},\"malformed_header_rejected\":{},\"all_passed\":{}}}",
                    report.qoi_roundtrip_verified,
                    report.caps_bounds_enforced,
                    report.idle_zero_fps_enforced,
                    report.malformed_header_rejected,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn tile-check | qoi_rt={} | bounds={} | idle_zero={} | malformed={} | all_passed={}",
                    report.qoi_roundtrip_verified,
                    report.caps_bounds_enforced,
                    report.idle_zero_fps_enforced,
                    report.malformed_header_rejected,
                    report.all_passed
                )
            };
            (code, out)
        }
        "vfio-plan" => {
            let bdf_raw = flag_value(args, "--bdf").unwrap_or("03:00.0");
            let pci_bdf = match parse_pci_bdf(bdf_raw) {
                Ok(parsed) => parsed,
                Err(err) => return (2, format!("ERR: invalid --bdf value '{bdf_raw}': {err:?}")),
            };
            let iommu_group = match flag_value(args, "--iommu-group") {
                Some(raw) => match raw.parse::<u16>() {
                    Ok(v) => v,
                    Err(_) => {
                        return (2, format!("ERR: invalid --iommu-group value '{raw}'."));
                    }
                },
                None => 12,
            };
            let guest_cid = match flag_value(args, "--cid") {
                Some(raw) => match raw.parse::<u32>() {
                    Ok(v) => v,
                    Err(_) => return (2, format!("ERR: invalid --cid value '{raw}'.")),
                },
                None => 4,
            };
            let spec = CloudHypervisorVfioSpec {
                iommu_group,
                pci_bdf,
                kernel_image_path: "/boot/mandrh-vmlinux".to_owned(),
                rootfs_path: "/var/lib/mandrh/rootfs.erofs".to_owned(),
                vsock_uds_path: "/run/mandrh/vfio-vsock.sock".to_owned(),
                guest_cid,
                vcpu_count: 4,
                mem_mib: 2048,
                allow_fork: false,
                allow_live_migration: false,
                host_driver_unbound: true,
                flr_reset_done: true,
            };
            match build_cloud_hypervisor_vfio_plan(&spec) {
                Ok(plan) => {
                    let out = if json {
                        plan.render_json()
                    } else {
                        format!(
                            "OK: mn vfio-plan | bdf={:02x}:{:02x}.{:x} | iommu_group={} | cid={} | vcpus={} | mem_mib={} | iommu={} | forkable={} | migratable={}",
                            plan.pci_bdf.0,
                            plan.pci_bdf.1,
                            plan.pci_bdf.2,
                            plan.iommu_group,
                            plan.guest_cid,
                            plan.vcpu_count,
                            plan.mem_mib,
                            plan.iommu,
                            plan.forkable,
                            plan.migratable
                        )
                    };
                    (0, out)
                }
                Err(err) => (2, format!("ERR: invalid vfio-plan config: {err:?}")),
            }
        }
        "vmm-plan" => {
            let kernel = flag_value(args, "--kernel").unwrap_or("/boot/mandrh-vmlinux");
            let rootfs = flag_value(args, "--rootfs").unwrap_or("/var/lib/mandrh/rootfs.erofs");
            let vsock = flag_value(args, "--vsock").unwrap_or("/run/mandrh/vsock.sock");
            let cid = match flag_value(args, "--cid") {
                Some(raw) => match raw.parse::<u32>() {
                    Ok(v) => v,
                    Err(_) => return (2, format!("ERR: invalid --cid value '{raw}'.")),
                },
                None => 3,
            };
            let spec = MicroVmLaunchSpec {
                firecracker_version: MIN_FIRECRACKER_VERSION,
                transport: VirtioTransport::Mmio,
                allow_audited_pci: false,
                has_kvm: true,
                uffd_enabled: true,
                vmgenid_enabled: true,
                vcpu_count: 2,
                mem_mib: 512,
                wayland_caps: PixmanWaylandCaps::quarantined_default(),
            };
            match build_firecracker_config(&spec, kernel, rootfs, vsock, cid) {
                Ok(plan) => {
                    let out = if json {
                        plan.render_json()
                    } else {
                        format!(
                            "OK: mn vmm-plan | tier=TierAQuiescedUffd | transport=virtio-mmio | cid={} | vcpus={} | mem_mib={} | ro_rootfs={} | smt={} | seccomp_level={}",
                            plan.guest_cid,
                            plan.vcpu_count,
                            plan.mem_size_mib,
                            plan.ro_rootfs,
                            plan.smt,
                            plan.seccomp_level
                        )
                    };
                    (0, out)
                }
                Err(err) => (2, format!("ERR: invalid vmm-plan config: {err:?}")),
            }
        }
        "vmm-check" => {
            let report = run_vmm_launch_conformance();
            let code = if report.all_passed { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"firecracker_min_enforced\":{},\"virtio_mmio_enforced\":{},\"tier_a_reseed_enforced\":{},\"tier_b_honest_fallback\":{},\"pixman_and_budget_ok\":{},\"all_passed\":{}}}",
                    report.firecracker_min_enforced,
                    report.virtio_mmio_enforced,
                    report.tier_a_reseed_enforced,
                    report.tier_b_honest_fallback,
                    report.pixman_and_budget_ok,
                    report.all_passed
                )
            } else {
                format!(
                    "OK: mn vmm-check | fc_min={} | mmio={} | tier_a_reseed={} | tier_b_fallback={} | caps={} | all_passed={}",
                    report.firecracker_min_enforced,
                    report.virtio_mmio_enforced,
                    report.tier_a_reseed_enforced,
                    report.tier_b_honest_fallback,
                    report.pixman_and_budget_ok,
                    report.all_passed
                )
            };
            (code, out)
        }
        "uki-plan" => {
            let explicit_path = flag_value(args, "--path").map(PathBuf::from);
            let recipe_path = match explicit_path {
                Some(p) => p,
                None if mn_cli::fsio::is_real_file(Path::new(".srx/uki-recipe.yaml")) => {
                    PathBuf::from(".srx/uki-recipe.yaml")
                }
                None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.srx/uki-recipe.yaml"),
            };
            let slot = match flag_value(args, "--slot") {
                Some(raw) => match raw.to_ascii_lowercase().as_str() {
                    "slota" | "slot-a" | "a" => UkSlot::SlotA,
                    "slotb" | "slot-b" | "b" => UkSlot::SlotB,
                    other => {
                        let safe = mn_cli::terminal::sanitize_terminal_text(other);
                        return (
                            2,
                            format!("ERR: invalid --slot value '{safe}'; use SlotA or SlotB."),
                        );
                    }
                },
                None => UkSlot::SlotB,
            };
            match mn_cli::fsio::read_regular_utf8_capped(
                &recipe_path,
                mn_cli::fsio::MAX_CLI_FILE_BYTES,
                ".srx/uki-recipe.yaml",
            ) {
                Ok(raw) => match parse_and_validate_uki_recipe(&raw) {
                    Ok(recipe) => {
                        let plan = build_uki_plan(&recipe, "0.0.1", slot);
                        let slot_name = match plan.slot {
                            UkSlot::SlotA => "SlotA",
                            UkSlot::SlotB => "SlotB",
                        };
                        let out = if json {
                            plan.to_json()
                        } else {
                            let step_list: Vec<String> = plan
                                .steps
                                .iter()
                                .enumerate()
                                .map(|(idx, s)| format!("{}. {}", idx + 1, s.tool))
                                .collect();
                            format!(
                                "UKI plan ({}, zero_python={}, slot={}, tries_left={}): {}",
                                plan.mode,
                                plan.zero_python,
                                slot_name,
                                plan.tries_left,
                                step_list.join(" ")
                            )
                        };
                        (0, out)
                    }
                    Err(err) => (1, format!("ERR: invalid .srx/uki-recipe.yaml: {err:?}")),
                },
                Err(err) => (1, format!("ERR: {err}")),
            }
        }
        "uki-pe-assemble" => {
            let repo_root = if mn_cli::fsio::is_real_file(Path::new("VERSION")) {
                PathBuf::from(".")
            } else {
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
            };
            match run_uki_pe_assemble(&repo_root) {
                Ok(report) => {
                    let code = if report.all_passed { 0 } else { 1 };
                    let out = if json {
                        format!(
                            "{{\"unsigned_uki_ok\":{},\"parse_ok\":{},\"wrote_cache\":{},\"sbsign_present\":{},\"keys_present\":{},\"signed_ok\":{},\"sbsign_pending\":{},\"all_passed\":{}}}",
                            report.unsigned_uki_ok,
                            report.parse_ok,
                            report.wrote_cache,
                            report.sbsign_present,
                            report.keys_present,
                            report.signed_ok,
                            report.sbsign_pending,
                            report.all_passed
                        )
                    } else {
                        format!(
                            "OK: mn uki-pe-assemble | unsigned={} | parse={} | cache={} | sbsign={} | keys={} | signed={} | pending={} | all_passed={}",
                            report.unsigned_uki_ok,
                            report.parse_ok,
                            report.wrote_cache,
                            report.sbsign_present,
                            report.keys_present,
                            report.signed_ok,
                            report.sbsign_pending,
                            report.all_passed
                        )
                    };
                    (code, out)
                }
                Err(err) => (1, format!("ERR: mn uki-pe-assemble failed: {err}")),
            }
        }
        "flash" => {
            let dry_run = args.iter().any(|a| a == "--dry-run");
            let has_confirm_flag = args.iter().any(|a| a == "--confirm-disk");
            let has_seed_flag = args.iter().any(|a| a == "--seed");
            let confirm_disk = flag_value(args, "--confirm-disk");
            let seed_path = flag_value(args, "--seed");

            if has_confirm_flag && confirm_disk.is_none() {
                return (2, "ERR: --confirm-disk requires a target path.".to_owned());
            }
            if has_seed_flag && seed_path.is_none() {
                return (2, "ERR: --seed requires a mandrh-seed.yaml path.".to_owned());
            }
            if let Some(seed_file) = seed_path {
                let raw = match mn_cli::fsio::read_regular_utf8_capped(
                    Path::new(seed_file),
                    mn_cli::fsio::MAX_CLI_FILE_BYTES,
                    "seed",
                ) {
                    Ok(content) => content,
                    Err(err) => {
                        return (2, format!("ERR: {err}"));
                    }
                };
                if let Err(err) = validate_seed_yaml(&raw) {
                    return (2, format!("ERR: invalid mandrh-seed.yaml: {err:?}"));
                }
            }
            if let Some(disk) = confirm_disk {
                if let Err(msg) = validate_confirm_disk(disk) {
                    return (2, msg.to_owned());
                }
                if seed_path.is_none() {
                    return (
                        2,
                        "ERR: --confirm-disk requires --seed mandrh-seed.yaml.".to_owned(),
                    );
                }
                if dry_run {
                    let out = if json {
                        let disk_esc = json_escape(disk);
                        format!(
                            "{{\"ok\":true,\"dry_run\":true,\"disk\":\"{disk_esc}\",\"seed_validated\":true,\"zero_silent_wipe\":true}}"
                        )
                    } else {
                        let disk_safe = mn_cli::terminal::sanitize_terminal_text(disk);
                        format!(
                            "DRY-RUN: validated disk={disk_safe} and mandrh-seed.yaml policy (zero silent SSD wipe)."
                        )
                    };
                    (0, out)
                } else {
                    (
                        2,
                        "ERR: pre-GA safeguard blocks raw disk write without --dry-run; validated disk and seed policy."
                            .to_owned(),
                    )
                }
            } else if dry_run {
                (
                    0,
                    "DRY-RUN: confirm the target disk and supply a mandrh-seed.yaml with a public key."
                        .to_owned(),
                )
            } else {
                (
                    2,
                    "ERR: pass --dry-run or --confirm-disk <path> with --seed mandrh-seed.yaml."
                        .to_owned(),
                )
            }
        }
        "--version" | "-V" | "version" => (0, format!("mn {}", env!("CARGO_PKG_VERSION"))),
        "help" | "-h" | "--help" => (
            0,
            "Usage: mn <--version | status [--json] | doctor [--json] | abi-check [--json] | apic-check [--json] | arena-check [--json] | balloon-check [--json] | blk-check [--json] | cap-audit-check [--json] | cap-check [--json] | cert-check [--json] | cmdline-check [--json] | console-check [--json] | cpio-check [--json] | cpuid-check [--json] | crl-check [--json] | dmar-check [--json] | eat-check [--json] | enroll-check [--json] | envelope-check [--json] | erofs-check [--json] | fs-check [--json] | gpt-check [--json] | irq-check [--json] | net-check [--json] | nv-check [--json] | pci-check [--json] | qcache-check [--json] | quota-check [--json] | ratchet-check [--json] | ring-check [--json] | rng-check [--json] | sb-check [--json] | sim [--json] | init-sim [--json] | iommu-check [--json] | ipc-check [--json] | keywrap-check [--json] | attest-sim [--json] | audit-check [--json] | boot-check [--json] | breakglass-check [--json] | cgroup-check [--json] | gui-check [--json] | kv-check [--json] | lock-check [--path <file>] [--json] | luks-check [--json] | membrane-check [--json] | mesh-check [--json] | migration-check [--json] | mmio-check [--json] | msr-check [--json] | pair-check [--json] | pe-uki-check [--json] | policy-check [--json] | proxy-check [--json] | quote-check [--json] | ring0-sim [--json] | rpc-call [--json] --socket <path> [--op <status|uki-status|fork|commit|abort|attest|uki-bless>] [--seq <u32>] [--depth <u8>] [--dirty-ram <u32>] [--dirty-disk <u32>] [--promote] [--tier <measured|tee>] [--healthy <true|false>] [--schema-ok <true|false>] | rpc-serve [--json] --socket <path> [--max-requests <N>] | rpc-sim [--json] | scene-check [--json] | sched-check [--json] | seccomp-check [--json] | snap-check [--json] | sshsig-check [--json] | state-check [--json] | state-nv-live-check [--json] | sysctl-check [--json] | tcb-check [--json] | tile-check [--json] | timer-check [--json] | token-check [--json] | tpm-log-check [--json] | uart-check [--json] | uffd-check [--json] | vcpu-check [--json] | verity-check [--json] | vfio-plan [--json] [--bdf <BB:DD.F>] [--iommu-group <u16>] [--cid <u32>] | viewport-call [--json] --socket <path> [--op <open|pull|input|takeover|resume|close>] [--seq <u32>] [--session <id>] [--url <url>] [--width <u16>] [--height <u16>] [--fps <u8>] [--guest-port <u32>] [--tier <measured|tee>] [--actor <agent|human>] [--kind <click|move|scroll|key|text|navigate>] [--payload <str>] [--accept] [--now-ns <u64>] | viewport-check [--json] | viewport-serve [--json] --socket <path> [--allowlist <hosts>] [--min-tier <measured|tee>] [--max-requests <N>] | vmm-check [--json] | vmm-plan [--json] [--kernel <path>] [--rootfs <path>] [--vsock <path>] [--cid <u32>] | vring-check [--json] | vsock-check [--json] | watchdog-check [--json] | hw-probe [--json] | uki-plan [--path <file>] [--slot <SlotA|SlotB>] [--json] | uki-pe-assemble [--json] | flash --dry-run [--confirm-disk <path> --seed <file>] | vacuum-check [--json] | fc-launch [--json] [--execute [--require-mandrh]] [--kernel <path>] [--rootfs <path>] | tpm-live-check [--json] | swtpm-check [--json] | dm-live-check [--json] | prng-reseed-check [--json] | mesh-live-check [--json]>"
                .to_owned(),
        ),
        other => (
            2,
            format!(
                "ERR: unknown mn subcommand '{}'. Run `mn help`.",
                mn_cli::terminal::sanitize_terminal_text(other)
            ),
        ),
    }
}

fn main() -> ExitCode {
    let args = match parse_args_os(env::args_os().skip(1)) {
        Ok(args) => args,
        Err(err) => {
            eprintln!("ERR: {}", mn_cli::terminal::sanitize_terminal_text(&err));
            return ExitCode::from(2);
        }
    };
    let (code, output) = run_cli(&args);
    if code == 0 {
        println!("{output}");
        ExitCode::SUCCESS
    } else {
        eprintln!("{}", mn_cli::terminal::sanitize_terminal_text(&output));
        ExitCode::from(code as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::run_cli;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn status_json_reports_twelve_ops() {
        let (code, out) = run_cli(&args(&["status", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"abi_ops\":12"));
        assert!(out.contains("\"name\":\"mandrh\""));
    }

    #[test]
    fn doctor_json_verifies_invariants() {
        let (code, out) = run_cli(&args(&["doctor", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"ok\":true"));
        assert!(out.contains("\"abi_codec_ok\":true"));
        assert!(out.contains("\"acpi_dmar_ok\":true"));
        assert!(out.contains("\"attest_token_ok\":true"));
        assert!(out.contains("\"cap_audit_ok\":true"));
        assert!(out.contains("\"cap_ring_ok\":true"));
        assert!(out.contains("\"cap_table_ok\":true"));
        assert!(out.contains("\"cert_chain_ok\":true"));
        assert!(out.contains("\"cmdline_policy_ok\":true"));
        assert!(out.contains("\"mac_envelope_ok\":true"));
        assert!(out.contains("\"cpuid_filter_ok\":true"));
        assert!(out.contains("\"eat_claims_ok\":true"));
        assert!(out.contains("\"luks2_header_ok\":true"));
        assert!(out.contains("\"gpt_layout_ok\":true"));
        assert!(out.contains("\"initrd_cpio_ok\":true"));
        assert!(out.contains("\"irq_router_ok\":true"));
        assert!(out.contains("\"mem_arena_ok\":true"));
        assert!(out.contains("\"msr_filter_ok\":true"));
        assert!(out.contains("\"net_tap_ok\":true"));
        assert!(out.contains("\"nv_counter_ok\":true"));
        assert!(out.contains("\"pci_ecam_ok\":true"));
        assert!(out.contains("\"quote_cache_ok\":true"));
        assert!(out.contains("\"quota_ledger_ok\":true"));
        assert!(out.contains("\"secureboot_db_ok\":true"));
        assert!(out.contains("\"ratchet_ok\":true"));
        assert!(out.contains("\"tcb_policy_ok\":true"));
        assert!(out.contains("\"sshsig_ok\":true"));
        assert!(out.contains("\"sysctl_policy_ok\":true"));
        assert!(out.contains("\"uart_console_ok\":true"));
        assert!(out.contains("\"uffd_pager_ok\":true"));
        assert!(out.contains("\"virtio_balloon_ok\":true"));
        assert!(out.contains("\"virtio_blk_ok\":true"));
        assert!(out.contains("\"virtio_console_ok\":true"));
        assert!(out.contains("\"virtio_fs_ok\":true"));
        assert!(out.contains("\"virtio_rng_ok\":true"));
        assert!(out.contains("\"cuckoo_rejected\":true"));
        assert!(out.contains("\"pcr11_unconditional\":true"));
        assert!(out.contains("\"sim_ok\":true"));
        assert!(out.contains("\"ipc_ok\":true"));
        assert!(out.contains("\"init_sim_ok\":true"));
        assert!(out.contains("\"iommu_pt_ok\":true"));
        assert!(out.contains("\"attest_sim_ok\":true"));
        assert!(out.contains("\"crl_ok\":true"));
        assert!(out.contains("\"quote_ok\":true"));
        assert!(out.contains("\"enroll_ok\":true"));
        assert!(out.contains("\"ring0_sim_ok\":true"));
        assert!(out.contains("\"sched_ok\":true"));
        assert!(out.contains("\"timer_ok\":true"));
        assert!(out.contains("\"mmio_ok\":true"));
        assert!(out.contains("\"vcpu_ok\":true"));
        assert!(out.contains("\"verity_ok\":true"));
        assert!(out.contains("\"erofs_ok\":true"));
        assert!(out.contains("\"state_aead_ok\":true"));
        assert!(out.contains("\"tpm_log_ok\":true"));
        assert!(out.contains("\"vmm_check_ok\":true"));
        assert!(out.contains("\"vmm_plan_ok\":true"));
        assert!(out.contains("\"vfio_plan_ok\":true"));
        assert!(out.contains("\"vring_ok\":true"));
        assert!(out.contains("\"vsock_ok\":true"));
        assert!(out.contains("\"watchdog_ok\":true"));
        assert!(out.contains("\"membrane_ok\":true"));
        assert!(out.contains("\"migration_ok\":true"));
        assert!(out.contains("\"pairing_ok\":true"));
        assert!(out.contains("\"pe_uki_ok\":true"));
        assert!(out.contains("\"kv_pool_ok\":true"));
        assert!(out.contains("\"keywrap_ok\":true"));
        assert!(out.contains("\"audit_chain_ok\":true"));
        assert!(out.contains("\"policy_ok\":true"));
        assert!(out.contains("\"mesh_ok\":true"));
        assert!(out.contains("\"gui_vfio_ok\":true"));
        assert!(out.contains("\"proxy_airlock_ok\":true"));
        assert!(out.contains("\"scene_ok\":true"));
        assert!(out.contains("\"seccomp_ok\":true"));
        assert!(out.contains("\"snapshot_ok\":true"));
        assert!(out.contains("\"tile_ok\":true"));
        assert!(out.contains("\"breakglass_ok\":true"));
        assert!(out.contains("\"boot_entries_ok\":true"));
        assert!(out.contains("\"cgroup_ok\":true"));
        assert!(out.contains("\"rpc_sim_ok\":true"));
        assert!(out.contains("\"rpc_stream_ok\":true"));
    }

    #[test]
    fn cpuid_check_and_fs_check_json_report_all_passed() {
        let (cc, co) = run_cli(&args(&["cpuid-check", "--json"]));
        assert_eq!(cc, 0);
        assert!(co.contains("\"all_passed\":true"));
        assert!(co.contains("\"nested_virt_tsx_sgx_stripped_ok\":true"));
        assert!(co.contains("\"no_std_zero_alloc_verified\":true"));

        let (fc, fo) = run_cli(&args(&["fs-check", "--json"]));
        assert_eq!(fc, 0);
        assert!(fo.contains("\"all_passed\":true"));
        assert!(fo.contains("\"traversal_symlink_and_mknod_blocked\":true"));
    }

    #[test]
    fn eat_check_and_luks_check_json_report_all_passed() {
        let (ec, eo) = run_cli(&args(&["eat-check", "--json"]));
        assert_eq!(ec, 0);
        assert!(eo.contains("\"all_passed\":true"));
        assert!(eo.contains("\"secboot_false_and_debug_enabled_rejected\":true"));

        let (lc, lo) = run_cli(&args(&["luks-check", "--json"]));
        assert_eq!(lc, 0);
        assert!(lo.contains("\"all_passed\":true"));
        assert!(lo.contains("\"dual_header_torn_write_recovery_ok\":true"));
    }

    #[test]
    fn apic_check_and_console_check_json_report_all_passed() {
        let (ac, ao) = run_cli(&args(&["apic-check", "--json"]));
        assert_eq!(ac, 0);
        assert!(ao.contains("\"all_passed\":true"));
        assert!(ao.contains("\"tsc_deadline_fire_and_eoi_ok\":true"));
        assert!(ao.contains("\"no_std_zero_alloc_verified\":true"));

        let (cc, co) = run_cli(&args(&["console-check", "--json"]));
        assert_eq!(cc, 0);
        assert!(co.contains("\"all_passed\":true"));
        assert!(co.contains("\"ansi_bidi_and_ctrl_sanitized_ok\":true"));
    }

    #[test]
    fn quota_check_and_sb_check_json_report_all_passed() {
        let (qc, qo) = run_cli(&args(&["quota-check", "--json"]));
        assert_eq!(qc, 0);
        assert!(qo.contains("\"all_passed\":true"));
        assert!(qo.contains("\"repeated_overage_quarantines_without_sibling_impact\":true"));
        assert!(qo.contains("\"no_std_zero_alloc_verified\":true"));

        let (sc, so) = run_cli(&args(&["sb-check", "--json"]));
        assert_eq!(sc, 0);
        assert!(so.contains("\"all_passed\":true"));
        assert!(so.contains("\"dbx_overrides_db_for_image_and_signer\":true"));
    }

    #[test]
    fn envelope_check_and_msr_check_json_report_all_passed() {
        let (cc, co) = run_cli(&args(&["envelope-check", "--json"]));
        assert_eq!(cc, 0);
        assert!(co.contains("\"all_passed\":true"));
        assert!(co.contains("\"non_canonical_and_indefinite_cbor_rejected\":true"));
        assert!(co.contains("\"mac_input_deterministic_ok\":true"));

        let (mc, mo) = run_cli(&args(&["msr-check", "--json"]));
        assert_eq!(mc, 0);
        assert!(mo.contains("\"all_passed\":true"));
        assert!(mo.contains("\"spec_ctrl_and_efer_downgrade_blocked\":true"));
        assert!(mo.contains("\"no_std_zero_alloc_verified\":true"));
    }

    #[test]
    fn balloon_check_and_sysctl_check_json_report_all_passed() {
        let (bc, bo) = run_cli(&args(&["balloon-check", "--json"]));
        assert_eq!(bc, 0);
        assert!(bo.contains("\"all_passed\":true"));
        assert!(bo.contains("\"rogue_deflate_below_host_target_blocked\":true"));

        let (sc, so) = run_cli(&args(&["sysctl-check", "--json"]));
        assert_eq!(sc, 0);
        assert!(so.contains("\"all_passed\":true"));
        assert!(so.contains("\"core_pattern_pipe_and_modprobe_helper_rejected\":true"));
    }

    #[test]
    fn pci_check_and_token_check_json_report_all_passed() {
        let (pc, po) = run_cli(&args(&["pci-check", "--json"]));
        assert_eq!(pc, 0);
        assert!(po.contains("\"all_passed\":true"));
        assert!(po.contains("\"bus_master_blocked_until_iommu_armed\":true"));
        assert!(po.contains("\"no_std_zero_alloc_verified\":true"));

        let (tc, to) = run_cli(&args(&["token-check", "--json"]));
        assert_eq!(tc, 0);
        assert!(to.contains("\"all_passed\":true"));
        assert!(to.contains("\"tamper_channel_swap_and_audience_mismatch_rejected\":true"));
    }

    #[test]
    fn cap_audit_check_and_cmdline_check_json_report_all_passed() {
        let (ac, ao) = run_cli(&args(&["cap-audit-check", "--json"]));
        assert_eq!(ac, 0);
        assert!(ao.contains("\"all_passed\":true"));
        assert!(ao.contains("\"no_std_zero_alloc_verified\":true"));

        let (cc, co) = run_cli(&args(&["cmdline-check", "--json"]));
        assert_eq!(cc, 0);
        assert!(co.contains("\"all_passed\":true"));
        assert!(co.contains("\"last_wins_override_and_rw_rejected\":true"));
    }

    #[test]
    fn qcache_check_and_rng_check_json_report_all_passed() {
        let (qc, qo) = run_cli(&args(&["qcache-check", "--json"]));
        assert_eq!(qc, 0);
        assert!(qo.contains("\"all_passed\":true"));
        assert!(qo.contains("\"crl_epoch_advance_evicts_stale_entries\":true"));

        let (rc, ro) = run_cli(&args(&["rng-check", "--json"]));
        assert_eq!(rc, 0);
        assert!(ro.contains("\"all_passed\":true"));
        assert!(ro.contains("\"fork_epoch_blocks_read_until_reseed\":true"));
    }

    #[test]
    fn cpio_check_and_dmar_check_json_report_all_passed() {
        let (cc, co) = run_cli(&args(&["cpio-check", "--json"]));
        assert_eq!(cc, 0);
        assert!(co.contains("\"all_passed\":true"));
        assert!(co.contains("\"padding_tamper_and_trailing_garbage_rejected\":true"));

        let (dc, do_out) = run_cli(&args(&["dmar-check", "--json"]));
        assert_eq!(dc, 0);
        assert!(do_out.contains("\"all_passed\":true"));
        assert!(do_out.contains("\"rmrr_overlap_with_drhd_mmio_rejected\":true"));
        assert!(do_out.contains("\"no_std_zero_alloc_verified\":true"));
    }

    #[test]
    fn blk_check_and_uart_check_json_report_all_passed() {
        let (bc, bo) = run_cli(&args(&["blk-check", "--json"]));
        assert_eq!(bc, 0);
        assert!(bo.contains("\"all_passed\":true"));
        assert!(bo.contains("\"read_only_device_blocks_write_and_discard\":true"));

        let (uc, uo) = run_cli(&args(&["uart-check", "--json"]));
        assert_eq!(uc, 0);
        assert!(uo.contains("\"all_passed\":true"));
        assert!(uo.contains("\"ansi_escape_and_ctrl_injection_sanitized\":true"));
        assert!(uo.contains("\"no_std_zero_alloc_verified\":true"));
    }

    #[test]
    fn nv_check_and_tcb_check_json_report_all_passed() {
        let (nc, no) = run_cli(&args(&["nv-check", "--json"]));
        assert_eq!(nc, 0);
        assert!(no.contains("\"all_passed\":true"));
        assert!(no.contains("\"disk_behind_tpm_rollback_rejected\":true"));

        let (tc, to) = run_cli(&args(&["tcb-check", "--json"]));
        assert_eq!(tc, 0);
        assert!(to.contains("\"all_passed\":true"));
        assert!(to.contains("\"single_component_ucode_downgrade_rejected\":true"));
    }

    #[test]
    fn arena_check_and_net_check_json_report_all_passed() {
        let (ac, ao) = run_cli(&args(&["arena-check", "--json"]));
        assert_eq!(ac, 0);
        assert!(ao.contains("\"all_passed\":true"));
        assert!(ao.contains("\"scrub_on_free_prevents_cross_domain_leak\":true"));
        assert!(ao.contains("\"no_std_zero_alloc_verified\":true"));

        let (nc, no) = run_cli(&args(&["net-check", "--json"]));
        assert_eq!(nc, 0);
        assert!(no.contains("\"all_passed\":true"));
        assert!(no.contains("\"imds_rfc1918_and_loopback_blocked\":true"));
    }

    #[test]
    fn cap_check_and_sshsig_check_json_report_all_passed() {
        let (cc, co) = run_cli(&args(&["cap-check", "--json"]));
        assert_eq!(cc, 0);
        assert!(co.contains("\"all_passed\":true"));
        assert!(co.contains("\"iterative_cascade_revocation_complete\":true"));
        assert!(co.contains("\"no_std_zero_alloc_verified\":true"));

        let (sc, so) = run_cli(&args(&["sshsig-check", "--json"]));
        assert_eq!(sc, 0);
        assert!(so.contains("\"all_passed\":true"));
        assert!(so.contains("\"unknown_signer_and_tamper_rejected\":true"));
    }

    #[test]
    fn ratchet_check_and_uffd_check_json_report_all_passed() {
        let (rc, ro) = run_cli(&args(&["ratchet-check", "--json"]));
        assert_eq!(rc, 0);
        assert!(ro.contains("\"all_passed\":true"));
        assert!(ro.contains("\"out_of_order_and_replay_window_enforced\":true"));
        assert!(ro.contains("\"epoch_rekey_and_close_zeroize_ok\":true"));

        let (uc, uo) = run_cli(&args(&["uffd-check", "--json"]));
        assert_eq!(uc, 0);
        assert!(uo.contains("\"all_passed\":true"));
        assert!(uo.contains("\"base_snapshot_immutability_verified\":true"));
        assert!(uo.contains("\"dirty_ram_budget_and_oob_rejected\":true"));
    }

    #[test]
    fn gpt_check_and_irq_check_json_report_all_passed() {
        let (gc, go) = run_cli(&args(&["gpt-check", "--json"]));
        assert_eq!(gc, 0);
        assert!(go.contains("\"all_passed\":true"));
        assert!(go.contains("\"swap_and_writable_rootfs_rejected\":true"));
        assert!(go.contains("\"mandatory_ab_partitions_enforced\":true"));

        let (ic, io) = run_cli(&args(&["irq-check", "--json"]));
        assert_eq!(ic, 0);
        assert!(io.contains("\"all_passed\":true"));
        assert!(io.contains("\"cross_domain_msi_spoof_blocked\":true"));
        assert!(io.contains("\"no_std_zero_alloc_verified\":true"));
    }

    #[test]
    fn cert_check_and_ring_check_json_report_all_passed() {
        let (cc, co) = run_cli(&args(&["cert-check", "--json"]));
        assert_eq!(cc, 0);
        assert!(co.contains("\"all_passed\":true"));
        assert!(co.contains("\"three_level_chain_verified_ok\":true"));
        assert!(co.contains("\"intermediate_crl_revocation_cascades_ok\":true"));

        let (rc, ro) = run_cli(&args(&["ring-check", "--json"]));
        assert_eq!(rc, 0);
        assert!(ro.contains("\"all_passed\":true"));
        assert!(ro.contains("\"fifo_and_u32_wrap_around_ok\":true"));
        assert!(ro.contains("\"no_std_zero_alloc_verified\":true"));
    }

    #[test]
    fn boot_check_and_cgroup_check_json_report_all_passed() {
        let (bc, bo) = run_cli(&args(&["boot-check", "--json"]));
        assert_eq!(bc, 0);
        assert!(bo.contains("\"all_passed\":true"));
        assert!(bo.contains("\"trial_exhaustion_falls_back_to_blessed_slot\":true"));
        assert!(bo.contains("\"traversal_and_editor_yes_rejected\":true"));

        let (cc, co) = run_cli(&args(&["cgroup-check", "--json"]));
        assert_eq!(cc, 0);
        assert!(co.contains("\"all_passed\":true"));
        assert!(co.contains("\"swap_and_unbounded_max_rejected\":true"));
        assert!(co.contains("\"traversal_compartment_id_rejected\":true"));
    }

    #[test]
    fn enroll_check_and_timer_check_json_report_all_passed() {
        let (ec, eo) = run_cli(&args(&["enroll-check", "--json"]));
        assert_eq!(ec, 0);
        assert!(eo.contains("\"all_passed\":true"));
        assert!(eo.contains("\"reflection_attack_rejected\":true"));
        assert!(eo.contains("\"identity_swap_changes_transcript_and_sas\":true"));

        let (tc, to) = run_cli(&args(&["timer-check", "--json"]));
        assert_eq!(tc, 0);
        assert!(to.contains("\"all_passed\":true"));
        assert!(to.contains("\"quarantine_purges_armed_timers_ok\":true"));
        assert!(to.contains("\"no_std_zero_alloc_verified\":true"));
    }

    #[test]
    fn pe_uki_check_and_vring_check_json_report_all_passed() {
        let (ua, uo) = run_cli(&args(&["uki-pe-assemble", "--json"]));
        assert_eq!(ua, 0);
        assert!(uo.contains("\"unsigned_uki_ok\":true"));
        assert!(uo.contains("\"all_passed\":true"));

        let (pc, po) = run_cli(&args(&["pe-uki-check", "--json"]));
        assert_eq!(pc, 0);
        assert!(po.contains("\"all_passed\":true"));
        assert!(po.contains("\"authenticode_ignores_checksum_and_detects_tamper\":true"));
        assert!(po.contains("\"wx_section_rejected\":true"));

        let (vc, vo) = run_cli(&args(&["vring-check", "--json"]));
        assert_eq!(vc, 0);
        assert!(vo.contains("\"all_passed\":true"));
        assert!(vo.contains("\"cyclic_descriptor_loop_blocked\":true"));
        assert!(vo.contains("\"read_after_write_order_blocked\":true"));
    }

    #[test]
    fn iommu_check_and_quote_check_json_report_all_passed() {
        let (ic, io) = run_cli(&args(&["iommu-check", "--json"]));
        assert_eq!(ic, 0);
        assert!(io.contains("\"all_passed\":true"));
        assert!(io.contains("\"dma_after_free_blocked_until_iotlb_flush\":true"));
        assert!(io.contains("\"no_std_zero_alloc_verified\":true"));

        let (qc, qo) = run_cli(&args(&["quote-check", "--json"]));
        assert_eq!(qc, 0);
        assert!(qo.contains("\"all_passed\":true"));
        assert!(qo.contains("\"debug_and_padding_tamper_rejected\":true"));
        assert!(qo.contains("\"tcb_rollback_and_crl_revocation_rejected\":true"));
    }

    #[test]
    fn tpm_log_check_and_vsock_check_json_report_all_passed() {
        let (tc, to) = run_cli(&args(&["tpm-log-check", "--json"]));
        assert_eq!(tc, 0);
        assert!(to.contains("\"all_passed\":true"));
        assert!(to.contains("\"pcr11_lock_before_srxd_enforced\":true"));
        assert!(to.contains("\"core_separators_enforced\":true"));

        let (vc, vo) = run_cli(&args(&["vsock-check", "--json"]));
        assert_eq!(vc, 0);
        assert!(vo.contains("\"all_passed\":true"));
        assert!(vo.contains("\"credit_flow_control_and_overrun_blocked\":true"));
        assert!(vo.contains("\"mux_handshake_and_smuggling_rejected_ok\":true"));

        let (vpc, vpo) = run_cli(&args(&["viewport-check", "--json"]));
        assert_eq!(vpc, 0);
        assert!(vpo.contains("\"all_passed\":true"));
        assert!(vpo.contains("\"attest_and_cap_enforced\":true"));
        assert!(vpo.contains("\"ssrf_and_vault_blocked\":true"));
        assert!(vpo.contains("\"qoi_dirty_rects_and_vsock_ok\":true"));
        assert!(vpo.contains("\"bandwidth_and_session_caps_enforced\":true"));
        assert!(vpo.contains("\"takeover_shortcuts_and_idle_reap_ok\":true"));
        assert!(vpo.contains("\"disposable_teardown_zeroed_ok\":true"));
        assert!(vpo.contains("\"viewport_rpc_roundtrip_ok\":true"));

        let (vpt, vpt_out) = run_cli(&args(&["viewport-check"]));
        assert_eq!(vpt, 0);
        assert!(vpt_out.contains("OK: mn viewport-check"));
        assert!(vpt_out.contains("all_passed=true"));

        let (vac_c, vac_o) = run_cli(&args(&["vacuum-check", "--json"]));
        assert_eq!(vac_c, 0);
        assert!(vac_o.contains("\"all_passed\":true"));
        assert!(vac_o.contains("\"path_injection_rejected\":true"));

        for verb in ["run", "fc-launch"] {
            let (code, output) = run_cli(&args(&[verb, "--require-mandrh"]));
            assert_eq!(code, 2);
            assert!(output.contains("requires --execute"));
        }
        let (fc_c, fc_o) = run_cli(&args(&["fc-launch", "--json"]));
        assert!(fc_o.contains("\"mandrh_marker_required\":false"));
        assert_eq!(fc_c, 0);
        assert!(fc_o.contains("\"all_passed\":true"));
        assert!(fc_o.contains("\"launched\":false"));
        assert!(fc_o.contains("\"guest_ready\":false"));
        assert!(fc_o.contains("\"backend\":\"model\""));

        let (tl_c, tl_o) = run_cli(&args(&["tpm-live-check", "--json"]));
        assert_eq!(tl_c, 0);
        assert!(tl_o.contains("\"all_passed\":true"));
        assert!(tl_o.contains("\"host_tpm_untouched\":true"));

        let (sw_c, sw_o) = run_cli(&args(&["swtpm-check", "--json"]));
        assert_eq!(sw_c, 0);
        assert!(sw_o.contains("\"all_passed\":true"));
        assert!(sw_o.contains("\"host_tpm_untouched\":true"));
        if sw_o.contains("\"swtpm_present\":true") {
            assert!(sw_o.contains("\"live_nv_ok\":true"));
            assert!(sw_o.contains("\"nv_increment_ok\":true"));
        }

        let (dm_c, dm_o) = run_cli(&args(&["dm-live-check", "--json"]));
        assert_eq!(dm_c, 0);
        assert!(dm_o.contains("\"all_passed\":true"));

        let (pr_c, pr_o) = run_cli(&args(&["prng-reseed-check", "--json"]));
        assert_eq!(pr_c, 0);
        assert!(pr_o.contains("\"all_passed\":true"));
        assert!(pr_o.contains("\"branches_diverge_after_reseed\":true"));

        let (ml_c, ml_o) = run_cli(&args(&["mesh-live-check", "--json"]));
        assert_eq!(ml_c, 0);
        assert!(ml_o.contains("\"all_passed\":true"));
        assert!(ml_o.contains("\"mn2_hw_ready\":false"));
    }

    #[test]
    fn abi_check_and_crl_check_json_report_all_passed() {
        let (ac, ao) = run_cli(&args(&["abi-check", "--json"]));
        assert_eq!(ac, 0);
        assert!(ao.contains("\"all_passed\":true"));
        assert!(ao.contains("\"no_std_zero_alloc_verified\":true"));
        assert!(ao.contains("\"fail_closed_rejections_ok\":true"));

        let (cc, co) = run_cli(&args(&["crl-check", "--json"]));
        assert_eq!(cc, 0);
        assert!(co.contains("\"all_passed\":true"));
        assert!(co.contains("\"monotonic_epoch_enforced\":true"));
        assert!(co.contains("\"tamper_and_order_rejected\":true"));
    }

    #[test]
    fn seccomp_check_and_vcpu_check_json_report_all_passed() {
        let (sc, so) = run_cli(&args(&["seccomp-check", "--json"]));
        assert_eq!(sc, 0);
        assert!(so.contains("\"all_passed\":true"));
        assert!(so.contains("\"arch_confusion_killed\":true"));
        assert!(so.contains("\"forbidden_syscalls_rejected_at_compile\":true"));

        let (vc, vo) = run_cli(&args(&["vcpu-check", "--json"]));
        assert_eq!(vc, 0);
        assert!(vo.contains("\"all_passed\":true"));
        assert!(vo.contains("\"privileged_trap_quarantines_vcpu\":true"));
        assert!(vo.contains("\"irq_exit_domain_enforced\":true"));
    }

    #[test]
    fn erofs_check_and_keywrap_check_json_report_all_passed() {
        let (ec, eo) = run_cli(&args(&["erofs-check", "--json"]));
        assert_eq!(ec, 0);
        assert!(eo.contains("\"all_passed\":true"));
        assert!(eo.contains("\"verity_pairing_verified\":true"));
        assert!(eo.contains("\"reproducible_zero_timestamp_enforced\":true"));

        let (kc, ko) = run_cli(&args(&["keywrap-check", "--json"]));
        assert_eq!(kc, 0);
        assert!(ko.contains("\"all_passed\":true"));
        assert!(ko.contains("\"wrap_unwrap_roundtrip_and_zeroize_ok\":true"));
        assert!(ko.contains("\"single_bit_tamper_rejected\":true"));
    }

    #[test]
    fn mesh_check_and_mmio_check_json_report_all_passed() {
        let (mc, mo) = run_cli(&args(&["mesh-check", "--json"]));
        assert_eq!(mc, 0);
        assert!(mo.contains("\"all_passed\":true"));
        assert!(mo.contains("\"vfio_non_forkable_placement_enforced\":true"));
        assert!(mo.contains("\"migration_class_routing_ok\":true"));

        let (mmc, mmo) = run_cli(&args(&["mmio-check", "--json"]));
        assert_eq!(mmc, 0);
        assert!(mmo.contains("\"all_passed\":true"));
        assert!(mmo.contains("\"wx_invariant_enforced\":true"));
        assert!(mmo.contains("\"cross_domain_mmio_blocked\":true"));
    }

    #[test]
    fn ipc_check_and_state_check_json_report_all_passed() {
        let (ipc_code, ipc_out) = run_cli(&args(&["ipc-check", "--json"]));
        assert_eq!(ipc_code, 0);
        assert!(ipc_out.contains("\"all_passed\":true"));
        assert!(ipc_out.contains("\"blob_seal_and_ro_map_ok\":true"));
        assert!(ipc_out.contains("\"endpoint_revoke_purges_queue_ok\":true"));

        let (st_code, st_out) = run_cli(&args(&["state-check", "--json"]));
        assert_eq!(st_code, 0);
        assert!(st_out.contains("\"all_passed\":true"));
        assert!(st_out.contains("\"epoch_rollback_and_replay_rejected\":true"));
        assert!(st_out.contains("\"wrong_kind_aad_rejected\":true"));
        assert!(st_out.contains("\"fork_reseed_and_nonce_uniqueness_ok\":true"));
        assert!(st_out.contains("\"legacy_v1_rejected\":true"));

        let (nv_code, nv_out) = run_cli(&args(&["state-nv-live-check", "--json"]));
        assert_eq!(nv_code, 0);
        assert!(nv_out.contains("\"all_passed\":true"));
        assert!(nv_out.contains("\"host_tpm_untouched\":true"));
        if nv_out.contains("\"swtpm_present\":true") {
            assert!(nv_out.contains("\"live_nv_ok\":true"));
            assert!(nv_out.contains("\"rollback_rejected\":true"));
        }
    }

    #[test]
    fn kv_check_and_watchdog_check_json_report_all_passed() {
        let (kv_code, kv_out) = run_cli(&args(&["kv-check", "--json"]));
        assert_eq!(kv_code, 0);
        assert!(kv_out.contains("\"all_passed\":true"));
        assert!(kv_out.contains("\"exceeds_two_slots\":true"));
        assert!(kv_out.contains("\"cross_lineage_isolated\":true"));
        assert!(kv_out.contains("\"ifc_lattice_enforced\":true"));
        assert!(kv_out.contains("\"epoch_pinning_enforced\":true"));

        let (wd_code, wd_out) = run_cli(&args(&["watchdog-check", "--json"]));
        assert_eq!(wd_code, 0);
        assert!(wd_out.contains("\"all_passed\":true"));
        assert!(wd_out.contains("\"vmgenid_monotonic_enforced\":true"));
        assert!(wd_out.contains("\"prng_barriers_enforced\":true"));
        assert!(wd_out.contains("\"stalled_branch_reaped\":true"));
        assert!(wd_out.contains("\"budget_reclaimed_ok\":true"));
    }

    #[test]
    fn membrane_migration_and_pair_checks_report_all_passed() {
        let (mc, mo) = run_cli(&args(&["membrane-check", "--json"]));
        assert_eq!(mc, 0);
        assert!(mo.contains("\"all_passed\":true"));
        assert!(mo.contains("\"sealed_egress_blocked\":true"));
        assert!(mo.contains("\"duplicate_replay_blocked\":true"));

        let (mgc, mgo) = run_cli(&args(&["migration-check", "--json"]));
        assert_eq!(mgc, 0);
        assert!(mgo.contains("\"all_passed\":true"));
        assert!(mgo.contains("\"rewrap_before_attest_blocked\":true"));
        assert!(mgo.contains("\"origin_key_zeroized\":true"));

        let (pc, po) = run_cli(&args(&["pair-check", "--json"]));
        assert_eq!(pc, 0);
        assert!(po.contains("\"all_passed\":true"));
        assert!(po.contains("\"lan_listeners_blocked\":true"));
        assert!(po.contains("\"tofu_blocked\":true"));
        assert!(po.contains("\"lockout_enforced\":true"));
    }

    #[test]
    fn audit_check_and_gui_check_report_all_passed() {
        let (ac, ao) = run_cli(&args(&["audit-check", "--json"]));
        assert_eq!(ac, 0);
        assert!(ao.contains("\"all_passed\":true"));
        assert!(ao.contains("\"schema_freeze_enforced\":true"));
        assert!(ao.contains("\"tamper_detected\":true"));

        let (gc, go) = run_cli(&args(&["gui-check", "--json"]));
        assert_eq!(gc, 0);
        assert!(go.contains("\"all_passed\":true"));
        assert!(go.contains("\"xwayland_isolated\":true"));
        assert!(go.contains("\"flr_reset_enforced\":true"));
    }

    #[test]
    fn breakglass_check_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["breakglass-check", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"algorithm_enforced\":true"));
        assert!(out.contains("\"replay_rejected\":true"));
        assert!(out.contains("\"revoked_epoch_rejected\":true"));
        assert!(out.contains("\"ttl_enforced\":true"));
        assert!(out.contains("\"disabled_without_verifier\":true"));
    }

    #[test]
    fn sched_check_and_verity_check_report_all_passed() {
        let (sc, so) = run_cli(&args(&["sched-check", "--json"]));
        assert_eq!(sc, 0);
        assert!(so.contains("\"all_passed\":true"));
        assert!(so.contains("\"irq_exclusivity_enforced\":true"));
        assert!(so.contains("\"quantum_fairness_enforced\":true"));
        assert!(so.contains("\"quarantine_deschedules_ok\":true"));
        assert!(so.contains("\"no_std_zero_alloc_verified\":true"));

        let (vc, vo) = run_cli(&args(&["verity-check", "--json"]));
        assert_eq!(vc, 0);
        assert!(vo.contains("\"all_passed\":true"));
        assert!(vo.contains("\"merkle_root_deterministic\":true"));
        assert!(vo.contains("\"all_blocks_verified\":true"));
        assert!(vo.contains("\"single_bit_tamper_rejected\":true"));
        assert!(vo.contains("\"salt_mismatch_rejected\":true"));
        assert!(vo.contains("\"odd_block_count_verified\":true"));
    }

    #[test]
    fn policy_check_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["policy-check", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"default_deny_enforced\":true"));
        assert!(out.contains("\"forbid_overrides_permit\":true"));
        assert!(out.contains("\"mte_orthogonal_to_cheri\":true"));
        assert!(out.contains("\"pcr11_and_airgap_forbids_enforced\":true"));
        assert!(out.contains("\"monotonic_floor_enforced\":true"));
    }

    #[test]
    fn proxy_check_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["proxy-check", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"ambient_env_blocked\":true"));
        assert!(out.contains("\"airgap_sealed_blocked\":true"));
        assert!(out.contains("\"ssrf_and_host_allowlist_enforced\":true"));
        assert!(out.contains("\"header_smuggling_blocked\":true"));
        assert!(out.contains("\"response_secret_redacted\":true"));
    }

    #[test]
    fn scene_check_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["scene-check", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"zero_pixel_snapshot_ok\":true"));
        assert!(out.contains("\"hidden_aria_blocked\":true"));
        assert!(out.contains("\"bidi_injection_blocked\":true"));
        assert!(out.contains("\"depth_and_bounds_enforced\":true"));
        assert!(out.contains("\"untrusted_action_gated\":true"));
    }

    #[test]
    fn tile_check_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["tile-check", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"qoi_roundtrip_verified\":true"));
        assert!(out.contains("\"caps_bounds_enforced\":true"));
        assert!(out.contains("\"idle_zero_fps_enforced\":true"));
        assert!(out.contains("\"malformed_header_rejected\":true"));
    }

    #[test]
    fn vfio_plan_json_and_validation_fail_closed() {
        let (code, out) = run_cli(&args(&["vfio-plan", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"iommu\":true"));
        assert!(out.contains("\"forkable\":false"));
        assert!(out.contains("\"migratable\":false"));
        assert!(out.contains("\"readonly\":true"));
        assert!(out.contains("\"shared\":false"));
        assert!(out.contains("\"net\":[]"));
        assert!(out.contains("/sys/bus/pci/devices/0000:03:00.0"));

        let (custom_code, custom_out) = run_cli(&args(&[
            "vfio-plan",
            "--bdf",
            "0a:1f.2",
            "--iommu-group",
            "7",
            "--cid",
            "9",
        ]));
        assert_eq!(custom_code, 0);
        assert!(custom_out.contains("bdf=0a:1f.2"));
        assert!(custom_out.contains("iommu_group=7"));
        assert!(custom_out.contains("cid=9"));

        let (bad_bdf, _) = run_cli(&args(&["vfio-plan", "--bdf", "03:20.0", "--json"]));
        assert_eq!(bad_bdf, 2);
        let (bad_grp, _) = run_cli(&args(&["vfio-plan", "--iommu-group", "nope"]));
        assert_eq!(bad_grp, 2);
        let (bad_cid, _) = run_cli(&args(&["vfio-plan", "--cid", "2"]));
        assert_eq!(bad_cid, 2);
    }

    #[test]
    fn vmm_plan_json_and_validation_fail_closed() {
        let (code, out) = run_cli(&args(&["vmm-plan", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"guest_cid\":3"));
        assert!(out.contains("\"is_read_only\":true"));
        assert!(out.contains("pci=off"));
        assert!(out.contains("\"network-interfaces\":[]"));

        let (bad_cid, _) = run_cli(&args(&["vmm-plan", "--cid", "2", "--json"]));
        assert_eq!(bad_cid, 2);
        let (non_num_cid, _) = run_cli(&args(&["vmm-plan", "--cid", "abc"]));
        assert_eq!(non_num_cid, 2);
        let (bad_path, _) = run_cli(&args(&["vmm-plan", "--kernel", "/boot/../evil"]));
        assert_eq!(bad_path, 2);
    }

    #[test]
    fn rpc_cli_validation_fails_closed() {
        let (no_srv_sock, _) = run_cli(&args(&["rpc-serve"]));
        assert_eq!(no_srv_sock, 2);
        let (bad_max, _) = run_cli(&args(&[
            "rpc-serve",
            "--socket",
            "/tmp/mn-unused.sock",
            "--max-requests",
            "abc",
        ]));
        assert_eq!(bad_max, 2);
        let (no_call_sock, _) = run_cli(&args(&["rpc-call"]));
        assert_eq!(no_call_sock, 2);
        let (bad_op, _) = run_cli(&args(&[
            "rpc-call",
            "--socket",
            "/tmp/mn-unused.sock",
            "--op",
            "bogus",
        ]));
        assert_eq!(bad_op, 2);
        let (bad_seq, _) = run_cli(&args(&[
            "rpc-call",
            "--socket",
            "/tmp/mn-unused.sock",
            "--seq",
            "nope",
        ]));
        assert_eq!(bad_seq, 2);
        let (missing_sock, _) = run_cli(&args(&[
            "rpc-call",
            "--socket",
            "/tmp/mn-does-not-exist-99999.sock",
            "--op",
            "status",
        ]));
        assert_eq!(missing_sock, 2);
        let (bad_depth, _) = run_cli(&args(&[
            "rpc-call",
            "--socket",
            "/tmp/mn-unused.sock",
            "--op",
            "fork",
            "--depth",
            "nope",
        ]));
        assert_eq!(bad_depth, 2);
        let (bad_ram, _) = run_cli(&args(&[
            "rpc-call",
            "--socket",
            "/tmp/mn-unused.sock",
            "--op",
            "fork",
            "--dirty-ram",
            "nope",
        ]));
        assert_eq!(bad_ram, 2);
        let (bad_disk, _) = run_cli(&args(&[
            "rpc-call",
            "--socket",
            "/tmp/mn-unused.sock",
            "--op",
            "abort",
            "--dirty-disk",
            "nope",
        ]));
        assert_eq!(bad_disk, 2);
    }

    #[cfg(unix)]
    #[test]
    fn rpc_call_roundtrips_against_live_unix_socket() {
        use mn_cli::rpc_router::{bind_unix_socket, serve_unix_listener};
        use std::path::PathBuf;

        let sock: PathBuf =
            std::env::temp_dir().join(format!("mn-cli-rpc-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = match bind_unix_socket(&sock) {
            Ok(l) => l,
            Err(err) => panic!("bind_unix_socket failed: {err:?}"),
        };
        let sock_str = sock.to_string_lossy().into_owned();
        let server = std::thread::spawn(move || serve_unix_listener(listener, 8));

        let (c1, o1) = run_cli(&args(&[
            "rpc-call", "--socket", &sock_str, "--op", "status", "--json",
        ]));
        assert_eq!(c1, 0, "{o1}");
        assert!(o1.contains("\"abi_ops\":12"));
        assert!(o1.contains("\"pcr11_locked\":true"));
        assert!(o1.contains("\"active_branches\":0"));

        let (c2, o2) = run_cli(&args(&[
            "rpc-call", "--socket", &sock_str, "--op", "fork", "--seq", "2", "--json",
        ]));
        assert_eq!(c2, 0, "{o2}");
        assert!(o2.contains("\"op\":\"fork\""));
        assert!(o2.contains("\"active_branches\":1"));

        let (c3, o3) = run_cli(&args(&[
            "rpc-call", "--socket", &sock_str, "--op", "fork", "--seq", "3", "--json",
        ]));
        assert_eq!(c3, 2, "{o3}");

        let (c4, o4) = run_cli(&args(&[
            "rpc-call", "--socket", &sock_str, "--op", "status", "--seq", "4", "--json",
        ]));
        assert_eq!(c4, 0, "{o4}");
        assert!(o4.contains("\"active_branches\":1"));

        let (c5, o5) = run_cli(&args(&[
            "rpc-call", "--socket", &sock_str, "--op", "abort", "--seq", "5", "--json",
        ]));
        assert_eq!(c5, 0, "{o5}");
        assert!(o5.contains("\"op\":\"abort\""));
        assert!(o5.contains("\"active_branches\":0"));

        let (c6, o6) = run_cli(&args(&[
            "rpc-call",
            "--socket",
            &sock_str,
            "--op",
            "uki-status",
            "--seq",
            "6",
            "--json",
        ]));
        assert_eq!(c6, 0, "{o6}");
        assert!(o6.contains("\"active_slot\":\"SlotA\""));
        assert!(o6.contains("\"pending_slot\":null"));
        assert!(o6.contains("\"pcr11_locked\":true"));

        for (tier, expected_code) in [("a", 2), ("b", 0)] {
            let (code, out) = run_cli(&args(&[
                "rpc-call",
                "--socket",
                &sock_str,
                "--op",
                "fork-v2",
                "--fork-tier",
                tier,
                "--json",
            ]));
            assert_eq!(code, expected_code, "{out}");
            if tier == "b" {
                assert!(out.contains("\"fork_tier\":1"), "{out}");
            }
        }

        let joined = server.join();
        assert!(matches!(joined, Ok(Ok(6))), "{joined:?}");
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn rpc_sim_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["rpc-sim", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"ops_dispatched\":9"));
        assert!(out.contains("\"cap_negotiation_enforced\":true"));
        assert!(out.contains("\"attest_tlv_roundtrip_ok\":true"));
        assert!(out.contains("\"uki_bless_guard_ok\":true"));
        assert!(out.contains("\"stream_frame_roundtrip_ok\":true"));
    }

    #[test]
    fn lock_check_json_validates_lockfile_and_fail_closed() {
        let (code, out) = run_cli(&args(&["lock-check", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"ok\":true"));
        assert!(out.contains("\"binaries\":8"));
        assert!(out.contains("\"fail_closed_pending\":true"));
        assert!(out.contains("\"signature_ok\":true"));
        assert!(out.contains("\"allowed_signers_ok\":true"));
        assert!(out.contains("\"signers\":2"));
    }

    #[test]
    fn lock_check_refuses_an_unsigned_or_tampered_lock() -> std::io::Result<()> {
        use std::{fs, path::Path};

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = std::env::temp_dir().join(format!("mn-lock-check-{}", std::process::id()));
        fs::create_dir_all(&dir)?;
        let lock = dir.join("sharbh-binaries.lock");
        let text = fs::read_to_string(root.join("sharbh-binaries.lock"))?;
        let path = lock.display().to_string();
        let check = || run_cli(&args(&["lock-check", "--path", &path]));

        fs::write(&lock, &text)?;
        let (code, out) = check();
        assert_eq!(code, 1);
        assert!(out.contains("MissingSignature"), "{out}");

        fs::copy(
            root.join("sharbh-binaries.lock.sig"),
            dir.join("sharbh-binaries.lock.sig"),
        )?;
        fs::write(&lock, format!("{text}# appended\n"))?;
        let (code, out) = check();
        assert_eq!(code, 1);
        assert!(out.contains("SignatureVerificationFailed"), "{out}");

        fs::remove_dir_all(&dir)
    }

    #[test]
    fn hw_probe_json_reports_honest_host_readiness() {
        let (code, out) = run_cli(&args(&["hw-probe", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"os\":"));
        assert!(out.contains("\"arch\":"));
        assert!(out.contains("\"mn1_hw_ready\":"));
        assert!(out.contains("\"mn2_hw_ready\":"));
        assert!(out.contains("\"mn3_hw_ready\":false"));
    }

    #[test]
    fn vmm_check_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["vmm-check", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"firecracker_min_enforced\":true"));
        assert!(out.contains("\"virtio_mmio_enforced\":true"));
        assert!(out.contains("\"tier_a_reseed_enforced\":true"));
        assert!(out.contains("\"tier_b_honest_fallback\":true"));
    }

    #[test]
    fn ring0_sim_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["ring0-sim", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"no_std_core_verified\":true"));
        assert!(out.contains("\"iommu_isolation_verified\":true"));
        assert!(out.contains("\"unprivileged_driver_enforced\":true"));
        assert!(out.contains("\"crash_restart_quarantine_ok\":true"));
        assert!(out.contains("\"abi_ops_verified\":12"));
    }

    #[test]
    fn attest_sim_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["attest-sim", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"blake3_binding_verified\":true"));
        assert!(out.contains("\"cuckoo_relay_rejected\":true"));
        assert!(out.contains("\"monotonic_tier_ratchet_ok\":true"));
        assert!(out.contains("\"mte_orthogonal_to_hw_cap\":true"));
        assert!(out.contains("\"ext_tlv_and_jcs_verified\":true"));
        assert!(out.contains("\"migration_and_collateral_ok\":true"));
    }

    #[test]
    fn sim_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["sim", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"ops_verified\":12"));
        assert!(out.contains("\"cascade_revocations\":3"));
    }

    #[test]
    fn init_sim_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["init-sim", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"pcr11_locked_on_error\":true"));
        assert!(out.contains("\"pcr11_locked_on_tpm_fault\":true"));
        assert!(out.contains("\"rollback_detected\":true"));
        assert!(out.contains("\"ab_rollback_verified\":true"));
        assert!(out.contains("\"seed_rejects_secrets\":true"));
        assert!(out.contains("\"breakglass_ttl_enforced\":true"));
    }

    #[test]
    fn uki_plan_json_reports_zero_python_steps() {
        let (code, out) = run_cli(&args(&["uki-plan", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"zero_python\":true"));
        assert!(out.contains("\"slot\":\"SlotB\""));
        assert!(out.contains("\"tries_left\":3"));
        assert!(out.contains("mkfs.erofs"));
        assert!(out.contains("veritysetup"));
        assert!(out.contains("sbsign"));

        let (code_a, out_a) = run_cli(&args(&["uki-plan", "--slot", "SlotA", "--json"]));
        assert_eq!(code_a, 0);
        assert!(out_a.contains("\"slot\":\"SlotA\""));
        assert!(out_a.contains("mandrh-0.0.1-slota.efi"));

        let (bad_slot, _) = run_cli(&args(&["uki-plan", "--slot", "SlotZ"]));
        assert_eq!(bad_slot, 2);

        let dir = std::env::temp_dir().join(format!("mn-uki-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let bad_recipe = dir.join("bad-uki.yaml");
        assert!(std::fs::write(&bad_recipe, "schema_version: 2\n").is_ok());
        let bad_str = bad_recipe.to_string_lossy().into_owned();
        let (bad_code, _) = run_cli(&args(&["uki-plan", "--path", &bad_str, "--json"]));
        assert_eq!(bad_code, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flash_and_unknown_subcommands_fail_closed() {
        let (code, out) = run_cli(&args(&["flash", "--dry-run"]));
        assert_eq!(code, 0);
        assert!(out.contains("DRY-RUN:"));
        let (bad_flash, _) = run_cli(&args(&["flash"]));
        assert_eq!(bad_flash, 2);
        let (bad_disk, _) = run_cli(&args(&["flash", "--confirm-disk", "/", "--dry-run"]));
        assert_eq!(bad_disk, 2);

        let dir = std::env::temp_dir().join(format!("mn-flash-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let valid_seed = dir.join("valid-seed.yaml");
        let bad_seed = dir.join("bad-seed.yaml");
        let valid_body = "device_id: node-01\npublic_key: test-public-key\n";
        let bad_body = "device_id: node-01\npublic_key: test-public-key\nsshd: true\n";
        let wrote_valid = std::fs::write(&valid_seed, valid_body).is_ok();
        let wrote_bad = std::fs::write(&bad_seed, bad_body).is_ok();
        assert!(wrote_valid && wrote_bad);

        let valid_str = valid_seed.to_string_lossy().into_owned();
        let bad_str = bad_seed.to_string_lossy().into_owned();

        let (ok_plan, plan_out) = run_cli(&args(&[
            "flash",
            "--confirm-disk",
            "/dev/disk99",
            "--seed",
            &valid_str,
            "--dry-run",
            "--json",
        ]));
        assert_eq!(ok_plan, 0);
        assert!(plan_out.contains("\"seed_validated\":true"));

        let (blocked_write, write_out) = run_cli(&args(&[
            "flash",
            "--confirm-disk",
            "/dev/disk99",
            "--seed",
            &valid_str,
        ]));
        assert_eq!(blocked_write, 2);
        assert!(write_out.contains("pre-GA safeguard"));

        let (rejected_seed, _) = run_cli(&args(&[
            "flash",
            "--confirm-disk",
            "/dev/disk99",
            "--seed",
            &bad_str,
            "--dry-run",
        ]));
        assert_eq!(rejected_seed, 2);

        let (missing_seed, _) = run_cli(&args(&[
            "flash",
            "--confirm-disk",
            "/dev/disk99",
            "--dry-run",
        ]));
        assert_eq!(missing_seed, 2);

        let (rejected_root, _) = run_cli(&args(&[
            "flash",
            "--confirm-disk",
            "/",
            "--seed",
            &valid_str,
            "--dry-run",
        ]));
        assert_eq!(rejected_root, 2);

        let _ = std::fs::remove_dir_all(&dir);

        let (unknown, _) = run_cli(&args(&["bogus"]));
        assert_eq!(unknown, 2);
    }

    #[test]
    fn snap_check_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["snap-check", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"quiesce_and_reseed_barriers_ok\":true"));
        assert!(out.contains("\"single_bit_frame_tamper_rejected\":true"));
    }

    #[cfg(unix)]
    #[test]
    fn rpc_call_cli_executes_commit_attest_and_uki_bless_live() {
        let sock = std::env::temp_dir().join(format!("mn-cli-rpc-7op-{}.sock", std::process::id()));
        let sock_str = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let Ok(listener) = mn_cli::rpc_router::bind_unix_socket(&sock) else {
            panic!("bind failed")
        };
        let test_peer_id = [0x44u8; 32];
        let test_peer_hex = "44".repeat(32);
        let server = std::thread::spawn(move || {
            mn_cli::rpc_router::serve_unix_listener_with_peer(listener, 5, Some(test_peer_id))
        });

        let (c1, o1) = run_cli(&args(&[
            "rpc-call", "--socket", &sock_str, "--op", "fork", "--json",
        ]));
        assert_eq!(c1, 0);
        assert!(o1.contains("\"active_branches\":1"));

        let (c2, o2) = run_cli(&args(&[
            "rpc-call",
            "--socket",
            &sock_str,
            "--op",
            "commit",
            "--promote",
            "--json",
        ]));
        assert_eq!(c2, 0);
        assert!(o2.contains("\"committed\":true"));

        let (c3, o3) = run_cli(&args(&[
            "rpc-call", "--socket", &sock_str, "--op", "abort", "--json",
        ]));
        assert_eq!(c3, 0);
        assert!(o3.contains("\"active_branches\":0"));

        let (c4, o4) = run_cli(&args(&[
            "rpc-call",
            "--socket",
            &sock_str,
            "--op",
            "attest",
            "--tier",
            "tee",
            "--peer-id",
            &test_peer_hex,
            "--json",
        ]));
        assert_eq!(c4, 0);
        assert!(o4.contains("\"next_tier\":\"confidential_ram\""));
        assert!(o4.contains("\"tlv_bytes\":47"));

        let (c5, o5) = run_cli(&args(&[
            "rpc-call",
            "--socket",
            &sock_str,
            "--op",
            "uki-bless",
            "--healthy",
            "true",
            "--schema-ok",
            "true",
            "--backup",
            "slot-a-test-backup",
            "--json",
        ]));
        assert_eq!(c5, 0);
        assert!(o5.contains("\"outcome\":\"blessed_active_slot\""));

        let Ok(Ok(served)) = server.join() else {
            panic!("server thread failed")
        };
        assert_eq!(served, 5);
        let _ = std::fs::remove_file(&sock);
    }

    #[cfg(unix)]
    #[test]
    fn viewport_serve_and_call_roundtrip_all_six_ops_over_unix_socket() {
        let (no_srv, _) = run_cli(&args(&["viewport-serve"]));
        assert_eq!(no_srv, 2);
        let (bad_tier, _) = run_cli(&args(&[
            "viewport-serve",
            "--socket",
            "/tmp/vp-bad.sock",
            "--min-tier",
            "bogus",
        ]));
        assert_eq!(bad_tier, 2);
        let (no_call, _) = run_cli(&args(&["viewport-call"]));
        assert_eq!(no_call, 2);
        let (bad_op, _) = run_cli(&args(&[
            "viewport-call",
            "--socket",
            "/tmp/vp-bad.sock",
            "--op",
            "bogus",
        ]));
        assert_eq!(bad_op, 2);

        let sock = std::env::temp_dir().join(format!("mn-vp-cli-{}.sock", std::process::id()));
        let sock_str = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let listener = match mn_cli::rpc_router::bind_unix_socket(&sock) {
            Ok(l) => l,
            Err(err) => panic!("bind_unix_socket failed: {err:?}"),
        };
        let server = std::thread::spawn(move || {
            mn_cli::rpc_router::serve_viewport_unix_listener(
                listener,
                vec!["portal.example.invalid".to_owned()],
                mn_abi::AttestTier::MeasuredBoot,
                7,
            )
        });

        let (c0, o0) = run_cli(&args(&[
            "viewport-call",
            "--socket",
            &sock_str,
            "--op",
            "open",
            "--seq",
            "1",
            "--session",
            "cli-vp-1",
            "--url",
            "https://portal.example.invalid/app",
            "--peer-id",
            &"55".repeat(32),
            "--json",
        ]));
        assert_eq!(c0, 0, "{o0}");
        assert!(o0.contains("\"state\":\"agent_active\""));

        let (c1, o1) = run_cli(&args(&[
            "viewport-call",
            "--socket",
            &sock_str,
            "--op",
            "pull",
            "--seq",
            "2",
            "--session",
            "cli-vp-1",
            "--json",
        ]));
        assert_eq!(c1, 0, "{o1}");
        assert!(o1.contains("\"op\":\"pull\""));
        assert!(o1.contains("\"dirty_rect_count\":1"));
        assert!(o1.contains("\"tile_count\":1"));

        let (c2, o2) = run_cli(&args(&[
            "viewport-call",
            "--socket",
            &sock_str,
            "--op",
            "input",
            "--seq",
            "3",
            "--session",
            "cli-vp-1",
            "--actor",
            "agent",
            "--kind",
            "click",
            "--payload",
            "{\"x\":1,\"y\":2}",
            "--json",
        ]));
        assert_eq!(c2, 0, "{o2}");
        assert!(o2.contains("\"op\":\"input\""));

        let (c3, o3) = run_cli(&args(&[
            "viewport-call",
            "--socket",
            &sock_str,
            "--op",
            "takeover",
            "--seq",
            "4",
            "--session",
            "cli-vp-1",
            "--json",
        ]));
        assert_eq!(c3, 0, "{o3}");
        assert!(o3.contains("\"state\":\"human_takeover_requested\""));

        let (c4, o4) = run_cli(&args(&[
            "viewport-call",
            "--socket",
            &sock_str,
            "--op",
            "takeover",
            "--seq",
            "5",
            "--session",
            "cli-vp-1",
            "--accept",
            "--json",
        ]));
        assert_eq!(c4, 0, "{o4}");
        assert!(o4.contains("\"state\":\"human_takeover_active\""));

        let (c5, o5) = run_cli(&args(&[
            "viewport-call",
            "--socket",
            &sock_str,
            "--op",
            "resume",
            "--seq",
            "6",
            "--session",
            "cli-vp-1",
            "--json",
        ]));
        assert_eq!(c5, 0, "{o5}");
        assert!(o5.contains("\"state\":\"agent_active\""));

        let (c6, o6) = run_cli(&args(&[
            "viewport-call",
            "--socket",
            &sock_str,
            "--op",
            "close",
            "--seq",
            "7",
            "--session",
            "cli-vp-1",
            "--json",
        ]));
        assert_eq!(c6, 0, "{o6}");
        assert!(o6.contains("\"disposable_rootfs_wiped\":true"));
        assert!(o6.contains("\"vsock_rst_sent\":true"));

        let Ok(Ok(served)) = server.join() else {
            panic!("viewport server thread failed")
        };
        assert_eq!(served, 7);
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn version_flags_report_package_version() {
        for flag in ["--version", "-V", "version"] {
            let (code, out) = run_cli(&args(&[flag]));
            assert_eq!(code, 0);
            assert_eq!(out, format!("mn {}", env!("CARGO_PKG_VERSION")));
        }
    }

    #[test]
    fn parse_args_os_enforces_utf8_bounds_and_controls() -> Result<(), String> {
        use std::ffi::OsString;

        let ok = super::parse_args_os([OsString::from("status"), OsString::from("--json")])?;
        assert_eq!(ok, ["status", "--json"]);

        let too_many: Vec<OsString> = (0..=super::MAX_CLI_ARGS)
            .map(|i| OsString::from(format!("a{i}")))
            .collect();
        assert!(super::parse_args_os(too_many).is_err());

        let too_long = OsString::from("x".repeat(super::MAX_CLI_ARG_BYTES + 1));
        assert!(super::parse_args_os([too_long]).is_err());

        for bad in ["\x1b[31mhi", "hi\u{202E}", "hi\u{200B}", "hi\u{0085}"] {
            assert!(
                super::parse_args_os([OsString::from(bad)]).is_err(),
                "{bad:?}"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let invalid = OsString::from_vec(vec![0x66, 0x80, 0x6f]);
            assert!(super::parse_args_os([invalid]).is_err());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cli_file_commands_reject_symlinks() -> std::io::Result<()> {
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::path::Path;

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = std::env::temp_dir().join(format!("mn-cli-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;

        let real_lock = root.join("sharbh-binaries.lock");
        let real_sig = root.join("sharbh-binaries.lock.sig");
        let lock_link = dir.join("lock.yaml");
        symlink(&real_lock, &lock_link)?;
        let (code, _) = run_cli(&args(&[
            "lock-check",
            "--path",
            &lock_link.to_string_lossy(),
        ]));
        assert_ne!(code, 0);

        let lock_copy = dir.join("copy.lock");
        let sig_link = dir.join("copy.lock.sig");
        fs::copy(&real_lock, &lock_copy)?;
        symlink(&real_sig, &sig_link)?;
        let (code, _) = run_cli(&args(&[
            "lock-check",
            "--path",
            &lock_copy.to_string_lossy(),
        ]));
        assert_ne!(code, 0);

        let recipe_link = dir.join("recipe.yaml");
        symlink(root.join(".srx/uki-recipe.yaml"), &recipe_link)?;
        let (code, _) = run_cli(&args(&[
            "uki-plan",
            "--path",
            &recipe_link.to_string_lossy(),
        ]));
        assert_ne!(code, 0);

        let seed_real = dir.join("real-seed.yaml");
        let seed_link = dir.join("seed.yaml");
        fs::write(&seed_real, "schema_version: 1\n")?;
        symlink(&seed_real, &seed_link)?;
        let (code, _) = run_cli(&args(&[
            "flash",
            "--dry-run",
            "--confirm-disk",
            "/dev/nvme0n1",
            "--seed",
            &seed_link.to_string_lossy(),
        ]));
        assert_ne!(code, 0);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn operator_help_lists_daily_verbs() {
        let (code, out) = run_cli(&args(&["help"]));
        assert_eq!(code, 0);
        assert!(out.contains("mn <status|doctor|run|fork|attest|uki|check|help>"));
        assert!(out.contains("mn help --all"));
        assert!(!out.contains("abi-check"));
    }

    #[test]
    fn operator_help_all_keeps_compatibility_verbs() {
        let (code, out) = run_cli(&args(&["help", "--all"]));
        assert_eq!(code, 0);
        assert!(out.contains("abi-check"));
        assert!(out.contains("fc-launch"));
    }

    #[test]
    fn operator_run_aliases_fc_launch() {
        let (code, out) = run_cli(&args(&["run", "--json"]));
        let (compat_code, compat_out) = run_cli(&args(&["fc-launch", "--json"]));
        assert_eq!(code, compat_code);
        assert_eq!(out, compat_out);
    }

    #[test]
    fn operator_fork_reports_model_or_hardware_ready() {
        let (code, out) = run_cli(&args(&["fork", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"membrane_ok\":true"));
        assert!(out.contains("\"live_guest_fork\":false"));
        assert!(out.contains("\"all_passed\":true"));
    }

    #[test]
    fn operator_attest_reports_quote_state() {
        let (code, out) = run_cli(&args(&["attest", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"attest_sim_ok\":true"));
        assert!(out.contains("\"all_passed\":true"));
    }

    #[test]
    fn operator_uki_plan_aliases_uki_plan() {
        let (code, out) = run_cli(&args(&["uki", "plan", "--json"]));
        let (compat_code, compat_out) = run_cli(&args(&["uki-plan", "--json"]));
        assert_eq!(code, compat_code);
        assert_eq!(out, compat_out);
        assert_eq!(code, 0);
    }

    #[test]
    fn operator_check_runs_named_suite() {
        let (code, out) = run_cli(&args(&["check", "membrane", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        let (list_code, list_out) = run_cli(&args(&["check", "list", "--json"]));
        assert_eq!(list_code, 0);
        assert!(list_out.contains("\"membrane-check\""));
    }
}
