//! Mandrh host-OS lifecycle CLI (`mn`).

use mn_abi::{AbiOp, AttestTier, BranchBudget, HardwareTrustAttrs, MemSafety};
use mn_attest::{
    AttestError, QuoteBinding, compute_binding_digest, run_mn2_attest_conformance, verify_quote,
};
use mn_cli::rpc_router::run_rpc_conformance;
use mn_init::{
    BootPhase, Pcr11Ratchet,
    lockfile::{LockError, lockfile_summary, parse_and_validate_lockfile, verify_binary_bytes},
    run_mn1_init_conformance,
};
use mn_sim::{ring0::run_mn3_ring0_conformance, run_mn0_conformance};
use mn_vmm::{PixmanWaylandCaps, run_vmm_launch_conformance};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn run_doctor_checks() -> (
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    u8,
) {
    let budget_ok = BranchBudget::laptop_16gib_default().validate();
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
    let init_sim_ok = run_mn1_init_conformance().is_ok_and(|r| r.all_passed);
    let attest_sim_ok = run_mn2_attest_conformance().is_ok_and(|r| r.all_passed);
    let ring0_sim_ok = run_mn3_ring0_conformance().is_ok_and(|r| r.all_passed);
    let vmm_check_ok = run_vmm_launch_conformance().all_passed;
    let rpc_sim_ok = run_rpc_conformance().is_ok_and(|r| r.all_passed);
    let max_branches = BranchBudget::laptop_16gib_default().max_branches;
    (
        budget_ok
            && pixman_ok
            && pcr11_ok
            && cuckoo_rejected
            && sim_ok
            && init_sim_ok
            && attest_sim_ok
            && ring0_sim_ok
            && vmm_check_ok
            && rpc_sim_ok,
        pixman_ok,
        pcr11_ok,
        cuckoo_rejected,
        sim_ok,
        init_sim_ok,
        attest_sim_ok,
        ring0_sim_ok,
        vmm_check_ok,
        rpc_sim_ok,
        max_branches,
    )
}

pub fn run_cli(args: &[String]) -> (i32, String) {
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
            let (
                ok,
                pixman_ok,
                pcr11_ok,
                cuckoo_rejected,
                sim_ok,
                init_sim_ok,
                attest_sim_ok,
                ring0_sim_ok,
                vmm_check_ok,
                rpc_sim_ok,
                max_branches,
            ) = run_doctor_checks();
            let code = if ok { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"ok\":{ok},\"pcr11_unconditional\":{pcr11_ok},\"pixman_cap_ok\":{pixman_ok},\"cuckoo_rejected\":{cuckoo_rejected},\"sim_ok\":{sim_ok},\"init_sim_ok\":{init_sim_ok},\"attest_sim_ok\":{attest_sim_ok},\"ring0_sim_ok\":{ring0_sim_ok},\"vmm_check_ok\":{vmm_check_ok},\"rpc_sim_ok\":{rpc_sim_ok},\"max_branches_16gib\":{max_branches}}}"
                )
            } else {
                format!(
                    "OK: mn doctor | pcr11_locked={pcr11_ok} | 16gib_max_branches={max_branches} | pixman_cap_ok={pixman_ok} | cuckoo_rejected={cuckoo_rejected} | sim_ok={sim_ok} | init_sim_ok={init_sim_ok} | attest_sim_ok={attest_sim_ok} | ring0_sim_ok={ring0_sim_ok} | vmm_check_ok={vmm_check_ok} | rpc_sim_ok={rpc_sim_ok}"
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
            let explicit_path = args
                .windows(2)
                .find(|w| w[0] == "--path")
                .map(|w| PathBuf::from(&w[1]));
            let lock_path = match explicit_path {
                Some(p) => p,
                None if Path::new("sharbh-binaries.lock").is_file() => {
                    PathBuf::from("sharbh-binaries.lock")
                }
                None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sharbh-binaries.lock"),
            };
            match fs::read_to_string(&lock_path) {
                Ok(raw) => match parse_and_validate_lockfile(&raw) {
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
                        let code = if fail_closed_pending { 0 } else { 1 };
                        let out = if json {
                            format!(
                                "{{\"ok\":{fail_closed_pending},\"binaries\":{total},\"pending\":{pending},\"pinned\":{pinned},\"fail_closed_pending\":{fail_closed_pending}}}"
                            )
                        } else {
                            format!(
                                "OK: mn lock-check | binaries={total} | pending={pending} | pinned={pinned} | fail_closed_pending={fail_closed_pending}"
                            )
                        };
                        (code, out)
                    }
                    Err(err) => (1, format!("ERR: invalid sharbh-binaries.lock: {err:?}")),
                },
                Err(err) => (
                    1,
                    format!("ERR: failed reading {}: {err}", lock_path.display()),
                ),
            }
        }
        "rpc-sim" => match run_rpc_conformance() {
            Ok(report) => {
                let code = if report.all_passed { 0 } else { 1 };
                let out = if json {
                    format!(
                        "{{\"cap_negotiation_enforced\":{},\"ops_dispatched\":{},\"fork_commit_abort_ok\":{},\"attest_tlv_roundtrip_ok\":{},\"uki_bless_guard_ok\":{},\"all_passed\":{}}}",
                        report.cap_negotiation_enforced,
                        report.ops_dispatched,
                        report.fork_commit_abort_ok,
                        report.attest_tlv_roundtrip_ok,
                        report.uki_bless_guard_ok,
                        report.all_passed
                    )
                } else {
                    format!(
                        "OK: mn rpc-sim | cap_gate={} | ops={}/7 | fork_flow={} | tlv={} | uki_guard={} | all_passed={}",
                        report.cap_negotiation_enforced,
                        report.ops_dispatched,
                        report.fork_commit_abort_ok,
                        report.attest_tlv_roundtrip_ok,
                        report.uki_bless_guard_ok,
                        report.all_passed
                    )
                };
                (code, out)
            }
            Err(err) => (1, format!("ERR: mn rpc-sim failed: {err:?}")),
        },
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
            if json {
                (
                    0,
                    "{\"mode\":\"user_side_assembly\",\"zero_python\":true,\"slot\":\"SlotB\",\"tries_left\":3,\"steps\":[\"mkfs.erofs\",\"veritysetup\",\"sbsign\"]}".to_owned(),
                )
            } else {
                (
                    0,
                    "UKI plan (user_side_assembly, zero_python=true, slot=SlotB, tries_left=3): 1. mkfs.erofs 2. veritysetup 3. sbsign".to_owned(),
                )
            }
        }
        "flash" => {
            if args.iter().any(|a| a == "--dry-run") {
                (
                    0,
                    "DRY-RUN: requires explicit disk confirmation and public-key/SPAKE2+ mandrh-seed.yaml (zero silent SSD wipe).".to_owned(),
                )
            } else {
                (
                    2,
                    "ERR: pass --dry-run or --confirm-disk <path> with --seed mandrh-seed.yaml."
                        .to_owned(),
                )
            }
        }
        "help" | "-h" | "--help" => (
            0,
            "Usage: mn <status [--json] | doctor [--json] | sim [--json] | init-sim [--json] | attest-sim [--json] | ring0-sim [--json] | rpc-sim [--json] | lock-check [--path <file>] [--json] | vmm-check [--json] | uki-plan [--json] | flash --dry-run>"
                .to_owned(),
        ),
        other => (2, format!("ERR: unknown mn subcommand '{other}'.")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let (code, output) = run_cli(&args);
    if code == 0 {
        println!("{output}");
        ExitCode::SUCCESS
    } else {
        eprintln!("{output}");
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
        assert!(out.contains("\"cuckoo_rejected\":true"));
        assert!(out.contains("\"pcr11_unconditional\":true"));
        assert!(out.contains("\"sim_ok\":true"));
        assert!(out.contains("\"init_sim_ok\":true"));
        assert!(out.contains("\"attest_sim_ok\":true"));
        assert!(out.contains("\"ring0_sim_ok\":true"));
        assert!(out.contains("\"vmm_check_ok\":true"));
        assert!(out.contains("\"rpc_sim_ok\":true"));
    }

    #[test]
    fn rpc_sim_json_reports_all_passed() {
        let (code, out) = run_cli(&args(&["rpc-sim", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"all_passed\":true"));
        assert!(out.contains("\"ops_dispatched\":7"));
        assert!(out.contains("\"cap_negotiation_enforced\":true"));
        assert!(out.contains("\"attest_tlv_roundtrip_ok\":true"));
        assert!(out.contains("\"uki_bless_guard_ok\":true"));
    }

    #[test]
    fn lock_check_json_validates_lockfile_and_fail_closed() {
        let (code, out) = run_cli(&args(&["lock-check", "--json"]));
        assert_eq!(code, 0);
        assert!(out.contains("\"ok\":true"));
        assert!(out.contains("\"binaries\":3"));
        assert!(out.contains("\"fail_closed_pending\":true"));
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
    }

    #[test]
    fn flash_and_unknown_subcommands_fail_closed() {
        let (code, out) = run_cli(&args(&["flash", "--dry-run"]));
        assert_eq!(code, 0);
        assert!(out.contains("DRY-RUN:"));
        let (bad_flash, _) = run_cli(&args(&["flash"]));
        assert_eq!(bad_flash, 2);
        let (unknown, _) = run_cli(&args(&["bogus"]));
        assert_eq!(unknown, 2);
    }
}
