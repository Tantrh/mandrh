//! Mandrh host-OS lifecycle CLI (`mn`).

use mn_abi::{AbiOp, AttestTier, BranchBudget, HardwareTrustAttrs, MemSafety};
use mn_attest::{AttestError, QuoteBinding, compute_binding_digest, verify_quote};
use mn_init::{BootPhase, Pcr11Ratchet};
use mn_sim::run_mn0_conformance;
use mn_vmm::PixmanWaylandCaps;
use std::env;
use std::process::ExitCode;

fn run_doctor_checks() -> (bool, bool, bool, bool, bool, u8) {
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
    let max_branches = BranchBudget::laptop_16gib_default().max_branches;
    (
        budget_ok && pixman_ok && pcr11_ok && cuckoo_rejected && sim_ok,
        pixman_ok,
        pcr11_ok,
        cuckoo_rejected,
        sim_ok,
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
            let (ok, pixman_ok, pcr11_ok, cuckoo_rejected, sim_ok, max_branches) =
                run_doctor_checks();
            let code = if ok { 0 } else { 1 };
            let out = if json {
                format!(
                    "{{\"ok\":{ok},\"pcr11_unconditional\":{pcr11_ok},\"pixman_cap_ok\":{pixman_ok},\"cuckoo_rejected\":{cuckoo_rejected},\"sim_ok\":{sim_ok},\"max_branches_16gib\":{max_branches}}}"
                )
            } else {
                format!(
                    "OK: mn doctor | pcr11_locked={pcr11_ok} | 16gib_max_branches={max_branches} | pixman_cap_ok={pixman_ok} | cuckoo_rejected={cuckoo_rejected} | sim_ok={sim_ok}"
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
            "Usage: mn <status [--json] | doctor [--json] | sim [--json] | flash --dry-run>"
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
