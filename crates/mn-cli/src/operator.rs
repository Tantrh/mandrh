//! Operator front door for `mn`.
//!
//! Daily commands stay small: `status`, `doctor`, `run`, `fork`, `attest`,
//! `uki`, and `check`. Compatibility verbs remain available through
//! `mn help --all` and `mn check <name>`.

use mn_attest::{mesh_live::run_mesh_live_conformance, run_mn2_attest_conformance};
use mn_cli::rpc_router::run_rpc_conformance;
use mn_vmm::{
    fc_launch::run_fc_launch_conformance, membrane::run_membrane_conformance,
    prng_reseed::run_prng_reseed_conformance, watchdog::run_watchdog_conformance,
};

/// Canonical compatibility verbs that `mn check` can invoke.
const CHECK_VERBS: &[&str] = &[
    "abi-check",
    "apic-check",
    "arena-check",
    "attest-sim",
    "audit-check",
    "balloon-check",
    "blk-check",
    "boot-check",
    "breakglass-check",
    "cap-audit-check",
    "cap-check",
    "cert-check",
    "cgroup-check",
    "cmdline-check",
    "console-check",
    "cpio-check",
    "cpuid-check",
    "crl-check",
    "dm-live-check",
    "dmar-check",
    "eat-check",
    "enroll-check",
    "envelope-check",
    "erofs-check",
    "fc-launch",
    "fs-check",
    "gpt-check",
    "gui-check",
    "hw-probe",
    "init-sim",
    "iommu-check",
    "ipc-check",
    "irq-check",
    "keywrap-check",
    "kv-check",
    "lock-check",
    "luks-check",
    "membrane-check",
    "mesh-check",
    "mesh-live-check",
    "migration-check",
    "mmio-check",
    "msr-check",
    "net-check",
    "nv-check",
    "pair-check",
    "pci-check",
    "pe-uki-check",
    "policy-check",
    "prng-reseed-check",
    "proxy-check",
    "qcache-check",
    "quota-check",
    "quote-check",
    "ratchet-check",
    "ring-check",
    "ring0-sim",
    "rng-check",
    "rpc-sim",
    "sb-check",
    "scene-check",
    "sched-check",
    "seccomp-check",
    "sim",
    "snap-check",
    "sshsig-check",
    "state-check",
    "state-nv-live-check",
    "swtpm-check",
    "sysctl-check",
    "tcb-check",
    "tile-check",
    "timer-check",
    "token-check",
    "tpm-live-check",
    "tpm-log-check",
    "uart-check",
    "uffd-check",
    "uki-pe-assemble",
    "uki-plan",
    "vacuum-check",
    "vcpu-check",
    "verity-check",
    "vfio-plan",
    "viewport-check",
    "vmm-check",
    "vmm-plan",
    "vring-check",
    "vsock-check",
    "watchdog-check",
];

const OPERATOR_HELP: &str = "\
Usage: mn <status|doctor|run|fork|attest|uki|check|help> [options]

Operator commands:
  status              Show version, substrate, and ABI size.
  doctor [--json]     Run the host invariant suite.
  run [--json]        Probe or launch a Firecracker guest.
  fork [--json]       Check speculative-branch readiness.
  attest [--json]     Check quote binding and the live mesh probe.
  uki <plan|assemble|flash>
                      Plan, assemble, or dry-run flash a UKI.
  check [name]        List or run one compatibility check.
  hw-probe [--json]   Report KVM, TPM, and UKI tool readiness.

Run `mn help --all` for compatibility verbs.
Run `mn check list` for check names.";

/// Dispatches operator verbs, then falls through to compatibility verbs.
pub fn dispatch(args: &[String], compat: fn(&[String]) -> (i32, String)) -> (i32, String) {
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    let json = args.iter().any(|a| a == "--json");
    match cmd {
        "help" | "-h" | "--help" => {
            if args.iter().any(|a| a == "--all") {
                compat(&["help".to_owned()])
            } else {
                (0, OPERATOR_HELP.to_owned())
            }
        }
        "run" => compat(&rewrite_head(args, "fc-launch")),
        "fork" => run_operator_fork(json),
        "attest" => run_operator_attest(json),
        "uki" => dispatch_uki(args, json, compat),
        "check" => dispatch_check(args, json, compat),
        _ => compat(args),
    }
}

fn rewrite_head(args: &[String], head: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    out.push(head.to_owned());
    out.extend(args.iter().skip(1).cloned());
    out
}

fn dispatch_uki(
    args: &[String],
    json: bool,
    compat: fn(&[String]) -> (i32, String),
) -> (i32, String) {
    match args.get(1).map(String::as_str) {
        None | Some("--json") | Some("-h") | Some("--help") => {
            if json {
                (
                    0,
                    "{\"commands\":[\"plan\",\"assemble\",\"flash\"],\"all_passed\":true}"
                        .to_owned(),
                )
            } else {
                (
                    0,
                    "Usage: mn uki <plan|assemble|flash> [options]\n  plan       Print the UKI assembly plan.\n  assemble   Write an unsigned PE32+ UKI under .mn-cache/.\n  flash      Dry-run flash. Pass --dry-run.".to_owned(),
                )
            }
        }
        Some("plan") => compat(&rewrite_uki(args, "uki-plan")),
        Some("assemble") => compat(&rewrite_uki(args, "uki-pe-assemble")),
        Some("flash") => compat(&rewrite_uki(args, "flash")),
        Some(other) => (
            2,
            format!(
                "ERR: unknown mn uki action '{}'. Use plan, assemble, or flash.",
                mn_cli::terminal::sanitize_terminal_text(other)
            ),
        ),
    }
}

fn rewrite_uki(args: &[String], head: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    out.push(head.to_owned());
    out.extend(args.iter().skip(2).cloned());
    out
}

fn dispatch_check(
    args: &[String],
    json: bool,
    compat: fn(&[String]) -> (i32, String),
) -> (i32, String) {
    match args.get(1).map(String::as_str) {
        None | Some("list") | Some("--json") => {
            if json || args.iter().any(|a| a == "--json") {
                let names = CHECK_VERBS
                    .iter()
                    .map(|name| format!("\"{name}\""))
                    .collect::<Vec<_>>()
                    .join(",");
                (
                    0,
                    format!(
                        "{{\"checks\":[{names}],\"count\":{},\"all_passed\":true}}",
                        CHECK_VERBS.len()
                    ),
                )
            } else {
                (0, format!("mn check names:\n{}", CHECK_VERBS.join("\n")))
            }
        }
        Some(name) => match resolve_check(name) {
            Some(verb) => {
                let mut rewritten = Vec::with_capacity(args.len());
                rewritten.push(verb.to_owned());
                rewritten.extend(
                    args.iter()
                        .skip(2)
                        .filter(|a| a.as_str() != "list")
                        .cloned(),
                );
                if json && !rewritten.iter().any(|a| a == "--json") {
                    rewritten.push("--json".to_owned());
                }
                compat(&rewritten)
            }
            None => (
                2,
                format!(
                    "ERR: unknown mn check '{}'. Run `mn check list`.",
                    mn_cli::terminal::sanitize_terminal_text(name)
                ),
            ),
        },
    }
}

fn resolve_check(name: &str) -> Option<&'static str> {
    if let Some(verb) = CHECK_VERBS.iter().copied().find(|verb| *verb == name) {
        return Some(verb);
    }
    let check = format!("{name}-check");
    if let Some(verb) = CHECK_VERBS.iter().copied().find(|verb| *verb == check) {
        return Some(verb);
    }
    let sim = format!("{name}-sim");
    CHECK_VERBS.iter().copied().find(|verb| *verb == sim)
}

fn run_operator_fork(json: bool) -> (i32, String) {
    let membrane = run_membrane_conformance();
    let watchdog = run_watchdog_conformance();
    let prng = run_prng_reseed_conformance();
    let rpc = run_rpc_conformance();
    let launch = run_fc_launch_conformance();
    let rpc_ok = rpc.as_ref().is_ok_and(|report| report.fork_commit_abort_ok);
    let modelled_ok = membrane.all_passed && watchdog.all_passed && prng.all_passed && rpc_ok;
    let tier = if launch.mn1_kvm_ready {
        "TierA"
    } else {
        "TierB"
    };
    let backend = if launch.mn1_kvm_ready {
        "hardware-ready"
    } else {
        "model"
    };
    let code = if modelled_ok { 0 } else { 1 };
    let out = if json {
        format!(
            "{{\"membrane_ok\":{},\"watchdog_ok\":{},\"prng_ok\":{},\"rpc_fork_ok\":{},\"kvm_ready\":{},\"tier\":\"{tier}\",\"backend\":\"{backend}\",\"live_guest_fork\":false,\"all_passed\":{modelled_ok}}}",
            membrane.all_passed, watchdog.all_passed, prng.all_passed, rpc_ok, launch.mn1_kvm_ready
        )
    } else {
        format!(
            "OK: mn fork | membrane={} | watchdog={} | prng={} | rpc={} | kvm_ready={} | tier={tier} | backend={backend} | live_guest_fork=false | all_passed={modelled_ok}",
            membrane.all_passed, watchdog.all_passed, prng.all_passed, rpc_ok, launch.mn1_kvm_ready
        )
    };
    (code, out)
}

fn run_operator_attest(json: bool) -> (i32, String) {
    let attest = run_mn2_attest_conformance();
    let mesh = run_mesh_live_conformance();
    let attest_ok = attest.as_ref().is_ok_and(|report| report.all_passed);
    let modelled_ok = attest_ok && mesh.all_passed;
    let code = if modelled_ok { 0 } else { 1 };
    let out = if json {
        format!(
            "{{\"attest_sim_ok\":{},\"hardware_quote_verified\":{},\"mn2_hw_ready\":{},\"fail_closed\":{},\"backend\":\"{}\",\"all_passed\":{modelled_ok}}}",
            attest_ok,
            mesh.hardware_quote_verified,
            mesh.mn2_hw_ready,
            mesh.fail_closed,
            if mesh.hardware_quote_verified {
                "hardware"
            } else {
                "model"
            }
        )
    } else {
        format!(
            "OK: mn attest | attest_sim={} | quote={} | hw_ready={} | fail_closed={} | backend={} | all_passed={modelled_ok}",
            attest_ok,
            mesh.hardware_quote_verified,
            mesh.mn2_hw_ready,
            mesh.fail_closed,
            if mesh.hardware_quote_verified {
                "hardware"
            } else {
                "model"
            }
        )
    };
    (code, out)
}

#[cfg(test)]
mod tests {
    use super::{CHECK_VERBS, resolve_check};

    #[test]
    fn short_check_names_resolve() {
        assert_eq!(resolve_check("membrane"), Some("membrane-check"));
        assert_eq!(resolve_check("sim"), Some("sim"));
        assert_eq!(resolve_check("attest"), Some("attest-sim"));
        assert_eq!(resolve_check("ring0"), Some("ring0-sim"));
        assert_eq!(resolve_check("missing-check"), None);
    }

    #[test]
    fn check_catalog_is_sorted_and_unique() {
        let mut sorted = CHECK_VERBS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, CHECK_VERBS);
    }
}
