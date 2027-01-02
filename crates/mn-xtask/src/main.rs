//! Pure-Rust zero-dependency task runner for `Tantrh/mandrh`.

mod agents;
mod agents_core;
mod changelog;
mod deny;
mod flow;
mod fsio;
mod gates;
mod guest;
mod guest_recipe;
mod hook;
mod k0;
mod learn;
mod learn_core;
mod mn1_live;
mod refcheck;
mod refcheck_core;
mod release;
mod ring0;
mod sha256;
mod terminal;

#[cfg(unix)]
pub use learn_core::{unix_o_nofollow, unix_o_nonblock};
mod uki;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const MAX_CLI_ARGS: usize = 64;
const MAX_CLI_ARG_BYTES: usize = 4_096;
const MAX_DOCS_DIR_ENTRIES: usize = 4_096;

const BANNED_HYPE: &[&str] = &[
    "next-gen",
    "next-generation",
    "seamless",
    "seamlessly",
    "blazingly",
    "effortlessly",
];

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
            .any(|c| c.is_control() || terminal::is_invisible_or_bidi(c))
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

fn main() -> ExitCode {
    let result = parse_args_os(env::args_os().skip(1)).and_then(|args| {
        let repo_root = find_repo_root().unwrap_or_else(|_| PathBuf::from("."));
        dispatch(&repo_root, &args)
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERR: {}", terminal::sanitize_terminal_text(&err));
            ExitCode::FAILURE
        }
    }
}

fn dispatch(repo_root: &Path, args: &[String]) -> Result<(), String> {
    match args {
        [a, b] if a == "docs" && b == "check" => check_docs(repo_root),
        [a] if a == "deny" => deny::run(repo_root),
        [a, b] if a == "gates" && b == "check" => gates::check(repo_root),
        [a, b] if a == "plan" && b == "check" => check_file_header(repo_root, "plan/README.md"),
        [a, b] if a == "agents" && b == "check" => agents::check(repo_root),
        [a, b] if a == "agents" && b == "render" => agents::render(repo_root),
        [a, b] if a == "changelog" && b == "check" => changelog::check(repo_root),
        [a, b] if a == "changelog" && b == "fold" => changelog::fold(repo_root),
        [a, b] if a == "site" && b == "check" => check_site(repo_root),
        [a, b, rest @ ..] if a == "site" && b == "sync" => sync_site(repo_root, rest),
        [a, rest @ ..] if a == "learn" => learn::run(repo_root, rest),
        [a, rest @ ..] if a == "release" => release::run(repo_root, rest),
        [a] if a == "mn0" => run_mn0_gate(repo_root),
        [a] if a == "mn1" => run_mn1_gate(repo_root),
        [a, rest @ ..] if a == "mn1-live" => run_mn1_live(repo_root, rest),
        [a] if a == "mn2" => run_mn2_gate(repo_root),
        [a] if a == "mn3" => run_mn3_gate(repo_root),
        [a] if a == "k0" => k0::run(repo_root),
        [a, b, rest @ ..] if a == "guest" && b == "build" => guest::run(repo_root, rest),
        [a] if a == "uki-check" => gates::check_uki_recipe(repo_root),
        [a] if a == "uki-plan" => print_uki_plan(repo_root, false),
        [a, b] if a == "uki-plan" && b == "--json" => print_uki_plan(repo_root, true),
        [a] if a == "uki-assemble" => uki::assemble(repo_root, false, false),
        [a, b] if a == "uki-assemble" && b == "--json" => uki::assemble(repo_root, false, true),
        [a, b] if a == "uki-assemble" && b == "--execute" => uki::assemble(repo_root, true, false),
        [a, b, c] if a == "uki-assemble" && b == "--execute" && c == "--json" => {
            uki::assemble(repo_root, true, true)
        }
        [a, b, rest @ ..] if a == "hook" && (b == "pre-commit" || b == "commit-msg") => {
            if b == "pre-commit" {
                run_pre_commit(repo_root)?;
            } else if let Some(msg_path) = rest.first() {
                check_commit_msg(Path::new(msg_path))?;
            } else {
                return Err("Missing commit message file path for `hook commit-msg`.".to_owned());
            }
            Ok(())
        }
        [a, b, ..] if a == "hook" && b == "pre-push" => hook::pre_push(repo_root),
        [a, b] if a == "hook" && b == "pre-tool" => Ok(()),
        [a, rest @ ..] if a == "flow" => flow::run(repo_root, rest),
        [a] if a == "install-hooks" => install_hooks(repo_root),
        _ => Err("Usage: cargo xtask <docs check | deny | gates check | plan check | agents check | agents render | changelog check | changelog fold | site check | site sync [--check] | flow <subcmd> | learn <subcmd> | release <dist|smoke|assemble|verify> | mn0 | mn1 | mn1-live [--json] [--baseline <file>] | mn2 | mn3 | k0 | guest build [--check-reproducible] | uki-check | uki-plan [--json] | uki-assemble [--json] [--execute] | hook <pre-commit|commit-msg|pre-push|pre-tool> | install-hooks>".to_owned()),
    }
}

fn run_mn1_live(repo_root: &Path, options: &[String]) -> Result<(), String> {
    let mut json = false;
    let mut baseline = None;
    let mut options = options.iter();
    while let Some(option) = options.next() {
        match option.as_str() {
            "--json" => json = true,
            "--baseline" => baseline = Some(options.next().ok_or("--baseline needs a file")?),
            other => {
                let safe = terminal::sanitize_terminal_text(other);
                return Err(format!("Unknown mn1-live option: {safe}"));
            }
        }
    }
    mn1_live::run(repo_root, json, baseline.map(String::as_str))
}

fn print_uki_plan(repo_root: &Path, json: bool) -> Result<(), String> {
    let version = fsio::read_regular_utf8_capped(
        &repo_root.join("VERSION"),
        fsio::MAX_XTASK_FILE_BYTES,
        "VERSION",
    )?
    .trim()
    .to_owned();
    let recipe = uki::load_and_validate_recipe(repo_root)?;
    let plan = uki::build_plan(&recipe, &version, "SlotB");
    if json {
        println!("{}", plan.to_json());
    } else {
        println!(
            "UKI dry-run plan ({}, {}, zero_python={}, tries_left={}):",
            plan.version, plan.slot, plan.zero_python, plan.tries_left
        );
        for (idx, step) in plan.steps.iter().enumerate() {
            println!("  {}. {} {}", idx + 1, step.tool, step.args.join(" "));
        }
    }
    Ok(())
}

fn shared_tools_target_dir() -> PathBuf {
    if let Some(explicit) = env::var_os("CARGO_TARGET_DIR")
        && !explicit.is_empty()
    {
        return PathBuf::from(explicit);
    }
    let state_root = env::var_os("SRX_STATE_ROOT")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .or_else(|| env::var_os("USERPROFILE"))
                .map(|h| PathBuf::from(h).join(".local").join("state").join("srx"))
        })
        .unwrap_or_else(|| PathBuf::from(".srx-state"));
    state_root.join("tools-target").join("mandrh")
}

fn run_mn_json_check(repo_root: &Path, subcmd: &str, required: &[&str]) -> Result<(), String> {
    let out = Command::new("cargo")
        .env("CARGO_TARGET_DIR", shared_tools_target_dir())
        .args(["run", "--quiet", "-p", "mn-cli", "--", subcmd, "--json"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn {subcmd}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let safe_stdout = terminal::sanitize_terminal_text(&stdout);
    if !out.status.success() {
        return Err(format!("mn {subcmd} failed: {safe_stdout}"));
    }
    for token in required {
        if !stdout.contains(token) {
            return Err(format!(
                "mn {subcmd} output missing '{token}': {safe_stdout}"
            ));
        }
    }
    Ok(())
}

fn run_mn1_gate(repo_root: &Path) -> Result<(), String> {
    let test_status = Command::new("cargo")
        .env("CARGO_TARGET_DIR", shared_tools_target_dir())
        .args(["test", "--workspace"])
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("Failed running cargo test --workspace: {e}"))?;
    if !test_status.success() {
        return Err("MN-1 workspace tests failed.".to_owned());
    }
    run_mn_json_check(repo_root, "init-sim", &["\"all_passed\":true"])?;
    run_mn_json_check(
        repo_root,
        "verity-check",
        &["\"all_passed\":true", "\"single_bit_tamper_rejected\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "state-check",
        &[
            "\"all_passed\":true",
            "\"epoch_rollback_and_replay_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "tpm-log-check",
        &[
            "\"all_passed\":true",
            "\"pcr11_lock_before_srxd_enforced\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "pe-uki-check",
        &[
            "\"all_passed\":true",
            "\"authenticode_ignores_checksum_and_detects_tamper\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "uki-pe-assemble",
        &["\"all_passed\":true", "\"unsigned_uki_ok\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "boot-check",
        &[
            "\"all_passed\":true",
            "\"trial_exhaustion_falls_back_to_blessed_slot\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "gpt-check",
        &[
            "\"all_passed\":true",
            "\"swap_and_writable_rootfs_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "sshsig-check",
        &[
            "\"all_passed\":true",
            "\"unknown_signer_and_tamper_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "nv-check",
        &[
            "\"all_passed\":true",
            "\"disk_behind_tpm_rollback_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "luks-check",
        &[
            "\"all_passed\":true",
            "\"dual_header_torn_write_recovery_ok\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "sb-check",
        &[
            "\"all_passed\":true",
            "\"dbx_overrides_db_for_image_and_signer\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "cpio-check",
        &[
            "\"all_passed\":true",
            "\"padding_tamper_and_trailing_garbage_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "cmdline-check",
        &[
            "\"all_passed\":true",
            "\"last_wins_override_and_rw_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "sysctl-check",
        &[
            "\"all_passed\":true",
            "\"core_pattern_pipe_and_modprobe_helper_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "erofs-check",
        &["\"all_passed\":true", "\"verity_pairing_verified\":true"],
    )?;
    run_mn_json_check(repo_root, "breakglass-check", &["\"all_passed\":true"])?;
    run_mn_json_check(repo_root, "pair-check", &["\"all_passed\":true"])?;
    run_mn_json_check(
        repo_root,
        "lock-check",
        &[
            "\"ok\":true",
            "\"signature_ok\":true",
            "\"allowed_signers_ok\":true",
        ],
    )?;
    run_mn_json_check(repo_root, "watchdog-check", &["\"all_passed\":true"])?;
    run_mn_json_check(repo_root, "membrane-check", &["\"all_passed\":true"])?;
    run_mn_json_check(
        repo_root,
        "proxy-check",
        &["\"all_passed\":true", "\"response_secret_redacted\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "uki-plan",
        &[
            "\"zero_python\":true",
            "mkfs.erofs",
            "veritysetup",
            "sbsign",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "vacuum-check",
        &["\"all_passed\":true", "\"path_injection_rejected\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "fc-launch",
        &["\"all_passed\":true", "\"launched\":false"],
    )?;
    run_mn_json_check(
        repo_root,
        "tpm-live-check",
        &[
            "\"all_passed\":true",
            "\"host_tpm_untouched\":true",
            "\"software_lock_on_error\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "swtpm-check",
        &["\"all_passed\":true", "\"host_tpm_untouched\":true"],
    )?;
    run_mn_json_check(repo_root, "dm-live-check", &["\"all_passed\":true"])?;
    run_mn_json_check(
        repo_root,
        "state-nv-live-check",
        &["\"all_passed\":true", "\"host_tpm_untouched\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "prng-reseed-check",
        &[
            "\"all_passed\":true",
            "\"branches_diverge_after_reseed\":true",
        ],
    )?;
    run_mn_json_check(repo_root, "hw-probe", &["\"mn3_hw_ready\":false"])?;
    run_mn_json_check(
        repo_root,
        "doctor",
        &["\"ok\":true", "\"init_sim_ok\":true"],
    )?;
    uki::check_uki_recipe(repo_root)?;
    println!("OK: MN-1.1..MN-1.3 modelled sub-gates passed.");
    Ok(())
}

fn run_mn2_gate(repo_root: &Path) -> Result<(), String> {
    let test_status = Command::new("cargo")
        .env("CARGO_TARGET_DIR", shared_tools_target_dir())
        .args(["test", "--workspace"])
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("Failed running cargo test --workspace: {e}"))?;
    if !test_status.success() {
        return Err("MN-2 workspace tests failed.".to_owned());
    }
    run_mn_json_check(
        repo_root,
        "attest-sim",
        &["\"all_passed\":true", "\"blake3_binding_verified\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "crl-check",
        &["\"all_passed\":true", "\"monotonic_epoch_enforced\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "quote-check",
        &[
            "\"all_passed\":true",
            "\"debug_and_padding_tamper_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "enroll-check",
        &["\"all_passed\":true", "\"reflection_attack_rejected\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "cert-check",
        &[
            "\"all_passed\":true",
            "\"intermediate_crl_revocation_cascades_ok\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "ratchet-check",
        &[
            "\"all_passed\":true",
            "\"out_of_order_and_replay_window_enforced\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "tcb-check",
        &[
            "\"all_passed\":true",
            "\"single_component_ucode_downgrade_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "qcache-check",
        &[
            "\"all_passed\":true",
            "\"crl_epoch_advance_evicts_stale_entries\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "token-check",
        &[
            "\"all_passed\":true",
            "\"tamper_channel_swap_and_audience_mismatch_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "eat-check",
        &[
            "\"all_passed\":true",
            "\"secboot_false_and_debug_enabled_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "envelope-check",
        &[
            "\"all_passed\":true",
            "\"non_canonical_and_indefinite_cbor_rejected\":true",
        ],
    )?;
    run_mn_json_check(repo_root, "migration-check", &["\"all_passed\":true"])?;
    run_mn_json_check(repo_root, "kv-check", &["\"all_passed\":true"])?;
    run_mn_json_check(repo_root, "audit-check", &["\"all_passed\":true"])?;
    run_mn_json_check(
        repo_root,
        "policy-check",
        &["\"all_passed\":true", "\"forbid_overrides_permit\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "mesh-check",
        &[
            "\"all_passed\":true",
            "\"vfio_non_forkable_placement_enforced\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "mesh-live-check",
        &["\"all_passed\":true", "\"mn2_hw_ready\":false"],
    )?;
    run_mn_json_check(
        repo_root,
        "keywrap-check",
        &[
            "\"all_passed\":true",
            "\"wrap_unwrap_roundtrip_and_zeroize_ok\":true",
        ],
    )?;
    run_mn_json_check(repo_root, "gui-check", &["\"all_passed\":true"])?;
    run_mn_json_check(
        repo_root,
        "vfio-plan",
        &[
            "\"forkable\":false",
            "\"migratable\":false",
            "\"iommu\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "doctor",
        &["\"ok\":true", "\"attest_sim_ok\":true"],
    )?;
    println!("OK: MN-2.1 modelled sub-gate passed.");
    Ok(())
}

fn run_mn3_gate(repo_root: &Path) -> Result<(), String> {
    let test_status = Command::new("cargo")
        .env("CARGO_TARGET_DIR", shared_tools_target_dir())
        .args(["test", "--workspace"])
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("Failed running cargo test --workspace: {e}"))?;
    if !test_status.success() {
        return Err("MN-3 workspace tests failed.".to_owned());
    }
    let ring0_out = Command::new("cargo")
        .env("CARGO_TARGET_DIR", shared_tools_target_dir())
        .args([
            "run",
            "--quiet",
            "-p",
            "mn-cli",
            "--",
            "ring0-sim",
            "--json",
        ])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn ring0-sim: {e}"))?;
    let ring0_stdout = String::from_utf8_lossy(&ring0_out.stdout);
    if !ring0_out.status.success()
        || !ring0_stdout.contains("\"all_passed\":true")
        || !ring0_stdout.contains("\"no_std_core_verified\":true")
    {
        let safe = terminal::sanitize_terminal_text(&ring0_stdout);
        return Err(format!("MN-3 ring0-sim check failed: {safe}"));
    }
    let doc_out = Command::new("cargo")
        .env("CARGO_TARGET_DIR", shared_tools_target_dir())
        .args(["run", "--quiet", "-p", "mn-cli", "--", "doctor", "--json"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn doctor: {e}"))?;
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    if !doc_out.status.success()
        || !doc_stdout.contains("\"ok\":true")
        || !doc_stdout.contains("\"ring0_sim_ok\":true")
    {
        let safe = terminal::sanitize_terminal_text(&doc_stdout);
        return Err(format!("MN-3 doctor check failed: {safe}"));
    }
    ring0::check_ring0_boundary(repo_root)?;
    run_mn_json_check(
        repo_root,
        "sched-check",
        &["\"all_passed\":true", "\"irq_exclusivity_enforced\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "mmio-check",
        &["\"all_passed\":true", "\"wx_invariant_enforced\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "vcpu-check",
        &[
            "\"all_passed\":true",
            "\"privileged_trap_quarantines_vcpu\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "iommu-check",
        &[
            "\"all_passed\":true",
            "\"dma_after_free_blocked_until_iotlb_flush\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "timer-check",
        &[
            "\"all_passed\":true",
            "\"quarantine_purges_armed_timers_ok\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "irq-check",
        &[
            "\"all_passed\":true",
            "\"cross_domain_msi_spoof_blocked\":true",
            "\"no_std_zero_alloc_verified\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "arena-check",
        &[
            "\"all_passed\":true",
            "\"scrub_on_free_prevents_cross_domain_leak\":true",
            "\"no_std_zero_alloc_verified\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "uart-check",
        &[
            "\"all_passed\":true",
            "\"ansi_escape_and_ctrl_injection_sanitized\":true",
            "\"no_std_zero_alloc_verified\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "dmar-check",
        &[
            "\"all_passed\":true",
            "\"rmrr_overlap_with_drhd_mmio_rejected\":true",
            "\"no_std_zero_alloc_verified\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "pci-check",
        &[
            "\"all_passed\":true",
            "\"bus_master_blocked_until_iommu_armed\":true",
            "\"no_std_zero_alloc_verified\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "msr-check",
        &[
            "\"all_passed\":true",
            "\"spec_ctrl_and_efer_downgrade_blocked\":true",
            "\"no_std_zero_alloc_verified\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "cpuid-check",
        &["\"all_passed\":true", "\"no_std_zero_alloc_verified\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "apic-check",
        &["\"all_passed\":true", "\"no_std_zero_alloc_verified\":true"],
    )?;
    println!("OK: MN-3.1 measured sub-gate passed.");
    Ok(())
}

fn run_mn0_gate(repo_root: &Path) -> Result<(), String> {
    let test_status = Command::new("cargo")
        .env("CARGO_TARGET_DIR", shared_tools_target_dir())
        .args(["test", "--workspace"])
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("Failed running cargo test --workspace: {e}"))?;
    if !test_status.success() {
        return Err("MN-0 workspace tests failed.".to_owned());
    }
    run_mn_json_check(repo_root, "sim", &["\"all_passed\":true"])?;
    run_mn_json_check(
        repo_root,
        "abi-check",
        &["\"all_passed\":true", "\"no_std_zero_alloc_verified\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "ring-check",
        &["\"all_passed\":true", "\"no_std_zero_alloc_verified\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "cap-check",
        &["\"all_passed\":true", "\"no_std_zero_alloc_verified\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "quota-check",
        &["\"all_passed\":true", "\"no_std_zero_alloc_verified\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "cap-audit-check",
        &["\"all_passed\":true", "\"no_std_zero_alloc_verified\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "ipc-check",
        &["\"all_passed\":true", "\"blob_seal_and_ro_map_ok\":true"],
    )?;
    run_mn_json_check(repo_root, "rpc-sim", &["\"all_passed\":true"])?;
    run_mn_json_check(
        repo_root,
        "scene-check",
        &["\"all_passed\":true", "\"hidden_aria_blocked\":true"],
    )?;
    run_mn_json_check(
        repo_root,
        "snap-check",
        &[
            "\"all_passed\":true",
            "\"single_bit_frame_tamper_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "tile-check",
        &["\"all_passed\":true", "\"qoi_roundtrip_verified\":true"],
    )?;
    run_mn_json_check(repo_root, "vmm-check", &["\"all_passed\":true"])?;
    run_mn_json_check(
        repo_root,
        "seccomp-check",
        &["\"all_passed\":true", "\"arch_confusion_killed\":true"],
    )?;
    run_mn_json_check(repo_root, "vmm-plan", &["\"is_read_only\":true", "pci=off"])?;
    run_mn_json_check(
        repo_root,
        "vsock-check",
        &[
            "\"all_passed\":true",
            "\"credit_flow_control_and_overrun_blocked\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "viewport-check",
        &[
            "\"all_passed\":true",
            "\"attest_and_cap_enforced\":true",
            "\"ssrf_and_vault_blocked\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "vring-check",
        &[
            "\"all_passed\":true",
            "\"cyclic_descriptor_loop_blocked\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "cgroup-check",
        &[
            "\"all_passed\":true",
            "\"swap_and_unbounded_max_rejected\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "uffd-check",
        &[
            "\"all_passed\":true",
            "\"base_snapshot_immutability_verified\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "net-check",
        &[
            "\"all_passed\":true",
            "\"imds_rfc1918_and_loopback_blocked\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "blk-check",
        &[
            "\"all_passed\":true",
            "\"read_only_device_blocks_write_and_discard\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "rng-check",
        &[
            "\"all_passed\":true",
            "\"fork_epoch_blocks_read_until_reseed\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "fs-check",
        &[
            "\"all_passed\":true",
            "\"traversal_symlink_and_mknod_blocked\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "console-check",
        &[
            "\"all_passed\":true",
            "\"ansi_bidi_and_ctrl_sanitized_ok\":true",
        ],
    )?;
    run_mn_json_check(
        repo_root,
        "balloon-check",
        &[
            "\"all_passed\":true",
            "\"rogue_deflate_below_host_target_blocked\":true",
        ],
    )?;
    run_mn_json_check(repo_root, "doctor", &["\"ok\":true"])?;
    println!("OK: MN-0 measured gate passed.");
    Ok(())
}

fn is_real_file(path: &Path) -> bool {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .is_none_or(|p| fsio::reject_symlink_ancestors(p).is_ok())
        && fs::symlink_metadata(path)
            .is_ok_and(|m| !fsio::is_symlink_or_reparse(&m) && m.file_type().is_file())
}

fn find_repo_root() -> Result<PathBuf, String> {
    let mut cur = env::current_dir().map_err(|e| format!("current_dir failed: {e}"))?;
    loop {
        if is_real_file(&cur.join("VERSION")) && is_real_file(&cur.join(".srx/gates.yaml")) {
            return Ok(cur);
        }
        if !cur.pop() {
            return Err("Could not locate Mandrh repository root.".to_owned());
        }
    }
}

fn check_docs(repo_root: &Path) -> Result<(), String> {
    let version = fsio::read_regular_utf8_capped(
        &repo_root.join("VERSION"),
        fsio::MAX_XTASK_FILE_BYTES,
        "VERSION",
    )?
    .trim()
    .to_owned();
    let dirs = [
        "design",
        "specs",
        "adr",
        "principles",
        "features",
        "dossiers",
        "research",
        "plan",
        "learn",
    ];
    for dir in dirs {
        let path = repo_root.join(dir);
        fsio::verify_existing_real_dir(&path)?;
        let mut entries = Vec::new();
        for entry in fs::read_dir(&path).map_err(|e| format!("Failed reading {dir}: {e}"))? {
            if entries.len() >= MAX_DOCS_DIR_ENTRIES {
                return Err(format!(
                    "{dir} exceeds {MAX_DOCS_DIR_ENTRIES} directory entries."
                ));
            }
            let entry = entry.map_err(|e| format!("Failed iterating {dir}: {e}"))?;
            entries.push(entry);
        }
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let file = entry.path();
            if file.extension().and_then(|e| e.to_str()) != Some("md") {
                continue;
            }
            let rel = file
                .strip_prefix(repo_root)
                .unwrap_or(&file)
                .to_string_lossy()
                .into_owned();
            let text = fsio::read_regular_utf8_capped(&file, fsio::MAX_XTASK_FILE_BYTES, &rel)?;
            let body = strip_front_matter(&text);
            let top: String = body.lines().take(20).collect::<Vec<_>>().join("\n");
            if !top.contains("ASD-STE100 Issue 9") {
                return Err(format!("{rel} missing 'ASD-STE100 Issue 9' header."));
            }
            if !top.contains(&format!("`{version}`")) {
                return Err(format!("{rel} version does not match VERSION `{version}`."));
            }
            let lower = body.to_lowercase();
            for term in BANNED_HYPE {
                if lower.contains(term) {
                    return Err(format!("{rel} contains banned hype term '{term}'."));
                }
            }
        }
    }
    fsio::reject_symlink_ancestors(&repo_root.join(".srx"))?;
    let ref_facts = repo_root.join(".srx/reference-facts.yaml");
    match fs::symlink_metadata(&ref_facts) {
        Ok(meta) => {
            if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(
                    ".srx/reference-facts.yaml must be a regular non-symlink file.".to_owned(),
                );
            }
            refcheck::check(repo_root).map_err(|errs| errs.join("\n"))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!("Failed checking .srx/reference-facts.yaml: {err}"));
        }
    }
    check_canonical_limits(repo_root)?;
    println!(
        "OK: docs check passed (VERSION `{version}`, ASD-STE100 headers, refcheck, canonical limits, zero banned terms)."
    );
    Ok(())
}

fn parse_const_u64(source: &str, const_name: &str, rel: &str) -> Result<u64, String> {
    let needle = format!("pub const {const_name}:");
    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(after) = trimmed.strip_prefix(&needle)
            && let Some((_, rhs)) = after.split_once('=')
        {
            let cleaned: String = rhs
                .trim()
                .trim_end_matches(';')
                .chars()
                .filter(|c| *c != '_')
                .collect();
            return cleaned
                .parse::<u64>()
                .map_err(|e| format!("Failed parsing {const_name} in {rel}: {e}"));
        }
    }
    Err(format!(
        "Missing canonical constant `{const_name}` in {rel}."
    ))
}

fn check_canonical_limits(repo_root: &Path) -> Result<(), String> {
    let abi_src = fsio::read_regular_utf8_capped(
        &repo_root.join("crates/mn-abi/src/lib.rs"),
        fsio::MAX_XTASK_FILE_BYTES,
        "crates/mn-abi/src/lib.rs",
    )?;
    let vmm_src = fsio::read_regular_utf8_capped(
        &repo_root.join("crates/mn-vmm/src/lib.rs"),
        fsio::MAX_XTASK_FILE_BYTES,
        "crates/mn-vmm/src/lib.rs",
    )?;

    let default_branches = parse_const_u64(
        &abi_src,
        "DEFAULT_16GIB_MAX_BRANCHES",
        "crates/mn-abi/src/lib.rs",
    )?;
    let hard_branches = parse_const_u64(&abi_src, "HARD_MAX_BRANCHES", "crates/mn-abi/src/lib.rs")?;
    let max_pixman_ram = parse_const_u64(
        &vmm_src,
        "MAX_COMPOSITOR_RAM_MIB",
        "crates/mn-vmm/src/lib.rs",
    )?;

    let checks: [(&str, Vec<String>); 7] = [
        (
            "specs/abi.md",
            vec![
                format!("| `{default_branches}` | `<= {hard_branches}` |"),
                format!("`<= {max_pixman_ram} MiB`"),
            ],
        ),
        ("design/mandrh.md", vec![format!("<= {max_pixman_ram} MiB")]),
        (
            "learn/katas.yaml",
            vec![
                format!(
                    "default {default_branches} (hard cap <= {hard_branches}) and compositor RAM <= {max_pixman_ram} MiB"
                ),
                format!("max_branches <= {hard_branches}"),
                format!("pixman_ram_mib <= {max_pixman_ram}"),
            ],
        ),
        (
            "learn/katas/03-branch-budget/solution/main.rs",
            vec![
                format!("max_branches <= {hard_branches}"),
                format!("pixman_ram_mib <= {max_pixman_ram}"),
                format!("budget_valid({default_branches}, {max_pixman_ram})"),
                format!("budget_valid({hard_branches}, {max_pixman_ram})"),
            ],
        ),
        (
            "learn/katas/03-branch-budget/starter/main.rs",
            vec![
                format!("budget_valid({default_branches}, {max_pixman_ram})"),
                format!("budget_valid({hard_branches}, {max_pixman_ram})"),
                format!("budget_valid({}, {max_pixman_ram})", hard_branches + 1),
                format!("budget_valid({hard_branches}, {})", max_pixman_ram + 1),
            ],
        ),
        (
            "crates/mn-site/src/lib.rs",
            vec![
                format!(
                    "16 GiB default is {default_branches} branch (hard cap <= {hard_branches}) and pixman caps RAM at <= {max_pixman_ram} MiB"
                ),
                format!(
                    "default {default_branches} branch (hard cap <= {hard_branches}) and <= {max_pixman_ram} MiB pixman RAM"
                ),
            ],
        ),
        (
            "crates/mn-arcade/src/lib.rs",
            vec![format!(
                "Default {default_branches} branch (cap <={hard_branches}), <={max_pixman_ram} MiB pixman"
            )],
        ),
    ];

    for (rel, needles) in checks {
        let content =
            fsio::read_regular_utf8_capped(&repo_root.join(rel), fsio::MAX_XTASK_FILE_BYTES, rel)?;
        for needle in needles {
            if !content.contains(&needle) {
                return Err(format!(
                    "Limit drift in {rel}: expected canonical substring '{needle}'."
                ));
            }
        }
    }
    Ok(())
}

fn strip_front_matter(md: &str) -> &str {
    let trimmed = md
        .strip_prefix("---\n")
        .or_else(|| md.strip_prefix("---\r\n"));
    let Some(rest) = trimmed else {
        return md;
    };
    if let Some(pos) = rest.find("\n---\n") {
        &rest[pos + 5..]
    } else if let Some(pos) = rest.find("\n---\r\n") {
        &rest[pos + 6..]
    } else {
        md
    }
}

fn check_commit_msg(path: &Path) -> Result<(), String> {
    let raw = fsio::read_regular_utf8_capped(path, fsio::MAX_XTASK_FILE_BYTES, "commit message")?;
    let has_dco = raw.lines().any(|line| {
        let t = line.trim();
        if let Some(after) = t.strip_prefix("Signed-off-by:") {
            let v = after.trim();
            v.contains('<') && v.contains('>') && v.contains('@')
        } else {
            false
        }
    });
    if !has_dco {
        return Err("commit-msg failed: missing Signed-off-by: trailer.".to_owned());
    }
    for line in raw.lines() {
        let trailer = line.trim().to_ascii_lowercase();
        if trailer.starts_with("co-authored-by:")
            || trailer.starts_with("made-with:")
            || trailer.starts_with("generated-by:")
            || trailer.starts_with("assisted-by:")
        {
            return Err("commit-msg failed: agent trailers are forbidden.".to_owned());
        }
    }
    Ok(())
}

fn check_file_header(repo_root: &Path, rel: &str) -> Result<(), String> {
    let text =
        fsio::read_regular_utf8_capped(&repo_root.join(rel), fsio::MAX_XTASK_FILE_BYTES, rel)?;
    if !text.contains("ASD-STE100 Issue 9") {
        return Err(format!("{rel} missing ASD-STE100 Issue 9 header."));
    }
    println!("OK: plan check passed.");
    Ok(())
}

// Restrict the site core to these manifest sections. The host package owns
// deployment, compression, and game dependencies. Keep this check offline.
fn check_site_manifest(manifest: &str) -> Result<(), String> {
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty()
            || matches!(
                line,
                "[package]" | "[workspace]" | "[lints.rust]" | "[lints.clippy]"
            )
        {
            continue;
        }
        let key = line.split_once('=').map(|(key, _)| key.trim());
        if !key.is_some_and(|k| {
            !k.is_empty()
                && !matches!(
                    k,
                    "dependencies" | "dev-dependencies" | "build-dependencies" | "target"
                )
                && k.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        }) {
            return Err("Keep crates/mn-site/Cargo.toml dependency-free. Put host integrations in crates/mn-site/host/Cargo.toml.".to_owned());
        }
    }
    Ok(())
}

fn check_site(repo_root: &Path) -> Result<(), String> {
    let manifest = "crates/mn-site/Cargo.toml";
    check_site_manifest(&fsio::read_regular_utf8_capped(
        &repo_root.join(manifest),
        fsio::MAX_XTASK_FILE_BYTES,
        manifest,
    )?)?;
    for rel in [
        "crates/mn-site/host/Cargo.toml",
        "crates/mn-site/assets/base.css",
        "crates/mn-site/src/nx/mod.rs",
        "brand/assets/mark.svg",
        "brand/themes/mandrh.toml",
    ] {
        let path = repo_root.join(rel);
        let ok = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .is_none_or(|p| fsio::reject_symlink_ancestors(p).is_ok())
            && fs::symlink_metadata(&path).is_ok_and(|meta| {
                !fsio::is_symlink_or_reparse(&meta) && meta.file_type().is_file()
            });
        if !ok {
            return Err(format!("Missing required site asset '{rel}'."));
        }
    }
    println!("OK: site check passed.");
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SiteSyncAction {
    Sync,
    Check,
    Help,
}

fn parse_site_sync_args(args: &[String]) -> Result<SiteSyncAction, String> {
    let mut check = false;
    for arg in args {
        match arg.as_str() {
            "--check" => check = true,
            "-h" | "--help" | "help" => return Ok(SiteSyncAction::Help),
            other => return Err(format!("Unknown site sync argument: '{other}'.")),
        }
    }
    if check {
        Ok(SiteSyncAction::Check)
    } else {
        Ok(SiteSyncAction::Sync)
    }
}

fn create_unique_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let base = env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64u32 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = base.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
        match fs::create_dir(&candidate) {
            Ok(()) => {
                fsio::verify_existing_real_dir(&candidate)?;
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!("Failed creating temporary directory: {err}"));
            }
        }
    }
    Err("Failed allocating unique temporary directory.".to_owned())
}

fn sync_site(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let action = parse_site_sync_args(args)?;
    if action == SiteSyncAction::Help {
        println!("Usage: cargo xtask site sync [--check]");
        println!("  (default)  Validate docs and gates, then build website and gh-pages outputs");
        println!("  --check    Validate docs, gates, and both builds inside a temporary directory");
        return Ok(());
    }

    check_docs(repo_root)?;
    gates::check(repo_root)?;
    check_site(repo_root)?;

    let (website_out, gh_pages_out, temp_root) = if action == SiteSyncAction::Check {
        let tmp = create_unique_temp_dir("mn-site-sync-check")?;
        (tmp.join("website"), tmp.join("gh-pages"), Some(tmp))
    } else {
        (
            repo_root.join("dist/website"),
            repo_root.join("dist/gh-pages"),
            None,
        )
    };

    let targets = [
        ("website", &website_out, "https://mandrh.dev", "/"),
        (
            "gh-pages",
            &gh_pages_out,
            "https://tantrh.github.io",
            "/mandrh/",
        ),
    ];

    let mut result = Ok(());
    for (target, out, origin, base_path) in targets {
        let status = Command::new("cargo")
            .env("CARGO_TARGET_DIR", shared_tools_target_dir())
            .current_dir(repo_root)
            .args([
                "run",
                "--quiet",
                "--manifest-path",
                "crates/mn-site/Cargo.toml",
                "--",
                "build",
                "--target",
                target,
                "--repo",
                ".",
                "--out",
                &out.to_string_lossy(),
                "--origin",
                origin,
                "--base-path",
                base_path,
            ])
            .status()
            .map_err(|e| format!("Failed running mn-site build ({target}): {e}"))?;
        if !status.success() {
            result = Err(format!(
                "mn-site build --target {target} exited with {status}."
            ));
            break;
        }
        println!("OK: built and verified {target} -> {}", out.display());
    }

    if let Some(tmp) = temp_root {
        let _ = fs::remove_dir_all(&tmp);
    }
    result?;
    if action == SiteSyncAction::Check {
        println!("OK: site sync --check passed.");
    } else {
        println!("OK: site sync updated dist/website and dist/gh-pages.");
    }
    Ok(())
}

/// Run the checks that every Mandrh commit must pass.
fn run_pre_commit(repo_root: &Path) -> Result<(), String> {
    check_docs(repo_root)?;
    gates::check(repo_root)?;
    check_file_header(repo_root, "plan/README.md")?;
    agents::check(repo_root)?;
    changelog::check(repo_root)?;
    for args in [
        &["fmt", "--all", "--", "--check"][..],
        &[
            "fmt",
            "--manifest-path",
            "crates/mn-xtask/Cargo.toml",
            "--",
            "--check",
        ],
        &[
            "fmt",
            "--manifest-path",
            "crates/mn-site/Cargo.toml",
            "--",
            "--check",
        ],
    ] {
        let status = Command::new("cargo")
            .args(args)
            .current_dir(repo_root)
            .status()
            .map_err(|e| format!("Failed running cargo fmt: {e}"))?;
        if !status.success() {
            return Err(format!("cargo {} failed.", args.join(" ")));
        }
    }
    println!("OK: pre-commit checks passed.");
    Ok(())
}

fn ensure_executable_hook_nofollow(path: &Path, label: &str) -> Result<(), String> {
    let (file, meta) = fsio::open_regular_nofollow(path, Some(fsio::MAX_XTASK_FILE_BYTES), label)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode();
        let exec_mode = (mode | 0o111) & 0o777;
        if exec_mode != (mode & 0o777) {
            file.set_permissions(fs::Permissions::from_mode(exec_mode))
                .map_err(|e| format!("Failed setting executable mode on {label}: {e}"))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, meta);
    }
    Ok(())
}

fn install_hooks(repo_root: &Path) -> Result<(), String> {
    let hooks_dir = repo_root.join(".githooks");
    fsio::verify_existing_real_dir(&hooks_dir)?;
    for hook_name in ["pre-commit", "commit-msg", "pre-push"] {
        let hook_path = hooks_dir.join(hook_name);
        let label = format!(".githooks/{hook_name}");
        ensure_executable_hook_nofollow(&hook_path, &label)?;
    }
    let status = Command::new("git")
        .args(["config", "--local", "core.hooksPath", ".githooks"])
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("Failed running git config: {e}"))?;
    if !status.success() {
        return Err("git config --local core.hooksPath .githooks failed.".to_owned());
    }
    println!("OK: installed .githooks.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gates_module_rejects_empty_root() {
        let missing = Path::new("/nonexistent-mandrh-test-root");
        assert!(gates::check(missing).is_err());
    }

    #[test]
    fn site_check_rejects_external_dependencies() -> Result<(), String> {
        let clean = "[package]\nname = \"mn-site\"\n# No dependencies\n";
        check_site_manifest(clean)?;
        for declaration in [
            "[dependencies]\nflate2 = \"1\"",
            "[dev-dependencies.assert_cmd] # test",
            "[build-dependencies]",
            "[target.'cfg(unix)'.dependencies]",
            "dependencies.flate2 = \"1\"",
            "target = { foo = { dependencies = {} } }",
        ] {
            assert!(check_site_manifest(declaration).is_err(), "{declaration}");
        }
        Ok(())
    }

    #[test]
    fn parse_site_sync_args_handles_modes_and_rejects_unknown() {
        assert_eq!(parse_site_sync_args(&[]), Ok(SiteSyncAction::Sync));
        assert_eq!(
            parse_site_sync_args(&["--check".to_owned()]),
            Ok(SiteSyncAction::Check)
        );
        assert_eq!(
            parse_site_sync_args(&["--help".to_owned()]),
            Ok(SiteSyncAction::Help)
        );
        assert!(parse_site_sync_args(&["--bogus".to_owned()]).is_err());
    }

    #[test]
    fn parse_args_os_enforces_utf8_bounds_and_controls() -> Result<(), String> {
        let ok = parse_args_os([OsString::from("docs"), OsString::from("check")])?;
        assert_eq!(ok, ["docs", "check"]);

        let too_many: Vec<OsString> = (0..=MAX_CLI_ARGS)
            .map(|i| OsString::from(format!("a{i}")))
            .collect();
        assert!(parse_args_os(too_many).is_err());

        let too_long = OsString::from("x".repeat(MAX_CLI_ARG_BYTES + 1));
        assert!(parse_args_os([too_long]).is_err());

        for bad in ["\x1b[31mhi", "hi\u{202E}", "hi\u{200B}", "hi\u{0085}"] {
            assert!(parse_args_os([OsString::from(bad)]).is_err(), "{bad:?}");
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let invalid = OsString::from_vec(vec![0x66, 0x80, 0x6f]);
            assert!(parse_args_os([invalid]).is_err());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn check_file_header_and_commit_msg_reject_symlinks() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let dir = env::temp_dir().join(format!("mn-xtask-main-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("plan")).map_err(|e| e.to_string())?;
        let target = dir.join("target.md");
        fs::write(
            &target,
            "ASD-STE100 Issue 9\n\nSigned-off-by: Test <test@example.com>\n",
        )
        .map_err(|e| e.to_string())?;
        let header_link = dir.join("plan/README.md");
        let msg_link = dir.join("COMMIT_EDITMSG");
        symlink(&target, &header_link).map_err(|e| e.to_string())?;
        symlink(&target, &msg_link).map_err(|e| e.to_string())?;

        assert!(check_file_header(&dir, "plan/README.md").is_err());
        assert!(check_commit_msg(&msg_link).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn canonical_limits_match_repo_and_detect_drift() -> Result<(), String> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| "missing repo root".to_owned())?;
        check_canonical_limits(repo_root)?;

        let parsed = parse_const_u64(
            "pub const HARD_MAX_BRANCHES: u8 = 4;",
            "HARD_MAX_BRANCHES",
            "t",
        );
        assert_eq!(parsed, Ok(4));
        assert!(parse_const_u64("pub const OTHER: u8 = 1;", "HARD_MAX_BRANCHES", "t").is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn install_hooks_and_chmod_guard_reject_symlinks_and_set_exec() -> Result<(), String> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = create_unique_temp_dir("mn-hooks-test")?;
        let real_hook = dir.join("pre-commit");
        fs::write(&real_hook, "#!/bin/sh\nexit 0\n").map_err(|e| e.to_string())?;
        fs::set_permissions(&real_hook, fs::Permissions::from_mode(0o644))
            .map_err(|e| e.to_string())?;
        ensure_executable_hook_nofollow(&real_hook, "pre-commit")?;
        let mode = fs::metadata(&real_hook)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0o111);

        let sym_hook = dir.join("sym-hook");
        symlink(&real_hook, &sym_hook).map_err(|e| e.to_string())?;
        assert!(ensure_executable_hook_nofollow(&sym_hook, "sym-hook").is_err());

        // Missing `.githooks` must fail before touching git config.
        let empty = dir.join("empty");
        fs::create_dir(&empty).map_err(|e| e.to_string())?;
        assert!(install_hooks(&empty).is_err());

        // Symlinked `.githooks` must fail before touching git config.
        let real_hooks_dir = dir.join("real-hooks");
        fs::create_dir(&real_hooks_dir).map_err(|e| e.to_string())?;
        let sym_repo = dir.join("sym-repo");
        fs::create_dir(&sym_repo).map_err(|e| e.to_string())?;
        symlink(&real_hooks_dir, sym_repo.join(".githooks")).map_err(|e| e.to_string())?;
        assert!(install_hooks(&sym_repo).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn check_site_rejects_symlinked_asset_parent() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let dir = create_unique_temp_dir("mn-site-sym-test")?;
        let real_site = dir.join("real-site");
        fs::create_dir_all(real_site.join("assets")).map_err(|e| e.to_string())?;
        fs::write(real_site.join("Cargo.toml"), "").map_err(|e| e.to_string())?;
        fs::write(real_site.join("assets/base.css"), "").map_err(|e| e.to_string())?;
        fs::create_dir_all(real_site.join("src/nx")).map_err(|e| e.to_string())?;
        fs::write(real_site.join("src/nx/mod.rs"), "").map_err(|e| e.to_string())?;

        let repo = dir.join("repo");
        fs::create_dir_all(repo.join("crates")).map_err(|e| e.to_string())?;
        symlink(&real_site, repo.join("crates/mn-site")).map_err(|e| e.to_string())?;
        fs::create_dir_all(repo.join("brand/assets")).map_err(|e| e.to_string())?;
        fs::create_dir_all(repo.join("brand/themes")).map_err(|e| e.to_string())?;
        fs::write(repo.join("brand/assets/mark.svg"), "").map_err(|e| e.to_string())?;
        fs::write(repo.join("brand/themes/mandrh.toml"), "").map_err(|e| e.to_string())?;

        assert!(check_site(&repo).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
