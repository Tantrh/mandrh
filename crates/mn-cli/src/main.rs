//! Mandrh host-OS lifecycle CLI (`mn`).

use mn_abi::{AbiOp, BranchBudget};
use mn_vmm::PixmanWaylandCaps;
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    match cmd {
        "status" => {
            if args.iter().any(|a| a == "--json") {
                println!(
                    "{{\"name\":\"mandrh\",\"version\":\"0.0.1\",\"stage\":\"pre_ga\",\"abi_ops\":{},\"substrate\":\"Substrate-U\",\"pcr11_policy\":\"unconditional\",\"gui_max_ram_mib\":{}}}",
                    AbiOp::ALL.len(),
                    PixmanWaylandCaps::quarantined_default().max_compositor_ram_mib
                );
            } else {
                println!(
                    "mandrh 0.0.1 (pre_ga) | substrate=Substrate-U | abi_ops={}",
                    AbiOp::ALL.len()
                );
            }
            ExitCode::SUCCESS
        }
        "doctor" => {
            let b = BranchBudget::laptop_16gib_default();
            println!(
                "OK: mn doctor | pcr11=unconditional | 16gib_max_branches={} | pixman_cap_ok={}",
                b.max_branches,
                PixmanWaylandCaps::quarantined_default().validate()
            );
            ExitCode::SUCCESS
        }
        "flash" => {
            if args.iter().any(|a| a == "--dry-run") {
                println!(
                    "DRY-RUN: requires explicit disk confirmation and public-key/SPAKE2+ mandrh-seed.yaml (zero silent SSD wipe)."
                );
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "ERR: pass --dry-run or --confirm-disk <path> with --seed mandrh-seed.yaml."
                );
                ExitCode::from(2)
            }
        }
        "help" | "-h" | "--help" => {
            println!("Usage: mn <status [--json] | doctor [--boot-log] | flash --dry-run>");
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("ERR: unknown mn subcommand '{other}'.");
            ExitCode::from(2)
        }
    }
}
