use mn_cli::ref_catalog::{CMD_ROWS, CRATE_ROWS, DIAG_ROWS, ENV_ROWS, render_reference_facts_yaml};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;

#[test]
fn reference_facts_manifest_matches_catalog() -> Result<(), String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let facts_path = manifest_dir.join("../../.srx/reference-facts.yaml");
    let expected = render_reference_facts_yaml();
    if env::var_os("SRX_UPDATE_FACTS").is_some_and(|v| v == "1") {
        fs::write(&facts_path, &expected)
            .map_err(|e| format!("Failed writing {}: {e}", facts_path.display()))?;
    }
    let actual = fs::read_to_string(&facts_path)
        .map_err(|e| format!("Failed reading {}: {e}", facts_path.display()))?;
    assert_eq!(
        actual, expected,
        ".srx/reference-facts.yaml drifted; run SRX_UPDATE_FACTS=1 cargo test -p mn-cli --test reference_facts"
    );
    Ok(())
}

#[test]
fn diag_gate_statuses_match_gates_yaml() -> Result<(), String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let gates_path = manifest_dir.join("../../.srx/gates.yaml");
    let raw = fs::read_to_string(&gates_path)
        .map_err(|e| format!("Failed reading {}: {e}", gates_path.display()))?;

    let mut gate_statuses = BTreeMap::new();
    let mut current_id: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("- id:") {
            current_id = Some(rest.trim().trim_matches('"').to_owned());
        } else if let Some(rest) = trimmed.strip_prefix("status:")
            && let Some(id) = current_id.take()
        {
            let status = rest.trim().trim_matches('"').to_owned();
            gate_statuses.insert(id, status);
        }
    }
    assert_eq!(
        gate_statuses.len(),
        12,
        "expected 4 primary + 8 sub-gates in .srx/gates.yaml"
    );

    for (gate_id, expected_status) in gate_statuses {
        let row = DIAG_ROWS
            .iter()
            .find(|(code, ..)| *code == gate_id)
            .ok_or_else(|| format!("DIAG_ROWS missing gate '{gate_id}'"))?;
        assert_eq!(
            row.2, expected_status,
            "DIAG_ROWS status drift for '{gate_id}': catalog='{}' vs gates.yaml='{expected_status}'",
            row.2
        );
    }
    Ok(())
}

#[test]
fn cmd_catalog_covers_all_shipped_commands_and_is_sorted() {
    for required in [
        ("cargo", "xtask mn0"),
        ("cargo", "xtask mn1"),
        ("cargo", "xtask mn2"),
        ("cargo", "xtask mn3"),
        ("cargo", "xtask site sync"),
        ("mn", "abi-check"),
        ("mn", "apic-check"),
        ("mn", "arena-check"),
        ("mn", "attest"),
        ("mn", "attest-sim"),
        ("mn", "audit-check"),
        ("mn", "balloon-check"),
        ("mn", "blk-check"),
        ("mn", "boot-check"),
        ("mn", "breakglass-check"),
        ("mn", "cap-audit-check"),
        ("mn", "cap-check"),
        ("mn", "cert-check"),
        ("mn", "cgroup-check"),
        ("mn", "check"),
        ("mn", "cmdline-check"),
        ("mn", "console-check"),
        ("mn", "cpio-check"),
        ("mn", "cpuid-check"),
        ("mn", "crl-check"),
        ("mn", "dmar-check"),
        ("mn", "doctor"),
        ("mn", "eat-check"),
        ("mn", "enroll-check"),
        ("mn", "envelope-check"),
        ("mn", "erofs-check"),
        ("mn", "flash"),
        ("mn", "fork"),
        ("mn", "fs-check"),
        ("mn", "gpt-check"),
        ("mn", "gui-check"),
        ("mn", "help"),
        ("mn", "hw-probe"),
        ("mn", "init-sim"),
        ("mn", "iommu-check"),
        ("mn", "ipc-check"),
        ("mn", "irq-check"),
        ("mn", "keywrap-check"),
        ("mn", "kv-check"),
        ("mn", "lock-check"),
        ("mn", "luks-check"),
        ("mn", "membrane-check"),
        ("mn", "mesh-check"),
        ("mn", "migration-check"),
        ("mn", "mmio-check"),
        ("mn", "msr-check"),
        ("mn", "net-check"),
        ("mn", "nv-check"),
        ("mn", "pair-check"),
        ("mn", "pci-check"),
        ("mn", "pe-uki-check"),
        ("mn", "policy-check"),
        ("mn", "proxy-check"),
        ("mn", "qcache-check"),
        ("mn", "quota-check"),
        ("mn", "quote-check"),
        ("mn", "ratchet-check"),
        ("mn", "ring-check"),
        ("mn", "ring0-sim"),
        ("mn", "rng-check"),
        ("mn", "rpc-call"),
        ("mn", "rpc-serve"),
        ("mn", "rpc-sim"),
        ("mn", "run"),
        ("mn", "sb-check"),
        ("mn", "scene-check"),
        ("mn", "sched-check"),
        ("mn", "seccomp-check"),
        ("mn", "sim"),
        ("mn", "snap-check"),
        ("mn", "sshsig-check"),
        ("mn", "state-check"),
        ("mn", "state-nv-live-check"),
        ("mn", "status"),
        ("mn", "sysctl-check"),
        ("mn", "tcb-check"),
        ("mn", "tile-check"),
        ("mn", "timer-check"),
        ("mn", "token-check"),
        ("mn", "tpm-log-check"),
        ("mn", "uart-check"),
        ("mn", "uffd-check"),
        ("mn", "uki"),
        ("mn", "uki-pe-assemble"),
        ("mn", "uki-plan"),
        ("mn", "vcpu-check"),
        ("mn", "verity-check"),
        ("mn", "vfio-plan"),
        ("mn", "viewport-call"),
        ("mn", "viewport-check"),
        ("mn", "viewport-serve"),
        ("mn", "vmm-check"),
        ("mn", "vmm-plan"),
        ("mn", "vring-check"),
        ("mn", "vsock-check"),
        ("mn", "watchdog-check"),
    ] {
        assert!(
            CMD_ROWS
                .iter()
                .any(|(bin, sub, ..)| (*bin, *sub) == required),
            "CMD_ROWS missing shipped command {} {}",
            required.0,
            required.1
        );
    }

    for pair in CMD_ROWS.windows(2) {
        let left = (pair[0].0, pair[0].1);
        let right = (pair[1].0, pair[1].1);
        assert!(left < right, "CMD_ROWS out of order: {left:?} >= {right:?}");
    }
    for pair in CRATE_ROWS.windows(2) {
        assert!(
            pair[0].0 < pair[1].0,
            "CRATE_ROWS out of order: {} >= {}",
            pair[0].0,
            pair[1].0
        );
    }
    for pair in DIAG_ROWS.windows(2) {
        assert!(
            pair[0].0 < pair[1].0,
            "DIAG_ROWS out of order: {} >= {}",
            pair[0].0,
            pair[1].0
        );
    }
    for pair in ENV_ROWS.windows(2) {
        assert!(
            pair[0].0 < pair[1].0,
            "ENV_ROWS out of order: {} >= {}",
            pair[0].0,
            pair[1].0
        );
    }
}
