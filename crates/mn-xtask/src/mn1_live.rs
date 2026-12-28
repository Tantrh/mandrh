//! MN-1 live host harness: vacuum, Firecracker probe, TPM probe, and UKI tools.

use std::path::Path;
use std::process::Command;

pub fn run(repo_root: &Path, json: bool) -> Result<(), String> {
    let vacuum = run_mn(repo_root, "vacuum-check")?;
    let fc = run_mn(repo_root, "fc-launch")?;
    let tpm = run_mn(repo_root, "tpm-live-check")?;
    let hw = run_mn(repo_root, "hw-probe")?;

    require_token(&vacuum, "\"all_passed\":true", "vacuum-check")?;
    require_token(&fc, "\"all_passed\":true", "fc-launch")?;
    require_token(&tpm, "\"all_passed\":true", "tpm-live-check")?;
    require_token(&tpm, "\"host_tpm_untouched\":true", "tpm-live-check")?;

    let vacuum_live = vacuum.contains("\"live_vacuum_into_ok\":true");
    let kvm_ready = fc.contains("\"mn1_kvm_ready\":true");
    let launched = fc.contains("\"launched\":true");
    let mn1_measured = kvm_ready && launched && vacuum_live;
    let hw_ready = hw.contains("\"mn1_hw_ready\":true");

    if json {
        println!(
            "{{\"vacuum_ok\":true,\"fc_probe_ok\":true,\"tpm_live_ok\":true,\"vacuum_live\":{vacuum_live},\"mn1_hw_ready\":{hw_ready},\"mn1_kvm_ready\":{kvm_ready},\"mn1_measured\":{mn1_measured}}}"
        );
    } else {
        println!(
            "OK: MN-1 live harness | vacuum_live={vacuum_live} | mn1_hw_ready={hw_ready} | mn1_kvm_ready={kvm_ready} | mn1_measured={mn1_measured}"
        );
    }
    Ok(())
}

fn run_mn(repo_root: &Path, subcmd: &str) -> Result<String, String> {
    let output = Command::new("cargo")
        .args(["run", "--quiet", "--bin", "mn", "--", subcmd, "--json"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn {subcmd}: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.status.success() {
        return Err(format!("mn {subcmd} failed: {stdout}"));
    }
    Ok(stdout)
}

fn require_token(stdout: &str, token: &str, subcmd: &str) -> Result<(), String> {
    if stdout.contains(token) {
        Ok(())
    } else {
        Err(format!("mn {subcmd} output missing '{token}': {stdout}"))
    }
}
