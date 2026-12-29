//! MN-1 live host harness: vacuum, Firecracker probe, TPM, swtpm, dm-crypt, dm-integrity, and PRNG reseed.

use std::path::Path;
use std::process::Command;

pub fn run(repo_root: &Path, json: bool) -> Result<(), String> {
    let vacuum = run_mn(repo_root, "vacuum-check")?;
    let fc = run_mn(repo_root, "fc-launch")?;
    let tpm = run_mn(repo_root, "tpm-live-check")?;
    let swtpm = run_mn(repo_root, "swtpm-check")?;
    let dm = run_mn(repo_root, "dm-live-check")?;
    let state_nv = run_mn(repo_root, "state-nv-live-check")?;
    let uki_pe = run_mn(repo_root, "uki-pe-assemble")?;
    let prng = run_mn(repo_root, "prng-reseed-check")?;
    let hw = run_mn(repo_root, "hw-probe")?;

    require_token(&vacuum, "\"all_passed\":true", "vacuum-check")?;
    require_token(&fc, "\"all_passed\":true", "fc-launch")?;
    require_token(&tpm, "\"all_passed\":true", "tpm-live-check")?;
    require_token(&tpm, "\"host_tpm_untouched\":true", "tpm-live-check")?;
    require_token(&swtpm, "\"all_passed\":true", "swtpm-check")?;
    require_token(&swtpm, "\"host_tpm_untouched\":true", "swtpm-check")?;
    require_token(&dm, "\"all_passed\":true", "dm-live-check")?;
    require_token(&state_nv, "\"all_passed\":true", "state-nv-live-check")?;
    require_token(
        &state_nv,
        "\"host_tpm_untouched\":true",
        "state-nv-live-check",
    )?;
    require_token(&uki_pe, "\"all_passed\":true", "uki-pe-assemble")?;
    require_token(&uki_pe, "\"unsigned_uki_ok\":true", "uki-pe-assemble")?;
    require_token(&prng, "\"all_passed\":true", "prng-reseed-check")?;

    let vacuum_live = vacuum.contains("\"live_vacuum_into_ok\":true");
    let swtpm_live = swtpm.contains("\"live_session_ok\":true");
    let swtpm_nv = swtpm.contains("\"live_nv_ok\":true");
    let dm_live = dm.contains("\"live_integrity_ok\":true")
        && dm.contains("\"live_crypt_ok\":true")
        && dm.contains("\"live_stack_ok\":true");
    let state_nv_live = state_nv.contains("\"live_nv_ok\":true")
        && state_nv.contains("\"mount_ok\":true")
        && state_nv.contains("\"rollback_rejected\":true");
    let unsigned_uki = uki_pe.contains("\"unsigned_uki_ok\":true");
    let kvm_ready = fc.contains("\"mn1_kvm_ready\":true");
    let launched = fc.contains("\"launched\":true");
    let mn1_measured = kvm_ready && launched && vacuum_live && dm_live;
    let hw_ready = hw.contains("\"mn1_hw_ready\":true");

    if json {
        println!(
            "{{\"vacuum_ok\":true,\"fc_probe_ok\":true,\"tpm_live_ok\":true,\"swtpm_ok\":true,\"dm_live_ok\":true,\"state_nv_ok\":true,\"uki_pe_ok\":true,\"prng_reseed_ok\":true,\"vacuum_live\":{vacuum_live},\"swtpm_live\":{swtpm_live},\"swtpm_nv\":{swtpm_nv},\"dm_live\":{dm_live},\"state_nv_live\":{state_nv_live},\"unsigned_uki\":{unsigned_uki},\"mn1_hw_ready\":{hw_ready},\"mn1_kvm_ready\":{kvm_ready},\"mn1_measured\":{mn1_measured}}}"
        );
    } else {
        println!(
            "OK: MN-1 live harness | vacuum_live={vacuum_live} | swtpm_live={swtpm_live} | swtpm_nv={swtpm_nv} | dm_live={dm_live} | state_nv_live={state_nv_live} | unsigned_uki={unsigned_uki} | mn1_hw_ready={hw_ready} | mn1_kvm_ready={kvm_ready} | mn1_measured={mn1_measured}"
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
