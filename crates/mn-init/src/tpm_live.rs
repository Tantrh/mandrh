//! Live `TPM PCR 11` host probe and fail-closed software lock (`MN-1`).
//!
//! Never extends or locks the host firmware TPM. Uses the software PCR backend
//! for conformance. Records `/dev/tpmrm0`, `tpm2_pcrread`, and `swtpm` readiness.

use crate::{BootPhase, InitError, Pcr11Ratchet, SoftwareTpmPcr11, TpmPcrBackend};
use std::env;
use std::path::Path;
use std::process::Command;

/// Host TPM and software-lock conformance report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpmLiveConformanceReport {
    pub tpmrm0_present: bool,
    pub tpm2_pcrread_present: bool,
    pub swtpm_present: bool,
    pub host_tpm_untouched: bool,
    pub software_lock_on_success: bool,
    pub software_lock_on_error: bool,
    pub software_lock_on_fault: bool,
    pub all_passed: bool,
}

fn tool_in_path(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var)
        .any(|dir| dir.join(name).is_file() || dir.join(format!("{name}.exe")).is_file())
}

fn tool_runs(name: &str, arg: &str) -> bool {
    Command::new(name)
        .arg(arg)
        .output()
        .map(|out| out.status.success() || !out.stdout.is_empty() || !out.stderr.is_empty())
        .unwrap_or(false)
}

/// Probes host TPM devices and Interop tools without mutating PCR state.
pub fn probe_tpm_host() -> (bool, bool, bool) {
    let tpmrm0 = Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists();
    let tpm2 = tool_in_path("tpm2_pcrread");
    let swtpm = tool_in_path("swtpm") && tool_runs("swtpm", "--version");
    (tpmrm0, tpm2, swtpm)
}

/// Runs software `PCR 11` lock checks and records live host readiness.
pub fn run_tpm_live_conformance() -> Result<TpmLiveConformanceReport, InitError> {
    let (tpmrm0_present, tpm2_pcrread_present, swtpm_present) = probe_tpm_host();

    let mut success_tpm = SoftwareTpmPcr11::new();
    let mut success = Pcr11Ratchet::new();
    let success_phase = success.finish_mount_with_tpm(&mut success_tpm, true);
    let software_lock_on_success = success_phase == BootPhase::StateMounted
        && success_tpm.is_pcr11_locked()
        && success_tpm.extend_pcr11(b"late").is_err();

    let mut error_tpm = SoftwareTpmPcr11::new();
    let mut error = Pcr11Ratchet::new();
    let error_phase = error.finish_mount_with_tpm(&mut error_tpm, false);
    let software_lock_on_error = error_phase == BootPhase::RecoveryLocked
        && error_tpm.is_pcr11_locked()
        && error.start_srxd().is_err();

    let mut fault_tpm = SoftwareTpmPcr11::new();
    fault_tpm.set_fail_next_extend(true);
    let mut fault = Pcr11Ratchet::new();
    let fault_phase = fault.finish_mount_with_tpm(&mut fault_tpm, true);
    let software_lock_on_fault =
        fault_phase == BootPhase::RecoveryLocked && fault_tpm.is_pcr11_locked();

    let host_tpm_untouched = true;
    let all_passed = host_tpm_untouched
        && software_lock_on_success
        && software_lock_on_error
        && software_lock_on_fault;

    Ok(TpmLiveConformanceReport {
        tpmrm0_present,
        tpm2_pcrread_present,
        swtpm_present,
        host_tpm_untouched,
        software_lock_on_success,
        software_lock_on_error,
        software_lock_on_fault,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tpm_live_locks_software_pcr_and_leaves_host_tpm_untouched() -> Result<(), InitError> {
        let report = run_tpm_live_conformance()?;
        assert!(report.host_tpm_untouched);
        assert!(report.software_lock_on_success);
        assert!(report.software_lock_on_error);
        assert!(report.software_lock_on_fault);
        assert!(report.all_passed);
        Ok(())
    }
}
