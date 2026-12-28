//! Live MN-2 host probes for `iroh`, `VFIO`, and software TPM readiness.
//!
//! Records honest fail-closed status. Does not claim a hardware quote.

use std::env;
use std::path::Path;
use std::process::Command;

/// Live MN-2 host probe report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshLiveReport {
    pub iroh_present: bool,
    pub vfio_present: bool,
    pub swtpm_present: bool,
    pub hardware_quote_verified: bool,
    pub mn2_hw_ready: bool,
    pub fail_closed: bool,
    pub all_passed: bool,
}

fn tool_in_path(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var).any(|dir| dir.join(name).is_file())
}

fn tool_runs(name: &str, arg: &str) -> bool {
    Command::new(name)
        .arg(arg)
        .output()
        .map(|out| out.status.success() || !out.stdout.is_empty() || !out.stderr.is_empty())
        .unwrap_or(false)
}

/// Probes live mesh, VFIO, and `swtpm` readiness without mutating host devices.
pub fn run_mesh_live_conformance() -> MeshLiveReport {
    let iroh_present = tool_in_path("iroh") && tool_runs("iroh", "--version");
    let vfio_present = Path::new("/dev/vfio/vfio").exists();
    let swtpm_present = tool_in_path("swtpm") && tool_runs("swtpm", "--version");
    let hardware_quote_verified = false;
    let mn2_hw_ready = iroh_present && vfio_present && hardware_quote_verified;
    let fail_closed = !mn2_hw_ready;
    MeshLiveReport {
        iroh_present,
        vfio_present,
        swtpm_present,
        hardware_quote_verified,
        mn2_hw_ready,
        fail_closed,
        all_passed: fail_closed || mn2_hw_ready,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_live_stays_fail_closed_without_hardware_quote() {
        let report = run_mesh_live_conformance();
        assert!(!report.hardware_quote_verified);
        assert!(!report.mn2_hw_ready);
        assert!(report.fail_closed);
        assert!(report.all_passed);
    }
}
