//! Pure-Rust Linux `cgroup v2` microVM resource-controller manifest generator and fail-closed
//! verifier derived from `BranchBudget` (`MN-0.2` / `MN-1.1`).

use mn_abi::BranchBudget;

/// Default CFS CPU scheduling period (`100 ms`).
pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;

/// Hard upper bound on PIDs permitted inside a single compartment cgroup.
pub const MAX_COMPARTMENT_PIDS: u32 = 128;

/// Default PID cap assigned to each compartment cgroup.
pub const DEFAULT_COMPARTMENT_PIDS: u32 = 64;

/// Maximum allowed length for a compartment identifier (prevents cgroupfs abuse).
pub const MAX_COMPARTMENT_ID_LEN: usize = 48;

/// Bytes in one mebibyte (`1 MiB`).
pub const MIB_BYTES: u64 = 1024 * 1024;

/// Typed errors returned by `cgroup v2` derivation and control-file verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupError {
    InvalidCompartmentId,
    InvalidBudget,
    InvalidVcpuOrMemory,
    UnboundedLimitForbidden,
    SwapForbidden,
    MemoryHighExceedsMax,
    InvalidPidsLimit,
    InvalidCpuMax,
    MissingRequiredControl(&'static str),
}

/// Hardened Linux `cgroup v2` resource limits for one microVM compartment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupV2Spec {
    pub compartment_id: String,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub memory_max_bytes: u64,
    pub memory_high_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub pids_max: u32,
}

fn validate_compartment_id(id: &str) -> Result<(), CgroupError> {
    if id.is_empty() || id.len() > MAX_COMPARTMENT_ID_LEN {
        return Err(CgroupError::InvalidCompartmentId);
    }
    let Some(first) = id.bytes().next() else {
        return Err(CgroupError::InvalidCompartmentId);
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(CgroupError::InvalidCompartmentId);
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(CgroupError::InvalidCompartmentId);
    }
    Ok(())
}

fn parse_bounded_u64(val: &str) -> Result<u64, CgroupError> {
    let trimmed = val.trim();
    if trimmed == "max" {
        return Err(CgroupError::UnboundedLimitForbidden);
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| CgroupError::InvalidVcpuOrMemory)
}

impl CgroupV2Spec {
    /// Derives bounded, zero-swap `cgroup v2` limits from a validated `BranchBudget`.
    pub fn derive_from_branch_budget(
        compartment_id: &str,
        budget: &BranchBudget,
        vcpu_count: u8,
        base_mem_mib: u32,
    ) -> Result<Self, CgroupError> {
        validate_compartment_id(compartment_id)?;
        if !budget.validate() {
            return Err(CgroupError::InvalidBudget);
        }
        if !(1..=16).contains(&vcpu_count)
            || !(64..=budget.max_dirty_ram_mib).contains(&base_mem_mib)
        {
            return Err(CgroupError::InvalidVcpuOrMemory);
        }
        let cpu_period_us = DEFAULT_CPU_PERIOD_US;
        let cpu_quota_us = u64::from(vcpu_count)
            .checked_mul(cpu_period_us)
            .ok_or(CgroupError::InvalidCpuMax)?;
        let memory_max_bytes = u64::from(base_mem_mib)
            .checked_mul(MIB_BYTES)
            .ok_or(CgroupError::InvalidVcpuOrMemory)?;
        let memory_high_bytes = (memory_max_bytes / 10) * 9;
        Ok(Self {
            compartment_id: compartment_id.to_owned(),
            cpu_quota_us,
            cpu_period_us,
            memory_max_bytes,
            memory_high_bytes,
            memory_swap_max_bytes: 0,
            pids_max: DEFAULT_COMPARTMENT_PIDS,
        })
    }

    /// Renders canonical Linux `cgroup v2` control file names and values.
    pub fn render_control_files(&self) -> Vec<(&'static str, String)> {
        vec![
            (
                "cpu.max",
                format!("{} {}", self.cpu_quota_us, self.cpu_period_us),
            ),
            ("memory.max", self.memory_max_bytes.to_string()),
            ("memory.high", self.memory_high_bytes.to_string()),
            ("memory.swap.max", self.memory_swap_max_bytes.to_string()),
            ("pids.max", self.pids_max.to_string()),
        ]
    }

    /// Verifies raw `cgroup v2` control entries fail closed against unbounded limits, swap, and bad IDs.
    pub fn verify_control_files(
        compartment_id: &str,
        entries: &[(&str, &str)],
    ) -> Result<Self, CgroupError> {
        validate_compartment_id(compartment_id)?;
        let find = |key: &'static str| -> Result<&str, CgroupError> {
            entries
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.trim())
                .ok_or(CgroupError::MissingRequiredControl(key))
        };

        let cpu_raw = find("cpu.max")?;
        let mut cpu_parts = cpu_raw.split_whitespace();
        let quota_str = cpu_parts.next().ok_or(CgroupError::InvalidCpuMax)?;
        let period_str = cpu_parts.next().ok_or(CgroupError::InvalidCpuMax)?;
        if cpu_parts.next().is_some() {
            return Err(CgroupError::InvalidCpuMax);
        }
        let cpu_quota_us = parse_bounded_u64(quota_str)?;
        let cpu_period_us = parse_bounded_u64(period_str)?;
        if cpu_quota_us == 0 || cpu_period_us == 0 {
            return Err(CgroupError::InvalidCpuMax);
        }

        let memory_max_bytes = parse_bounded_u64(find("memory.max")?)?;
        let memory_high_bytes = parse_bounded_u64(find("memory.high")?)?;
        let memory_swap_max_bytes = parse_bounded_u64(find("memory.swap.max")?)?;
        if memory_max_bytes == 0 {
            return Err(CgroupError::InvalidVcpuOrMemory);
        }
        if memory_swap_max_bytes != 0 {
            return Err(CgroupError::SwapForbidden);
        }
        if memory_high_bytes > memory_max_bytes {
            return Err(CgroupError::MemoryHighExceedsMax);
        }

        let pids_u64 = parse_bounded_u64(find("pids.max")?)?;
        let pids_max = u32::try_from(pids_u64).map_err(|_| CgroupError::InvalidPidsLimit)?;
        if !(1..=MAX_COMPARTMENT_PIDS).contains(&pids_max) {
            return Err(CgroupError::InvalidPidsLimit);
        }

        Ok(Self {
            compartment_id: compartment_id.to_owned(),
            cpu_quota_us,
            cpu_period_us,
            memory_max_bytes,
            memory_high_bytes,
            memory_swap_max_bytes,
            pids_max,
        })
    }
}

/// Deterministic conformance report for Linux `cgroup v2` compartment limits (`MN-0.2` / `MN-1.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupConformanceReport {
    pub budget_derivation_and_round_trip_ok: bool,
    pub swap_and_unbounded_max_rejected: bool,
    pub traversal_compartment_id_rejected: bool,
    pub memory_high_and_pids_bounds_enforced: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `cgroup v2` derivation and fail-closed verification conformance suite.
pub fn run_cgroup_conformance() -> Result<CgroupConformanceReport, CgroupError> {
    let budget = BranchBudget::laptop_16gib_default();
    let spec = CgroupV2Spec::derive_from_branch_budget("branch-01", &budget, 2, 512)?;
    let rendered = spec.render_control_files();
    let refs: Vec<(&str, &str)> = rendered.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let parsed = CgroupV2Spec::verify_control_files("branch-01", &refs)?;
    let budget_derivation_and_round_trip_ok = parsed == spec && parsed.memory_swap_max_bytes == 0;

    let swap_err = CgroupV2Spec::verify_control_files(
        "branch-01",
        &[
            ("cpu.max", "200000 100000"),
            ("memory.max", "536870912"),
            ("memory.high", "483183820"),
            ("memory.swap.max", "1"),
            ("pids.max", "64"),
        ],
    );
    let max_err = CgroupV2Spec::verify_control_files(
        "branch-01",
        &[
            ("cpu.max", "max 100000"),
            ("memory.max", "536870912"),
            ("memory.high", "483183820"),
            ("memory.swap.max", "0"),
            ("pids.max", "64"),
        ],
    );
    let swap_and_unbounded_max_rejected = swap_err == Err(CgroupError::SwapForbidden)
        && max_err == Err(CgroupError::UnboundedLimitForbidden);

    let traversal_compartment_id_rejected =
        CgroupV2Spec::derive_from_branch_budget("../escape", &budget, 2, 512)
            == Err(CgroupError::InvalidCompartmentId)
            && CgroupV2Spec::derive_from_branch_budget("a/b", &budget, 2, 512)
                == Err(CgroupError::InvalidCompartmentId);

    let high_err = CgroupV2Spec::verify_control_files(
        "branch-01",
        &[
            ("cpu.max", "200000 100000"),
            ("memory.max", "536870912"),
            ("memory.high", "536870913"),
            ("memory.swap.max", "0"),
            ("pids.max", "64"),
        ],
    );
    let pids_err = CgroupV2Spec::verify_control_files(
        "branch-01",
        &[
            ("cpu.max", "200000 100000"),
            ("memory.max", "536870912"),
            ("memory.high", "483183820"),
            ("memory.swap.max", "0"),
            ("pids.max", "129"),
        ],
    );
    let memory_high_and_pids_bounds_enforced = high_err == Err(CgroupError::MemoryHighExceedsMax)
        && pids_err == Err(CgroupError::InvalidPidsLimit);

    let all_passed = budget_derivation_and_round_trip_ok
        && swap_and_unbounded_max_rejected
        && traversal_compartment_id_rejected
        && memory_high_and_pids_bounds_enforced;

    Ok(CgroupConformanceReport {
        budget_derivation_and_round_trip_ok,
        swap_and_unbounded_max_rejected,
        traversal_compartment_id_rejected,
        memory_high_and_pids_bounds_enforced,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_budget_vcpu_memory_and_missing_control() {
        let mut bad = BranchBudget::laptop_16gib_default();
        bad.max_dirty_ram_mib = 0;
        assert_eq!(
            CgroupV2Spec::derive_from_branch_budget("b1", &bad, 1, 128),
            Err(CgroupError::InvalidBudget)
        );
        let ok = BranchBudget::laptop_16gib_default();
        assert_eq!(
            CgroupV2Spec::derive_from_branch_budget("b1", &ok, 0, 128),
            Err(CgroupError::InvalidVcpuOrMemory)
        );
        assert_eq!(
            CgroupV2Spec::derive_from_branch_budget("b1", &ok, 2, ok.max_dirty_ram_mib + 1),
            Err(CgroupError::InvalidVcpuOrMemory)
        );
        assert_eq!(
            CgroupV2Spec::verify_control_files("b1", &[("cpu.max", "100000 100000")]),
            Err(CgroupError::MissingRequiredControl("memory.max"))
        );
    }

    #[test]
    fn cgroup_conformance_passes() -> Result<(), CgroupError> {
        let report = run_cgroup_conformance()?;
        assert!(report.all_passed);
        assert!(report.budget_derivation_and_round_trip_ok);
        assert!(report.swap_and_unbounded_max_rejected);
        assert!(report.traversal_compartment_id_rejected);
        assert!(report.memory_high_and_pids_bounds_enforced);
        Ok(())
    }
}
