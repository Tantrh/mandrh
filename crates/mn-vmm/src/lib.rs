//! MicroVM policy, two-tier `fork_world()`, `AirgapLocal` membrane, and headless Wayland caps.

use mn_abi::{BranchBudget, IntentPatch};

/// Minimum pinned Firecracker version for Tier A `virtio-mmio` defaults (`CVE-2026-5747`).
pub const MIN_FIRECRACKER_VERSION: (u16, u16, u16) = (1, 19, 0);

/// Transport default avoiding legacy `virtio-pci` surface where unverified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioTransport {
    Mmio,
    Pci,
}

/// Platform-honest `fork_world()` execution tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkTier {
    /// Linux KVM + Firecracker quiesced `userfaultfd` + `VMGenID` + guest `PRNG` reseed.
    TierAQuiescedUffd,
    /// macOS, Windows, FreeBSD, or `Tier2OsSandbox`: storage and capability CoW only.
    TierBStorageCow,
}

/// Four-lane effect attenuation state inside a speculative branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembraneMode {
    AirgapLocalSealed,
    WinningCommitReplay,
}

/// Pure-CPU `pixman` two-dimensional headless Wayland bounds (no `llvmpipe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixmanWaylandCaps {
    pub max_width: u16,
    pub max_height: u16,
    pub max_active_fps: u8,
    pub idle_fps: u8,
    pub max_compositor_ram_mib: u16,
    pub isolated_xwayland_per_app: bool,
    pub use_llvmpipe: bool,
}

impl PixmanWaylandCaps {
    /// Returns the normative Mandrh defaults for quarantined legacy GUI guests.
    pub const fn quarantined_default() -> Self {
        Self {
            max_width: 1280,
            max_height: 720,
            max_active_fps: 15,
            idle_fps: 0,
            max_compositor_ram_mib: 256,
            isolated_xwayland_per_app: true,
            use_llvmpipe: false,
        }
    }

    /// Validates hard compositor bounds.
    pub const fn validate(self) -> bool {
        self.max_width <= 1280
            && self.max_height <= 720
            && self.max_active_fps <= 15
            && self.idle_fps == 0
            && self.max_compositor_ram_mib <= 256
            && self.isolated_xwayland_per_app
            && !self.use_llvmpipe
    }
}

/// Tracks active usage against a `BranchBudget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BranchBudgetTracker {
    pub budget: BranchBudget,
    pub active_branches: u8,
    pub depth: u8,
    pub decode_tokens: u64,
    pub usd_micros: u64,
    pub dirty_ram_mib: u32,
    pub dirty_disk_mib: u32,
    pub wall_ms: u64,
}

/// Typed admission errors for `fork_world()` and `IntentPatch` replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmmError {
    BudgetExceeded(&'static str),
    LiveEgressBlocked,
    PreconditionMismatch,
}

impl BranchBudgetTracker {
    /// Creates a new tracker bound to `budget`.
    pub const fn new(budget: BranchBudget) -> Self {
        Self {
            budget,
            active_branches: 0,
            depth: 0,
            decode_tokens: 0,
            usd_micros: 0,
            dirty_ram_mib: 0,
            dirty_disk_mib: 0,
            wall_ms: 0,
        }
    }

    /// Admits one speculative branch if all budget dimensions remain in bounds.
    pub fn admit_branch(
        &mut self,
        dirty_ram_mib: u32,
        dirty_disk_mib: u32,
    ) -> Result<(), VmmError> {
        let next_branches = self.active_branches.saturating_add(1);
        if next_branches > self.budget.max_branches {
            return Err(VmmError::BudgetExceeded("max_branches"));
        }
        let next_ram = self.dirty_ram_mib.saturating_add(dirty_ram_mib);
        if next_ram > self.budget.max_dirty_ram_mib {
            return Err(VmmError::BudgetExceeded("max_dirty_ram_mib"));
        }
        let next_disk = self.dirty_disk_mib.saturating_add(dirty_disk_mib);
        if next_disk > self.budget.max_dirty_disk_mib {
            return Err(VmmError::BudgetExceeded("max_dirty_disk_mib"));
        }
        self.active_branches = next_branches;
        self.dirty_ram_mib = next_ram;
        self.dirty_disk_mib = next_disk;
        Ok(())
    }
}

/// Validates live-egress and precondition guards around an `IntentPatch`.
pub fn validate_intent_commit(
    mode: MembraneMode,
    patch: &IntentPatch,
    current_tree_oid: Option<[u8; 32]>,
    current_etag: Option<[u8; 32]>,
) -> Result<(), VmmError> {
    if !matches!(mode, MembraneMode::WinningCommitReplay) {
        return Err(VmmError::LiveEgressBlocked);
    }
    if let Some(expected) = patch.expected_tree_oid
        && current_tree_oid != Some(expected)
    {
        return Err(VmmError::PreconditionMismatch);
    }
    if let Some(expected) = patch.etag_digest
        && current_etag != Some(expected)
    {
        return Err(VmmError::PreconditionMismatch);
    }
    Ok(())
}

/// Untrusted accessibility node metadata flagging hidden-ARIA prompt injection risks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct A11yNodeFlags {
    pub untrusted_external: bool,
    pub aria_only_hidden: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_pixman_caps_stay_within_hard_limits() {
        let caps = PixmanWaylandCaps::quarantined_default();
        assert!(caps.validate());
        let bad = PixmanWaylandCaps {
            use_llvmpipe: true,
            ..caps
        };
        assert!(!bad.validate());
    }

    #[test]
    fn laptop_budget_caps_active_branches_at_one() {
        let mut tracker = BranchBudgetTracker::new(BranchBudget::laptop_16gib_default());
        assert_eq!(tracker.admit_branch(1_024, 512), Ok(()));
        assert_eq!(
            tracker.admit_branch(1_024, 512),
            Err(VmmError::BudgetExceeded("max_branches"))
        );
    }

    #[test]
    fn unmerged_branch_blocks_commit_and_detects_oid_drift() {
        let patch = IntentPatch {
            branch_id: [1u8; 16],
            action_kind: 0x0027,
            expected_tree_oid: Some([2u8; 32]),
            etag_digest: None,
            payload_cas: [3u8; 32],
            trace_ctx: [4u8; 24],
        };
        assert_eq!(
            validate_intent_commit(
                MembraneMode::AirgapLocalSealed,
                &patch,
                Some([2u8; 32]),
                None
            ),
            Err(VmmError::LiveEgressBlocked)
        );
        assert_eq!(
            validate_intent_commit(
                MembraneMode::WinningCommitReplay,
                &patch,
                Some([9u8; 32]),
                None
            ),
            Err(VmmError::PreconditionMismatch)
        );
        assert_eq!(
            validate_intent_commit(
                MembraneMode::WinningCommitReplay,
                &patch,
                Some([2u8; 32]),
                None
            ),
            Ok(())
        );
    }
}
