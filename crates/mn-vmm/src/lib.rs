//! MicroVM policy, two-tier `fork_world()`, `AirgapLocal` membrane, and headless Wayland caps.

pub mod cgroup_limits;
pub mod cloud_hypervisor;
pub mod fc_launch;
pub mod firecracker;
pub mod gui_vfio;
pub mod membrane;
pub mod net_tap;
pub mod prng_reseed;
pub mod proxy_airlock;
pub mod scene;
pub mod seccomp;
pub mod snapshot;
pub mod tiles;
pub mod uffd_pager;
pub mod viewport_vsock;
pub mod virtio_balloon;
pub mod virtio_blk;
pub mod virtio_console;
pub mod virtio_fs;
pub mod virtio_ring;
pub mod virtio_rng;
pub mod vsock;
pub mod watchdog;

use membrane::{FourLaneMembrane, MembraneError};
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
    /// Maximum framebuffer width in pixels.
    pub const MAX_WIDTH: u16 = 1280;
    /// Maximum framebuffer height in pixels.
    pub const MAX_HEIGHT: u16 = 720;
    /// Maximum active frame rate in frames per second.
    pub const MAX_ACTIVE_FPS: u8 = 15;
    /// Required idle frame rate in frames per second.
    pub const IDLE_FPS: u8 = 0;
    /// Hard upper ceiling for pure-CPU `pixman` compositor RAM in MiB.
    pub const MAX_COMPOSITOR_RAM_MIB: u16 = 256;

    /// Returns the normative Mandrh defaults for quarantined legacy GUI guests.
    pub const fn quarantined_default() -> Self {
        Self {
            max_width: Self::MAX_WIDTH,
            max_height: Self::MAX_HEIGHT,
            max_active_fps: Self::MAX_ACTIVE_FPS,
            idle_fps: Self::IDLE_FPS,
            max_compositor_ram_mib: Self::MAX_COMPOSITOR_RAM_MIB,
            isolated_xwayland_per_app: true,
            use_llvmpipe: false,
        }
    }

    /// Validates hard compositor bounds.
    pub const fn validate(self) -> bool {
        self.max_width <= Self::MAX_WIDTH
            && self.max_height <= Self::MAX_HEIGHT
            && self.max_active_fps <= Self::MAX_ACTIVE_FPS
            && self.idle_fps == Self::IDLE_FPS
            && self.max_compositor_ram_mib <= Self::MAX_COMPOSITOR_RAM_MIB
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

/// Typed errors emitted by `fork_world()`, launch policy, and `IntentPatch` replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmmError {
    BudgetExceeded(&'static str),
    LiveEgressBlocked,
    DuplicateIntentReplay,
    PreconditionMismatch,
    FirecrackerTooOld,
    InvalidVersionString,
    UnverifiedVirtioPci,
    TierARequiresKvmUffdVmGenId,
    InvalidVcpuOrRam,
    InvalidGuestCid,
    InvalidPath,
    VmGenIdNotAdvanced,
    PrngReseedRequired,
    InvalidWatchdogTimeout,
    DuplicateBranchId,
    ForkNetworkForbidden,
}

/// Parses a `major.minor.patch` version string (stripping any `-prerelease` suffix).
pub fn parse_semver_triple(raw: &str) -> Result<(u16, u16, u16), VmmError> {
    let core = raw.trim().split('-').next().unwrap_or("");
    let mut parts = core.split('.');
    let Some(maj) = parts.next().and_then(|s| s.parse::<u16>().ok()) else {
        return Err(VmmError::InvalidVersionString);
    };
    let Some(min) = parts.next().and_then(|s| s.parse::<u16>().ok()) else {
        return Err(VmmError::InvalidVersionString);
    };
    let Some(pat) = parts.next().and_then(|s| s.parse::<u16>().ok()) else {
        return Err(VmmError::InvalidVersionString);
    };
    if parts.next().is_some() {
        return Err(VmmError::InvalidVersionString);
    }
    Ok((maj, min, pat))
}

/// Launch configuration validated before spawning a Mandrh microVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicroVmLaunchSpec {
    pub firecracker_version: (u16, u16, u16),
    pub transport: VirtioTransport,
    pub allow_audited_pci: bool,
    pub has_kvm: bool,
    pub uffd_enabled: bool,
    pub vmgenid_enabled: bool,
    pub vcpu_count: u8,
    pub mem_mib: u32,
    pub wayland_caps: PixmanWaylandCaps,
}

/// Validates Firecracker version floor, `virtio-mmio` default, and Tier A/B honesty.
pub fn validate_firecracker_launch(spec: &MicroVmLaunchSpec) -> Result<ForkTier, VmmError> {
    if spec.firecracker_version < MIN_FIRECRACKER_VERSION {
        return Err(VmmError::FirecrackerTooOld);
    }
    if matches!(spec.transport, VirtioTransport::Pci) && !spec.allow_audited_pci {
        return Err(VmmError::UnverifiedVirtioPci);
    }
    if spec.vcpu_count == 0 || spec.mem_mib < 64 || !spec.wayland_caps.validate() {
        return Err(VmmError::InvalidVcpuOrRam);
    }
    if spec.has_kvm {
        if !spec.uffd_enabled || !spec.vmgenid_enabled {
            return Err(VmmError::TierARequiresKvmUffdVmGenId);
        }
        Ok(ForkTier::TierAQuiescedUffd)
    } else {
        Ok(ForkTier::TierBStorageCow)
    }
}

/// Conformance report covering Firecracker launch floor and `virtio-mmio` defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmmConformanceReport {
    pub firecracker_min_enforced: bool,
    pub virtio_mmio_enforced: bool,
    pub tier_a_reseed_enforced: bool,
    pub tier_b_honest_fallback: bool,
    pub pixman_and_budget_ok: bool,
    pub all_passed: bool,
}

/// Runs deterministic microVM launch-policy conformance checks.
pub fn run_vmm_launch_conformance() -> VmmConformanceReport {
    let base = MicroVmLaunchSpec {
        firecracker_version: MIN_FIRECRACKER_VERSION,
        transport: VirtioTransport::Mmio,
        allow_audited_pci: false,
        has_kvm: true,
        uffd_enabled: true,
        vmgenid_enabled: true,
        vcpu_count: 2,
        mem_mib: 512,
        wayland_caps: PixmanWaylandCaps::quarantined_default(),
    };
    let firecracker_min_enforced = validate_firecracker_launch(&MicroVmLaunchSpec {
        firecracker_version: (1, 18, 9),
        ..base
    }) == Err(VmmError::FirecrackerTooOld)
        && validate_firecracker_launch(&base) == Ok(ForkTier::TierAQuiescedUffd);
    let virtio_mmio_enforced = validate_firecracker_launch(&MicroVmLaunchSpec {
        transport: VirtioTransport::Pci,
        ..base
    }) == Err(VmmError::UnverifiedVirtioPci)
        && validate_firecracker_launch(&MicroVmLaunchSpec {
            transport: VirtioTransport::Pci,
            allow_audited_pci: true,
            ..base
        }) == Ok(ForkTier::TierAQuiescedUffd);
    let tier_a_reseed_enforced = validate_firecracker_launch(&MicroVmLaunchSpec {
        uffd_enabled: false,
        ..base
    }) == Err(VmmError::TierARequiresKvmUffdVmGenId)
        && validate_firecracker_launch(&MicroVmLaunchSpec {
            vmgenid_enabled: false,
            ..base
        }) == Err(VmmError::TierARequiresKvmUffdVmGenId);
    let tier_b_honest_fallback = validate_firecracker_launch(&MicroVmLaunchSpec {
        has_kvm: false,
        uffd_enabled: false,
        vmgenid_enabled: false,
        ..base
    }) == Ok(ForkTier::TierBStorageCow);
    let pixman_and_budget_ok = PixmanWaylandCaps::quarantined_default().validate()
        && BranchBudget::laptop_16gib_default().validate();
    let all_passed = firecracker_min_enforced
        && virtio_mmio_enforced
        && tier_a_reseed_enforced
        && tier_b_honest_fallback
        && pixman_and_budget_ok;
    VmmConformanceReport {
        firecracker_min_enforced,
        virtio_mmio_enforced,
        tier_a_reseed_enforced,
        tier_b_honest_fallback,
        pixman_and_budget_ok,
        all_passed,
    }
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

    /// Enforces maximum fork tree depth.
    pub fn record_depth(&mut self, depth: u8) -> Result<(), VmmError> {
        if depth > self.budget.max_depth {
            return Err(VmmError::BudgetExceeded("max_depth"));
        }
        self.depth = depth;
        Ok(())
    }

    /// Accumulates decoded tokens and fails closed on budget overflow.
    pub fn record_tokens(&mut self, tokens: u64) -> Result<(), VmmError> {
        let next = self.decode_tokens.saturating_add(tokens);
        if next > self.budget.max_decode_tokens {
            return Err(VmmError::BudgetExceeded("max_decode_tokens"));
        }
        self.decode_tokens = next;
        Ok(())
    }

    /// Accumulates inference cost in micro-USD and fails closed on budget overflow.
    pub fn record_usd_micros(&mut self, micros: u64) -> Result<(), VmmError> {
        let next = self.usd_micros.saturating_add(micros);
        if next > self.budget.max_usd_micros {
            return Err(VmmError::BudgetExceeded("max_usd_micros"));
        }
        self.usd_micros = next;
        Ok(())
    }

    /// Accumulates wall-clock runtime and fails closed on budget overflow.
    pub fn record_wall_ms(&mut self, elapsed_ms: u64) -> Result<(), VmmError> {
        let next = self.wall_ms.saturating_add(elapsed_ms);
        if next > self.budget.max_wall_ms {
            return Err(VmmError::BudgetExceeded("max_wall_ms"));
        }
        self.wall_ms = next;
        Ok(())
    }

    /// Releases a branch and reclaims its dirty RAM/disk accounting.
    pub fn release_branch(&mut self, dirty_ram_mib: u32, dirty_disk_mib: u32) {
        self.active_branches = self.active_branches.saturating_sub(1);
        self.dirty_ram_mib = self.dirty_ram_mib.saturating_sub(dirty_ram_mib);
        self.dirty_disk_mib = self.dirty_disk_mib.saturating_sub(dirty_disk_mib);
    }
}

/// Fork RPCs reserve a proposal before the commit frame supplies its identity.
#[derive(Debug, PartialEq, Eq)]
enum PendingProposal {
    Empty,
    Reserved,
    Bound(IntentPatch),
}

/// Stateful `fork_world()` membrane controller verifying budget and replay invariants.
#[derive(Debug, PartialEq, Eq)]
pub struct ForkWorldSession {
    pub tier: ForkTier,
    pub tracker: BranchBudgetTracker,
    membrane: FourLaneMembrane,
    pending: PendingProposal,
}

impl ForkWorldSession {
    /// Creates a new sealed `AirgapLocal` session for `tier` and `budget`.
    pub const fn new(tier: ForkTier, budget: BranchBudget) -> Self {
        Self {
            tier,
            tracker: BranchBudgetTracker::new(budget),
            membrane: FourLaneMembrane::new(),
            pending: PendingProposal::Empty,
        }
    }

    /// Admits one speculative branch under the active `BranchBudget`.
    pub fn fork_branch(
        &mut self,
        depth: u8,
        dirty_ram_mib: u32,
        dirty_disk_mib: u32,
    ) -> Result<(), VmmError> {
        self.tracker.record_depth(depth)?;
        self.tracker.admit_branch(dirty_ram_mib, dirty_disk_mib)?;
        self.membrane.reseal();
        Ok(())
    }

    /// Reserves the sole active fork's proposal without replacing a pending patch.
    pub fn emit_sealed_intent(&mut self) {
        self.membrane.reseal();
        if self.tracker.active_branches == 1 && self.pending == PendingProposal::Empty {
            self.pending = PendingProposal::Reserved;
        }
    }

    /// Returns the current membrane state.
    pub const fn mode(&self) -> MembraneMode {
        self.membrane.mode
    }

    /// Authorizes one replay attempt. Fork frames lack IDs, so ambiguous forks stay sealed.
    pub fn promote_winner(&mut self) {
        if self.tracker.active_branches == 1 && self.pending != PendingProposal::Empty {
            self.membrane.promote_winner();
        }
    }

    /// Validates and commits one `IntentPatch` against current OID and ETag preconditions.
    pub fn commit_intent(
        &mut self,
        patch: &IntentPatch,
        current_tree_oid: Option<[u8; 32]>,
        current_etag: Option<[u8; 32]>,
    ) -> Result<(), VmmError> {
        let result = match &self.pending {
            PendingProposal::Empty => Err(VmmError::LiveEgressBlocked),
            PendingProposal::Bound(expected) if expected != patch => {
                Err(VmmError::LiveEgressBlocked)
            }
            _ => self
                .membrane
                .replay_patch_once(patch, current_tree_oid, current_etag)
                .map_err(|err| match err {
                    MembraneError::DuplicateIntentReplay => VmmError::DuplicateIntentReplay,
                    MembraneError::PreconditionMismatch => VmmError::PreconditionMismatch,
                    _ => VmmError::LiveEgressBlocked,
                }),
        };
        self.membrane.reseal();
        match result {
            Ok(()) => self.pending = PendingProposal::Empty,
            // Only the observed tree and ETag may change on a retry.
            Err(VmmError::PreconditionMismatch) => self.pending = PendingProposal::Bound(*patch),
            _ => {}
        }
        result
    }

    /// Aborts a branch, clears pending intents, re-seals the membrane, and reclaims usage.
    pub fn abort_branch(&mut self, dirty_ram_mib: u32, dirty_disk_mib: u32) {
        self.tracker.release_branch(dirty_ram_mib, dirty_disk_mib);
        self.pending = PendingProposal::Empty;
        self.membrane.reseal();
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

impl A11yNodeFlags {
    /// Returns `true` when an external node carries hidden ARIA-only prompt-injection content.
    pub const fn is_prompt_injection_risk(self) -> bool {
        self.untrusted_external && self.aria_only_hidden
    }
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

    #[test]
    fn pixman_caps_reject_every_out_of_bounds_field() {
        let ok = PixmanWaylandCaps::quarantined_default();
        assert!(
            !(PixmanWaylandCaps {
                max_width: 1281,
                ..ok
            })
            .validate()
        );
        assert!(
            !(PixmanWaylandCaps {
                max_height: 721,
                ..ok
            })
            .validate()
        );
        assert!(
            !(PixmanWaylandCaps {
                max_active_fps: 16,
                ..ok
            })
            .validate()
        );
        assert!(!(PixmanWaylandCaps { idle_fps: 1, ..ok }).validate());
        assert!(
            !(PixmanWaylandCaps {
                max_compositor_ram_mib: 257,
                ..ok
            })
            .validate()
        );
        assert!(
            !(PixmanWaylandCaps {
                isolated_xwayland_per_app: false,
                ..ok
            })
            .validate()
        );
        assert!(
            !(PixmanWaylandCaps {
                use_llvmpipe: true,
                ..ok
            })
            .validate()
        );
    }

    #[test]
    fn budget_tracker_enforces_all_dimensions_and_reclaims() {
        let b = BranchBudget::laptop_16gib_default();
        let mut t = BranchBudgetTracker::new(b);
        assert_eq!(
            t.record_depth(2),
            Err(VmmError::BudgetExceeded("max_depth"))
        );
        assert_eq!(t.record_depth(1), Ok(()));
        assert_eq!(
            t.record_tokens(b.max_decode_tokens + 1),
            Err(VmmError::BudgetExceeded("max_decode_tokens"))
        );
        assert_eq!(
            t.record_usd_micros(b.max_usd_micros + 1),
            Err(VmmError::BudgetExceeded("max_usd_micros"))
        );
        assert_eq!(
            t.record_wall_ms(b.max_wall_ms + 1),
            Err(VmmError::BudgetExceeded("max_wall_ms"))
        );
        assert_eq!(t.admit_branch(1_024, 512), Ok(()));
        t.release_branch(1_024, 512);
        assert_eq!(t.active_branches, 0);
        assert_eq!(t.dirty_ram_mib, 0);
        assert_eq!(t.dirty_disk_mib, 0);
    }

    #[test]
    fn fork_world_session_seals_until_promoted_and_aborts_cleanly() {
        let patch = IntentPatch {
            branch_id: [1u8; 16],
            action_kind: 0x0027,
            expected_tree_oid: Some([7u8; 32]),
            etag_digest: Some([8u8; 32]),
            payload_cas: [9u8; 32],
            trace_ctx: [0u8; 24],
        };
        let mut s = ForkWorldSession::new(
            ForkTier::TierAQuiescedUffd,
            BranchBudget::laptop_16gib_default(),
        );
        assert_eq!(s.fork_branch(1, 512, 256), Ok(()));
        s.emit_sealed_intent();
        assert_eq!(s.pending, PendingProposal::Reserved);
        assert_eq!(
            s.commit_intent(&patch, Some([7u8; 32]), Some([8u8; 32])),
            Err(VmmError::LiveEgressBlocked)
        );
        s.promote_winner();
        assert_eq!(
            s.commit_intent(&patch, Some([7u8; 32]), Some([0u8; 32])),
            Err(VmmError::PreconditionMismatch)
        );
        assert_eq!(s.mode(), MembraneMode::AirgapLocalSealed);
        assert_eq!(s.pending, PendingProposal::Bound(patch));
        s.promote_winner();
        assert_eq!(
            s.commit_intent(&patch, Some([7u8; 32]), Some([8u8; 32])),
            Ok(())
        );
        assert_eq!(s.pending, PendingProposal::Empty);
        s.emit_sealed_intent();
        s.promote_winner();
        assert_eq!(
            s.commit_intent(&patch, Some([7u8; 32]), Some([8u8; 32])),
            Err(VmmError::DuplicateIntentReplay)
        );
        s.abort_branch(512, 256);
        assert_eq!(s.mode(), MembraneMode::AirgapLocalSealed);
        assert_eq!(s.pending, PendingProposal::Empty);
        assert_eq!(s.tracker.active_branches, 0);
    }

    #[test]
    fn a11y_flags_detect_untrusted_aria_only_hidden_nodes() {
        assert!(
            (A11yNodeFlags {
                untrusted_external: true,
                aria_only_hidden: true,
            })
            .is_prompt_injection_risk()
        );
        assert!(
            !(A11yNodeFlags {
                untrusted_external: false,
                aria_only_hidden: true,
            })
            .is_prompt_injection_risk()
        );
    }

    #[test]
    fn parse_semver_triple_handles_valid_and_invalid_inputs() {
        assert_eq!(parse_semver_triple("1.19.0"), Ok((1, 19, 0)));
        assert_eq!(parse_semver_triple("1.20.3-rc.1"), Ok((1, 20, 3)));
        assert_eq!(
            parse_semver_triple("1.19"),
            Err(VmmError::InvalidVersionString)
        );
        assert_eq!(
            parse_semver_triple("1.19.0.1"),
            Err(VmmError::InvalidVersionString)
        );
        assert_eq!(
            parse_semver_triple("bad"),
            Err(VmmError::InvalidVersionString)
        );
    }

    #[test]
    fn firecracker_launch_policy_enforces_floor_mmio_and_tiers() {
        let base = MicroVmLaunchSpec {
            firecracker_version: (1, 19, 0),
            transport: VirtioTransport::Mmio,
            allow_audited_pci: false,
            has_kvm: true,
            uffd_enabled: true,
            vmgenid_enabled: true,
            vcpu_count: 1,
            mem_mib: 128,
            wayland_caps: PixmanWaylandCaps::quarantined_default(),
        };
        assert_eq!(
            validate_firecracker_launch(&base),
            Ok(ForkTier::TierAQuiescedUffd)
        );
        assert_eq!(
            validate_firecracker_launch(&MicroVmLaunchSpec {
                firecracker_version: (1, 18, 9),
                ..base
            }),
            Err(VmmError::FirecrackerTooOld)
        );
        assert_eq!(
            validate_firecracker_launch(&MicroVmLaunchSpec {
                transport: VirtioTransport::Pci,
                ..base
            }),
            Err(VmmError::UnverifiedVirtioPci)
        );
        assert_eq!(
            validate_firecracker_launch(&MicroVmLaunchSpec {
                mem_mib: 32,
                ..base
            }),
            Err(VmmError::InvalidVcpuOrRam)
        );
        assert_eq!(
            validate_firecracker_launch(&MicroVmLaunchSpec {
                has_kvm: false,
                uffd_enabled: false,
                vmgenid_enabled: false,
                ..base
            }),
            Ok(ForkTier::TierBStorageCow)
        );
        let report = run_vmm_launch_conformance();
        assert!(report.all_passed);
    }
}
