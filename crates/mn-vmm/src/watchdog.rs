//! Host `userfaultfd` watchdog reaper and `VMGenID` / `PRNG` post-fork reseed guard (`DEF-MN-02`).

use crate::{BranchBudgetTracker, VmmError};
use mn_abi::BranchBudget;

/// Guest `glibc` `getrandom`/`arc4random` reseed acknowledgement bit.
pub const RESEED_GLIBC: u8 = 1 << 0;

/// Guest `musl` `PRNG` reseed acknowledgement bit.
pub const RESEED_MUSL: u8 = 1 << 1;

/// Rust `ThreadRng` reseed acknowledgement bit.
pub const RESEED_THREAD_RNG: u8 = 1 << 2;

/// OpenSSL `DRBG` reseed acknowledgement bit.
pub const RESEED_OPENSSL_DRBG: u8 = 1 << 3;

/// Complete bitmask requiring all four guest `PRNG` families to reseed after fork wake.
pub const RESEED_ALL_REQUIRED: u8 =
    RESEED_GLIBC | RESEED_MUSL | RESEED_THREAD_RNG | RESEED_OPENSSL_DRBG;

/// Default host stall timeout for an unacknowledged `userfaultfd` fault (`5 s`).
pub const DEFAULT_UFFD_STALL_TIMEOUT_MS: u64 = 5_000;

/// Monotonic `VMGenID` and multi-libc guest `PRNG` reseed barrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmGenIdGuard {
    pub generation: u64,
    pub reseed_required: bool,
    pub acked_barriers: u8,
    pub required_barriers: u8,
}

impl VmGenIdGuard {
    /// Creates a guard starting at `initial_gen` with `required_barriers`.
    /// Zero or unknown-only masks normalize to [`RESEED_ALL_REQUIRED`] so callers cannot fail open.
    pub const fn new(initial_gen: u64, required_barriers: u8) -> Self {
        let normalized = required_barriers & RESEED_ALL_REQUIRED;
        let required_barriers = if normalized == 0 {
            RESEED_ALL_REQUIRED
        } else {
            normalized
        };
        Self {
            generation: initial_gen,
            reseed_required: false,
            acked_barriers: 0,
            required_barriers,
        }
    }

    /// Requires a strictly advancing `VMGenID` on snapshot fork wake and arms reseed barriers.
    pub fn on_fork_wake(&mut self, new_generation: u64) -> Result<(), VmmError> {
        if new_generation <= self.generation {
            return Err(VmmError::VmGenIdNotAdvanced);
        }
        self.generation = new_generation;
        self.reseed_required = true;
        self.acked_barriers = 0;
        Ok(())
    }

    /// Records one or more guest `PRNG` reseed barrier acknowledgements.
    pub fn ack_barrier(&mut self, mask: u8) {
        self.acked_barriers |= mask & RESEED_ALL_REQUIRED;
        if self.required_barriers != 0
            && (self.acked_barriers & self.required_barriers) == self.required_barriers
        {
            self.reseed_required = false;
        }
    }

    /// Records guest `PRNG` reseed barrier acknowledgements only for the active generation.
    pub fn ack_barrier_for_generation(
        &mut self,
        generation: u64,
        mask: u8,
    ) -> Result<(), VmmError> {
        if generation != self.generation {
            return Err(VmmError::VmGenIdNotAdvanced);
        }
        self.ack_barrier(mask);
        Ok(())
    }

    /// Fails closed until every required `PRNG` barrier has acknowledged after fork wake.
    pub const fn require_reseeded(&self) -> Result<(), VmmError> {
        if self.reseed_required {
            return Err(VmmError::PrngReseedRequired);
        }
        Ok(())
    }
}

/// Active speculative branch monitored by [`UffdWatchdog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackedBranch {
    pub branch_id: u32,
    pub last_fault_ack_ms: u64,
    pub dirty_ram_mib: u32,
    pub cow_upper_mib: u32,
    pub reaped: bool,
}

/// Summary emitted when [`UffdWatchdog`] reaps a stalled branch and reclaims budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReapedBranch {
    pub branch_id: u32,
    pub stalled_ms: u64,
    pub reclaimed_ram_mib: u32,
    pub reclaimed_cow_mib: u32,
}

/// Host watchdog that reaps stalled `userfaultfd` branches and reclaims CoW/RAM budgets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UffdWatchdog {
    pub stall_timeout_ms: u64,
    branches: Vec<TrackedBranch>,
}

impl UffdWatchdog {
    /// Creates a watchdog enforcing a strictly positive `stall_timeout_ms`.
    pub fn new(stall_timeout_ms: u64) -> Result<Self, VmmError> {
        if stall_timeout_ms == 0 {
            return Err(VmmError::InvalidWatchdogTimeout);
        }
        Ok(Self {
            stall_timeout_ms,
            branches: Vec::new(),
        })
    }

    /// Registers a live branch for stall monitoring; rejects duplicate active IDs.
    pub fn register_branch(
        &mut self,
        branch_id: u32,
        now_ms: u64,
        dirty_ram_mib: u32,
        cow_upper_mib: u32,
    ) -> Result<(), VmmError> {
        if self
            .branches
            .iter()
            .any(|b| !b.reaped && b.branch_id == branch_id)
        {
            return Err(VmmError::DuplicateBranchId);
        }
        self.branches.push(TrackedBranch {
            branch_id,
            last_fault_ack_ms: now_ms,
            dirty_ram_mib,
            cow_upper_mib,
            reaped: false,
        });
        Ok(())
    }

    /// Monotonically advances the last acknowledged fault timestamp for a live branch.
    pub fn record_fault_ack(&mut self, branch_id: u32, now_ms: u64) -> bool {
        let Some(branch) = self
            .branches
            .iter_mut()
            .find(|b| !b.reaped && b.branch_id == branch_id)
        else {
            return false;
        };
        if now_ms > branch.last_fault_ack_ms {
            branch.last_fault_ack_ms = now_ms;
        }
        true
    }

    /// Reaps every stalled live branch and synchronously releases its budget accounting.
    pub fn poll_and_reap(
        &mut self,
        now_ms: u64,
        tracker: &mut BranchBudgetTracker,
    ) -> Vec<ReapedBranch> {
        let mut reaped = Vec::new();
        for branch in &mut self.branches {
            if branch.reaped {
                continue;
            }
            let stalled_ms = now_ms.saturating_sub(branch.last_fault_ack_ms);
            if stalled_ms >= self.stall_timeout_ms {
                branch.reaped = true;
                let released = tracker.release_branch(branch.dirty_ram_mib, branch.cow_upper_mib);
                reaped.push(ReapedBranch {
                    branch_id: branch.branch_id,
                    stalled_ms,
                    reclaimed_ram_mib: if released { branch.dirty_ram_mib } else { 0 },
                    reclaimed_cow_mib: if released { branch.cow_upper_mib } else { 0 },
                });
            }
        }
        reaped
    }
}

/// Network posture permitted for speculative `fork_world()` branches (`MN-ASSURE-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkNetworkPosture {
    AirgapLocal,
    ExternalNetwork,
}

/// Fail-closed guard combining `AirgapLocal` sealing, `VMGenID`, `PRNG` reseeds, and `5 s` watchdog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeculativeForkGuard {
    posture: ForkNetworkPosture,
    guard: VmGenIdGuard,
    watchdog: UffdWatchdog,
}

impl SpeculativeForkGuard {
    /// Creates a speculative fork guard; rejects any non-`AirgapLocal` posture.
    pub fn new(initial_gen: u64, posture: ForkNetworkPosture) -> Result<Self, VmmError> {
        if posture != ForkNetworkPosture::AirgapLocal {
            return Err(VmmError::ForkNetworkForbidden);
        }
        Ok(Self {
            posture,
            guard: VmGenIdGuard::new(initial_gen, RESEED_ALL_REQUIRED),
            watchdog: UffdWatchdog::new(DEFAULT_UFFD_STALL_TIMEOUT_MS)?,
        })
    }

    /// Records a fork wake requiring strictly advancing `VMGenID` and full `PRNG` reseeds.
    pub fn on_fork_wake(&mut self, next_gen: u64) -> Result<(), VmmError> {
        self.guard.on_fork_wake(next_gen)
    }

    /// Acknowledges one or more guest `PRNG` reseed barriers.
    pub fn ack_reseed(&mut self, mask: u8) {
        self.guard.ack_barrier(mask);
    }

    /// Acknowledges guest `PRNG` reseed barriers bound to the active generation.
    pub fn ack_reseed_for_generation(&mut self, generation: u64, mask: u8) -> Result<(), VmmError> {
        self.guard.ack_barrier_for_generation(generation, mask)
    }

    /// Permits `IntentPatch` emission only while `AirgapLocal` and fully reseeded.
    pub const fn can_emit_intent_patch(&self) -> Result<(), VmmError> {
        if !matches!(self.posture, ForkNetworkPosture::AirgapLocal) {
            return Err(VmmError::ForkNetworkForbidden);
        }
        self.guard.require_reseeded()
    }

    /// Borrows the underlying `UffdWatchdog` for branch stall reaping.
    pub fn watchdog_mut(&mut self) -> &mut UffdWatchdog {
        &mut self.watchdog
    }

    /// Borrows the underlying `VmGenIdGuard`.
    pub const fn guard(&self) -> &VmGenIdGuard {
        &self.guard
    }
}

/// Measured conformance report covering `VMGenID`, `PRNG` barriers, and watchdog reaping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchdogConformanceReport {
    pub vmgenid_monotonic_enforced: bool,
    pub prng_barriers_enforced: bool,
    pub stalled_branch_reaped: bool,
    pub active_branch_survived: bool,
    pub budget_reclaimed_ok: bool,
    pub all_passed: bool,
}

/// Executes deterministic `VMGenID` and `userfaultfd` watchdog conformance checks.
pub fn run_watchdog_conformance() -> WatchdogConformanceReport {
    let mut guard = VmGenIdGuard::new(1, RESEED_ALL_REQUIRED);
    let vmgenid_monotonic_enforced =
        guard.on_fork_wake(1) == Err(VmmError::VmGenIdNotAdvanced) && guard.on_fork_wake(2).is_ok();
    guard.ack_barrier(RESEED_GLIBC | RESEED_MUSL | RESEED_THREAD_RNG);
    let blocked_partial = guard.require_reseeded() == Err(VmmError::PrngReseedRequired);
    guard.ack_barrier(RESEED_OPENSSL_DRBG);
    let prng_barriers_enforced = blocked_partial && guard.require_reseeded().is_ok();

    let budget = BranchBudget {
        max_branches: 2,
        ..BranchBudget::laptop_16gib_default()
    };
    let mut tracker = BranchBudgetTracker::new(budget);
    let Ok(mut dog) = UffdWatchdog::new(DEFAULT_UFFD_STALL_TIMEOUT_MS) else {
        return WatchdogConformanceReport {
            vmgenid_monotonic_enforced,
            prng_barriers_enforced,
            stalled_branch_reaped: false,
            active_branch_survived: false,
            budget_reclaimed_ok: false,
            all_passed: false,
        };
    };
    let admitted = tracker.admit_branch(512, 256).is_ok()
        && tracker.admit_branch(512, 256).is_ok()
        && dog.register_branch(1, 0, 512, 256).is_ok()
        && dog.register_branch(2, 0, 512, 256).is_ok();
    let acked = dog.record_fault_ack(2, 4_000);
    let reaped = dog.poll_and_reap(DEFAULT_UFFD_STALL_TIMEOUT_MS, &mut tracker);
    let stalled_branch_reaped = admitted && reaped.len() == 1 && reaped[0].branch_id == 1;
    let active_branch_survived = acked && tracker.active_branches == 1;
    let budget_reclaimed_ok = tracker.dirty_ram_mib == 512 && tracker.dirty_disk_mib == 256;
    let all_passed = vmgenid_monotonic_enforced
        && prng_barriers_enforced
        && stalled_branch_reaped
        && active_branch_survived
        && budget_reclaimed_ok;

    WatchdogConformanceReport {
        vmgenid_monotonic_enforced,
        prng_barriers_enforced,
        stalled_branch_reaped,
        active_branch_survived,
        budget_reclaimed_ok,
        all_passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmgenid_requires_monotonic_wake_and_all_reseed_barriers() -> Result<(), VmmError> {
        let mut guard = VmGenIdGuard::new(10, RESEED_ALL_REQUIRED);
        assert!(guard.require_reseeded().is_ok());
        assert_eq!(guard.on_fork_wake(10), Err(VmmError::VmGenIdNotAdvanced));
        assert_eq!(guard.on_fork_wake(9), Err(VmmError::VmGenIdNotAdvanced));
        guard.on_fork_wake(11)?;
        assert_eq!(guard.require_reseeded(), Err(VmmError::PrngReseedRequired));
        guard.ack_barrier(RESEED_GLIBC);
        assert_eq!(guard.require_reseeded(), Err(VmmError::PrngReseedRequired));
        guard.ack_barrier(RESEED_MUSL | RESEED_THREAD_RNG | RESEED_OPENSSL_DRBG);
        assert!(guard.require_reseeded().is_ok());
        Ok(())
    }

    #[test]
    fn vmgenid_guard_fail_closed_on_zero_mask_unknown_bits_and_stale_generation()
    -> Result<(), VmmError> {
        let mut zero_guard = VmGenIdGuard::new(1, 0);
        assert_eq!(zero_guard.required_barriers, RESEED_ALL_REQUIRED);
        zero_guard.on_fork_wake(2)?;
        zero_guard.ack_barrier(0);
        assert_eq!(
            zero_guard.require_reseeded(),
            Err(VmmError::PrngReseedRequired)
        );
        zero_guard.ack_barrier(0xF0);
        assert_eq!(
            zero_guard.require_reseeded(),
            Err(VmmError::PrngReseedRequired)
        );
        assert_eq!(
            zero_guard.ack_barrier_for_generation(1, RESEED_ALL_REQUIRED),
            Err(VmmError::VmGenIdNotAdvanced)
        );
        assert_eq!(
            zero_guard.require_reseeded(),
            Err(VmmError::PrngReseedRequired)
        );
        zero_guard.ack_barrier_for_generation(2, RESEED_ALL_REQUIRED)?;
        assert!(zero_guard.require_reseeded().is_ok());
        Ok(())
    }

    #[test]
    fn watchdog_reaps_stalled_branches_and_rejects_invalid_setup() -> Result<(), VmmError> {
        assert_eq!(UffdWatchdog::new(0), Err(VmmError::InvalidWatchdogTimeout));
        let mut dog = UffdWatchdog::new(1_000)?;
        dog.register_branch(7, 100, 256, 128)?;
        assert_eq!(
            dog.register_branch(7, 200, 256, 128),
            Err(VmmError::DuplicateBranchId)
        );
        assert!(!dog.record_fault_ack(99, 500));
        let mut tracker = BranchBudgetTracker::new(BranchBudget::laptop_16gib_default());
        tracker.admit_branch(256, 128)?;
        assert!(dog.poll_and_reap(1_099, &mut tracker).is_empty());
        let reaped = dog.poll_and_reap(1_100, &mut tracker);
        assert_eq!(reaped.len(), 1);
        assert_eq!(reaped[0].branch_id, 7);
        assert_eq!(reaped[0].reclaimed_ram_mib, 256);
        assert_eq!(reaped[0].reclaimed_cow_mib, 128);
        assert_eq!(tracker.active_branches, 0);
        assert_eq!(tracker.dirty_ram_mib, 0);
        assert_eq!(tracker.dirty_disk_mib, 0);
        dog.register_branch(8, 200, 256, 128)?;
        let unmatched = dog.poll_and_reap(1_200, &mut tracker);
        assert_eq!(unmatched.len(), 1);
        assert_eq!(unmatched[0].reclaimed_ram_mib, 0);
        assert_eq!(unmatched[0].reclaimed_cow_mib, 0);
        assert!(run_watchdog_conformance().all_passed);
        Ok(())
    }

    #[test]
    fn mn_assure_02_speculative_fork_guard_enforces_airgap_vmgenid_reseed_and_5s_watchdog()
    -> Result<(), VmmError> {
        assert_eq!(
            SpeculativeForkGuard::new(1, ForkNetworkPosture::ExternalNetwork),
            Err(VmmError::ForkNetworkForbidden)
        );
        let mut fg = SpeculativeForkGuard::new(1, ForkNetworkPosture::AirgapLocal)?;
        assert_eq!(fg.on_fork_wake(1), Err(VmmError::VmGenIdNotAdvanced));
        fg.on_fork_wake(2)?;
        assert_eq!(
            fg.can_emit_intent_patch(),
            Err(VmmError::PrngReseedRequired)
        );
        fg.ack_reseed(RESEED_GLIBC | RESEED_MUSL | RESEED_THREAD_RNG);
        assert_eq!(
            fg.can_emit_intent_patch(),
            Err(VmmError::PrngReseedRequired)
        );
        fg.ack_reseed(RESEED_OPENSSL_DRBG);
        assert_eq!(fg.can_emit_intent_patch(), Ok(()));

        let mut tracker = BranchBudgetTracker::new(BranchBudget::laptop_16gib_default());
        tracker.admit_branch(64, 32)?;
        fg.watchdog_mut().register_branch(42, 0, 64, 32)?;
        assert!(
            fg.watchdog_mut()
                .poll_and_reap(4_999, &mut tracker)
                .is_empty()
        );
        let reaped = fg.watchdog_mut().poll_and_reap(5_000, &mut tracker);
        assert_eq!(reaped.len(), 1);
        assert_eq!(reaped[0].branch_id, 42);
        Ok(())
    }
}
