//! Live host `VMGenID` + userspace `PRNG` reseed barrier (`MN-1`, `DEF-MN-02`).
//!
//! Clones two `virtio-rng` branches from one identical parent snapshot seed,
//! enforces epoch-bound `VmGenIdGuard` barriers across all four userspace PRNG
//! families (`glibc`, `musl`, `ThreadRng`, `OpenSSL DRBG`), and verifies that
//! every branch and pool diverges after reseed. Live Linux KVM multi-libc guest
//! VM snapshot tests remain deferred in `DEFERRED.md`.

use crate::VmmError;
use crate::snapshot::sha256;
use crate::virtio_rng::{VirtioRngConfig, VirtioRngDevice, VirtioRngError};
use crate::watchdog::{
    RESEED_ALL_REQUIRED, RESEED_GLIBC, RESEED_MUSL, RESEED_OPENSSL_DRBG, RESEED_THREAD_RNG,
    VmGenIdGuard,
};

/// Live PRNG reseed report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrngReseedReport {
    pub host_entropy_ok: bool,
    pub fork_blocks_until_reseed: bool,
    pub branches_diverge_after_reseed: bool,
    pub stale_epoch_rejected: bool,
    pub userspace_barriers_enforced: bool,
    pub identical_snapshot_clone_diverges: bool,
    pub all_passed: bool,
}

impl PrngReseedReport {
    const fn failed(host_entropy_ok: bool) -> Self {
        Self {
            host_entropy_ok,
            fork_blocks_until_reseed: false,
            branches_diverge_after_reseed: false,
            stale_epoch_rejected: false,
            userspace_barriers_enforced: false,
            identical_snapshot_clone_diverges: false,
            all_passed: false,
        }
    }
}

/// Deterministic model of the four guest userspace `PRNG` pools tracked by `DEF-MN-02`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UserspacePrngPools {
    pools: [[u8; 32]; 4],
}

const POOL_DOMAINS: [&[u8]; 4] = [
    b"MN-PRNG-POOL-GLIBC-V1",
    b"MN-PRNG-POOL-MUSL-V1",
    b"MN-PRNG-POOL-THREADRNG-V1",
    b"MN-PRNG-POOL-OPENSSL-DRBG-V1",
];

fn mix_pool(current: &[u8; 32], entropy: &[u8; 32], domain_tag: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(domain_tag.len() + 32 + 32);
    input.extend_from_slice(domain_tag);
    input.extend_from_slice(current);
    input.extend_from_slice(entropy);
    sha256(&input)
}

impl UserspacePrngPools {
    fn from_snapshot_seed(seed: &[u8; 32]) -> Self {
        let zero = [0u8; 32];
        Self {
            pools: [
                mix_pool(&zero, seed, POOL_DOMAINS[0]),
                mix_pool(&zero, seed, POOL_DOMAINS[1]),
                mix_pool(&zero, seed, POOL_DOMAINS[2]),
                mix_pool(&zero, seed, POOL_DOMAINS[3]),
            ],
        }
    }

    fn reseed(&mut self, fresh_bytes: &[u8; 32]) {
        for (slot, tag) in self.pools.iter_mut().zip(POOL_DOMAINS.iter()) {
            *slot = mix_pool(slot, fresh_bytes, tag);
        }
    }

    fn all_diverged_from(&self, other: &Self, parent: &Self) -> bool {
        (0..4).all(|i| {
            self.pools[i] != other.pools[i]
                && self.pools[i] != parent.pools[i]
                && other.pools[i] != parent.pools[i]
        })
    }
}

#[cfg(unix)]
fn read_host_entropy() -> Option<[u8; 32]> {
    use std::fs::File;
    use std::io::Read;
    let mut buf = [0u8; 32];
    let mut file = File::open("/dev/urandom").ok()?;
    file.read_exact(&mut buf).ok()?;
    if buf == [0u8; 32] {
        return None;
    }
    Some(buf)
}

#[cfg(not(unix))]
fn read_host_entropy() -> Option<[u8; 32]> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut buf = [0u8; 32];
    for (idx, chunk) in buf.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_usize(idx);
        chunk.copy_from_slice(&hasher.finish().to_le_bytes());
    }
    if buf == [0u8; 32] {
        return None;
    }
    Some(buf)
}

/// Runs the live host reseed barrier against `virtio-rng`, `VmGenIdGuard`, and `/dev/urandom`.
pub fn run_prng_reseed_conformance() -> PrngReseedReport {
    let Some(seed_a) = read_host_entropy() else {
        return PrngReseedReport::failed(false);
    };
    let Some(seed_b) = read_host_entropy() else {
        return PrngReseedReport::failed(false);
    };
    let host_entropy_ok = seed_a != seed_b;
    let parent_seed = seed_a;

    let cfg = VirtioRngConfig::default();
    let mut branch_a = match VirtioRngDevice::new(cfg, parent_seed, 1) {
        Ok(dev) => dev,
        Err(_) => return PrngReseedReport::failed(host_entropy_ok),
    };
    let mut branch_b = match VirtioRngDevice::new(cfg, parent_seed, 1) {
        Ok(dev) => dev,
        Err(_) => return PrngReseedReport::failed(host_entropy_ok),
    };
    let parent_pools = UserspacePrngPools::from_snapshot_seed(&parent_seed);
    let mut pools_a = parent_pools;
    let mut pools_b = parent_pools;

    let mut pre_a = [0u8; 32];
    let mut pre_b = [0u8; 32];
    let pre_read_ok = branch_a.read_entropy(0, &mut pre_a).is_ok()
        && branch_b.read_entropy(0, &mut pre_b).is_ok()
        && pre_a == pre_b;

    let mut guard_a = VmGenIdGuard::new(1, RESEED_ALL_REQUIRED);
    let mut guard_b = VmGenIdGuard::new(1, RESEED_ALL_REQUIRED);
    let fork_a = branch_a.notify_vmgenid_fork(2).is_ok() && guard_a.on_fork_wake(2).is_ok();
    let fork_b = branch_b.notify_vmgenid_fork(2).is_ok() && guard_b.on_fork_wake(2).is_ok();

    let mut blocked = [0u8; 32];
    let fork_blocks_until_reseed = fork_a
        && fork_b
        && matches!(
            branch_a.read_entropy(1, &mut blocked),
            Err(VirtioRngError::ReseedRequiredAfterFork { .. })
        )
        && matches!(
            branch_b.read_entropy(1, &mut blocked),
            Err(VirtioRngError::ReseedRequiredAfterFork { .. })
        )
        && guard_a.require_reseeded() == Err(VmmError::PrngReseedRequired)
        && guard_b.require_reseeded() == Err(VmmError::PrngReseedRequired);

    let stale_epoch_rejected = branch_a.notify_vmgenid_fork(2).is_err()
        && guard_a.on_fork_wake(2) == Err(VmmError::VmGenIdNotAdvanced)
        && guard_a.ack_barrier_for_generation(1, RESEED_ALL_REQUIRED)
            == Err(VmmError::VmGenIdNotAdvanced);

    let unknown_blocked = guard_a.ack_barrier_for_generation(2, 0xF0).is_ok()
        && guard_a.require_reseeded() == Err(VmmError::PrngReseedRequired);
    let partial_blocked = guard_a
        .ack_barrier_for_generation(2, RESEED_GLIBC | RESEED_MUSL | RESEED_THREAD_RNG)
        .is_ok()
        && guard_a.require_reseeded() == Err(VmmError::PrngReseedRequired);
    let final_ok = guard_a
        .ack_barrier_for_generation(2, RESEED_OPENSSL_DRBG)
        .is_ok()
        && guard_a.require_reseeded().is_ok()
        && guard_b
            .ack_barrier_for_generation(2, RESEED_ALL_REQUIRED)
            .is_ok()
        && guard_b.require_reseeded().is_ok();
    let userspace_barriers_enforced = unknown_blocked && partial_blocked && final_ok;

    let Some(fresh_a) = read_host_entropy() else {
        return PrngReseedReport {
            host_entropy_ok,
            fork_blocks_until_reseed,
            branches_diverge_after_reseed: false,
            stale_epoch_rejected,
            userspace_barriers_enforced,
            identical_snapshot_clone_diverges: false,
            all_passed: false,
        };
    };
    let Some(fresh_b) = read_host_entropy() else {
        return PrngReseedReport {
            host_entropy_ok,
            fork_blocks_until_reseed,
            branches_diverge_after_reseed: false,
            stale_epoch_rejected,
            userspace_barriers_enforced,
            identical_snapshot_clone_diverges: false,
            all_passed: false,
        };
    };

    let mut out_a = [0u8; 32];
    let mut out_b = [0u8; 32];
    let reseed_ok = branch_a
        .complete_reseed(&fresh_a, b"branch-a-salt-01", &mut out_a)
        .is_ok()
        && branch_b
            .complete_reseed(&fresh_b, b"branch-b-salt-02", &mut out_b)
            .is_ok();
    let mut read_a = [0u8; 32];
    let mut read_b = [0u8; 32];
    let read_ok = branch_a.read_entropy(2, &mut read_a).is_ok()
        && branch_b.read_entropy(2, &mut read_b).is_ok();

    pools_a.reseed(&out_a);
    pools_b.reseed(&out_b);

    let branches_diverge_after_reseed = reseed_ok
        && read_ok
        && out_a != out_b
        && read_a != read_b
        && read_a != pre_a
        && read_b != pre_b;
    let identical_snapshot_clone_diverges =
        pre_read_ok && reseed_ok && pools_a.all_diverged_from(&pools_b, &parent_pools);

    let all_passed = host_entropy_ok
        && fork_blocks_until_reseed
        && branches_diverge_after_reseed
        && stale_epoch_rejected
        && userspace_barriers_enforced
        && identical_snapshot_clone_diverges;

    PrngReseedReport {
        host_entropy_ok,
        fork_blocks_until_reseed,
        branches_diverge_after_reseed,
        stale_epoch_rejected,
        userspace_barriers_enforced,
        identical_snapshot_clone_diverges,
        all_passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_prng_reseed_barrier_diverges_fork_branches() {
        let report = run_prng_reseed_conformance();
        assert!(report.host_entropy_ok);
        assert!(report.fork_blocks_until_reseed);
        assert!(report.branches_diverge_after_reseed);
        assert!(report.stale_epoch_rejected);
        assert!(report.userspace_barriers_enforced);
        assert!(report.identical_snapshot_clone_diverges);
        assert!(report.all_passed);
    }
}
