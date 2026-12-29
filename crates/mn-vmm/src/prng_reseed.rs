//! Live host `VMGenID` + userspace `PRNG` reseed barrier (`MN-1`, `DEF-MN-02`).
//!
//! Reads host entropy, forks two `virtio-rng` branches, and requires distinct
//! seeds after the reseed barrier. Guest libc snapshot tests stay deferred.

use crate::virtio_rng::{VirtioRngConfig, VirtioRngDevice, VirtioRngError};

/// Live PRNG reseed report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrngReseedReport {
    pub host_entropy_ok: bool,
    pub fork_blocks_until_reseed: bool,
    pub branches_diverge_after_reseed: bool,
    pub stale_epoch_rejected: bool,
    pub all_passed: bool,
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

/// Runs the live host reseed barrier against `virtio-rng` and `/dev/urandom`.
pub fn run_prng_reseed_conformance() -> PrngReseedReport {
    let Some(seed_a) = read_host_entropy() else {
        return PrngReseedReport {
            host_entropy_ok: false,
            fork_blocks_until_reseed: false,
            branches_diverge_after_reseed: false,
            stale_epoch_rejected: false,
            all_passed: false,
        };
    };
    let Some(seed_b) = read_host_entropy() else {
        return PrngReseedReport {
            host_entropy_ok: false,
            fork_blocks_until_reseed: false,
            branches_diverge_after_reseed: false,
            stale_epoch_rejected: false,
            all_passed: false,
        };
    };
    let host_entropy_ok = seed_a != seed_b;

    let cfg = VirtioRngConfig::default();
    let mut branch_a = match VirtioRngDevice::new(cfg, seed_a, 1) {
        Ok(dev) => dev,
        Err(_) => {
            return PrngReseedReport {
                host_entropy_ok,
                fork_blocks_until_reseed: false,
                branches_diverge_after_reseed: false,
                stale_epoch_rejected: false,
                all_passed: false,
            };
        }
    };
    let mut branch_b = match VirtioRngDevice::new(cfg, seed_b, 1) {
        Ok(dev) => dev,
        Err(_) => {
            return PrngReseedReport {
                host_entropy_ok,
                fork_blocks_until_reseed: false,
                branches_diverge_after_reseed: false,
                stale_epoch_rejected: false,
                all_passed: false,
            };
        }
    };

    let fork_a = branch_a.notify_vmgenid_fork(2).is_ok();
    let fork_b = branch_b.notify_vmgenid_fork(2).is_ok();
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
        );

    let stale_epoch_rejected = branch_a.notify_vmgenid_fork(2).is_err();

    let Some(fresh_a) = read_host_entropy() else {
        return PrngReseedReport {
            host_entropy_ok,
            fork_blocks_until_reseed,
            branches_diverge_after_reseed: false,
            stale_epoch_rejected,
            all_passed: false,
        };
    };
    let Some(fresh_b) = read_host_entropy() else {
        return PrngReseedReport {
            host_entropy_ok,
            fork_blocks_until_reseed,
            branches_diverge_after_reseed: false,
            stale_epoch_rejected,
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
    let branches_diverge_after_reseed = reseed_ok && read_ok && out_a != out_b && read_a != read_b;

    let all_passed = host_entropy_ok
        && fork_blocks_until_reseed
        && branches_diverge_after_reseed
        && stale_epoch_rejected;
    PrngReseedReport {
        host_entropy_ok,
        fork_blocks_until_reseed,
        branches_diverge_after_reseed,
        stale_epoch_rejected,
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
        assert!(report.all_passed);
    }
}
