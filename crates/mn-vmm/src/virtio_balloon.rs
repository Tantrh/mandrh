//! VirtIO 1.2 `virtio-balloon` memory controller, safe RAM floor, and `VMGenID` hint fencing (`MN-0`).

use std::collections::BTreeSet;

/// VirtIO 1.2 device ID for the memory balloon device (`virtio-balloon`).
pub const VIRTIO_BALLOON_DEVICE_ID: u16 = 5;

/// Architectural balloon page size in bytes (`4 KiB`).
pub const BALLOON_PAGE_BYTES: u64 = 4_096;

/// Wire magic bytes identifying a serialized `BalloonHeader`.
pub const BALLOON_WIRE_MAGIC: [u8; 4] = *b"MNBL";

/// Wire format version for `BalloonHeader`.
pub const BALLOON_WIRE_VERSION: u16 = 1;

/// Fixed byte width of an encoded `BalloonHeader`.
pub const BALLOON_HEADER_BYTES: usize = 24;

/// Maximum number of inflated guest PFNs tracked deterministically.
pub const MAX_TRACKED_PFNS: usize = 256;

/// Maximum PFNs accepted in one inflate, deflate, or free-page hint batch.
pub const MAX_BATCH_PFNS: usize = 64;

/// Configuration bounds for [`VirtioBalloonDevice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BalloonConfig {
    pub total_guest_pages: u32,
    pub min_guest_pages: u32,
    pub deflate_on_oom: bool,
}

/// Decoded `24 B` `MNBL` snapshot header summarizing balloon state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BalloonHeader {
    pub target_pages: u32,
    pub actual_pages: u32,
    pub vmgenid_epoch: u64,
}

/// Typed errors emitted by [`VirtioBalloonDevice`] and header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BalloonError {
    InvalidConfig,
    TargetExceedsSafeFloor { target: u32, max_inflatable: u32 },
    BatchTooLarge { len: usize, max: usize },
    EmptyBatch,
    PfnOutOfRange { pfn: u32, total: u32 },
    DuplicateInflatePfn { pfn: u32 },
    PfnNotInflated { pfn: u32 },
    DeflateBelowHostTarget { requested_actual: u32, target: u32 },
    CapacityExceeded,
    VmGenIdNotAdvanced { current: u64, next: u64 },
    StaleHintEpoch { hint: u64, current: u64 },
    InvalidHeader,
}

/// Conformance report emitted by `mn balloon-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioBalloonReport {
    pub inflate_deflate_and_header_codec_ok: bool,
    pub target_above_safe_floor_rejected: bool,
    pub rogue_deflate_below_host_target_blocked: bool,
    pub duplicate_oob_and_uninflated_pfn_rejected: bool,
    pub fork_epoch_fences_stale_free_page_hints: bool,
    pub all_passed: bool,
}

/// Deterministic `virtio-balloon` host controller enforcing safe guest memory bounds.
#[derive(Debug, Clone)]
pub struct VirtioBalloonDevice {
    cfg: BalloonConfig,
    target_pages: u32,
    inflated: BTreeSet<u32>,
    vmgenid_epoch: u64,
    scrubbed_pages: u64,
    hinted_free_pages: u64,
}

impl VirtioBalloonDevice {
    /// Creates a new balloon controller synchronized to `initial_epoch`.
    pub fn new(cfg: BalloonConfig, initial_epoch: u64) -> Result<Self, BalloonError> {
        if cfg.total_guest_pages == 0
            || cfg.min_guest_pages == 0
            || cfg.min_guest_pages >= cfg.total_guest_pages
            || (cfg.total_guest_pages - cfg.min_guest_pages) as usize > MAX_TRACKED_PFNS
        {
            return Err(BalloonError::InvalidConfig);
        }
        Ok(Self {
            cfg,
            target_pages: 0,
            inflated: BTreeSet::new(),
            vmgenid_epoch: initial_epoch,
            scrubbed_pages: 0,
            hinted_free_pages: 0,
        })
    }

    /// Returns the maximum number of guest pages that may be reclaimed safely.
    pub const fn max_inflatable_pages(&self) -> u32 {
        self.cfg.total_guest_pages - self.cfg.min_guest_pages
    }

    /// Returns the current number of inflated guest pages.
    pub fn actual_pages(&self) -> u32 {
        self.inflated.len() as u32
    }

    /// Returns guest pages still available to the compartment.
    pub fn effective_guest_pages(&self) -> u32 {
        self.cfg.total_guest_pages - self.actual_pages()
    }

    /// Sets the host reclaim target while protecting `min_guest_pages`.
    pub fn set_target_pages(&mut self, target: u32) -> Result<(), BalloonError> {
        let max_inflatable = self.max_inflatable_pages();
        if target > max_inflatable {
            return Err(BalloonError::TargetExceedsSafeFloor {
                target,
                max_inflatable,
            });
        }
        self.target_pages = target;
        Ok(())
    }

    /// Atomically inflates a validated batch of unique in-range guest PFNs.
    pub fn inflate(&mut self, pfns: &[u32]) -> Result<u32, BalloonError> {
        if pfns.is_empty() {
            return Err(BalloonError::EmptyBatch);
        }
        if pfns.len() > MAX_BATCH_PFNS {
            return Err(BalloonError::BatchTooLarge {
                len: pfns.len(),
                max: MAX_BATCH_PFNS,
            });
        }
        let next_len = self
            .inflated
            .len()
            .checked_add(pfns.len())
            .ok_or(BalloonError::CapacityExceeded)?;
        if next_len > MAX_TRACKED_PFNS {
            return Err(BalloonError::CapacityExceeded);
        }
        let max_inflatable = self.max_inflatable_pages();
        if next_len as u32 > max_inflatable {
            return Err(BalloonError::TargetExceedsSafeFloor {
                target: next_len as u32,
                max_inflatable,
            });
        }

        let mut seen = BTreeSet::new();
        for &pfn in pfns {
            if pfn >= self.cfg.total_guest_pages {
                return Err(BalloonError::PfnOutOfRange {
                    pfn,
                    total: self.cfg.total_guest_pages,
                });
            }
            if !seen.insert(pfn) || self.inflated.contains(&pfn) {
                return Err(BalloonError::DuplicateInflatePfn { pfn });
            }
        }
        self.inflated.extend(seen);
        Ok(self.actual_pages())
    }

    /// Atomically deflates inflated PFNs unless doing so breaches the host target.
    pub fn deflate(&mut self, pfns: &[u32]) -> Result<u32, BalloonError> {
        if pfns.is_empty() {
            return Err(BalloonError::EmptyBatch);
        }
        if pfns.len() > MAX_BATCH_PFNS {
            return Err(BalloonError::BatchTooLarge {
                len: pfns.len(),
                max: MAX_BATCH_PFNS,
            });
        }

        let mut seen = BTreeSet::new();
        for &pfn in pfns {
            if !seen.insert(pfn) || !self.inflated.contains(&pfn) {
                return Err(BalloonError::PfnNotInflated { pfn });
            }
        }
        let new_actual = self.inflated.len().saturating_sub(seen.len()) as u32;
        if !self.cfg.deflate_on_oom && new_actual < self.target_pages {
            return Err(BalloonError::DeflateBelowHostTarget {
                requested_actual: new_actual,
                target: self.target_pages,
            });
        }

        for pfn in seen {
            self.inflated.remove(&pfn);
        }
        self.scrubbed_pages = self.scrubbed_pages.saturating_add(pfns.len() as u64);
        Ok(self.actual_pages())
    }

    /// Advances the `VMGenID` epoch after a fork to fence stale free-page hints.
    pub fn notify_vmgenid_fork(&mut self, next_epoch: u64) -> Result<(), BalloonError> {
        if next_epoch <= self.vmgenid_epoch {
            return Err(BalloonError::VmGenIdNotAdvanced {
                current: self.vmgenid_epoch,
                next: next_epoch,
            });
        }
        self.vmgenid_epoch = next_epoch;
        Ok(())
    }

    /// Accepts free-page hints only when `hint_epoch` matches the current `VMGenID` epoch.
    pub fn accept_free_page_hint(
        &mut self,
        hint_epoch: u64,
        pfns: &[u32],
    ) -> Result<usize, BalloonError> {
        if hint_epoch != self.vmgenid_epoch {
            return Err(BalloonError::StaleHintEpoch {
                hint: hint_epoch,
                current: self.vmgenid_epoch,
            });
        }
        if pfns.is_empty() {
            return Err(BalloonError::EmptyBatch);
        }
        if pfns.len() > MAX_BATCH_PFNS {
            return Err(BalloonError::BatchTooLarge {
                len: pfns.len(),
                max: MAX_BATCH_PFNS,
            });
        }
        let mut accepted = 0usize;
        for &pfn in pfns {
            if pfn >= self.cfg.total_guest_pages {
                return Err(BalloonError::PfnOutOfRange {
                    pfn,
                    total: self.cfg.total_guest_pages,
                });
            }
            if !self.inflated.contains(&pfn) {
                accepted += 1;
            }
        }
        self.hinted_free_pages = self.hinted_free_pages.saturating_add(accepted as u64);
        Ok(accepted)
    }

    /// Encodes the compact `24 B` `MNBL` snapshot header.
    pub fn encode_header(&self) -> [u8; BALLOON_HEADER_BYTES] {
        let mut out = [0u8; BALLOON_HEADER_BYTES];
        out[0..4].copy_from_slice(&BALLOON_WIRE_MAGIC);
        out[4..6].copy_from_slice(&BALLOON_WIRE_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&VIRTIO_BALLOON_DEVICE_ID.to_le_bytes());
        out[8..12].copy_from_slice(&self.target_pages.to_le_bytes());
        out[12..16].copy_from_slice(&self.actual_pages().to_le_bytes());
        out[16..24].copy_from_slice(&self.vmgenid_epoch.to_le_bytes());
        out
    }

    /// Returns `(scrubbed_pages, hinted_free_pages)`.
    pub const fn stats(&self) -> (u64, u64) {
        (self.scrubbed_pages, self.hinted_free_pages)
    }
}

/// Decodes and validates a `24 B` `MNBL` snapshot header.
pub fn decode_header(bytes: &[u8]) -> Result<BalloonHeader, BalloonError> {
    if bytes.len() != BALLOON_HEADER_BYTES || bytes[0..4] != BALLOON_WIRE_MAGIC {
        return Err(BalloonError::InvalidHeader);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    let device_id = u16::from_le_bytes([bytes[6], bytes[7]]);
    if version != BALLOON_WIRE_VERSION || device_id != VIRTIO_BALLOON_DEVICE_ID {
        return Err(BalloonError::InvalidHeader);
    }
    let target_pages = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let actual_pages = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let vmgenid_epoch = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    Ok(BalloonHeader {
        target_pages,
        actual_pages,
        vmgenid_epoch,
    })
}

/// Runs the deterministic `MN-0` `virtio-balloon` conformance suite.
pub fn run_virtio_balloon_conformance() -> Result<VirtioBalloonReport, BalloonError> {
    let mut dev = VirtioBalloonDevice::new(
        BalloonConfig {
            total_guest_pages: 64,
            min_guest_pages: 32,
            deflate_on_oom: false,
        },
        1,
    )?;
    dev.set_target_pages(4)?;
    let after_inf = dev.inflate(&[10, 11, 12, 13, 14])?;
    let after_def = dev.deflate(&[14])?;
    let hdr_bytes = dev.encode_header();
    let hdr = decode_header(&hdr_bytes)?;
    let inflate_deflate_and_header_codec_ok = after_inf == 5
        && after_def == 4
        && dev.effective_guest_pages() == 60
        && hdr.target_pages == 4
        && hdr.actual_pages == 4
        && hdr.vmgenid_epoch == 1
        && dev.stats().0 == 1;

    let target_above_safe_floor_rejected = matches!(
        dev.set_target_pages(33),
        Err(BalloonError::TargetExceedsSafeFloor {
            target: 33,
            max_inflatable: 32,
        })
    );

    let rogue_deflate_below_host_target_blocked = matches!(
        dev.deflate(&[10]),
        Err(BalloonError::DeflateBelowHostTarget {
            requested_actual: 3,
            target: 4,
        })
    );

    let dup_err = dev.inflate(&[10]) == Err(BalloonError::DuplicateInflatePfn { pfn: 10 });
    let oob_err = matches!(
        dev.inflate(&[64]),
        Err(BalloonError::PfnOutOfRange { pfn: 64, total: 64 })
    );
    let uninf_err = dev.deflate(&[20]) == Err(BalloonError::PfnNotInflated { pfn: 20 });
    let duplicate_oob_and_uninflated_pfn_rejected = dup_err && oob_err && uninf_err;

    dev.notify_vmgenid_fork(2)?;
    let stale_err = matches!(
        dev.accept_free_page_hint(1, &[20, 21]),
        Err(BalloonError::StaleHintEpoch {
            hint: 1,
            current: 2,
        })
    );
    let fresh_accepted = dev.accept_free_page_hint(2, &[10, 20, 21])?;
    let fork_epoch_fences_stale_free_page_hints =
        stale_err && fresh_accepted == 2 && dev.stats().1 == 2;

    let all_passed = inflate_deflate_and_header_codec_ok
        && target_above_safe_floor_rejected
        && rogue_deflate_below_host_target_blocked
        && duplicate_oob_and_uninflated_pfn_rejected
        && fork_epoch_fences_stale_free_page_hints;

    Ok(VirtioBalloonReport {
        inflate_deflate_and_header_codec_ok,
        target_above_safe_floor_rejected,
        rogue_deflate_below_host_target_blocked,
        duplicate_oob_and_uninflated_pfn_rejected,
        fork_epoch_fences_stale_free_page_hints,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_config_batches_and_headers() -> Result<(), BalloonError> {
        assert_eq!(
            VirtioBalloonDevice::new(
                BalloonConfig {
                    total_guest_pages: 16,
                    min_guest_pages: 16,
                    deflate_on_oom: false,
                },
                1,
            )
            .err(),
            Some(BalloonError::InvalidConfig)
        );
        assert_eq!(
            VirtioBalloonDevice::new(
                BalloonConfig {
                    total_guest_pages: 300,
                    min_guest_pages: 10,
                    deflate_on_oom: false,
                },
                1,
            )
            .err(),
            Some(BalloonError::InvalidConfig)
        );

        let mut dev = VirtioBalloonDevice::new(
            BalloonConfig {
                total_guest_pages: 100,
                min_guest_pages: 20,
                deflate_on_oom: true,
            },
            1,
        )?;
        assert_eq!(dev.inflate(&[]), Err(BalloonError::EmptyBatch));
        assert_eq!(dev.deflate(&[]), Err(BalloonError::EmptyBatch));
        let too_many = [1u32; MAX_BATCH_PFNS + 1];
        assert!(matches!(
            dev.inflate(&too_many),
            Err(BalloonError::BatchTooLarge { .. })
        ));
        assert_eq!(
            dev.notify_vmgenid_fork(1),
            Err(BalloonError::VmGenIdNotAdvanced {
                current: 1,
                next: 1,
            })
        );

        assert_eq!(decode_header(&[0u8; 8]), Err(BalloonError::InvalidHeader));
        let mut bad_dev_id = dev.encode_header();
        bad_dev_id[6] = 9;
        assert_eq!(decode_header(&bad_dev_id), Err(BalloonError::InvalidHeader));
        Ok(())
    }

    #[test]
    fn conformance_suite_passes() -> Result<(), BalloonError> {
        let report = run_virtio_balloon_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
