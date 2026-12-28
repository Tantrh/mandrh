//! VirtIO 1.2 `virtio-rng` guest entropy rate-limiter and `VMGenID` reseed epoch gate (`MN-0`).

use crate::snapshot::sha256;

/// VirtIO 1.2 device ID for the entropy device (`virtio-rng`).
pub const VIRTIO_RNG_DEVICE_ID: u16 = 4;

/// Wire magic bytes identifying a serialized `VirtioRngHeader`.
pub const VIRTIO_RNG_HEADER_MAGIC: [u8; 4] = *b"MNRN";

/// Wire format version for `VirtioRngHeader`.
pub const VIRTIO_RNG_HEADER_VERSION: u16 = 1;

/// Fixed byte width of an encoded `VirtioRngHeader`.
pub const VIRTIO_RNG_HEADER_BYTES: usize = 24;

/// Maximum bytes allowed per single guest entropy read request.
pub const MAX_SINGLE_READ_BYTES: usize = 512;

/// Minimum entropy seed bytes required after a `VMGenID` fork reseed.
pub const MIN_RESEED_BYTES: usize = 32;

/// Default token-bucket burst capacity in bytes.
pub const DEFAULT_BURST_BYTES: u32 = 4_096;

/// Default token-bucket refill rate in bytes per second.
pub const DEFAULT_REFILL_BYTES_PER_SEC: u32 = 1_024;

/// Configuration bounds for [`VirtioRngDevice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioRngConfig {
    pub max_single_read_bytes: usize,
    pub burst_bytes: u32,
    pub refill_bytes_per_sec: u32,
}

impl Default for VirtioRngConfig {
    fn default() -> Self {
        Self {
            max_single_read_bytes: MAX_SINGLE_READ_BYTES,
            burst_bytes: DEFAULT_BURST_BYTES,
            refill_bytes_per_sec: DEFAULT_REFILL_BYTES_PER_SEC,
        }
    }
}

/// Compact `24 B` header recording `virtio-rng` `VMGenID` epoch and reseed counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioRngHeader {
    pub vmgenid_epoch: u64,
    pub reseed_seq: u64,
}

/// Typed errors emitted by [`VirtioRngDevice`] and header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioRngError {
    InvalidConfig,
    ZeroLengthRequest,
    RequestTooLarge {
        requested: usize,
        max: usize,
    },
    ReseedRequiredAfterFork {
        expected_epoch: u64,
        reseeded_epoch: u64,
    },
    InsufficientReseedEntropy {
        provided: usize,
        required: usize,
    },
    RateLimitExceeded {
        requested: u32,
        available: u32,
    },
    ClockRollback {
        now_ms: u64,
        last_ms: u64,
    },
    VmGenIdNotAdvanced {
        current: u64,
        next: u64,
    },
    InvalidHeader,
}

/// Conformance report emitted by `mn rng-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioRngReport {
    pub header_codec_and_normal_read_ok: bool,
    pub fork_epoch_blocks_read_until_reseed: bool,
    pub fork_branches_diverge_after_reseed: bool,
    pub token_bucket_throttles_flood_and_refills: bool,
    pub oversize_zero_and_clock_rollback_rejected: bool,
    pub all_passed: bool,
}

/// Deterministic `virtio-rng` host backend enforcing `VMGenID` reseed and egress throttling.
#[derive(Debug, Clone)]
pub struct VirtioRngDevice {
    cfg: VirtioRngConfig,
    host_seed: [u8; 32],
    vmgenid_epoch: u64,
    reseeded_epoch: u64,
    reseed_seq: u64,
    stream_counter: u64,
    available_tokens: u32,
    last_refill_ms: u64,
    total_bytes_served: u64,
    throttled_requests: u64,
}

impl VirtioRngDevice {
    /// Creates a seeded `virtio-rng` device synchronized to `initial_epoch`.
    pub fn new(
        cfg: VirtioRngConfig,
        initial_host_seed: [u8; 32],
        initial_epoch: u64,
    ) -> Result<Self, VirtioRngError> {
        if cfg.max_single_read_bytes == 0
            || cfg.max_single_read_bytes > MAX_SINGLE_READ_BYTES
            || cfg.burst_bytes < MIN_RESEED_BYTES as u32
            || cfg.refill_bytes_per_sec == 0
            || initial_host_seed == [0u8; 32]
        {
            return Err(VirtioRngError::InvalidConfig);
        }
        Ok(Self {
            cfg,
            host_seed: initial_host_seed,
            vmgenid_epoch: initial_epoch,
            reseeded_epoch: initial_epoch,
            reseed_seq: 0,
            stream_counter: 0,
            available_tokens: cfg.burst_bytes,
            last_refill_ms: 0,
            total_bytes_served: 0,
            throttled_requests: 0,
        })
    }

    /// Marks a `VMGenID` fork event, blocking reads until [`Self::complete_reseed`] runs.
    pub fn notify_vmgenid_fork(&mut self, next_epoch: u64) -> Result<(), VirtioRngError> {
        if next_epoch <= self.vmgenid_epoch {
            return Err(VirtioRngError::VmGenIdNotAdvanced {
                current: self.vmgenid_epoch,
                next: next_epoch,
            });
        }
        self.vmgenid_epoch = next_epoch;
        Ok(())
    }

    /// Reseeds host entropy and emits fresh guest `PRNG` seed bytes for the current epoch.
    pub fn complete_reseed(
        &mut self,
        fresh_host_entropy: &[u8; 32],
        branch_salt: &[u8; 16],
        out_seed: &mut [u8],
    ) -> Result<(), VirtioRngError> {
        if *fresh_host_entropy == [0u8; 32] {
            return Err(VirtioRngError::InvalidConfig);
        }
        if out_seed.len() < MIN_RESEED_BYTES {
            return Err(VirtioRngError::InsufficientReseedEntropy {
                provided: out_seed.len(),
                required: MIN_RESEED_BYTES,
            });
        }

        let mut mix = Vec::with_capacity(17 + 32 + 32 + 8 + 16);
        mix.extend_from_slice(b"MN-VRNG-RESEED-V1");
        mix.extend_from_slice(&self.host_seed);
        mix.extend_from_slice(fresh_host_entropy);
        mix.extend_from_slice(&self.vmgenid_epoch.to_le_bytes());
        mix.extend_from_slice(branch_salt);
        self.host_seed = sha256(&mix);

        self.reseeded_epoch = self.vmgenid_epoch;
        self.reseed_seq = self.reseed_seq.saturating_add(1);
        self.stream_counter = 0;

        let mut offset = 0usize;
        let mut blk_idx = 0u64;
        while offset < out_seed.len() {
            let mut input = Vec::with_capacity(18 + 32 + 8 + 8);
            input.extend_from_slice(b"MN-VRNG-SEEDOUT-V1");
            input.extend_from_slice(&self.host_seed);
            input.extend_from_slice(&self.vmgenid_epoch.to_le_bytes());
            input.extend_from_slice(&blk_idx.to_le_bytes());
            let block = sha256(&input);
            let take = (out_seed.len() - offset).min(block.len());
            out_seed[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
            blk_idx = blk_idx.saturating_add(1);
        }
        Ok(())
    }

    /// Serves rate-limited entropy bytes once `reseeded_epoch == vmgenid_epoch`.
    pub fn read_entropy(&mut self, now_ms: u64, dst: &mut [u8]) -> Result<usize, VirtioRngError> {
        if now_ms < self.last_refill_ms {
            return Err(VirtioRngError::ClockRollback {
                now_ms,
                last_ms: self.last_refill_ms,
            });
        }
        if dst.is_empty() {
            return Err(VirtioRngError::ZeroLengthRequest);
        }
        if dst.len() > self.cfg.max_single_read_bytes {
            return Err(VirtioRngError::RequestTooLarge {
                requested: dst.len(),
                max: self.cfg.max_single_read_bytes,
            });
        }
        if self.reseeded_epoch != self.vmgenid_epoch {
            return Err(VirtioRngError::ReseedRequiredAfterFork {
                expected_epoch: self.vmgenid_epoch,
                reseeded_epoch: self.reseeded_epoch,
            });
        }

        let elapsed_ms = now_ms - self.last_refill_ms;
        let refill = elapsed_ms.saturating_mul(u64::from(self.cfg.refill_bytes_per_sec)) / 1_000;
        let next_tokens = u64::from(self.available_tokens)
            .saturating_add(refill)
            .min(u64::from(self.cfg.burst_bytes)) as u32;
        self.available_tokens = next_tokens;
        self.last_refill_ms = now_ms;

        let req_u32 = dst.len() as u32;
        if req_u32 > self.available_tokens {
            self.throttled_requests = self.throttled_requests.saturating_add(1);
            return Err(VirtioRngError::RateLimitExceeded {
                requested: req_u32,
                available: self.available_tokens,
            });
        }
        self.available_tokens -= req_u32;

        let mut offset = 0usize;
        while offset < dst.len() {
            let mut input = Vec::with_capacity(17 + 32 + 8 + 8);
            input.extend_from_slice(b"MN-VRNG-STREAM-V1");
            input.extend_from_slice(&self.host_seed);
            input.extend_from_slice(&self.vmgenid_epoch.to_le_bytes());
            input.extend_from_slice(&self.stream_counter.to_le_bytes());
            let block = sha256(&input);
            let take = (dst.len() - offset).min(block.len());
            dst[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
            self.stream_counter = self.stream_counter.saturating_add(1);
        }

        let mut ratchet = Vec::with_capacity(18 + 32 + 8);
        ratchet.extend_from_slice(b"MN-VRNG-RATCHET-V1");
        ratchet.extend_from_slice(&self.host_seed);
        ratchet.extend_from_slice(&self.stream_counter.to_le_bytes());
        self.host_seed = sha256(&ratchet);

        self.total_bytes_served = self.total_bytes_served.saturating_add(dst.len() as u64);
        Ok(dst.len())
    }

    /// Encodes the compact `24 B` `MNRN` header for snapshots or audits.
    pub fn encode_header(&self) -> [u8; VIRTIO_RNG_HEADER_BYTES] {
        let mut out = [0u8; VIRTIO_RNG_HEADER_BYTES];
        out[0..4].copy_from_slice(&VIRTIO_RNG_HEADER_MAGIC);
        out[4..6].copy_from_slice(&VIRTIO_RNG_HEADER_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&VIRTIO_RNG_DEVICE_ID.to_le_bytes());
        out[8..16].copy_from_slice(&self.vmgenid_epoch.to_le_bytes());
        out[16..24].copy_from_slice(&self.reseed_seq.to_le_bytes());
        out
    }

    /// Returns `(total_bytes_served, throttled_requests)`.
    pub const fn stats(&self) -> (u64, u64) {
        (self.total_bytes_served, self.throttled_requests)
    }
}

/// Decodes and validates a `24 B` `MNRN` header.
pub fn decode_header(bytes: &[u8]) -> Result<VirtioRngHeader, VirtioRngError> {
    if bytes.len() != VIRTIO_RNG_HEADER_BYTES {
        return Err(VirtioRngError::InvalidHeader);
    }
    if bytes[0..4] != VIRTIO_RNG_HEADER_MAGIC {
        return Err(VirtioRngError::InvalidHeader);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    let device_id = u16::from_le_bytes([bytes[6], bytes[7]]);
    if version != VIRTIO_RNG_HEADER_VERSION || device_id != VIRTIO_RNG_DEVICE_ID {
        return Err(VirtioRngError::InvalidHeader);
    }
    let vmgenid_epoch = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let reseed_seq = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    Ok(VirtioRngHeader {
        vmgenid_epoch,
        reseed_seq,
    })
}

/// Runs the deterministic `MN-0` `virtio-rng` conformance suite.
pub fn run_virtio_rng_conformance() -> Result<VirtioRngReport, VirtioRngError> {
    let seed = [0x5Au8; 32];
    let mut dev = VirtioRngDevice::new(VirtioRngConfig::default(), seed, 1)?;
    let mut buf1 = [0u8; 64];
    let n = dev.read_entropy(0, &mut buf1)?;
    let hdr_bytes = dev.encode_header();
    let hdr = decode_header(&hdr_bytes)?;
    let header_codec_and_normal_read_ok =
        n == 64 && buf1 != [0u8; 64] && hdr.vmgenid_epoch == 1 && hdr.reseed_seq == 0;

    let mut branch_a = dev.clone();
    let mut branch_b = dev.clone();
    branch_a.notify_vmgenid_fork(2)?;
    branch_b.notify_vmgenid_fork(2)?;
    let mut tmp = [0u8; 32];
    let blocked_before_reseed = matches!(
        branch_a.read_entropy(10, &mut tmp),
        Err(VirtioRngError::ReseedRequiredAfterFork {
            expected_epoch: 2,
            reseeded_epoch: 1,
        })
    );
    let mut seed_a = [0u8; 32];
    let mut seed_b = [0u8; 32];
    let fresh = [0xC3u8; 32];
    branch_a.complete_reseed(&fresh, &[0x01u8; 16], &mut seed_a)?;
    branch_b.complete_reseed(&fresh, &[0x02u8; 16], &mut seed_b)?;
    let fork_epoch_blocks_read_until_reseed = blocked_before_reseed;

    let mut out_a = [0u8; 64];
    let mut out_b = [0u8; 64];
    branch_a.read_entropy(10, &mut out_a)?;
    branch_b.read_entropy(10, &mut out_b)?;
    let fork_branches_diverge_after_reseed = seed_a != seed_b && out_a != out_b;

    let mut throttled_dev = VirtioRngDevice::new(
        VirtioRngConfig {
            max_single_read_bytes: 128,
            burst_bytes: 128,
            refill_bytes_per_sec: 128,
        },
        seed,
        1,
    )?;
    let mut chunk = [0u8; 128];
    throttled_dev.read_entropy(0, &mut chunk)?;
    let flood_blocked = matches!(
        throttled_dev.read_entropy(100, &mut chunk),
        Err(VirtioRngError::RateLimitExceeded { .. })
    );
    throttled_dev.read_entropy(1_100, &mut chunk)?;
    let token_bucket_throttles_flood_and_refills = flood_blocked && throttled_dev.stats().1 == 1;

    let mut empty = [0u8; 0];
    let mut oversize = [0u8; MAX_SINGLE_READ_BYTES + 1];
    let oversize_zero_and_clock_rollback_rejected = throttled_dev.read_entropy(1_100, &mut empty)
        == Err(VirtioRngError::ZeroLengthRequest)
        && matches!(
            throttled_dev.read_entropy(1_100, &mut oversize),
            Err(VirtioRngError::RequestTooLarge { .. })
        )
        && matches!(
            throttled_dev.read_entropy(1_099, &mut chunk),
            Err(VirtioRngError::ClockRollback {
                now_ms: 1_099,
                last_ms: 1_100,
            })
        );

    let all_passed = header_codec_and_normal_read_ok
        && fork_epoch_blocks_read_until_reseed
        && fork_branches_diverge_after_reseed
        && token_bucket_throttles_flood_and_refills
        && oversize_zero_and_clock_rollback_rejected;

    Ok(VirtioRngReport {
        header_codec_and_normal_read_ok,
        fork_epoch_blocks_read_until_reseed,
        fork_branches_diverge_after_reseed,
        token_bucket_throttles_flood_and_refills,
        oversize_zero_and_clock_rollback_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_config_and_reseed_inputs() -> Result<(), VirtioRngError> {
        assert_eq!(
            VirtioRngDevice::new(VirtioRngConfig::default(), [0u8; 32], 1).err(),
            Some(VirtioRngError::InvalidConfig)
        );
        assert_eq!(
            VirtioRngDevice::new(
                VirtioRngConfig {
                    max_single_read_bytes: 0,
                    burst_bytes: 128,
                    refill_bytes_per_sec: 128,
                },
                [1u8; 32],
                1,
            )
            .err(),
            Some(VirtioRngError::InvalidConfig)
        );

        let mut dev = VirtioRngDevice::new(VirtioRngConfig::default(), [2u8; 32], 3)?;
        assert_eq!(
            dev.notify_vmgenid_fork(3),
            Err(VirtioRngError::VmGenIdNotAdvanced {
                current: 3,
                next: 3,
            })
        );
        let mut short_out = [0u8; 16];
        assert_eq!(
            dev.complete_reseed(&[3u8; 32], &[4u8; 16], &mut short_out),
            Err(VirtioRngError::InsufficientReseedEntropy {
                provided: 16,
                required: MIN_RESEED_BYTES,
            })
        );
        let mut full_out = [0u8; 32];
        assert_eq!(
            dev.complete_reseed(&[0u8; 32], &[4u8; 16], &mut full_out),
            Err(VirtioRngError::InvalidConfig)
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_headers() -> Result<(), VirtioRngError> {
        let dev = VirtioRngDevice::new(VirtioRngConfig::default(), [9u8; 32], 1)?;
        let raw = dev.encode_header();
        assert_eq!(decode_header(&raw[..8]), Err(VirtioRngError::InvalidHeader));
        let mut bad_magic = raw;
        bad_magic[0] = b'X';
        assert_eq!(
            decode_header(&bad_magic),
            Err(VirtioRngError::InvalidHeader)
        );
        let mut bad_ver = raw;
        bad_ver[4] = 2;
        assert_eq!(decode_header(&bad_ver), Err(VirtioRngError::InvalidHeader));
        let mut bad_id = raw;
        bad_id[6] = 9;
        assert_eq!(decode_header(&bad_id), Err(VirtioRngError::InvalidHeader));
        Ok(())
    }

    #[test]
    fn conformance_suite_passes() -> Result<(), VirtioRngError> {
        let report = run_virtio_rng_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
