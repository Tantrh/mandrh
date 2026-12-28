//! Bounded, TTL- and CRL-epoch-bound peer attestation quote verification cache (`MN-2`).

use crate::blake3::ct_eq_32;
use mn_abi::AttestTier;
use std::collections::BTreeMap;

/// Maximum number of cached peer quote records allowed in memory.
pub const MAX_CACHE_ENTRIES: usize = 64;

/// Maximum cache TTL in seconds (`1` hour).
pub const MAX_CACHE_TTL_SECS: u64 = 3_600;

/// Default cache TTL in seconds (`5` minutes).
pub const DEFAULT_CACHE_TTL_SECS: u64 = 300;

/// Wire magic bytes identifying a serialized `QuoteCacheHeader`.
pub const QCACHE_WIRE_MAGIC: [u8; 4] = *b"MNQC";

/// Wire format version for `QuoteCacheHeader`.
pub const QCACHE_WIRE_VERSION: u16 = 1;

/// Fixed byte width of an encoded `QuoteCacheHeader`.
pub const QCACHE_HEADER_BYTES: usize = 24;

/// Cached verified quote record bound to peer identity, channel digest, and CRL epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedPeerQuote {
    pub peer_node_id: [u8; 32],
    pub binding_digest: [u8; 32],
    pub verified_tier: AttestTier,
    pub crl_epoch: u64,
    pub verified_at_secs: u64,
    pub expires_at_secs: u64,
    pub hit_count: u64,
}

/// Configuration bounds for [`QuoteCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuoteCacheConfig {
    pub max_entries: usize,
    pub default_ttl_secs: u64,
}

impl Default for QuoteCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: MAX_CACHE_ENTRIES,
            default_ttl_secs: DEFAULT_CACHE_TTL_SECS,
        }
    }
}

/// Input parameters for inserting a freshly verified peer quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuoteCacheInsert {
    pub peer_node_id: [u8; 32],
    pub binding_digest: [u8; 32],
    pub verified_tier: AttestTier,
    pub crl_epoch: u64,
    pub now_secs: u64,
    pub ttl_secs: u64,
}

/// Typed errors emitted by [`QuoteCache`] operations and header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuoteCacheError {
    InvalidConfig,
    ClockRollback {
        now: u64,
        last: u64,
    },
    TtlExceeded {
        ttl: u64,
        max: u64,
    },
    StaleCrlEpoch {
        entry: u64,
        min: u64,
    },
    TierDowngradeRejected {
        cached: AttestTier,
        incoming: AttestTier,
    },
    PeerRevoked,
    BindingMismatch,
    InvalidHeader,
}

/// Result of querying [`QuoteCache::lookup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheLookupOutcome {
    Hit(CachedPeerQuote),
    Miss,
}

/// Compact snapshot header summarizing cache state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuoteCacheHeader {
    pub crl_epoch: u64,
    pub entry_count: u32,
    pub max_entries: u32,
}

/// Deterministic bounded quote cache with instant CRL/revocation invalidation.
#[derive(Debug, Clone)]
pub struct QuoteCache {
    cfg: QuoteCacheConfig,
    min_crl_epoch: u64,
    last_now_secs: u64,
    entries: BTreeMap<[u8; 32], CachedPeerQuote>,
    peer_min_tier: BTreeMap<[u8; 32], AttestTier>,
    revoked_peers: BTreeMap<[u8; 32], u64>,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl QuoteCache {
    /// Creates an empty quote cache after validating capacity and TTL bounds.
    pub fn new(cfg: QuoteCacheConfig) -> Result<Self, QuoteCacheError> {
        if cfg.max_entries == 0
            || cfg.max_entries > MAX_CACHE_ENTRIES
            || cfg.default_ttl_secs == 0
            || cfg.default_ttl_secs > MAX_CACHE_TTL_SECS
        {
            return Err(QuoteCacheError::InvalidConfig);
        }
        Ok(Self {
            cfg,
            min_crl_epoch: 0,
            last_now_secs: 0,
            entries: BTreeMap::new(),
            peer_min_tier: BTreeMap::new(),
            revoked_peers: BTreeMap::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
        })
    }

    /// Advances the cache monotonic clock and rejects backward steps.
    pub fn advance_clock(&mut self, now_secs: u64) -> Result<(), QuoteCacheError> {
        if now_secs < self.last_now_secs {
            return Err(QuoteCacheError::ClockRollback {
                now: now_secs,
                last: self.last_now_secs,
            });
        }
        self.last_now_secs = now_secs;
        Ok(())
    }

    /// Inserts a verified quote while enforcing TTL, CRL epoch, revocation, and tier ratchets.
    pub fn insert_verified(&mut self, entry: QuoteCacheInsert) -> Result<(), QuoteCacheError> {
        self.advance_clock(entry.now_secs)?;
        if entry.ttl_secs == 0 || entry.ttl_secs > MAX_CACHE_TTL_SECS {
            return Err(QuoteCacheError::TtlExceeded {
                ttl: entry.ttl_secs,
                max: MAX_CACHE_TTL_SECS,
            });
        }
        if entry.crl_epoch < self.min_crl_epoch {
            return Err(QuoteCacheError::StaleCrlEpoch {
                entry: entry.crl_epoch,
                min: self.min_crl_epoch,
            });
        }
        if self.revoked_peers.contains_key(&entry.peer_node_id) {
            self.entries.remove(&entry.peer_node_id);
            return Err(QuoteCacheError::PeerRevoked);
        }
        if let Some(&highest) = self.peer_min_tier.get(&entry.peer_node_id)
            && entry.verified_tier < highest
        {
            return Err(QuoteCacheError::TierDowngradeRejected {
                cached: highest,
                incoming: entry.verified_tier,
            });
        }

        self.purge_expired(entry.now_secs);

        if !self.entries.contains_key(&entry.peer_node_id)
            && self.entries.len() >= self.cfg.max_entries
            && let Some(victim_key) = self.earliest_expiry_key()
        {
            self.entries.remove(&victim_key);
            self.evictions = self.evictions.saturating_add(1);
        }

        let record = CachedPeerQuote {
            peer_node_id: entry.peer_node_id,
            binding_digest: entry.binding_digest,
            verified_tier: entry.verified_tier,
            crl_epoch: entry.crl_epoch,
            verified_at_secs: entry.now_secs,
            expires_at_secs: entry.now_secs.saturating_add(entry.ttl_secs),
            hit_count: 0,
        };
        self.entries.insert(entry.peer_node_id, record);
        let next_floor = self
            .peer_min_tier
            .get(&entry.peer_node_id)
            .copied()
            .map_or(entry.verified_tier, |prev| prev.max(entry.verified_tier));
        self.peer_min_tier.insert(entry.peer_node_id, next_floor);
        Ok(())
    }

    /// Looks up a cached peer quote with constant-time channel-binding verification.
    pub fn lookup(
        &mut self,
        peer_node_id: &[u8; 32],
        expected_binding_digest: &[u8; 32],
        required_min_tier: AttestTier,
        now_secs: u64,
    ) -> Result<CacheLookupOutcome, QuoteCacheError> {
        self.advance_clock(now_secs)?;
        if self.revoked_peers.contains_key(peer_node_id) {
            self.entries.remove(peer_node_id);
            return Err(QuoteCacheError::PeerRevoked);
        }
        let Some(existing) = self.entries.get(peer_node_id).copied() else {
            self.misses = self.misses.saturating_add(1);
            return Ok(CacheLookupOutcome::Miss);
        };
        if existing.expires_at_secs <= now_secs || existing.crl_epoch < self.min_crl_epoch {
            self.entries.remove(peer_node_id);
            self.misses = self.misses.saturating_add(1);
            return Ok(CacheLookupOutcome::Miss);
        }
        if !ct_eq_32(&existing.binding_digest, expected_binding_digest) {
            return Err(QuoteCacheError::BindingMismatch);
        }
        if existing.verified_tier < required_min_tier {
            return Err(QuoteCacheError::TierDowngradeRejected {
                cached: existing.verified_tier,
                incoming: required_min_tier,
            });
        }
        let mut updated = existing;
        updated.hit_count = updated.hit_count.saturating_add(1);
        self.entries.insert(*peer_node_id, updated);
        self.hits = self.hits.saturating_add(1);
        Ok(CacheLookupOutcome::Hit(updated))
    }

    /// Advances the minimum accepted CRL epoch and evicts all older cached records.
    pub fn advance_crl_epoch(&mut self, new_epoch: u64) -> Result<usize, QuoteCacheError> {
        if new_epoch < self.min_crl_epoch {
            return Err(QuoteCacheError::StaleCrlEpoch {
                entry: new_epoch,
                min: self.min_crl_epoch,
            });
        }
        self.min_crl_epoch = new_epoch;
        let before = self.entries.len();
        self.entries.retain(|_, v| v.crl_epoch >= new_epoch);
        let removed = before.saturating_sub(self.entries.len());
        self.evictions = self.evictions.saturating_add(removed as u64);
        Ok(removed)
    }

    /// Marks a peer revoked and immediately evicts its cached record if present.
    pub fn revoke_peer(&mut self, peer_node_id: [u8; 32], revoked_at_epoch: u64) -> bool {
        self.revoked_peers.insert(peer_node_id, revoked_at_epoch);
        self.entries.remove(&peer_node_id).is_some()
    }

    /// Encodes the compact `MNQC` snapshot header for this cache.
    pub fn encode_header(&self) -> [u8; QCACHE_HEADER_BYTES] {
        let mut out = [0u8; QCACHE_HEADER_BYTES];
        out[0..4].copy_from_slice(&QCACHE_WIRE_MAGIC);
        out[4..6].copy_from_slice(&QCACHE_WIRE_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&0u16.to_le_bytes());
        out[8..16].copy_from_slice(&self.min_crl_epoch.to_le_bytes());
        let count_u32 = self.entries.len() as u32;
        let max_u32 = self.cfg.max_entries as u32;
        out[16..20].copy_from_slice(&count_u32.to_le_bytes());
        out[20..24].copy_from_slice(&max_u32.to_le_bytes());
        out
    }

    /// Returns the number of currently resident entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Reports whether the cache holds zero entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `(hits, misses, evictions)` counters.
    pub const fn stats(&self) -> (u64, u64, u64) {
        (self.hits, self.misses, self.evictions)
    }

    fn purge_expired(&mut self, now_secs: u64) {
        let before = self.entries.len();
        self.entries.retain(|_, v| v.expires_at_secs > now_secs);
        let removed = before.saturating_sub(self.entries.len());
        self.evictions = self.evictions.saturating_add(removed as u64);
    }

    fn earliest_expiry_key(&self) -> Option<[u8; 32]> {
        self.entries
            .iter()
            .min_by_key(|(k, v)| (v.expires_at_secs, **k))
            .map(|(k, _)| *k)
    }
}

/// Decodes and validates a `24 B` `MNQC` snapshot header.
pub fn decode_header(bytes: &[u8]) -> Result<QuoteCacheHeader, QuoteCacheError> {
    if bytes.len() != QCACHE_HEADER_BYTES {
        return Err(QuoteCacheError::InvalidHeader);
    }
    if bytes[0..4] != QCACHE_WIRE_MAGIC {
        return Err(QuoteCacheError::InvalidHeader);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    if version != QCACHE_WIRE_VERSION || flags != 0 {
        return Err(QuoteCacheError::InvalidHeader);
    }
    let crl_epoch = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let entry_count = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let max_entries = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if max_entries == 0 || max_entries > MAX_CACHE_ENTRIES as u32 || entry_count > max_entries {
        return Err(QuoteCacheError::InvalidHeader);
    }
    Ok(QuoteCacheHeader {
        crl_epoch,
        entry_count,
        max_entries,
    })
}

/// Conformance report emitted by `mn qcache-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuoteCacheReport {
    pub insert_hit_and_ttl_expiry_ok: bool,
    pub clock_rollback_and_ttl_cap_rejected: bool,
    pub crl_epoch_advance_evicts_stale_entries: bool,
    pub peer_revocation_and_tier_ratchet_enforced: bool,
    pub deterministic_eviction_and_header_codec_ok: bool,
    pub all_passed: bool,
}

/// Runs the deterministic `MN-2` quote verification cache conformance suite.
pub fn run_quote_cache_conformance() -> Result<QuoteCacheReport, QuoteCacheError> {
    let mut cache = QuoteCache::new(QuoteCacheConfig {
        max_entries: 2,
        default_ttl_secs: DEFAULT_CACHE_TTL_SECS,
    })?;
    let p1 = [0x11u8; 32];
    let p2 = [0x22u8; 32];
    let p3 = [0x33u8; 32];
    let b1 = [0xA1u8; 32];
    let b2 = [0xA2u8; 32];
    let b3 = [0xA3u8; 32];

    cache.insert_verified(QuoteCacheInsert {
        peer_node_id: p1,
        binding_digest: b1,
        verified_tier: AttestTier::ConfidentialRam,
        crl_epoch: 5,
        now_secs: 100,
        ttl_secs: 60,
    })?;
    let hit = matches!(
        cache.lookup(&p1, &b1, AttestTier::MeasuredBoot, 159)?,
        CacheLookupOutcome::Hit(q) if q.hit_count == 1 && q.verified_tier == AttestTier::ConfidentialRam
    );
    let binding_err = matches!(
        cache.lookup(&p1, &b2, AttestTier::MeasuredBoot, 159),
        Err(QuoteCacheError::BindingMismatch)
    );
    let miss_expired = matches!(
        cache.lookup(&p1, &b1, AttestTier::MeasuredBoot, 160)?,
        CacheLookupOutcome::Miss
    );
    let insert_hit_and_ttl_expiry_ok = hit && binding_err && miss_expired;

    let clock_err = matches!(
        cache.lookup(&p1, &b1, AttestTier::MeasuredBoot, 159),
        Err(QuoteCacheError::ClockRollback {
            now: 159,
            last: 160
        })
    );
    let ttl_err = matches!(
        cache.insert_verified(QuoteCacheInsert {
            peer_node_id: p1,
            binding_digest: b1,
            verified_tier: AttestTier::ConfidentialRam,
            crl_epoch: 5,
            now_secs: 161,
            ttl_secs: MAX_CACHE_TTL_SECS + 1,
        }),
        Err(QuoteCacheError::TtlExceeded { .. })
    );
    let clock_rollback_and_ttl_cap_rejected = clock_err && ttl_err;

    cache.insert_verified(QuoteCacheInsert {
        peer_node_id: p2,
        binding_digest: b2,
        verified_tier: AttestTier::MeasuredBoot,
        crl_epoch: 5,
        now_secs: 170,
        ttl_secs: 300,
    })?;
    cache.insert_verified(QuoteCacheInsert {
        peer_node_id: p3,
        binding_digest: b3,
        verified_tier: AttestTier::MeasuredBoot,
        crl_epoch: 7,
        now_secs: 171,
        ttl_secs: 300,
    })?;
    let evicted_stale = cache.advance_crl_epoch(6)?;
    let stale_insert_blocked = matches!(
        cache.insert_verified(QuoteCacheInsert {
            peer_node_id: p2,
            binding_digest: b2,
            verified_tier: AttestTier::MeasuredBoot,
            crl_epoch: 5,
            now_secs: 172,
            ttl_secs: 60,
        }),
        Err(QuoteCacheError::StaleCrlEpoch { entry: 5, min: 6 })
    );
    let crl_epoch_advance_evicts_stale_entries = evicted_stale == 1 && stale_insert_blocked;

    let downgrade_blocked = matches!(
        cache.insert_verified(QuoteCacheInsert {
            peer_node_id: p1,
            binding_digest: b1,
            verified_tier: AttestTier::MeasuredBoot,
            crl_epoch: 7,
            now_secs: 173,
            ttl_secs: 60,
        }),
        Err(QuoteCacheError::TierDowngradeRejected {
            cached: AttestTier::ConfidentialRam,
            incoming: AttestTier::MeasuredBoot,
        })
    );
    let revoked_removed = cache.revoke_peer(p3, 7);
    let revoked_lookup = matches!(
        cache.lookup(&p3, &b3, AttestTier::MeasuredBoot, 174),
        Err(QuoteCacheError::PeerRevoked)
    );
    let peer_revocation_and_tier_ratchet_enforced =
        downgrade_blocked && revoked_removed && revoked_lookup;

    let mut evict_cache = QuoteCache::new(QuoteCacheConfig {
        max_entries: 2,
        default_ttl_secs: 120,
    })?;
    evict_cache.insert_verified(QuoteCacheInsert {
        peer_node_id: p1,
        binding_digest: b1,
        verified_tier: AttestTier::MeasuredBoot,
        crl_epoch: 2,
        now_secs: 10,
        ttl_secs: 100,
    })?;
    evict_cache.insert_verified(QuoteCacheInsert {
        peer_node_id: p2,
        binding_digest: b2,
        verified_tier: AttestTier::MeasuredBoot,
        crl_epoch: 2,
        now_secs: 10,
        ttl_secs: 200,
    })?;
    evict_cache.insert_verified(QuoteCacheInsert {
        peer_node_id: p3,
        binding_digest: b3,
        verified_tier: AttestTier::MeasuredBoot,
        crl_epoch: 2,
        now_secs: 10,
        ttl_secs: 300,
    })?;
    let hdr_bytes = evict_cache.encode_header();
    let hdr = decode_header(&hdr_bytes)?;
    let mut bad_hdr = hdr_bytes;
    bad_hdr[6] = 1;
    let deterministic_eviction_and_header_codec_ok = evict_cache.len() == 2
        && matches!(
            evict_cache.lookup(&p1, &b1, AttestTier::MeasuredBoot, 11)?,
            CacheLookupOutcome::Miss
        )
        && matches!(
            evict_cache.lookup(&p2, &b2, AttestTier::MeasuredBoot, 11)?,
            CacheLookupOutcome::Hit(_)
        )
        && hdr.crl_epoch == 0
        && hdr.entry_count == 2
        && hdr.max_entries == 2
        && decode_header(&bad_hdr) == Err(QuoteCacheError::InvalidHeader);

    let all_passed = insert_hit_and_ttl_expiry_ok
        && clock_rollback_and_ttl_cap_rejected
        && crl_epoch_advance_evicts_stale_entries
        && peer_revocation_and_tier_ratchet_enforced
        && deterministic_eviction_and_header_codec_ok;

    Ok(QuoteCacheReport {
        insert_hit_and_ttl_expiry_ok,
        clock_rollback_and_ttl_cap_rejected,
        crl_epoch_advance_evicts_stale_entries,
        peer_revocation_and_tier_ratchet_enforced,
        deterministic_eviction_and_header_codec_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_config_and_zero_ttl() {
        assert_eq!(
            QuoteCache::new(QuoteCacheConfig {
                max_entries: 0,
                default_ttl_secs: 60,
            })
            .err(),
            Some(QuoteCacheError::InvalidConfig)
        );
        assert_eq!(
            QuoteCache::new(QuoteCacheConfig {
                max_entries: MAX_CACHE_ENTRIES + 1,
                default_ttl_secs: 60,
            })
            .err(),
            Some(QuoteCacheError::InvalidConfig)
        );
        assert_eq!(
            QuoteCache::new(QuoteCacheConfig {
                max_entries: 4,
                default_ttl_secs: MAX_CACHE_TTL_SECS + 1,
            })
            .err(),
            Some(QuoteCacheError::InvalidConfig)
        );
    }

    #[test]
    fn rejects_crl_rollback_and_bad_headers() -> Result<(), QuoteCacheError> {
        let mut cache = QuoteCache::new(QuoteCacheConfig::default())?;
        assert_eq!(cache.advance_crl_epoch(4)?, 0);
        assert_eq!(
            cache.advance_crl_epoch(3),
            Err(QuoteCacheError::StaleCrlEpoch { entry: 3, min: 4 })
        );
        assert!(cache.is_empty());
        assert_eq!(cache.stats(), (0, 0, 0));

        assert_eq!(
            decode_header(&[0u8; 10]),
            Err(QuoteCacheError::InvalidHeader)
        );
        let mut bad_magic = cache.encode_header();
        bad_magic[0] = b'X';
        assert_eq!(
            decode_header(&bad_magic),
            Err(QuoteCacheError::InvalidHeader)
        );
        let mut bad_ver = cache.encode_header();
        bad_ver[4] = 9;
        assert_eq!(decode_header(&bad_ver), Err(QuoteCacheError::InvalidHeader));
        let mut bad_count = cache.encode_header();
        bad_count[16..20].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(
            decode_header(&bad_count),
            Err(QuoteCacheError::InvalidHeader)
        );
        Ok(())
    }

    #[test]
    fn conformance_suite_passes() -> Result<(), QuoteCacheError> {
        let report = run_quote_cache_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
