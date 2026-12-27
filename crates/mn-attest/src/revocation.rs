//! Pure-Rust offline monotonic CRL and key-epoch revocation registry (`MN-2.1`).

use crate::blake3::{blake3_hash, ct_eq_32};

/// Magic bytes identifying a Mandrh binary revocation list frame.
pub const CRL_MAGIC: [u8; 4] = *b"MNCR";

/// Frozen wire version for [`CrlRegistry`] frames.
pub const CRL_VERSION: u8 = 1;

/// Fixed byte width of the `MNCR` header: `magic(4)+ver(1)+crl_epoch(8)+min_key_epoch(8)+count(4)`.
pub const CRL_HEADER_BYTES: usize = 25;

/// Fixed byte width of one revoked-key entry: `key_digest(32)+revoked_at_epoch(8)+reason(1)`.
pub const CRL_ENTRY_BYTES: usize = 41;

/// Fixed byte width of the `BLAKE3` frame authentication trailer.
pub const CRL_TAG_BYTES: usize = 32;

/// Hard upper bound on revoked key entries per offline registry snapshot.
pub const MAX_REVOKED_KEYS: usize = 256;

const CRL_TAG_DOMAIN: &[u8] = b"MN-CRL-TAG-V1";

/// Reason recorded when a peer or collateral signing key is revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RevocationReason {
    Compromised = 1,
    Superseded = 2,
    HardwareRecall = 3,
    PolicyBan = 4,
}

impl RevocationReason {
    fn from_u8(byte: u8) -> Result<Self, CrlError> {
        match byte {
            1 => Ok(Self::Compromised),
            2 => Ok(Self::Superseded),
            3 => Ok(Self::HardwareRecall),
            4 => Ok(Self::PolicyBan),
            _ => Err(CrlError::InvalidReason),
        }
    }
}

/// One revoked signing-key entry stored in ascending `key_digest` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokedKeyEntry {
    pub key_digest: [u8; 32],
    pub revoked_at_epoch: u64,
    pub reason: RevocationReason,
}

/// Typed errors returned by monotonic CRL operations and binary frame decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrlError {
    MalformedFrame,
    InvalidMagicOrVersion,
    InvalidReason,
    EntryCountOverflow,
    EntriesUnsortedOrDuplicate,
    TagMismatch,
    EpochRollback,
    CapacityExceeded,
    KeyRevoked,
    KeyEpochTooOld,
}

fn compute_frame_tag(body: &[u8]) -> [u8; CRL_TAG_BYTES] {
    let mut buf = Vec::with_capacity(CRL_TAG_DOMAIN.len() + body.len());
    buf.extend_from_slice(CRL_TAG_DOMAIN);
    buf.extend_from_slice(body);
    blake3_hash(&buf)
}

/// Offline monotonic revocation registry tracking revoked keys and minimum key epochs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlRegistry {
    crl_epoch: u64,
    min_key_epoch: u64,
    entries: Vec<RevokedKeyEntry>,
}

impl CrlRegistry {
    /// Creates an empty CRL registry anchored at `crl_epoch` and `min_key_epoch`.
    pub fn new(crl_epoch: u64, min_key_epoch: u64) -> Self {
        Self {
            crl_epoch,
            min_key_epoch,
            entries: Vec::new(),
        }
    }

    /// Returns the monotonic CRL sequence epoch.
    pub const fn crl_epoch(&self) -> u64 {
        self.crl_epoch
    }

    /// Returns the monotonic minimum accepted signing-key epoch.
    pub const fn min_key_epoch(&self) -> u64 {
        self.min_key_epoch
    }

    /// Returns the number of revoked key entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when zero keys are currently revoked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the sorted slice of revoked entries.
    pub fn entries(&self) -> &[RevokedKeyEntry] {
        &self.entries
    }

    /// Revokes `key_digest` while keeping `entries` strictly sorted ascending by digest.
    pub fn revoke_key(
        &mut self,
        key_digest: [u8; 32],
        revoked_at_epoch: u64,
        reason: RevocationReason,
    ) -> Result<(), CrlError> {
        match self
            .entries
            .binary_search_by(|entry| entry.key_digest.cmp(&key_digest))
        {
            Ok(idx) => {
                // Keep the earliest recorded revocation epoch for monotonicity.
                if revoked_at_epoch < self.entries[idx].revoked_at_epoch {
                    self.entries[idx].revoked_at_epoch = revoked_at_epoch;
                }
                Ok(())
            }
            Err(insert_idx) => {
                if self.entries.len() >= MAX_REVOKED_KEYS {
                    return Err(CrlError::CapacityExceeded);
                }
                self.entries.insert(
                    insert_idx,
                    RevokedKeyEntry {
                        key_digest,
                        revoked_at_epoch,
                        reason,
                    },
                );
                Ok(())
            }
        }
    }

    /// Advances `min_key_epoch` monotonically upward, rejecting any rollback.
    pub fn ratchet_min_key_epoch(&mut self, next_min_epoch: u64) -> Result<(), CrlError> {
        if next_min_epoch < self.min_key_epoch {
            return Err(CrlError::EpochRollback);
        }
        self.min_key_epoch = next_min_epoch;
        Ok(())
    }

    /// Verifies that `key_digest` is not revoked (constant-time scan) and meets `min_key_epoch`.
    pub fn check_key_allowed(&self, key_digest: &[u8; 32], key_epoch: u64) -> Result<(), CrlError> {
        let mut matched = 0u8;
        for entry in &self.entries {
            if ct_eq_32(&entry.key_digest, key_digest) {
                matched |= 1;
            }
        }
        if matched != 0 {
            return Err(CrlError::KeyRevoked);
        }
        if key_epoch < self.min_key_epoch {
            return Err(CrlError::KeyEpochTooOld);
        }
        Ok(())
    }

    /// Merges `update` as a monotonic union, rejecting CRL epoch rollbacks and overflow.
    pub fn merge_update(&mut self, update: &Self) -> Result<(), CrlError> {
        if update.crl_epoch < self.crl_epoch {
            return Err(CrlError::EpochRollback);
        }
        let mut merged: Vec<RevokedKeyEntry> =
            Vec::with_capacity(self.entries.len().saturating_add(update.entries.len()));
        let mut i = 0usize;
        let mut j = 0usize;
        while i < self.entries.len() && j < update.entries.len() {
            let next = match self.entries[i]
                .key_digest
                .cmp(&update.entries[j].key_digest)
            {
                std::cmp::Ordering::Less => {
                    let item = self.entries[i];
                    i += 1;
                    item
                }
                std::cmp::Ordering::Greater => {
                    let item = update.entries[j];
                    j += 1;
                    item
                }
                std::cmp::Ordering::Equal => {
                    let a = self.entries[i];
                    let b = update.entries[j];
                    i += 1;
                    j += 1;
                    RevokedKeyEntry {
                        key_digest: a.key_digest,
                        revoked_at_epoch: a.revoked_at_epoch.min(b.revoked_at_epoch),
                        reason: a.reason,
                    }
                }
            };
            if merged.len() >= MAX_REVOKED_KEYS {
                return Err(CrlError::CapacityExceeded);
            }
            merged.push(next);
        }
        while i < self.entries.len() {
            if merged.len() >= MAX_REVOKED_KEYS {
                return Err(CrlError::CapacityExceeded);
            }
            merged.push(self.entries[i]);
            i += 1;
        }
        while j < update.entries.len() {
            if merged.len() >= MAX_REVOKED_KEYS {
                return Err(CrlError::CapacityExceeded);
            }
            merged.push(update.entries[j]);
            j += 1;
        }

        self.crl_epoch = update.crl_epoch;
        self.min_key_epoch = self.min_key_epoch.max(update.min_key_epoch);
        self.entries = merged;
        Ok(())
    }

    /// Encodes the registry as an authenticated `MNCR` binary frame with trailing `BLAKE3` tag.
    pub fn encode_frame(&self) -> Vec<u8> {
        let entry_count = self.entries.len() as u32;
        let body_len = CRL_HEADER_BYTES + self.entries.len() * CRL_ENTRY_BYTES;
        let mut out = Vec::with_capacity(body_len + CRL_TAG_BYTES);
        out.extend_from_slice(&CRL_MAGIC);
        out.push(CRL_VERSION);
        out.extend_from_slice(&self.crl_epoch.to_le_bytes());
        out.extend_from_slice(&self.min_key_epoch.to_le_bytes());
        out.extend_from_slice(&entry_count.to_le_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.key_digest);
            out.extend_from_slice(&entry.revoked_at_epoch.to_le_bytes());
            out.push(entry.reason as u8);
        }
        let tag = compute_frame_tag(&out);
        out.extend_from_slice(&tag);
        out
    }

    /// Decodes and validates an authenticated `MNCR` binary frame.
    pub fn decode_frame(bytes: &[u8]) -> Result<Self, CrlError> {
        if bytes.len() < CRL_HEADER_BYTES + CRL_TAG_BYTES {
            return Err(CrlError::MalformedFrame);
        }
        if bytes[0..4] != CRL_MAGIC || bytes[4] != CRL_VERSION {
            return Err(CrlError::InvalidMagicOrVersion);
        }
        let crl_epoch = u64::from_le_bytes([
            bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12],
        ]);
        let min_key_epoch = u64::from_le_bytes([
            bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19], bytes[20],
        ]);
        let count_u32 = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
        let count = usize::try_from(count_u32).map_err(|_| CrlError::EntryCountOverflow)?;
        if count > MAX_REVOKED_KEYS {
            return Err(CrlError::EntryCountOverflow);
        }
        let entries_len = count
            .checked_mul(CRL_ENTRY_BYTES)
            .ok_or(CrlError::MalformedFrame)?;
        let body_len = CRL_HEADER_BYTES
            .checked_add(entries_len)
            .ok_or(CrlError::MalformedFrame)?;
        let expected_len = body_len
            .checked_add(CRL_TAG_BYTES)
            .ok_or(CrlError::MalformedFrame)?;
        if bytes.len() != expected_len {
            return Err(CrlError::MalformedFrame);
        }

        let body = &bytes[..body_len];
        let mut received_tag = [0u8; CRL_TAG_BYTES];
        received_tag.copy_from_slice(&bytes[body_len..]);
        let expected_tag = compute_frame_tag(body);
        if !ct_eq_32(&expected_tag, &received_tag) {
            return Err(CrlError::TagMismatch);
        }

        let mut entries = Vec::with_capacity(count);
        let (chunks, remainder) = body[CRL_HEADER_BYTES..].as_chunks::<CRL_ENTRY_BYTES>();
        if !remainder.is_empty() || chunks.len() != count {
            return Err(CrlError::MalformedFrame);
        }
        let mut prev_key: Option<[u8; 32]> = None;
        for chunk in chunks {
            let mut key_digest = [0u8; 32];
            key_digest.copy_from_slice(&chunk[0..32]);
            if let Some(prev) = prev_key
                && key_digest <= prev
            {
                return Err(CrlError::EntriesUnsortedOrDuplicate);
            }
            prev_key = Some(key_digest);
            let revoked_at_epoch = u64::from_le_bytes([
                chunk[32], chunk[33], chunk[34], chunk[35], chunk[36], chunk[37], chunk[38],
                chunk[39],
            ]);
            let reason = RevocationReason::from_u8(chunk[40])?;
            entries.push(RevokedKeyEntry {
                key_digest,
                revoked_at_epoch,
                reason,
            });
        }

        Ok(Self {
            crl_epoch,
            min_key_epoch,
            entries,
        })
    }
}

/// Deterministic conformance report for offline monotonic CRL and key-epoch enforcement (`MN-2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrlConformanceReport {
    pub round_trip_ok: bool,
    pub rollback_rejected: bool,
    pub revoked_key_rejected: bool,
    pub stale_epoch_rejected: bool,
    pub monotonic_union_ok: bool,
    pub tamper_and_order_rejected: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `MN-2.1` offline CRL conformance suite.
pub fn run_crl_conformance() -> Result<CrlConformanceReport, CrlError> {
    let key_a = blake3_hash(b"mandrh-key-a");
    let key_b = blake3_hash(b"mandrh-key-b");
    let key_c = blake3_hash(b"mandrh-key-c");

    let mut base = CrlRegistry::new(10, 5);
    base.revoke_key(key_b, 3, RevocationReason::Superseded)?;
    base.revoke_key(key_a, 4, RevocationReason::Compromised)?;

    let frame = base.encode_frame();
    let decoded = CrlRegistry::decode_frame(&frame)?;
    let round_trip_ok = decoded == base;

    let revoked_key_rejected = decoded.check_key_allowed(&key_a, 9) == Err(CrlError::KeyRevoked);
    let stale_epoch_rejected = decoded.check_key_allowed(&key_c, 4)
        == Err(CrlError::KeyEpochTooOld)
        && decoded.check_key_allowed(&key_c, 5).is_ok();

    let mut older = CrlRegistry::new(9, 12);
    older.revoke_key(key_c, 8, RevocationReason::PolicyBan)?;
    let rollback_rejected = decoded.clone().merge_update(&older) == Err(CrlError::EpochRollback)
        && decoded.clone().ratchet_min_key_epoch(4) == Err(CrlError::EpochRollback);

    let mut newer = CrlRegistry::new(12, 3);
    newer.revoke_key(key_c, 9, RevocationReason::HardwareRecall)?;
    let mut merged = decoded;
    merged.merge_update(&newer)?;
    let monotonic_union_ok = merged.crl_epoch() == 12
        && merged.min_key_epoch() == 5
        && merged.len() == 3
        && merged.check_key_allowed(&key_a, 10) == Err(CrlError::KeyRevoked)
        && merged.check_key_allowed(&key_c, 10) == Err(CrlError::KeyRevoked);

    let mut tampered = frame.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    let unsorted_err = {
        let mut body = Vec::with_capacity(CRL_HEADER_BYTES + 2 * CRL_ENTRY_BYTES);
        body.extend_from_slice(&CRL_MAGIC);
        body.push(CRL_VERSION);
        body.extend_from_slice(&1u64.to_le_bytes());
        body.extend_from_slice(&1u64.to_le_bytes());
        body.extend_from_slice(&2u32.to_le_bytes());
        let high = [0xFFu8; 32];
        let low = [0x01u8; 32];
        body.extend_from_slice(&high);
        body.extend_from_slice(&1u64.to_le_bytes());
        body.push(RevocationReason::Compromised as u8);
        body.extend_from_slice(&low);
        body.extend_from_slice(&1u64.to_le_bytes());
        body.push(RevocationReason::Compromised as u8);
        let tag = compute_frame_tag(&body);
        body.extend_from_slice(&tag);
        CrlRegistry::decode_frame(&body)
    };
    let tamper_and_order_rejected = CrlRegistry::decode_frame(&tampered)
        == Err(CrlError::TagMismatch)
        && unsorted_err == Err(CrlError::EntriesUnsortedOrDuplicate);

    let all_passed = round_trip_ok
        && rollback_rejected
        && revoked_key_rejected
        && stale_epoch_rejected
        && monotonic_union_ok
        && tamper_and_order_rejected;

    Ok(CrlConformanceReport {
        round_trip_ok,
        rollback_rejected,
        revoked_key_rejected,
        stale_epoch_rejected,
        monotonic_union_ok,
        tamper_and_order_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_signed_raw_frame(
        crl_epoch: u64,
        min_key_epoch: u64,
        entries: &[RevokedKeyEntry],
    ) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(CRL_HEADER_BYTES + entries.len() * CRL_ENTRY_BYTES + CRL_TAG_BYTES);
        out.extend_from_slice(&CRL_MAGIC);
        out.push(CRL_VERSION);
        out.extend_from_slice(&crl_epoch.to_le_bytes());
        out.extend_from_slice(&min_key_epoch.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for entry in entries {
            out.extend_from_slice(&entry.key_digest);
            out.extend_from_slice(&entry.revoked_at_epoch.to_le_bytes());
            out.push(entry.reason as u8);
        }
        let tag = compute_frame_tag(&out);
        out.extend_from_slice(&tag);
        out
    }

    #[test]
    fn frame_round_trips_and_rejects_tamper_magic_and_unsorted_keys() -> Result<(), CrlError> {
        let mut reg = CrlRegistry::new(7, 2);
        reg.revoke_key([0x22u8; 32], 5, RevocationReason::HardwareRecall)?;
        reg.revoke_key([0x11u8; 32], 4, RevocationReason::Compromised)?;
        let frame = reg.encode_frame();
        assert_eq!(CrlRegistry::decode_frame(&frame)?, reg);

        let mut bad_magic = frame.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            CrlRegistry::decode_frame(&bad_magic),
            Err(CrlError::InvalidMagicOrVersion)
        );

        let mut bad_tag = frame;
        bad_tag[CRL_HEADER_BYTES + 10] ^= 0x80;
        assert_eq!(
            CrlRegistry::decode_frame(&bad_tag),
            Err(CrlError::TagMismatch)
        );

        let duplicate_frame = build_signed_raw_frame(
            1,
            1,
            &[
                RevokedKeyEntry {
                    key_digest: [0x33u8; 32],
                    revoked_at_epoch: 1,
                    reason: RevocationReason::PolicyBan,
                },
                RevokedKeyEntry {
                    key_digest: [0x33u8; 32],
                    revoked_at_epoch: 2,
                    reason: RevocationReason::Superseded,
                },
            ],
        );
        assert_eq!(
            CrlRegistry::decode_frame(&duplicate_frame),
            Err(CrlError::EntriesUnsortedOrDuplicate)
        );
        Ok(())
    }

    #[test]
    fn merge_is_monotonic_union_and_rejects_rollback() -> Result<(), CrlError> {
        let mut a = CrlRegistry::new(5, 3);
        a.revoke_key([0xAAu8; 32], 4, RevocationReason::Compromised)?;
        let mut b = CrlRegistry::new(8, 2);
        b.revoke_key([0xAAu8; 32], 2, RevocationReason::Superseded)?;
        b.revoke_key([0xBBu8; 32], 7, RevocationReason::PolicyBan)?;

        a.merge_update(&b)?;
        assert_eq!(a.crl_epoch(), 8);
        assert_eq!(a.min_key_epoch(), 3);
        assert_eq!(a.len(), 2);
        assert_eq!(a.entries()[0].revoked_at_epoch, 2);

        let older = CrlRegistry::new(7, 9);
        assert_eq!(a.merge_update(&older), Err(CrlError::EpochRollback));
        assert_eq!(a.crl_epoch(), 8);
        assert_eq!(a.min_key_epoch(), 3);
        Ok(())
    }

    #[test]
    fn capacity_limit_is_enforced_without_mutation() -> Result<(), CrlError> {
        let mut reg = CrlRegistry::new(1, 0);
        for i in 0..MAX_REVOKED_KEYS {
            let mut key = [0u8; 32];
            key[0] = (i >> 8) as u8;
            key[1] = (i & 0xFF) as u8;
            reg.revoke_key(key, 1, RevocationReason::Superseded)?;
        }
        assert_eq!(reg.len(), MAX_REVOKED_KEYS);
        assert_eq!(
            reg.revoke_key([0xFFu8; 32], 2, RevocationReason::PolicyBan),
            Err(CrlError::CapacityExceeded)
        );
        assert_eq!(reg.len(), MAX_REVOKED_KEYS);
        Ok(())
    }

    #[test]
    fn crl_conformance_passes() -> Result<(), CrlError> {
        let report = run_crl_conformance()?;
        assert!(report.all_passed);
        assert!(report.round_trip_ok);
        assert!(report.rollback_rejected);
        assert!(report.revoked_key_rejected);
        assert!(report.stale_epoch_rejected);
        assert!(report.monotonic_union_ok);
        assert!(report.tamper_and_order_rejected);
        Ok(())
    }
}
