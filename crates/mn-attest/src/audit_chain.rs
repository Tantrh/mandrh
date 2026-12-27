//! Hash-chained `srx-audit.db` (`user_version = 1`) integrity verification model.

use crate::blake3::{blake3_hash, ct_eq_32};

/// Frozen SQLite `PRAGMA user_version` shared with `SharbhDev/sharbh` (`srx-audit.db`).
pub const AUDIT_SCHEMA_USER_VERSION: u32 = 1;

/// Domain separator prefixed to every chained `BLAKE3` audit entry digest.
pub const AUDIT_CHAIN_DOMAIN_TAG: &[u8] = b"MN-AUDIT-CHAIN-V1";

/// Structured security events recorded in the frozen `srx-audit.db` chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuditEventKind {
    AttestationVerified = 1,
    BreakGlassAuthorized = 2,
    IntentPatchReplayed = 3,
    UkiSlotBlessed = 4,
    DriverVmQuarantined = 5,
}

/// Typed errors emitted by [`AuditHashChain`] verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditChainError {
    SchemaVersionFrozen(u32),
    InvalidPayloadJson,
    TimestampRegression { prev: u64, next: u64 },
    BrokenChainLink { seq: u64 },
    EntryDigestMismatch { seq: u64 },
}

/// One immutable hash-chained audit receipt entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub prev_blake3: [u8; 32],
    pub kind: AuditEventKind,
    pub recorded_at_secs: u64,
    pub payload_jcs: String,
    pub entry_blake3: [u8; 32],
}

/// Computes the canonical `BLAKE3` digest linking `seq`, `prev_blake3`, `kind`, time, and `JCS`.
pub fn compute_entry_blake3(
    seq: u64,
    prev_blake3: &[u8; 32],
    kind: AuditEventKind,
    recorded_at_secs: u64,
    payload_jcs: &str,
) -> [u8; 32] {
    let payload = payload_jcs.as_bytes();
    let mut buf = Vec::with_capacity(AUDIT_CHAIN_DOMAIN_TAG.len() + 8 + 32 + 1 + 8 + payload.len());
    buf.extend_from_slice(AUDIT_CHAIN_DOMAIN_TAG);
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(prev_blake3);
    buf.push(kind as u8);
    buf.extend_from_slice(&recorded_at_secs.to_le_bytes());
    buf.extend_from_slice(payload);
    blake3_hash(&buf)
}

fn validate_payload_jcs(payload: &str) -> Result<(), AuditChainError> {
    let trimmed = payload.trim();
    if trimmed.len() < 2
        || !trimmed.starts_with('{')
        || !trimmed.ends_with('}')
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(AuditChainError::InvalidPayloadJson);
    }
    Ok(())
}

/// Append-only `BLAKE3` hash chain mirroring frozen `srx-audit.db` (`user_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditHashChain {
    pub user_version: u32,
    entries: Vec<AuditEntry>,
}

impl AuditHashChain {
    /// Creates an empty hash chain; rejects any schema version other than `1`.
    pub fn new(user_version: u32) -> Result<Self, AuditChainError> {
        if user_version != AUDIT_SCHEMA_USER_VERSION {
            return Err(AuditChainError::SchemaVersionFrozen(user_version));
        }
        Ok(Self {
            user_version,
            entries: Vec::new(),
        })
    }

    /// Appends one canonical `JCS` event after checking payload syntax and monotonic time.
    pub fn append(
        &mut self,
        kind: AuditEventKind,
        recorded_at_secs: u64,
        payload_jcs: String,
    ) -> Result<[u8; 32], AuditChainError> {
        if self.user_version != AUDIT_SCHEMA_USER_VERSION {
            return Err(AuditChainError::SchemaVersionFrozen(self.user_version));
        }
        validate_payload_jcs(&payload_jcs)?;
        let (prev_blake3, seq) = if let Some(last) = self.entries.last() {
            if recorded_at_secs < last.recorded_at_secs {
                return Err(AuditChainError::TimestampRegression {
                    prev: last.recorded_at_secs,
                    next: recorded_at_secs,
                });
            }
            (last.entry_blake3, last.seq.saturating_add(1))
        } else {
            ([0u8; 32], 1)
        };
        let entry_blake3 =
            compute_entry_blake3(seq, &prev_blake3, kind, recorded_at_secs, &payload_jcs);
        self.entries.push(AuditEntry {
            seq,
            prev_blake3,
            kind,
            recorded_at_secs,
            payload_jcs,
            entry_blake3,
        });
        Ok(entry_blake3)
    }

    /// Verifies schema freeze, sequence continuity, `prev_blake3` linkage, and entry digests.
    pub fn verify_chain(&self) -> Result<usize, AuditChainError> {
        if self.user_version != AUDIT_SCHEMA_USER_VERSION {
            return Err(AuditChainError::SchemaVersionFrozen(self.user_version));
        }
        let mut expected_prev = [0u8; 32];
        for (idx, entry) in self.entries.iter().enumerate() {
            let expected_seq = (idx as u64).saturating_add(1);
            if entry.seq != expected_seq || !ct_eq_32(&entry.prev_blake3, &expected_prev) {
                return Err(AuditChainError::BrokenChainLink { seq: expected_seq });
            }
            let recomputed = compute_entry_blake3(
                entry.seq,
                &entry.prev_blake3,
                entry.kind,
                entry.recorded_at_secs,
                &entry.payload_jcs,
            );
            if !ct_eq_32(&entry.entry_blake3, &recomputed) {
                return Err(AuditChainError::EntryDigestMismatch { seq: entry.seq });
            }
            expected_prev = entry.entry_blake3;
        }
        Ok(self.entries.len())
    }

    /// Returns the immutable slice of recorded audit entries.
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
}

/// Measured conformance report covering frozen `srx-audit.db` hash-chain invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditChainConformanceReport {
    pub schema_freeze_enforced: bool,
    pub chain_verified: bool,
    pub timestamp_monotonic_enforced: bool,
    pub tamper_detected: bool,
    pub entries_verified: usize,
    pub all_passed: bool,
}

/// Executes deterministic `srx-audit.db` hash-chain conformance checks.
pub fn run_audit_chain_conformance() -> AuditChainConformanceReport {
    let schema_freeze_enforced =
        AuditHashChain::new(2) == Err(AuditChainError::SchemaVersionFrozen(2));
    let Ok(mut chain) = AuditHashChain::new(AUDIT_SCHEMA_USER_VERSION) else {
        return AuditChainConformanceReport {
            schema_freeze_enforced,
            chain_verified: false,
            timestamp_monotonic_enforced: false,
            tamper_detected: false,
            entries_verified: 0,
            all_passed: false,
        };
    };
    let a1 = chain
        .append(
            AuditEventKind::AttestationVerified,
            1_700_000_001,
            "{\"tier\":\"ConfidentialRam\"}".to_owned(),
        )
        .is_ok();
    let timestamp_monotonic_enforced = chain.append(
        AuditEventKind::UkiSlotBlessed,
        1_700_000_000,
        "{\"slot\":\"SlotB\"}".to_owned(),
    ) == Err(AuditChainError::TimestampRegression {
        prev: 1_700_000_001,
        next: 1_700_000_000,
    });
    let a2 = chain
        .append(
            AuditEventKind::IntentPatchReplayed,
            1_700_000_002,
            "{\"action\":39}".to_owned(),
        )
        .is_ok();
    let a3 = chain
        .append(
            AuditEventKind::UkiSlotBlessed,
            1_700_000_003,
            "{\"slot\":\"SlotB\"}".to_owned(),
        )
        .is_ok();

    let entries_verified = chain.verify_chain().unwrap_or(0);
    let chain_verified = a1 && a2 && a3 && entries_verified == 3;

    let mut tampered = chain;
    if let Some(mid) = tampered.entries.get_mut(1) {
        mid.payload_jcs = "{\"action\":40}".to_owned();
    }
    let tamper_detected =
        tampered.verify_chain() == Err(AuditChainError::EntryDigestMismatch { seq: 2 });

    let all_passed =
        schema_freeze_enforced && chain_verified && timestamp_monotonic_enforced && tamper_detected;

    AuditChainConformanceReport {
        schema_freeze_enforced,
        chain_verified,
        timestamp_monotonic_enforced,
        tamper_detected,
        entries_verified,
        all_passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_json_and_broken_links() -> Result<(), AuditChainError> {
        let mut chain = AuditHashChain::new(AUDIT_SCHEMA_USER_VERSION)?;
        assert_eq!(
            chain.append(
                AuditEventKind::AttestationVerified,
                1,
                "not-json".to_owned()
            ),
            Err(AuditChainError::InvalidPayloadJson)
        );
        assert_eq!(
            chain.append(
                AuditEventKind::AttestationVerified,
                1,
                "{\"a\":\n1}".to_owned()
            ),
            Err(AuditChainError::InvalidPayloadJson)
        );
        chain.append(
            AuditEventKind::BreakGlassAuthorized,
            10,
            "{\"scope\":\"inspect_logs\"}".to_owned(),
        )?;
        chain.append(
            AuditEventKind::DriverVmQuarantined,
            11,
            "{\"vm\":1}".to_owned(),
        )?;
        assert_eq!(chain.entries().len(), 2);
        assert_eq!(chain.verify_chain()?, 2);

        let mut broken = chain;
        if let Some(last) = broken.entries.get_mut(1) {
            last.prev_blake3[0] ^= 0x01;
        }
        assert_eq!(
            broken.verify_chain(),
            Err(AuditChainError::BrokenChainLink { seq: 2 })
        );
        assert!(run_audit_chain_conformance().all_passed);
        Ok(())
    }
}
