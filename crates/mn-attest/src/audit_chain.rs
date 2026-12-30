//! Hash-chained `srx-audit.db` (`user_version = 1`) integrity verification model.

use crate::blake3::{blake3_hash, ct_eq_32};

/// Frozen SQLite `PRAGMA user_version` shared with `Tantrh/sharbh` (`srx-audit.db`).
pub const AUDIT_SCHEMA_USER_VERSION: u32 = 1;

/// Domain separator prefixed to every chained `BLAKE3` audit entry digest.
pub const AUDIT_CHAIN_DOMAIN_TAG: &[u8] = b"MN-AUDIT-CHAIN-V1";

/// Canonical extension key matching Sharbh `SRX-ASSURE-08` audit envelopes (`MN-ASSURE-06`).
pub const SRX_ASSURE_EXT_KEY: &str = "srx_assure_v1";

/// Exit code emitted when an attestation liveness detector is inert (`V-INV-04`).
pub const EXIT_DETECTOR_INERT: u8 = 1;

/// Outcome vocabulary aligned with Sharbh `"srx_assure_v1"` (`MN-ASSURE-06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssuranceOutcome {
    Pass,
    Hold,
    Deny,
    Exhausted,
    Inert,
}

impl AssuranceOutcome {
    /// Returns the canonical lowercase wire token for this outcome.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Hold => "hold",
            Self::Deny => "deny",
            Self::Exhausted => "exhausted",
            Self::Inert => "inert",
        }
    }
}

/// Structured `"srx_assure_v1"` audit record serialized inside frozen `srx-audit.db` v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssuranceAuditRecord {
    pub control_id: String,
    pub outcome: AssuranceOutcome,
    pub liveness_digest_hex: String,
}

impl AssuranceAuditRecord {
    /// Encodes the record into canonical key-sorted JCS JSON under `"srx_assure_v1"`.
    pub fn to_jcs_payload(&self) -> Result<String, AuditChainError> {
        let id_ok = !self.control_id.is_empty()
            && self.control_id.len() <= 64
            && self
                .control_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        let hex_ok = self.liveness_digest_hex.len() == 64
            && self
                .liveness_digest_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !id_ok || !hex_ok {
            return Err(AuditChainError::InvalidPayloadJson);
        }
        Ok(format!(
            "{{\"{SRX_ASSURE_EXT_KEY}\":{{\"control_id\":\"{}\",\"liveness_digest\":\"{}\",\"outcome\":\"{}\"}}}}",
            self.control_id,
            self.liveness_digest_hex,
            self.outcome.as_str(),
        ))
    }
}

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

    /// Appends a validated `"srx_assure_v1"` record without altering frozen `user_version = 1`.
    pub fn append_assurance_record(
        &mut self,
        kind: AuditEventKind,
        recorded_at_secs: u64,
        record: &AssuranceAuditRecord,
    ) -> Result<[u8; 32], AuditChainError> {
        let jcs = record.to_jcs_payload()?;
        self.append(kind, recorded_at_secs, jcs)
    }
}

/// Fail-closed error returned by [`run_attest_liveness_suite`] (`V-INV-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestLivenessError {
    DetectorInert {
        fixture: &'static str,
        reason: &'static str,
    },
    CleanTwinFalsePositive {
        fixture: &'static str,
        reason: &'static str,
    },
}

/// Outcome for one clean-twin and planted-positive attestation liveness fixture pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestLivenessFixture {
    pub fixture: &'static str,
    pub clean_twin_passed: bool,
    pub planted_positive_caught: bool,
}

/// Aggregate result for [`run_attest_liveness_suite`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestLivenessReport {
    pub fixtures: Vec<AttestLivenessFixture>,
    pub digest_hex: String,
    pub all_passed: bool,
}

fn eval_attest_pair(
    fixture: &'static str,
    clean_ok: bool,
    planted_caught: bool,
    clean_reason: &'static str,
    inert_reason: &'static str,
) -> Result<AttestLivenessFixture, AttestLivenessError> {
    if !clean_ok {
        return Err(AttestLivenessError::CleanTwinFalsePositive {
            fixture,
            reason: clean_reason,
        });
    }
    if !planted_caught {
        return Err(AttestLivenessError::DetectorInert {
            fixture,
            reason: inert_reason,
        });
    }
    Ok(AttestLivenessFixture {
        fixture,
        clean_twin_passed: true,
        planted_positive_caught: true,
    })
}

fn hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Runs five clean-twin and planted-positive attestation liveness pairs (`MN-ASSURE-06`).
pub fn run_attest_liveness_suite() -> Result<AttestLivenessReport, AttestLivenessError> {
    use crate::{
        AttestError, AttestWirePayload, QuoteBinding, compute_binding_digest,
        verify_attested_tlv_handshake, verify_quote,
    };
    use mn_abi::{AttestTier, HardwareTrustAttrs, MemSafety};

    let binding = QuoteBinding {
        verifier_nonce: [1u8; 32],
        peer_iroh_node_id: [2u8; 32],
        tls_exporter_key: [3u8; 32],
    };
    let digest = compute_binding_digest(&binding);
    let attrs = HardwareTrustAttrs {
        attest: AttestTier::ConfidentialRam,
        mem_safety: MemSafety::HardwareCap,
    };
    let relay = QuoteBinding {
        tls_exporter_key: [9u8; 32],
        ..binding
    };
    let mut fixtures = Vec::new();
    fixtures.push(eval_attest_pair(
        "quote-channel-binding",
        verify_quote(&binding, &digest, attrs, AttestTier::MeasuredBoot, true).is_ok(),
        verify_quote(&relay, &digest, attrs, AttestTier::MeasuredBoot, true)
            == Err(AttestError::BindingMismatch),
        "valid MN-ATTEST-V1 quote rejected",
        "Cuckoo relay binding mismatch accepted",
    )?);

    let downgraded = HardwareTrustAttrs {
        attest: AttestTier::MeasuredBoot,
        mem_safety: MemSafety::HardwareCap,
    };
    fixtures.push(eval_attest_pair(
        "tier-downgrade-ratchet",
        verify_quote(&binding, &digest, attrs, AttestTier::ConfidentialRam, true).is_ok(),
        verify_quote(
            &binding,
            &digest,
            downgraded,
            AttestTier::ConfidentialRam,
            true,
        ) == Err(AttestError::TierDowngradeRejected),
        "matching attestation tier rejected",
        "downgraded attestation tier accepted",
    )?);

    let frame = AttestWirePayload {
        report_data_blake3: digest,
        attest_tier: attrs.attest,
        mem_safety: attrs.mem_safety,
        schema_version: 1,
    }
    .encode_ext_tlv();
    fixtures.push(eval_attest_pair(
        "crl-epoch-rollback",
        verify_attested_tlv_handshake(
            &binding,
            &frame,
            attrs,
            AttestTier::MeasuredBoot,
            true,
            5,
            5,
        )
        .is_ok(),
        verify_attested_tlv_handshake(
            &binding,
            &frame,
            attrs,
            AttestTier::MeasuredBoot,
            true,
            4,
            5,
        ) == Err(AttestError::CrlEpochRollback { bundle: 4, min: 5 }),
        "fresh CRL epoch rejected",
        "rolled-back CRL epoch accepted",
    )?);

    let clean_chain = AuditHashChain::new(AUDIT_SCHEMA_USER_VERSION).and_then(|mut c| {
        let rec = AssuranceAuditRecord {
            control_id: "MN-ASSURE-06".to_owned(),
            outcome: AssuranceOutcome::Pass,
            liveness_digest_hex: "0".repeat(64),
        };
        c.append_assurance_record(AuditEventKind::AttestationVerified, 100, &rec)?;
        Ok(c)
    });
    let (chain_ok, tamper_caught) = match clean_chain {
        Ok(mut c) => {
            let ok = c.verify_chain() == Ok(1);
            if let Some(first) = c.entries.get_mut(0) {
                first.payload_jcs = "{\"srx_assure_v1\":{\"tampered\":true}}".to_owned();
            }
            let caught = c.verify_chain() == Err(AuditChainError::EntryDigestMismatch { seq: 1 });
            (ok, caught)
        }
        Err(_) => (false, false),
    };
    fixtures.push(eval_attest_pair(
        "audit-chain-tamper",
        chain_ok,
        tamper_caught,
        "clean srx_assure_v1 audit chain failed verify",
        "mutated srx_assure_v1 audit entry bypassed verify_chain",
    )?);

    let (spdm_ok, spdm_tamper_caught) = {
        use crate::spdm::{SpdmError, build_sample_spdm_fixture, verify_spdm_peripheral_admission};
        let (b, req_nonce, chain, resp, policy, crl) = build_sample_spdm_fixture();
        let clean_ok = resp
            .encode_wire()
            .and_then(|w| {
                verify_spdm_peripheral_admission(&w, &chain, &b, &req_nonce, &policy, &crl, 2_000)
            })
            .is_ok_and(|v| v.memory_admitted);
        let mut tampered = resp;
        tampered.blocks[1].value = b"gpu-fw-inert".to_vec();
        let caught = tampered
            .with_signature(&chain[2].pubkey_digest, &req_nonce)
            .encode_wire()
            .map(|w| {
                verify_spdm_peripheral_admission(&w, &chain, &b, &req_nonce, &policy, &crl, 2_000)
            })
            == Ok(Err(SpdmError::MeasurementDigestMismatch { index: 2 }));
        (clean_ok, caught)
    };
    fixtures.push(eval_attest_pair(
        "spdm-1-3-peripheral-measurements",
        spdm_ok,
        spdm_tamper_caught,
        "valid SPDM 1.3 peripheral admission rejected",
        "tampered SPDM 1.3 peripheral measurement accepted",
    )?);

    let mut preimage = String::new();
    for f in &fixtures {
        preimage.push_str(f.fixture);
        preimage.push(':');
        preimage.push(if f.clean_twin_passed { '1' } else { '0' });
        preimage.push(if f.planted_positive_caught { '1' } else { '0' });
        preimage.push('\n');
    }
    let digest_hex = hex_32(&blake3_hash(preimage.as_bytes()));
    let all_passed = fixtures
        .iter()
        .all(|f| f.clean_twin_passed && f.planted_positive_caught);
    Ok(AttestLivenessReport {
        fixtures,
        digest_hex,
        all_passed,
    })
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

    #[test]
    fn mn_assure_06_audit_chain_srx_assure_v1_and_liveness_suite() -> Result<(), AuditChainError> {
        assert_eq!(EXIT_DETECTOR_INERT, 1);
        let mut chain = AuditHashChain::new(AUDIT_SCHEMA_USER_VERSION)?;
        let rec = AssuranceAuditRecord {
            control_id: "MN-ASSURE-01".to_owned(),
            outcome: AssuranceOutcome::Pass,
            liveness_digest_hex: "a".repeat(64),
        };
        chain.append_assurance_record(AuditEventKind::AttestationVerified, 100, &rec)?;
        assert_eq!(chain.verify_chain()?, 1);
        assert!(chain.entries()[0].payload_jcs.contains(SRX_ASSURE_EXT_KEY));

        let bad = AssuranceAuditRecord {
            control_id: "bad id!".to_owned(),
            outcome: AssuranceOutcome::Inert,
            liveness_digest_hex: "short".to_owned(),
        };
        assert_eq!(
            bad.to_jcs_payload(),
            Err(AuditChainError::InvalidPayloadJson)
        );

        let report = run_attest_liveness_suite();
        assert!(report.is_ok());
        if let Ok(rep) = report {
            assert!(rep.all_passed);
            assert_eq!(rep.fixtures.len(), 5);
            assert_eq!(rep.digest_hex.len(), 64);
        }
        assert!(matches!(
            eval_attest_pair("syn", true, false, "fp", "inert"),
            Err(AttestLivenessError::DetectorInert { fixture: "syn", .. })
        ));
        Ok(())
    }
}
