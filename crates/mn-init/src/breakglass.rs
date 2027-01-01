//! Offline break-glass policy. Break-glass stays off: no production verifier exists until the
//! `ML-DSA-65` verifier of `MN-2`.

use crate::InitError;
use crate::sha256::{ct_eq_32, sha256};

/// Domain separator prefixed to every canonical break-glass transcript.
pub const BREAKGLASS_DOMAIN_TAG: &[u8] = b"MN-BREAKGLASS-V1";

/// Required hybrid post-quantum signature algorithm identifier.
pub const BREAKGLASS_HYBRID_ALG: &str = "id-MLDSA65-Ed25519-SHA512";

/// Hard upper bound for a break-glass recovery session lifetime (15 minutes).
pub const MAX_BREAKGLASS_TTL_SECS: u64 = 900;

const MAX_DEVICE_ID_BYTES: usize = 128;

/// Narrow recovery actions permitted during break-glass (zero arbitrary root shell).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecoveryScope {
    InspectLogs = 1,
    ExportAuditDb = 2,
    ForceSlotRollback = 3,
}

impl RecoveryScope {
    /// Returns the canonical wire byte for this recovery scope.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the stable label for CLI and audit outputs.
    pub const fn label(self) -> &'static str {
        match self {
            Self::InspectLogs => "inspect_logs",
            Self::ExportAuditDb => "export_audit_db",
            Self::ForceSlotRollback => "force_slot_rollback",
        }
    }
}

/// Canonical challenge-response transcript signed offline by an operator key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassTranscript {
    pub device_id: String,
    pub hwrng_nonce: [u8; 32],
    pub tpm_counter: u64,
    pub scope: RecoveryScope,
    pub issued_at_secs: u64,
    pub ttl_secs: u64,
    pub key_epoch: u64,
}

impl BreakGlassTranscript {
    /// Encodes the transcript deterministically after validating `device_id` and `ttl_secs`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, InitError> {
        let id_bytes = self.device_id.as_bytes();
        if id_bytes.is_empty()
            || id_bytes.len() > MAX_DEVICE_ID_BYTES
            || !id_bytes
                .iter()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        {
            return Err(InitError::InvalidBreakGlassDeviceId);
        }
        if self.ttl_secs == 0 || self.ttl_secs > MAX_BREAKGLASS_TTL_SECS {
            return Err(InitError::InvalidBreakGlassTtl);
        }
        let id_len =
            u16::try_from(id_bytes.len()).map_err(|_| InitError::InvalidBreakGlassDeviceId)?;
        let mut out = Vec::with_capacity(BREAKGLASS_DOMAIN_TAG.len() + 2 + id_bytes.len() + 65);
        out.extend_from_slice(BREAKGLASS_DOMAIN_TAG);
        out.extend_from_slice(&id_len.to_le_bytes());
        out.extend_from_slice(id_bytes);
        out.extend_from_slice(&self.hwrng_nonce);
        out.extend_from_slice(&self.tpm_counter.to_le_bytes());
        out.push(self.scope.as_u8());
        out.extend_from_slice(&self.issued_at_secs.to_le_bytes());
        out.extend_from_slice(&self.ttl_secs.to_le_bytes());
        out.extend_from_slice(&self.key_epoch.to_le_bytes());
        Ok(out)
    }

    /// Computes the `SHA-256` digest of [`Self::canonical_bytes`].
    pub fn transcript_sha256(&self) -> Result<[u8; 32], InitError> {
        Ok(sha256(&self.canonical_bytes()?))
    }
}

/// Signed offline recovery envelope presented to Mandrh initramfs recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassEnvelope {
    pub algorithm: String,
    pub transcript: BreakGlassTranscript,
    pub signature: Vec<u8>,
}

/// Interface for the production hybrid verifier.
pub trait HybridSignatureVerifier {
    /// Verifies `signature` over `transcript_digest` for `algorithm`.
    fn verify(&self, algorithm: &str, transcript_digest: &[u8; 32], signature: &[u8]) -> bool;
}

/// Verifies algorithm, device ID, nonce, TPM counter, key epoch, TTL, and signature.
///
/// Without a `verifier`, an envelope that passes every policy guard is refused.
pub fn verify_breakglass_envelope(
    envelope: &BreakGlassEnvelope,
    expected_device_id: &str,
    expected_nonce: &[u8; 32],
    hw_tpm_counter: u64,
    min_key_epoch: u64,
    now_secs: u64,
    verifier: Option<&dyn HybridSignatureVerifier>,
) -> Result<RecoveryScope, InitError> {
    if envelope.algorithm != BREAKGLASS_HYBRID_ALG {
        return Err(InitError::InvalidBreakGlassAlgorithm);
    }
    let tx = &envelope.transcript;
    let digest = tx.transcript_sha256()?;
    if tx.device_id != expected_device_id {
        return Err(InitError::InvalidBreakGlassDeviceId);
    }
    if !ct_eq_32(&tx.hwrng_nonce, expected_nonce) || tx.tpm_counter != hw_tpm_counter {
        return Err(InitError::ChallengeMismatch);
    }
    if tx.key_epoch < min_key_epoch {
        return Err(InitError::RevokedKeyEpoch);
    }
    let expires_at = tx.issued_at_secs.saturating_add(tx.ttl_secs);
    if now_secs < tx.issued_at_secs || now_secs >= expires_at {
        return Err(InitError::ChallengeExpired);
    }
    let verifier = verifier.ok_or(InitError::BreakGlassDisabled)?;
    if !verifier.verify(&envelope.algorithm, &digest, &envelope.signature) {
        return Err(InitError::InvalidBreakGlassSignature);
    }
    Ok(tx.scope)
}

/// Measured conformance report covering offline break-glass transcript and policy guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakGlassConformanceReport {
    pub algorithm_enforced: bool,
    pub replay_rejected: bool,
    pub revoked_epoch_rejected: bool,
    pub ttl_enforced: bool,
    pub disabled_without_verifier: bool,
    pub all_passed: bool,
}

/// Executes the offline break-glass policy suite. It configures no verifier.
pub fn run_breakglass_conformance() -> Result<BreakGlassConformanceReport, InitError> {
    let nonce = [0x42u8; 32];
    let env = BreakGlassEnvelope {
        algorithm: BREAKGLASS_HYBRID_ALG.to_owned(),
        transcript: BreakGlassTranscript {
            device_id: "node-himalaya-01".to_owned(),
            hwrng_nonce: nonce,
            tpm_counter: 17,
            scope: RecoveryScope::ForceSlotRollback,
            issued_at_secs: 1_000,
            ttl_secs: 300,
            key_epoch: 5,
        },
        signature: Vec::new(),
    };
    let check = |env: &BreakGlassEnvelope, counter, min_epoch, now| {
        verify_breakglass_envelope(
            env,
            "node-himalaya-01",
            &nonce,
            counter,
            min_epoch,
            now,
            None,
        )
    };

    let mut bad_alg = env.clone();
    bad_alg.algorithm = "ed25519".to_owned();
    let algorithm_enforced =
        check(&bad_alg, 17, 5, 1_100) == Err(InitError::InvalidBreakGlassAlgorithm);
    let replay_rejected = check(&env, 18, 5, 1_100) == Err(InitError::ChallengeMismatch);
    let revoked_epoch_rejected = check(&env, 17, 6, 1_100) == Err(InitError::RevokedKeyEpoch);
    let ttl_enforced = check(&env, 17, 5, 1_300) == Err(InitError::ChallengeExpired);
    let disabled_without_verifier = check(&env, 17, 5, 1_100) == Err(InitError::BreakGlassDisabled);

    let all_passed = algorithm_enforced
        && replay_rejected
        && revoked_epoch_rejected
        && ttl_enforced
        && disabled_without_verifier;

    Ok(BreakGlassConformanceReport {
        algorithm_enforced,
        replay_rejected,
        revoked_epoch_rejected,
        ttl_enforced,
        disabled_without_verifier,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::hmac_sha256;

    /// Keyed `HMAC-SHA256` test verifier used strictly for offline conformance testing.
    #[derive(Debug, Clone, Copy)]
    pub struct DeterministicTestHybridVerifier<'a> {
        pub key: &'a [u8],
    }

    impl<'a> DeterministicTestHybridVerifier<'a> {
        /// Computes the deterministic test signature for `transcript_digest`.
        pub fn sign(&self, transcript_digest: &[u8; 32]) -> Vec<u8> {
            hmac_sha256(self.key, transcript_digest).to_vec()
        }
    }

    impl HybridSignatureVerifier for DeterministicTestHybridVerifier<'_> {
        fn verify(&self, algorithm: &str, transcript_digest: &[u8; 32], signature: &[u8]) -> bool {
            if algorithm != BREAKGLASS_HYBRID_ALG || signature.len() != 32 {
                return false;
            }
            let expected = hmac_sha256(self.key, transcript_digest);
            let mut actual = [0u8; 32];
            actual.copy_from_slice(signature);
            ct_eq_32(&expected, &actual)
        }
    }

    fn sample_envelope(
        scope: RecoveryScope,
        ttl_secs: u64,
        key: &[u8],
    ) -> Result<BreakGlassEnvelope, InitError> {
        let tx = BreakGlassTranscript {
            device_id: "node-01".to_owned(),
            hwrng_nonce: [7u8; 32],
            tpm_counter: 9,
            scope,
            issued_at_secs: 500,
            ttl_secs,
            key_epoch: 3,
        };
        let digest = tx.transcript_sha256()?;
        let verifier = DeterministicTestHybridVerifier { key };
        Ok(BreakGlassEnvelope {
            algorithm: BREAKGLASS_HYBRID_ALG.to_owned(),
            transcript: tx,
            signature: verifier.sign(&digest),
        })
    }

    #[test]
    fn accepts_all_narrow_recovery_scopes_and_conformance_passes() -> Result<(), InitError> {
        let verifier = DeterministicTestHybridVerifier { key: b"test-key" };
        for scope in [
            RecoveryScope::InspectLogs,
            RecoveryScope::ExportAuditDb,
            RecoveryScope::ForceSlotRollback,
        ] {
            let env = sample_envelope(scope, 120, b"test-key")?;
            assert_eq!(
                verify_breakglass_envelope(&env, "node-01", &[7u8; 32], 9, 3, 550, Some(&verifier)),
                Ok(scope)
            );
            assert!(!scope.label().is_empty());
        }
        let report = run_breakglass_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }

    #[test]
    fn rejects_invalid_device_id_ttl_nonce_epoch_and_signature() -> Result<(), InitError> {
        let verifier = DeterministicTestHybridVerifier { key: b"test-key" };
        let env = sample_envelope(RecoveryScope::InspectLogs, 120, b"test-key")?;

        assert_eq!(
            verify_breakglass_envelope(&env, "node-02", &[7u8; 32], 9, 3, 550, Some(&verifier)),
            Err(InitError::InvalidBreakGlassDeviceId)
        );
        assert_eq!(
            verify_breakglass_envelope(&env, "node-01", &[8u8; 32], 9, 3, 550, Some(&verifier)),
            Err(InitError::ChallengeMismatch)
        );
        assert_eq!(
            verify_breakglass_envelope(&env, "node-01", &[7u8; 32], 9, 4, 550, Some(&verifier)),
            Err(InitError::RevokedKeyEpoch)
        );
        assert_eq!(
            verify_breakglass_envelope(&env, "node-01", &[7u8; 32], 9, 3, 499, Some(&verifier)),
            Err(InitError::ChallengeExpired)
        );
        assert_eq!(
            verify_breakglass_envelope(&env, "node-01", &[7u8; 32], 9, 3, 620, Some(&verifier)),
            Err(InitError::ChallengeExpired)
        );

        let mut bad_tx = env.clone();
        bad_tx.transcript.device_id = "bad id".to_owned();
        assert_eq!(
            bad_tx.transcript.canonical_bytes(),
            Err(InitError::InvalidBreakGlassDeviceId)
        );
        bad_tx.transcript.device_id = "node-01".to_owned();
        bad_tx.transcript.ttl_secs = 0;
        assert_eq!(
            bad_tx.transcript.canonical_bytes(),
            Err(InitError::InvalidBreakGlassTtl)
        );
        bad_tx.transcript.ttl_secs = MAX_BREAKGLASS_TTL_SECS + 1;
        assert_eq!(
            bad_tx.transcript.canonical_bytes(),
            Err(InitError::InvalidBreakGlassTtl)
        );

        let wrong_verifier = DeterministicTestHybridVerifier { key: b"other" };
        assert_eq!(
            verify_breakglass_envelope(
                &env,
                "node-01",
                &[7u8; 32],
                9,
                3,
                550,
                Some(&wrong_verifier)
            ),
            Err(InitError::InvalidBreakGlassSignature)
        );
        Ok(())
    }

    #[test]
    fn stays_off_without_a_verifier() -> Result<(), InitError> {
        let env = sample_envelope(RecoveryScope::InspectLogs, 120, b"test-key")?;
        assert_eq!(
            verify_breakglass_envelope(&env, "node-01", &[7u8; 32], 9, 3, 550, None),
            Err(InitError::BreakGlassDisabled)
        );
        // Policy guards still report their own reason.
        assert_eq!(
            verify_breakglass_envelope(&env, "node-01", &[7u8; 32], 9, 4, 550, None),
            Err(InitError::RevokedKeyEpoch)
        );
        assert!(run_breakglass_conformance()?.disabled_without_verifier);
        Ok(())
    }
}
