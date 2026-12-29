//! Two-class migration state machine (Homogeneous Warm MicroVM vs Heterogeneous Semantic Checkpoint).

use crate::blake3::{blake3_hash, ct_eq_32};
use crate::{
    HostIsa, MAX_SEMANTIC_FRONTIER_BYTES, MigrationClass, QuoteBinding, select_migration_class,
    validate_semantic_frontier, verify_quote,
};
use mn_abi::{AttestTier, HardwareTrustAttrs};

const KCOMP_REWRAP_DOMAIN: &[u8] = b"MN-KCOMP-REWRAP-V1";

/// Typed errors emitted by two-class migration state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationError {
    ClassMismatch,
    InvalidPhaseTransition,
    BasePrefetchDigestMismatch,
    EmptyDeltaStream,
    DestinationQuoteRejected,
    OriginKeyNotZeroized,
    TurnNotQuiesced,
    FrontierExceedsCap { len: usize, max: usize },
    DiffDigestMismatch,
}

/// Ordered state transitions for homogeneous warm microVM migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarmPhase {
    Init,
    BasePrefetched,
    DeltaStreamed,
    DestinationAttested,
    KeyRewrapped,
    OriginZeroized,
    Completed,
}

/// State machine enforcing destination attestation before `K_comp` re-wrap and origin zeroize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmMigrationSession {
    pub phase: WarmPhase,
    pub src: HostIsa,
    pub dst: HostIsa,
    origin_k_comp: [u8; 32],
    pub delta_blake3: Option<[u8; 32]>,
    pub attested_tier: Option<AttestTier>,
}

impl WarmMigrationSession {
    /// Starts a warm migration session; rejects cross-ISA or unpinned CPU template pairs.
    pub fn new(
        src: HostIsa,
        dst: HostIsa,
        cpu_template_pinned: bool,
        origin_k_comp: [u8; 32],
    ) -> Result<Self, MigrationError> {
        if select_migration_class(src, dst, cpu_template_pinned)
            != MigrationClass::HomogeneousWarmMicroVm
        {
            return Err(MigrationError::ClassMismatch);
        }
        Ok(Self {
            phase: WarmPhase::Init,
            src,
            dst,
            origin_k_comp,
            delta_blake3: None,
            attested_tier: None,
        })
    }

    /// Verifies the prefetched base image digest against `expected_base_blake3`.
    pub fn prefetch_base(
        &mut self,
        expected_base_blake3: [u8; 32],
        base_bytes: &[u8],
    ) -> Result<(), MigrationError> {
        if self.phase != WarmPhase::Init {
            return Err(MigrationError::InvalidPhaseTransition);
        }
        let actual = blake3_hash(base_bytes);
        if !ct_eq_32(&actual, &expected_base_blake3) {
            return Err(MigrationError::BasePrefetchDigestMismatch);
        }
        self.phase = WarmPhase::BasePrefetched;
        Ok(())
    }

    /// Streams non-empty dirty memory/storage delta bytes and records their `BLAKE3` digest.
    pub fn stream_dirty_delta(&mut self, delta_bytes: &[u8]) -> Result<[u8; 32], MigrationError> {
        if self.phase != WarmPhase::BasePrefetched {
            return Err(MigrationError::InvalidPhaseTransition);
        }
        if delta_bytes.is_empty() {
            return Err(MigrationError::EmptyDeltaStream);
        }
        let digest = blake3_hash(delta_bytes);
        self.delta_blake3 = Some(digest);
        self.phase = WarmPhase::DeltaStreamed;
        Ok(digest)
    }

    /// Verifies the destination node's channel-bound quote before allowing key re-wrap.
    pub fn verify_destination_quote(
        &mut self,
        binding: &QuoteBinding,
        reported_digest: &[u8; 32],
        attrs: HardwareTrustAttrs,
        min_tier: AttestTier,
        require_hw_cap: bool,
    ) -> Result<AttestTier, MigrationError> {
        if self.phase != WarmPhase::DeltaStreamed {
            return Err(MigrationError::InvalidPhaseTransition);
        }
        let tier = verify_quote(binding, reported_digest, attrs, min_tier, require_hw_cap)
            .map_err(|_| MigrationError::DestinationQuoteRejected)?;
        self.attested_tier = Some(tier);
        self.phase = WarmPhase::DestinationAttested;
        Ok(tier)
    }

    /// Re-wraps the compartment key strictly after destination attestation completes.
    pub fn rewrap_compartment_key(
        &mut self,
        dst_wrap_key: &[u8; 32],
    ) -> Result<[u8; 32], MigrationError> {
        if self.phase != WarmPhase::DestinationAttested {
            return Err(MigrationError::InvalidPhaseTransition);
        }
        let mut buf = [0u8; 18 + 32 + 32];
        buf[0..18].copy_from_slice(KCOMP_REWRAP_DOMAIN);
        buf[18..50].copy_from_slice(dst_wrap_key);
        buf[50..82].copy_from_slice(&self.origin_k_comp);
        let wrapped = blake3_hash(&buf);
        self.phase = WarmPhase::KeyRewrapped;
        Ok(wrapped)
    }

    /// Zeroizes the origin compartment key copy after re-wrap succeeds.
    pub fn zeroize_origin_key(&mut self) -> Result<(), MigrationError> {
        if self.phase != WarmPhase::KeyRewrapped {
            return Err(MigrationError::InvalidPhaseTransition);
        }
        self.origin_k_comp = [0u8; 32];
        self.phase = WarmPhase::OriginZeroized;
        Ok(())
    }

    /// Completes migration only after origin key material is verified zeroized.
    pub fn complete(&mut self) -> Result<(), MigrationError> {
        if self.phase != WarmPhase::OriginZeroized {
            return Err(MigrationError::InvalidPhaseTransition);
        }
        if self.origin_k_comp != [0u8; 32] {
            return Err(MigrationError::OriginKeyNotZeroized);
        }
        self.phase = WarmPhase::Completed;
        Ok(())
    }

    /// Reports whether the origin compartment key buffer contains only zeros.
    pub fn origin_key_is_zeroized(&self) -> bool {
        self.origin_k_comp == [0u8; 32]
    }
}

/// Verified receipt emitted for a cross-ISA semantic checkpoint migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemanticReceipt {
    pub diff_blake3: [u8; 32],
    pub frontier_bytes: usize,
    pub src: HostIsa,
    pub dst: HostIsa,
}

/// Builds a validated heterogeneous semantic checkpoint receipt (`< 10 KiB` frontier).
pub fn build_semantic_checkpoint(
    src: HostIsa,
    dst: HostIsa,
    turn_quiesced: bool,
    diff_bytes: &[u8],
    expected_diff_blake3: [u8; 32],
    token_frontier: &[u8],
) -> Result<SemanticReceipt, MigrationError> {
    if select_migration_class(src, dst, false) != MigrationClass::HeterogeneousSemanticCheckpoint {
        return Err(MigrationError::ClassMismatch);
    }
    if !turn_quiesced {
        return Err(MigrationError::TurnNotQuiesced);
    }
    let actual = blake3_hash(diff_bytes);
    if !ct_eq_32(&actual, &expected_diff_blake3) {
        return Err(MigrationError::DiffDigestMismatch);
    }
    validate_semantic_frontier(token_frontier.len()).map_err(|_| {
        MigrationError::FrontierExceedsCap {
            len: token_frontier.len(),
            max: MAX_SEMANTIC_FRONTIER_BYTES,
        }
    })?;
    Ok(SemanticReceipt {
        diff_blake3: actual,
        frontier_bytes: token_frontier.len(),
        src,
        dst,
    })
}

/// Measured conformance report covering both migration classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationConformanceReport {
    pub warm_class_enforced: bool,
    pub rewrap_before_attest_blocked: bool,
    pub origin_key_zeroized: bool,
    pub semantic_frontier_cap_enforced: bool,
    pub all_passed: bool,
}

/// Executes deterministic two-class migration state-machine conformance checks.
pub fn run_migration_conformance() -> MigrationConformanceReport {
    let warm_class_enforced =
        WarmMigrationSession::new(HostIsa::X86_64, HostIsa::Arm64, true, [0xAA; 32])
            == Err(MigrationError::ClassMismatch);
    let Ok(mut warm) =
        WarmMigrationSession::new(HostIsa::X86_64, HostIsa::X86_64, true, [0xAA; 32])
    else {
        return MigrationConformanceReport {
            warm_class_enforced,
            rewrap_before_attest_blocked: false,
            origin_key_zeroized: false,
            semantic_frontier_cap_enforced: false,
            all_passed: false,
        };
    };
    let base = b"mandrh-base-image";
    let base_ok = warm.prefetch_base(blake3_hash(base), base).is_ok();
    let delta_ok = warm.stream_dirty_delta(b"dirty-page-01").is_ok();
    let rewrap_before_attest_blocked =
        warm.rewrap_compartment_key(&[0xBB; 32]) == Err(MigrationError::InvalidPhaseTransition);

    let binding = QuoteBinding {
        verifier_nonce: [1u8; 32],
        peer_iroh_node_id: [2u8; 32],
        tls_exporter_key: [3u8; 32],
    };
    let digest = crate::compute_binding_digest(&binding);
    let attrs = HardwareTrustAttrs {
        attest: AttestTier::ConfidentialRam,
        mem_safety: mn_abi::MemSafety::HardwareCap,
    };
    let attested = warm
        .verify_destination_quote(&binding, &digest, attrs, AttestTier::MeasuredBoot, true)
        .is_ok();
    let rewrapped = warm.rewrap_compartment_key(&[0xBB; 32]).is_ok();
    let zeroized = warm.zeroize_origin_key().is_ok()
        && warm.origin_key_is_zeroized()
        && warm.complete().is_ok()
        && warm.phase == WarmPhase::Completed;
    let origin_key_zeroized = base_ok && delta_ok && attested && rewrapped && zeroized;

    let diff = b"content-addressed-diff";
    let diff_hash = blake3_hash(diff);
    let oversized = vec![0u8; MAX_SEMANTIC_FRONTIER_BYTES + 1];
    let semantic_frontier_cap_enforced = build_semantic_checkpoint(
        HostIsa::X86_64,
        HostIsa::Arm64,
        true,
        diff,
        diff_hash,
        &[1u8; 64],
    )
    .is_ok()
        && build_semantic_checkpoint(
            HostIsa::X86_64,
            HostIsa::Arm64,
            true,
            diff,
            diff_hash,
            &oversized,
        ) == Err(MigrationError::FrontierExceedsCap {
            len: MAX_SEMANTIC_FRONTIER_BYTES + 1,
            max: MAX_SEMANTIC_FRONTIER_BYTES,
        });

    let all_passed = warm_class_enforced
        && rewrap_before_attest_blocked
        && origin_key_zeroized
        && semantic_frontier_cap_enforced;

    MigrationConformanceReport {
        warm_class_enforced,
        rewrap_before_attest_blocked,
        origin_key_zeroized,
        semantic_frontier_cap_enforced,
        all_passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_base_empty_delta_unattested_and_unquiesced() -> Result<(), MigrationError> {
        let mut s = WarmMigrationSession::new(HostIsa::Arm64, HostIsa::Arm64, true, [7u8; 32])?;
        assert_eq!(
            s.prefetch_base([0u8; 32], b"base"),
            Err(MigrationError::BasePrefetchDigestMismatch)
        );
        s.prefetch_base(blake3_hash(b"base"), b"base")?;
        assert_eq!(
            s.stream_dirty_delta(&[]),
            Err(MigrationError::EmptyDeltaStream)
        );
        s.stream_dirty_delta(b"delta")?;
        let binding = QuoteBinding {
            verifier_nonce: [1u8; 32],
            peer_iroh_node_id: [2u8; 32],
            tls_exporter_key: [3u8; 32],
        };
        let attrs = HardwareTrustAttrs {
            attest: AttestTier::MeasuredBoot,
            mem_safety: mn_abi::MemSafety::None,
        };
        assert_eq!(
            s.verify_destination_quote(
                &binding,
                &[9u8; 32],
                attrs,
                AttestTier::MeasuredBoot,
                false
            ),
            Err(MigrationError::DestinationQuoteRejected)
        );

        let diff = b"diff";
        assert_eq!(
            build_semantic_checkpoint(
                HostIsa::X86_64,
                HostIsa::RiscV64,
                false,
                diff,
                blake3_hash(diff),
                b"f"
            ),
            Err(MigrationError::TurnNotQuiesced)
        );
        assert_eq!(
            build_semantic_checkpoint(
                HostIsa::X86_64,
                HostIsa::RiscV64,
                true,
                diff,
                [0u8; 32],
                b"f"
            ),
            Err(MigrationError::DiffDigestMismatch)
        );
        assert!(run_migration_conformance().all_passed);
        Ok(())
    }

    #[test]
    fn mn_assure_03_semantic_frontier_enforces_10kib_exact_boundary() -> Result<(), MigrationError>
    {
        assert_eq!(MAX_SEMANTIC_FRONTIER_BYTES, 10 * 1024);
        let diff = b"checkpoint-diff";
        let expected = blake3_hash(diff);
        let exact = vec![0x42u8; MAX_SEMANTIC_FRONTIER_BYTES];
        let receipt = build_semantic_checkpoint(
            HostIsa::X86_64,
            HostIsa::Arm64,
            true,
            diff,
            expected,
            &exact,
        )?;
        assert_eq!(receipt.frontier_bytes, 10_240);

        let over = vec![0x42u8; MAX_SEMANTIC_FRONTIER_BYTES + 1];
        assert_eq!(
            build_semantic_checkpoint(HostIsa::X86_64, HostIsa::Arm64, true, diff, expected, &over,),
            Err(MigrationError::FrontierExceedsCap {
                len: 10_241,
                max: 10_240,
            })
        );
        Ok(())
    }
}
