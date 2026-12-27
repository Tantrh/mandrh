//! Channel-bound `MN-ATTEST-V1` quote verification and monotonic `min_hw_tier` guards.

use mn_abi::{AttestTier, HardwareTrustAttrs};

/// Domain separation prefix for channel-bound attestation quotes.
pub const ATTEST_DOMAIN_TAG: &[u8] = b"MN-ATTEST-V1";

/// Inputs bound into a peer quote's `report_data` to stop Cuckoo relay attacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuoteBinding {
    pub verifier_nonce: [u8; 32],
    pub peer_iroh_node_id: [u8; 32],
    pub tls_exporter_key: [u8; 32],
}

/// Deterministic FNV-1a-expanded 32-byte placeholder digest used by the zero-dependency scaffold.
/// Replace with `BLAKE3` before `MN-2` production release.
pub fn compute_binding_digest(binding: &QuoteBinding) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (lane, slot) in out.iter_mut().enumerate() {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (lane as u64);
        for b in ATTEST_DOMAIN_TAG
            .iter()
            .chain(binding.verifier_nonce.iter())
            .chain(binding.peer_iroh_node_id.iter())
            .chain(binding.tls_exporter_key.iter())
        {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        *slot = (h >> ((lane % 8) * 8)) as u8;
    }
    out
}

/// Errors emitted during quote verification or tier updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestError {
    BindingMismatch,
    TierDowngradeRejected,
    MissingHwCapability,
}

/// Verifies quote channel binding and rejects silent downgrades below `min_hw_tier`.
pub fn verify_quote(
    expected_binding: &QuoteBinding,
    reported_digest: &[u8; 32],
    attrs: HardwareTrustAttrs,
    persisted_min_tier: AttestTier,
    require_hw_cap: bool,
) -> Result<AttestTier, AttestError> {
    if &compute_binding_digest(expected_binding) != reported_digest {
        return Err(AttestError::BindingMismatch);
    }
    if (attrs.attest as u8) < (persisted_min_tier as u8) {
        return Err(AttestError::TierDowngradeRejected);
    }
    if !attrs.satisfies(persisted_min_tier, require_hw_cap) {
        return Err(AttestError::MissingHwCapability);
    }
    Ok(if (attrs.attest as u8) > (persisted_min_tier as u8) {
        attrs.attest
    } else {
        persisted_min_tier
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mn_abi::MemSafety;

    fn sample_binding(seed: u8) -> QuoteBinding {
        QuoteBinding {
            verifier_nonce: [seed; 32],
            peer_iroh_node_id: [seed.wrapping_add(1); 32],
            tls_exporter_key: [seed.wrapping_add(2); 32],
        }
    }

    #[test]
    fn rejects_cuckoo_relay_with_mismatched_binding() {
        let a = sample_binding(1);
        let b = sample_binding(2);
        let digest_b = compute_binding_digest(&b);
        let attrs = HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::None,
        };
        assert_eq!(
            verify_quote(&a, &digest_b, attrs, AttestTier::MeasuredBoot, false),
            Err(AttestError::BindingMismatch)
        );
    }

    #[test]
    fn rejects_silent_tier_downgrade_and_ratchets_up() {
        let binding = sample_binding(5);
        let digest = compute_binding_digest(&binding);
        let weak = HardwareTrustAttrs {
            attest: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::ProbabilisticTag,
        };
        assert_eq!(
            verify_quote(&binding, &digest, weak, AttestTier::ConfidentialRam, false),
            Err(AttestError::TierDowngradeRejected)
        );
        let strong = HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::HardwareCap,
        };
        assert_eq!(
            verify_quote(&binding, &digest, strong, AttestTier::MeasuredBoot, true),
            Ok(AttestTier::ConfidentialRam)
        );
    }
}
