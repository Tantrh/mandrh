//! Channel-bound `MN-ATTEST-V1` quote verification, monotonic `min_hw_tier`,
//! `EXT_TAG_MANDRH_ATTEST` wire codec, `JCS` audit formatting, and migration classes (`MN-2.1`).

pub mod attest_token;
pub mod audit_chain;
pub mod blake3;
pub mod cert_chain_model;
pub mod depot;
pub mod eat_claims;
pub mod ek_chain;
pub mod keywrap;
pub mod kv_pool;
pub mod mac_envelope;
pub mod mesh;
pub mod mesh_live;
pub mod migration;
pub mod pairing_transcript;
pub mod policy;
pub mod quote_cache;
pub mod quote_format;
pub mod ratchet_session;
pub mod revocation;
pub mod spdm;
pub mod tcb_policy;

use crate::blake3::{blake3_hash, ct_eq_32, to_lower_hex_32};
use mn_abi::{AttestTier, ExtTlvHeader, HardwareTrustAttrs, MemSafety, TLV_HEADER_BYTES};
use std::collections::BTreeMap;

/// Domain separation prefix for channel-bound attestation quotes.
pub const ATTEST_DOMAIN_TAG: &[u8] = b"MN-ATTEST-V1";

/// Additive Ring-1 TLV tag reserved by `Tantrh/sharbh` (`ADR-0033`).
pub const EXT_TAG_MANDRH_ATTEST: u16 = 0x0007;

/// Fixed payload byte width of [`AttestWirePayload`].
pub const ATTEST_TLV_PAYLOAD_BYTES: usize = 40;

/// Fixed encoded byte width of an `EXT_TAG_MANDRH_ATTEST` TLV frame (`7 + 40`).
pub const ATTEST_TLV_FRAME_BYTES: usize = TLV_HEADER_BYTES + ATTEST_TLV_PAYLOAD_BYTES;

/// Maximum serialized byte size of a cross-ISA semantic token frontier (`< 10 KiB`).
pub const MAX_SEMANTIC_FRONTIER_BYTES: usize = 10 * 1024;

/// Inputs bound into a peer quote's `report_data` to stop Cuckoo relay attacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuoteBinding {
    pub verifier_nonce: [u8; 32],
    pub peer_iroh_node_id: [u8; 32],
    pub tls_exporter_key: [u8; 32],
}

/// Computes `BLAKE3("MN-ATTEST-V1" || verifier_nonce || peer_iroh_node_id || tls_exporter_key)`.
pub fn compute_binding_digest(binding: &QuoteBinding) -> [u8; 32] {
    let mut buf = [0u8; 108];
    buf[0..12].copy_from_slice(ATTEST_DOMAIN_TAG);
    buf[12..44].copy_from_slice(&binding.verifier_nonce);
    buf[44..76].copy_from_slice(&binding.peer_iroh_node_id);
    buf[76..108].copy_from_slice(&binding.tls_exporter_key);
    blake3_hash(&buf)
}

/// Errors emitted during quote verification, ledger ratchets, TLV decoding, or migration checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestError {
    BindingMismatch,
    TierDowngradeRejected,
    MissingHwCapability,
    UnknownPeer,
    InvalidTlvFrame,
    SemanticFrontierTooLarge { len: usize, max: usize },
    CollateralExpired { expires_at: u64, now: u64 },
    InvalidDepotManifest,
    CollateralDigestMismatch,
    CrlEpochRollback { bundle: u64, min: u64 },
}

/// Verifies quote channel binding in constant time and rejects downgrades below `min_hw_tier`.
pub fn verify_quote(
    expected_binding: &QuoteBinding,
    reported_digest: &[u8; 32],
    attrs: HardwareTrustAttrs,
    persisted_min_tier: AttestTier,
    require_hw_cap: bool,
) -> Result<AttestTier, AttestError> {
    let expected = compute_binding_digest(expected_binding);
    if !ct_eq_32(&expected, reported_digest) {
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

/// Verifies CRL epoch freshness, `EXT_TAG_MANDRH_ATTEST` (`0x0007`) TLV decode, attribute parity,
/// channel binding, and monotonic `min_hw_tier` ratchet (`MN-ASSURE-01`).
#[allow(clippy::too_many_arguments)]
pub fn verify_attested_tlv_handshake(
    expected_binding: &QuoteBinding,
    tlv_frame: &[u8],
    attrs: HardwareTrustAttrs,
    persisted_min_tier: AttestTier,
    require_hw_cap: bool,
    bundle_crl_epoch: u64,
    min_crl_epoch: u64,
) -> Result<(AttestTier, AttestWirePayload), AttestError> {
    if bundle_crl_epoch < min_crl_epoch {
        return Err(AttestError::CrlEpochRollback {
            bundle: bundle_crl_epoch,
            min: min_crl_epoch,
        });
    }
    let payload = AttestWirePayload::decode_ext_tlv(tlv_frame)?;
    if payload.attest_tier != attrs.attest || payload.mem_safety != attrs.mem_safety {
        return Err(AttestError::InvalidTlvFrame);
    }
    let tier = verify_quote(
        expected_binding,
        &payload.report_data_blake3,
        attrs,
        persisted_min_tier,
        require_hw_cap,
    )?;
    Ok((tier, payload))
}

/// Persisted trust state for one paired `iroh` peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairedPeerRecord {
    pub peer_iroh_node_id: [u8; 32],
    pub min_hw_tier: AttestTier,
    pub last_mem_safety: MemSafety,
    pub last_verified_digest: [u8; 32],
    pub verified_count: u64,
}

/// Monotonic in-memory ledger enforcing `min_hw_tier` ratchets per paired peer.
#[derive(Debug, Clone, Default)]
pub struct PairedPeerLedger {
    peers: BTreeMap<[u8; 32], PairedPeerRecord>,
}

impl PairedPeerLedger {
    /// Creates an empty paired-peer ledger.
    pub fn new() -> Self {
        Self {
            peers: BTreeMap::new(),
        }
    }

    /// Registers a peer or raises its minimum tier without changing its verification history.
    pub fn register_peer(&mut self, peer_iroh_node_id: [u8; 32], initial_min_tier: AttestTier) {
        self.peers
            .entry(peer_iroh_node_id)
            .and_modify(|record| record.min_hw_tier = record.min_hw_tier.max(initial_min_tier))
            .or_insert(PairedPeerRecord {
                peer_iroh_node_id,
                min_hw_tier: initial_min_tier,
                last_mem_safety: MemSafety::None,
                last_verified_digest: [0u8; 32],
                verified_count: 0,
            });
    }

    /// Verifies a peer quote and ratchets the peer's persisted `min_hw_tier` monotonically upward.
    pub fn verify_and_ratchet(
        &mut self,
        expected_binding: &QuoteBinding,
        reported_digest: &[u8; 32],
        attrs: HardwareTrustAttrs,
        require_hw_cap: bool,
    ) -> Result<AttestTier, AttestError> {
        let (record, next) =
            self.stage_ratchet(expected_binding, reported_digest, attrs, require_hw_cap)?;
        *record = next;
        Ok(next.min_hw_tier)
    }

    // Keep only this peer borrowed until its caller can commit the verified record.
    fn stage_ratchet(
        &mut self,
        expected_binding: &QuoteBinding,
        reported_digest: &[u8; 32],
        attrs: HardwareTrustAttrs,
        require_hw_cap: bool,
    ) -> Result<(&mut PairedPeerRecord, PairedPeerRecord), AttestError> {
        let Some(record) = self.peers.get_mut(&expected_binding.peer_iroh_node_id) else {
            return Err(AttestError::UnknownPeer);
        };
        let next_tier = verify_quote(
            expected_binding,
            reported_digest,
            attrs,
            record.min_hw_tier,
            require_hw_cap,
        )?;
        let next = PairedPeerRecord {
            min_hw_tier: next_tier,
            last_mem_safety: attrs.mem_safety,
            last_verified_digest: *reported_digest,
            verified_count: record.verified_count.saturating_add(1),
            ..*record
        };
        Ok((record, next))
    }

    /// Returns the persisted minimum attestation tier for `peer_iroh_node_id`.
    pub fn min_tier_for(&self, peer_iroh_node_id: &[u8; 32]) -> Option<AttestTier> {
        self.peers.get(peer_iroh_node_id).map(|r| r.min_hw_tier)
    }

    /// Returns the full persisted record for `peer_iroh_node_id`.
    pub fn record_for(&self, peer_iroh_node_id: &[u8; 32]) -> Option<&PairedPeerRecord> {
        self.peers.get(peer_iroh_node_id)
    }
}

/// Wire payload carried by additive non-critical TLV `EXT_TAG_MANDRH_ATTEST` (`0x0007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestWirePayload {
    pub report_data_blake3: [u8; 32],
    pub attest_tier: AttestTier,
    pub mem_safety: MemSafety,
    pub schema_version: u8,
}

fn attest_tier_from_u8(byte: u8) -> Result<AttestTier, AttestError> {
    match byte {
        0 => Ok(AttestTier::None),
        1 => Ok(AttestTier::MeasuredBoot),
        2 => Ok(AttestTier::ConfidentialRam),
        _ => Err(AttestError::InvalidTlvFrame),
    }
}

fn mem_safety_from_u8(byte: u8) -> Result<MemSafety, AttestError> {
    match byte {
        0 => Ok(MemSafety::None),
        1 => Ok(MemSafety::ProbabilisticTag),
        2 => Ok(MemSafety::HardwareCap),
        _ => Err(AttestError::InvalidTlvFrame),
    }
}

fn attest_tier_label(tier: AttestTier) -> &'static str {
    match tier {
        AttestTier::None => "none",
        AttestTier::MeasuredBoot => "measured_boot",
        AttestTier::ConfidentialRam => "confidential_ram",
    }
}

fn mem_safety_label(safety: MemSafety) -> &'static str {
    match safety {
        MemSafety::None => "none",
        MemSafety::ProbabilisticTag => "probabilistic_tag",
        MemSafety::HardwareCap => "hardware_cap",
    }
}

impl AttestWirePayload {
    /// Encodes the payload as a 47-byte non-critical `EXT_TAG_MANDRH_ATTEST` TLV frame.
    pub fn encode_ext_tlv(&self) -> [u8; ATTEST_TLV_FRAME_BYTES] {
        let mut out = [0u8; ATTEST_TLV_FRAME_BYTES];
        let hdr = ExtTlvHeader {
            tag: EXT_TAG_MANDRH_ATTEST,
            critical: false,
            len: ATTEST_TLV_PAYLOAD_BYTES as u32,
        }
        .encode();
        let p = TLV_HEADER_BYTES;
        out[0..p].copy_from_slice(&hdr);
        out[p..p + 32].copy_from_slice(&self.report_data_blake3);
        out[p + 32] = self.attest_tier as u8;
        out[p + 33] = self.mem_safety as u8;
        out[p + 34] = self.schema_version;
        // Bytes p + 35..ATTEST_TLV_FRAME_BYTES remain zeroed reserved bytes.
        out
    }

    /// Decodes and validates a 47-byte `EXT_TAG_MANDRH_ATTEST` TLV frame.
    pub fn decode_ext_tlv(bytes: &[u8]) -> Result<Self, AttestError> {
        if bytes.len() != ATTEST_TLV_FRAME_BYTES {
            return Err(AttestError::InvalidTlvFrame);
        }
        let p = TLV_HEADER_BYTES;
        let hdr = ExtTlvHeader::decode(&bytes[..p]).map_err(|_| AttestError::InvalidTlvFrame)?;
        if hdr.tag != EXT_TAG_MANDRH_ATTEST
            || hdr.critical
            || usize::try_from(hdr.len) != Ok(ATTEST_TLV_PAYLOAD_BYTES)
        {
            return Err(AttestError::InvalidTlvFrame);
        }
        if bytes[p + 35..ATTEST_TLV_FRAME_BYTES]
            .iter()
            .any(|&b| b != 0)
        {
            return Err(AttestError::InvalidTlvFrame);
        }
        let mut report_data_blake3 = [0u8; 32];
        report_data_blake3.copy_from_slice(&bytes[p..p + 32]);
        let attest_tier = attest_tier_from_u8(bytes[p + 32])?;
        let mem_safety = mem_safety_from_u8(bytes[p + 33])?;
        let schema_version = bytes[p + 34];
        if schema_version != 1 {
            return Err(AttestError::InvalidTlvFrame);
        }
        Ok(Self {
            report_data_blake3,
            attest_tier,
            mem_safety,
            schema_version,
        })
    }
}

/// Append-only attestation audit record formatted per RFC 8785 (`JCS`) for `srx-audit.db`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationAuditRecord {
    pub schema_version: u8,
    pub peer_iroh_node_id: [u8; 32],
    pub report_data_blake3: [u8; 32],
    pub attest_tier: AttestTier,
    pub mem_safety: MemSafety,
    pub recorded_at_epoch_secs: u64,
}

impl AttestationAuditRecord {
    /// Emits canonical RFC 8785 (`JCS`) JSON with keys in strict lexicographical order.
    pub fn to_jcs_json(&self) -> String {
        format!(
            "{{\"attest_tier\":\"{}\",\"mem_safety\":\"{}\",\"peer_iroh_node_id\":\"{}\",\"recorded_at_epoch_secs\":{},\"report_data_blake3\":\"{}\",\"schema_version\":{}}}",
            attest_tier_label(self.attest_tier),
            mem_safety_label(self.mem_safety),
            to_lower_hex_32(&self.peer_iroh_node_id),
            self.recorded_at_epoch_secs,
            to_lower_hex_32(&self.report_data_blake3),
            self.schema_version,
        )
    }

    /// Computes the `BLAKE3` digest of the canonical `JCS` JSON record.
    pub fn jcs_blake3(&self) -> [u8; 32] {
        blake3_hash(self.to_jcs_json().as_bytes())
    }
}

/// Offline hardware attestation collateral vendor cached in `.srx-depot/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollateralVendor {
    AmdKds,
    IntelPcs,
    ArmCca,
}

/// Offline signed collateral bundle metadata checked against current epoch time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollateralBundle {
    pub vendor: CollateralVendor,
    pub issued_at_secs: u64,
    pub expires_at_secs: u64,
    pub bundle_blake3: [u8; 32],
}

impl CollateralBundle {
    /// Rejects expired, malformed, or not-yet-valid collateral bundles.
    pub fn verify_freshness(&self, now_secs: u64) -> Result<(), AttestError> {
        if self.issued_at_secs > self.expires_at_secs
            || now_secs < self.issued_at_secs
            || now_secs >= self.expires_at_secs
        {
            return Err(AttestError::CollateralExpired {
                expires_at: self.expires_at_secs,
                now: now_secs,
            });
        }
        Ok(())
    }
}

/// Host instruction-set architecture used to select migration strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostIsa {
    X86_64,
    Arm64,
    RiscV64,
}

/// Two migration classes separated by ISA and CPU template compatibility (`ADR-0004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationClass {
    HomogeneousWarmMicroVm,
    HeterogeneousSemanticCheckpoint,
}

/// Selects Homogeneous Warm migration only when ISA matches and CPU template is pinned.
pub const fn select_migration_class(
    src: HostIsa,
    dst: HostIsa,
    cpu_template_pinned: bool,
) -> MigrationClass {
    let same_isa = matches!(
        (src, dst),
        (HostIsa::X86_64, HostIsa::X86_64)
            | (HostIsa::Arm64, HostIsa::Arm64)
            | (HostIsa::RiscV64, HostIsa::RiscV64)
    );
    if same_isa && cpu_template_pinned {
        MigrationClass::HomogeneousWarmMicroVm
    } else {
        MigrationClass::HeterogeneousSemanticCheckpoint
    }
}

/// Enforces the `< 10 KiB` token-frontier cap for cross-ISA semantic checkpoints.
pub fn validate_semantic_frontier(bytes_len: usize) -> Result<(), AttestError> {
    if bytes_len > MAX_SEMANTIC_FRONTIER_BYTES {
        return Err(AttestError::SemanticFrontierTooLarge {
            len: bytes_len,
            max: MAX_SEMANTIC_FRONTIER_BYTES,
        });
    }
    Ok(())
}

/// Modelled conformance report covering `MN-2.1` attestation and migration invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mn2AttestReport {
    pub blake3_binding_verified: bool,
    pub cuckoo_relay_rejected: bool,
    pub monotonic_tier_ratchet_ok: bool,
    pub mte_orthogonal_to_hw_cap: bool,
    pub ext_tlv_and_jcs_verified: bool,
    pub migration_and_collateral_ok: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `MN-2.1` attestation conformance suite.
pub fn run_mn2_attest_conformance() -> Result<Mn2AttestReport, AttestError> {
    let peer_id = [0x11u8; 32];
    let binding_a = QuoteBinding {
        verifier_nonce: [0x22u8; 32],
        peer_iroh_node_id: peer_id,
        tls_exporter_key: [0x33u8; 32],
    };
    let binding_b = QuoteBinding {
        verifier_nonce: [0x44u8; 32],
        peer_iroh_node_id: peer_id,
        tls_exporter_key: [0x33u8; 32],
    };
    let digest_a = compute_binding_digest(&binding_a);
    let digest_b = compute_binding_digest(&binding_b);

    let mut expected_input = [0u8; 108];
    expected_input[0..12].copy_from_slice(ATTEST_DOMAIN_TAG);
    expected_input[12..44].copy_from_slice(&binding_a.verifier_nonce);
    expected_input[44..76].copy_from_slice(&binding_a.peer_iroh_node_id);
    expected_input[76..108].copy_from_slice(&binding_a.tls_exporter_key);
    let blake3_binding_verified =
        ct_eq_32(&digest_a, &blake3_hash(&expected_input)) && !ct_eq_32(&digest_a, &digest_b);

    let attrs_conf = HardwareTrustAttrs {
        attest: AttestTier::ConfidentialRam,
        mem_safety: MemSafety::HardwareCap,
    };
    let cuckoo_relay_rejected = verify_quote(
        &binding_a,
        &digest_b,
        attrs_conf,
        AttestTier::MeasuredBoot,
        false,
    ) == Err(AttestError::BindingMismatch);

    let mut ledger = PairedPeerLedger::new();
    ledger.register_peer(peer_id, AttestTier::MeasuredBoot);
    let ratcheted = ledger.verify_and_ratchet(&binding_a, &digest_a, attrs_conf, true)?;
    let attrs_weak = HardwareTrustAttrs {
        attest: AttestTier::MeasuredBoot,
        mem_safety: MemSafety::ProbabilisticTag,
    };
    let downgrade_blocked = ledger.verify_and_ratchet(&binding_a, &digest_a, attrs_weak, false)
        == Err(AttestError::TierDowngradeRejected);
    let monotonic_tier_ratchet_ok = ratcheted == AttestTier::ConfidentialRam
        && ledger.min_tier_for(&peer_id) == Some(AttestTier::ConfidentialRam)
        && downgrade_blocked;

    let mte_attrs = HardwareTrustAttrs {
        attest: AttestTier::ConfidentialRam,
        mem_safety: MemSafety::ProbabilisticTag,
    };
    let mte_orthogonal_to_hw_cap = verify_quote(
        &binding_a,
        &digest_a,
        mte_attrs,
        AttestTier::MeasuredBoot,
        true,
    ) == Err(AttestError::MissingHwCapability);

    let wire = AttestWirePayload {
        report_data_blake3: digest_a,
        attest_tier: AttestTier::ConfidentialRam,
        mem_safety: MemSafety::HardwareCap,
        schema_version: 1,
    };
    let frame = wire.encode_ext_tlv();
    let decoded = AttestWirePayload::decode_ext_tlv(&frame)?;
    let audit = AttestationAuditRecord {
        schema_version: 1,
        peer_iroh_node_id: peer_id,
        report_data_blake3: digest_a,
        attest_tier: AttestTier::ConfidentialRam,
        mem_safety: MemSafety::HardwareCap,
        recorded_at_epoch_secs: 1_766_819_000,
    };
    let jcs = audit.to_jcs_json();
    let ext_tlv_and_jcs_verified = decoded == wire
        && jcs.starts_with("{\"attest_tier\":")
        && jcs.ends_with(",\"schema_version\":1}")
        && audit.jcs_blake3() == blake3_hash(jcs.as_bytes());

    let bundle = CollateralBundle {
        vendor: CollateralVendor::AmdKds,
        issued_at_secs: 100,
        expires_at_secs: 200,
        bundle_blake3: digest_a,
    };
    let payload = b"mandrh-depot-amd-kds-bundle";
    let payload_hex = to_lower_hex_32(&blake3_hash(payload));
    let manifest = format!(
        "schema_version: 1\nentries:\n  - vendor: \"amd_kds\"\n    file: \"milan/cek.cert\"\n    issued_at_secs: 100\n    expires_at_secs: 200\n    crl_epoch: 5\n    blake3: \"{payload_hex}\"\n"
    );
    let depot_entries = depot::parse_depot_manifest(&manifest)?;
    let depot_ok = depot_entries.len() == 1
        && depot::verify_depot_collateral(&depot_entries[0], payload, 150, 5).is_ok()
        && depot::verify_depot_collateral(&depot_entries[0], b"tampered", 150, 5)
            == Err(AttestError::CollateralDigestMismatch)
        && matches!(
            depot::verify_depot_collateral(&depot_entries[0], payload, 150, 6),
            Err(AttestError::CrlEpochRollback { bundle: 5, min: 6 })
        );

    let migration_and_collateral_ok = bundle.verify_freshness(150).is_ok()
        && matches!(
            bundle.verify_freshness(200),
            Err(AttestError::CollateralExpired { .. })
        )
        && depot_ok
        && select_migration_class(HostIsa::X86_64, HostIsa::X86_64, true)
            == MigrationClass::HomogeneousWarmMicroVm
        && select_migration_class(HostIsa::X86_64, HostIsa::Arm64, true)
            == MigrationClass::HeterogeneousSemanticCheckpoint
        && validate_semantic_frontier(MAX_SEMANTIC_FRONTIER_BYTES).is_ok()
        && matches!(
            validate_semantic_frontier(MAX_SEMANTIC_FRONTIER_BYTES + 1),
            Err(AttestError::SemanticFrontierTooLarge { .. })
        );

    let all_passed = blake3_binding_verified
        && cuckoo_relay_rejected
        && monotonic_tier_ratchet_ok
        && mte_orthogonal_to_hw_cap
        && ext_tlv_and_jcs_verified
        && migration_and_collateral_ok;

    Ok(Mn2AttestReport {
        blake3_binding_verified,
        cuckoo_relay_rejected,
        monotonic_tier_ratchet_ok,
        mte_orthogonal_to_hw_cap,
        ext_tlv_and_jcs_verified,
        migration_and_collateral_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn repeated_registration_preserves_history_and_only_raises_the_floor() -> Result<(), AttestError>
    {
        let binding = sample_binding(11);
        let peer = binding.peer_iroh_node_id;
        let digest = compute_binding_digest(&binding);
        let mut ledger = PairedPeerLedger::new();
        ledger.register_peer(peer, AttestTier::None);
        let measured = HardwareTrustAttrs {
            attest: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::HardwareCap,
        };
        ledger.verify_and_ratchet(&binding, &digest, measured, true)?;
        let mut expected = *ledger.record_for(&peer).ok_or(AttestError::UnknownPeer)?;

        ledger.register_peer(peer, AttestTier::None);
        assert_eq!(ledger.record_for(&peer), Some(&expected));
        ledger.register_peer(peer, AttestTier::MeasuredBoot);
        assert_eq!(ledger.record_for(&peer), Some(&expected));
        ledger.register_peer(peer, AttestTier::ConfidentialRam);
        expected.min_hw_tier = AttestTier::ConfidentialRam;
        assert_eq!(ledger.record_for(&peer), Some(&expected));
        assert_eq!(
            ledger.verify_and_ratchet(&binding, &digest, measured, true),
            Err(AttestError::TierDowngradeRejected)
        );
        assert_eq!(ledger.record_for(&peer), Some(&expected));
        Ok(())
    }

    #[test]
    fn paired_peer_ledger_requires_registration_and_ratchets_monotonically()
    -> Result<(), AttestError> {
        let binding = sample_binding(9);
        let digest = compute_binding_digest(&binding);
        let strong = HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::HardwareCap,
        };
        let weak = HardwareTrustAttrs {
            attest: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::None,
        };
        let mut ledger = PairedPeerLedger::new();
        assert_eq!(
            ledger.verify_and_ratchet(&binding, &digest, strong, false),
            Err(AttestError::UnknownPeer)
        );

        ledger.register_peer(binding.peer_iroh_node_id, AttestTier::MeasuredBoot);
        assert_eq!(
            ledger.verify_and_ratchet(&binding, &digest, strong, true)?,
            AttestTier::ConfidentialRam
        );
        assert_eq!(
            ledger.verify_and_ratchet(&binding, &digest, weak, false),
            Err(AttestError::TierDowngradeRejected)
        );
        let rec = ledger
            .record_for(&binding.peer_iroh_node_id)
            .ok_or(AttestError::UnknownPeer)?;
        assert_eq!(rec.min_hw_tier, AttestTier::ConfidentialRam);
        assert_eq!(rec.verified_count, 1);
        assert_eq!(rec.last_mem_safety, MemSafety::HardwareCap);
        Ok(())
    }

    #[test]
    fn ext_tlv_codec_round_trips_and_rejects_malformed_frames() -> Result<(), AttestError> {
        let payload = AttestWirePayload {
            report_data_blake3: blake3_hash(b"quote"),
            attest_tier: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::ProbabilisticTag,
            schema_version: 1,
        };
        let frame = payload.encode_ext_tlv();
        assert_eq!(frame.len(), ATTEST_TLV_FRAME_BYTES);
        assert_eq!(ATTEST_TLV_FRAME_BYTES, 47);
        assert_eq!(frame[..7], [0x07, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00]);
        assert_eq!(AttestWirePayload::decode_ext_tlv(&frame)?, payload);

        let mut bad_tag = frame;
        bad_tag[0] = 0x09;
        assert_eq!(
            AttestWirePayload::decode_ext_tlv(&bad_tag),
            Err(AttestError::InvalidTlvFrame)
        );

        let mut bad_reserved = frame;
        bad_reserved[ATTEST_TLV_FRAME_BYTES - 1] = 1;
        assert_eq!(
            AttestWirePayload::decode_ext_tlv(&bad_reserved),
            Err(AttestError::InvalidTlvFrame)
        );

        let mut bad_tier = frame;
        bad_tier[TLV_HEADER_BYTES + 32] = 9;
        assert_eq!(
            AttestWirePayload::decode_ext_tlv(&bad_tier),
            Err(AttestError::InvalidTlvFrame)
        );

        let mut bad_schema = frame;
        bad_schema[TLV_HEADER_BYTES + 34] = 2;
        assert_eq!(
            AttestWirePayload::decode_ext_tlv(&bad_schema),
            Err(AttestError::InvalidTlvFrame)
        );

        assert_eq!(
            AttestWirePayload::decode_ext_tlv(&frame[..ATTEST_TLV_FRAME_BYTES - 1]),
            Err(AttestError::InvalidTlvFrame)
        );
        Ok(())
    }

    #[test]
    fn jcs_record_keys_are_sorted_and_digest_matches_blake3() {
        let rec = AttestationAuditRecord {
            schema_version: 1,
            peer_iroh_node_id: [0xAAu8; 32],
            report_data_blake3: [0xBBu8; 32],
            attest_tier: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::ProbabilisticTag,
            recorded_at_epoch_secs: 42,
        };
        let jcs = rec.to_jcs_json();
        let keys = [
            "\"attest_tier\"",
            "\"mem_safety\"",
            "\"peer_iroh_node_id\"",
            "\"recorded_at_epoch_secs\"",
            "\"report_data_blake3\"",
            "\"schema_version\"",
        ];
        let mut last = 0usize;
        for (i, key) in keys.iter().enumerate() {
            let pos = jcs.find(key).unwrap_or(usize::MAX);
            assert!(pos < usize::MAX, "missing key {key}");
            if i > 0 {
                assert!(pos > last, "keys out of order at {key}");
            }
            last = pos;
        }
        assert_eq!(rec.jcs_blake3(), blake3_hash(jcs.as_bytes()));
    }

    #[test]
    fn collateral_and_migration_guards_enforce_boundaries() {
        let bundle = CollateralBundle {
            vendor: CollateralVendor::IntelPcs,
            issued_at_secs: 1000,
            expires_at_secs: 2000,
            bundle_blake3: [0u8; 32],
        };
        assert_eq!(bundle.verify_freshness(1500), Ok(()));
        assert_eq!(
            bundle.verify_freshness(999),
            Err(AttestError::CollateralExpired {
                expires_at: 2000,
                now: 999
            })
        );
        assert_eq!(
            bundle.verify_freshness(2000),
            Err(AttestError::CollateralExpired {
                expires_at: 2000,
                now: 2000
            })
        );
        assert_eq!(
            select_migration_class(HostIsa::Arm64, HostIsa::Arm64, true),
            MigrationClass::HomogeneousWarmMicroVm
        );
        assert_eq!(
            select_migration_class(HostIsa::Arm64, HostIsa::Arm64, false),
            MigrationClass::HeterogeneousSemanticCheckpoint
        );
        assert_eq!(
            select_migration_class(HostIsa::X86_64, HostIsa::RiscV64, true),
            MigrationClass::HeterogeneousSemanticCheckpoint
        );
        assert_eq!(
            validate_semantic_frontier(MAX_SEMANTIC_FRONTIER_BYTES),
            Ok(())
        );
        assert_eq!(
            validate_semantic_frontier(MAX_SEMANTIC_FRONTIER_BYTES + 1),
            Err(AttestError::SemanticFrontierTooLarge {
                len: MAX_SEMANTIC_FRONTIER_BYTES + 1,
                max: MAX_SEMANTIC_FRONTIER_BYTES
            })
        );
    }

    #[test]
    fn mn2_attest_conformance_passes() -> Result<(), AttestError> {
        let report = run_mn2_attest_conformance()?;
        assert!(report.all_passed);
        assert!(report.blake3_binding_verified);
        assert!(report.cuckoo_relay_rejected);
        assert!(report.monotonic_tier_ratchet_ok);
        assert!(report.mte_orthogonal_to_hw_cap);
        assert!(report.ext_tlv_and_jcs_verified);
        assert!(report.migration_and_collateral_ok);
        Ok(())
    }

    #[test]
    fn mn_assure_01_channel_binding_tier_ratchet_crl_and_0x0007_tlv() -> Result<(), AttestError> {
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
        let payload = AttestWirePayload {
            report_data_blake3: digest,
            attest_tier: attrs.attest,
            mem_safety: attrs.mem_safety,
            schema_version: 1,
        };
        let frame = payload.encode_ext_tlv();
        let (tier, decoded) = verify_attested_tlv_handshake(
            &binding,
            &frame,
            attrs,
            AttestTier::MeasuredBoot,
            true,
            10,
            10,
        )?;
        assert_eq!(tier, AttestTier::ConfidentialRam);
        assert_eq!(decoded.report_data_blake3, digest);

        assert_eq!(
            verify_attested_tlv_handshake(
                &binding,
                &frame,
                attrs,
                AttestTier::MeasuredBoot,
                true,
                9,
                10
            ),
            Err(AttestError::CrlEpochRollback { bundle: 9, min: 10 })
        );
        let relay = QuoteBinding {
            tls_exporter_key: [9u8; 32],
            ..binding
        };
        assert_eq!(
            verify_attested_tlv_handshake(
                &relay,
                &frame,
                attrs,
                AttestTier::MeasuredBoot,
                true,
                10,
                10
            ),
            Err(AttestError::BindingMismatch)
        );
        let mismatch_attrs = HardwareTrustAttrs {
            attest: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::HardwareCap,
        };
        assert_eq!(
            verify_attested_tlv_handshake(
                &binding,
                &frame,
                mismatch_attrs,
                AttestTier::None,
                false,
                10,
                10
            ),
            Err(AttestError::InvalidTlvFrame)
        );
        Ok(())
    }
}
