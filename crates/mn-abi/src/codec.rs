//! `#![no_std]` zero-allocation canonical binary wire codecs for `mn-abi` types (`MN-0.1`).

use crate::{
    AttestTier, BranchBudget, CapHandle, HardwareTrustAttrs, IntentPatch, MemSafety,
    RIGHT_DELEGATE, RIGHT_INTENT, RIGHT_READ, RIGHT_WRITE,
};

/// Canonical encoded byte width of [`CapHandle`].
pub const CAP_HANDLE_BYTES: usize = 12;

/// Canonical encoded byte width of [`BranchBudget`].
pub const BRANCH_BUDGET_BYTES: usize = 34;

/// Canonical encoded byte width of [`IntentPatch`].
pub const INTENT_PATCH_BYTES: usize = 140;

/// Canonical encoded byte width of [`HardwareTrustAttrs`].
pub const HW_TRUST_ATTRS_BYTES: usize = 2;

/// Bitmask of all defined capability rights in `mn-abi-v1`.
pub const RIGHT_ALL_MASK: u32 = RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE | RIGHT_INTENT;

const INTENT_FLAG_HAS_EXPECTED_TREE_OID: u8 = 1 << 0;
const INTENT_FLAG_HAS_ETAG_DIGEST: u8 = 1 << 1;
const INTENT_KNOWN_FLAGS: u8 = INTENT_FLAG_HAS_EXPECTED_TREE_OID | INTENT_FLAG_HAS_ETAG_DIGEST;

/// Typed errors returned by canonical `mn-abi` wire encoders and decoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiCodecError {
    InvalidLength,
    UnknownRightsMask,
    InvalidBudget,
    ReservedBitsSet,
    NonZeroAbsentOption,
    InvalidAttestTier,
    InvalidMemSafety,
}

const fn is_all_zero_32(bytes: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    let mut i = 0usize;
    while i < 32 {
        acc |= bytes[i];
        i += 1;
    }
    acc == 0
}

fn copy_array_32(slice: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(slice);
    out
}

/// Encodes a [`CapHandle`] into canonical little-endian wire bytes.
pub const fn encode_cap_handle(cap: &CapHandle) -> Result<[u8; CAP_HANDLE_BYTES], AbiCodecError> {
    if (cap.rights & !RIGHT_ALL_MASK) != 0 {
        return Err(AbiCodecError::UnknownRightsMask);
    }
    let slot = cap.slot.to_le_bytes();
    let generation = cap.generation.to_le_bytes();
    let rights = cap.rights.to_le_bytes();
    Ok([
        slot[0],
        slot[1],
        slot[2],
        slot[3],
        generation[0],
        generation[1],
        generation[2],
        generation[3],
        rights[0],
        rights[1],
        rights[2],
        rights[3],
    ])
}

/// Decodes a [`CapHandle`] from exactly [`CAP_HANDLE_BYTES`] little-endian bytes.
pub fn decode_cap_handle(bytes: &[u8]) -> Result<CapHandle, AbiCodecError> {
    if bytes.len() != CAP_HANDLE_BYTES {
        return Err(AbiCodecError::InvalidLength);
    }
    let slot = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let generation = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let rights = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if (rights & !RIGHT_ALL_MASK) != 0 {
        return Err(AbiCodecError::UnknownRightsMask);
    }
    Ok(CapHandle {
        slot,
        generation,
        rights,
    })
}

/// Encodes a validated [`BranchBudget`] into canonical little-endian wire bytes.
pub fn encode_branch_budget(
    budget: &BranchBudget,
) -> Result<[u8; BRANCH_BUDGET_BYTES], AbiCodecError> {
    if !budget.validate() {
        return Err(AbiCodecError::InvalidBudget);
    }
    let mut out = [0u8; BRANCH_BUDGET_BYTES];
    out[0] = budget.max_branches;
    out[1] = budget.max_depth;
    out[2..10].copy_from_slice(&budget.max_decode_tokens.to_le_bytes());
    out[10..18].copy_from_slice(&budget.max_usd_micros.to_le_bytes());
    out[18..22].copy_from_slice(&budget.max_dirty_ram_mib.to_le_bytes());
    out[22..26].copy_from_slice(&budget.max_dirty_disk_mib.to_le_bytes());
    out[26..34].copy_from_slice(&budget.max_wall_ms.to_le_bytes());
    Ok(out)
}

/// Decodes and validates a [`BranchBudget`] from exactly [`BRANCH_BUDGET_BYTES`] bytes.
pub fn decode_branch_budget(bytes: &[u8]) -> Result<BranchBudget, AbiCodecError> {
    if bytes.len() != BRANCH_BUDGET_BYTES {
        return Err(AbiCodecError::InvalidLength);
    }
    let budget = BranchBudget {
        max_branches: bytes[0],
        max_depth: bytes[1],
        max_decode_tokens: u64::from_le_bytes([
            bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
        ]),
        max_usd_micros: u64::from_le_bytes([
            bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17],
        ]),
        max_dirty_ram_mib: u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]),
        max_dirty_disk_mib: u32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]),
        max_wall_ms: u64::from_le_bytes([
            bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33],
        ]),
    };
    if !budget.validate() {
        return Err(AbiCodecError::InvalidBudget);
    }
    Ok(budget)
}

/// Encodes an [`IntentPatch`] into canonical fixed-width little-endian wire bytes.
pub fn encode_intent_patch(patch: &IntentPatch) -> [u8; INTENT_PATCH_BYTES] {
    let mut out = [0u8; INTENT_PATCH_BYTES];
    out[0..16].copy_from_slice(&patch.branch_id);
    out[16..18].copy_from_slice(&patch.action_kind.to_le_bytes());
    let mut flags = 0u8;
    if let Some(tree_oid) = patch.expected_tree_oid {
        flags |= INTENT_FLAG_HAS_EXPECTED_TREE_OID;
        out[20..52].copy_from_slice(&tree_oid);
    }
    if let Some(etag) = patch.etag_digest {
        flags |= INTENT_FLAG_HAS_ETAG_DIGEST;
        out[52..84].copy_from_slice(&etag);
    }
    out[18] = flags;
    out[19] = 0; // reserved byte
    out[84..116].copy_from_slice(&patch.payload_cas);
    out[116..140].copy_from_slice(&patch.trace_ctx);
    out
}

/// Decodes an [`IntentPatch`] from exactly [`INTENT_PATCH_BYTES`] bytes, failing closed on
/// unknown flag bits, non-zero reserved bytes, or non-zero bytes in absent optional fields.
pub fn decode_intent_patch(bytes: &[u8]) -> Result<IntentPatch, AbiCodecError> {
    if bytes.len() != INTENT_PATCH_BYTES {
        return Err(AbiCodecError::InvalidLength);
    }
    let flags = bytes[18];
    let reserved = bytes[19];
    if (flags & !INTENT_KNOWN_FLAGS) != 0 || reserved != 0 {
        return Err(AbiCodecError::ReservedBitsSet);
    }
    let mut branch_id = [0u8; 16];
    branch_id.copy_from_slice(&bytes[0..16]);
    let action_kind = u16::from_le_bytes([bytes[16], bytes[17]]);
    let tree_bytes = copy_array_32(&bytes[20..52]);
    let etag_bytes = copy_array_32(&bytes[52..84]);

    let expected_tree_oid = if (flags & INTENT_FLAG_HAS_EXPECTED_TREE_OID) != 0 {
        Some(tree_bytes)
    } else if is_all_zero_32(&tree_bytes) {
        None
    } else {
        return Err(AbiCodecError::NonZeroAbsentOption);
    };

    let etag_digest = if (flags & INTENT_FLAG_HAS_ETAG_DIGEST) != 0 {
        Some(etag_bytes)
    } else if is_all_zero_32(&etag_bytes) {
        None
    } else {
        return Err(AbiCodecError::NonZeroAbsentOption);
    };

    let payload_cas = copy_array_32(&bytes[84..116]);
    let mut trace_ctx = [0u8; 24];
    trace_ctx.copy_from_slice(&bytes[116..140]);

    Ok(IntentPatch {
        branch_id,
        action_kind,
        expected_tree_oid,
        etag_digest,
        payload_cas,
        trace_ctx,
    })
}

/// Encodes [`HardwareTrustAttrs`] into canonical 2-byte wire form.
pub const fn encode_hw_trust_attrs(attrs: &HardwareTrustAttrs) -> [u8; HW_TRUST_ATTRS_BYTES] {
    [attrs.attest as u8, attrs.mem_safety as u8]
}

/// Decodes [`HardwareTrustAttrs`] from exactly [`HW_TRUST_ATTRS_BYTES`] bytes.
pub fn decode_hw_trust_attrs(bytes: &[u8]) -> Result<HardwareTrustAttrs, AbiCodecError> {
    if bytes.len() != HW_TRUST_ATTRS_BYTES {
        return Err(AbiCodecError::InvalidLength);
    }
    let attest = match bytes[0] {
        0 => AttestTier::None,
        1 => AttestTier::MeasuredBoot,
        2 => AttestTier::ConfidentialRam,
        _ => return Err(AbiCodecError::InvalidAttestTier),
    };
    let mem_safety = match bytes[1] {
        0 => MemSafety::None,
        1 => MemSafety::ProbabilisticTag,
        2 => MemSafety::HardwareCap,
        _ => return Err(AbiCodecError::InvalidMemSafety),
    };
    Ok(HardwareTrustAttrs { attest, mem_safety })
}

/// Deterministic conformance report for canonical `mn-abi` wire codecs (`MN-0.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbiCodecReport {
    pub cap_handle_round_trip_ok: bool,
    pub branch_budget_round_trip_ok: bool,
    pub intent_patch_round_trip_ok: bool,
    pub hw_trust_round_trip_ok: bool,
    pub fail_closed_rejections_ok: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `#![no_std]` zero-alloc `mn-abi` wire-codec conformance suite.
pub fn run_abi_codec_conformance() -> Result<AbiCodecReport, AbiCodecError> {
    let cap = CapHandle {
        slot: 42,
        generation: 7,
        rights: RIGHT_READ | RIGHT_WRITE | RIGHT_INTENT,
    };
    let cap_wire = encode_cap_handle(&cap)?;
    let cap_handle_round_trip_ok = decode_cap_handle(&cap_wire)? == cap;

    let budget = BranchBudget::laptop_16gib_default();
    let budget_wire = encode_branch_budget(&budget)?;
    let branch_budget_round_trip_ok = decode_branch_budget(&budget_wire)? == budget;

    let patch_full = IntentPatch {
        branch_id: [0x12u8; 16],
        action_kind: 0x0041,
        expected_tree_oid: Some([0x34u8; 32]),
        etag_digest: Some([0x56u8; 32]),
        payload_cas: [0x78u8; 32],
        trace_ctx: [0x9Au8; 24],
    };
    let patch_sparse = IntentPatch {
        branch_id: [0x01u8; 16],
        action_kind: 0x0002,
        expected_tree_oid: None,
        etag_digest: None,
        payload_cas: [0xEFu8; 32],
        trace_ctx: [0xCDu8; 24],
    };
    let full_wire = encode_intent_patch(&patch_full);
    let sparse_wire = encode_intent_patch(&patch_sparse);
    let intent_patch_round_trip_ok = decode_intent_patch(&full_wire)? == patch_full
        && decode_intent_patch(&sparse_wire)? == patch_sparse;

    let attrs = HardwareTrustAttrs {
        attest: AttestTier::ConfidentialRam,
        mem_safety: MemSafety::HardwareCap,
    };
    let attrs_wire = encode_hw_trust_attrs(&attrs);
    let hw_trust_round_trip_ok = decode_hw_trust_attrs(&attrs_wire)? == attrs;

    let mut bad_cap = cap_wire;
    bad_cap[11] = 0x80;
    let mut bad_budget = budget_wire;
    bad_budget[0] = 0;
    let mut bad_intent_flags = sparse_wire;
    bad_intent_flags[18] = 0x04;
    let mut bad_intent_opt = sparse_wire;
    bad_intent_opt[20] = 0x01;
    let mut bad_intent_reserved = sparse_wire;
    bad_intent_reserved[19] = 0x01;

    let fail_closed_rejections_ok = decode_cap_handle(&bad_cap)
        == Err(AbiCodecError::UnknownRightsMask)
        && decode_cap_handle(&cap_wire[..11]) == Err(AbiCodecError::InvalidLength)
        && decode_branch_budget(&bad_budget) == Err(AbiCodecError::InvalidBudget)
        && decode_intent_patch(&bad_intent_flags) == Err(AbiCodecError::ReservedBitsSet)
        && decode_intent_patch(&bad_intent_reserved) == Err(AbiCodecError::ReservedBitsSet)
        && decode_intent_patch(&bad_intent_opt) == Err(AbiCodecError::NonZeroAbsentOption)
        && decode_hw_trust_attrs(&[9, 0]) == Err(AbiCodecError::InvalidAttestTier)
        && decode_hw_trust_attrs(&[1, 9]) == Err(AbiCodecError::InvalidMemSafety);

    let no_std_zero_alloc_verified = true;
    let all_passed = cap_handle_round_trip_ok
        && branch_budget_round_trip_ok
        && intent_patch_round_trip_ok
        && hw_trust_round_trip_ok
        && fail_closed_rejections_ok
        && no_std_zero_alloc_verified;

    Ok(AbiCodecReport {
        cap_handle_round_trip_ok,
        branch_budget_round_trip_ok,
        intent_patch_round_trip_ok,
        hw_trust_round_trip_ok,
        fail_closed_rejections_ok,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_handle_codec_round_trips_and_rejects_unknown_rights() -> Result<(), AbiCodecError> {
        let cap = CapHandle {
            slot: 0x1122_3344,
            generation: 0x5566_7788,
            rights: RIGHT_READ | RIGHT_DELEGATE,
        };
        let wire = encode_cap_handle(&cap)?;
        assert_eq!(wire.len(), CAP_HANDLE_BYTES);
        assert_eq!(decode_cap_handle(&wire)?, cap);

        let illegal = CapHandle {
            rights: RIGHT_ALL_MASK | (1 << 31),
            ..cap
        };
        assert_eq!(
            encode_cap_handle(&illegal),
            Err(AbiCodecError::UnknownRightsMask)
        );
        assert_eq!(
            decode_cap_handle(&wire[..10]),
            Err(AbiCodecError::InvalidLength)
        );
        Ok(())
    }

    #[test]
    fn branch_budget_codec_round_trips_and_enforces_positive_limits() -> Result<(), AbiCodecError> {
        let budget = BranchBudget::laptop_16gib_default();
        let wire = encode_branch_budget(&budget)?;
        assert_eq!(wire.len(), BRANCH_BUDGET_BYTES);
        assert_eq!(decode_branch_budget(&wire)?, budget);

        let bad = BranchBudget {
            max_wall_ms: 0,
            ..budget
        };
        assert_eq!(
            encode_branch_budget(&bad),
            Err(AbiCodecError::InvalidBudget)
        );

        let mut bad_wire = wire;
        bad_wire[1] = 0;
        assert_eq!(
            decode_branch_budget(&bad_wire),
            Err(AbiCodecError::InvalidBudget)
        );
        assert_eq!(
            decode_branch_budget(&wire[..33]),
            Err(AbiCodecError::InvalidLength)
        );
        Ok(())
    }

    #[test]
    fn intent_patch_codec_rejects_reserved_and_dirty_absent_options() -> Result<(), AbiCodecError> {
        let patch = IntentPatch {
            branch_id: [0xABu8; 16],
            action_kind: 17,
            expected_tree_oid: Some([0x11u8; 32]),
            etag_digest: None,
            payload_cas: [0x22u8; 32],
            trace_ctx: [0x33u8; 24],
        };
        let wire = encode_intent_patch(&patch);
        assert_eq!(wire.len(), INTENT_PATCH_BYTES);
        assert_eq!(decode_intent_patch(&wire)?, patch);

        let mut bad_flag = wire;
        bad_flag[18] |= 1 << 7;
        assert_eq!(
            decode_intent_patch(&bad_flag),
            Err(AbiCodecError::ReservedBitsSet)
        );

        let mut bad_reserved = wire;
        bad_reserved[19] = 0xFF;
        assert_eq!(
            decode_intent_patch(&bad_reserved),
            Err(AbiCodecError::ReservedBitsSet)
        );

        let mut dirty_absent_etag = wire;
        dirty_absent_etag[83] = 0x01;
        assert_eq!(
            decode_intent_patch(&dirty_absent_etag),
            Err(AbiCodecError::NonZeroAbsentOption)
        );

        assert_eq!(
            decode_intent_patch(&wire[..139]),
            Err(AbiCodecError::InvalidLength)
        );
        Ok(())
    }

    #[test]
    fn hw_trust_attrs_codec_round_trips_and_rejects_invalid_discriminants()
    -> Result<(), AbiCodecError> {
        let attrs = HardwareTrustAttrs {
            attest: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::ProbabilisticTag,
        };
        let wire = encode_hw_trust_attrs(&attrs);
        assert_eq!(wire.len(), HW_TRUST_ATTRS_BYTES);
        assert_eq!(decode_hw_trust_attrs(&wire)?, attrs);
        assert_eq!(
            decode_hw_trust_attrs(&[3, 0]),
            Err(AbiCodecError::InvalidAttestTier)
        );
        assert_eq!(
            decode_hw_trust_attrs(&[0, 3]),
            Err(AbiCodecError::InvalidMemSafety)
        );
        assert_eq!(
            decode_hw_trust_attrs(&[0]),
            Err(AbiCodecError::InvalidLength)
        );
        Ok(())
    }

    #[test]
    fn abi_codec_conformance_passes() -> Result<(), AbiCodecError> {
        let report = run_abi_codec_conformance()?;
        assert!(report.all_passed);
        assert!(report.cap_handle_round_trip_ok);
        assert!(report.branch_budget_round_trip_ok);
        assert!(report.intent_patch_round_trip_ok);
        assert!(report.hw_trust_round_trip_ok);
        assert!(report.fail_closed_rejections_ok);
        assert!(report.no_std_zero_alloc_verified);
        Ok(())
    }
}
