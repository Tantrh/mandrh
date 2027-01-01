//! Transport-free `#![no_std]` capability micro-core (`mn-abi-v1`, 12 operations).

#![no_std]

pub mod cap_audit;
pub mod cap_ring;
pub mod cap_table;
pub mod codec;
pub mod quota_ledger;
pub mod rpc;
pub mod trace;

/// Maximum number of frozen Ring-0 operations in `mn-abi-v1`.
pub const MAX_RING0_OPS: usize = 12;

/// Ring-0 capability micro-core operations (zero POSIX FDs, `ioctl`, or `errno`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AbiOp {
    CapInvoke = 0x01,
    CapGrant = 0x02,
    CapRevoke = 0x03,
    BlobSeal = 0x04,
    BlobMap = 0x05,
    EventPoll = 0x06,
    ClockRead = 0x07,
    RngReseed = 0x08,
    ForkQuiesce = 0x09,
    IntentEmit = 0x0A,
    TraceBind = 0x0B,
    Yield = 0x0C,
}

impl AbiOp {
    /// Complete ordered table of Ring-0 operations.
    pub const ALL: [Self; MAX_RING0_OPS] = [
        Self::CapInvoke,
        Self::CapGrant,
        Self::CapRevoke,
        Self::BlobSeal,
        Self::BlobMap,
        Self::EventPoll,
        Self::ClockRead,
        Self::RngReseed,
        Self::ForkQuiesce,
        Self::IntentEmit,
        Self::TraceBind,
        Self::Yield,
    ];

    /// Parses an opcode byte into an `AbiOp`.
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::CapInvoke),
            0x02 => Some(Self::CapGrant),
            0x03 => Some(Self::CapRevoke),
            0x04 => Some(Self::BlobSeal),
            0x05 => Some(Self::BlobMap),
            0x06 => Some(Self::EventPoll),
            0x07 => Some(Self::ClockRead),
            0x08 => Some(Self::RngReseed),
            0x09 => Some(Self::ForkQuiesce),
            0x0A => Some(Self::IntentEmit),
            0x0B => Some(Self::TraceBind),
            0x0C => Some(Self::Yield),
            _ => None,
        }
    }
}

/// Mandrh execution substrate axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MandrhSubstrate {
    UserspaceHost = 0,
    ImmutableLinuxUki = 1,
    DistributedSsiMesh = 2,
    BareMetalHypervisor = 3,
}

/// Act-2 stop-loss gate identifiers (`ADR-0020` / `ADR-0033`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StopLossGate {
    Mn0 = 0,
    Mn1 = 1,
    Mn2 = 2,
    Mn3 = 3,
}

/// Orthogonal attestation attribute (never equated to memory safety tagging).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum AttestTier {
    None = 0,
    MeasuredBoot = 1,
    ConfidentialRam = 2,
}

/// Orthogonal memory-safety hardware attribute (`ARM MTE` is probabilistic; `CHERI` is deterministic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MemSafety {
    None = 0,
    ProbabilisticTag = 1,
    HardwareCap = 2,
}

/// Orthogonal hardware-trust attribute bundle evaluated by Cedar policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareTrustAttrs {
    pub attest: AttestTier,
    pub mem_safety: MemSafety,
}

impl HardwareTrustAttrs {
    /// Returns `true` if `self` satisfies a policy requiring `min_attest` and `require_hw_cap`.
    pub const fn satisfies(self, min_attest: AttestTier, require_hw_cap: bool) -> bool {
        if (self.attest as u8) < (min_attest as u8) {
            return false;
        }
        if require_hw_cap && !matches!(self.mem_safety, MemSafety::HardwareCap) {
            return false;
        }
        true
    }
}

/// Bitmask rights carried by an unforgeable capability handle.
pub const RIGHT_READ: u32 = 1 << 0;
pub const RIGHT_WRITE: u32 = 1 << 1;
pub const RIGHT_DELEGATE: u32 = 1 << 2;
pub const RIGHT_INTENT: u32 = 1 << 3;

/// Unforgeable generational capability handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapHandle {
    pub slot: u32,
    pub generation: u32,
    pub rights: u32,
}

impl CapHandle {
    /// Returns attenuated rights (monotonic: never widens privileges).
    pub const fn attenuate(self, mask: u32) -> Self {
        Self {
            slot: self.slot,
            generation: self.generation,
            rights: self.rights & mask,
        }
    }
}

/// Hard resource budget enforced on every speculative `fork_world()` tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BranchBudget {
    pub max_branches: u8,
    pub max_depth: u8,
    pub max_decode_tokens: u64,
    pub max_usd_micros: u64,
    pub max_dirty_ram_mib: u32,
    pub max_dirty_disk_mib: u32,
    pub max_wall_ms: u64,
}

impl BranchBudget {
    /// Conservative active branch default for a `16 GiB` host running local LLM inference.
    pub const DEFAULT_16GIB_MAX_BRANCHES: u8 = 1;

    /// Hard upper ceiling for concurrent speculative branches on a `16 GiB` host.
    pub const HARD_MAX_BRANCHES: u8 = 4;

    /// Returns conservative default caps for a `16 GiB` host running local LLM inference.
    pub const fn laptop_16gib_default() -> Self {
        Self {
            max_branches: Self::DEFAULT_16GIB_MAX_BRANCHES,
            max_depth: 1,
            max_decode_tokens: 16_384,
            max_usd_micros: 100_000,
            max_dirty_ram_mib: 1_536,
            max_dirty_disk_mib: 2_048,
            max_wall_ms: 120_000,
        }
    }

    /// Returns `true` when all required budget limits are strictly positive and within hard caps.
    pub const fn validate(&self) -> bool {
        self.max_branches > 0
            && self.max_branches <= Self::HARD_MAX_BRANCHES
            && self.max_depth > 0
            && self.max_dirty_ram_mib > 0
            && self.max_dirty_disk_mib > 0
            && self.max_wall_ms > 0
    }
}

/// Declarative write-ahead intent emitted by an `AirgapLocal` speculative branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentPatch {
    pub branch_id: [u8; 16],
    pub action_kind: u16,
    pub expected_tree_oid: Option<[u8; 32]>,
    pub etag_digest: Option<[u8; 32]>,
    pub payload_cas: [u8; 32],
    pub trace_ctx: [u8; 24],
}

/// Fixed byte width of an encoded [`ExtTlvHeader`] (`tag u16 LE`, `flags u8`, `len u32 LE`).
pub const TLV_HEADER_BYTES: usize = 7;

/// Flag bit indicating a critical TLV entry that unknown `N-1` peers must reject.
pub const TLV_FLAG_CRITICAL: u8 = 1 << 0;

/// Typed errors returned while decoding or walking Ring-1 TLV streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlvError {
    TruncatedHeader,
    TruncatedPayload,
    ReservedFlagsSet,
    UnsupportedCriticalTag(u16),
    InvalidPayload,
}

/// Additive Ring-1 TLV frame header (`mandrh:abi@0.1.0-preview`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtTlvHeader {
    pub tag: u16,
    pub critical: bool,
    pub len: u32,
}

impl ExtTlvHeader {
    /// Returns `true` when an older `N-1` peer may safely skip this TLV entry.
    pub const fn can_skip_if_unknown(self) -> bool {
        !self.critical
    }

    /// Encodes the TLV header into canonical little-endian wire bytes.
    pub const fn encode(&self) -> [u8; TLV_HEADER_BYTES] {
        let tag_bytes = self.tag.to_le_bytes();
        let len_bytes = self.len.to_le_bytes();
        let flags = if self.critical { TLV_FLAG_CRITICAL } else { 0 };
        [
            tag_bytes[0],
            tag_bytes[1],
            flags,
            len_bytes[0],
            len_bytes[1],
            len_bytes[2],
            len_bytes[3],
        ]
    }

    /// Decodes a TLV header from the leading [`TLV_HEADER_BYTES`] bytes of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, TlvError> {
        if bytes.len() < TLV_HEADER_BYTES {
            return Err(TlvError::TruncatedHeader);
        }
        let flags = bytes[2];
        if (flags & !TLV_FLAG_CRITICAL) != 0 {
            return Err(TlvError::ReservedFlagsSet);
        }
        let tag = u16::from_le_bytes([bytes[0], bytes[1]]);
        let len = u32::from_le_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]);
        Ok(Self {
            tag,
            critical: (flags & TLV_FLAG_CRITICAL) != 0,
            len,
        })
    }
}

/// Walks a contiguous stream of Ring-1 TLV entries, skipping unknown non-critical tags
/// and failing closed on truncation, reserved flags, or unknown critical tags.
pub fn walk_tlv_stream(buf: &[u8], known_critical_tags: &[u16]) -> Result<usize, TlvError> {
    let mut offset = 0usize;
    let mut count = 0usize;
    while offset < buf.len() {
        let hdr = ExtTlvHeader::decode(&buf[offset..])?;
        offset = offset.saturating_add(TLV_HEADER_BYTES);
        let payload_len = usize::try_from(hdr.len).map_err(|_| TlvError::TruncatedPayload)?;
        let Some(end) = offset.checked_add(payload_len) else {
            return Err(TlvError::TruncatedPayload);
        };
        if end > buf.len() {
            return Err(TlvError::TruncatedPayload);
        }
        if hdr.critical && !known_critical_tags.contains(&hdr.tag) {
            return Err(TlvError::UnsupportedCriticalTag(hdr.tag));
        }
        offset = end;
        count = count.saturating_add(1);
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring0_has_twelve_unique_opcodes() {
        assert_eq!(AbiOp::ALL.len(), MAX_RING0_OPS);
        for (idx, op) in AbiOp::ALL.iter().enumerate() {
            assert_eq!(AbiOp::from_u8(*op as u8), Some(*op));
            for other in &AbiOp::ALL[idx + 1..] {
                assert_ne!(*op, *other);
            }
        }
        assert_eq!(AbiOp::from_u8(0x00), None);
        assert_eq!(AbiOp::from_u8(0x0D), None);
    }

    #[test]
    fn capability_attenuation_never_widens() {
        let cap = CapHandle {
            slot: 1,
            generation: 7,
            rights: RIGHT_READ | RIGHT_DELEGATE,
        };
        let child = cap.attenuate(RIGHT_READ | RIGHT_WRITE);
        assert_eq!(child.rights, RIGHT_READ);
    }

    #[test]
    fn mte_does_not_satisfy_hardware_cap_policy() {
        let mte_host = HardwareTrustAttrs {
            attest: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::ProbabilisticTag,
        };
        assert!(mte_host.satisfies(AttestTier::MeasuredBoot, false));
        assert!(!mte_host.satisfies(AttestTier::MeasuredBoot, true));
        assert!(!mte_host.satisfies(AttestTier::ConfidentialRam, false));
    }

    #[test]
    fn non_critical_tlv_is_skippable() {
        let hdr = ExtTlvHeader {
            tag: 0x0007,
            critical: false,
            len: 40,
        };
        assert!(hdr.can_skip_if_unknown());
        assert_eq!(hdr.encode(), [0x07, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn tlv_header_round_trips_and_rejects_bad_flags_or_truncation() {
        let hdr = ExtTlvHeader {
            tag: 0x0042,
            critical: true,
            len: 3,
        };
        let encoded = hdr.encode();
        assert_eq!(encoded, [0x42, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00]);
        assert_eq!(ExtTlvHeader::decode(&encoded), Ok(hdr));
        assert_eq!(
            ExtTlvHeader::decode(&encoded[..TLV_HEADER_BYTES - 1]),
            Err(TlvError::TruncatedHeader)
        );
        let mut bad_flags = encoded;
        bad_flags[2] = 0x02;
        assert_eq!(
            ExtTlvHeader::decode(&bad_flags),
            Err(TlvError::ReservedFlagsSet)
        );
    }

    #[test]
    fn walk_tlv_stream_skips_non_critical_and_rejects_unknown_critical() {
        let mut buf = [0u8; 20];
        let h1 = ExtTlvHeader {
            tag: 0x0007,
            critical: false,
            len: 2,
        }
        .encode();
        let h2 = ExtTlvHeader {
            tag: 0x0009,
            critical: true,
            len: 4,
        }
        .encode();
        buf[0..7].copy_from_slice(&h1);
        buf[7..9].copy_from_slice(&[0xAA, 0xBB]);
        buf[9..16].copy_from_slice(&h2);
        buf[16..20].copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(walk_tlv_stream(&buf, &[0x0009]), Ok(2));
        assert_eq!(
            walk_tlv_stream(&buf, &[]),
            Err(TlvError::UnsupportedCriticalTag(0x0009))
        );
        assert_eq!(
            walk_tlv_stream(&buf[..19], &[0x0009]),
            Err(TlvError::TruncatedPayload)
        );
    }

    #[test]
    fn branch_budget_validate_rejects_zero_limits() {
        let ok = BranchBudget::laptop_16gib_default();
        assert!(ok.validate());
        assert!(
            !(BranchBudget {
                max_branches: 0,
                ..ok
            })
            .validate()
        );
        assert!(
            !(BranchBudget {
                max_branches: BranchBudget::HARD_MAX_BRANCHES + 1,
                ..ok
            })
            .validate()
        );
        assert!(
            (BranchBudget {
                max_branches: BranchBudget::HARD_MAX_BRANCHES,
                ..ok
            })
            .validate()
        );
        assert!(!(BranchBudget { max_depth: 0, ..ok }).validate());
        assert!(
            !(BranchBudget {
                max_dirty_ram_mib: 0,
                ..ok
            })
            .validate()
        );
        assert!(
            !(BranchBudget {
                max_dirty_disk_mib: 0,
                ..ok
            })
            .validate()
        );
        assert!(
            !(BranchBudget {
                max_wall_ms: 0,
                ..ok
            })
            .validate()
        );
    }
}
