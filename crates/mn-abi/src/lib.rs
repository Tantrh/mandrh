//! Transport-free `#![no_std]` capability micro-core (`mn-abi-v1`, 12 operations).

#![no_std]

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

/// Act-2 stop-loss gate identifiers (`ADR-0020` / `ADR-0032`).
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
    /// Returns conservative default caps for a `16 GiB` host running local LLM inference.
    pub const fn laptop_16gib_default() -> Self {
        Self {
            max_branches: 1,
            max_depth: 1,
            max_decode_tokens: 16_384,
            max_usd_micros: 100_000,
            max_dirty_ram_mib: 1_536,
            max_dirty_disk_mib: 2_048,
            max_wall_ms: 120_000,
        }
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

/// Additive Ring-1 TLV frame header (`mandrh:abi@0.1.0-preview`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtTlvHeader {
    pub tag: u16,
    pub critical: bool,
    pub len: u16,
}

impl ExtTlvHeader {
    /// Returns `true` when an older `N-1` peer may safely skip this TLV entry.
    pub const fn can_skip_if_unknown(self) -> bool {
        !self.critical
    }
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
    }
}
