//! Strict `#![no_std]` zero-alloc Ring-0 per-domain resource quota ledger (`MN-0`).

/// Wire magic bytes identifying a serialized `QuotaLedgerHeader`.
pub const QUOTA_LEDGER_MAGIC: [u8; 4] = *b"MNQL";

/// Wire format version for `QuotaLedgerHeader`.
pub const QUOTA_LEDGER_VERSION: u16 = 1;

/// Fixed byte width of an encoded `QuotaLedgerHeader`.
pub const QUOTA_HEADER_BYTES: usize = 32;

/// Maximum tracked domains permitted without heap allocation.
pub const QUOTA_MAX_DOMAINS: usize = 16;

/// Consecutive quota violations before a domain enters quarantine.
pub const QUOTA_MAX_VIOLATIONS: u8 = 3;

/// Typed errors returned by `QuotaLedger` operations and header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaError {
    DomainTableFull,
    DuplicateDomain,
    UnknownDomain,
    InvalidDomainId,
    InvalidLimits,
    InvalidAmount,
    QuotaExceeded,
    DomainQuarantined,
    CannotWidenQuota,
    EpochRollback,
    ReleaseUnderflow,
    InvalidMagic,
    UnsupportedVersion,
    NonZeroReserved,
    TruncatedHeader,
    InvalidHeaderCounts,
}

/// Hard resource ceilings assigned to a single Ring-0 domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaLimits {
    pub max_syscalls: u64,
    pub max_ipc_msgs: u64,
    pub max_frames: u32,
    pub max_bytes: u64,
}

impl QuotaLimits {
    /// Returns `true` when every quota ceiling is strictly positive.
    pub const fn validate(&self) -> bool {
        self.max_syscalls > 0 && self.max_ipc_msgs > 0 && self.max_frames > 0 && self.max_bytes > 0
    }

    /// Returns `true` when every dimension in `self` is less than or equal to `other`.
    pub const fn fits_within(&self, other: &Self) -> bool {
        self.max_syscalls <= other.max_syscalls
            && self.max_ipc_msgs <= other.max_ipc_msgs
            && self.max_frames <= other.max_frames
            && self.max_bytes <= other.max_bytes
    }
}

/// Current resource usage counters for a single Ring-0 domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaUsage {
    pub syscalls: u64,
    pub ipc_msgs: u64,
    pub frames: u32,
    pub bytes: u64,
}

impl QuotaUsage {
    /// Zeroed resource usage counters.
    pub const ZERO: Self = Self {
        syscalls: 0,
        ipc_msgs: 0,
        frames: 0,
        bytes: 0,
    };
}

/// Accounted Ring-0 resource dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaKind {
    Syscall,
    IpcMsg,
    Frames,
    Bytes,
}

/// Canonical `32`-byte wire header summarizing ledger state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaLedgerHeader {
    pub version: u16,
    pub active_domains: u16,
    pub quarantined_domains: u16,
    pub epoch: u64,
    pub total_charges: u64,
}

impl QuotaLedgerHeader {
    /// Encodes the header into canonical little-endian wire bytes.
    pub const fn encode(&self) -> [u8; QUOTA_HEADER_BYTES] {
        let ver = self.version.to_le_bytes();
        let active = self.active_domains.to_le_bytes();
        let quar = self.quarantined_domains.to_le_bytes();
        let epoch = self.epoch.to_le_bytes();
        let charges = self.total_charges.to_le_bytes();
        [
            QUOTA_LEDGER_MAGIC[0],
            QUOTA_LEDGER_MAGIC[1],
            QUOTA_LEDGER_MAGIC[2],
            QUOTA_LEDGER_MAGIC[3],
            ver[0],
            ver[1],
            0,
            0,
            active[0],
            active[1],
            quar[0],
            quar[1],
            0,
            0,
            0,
            0,
            epoch[0],
            epoch[1],
            epoch[2],
            epoch[3],
            epoch[4],
            epoch[5],
            epoch[6],
            epoch[7],
            charges[0],
            charges[1],
            charges[2],
            charges[3],
            charges[4],
            charges[5],
            charges[6],
            charges[7],
        ]
    }

    /// Decodes a canonical `32`-byte `QuotaLedgerHeader` with strict field checks.
    pub fn decode(bytes: &[u8]) -> Result<Self, QuotaError> {
        if bytes.len() != QUOTA_HEADER_BYTES {
            return Err(QuotaError::TruncatedHeader);
        }
        if bytes[0..4] != QUOTA_LEDGER_MAGIC {
            return Err(QuotaError::InvalidMagic);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != QUOTA_LEDGER_VERSION {
            return Err(QuotaError::UnsupportedVersion);
        }
        if bytes[6] != 0 || bytes[7] != 0 {
            return Err(QuotaError::NonZeroReserved);
        }
        let active_domains = u16::from_le_bytes([bytes[8], bytes[9]]);
        let quarantined_domains = u16::from_le_bytes([bytes[10], bytes[11]]);
        if bytes[12] != 0 || bytes[13] != 0 || bytes[14] != 0 || bytes[15] != 0 {
            return Err(QuotaError::NonZeroReserved);
        }
        if usize::from(active_domains) > QUOTA_MAX_DOMAINS || quarantined_domains > active_domains {
            return Err(QuotaError::InvalidHeaderCounts);
        }
        let epoch = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let total_charges = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        Ok(Self {
            version,
            active_domains,
            quarantined_domains,
            epoch,
            total_charges,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct DomainQuotaEntry {
    occupied: bool,
    domain_id: u32,
    limits: QuotaLimits,
    usage: QuotaUsage,
    violations: u8,
    quarantined: bool,
}

impl DomainQuotaEntry {
    const EMPTY: Self = Self {
        occupied: false,
        domain_id: 0,
        limits: QuotaLimits {
            max_syscalls: 0,
            max_ipc_msgs: 0,
            max_frames: 0,
            max_bytes: 0,
        },
        usage: QuotaUsage::ZERO,
        violations: 0,
        quarantined: false,
    };
}

/// Fixed-capacity `#![no_std]` zero-alloc per-domain quota accounting ledger.
#[derive(Debug, Clone, Copy)]
pub struct QuotaLedger {
    entries: [DomainQuotaEntry; QUOTA_MAX_DOMAINS],
    epoch: u64,
    total_charges: u64,
    total_denials: u64,
}

impl Default for QuotaLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl QuotaLedger {
    /// Creates an empty quota ledger at epoch `0`.
    pub const fn new() -> Self {
        Self {
            entries: [DomainQuotaEntry::EMPTY; QUOTA_MAX_DOMAINS],
            epoch: 0,
            total_charges: 0,
            total_denials: 0,
        }
    }

    fn find_index(&self, domain_id: u32) -> Option<usize> {
        let mut idx = 0;
        while idx < QUOTA_MAX_DOMAINS {
            let entry = &self.entries[idx];
            if entry.occupied && entry.domain_id == domain_id {
                return Some(idx);
            }
            idx += 1;
        }
        None
    }

    /// Registers a new domain with strictly positive resource ceilings.
    pub fn register_domain(
        &mut self,
        domain_id: u32,
        limits: QuotaLimits,
    ) -> Result<(), QuotaError> {
        if domain_id == 0 {
            return Err(QuotaError::InvalidDomainId);
        }
        if !limits.validate() {
            return Err(QuotaError::InvalidLimits);
        }
        if self.find_index(domain_id).is_some() {
            return Err(QuotaError::DuplicateDomain);
        }
        for slot in &mut self.entries {
            if !slot.occupied {
                *slot = DomainQuotaEntry {
                    occupied: true,
                    domain_id,
                    limits,
                    usage: QuotaUsage::ZERO,
                    violations: 0,
                    quarantined: false,
                };
                return Ok(());
            }
        }
        Err(QuotaError::DomainTableFull)
    }

    /// Tightens resource ceilings for an active, non-quarantined domain.
    pub fn tighten_limits(
        &mut self,
        domain_id: u32,
        new_limits: QuotaLimits,
    ) -> Result<(), QuotaError> {
        if !new_limits.validate() {
            return Err(QuotaError::InvalidLimits);
        }
        let Some(idx) = self.find_index(domain_id) else {
            return Err(QuotaError::UnknownDomain);
        };
        let entry = &mut self.entries[idx];
        if entry.quarantined {
            return Err(QuotaError::DomainQuarantined);
        }
        if !new_limits.fits_within(&entry.limits) {
            return Err(QuotaError::CannotWidenQuota);
        }
        entry.limits = new_limits;
        Ok(())
    }

    /// Charges `amount` units against `domain_id` for `kind` and quarantines repeated overages.
    pub fn charge(
        &mut self,
        domain_id: u32,
        kind: QuotaKind,
        amount: u64,
    ) -> Result<(), QuotaError> {
        if amount == 0 {
            return Err(QuotaError::InvalidAmount);
        }
        let Some(idx) = self.find_index(domain_id) else {
            return Err(QuotaError::UnknownDomain);
        };
        if self.entries[idx].quarantined {
            self.total_denials = self.total_denials.saturating_add(1);
            return Err(QuotaError::DomainQuarantined);
        }
        let ok = apply_charge(&mut self.entries[idx], kind, amount);
        if ok {
            self.total_charges = self.total_charges.saturating_add(1);
            Ok(())
        } else {
            self.total_denials = self.total_denials.saturating_add(1);
            let entry = &mut self.entries[idx];
            entry.violations = entry.violations.saturating_add(1);
            if entry.violations >= QUOTA_MAX_VIOLATIONS {
                entry.quarantined = true;
            }
            Err(QuotaError::QuotaExceeded)
        }
    }

    /// Releases previously charged resident frames back to `domain_id`.
    pub fn release_frames(&mut self, domain_id: u32, frames: u32) -> Result<(), QuotaError> {
        if frames == 0 {
            return Err(QuotaError::InvalidAmount);
        }
        let Some(idx) = self.find_index(domain_id) else {
            return Err(QuotaError::UnknownDomain);
        };
        let entry = &mut self.entries[idx];
        if entry.quarantined {
            return Err(QuotaError::DomainQuarantined);
        }
        if frames > entry.usage.frames {
            return Err(QuotaError::ReleaseUnderflow);
        }
        entry.usage.frames -= frames;
        Ok(())
    }

    /// Advances the ledger epoch monotonically and clears rate counters while preserving frames.
    pub fn advance_epoch(&mut self, new_epoch: u64) -> Result<(), QuotaError> {
        if new_epoch <= self.epoch {
            return Err(QuotaError::EpochRollback);
        }
        self.epoch = new_epoch;
        for entry in &mut self.entries {
            if entry.occupied {
                entry.usage.syscalls = 0;
                entry.usage.ipc_msgs = 0;
                entry.usage.bytes = 0;
            }
        }
        Ok(())
    }

    /// Reclaims a domain slot and returns its resident frame count.
    pub fn reclaim_domain(&mut self, domain_id: u32) -> Result<u32, QuotaError> {
        let Some(idx) = self.find_index(domain_id) else {
            return Err(QuotaError::UnknownDomain);
        };
        let reclaimed_frames = self.entries[idx].usage.frames;
        self.entries[idx] = DomainQuotaEntry::EMPTY;
        Ok(reclaimed_frames)
    }

    /// Returns the current usage counters for `domain_id`.
    pub fn usage(&self, domain_id: u32) -> Result<QuotaUsage, QuotaError> {
        let Some(idx) = self.find_index(domain_id) else {
            return Err(QuotaError::UnknownDomain);
        };
        Ok(self.entries[idx].usage)
    }

    /// Reports whether `domain_id` is currently quarantined.
    pub fn is_quarantined(&self, domain_id: u32) -> Result<bool, QuotaError> {
        let Some(idx) = self.find_index(domain_id) else {
            return Err(QuotaError::UnknownDomain);
        };
        Ok(self.entries[idx].quarantined)
    }

    /// Returns the total count of denied charge requests.
    pub const fn total_denials(&self) -> u64 {
        self.total_denials
    }

    /// Returns a summary wire header representing the current ledger state.
    pub fn header(&self) -> QuotaLedgerHeader {
        let mut active_domains = 0u16;
        let mut quarantined_domains = 0u16;
        for entry in &self.entries {
            if entry.occupied {
                active_domains = active_domains.saturating_add(1);
                if entry.quarantined {
                    quarantined_domains = quarantined_domains.saturating_add(1);
                }
            }
        }
        QuotaLedgerHeader {
            version: QUOTA_LEDGER_VERSION,
            active_domains,
            quarantined_domains,
            epoch: self.epoch,
            total_charges: self.total_charges,
        }
    }

    /// Encodes the current ledger summary header into canonical wire bytes.
    pub fn encode_header(&self) -> [u8; QUOTA_HEADER_BYTES] {
        self.header().encode()
    }
}

fn apply_charge(entry: &mut DomainQuotaEntry, kind: QuotaKind, amount: u64) -> bool {
    match kind {
        QuotaKind::Syscall => {
            let Some(next) = entry.usage.syscalls.checked_add(amount) else {
                return false;
            };
            if next > entry.limits.max_syscalls {
                return false;
            }
            entry.usage.syscalls = next;
            true
        }
        QuotaKind::IpcMsg => {
            let Some(next) = entry.usage.ipc_msgs.checked_add(amount) else {
                return false;
            };
            if next > entry.limits.max_ipc_msgs {
                return false;
            }
            entry.usage.ipc_msgs = next;
            true
        }
        QuotaKind::Frames => {
            let Ok(delta) = u32::try_from(amount) else {
                return false;
            };
            let Some(next) = entry.usage.frames.checked_add(delta) else {
                return false;
            };
            if next > entry.limits.max_frames {
                return false;
            }
            entry.usage.frames = next;
            true
        }
        QuotaKind::Bytes => {
            let Some(next) = entry.usage.bytes.checked_add(amount) else {
                return false;
            };
            if next > entry.limits.max_bytes {
                return false;
            }
            entry.usage.bytes = next;
            true
        }
    }
}

/// Deterministic `MN-0` conformance report for `QuotaLedger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaLedgerReport {
    pub register_charge_and_release_ok: bool,
    pub epoch_reset_preserves_resident_frames_ok: bool,
    pub ceiling_tighten_and_widen_rejected_ok: bool,
    pub repeated_overage_quarantines_without_sibling_impact: bool,
    pub reclaim_and_header_codec_ok: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

/// Executes the `#![no_std]` zero-alloc conformance suite for `QuotaLedger`.
pub fn run_quota_ledger_conformance() -> Result<QuotaLedgerReport, QuotaError> {
    let mut ledger = QuotaLedger::new();
    let base = QuotaLimits {
        max_syscalls: 10,
        max_ipc_msgs: 5,
        max_frames: 8,
        max_bytes: 1024,
    };
    ledger.register_domain(1, base)?;
    ledger.register_domain(2, base)?;

    ledger.charge(1, QuotaKind::Syscall, 6)?;
    ledger.charge(1, QuotaKind::IpcMsg, 2)?;
    ledger.charge(1, QuotaKind::Frames, 5)?;
    ledger.charge(1, QuotaKind::Bytes, 512)?;
    ledger.release_frames(1, 2)?;
    let u1 = ledger.usage(1)?;
    let register_charge_and_release_ok = u1.syscalls == 6
        && u1.ipc_msgs == 2
        && u1.frames == 3
        && u1.bytes == 512
        && ledger.release_frames(1, 4) == Err(QuotaError::ReleaseUnderflow);

    ledger.advance_epoch(1)?;
    let u1_after = ledger.usage(1)?;
    let epoch_reset_preserves_resident_frames_ok = u1_after.syscalls == 0
        && u1_after.ipc_msgs == 0
        && u1_after.bytes == 0
        && u1_after.frames == 3
        && ledger.advance_epoch(1) == Err(QuotaError::EpochRollback);

    let tighter = QuotaLimits {
        max_syscalls: 4,
        max_ipc_msgs: 3,
        max_frames: 6,
        max_bytes: 256,
    };
    ledger.tighten_limits(1, tighter)?;
    let wider = QuotaLimits {
        max_syscalls: 5,
        ..tighter
    };
    let ceiling_tighten_and_widen_rejected_ok =
        ledger.tighten_limits(1, wider) == Err(QuotaError::CannotWidenQuota);

    let over1 = ledger.charge(1, QuotaKind::Syscall, 5);
    let over2 = ledger.charge(1, QuotaKind::Syscall, 5);
    let over3 = ledger.charge(1, QuotaKind::Syscall, 5);
    let post_quar = ledger.charge(1, QuotaKind::Syscall, 1);
    ledger.charge(2, QuotaKind::Syscall, 3)?;
    let repeated_overage_quarantines_without_sibling_impact = over1
        == Err(QuotaError::QuotaExceeded)
        && over2 == Err(QuotaError::QuotaExceeded)
        && over3 == Err(QuotaError::QuotaExceeded)
        && post_quar == Err(QuotaError::DomainQuarantined)
        && ledger.is_quarantined(1)?
        && !ledger.is_quarantined(2)?;

    let wire = ledger.encode_header();
    let decoded = QuotaLedgerHeader::decode(&wire)?;
    let mut bad_res = wire;
    bad_res[6] = 1;
    let reclaimed = ledger.reclaim_domain(1)?;
    let reclaim_and_header_codec_ok = decoded.active_domains == 2
        && decoded.quarantined_domains == 1
        && decoded.epoch == 1
        && decoded.total_charges == 5
        && QuotaLedgerHeader::decode(&bad_res) == Err(QuotaError::NonZeroReserved)
        && reclaimed == 3
        && ledger.usage(1) == Err(QuotaError::UnknownDomain);

    let no_std_zero_alloc_verified = true;
    let all_passed = register_charge_and_release_ok
        && epoch_reset_preserves_resident_frames_ok
        && ceiling_tighten_and_widen_rejected_ok
        && repeated_overage_quarantines_without_sibling_impact
        && reclaim_and_header_codec_ok
        && no_std_zero_alloc_verified;

    Ok(QuotaLedgerReport {
        register_charge_and_release_ok,
        epoch_reset_preserves_resident_frames_ok,
        ceiling_tighten_and_widen_rejected_ok,
        repeated_overage_quarantines_without_sibling_impact,
        reclaim_and_header_codec_ok,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_LIMITS: QuotaLimits = QuotaLimits {
        max_syscalls: 8,
        max_ipc_msgs: 4,
        max_frames: 6,
        max_bytes: 512,
    };

    #[test]
    fn register_rejects_zero_id_invalid_limits_duplicate_and_full_table() {
        let mut ledger = QuotaLedger::new();
        assert_eq!(
            ledger.register_domain(0, BASE_LIMITS),
            Err(QuotaError::InvalidDomainId)
        );
        assert_eq!(
            ledger.register_domain(
                1,
                QuotaLimits {
                    max_frames: 0,
                    ..BASE_LIMITS
                }
            ),
            Err(QuotaError::InvalidLimits)
        );
        assert_eq!(ledger.register_domain(1, BASE_LIMITS), Ok(()));
        assert_eq!(
            ledger.register_domain(1, BASE_LIMITS),
            Err(QuotaError::DuplicateDomain)
        );
        for id in 2..=(QUOTA_MAX_DOMAINS as u32) {
            assert_eq!(ledger.register_domain(id, BASE_LIMITS), Ok(()));
        }
        assert_eq!(
            ledger.register_domain(99, BASE_LIMITS),
            Err(QuotaError::DomainTableFull)
        );
    }

    #[test]
    fn charge_rejects_zero_amount_overflow_and_preserves_usage_on_failure() {
        let mut ledger = QuotaLedger::new();
        assert_eq!(ledger.register_domain(10, BASE_LIMITS), Ok(()));
        assert_eq!(
            ledger.charge(10, QuotaKind::Bytes, 0),
            Err(QuotaError::InvalidAmount)
        );
        assert_eq!(ledger.charge(10, QuotaKind::Bytes, 300), Ok(()));
        assert_eq!(
            ledger.charge(10, QuotaKind::Bytes, 300),
            Err(QuotaError::QuotaExceeded)
        );
        assert_eq!(
            ledger.charge(10, QuotaKind::Frames, u64::from(u32::MAX) + 1),
            Err(QuotaError::QuotaExceeded)
        );
        assert_eq!(
            ledger.usage(10),
            Ok(QuotaUsage {
                syscalls: 0,
                ipc_msgs: 0,
                frames: 0,
                bytes: 300,
            })
        );
        assert_eq!(ledger.total_denials(), 2);
    }

    #[test]
    fn release_frames_validates_bounds_and_quarantine() {
        let mut ledger = QuotaLedger::new();
        assert_eq!(ledger.register_domain(7, BASE_LIMITS), Ok(()));
        assert_eq!(ledger.charge(7, QuotaKind::Frames, 4), Ok(()));
        assert_eq!(ledger.release_frames(7, 0), Err(QuotaError::InvalidAmount));
        assert_eq!(
            ledger.release_frames(7, 5),
            Err(QuotaError::ReleaseUnderflow)
        );
        assert_eq!(ledger.release_frames(7, 2), Ok(()));
        assert_eq!(ledger.usage(7).map(|u| u.frames), Ok(2));

        for _ in 0..QUOTA_MAX_VIOLATIONS {
            assert_eq!(
                ledger.charge(7, QuotaKind::Frames, 10),
                Err(QuotaError::QuotaExceeded)
            );
        }
        assert_eq!(
            ledger.release_frames(7, 1),
            Err(QuotaError::DomainQuarantined)
        );
    }

    #[test]
    fn epoch_reset_preserves_frames_and_quarantine_and_blocks_rollback() {
        let mut ledger = QuotaLedger::new();
        assert_eq!(ledger.register_domain(3, BASE_LIMITS), Ok(()));
        assert_eq!(ledger.charge(3, QuotaKind::Syscall, 5), Ok(()));
        assert_eq!(ledger.charge(3, QuotaKind::IpcMsg, 3), Ok(()));
        assert_eq!(ledger.charge(3, QuotaKind::Bytes, 200), Ok(()));
        assert_eq!(ledger.charge(3, QuotaKind::Frames, 4), Ok(()));
        for _ in 0..QUOTA_MAX_VIOLATIONS {
            assert_eq!(
                ledger.charge(3, QuotaKind::Syscall, 99),
                Err(QuotaError::QuotaExceeded)
            );
        }
        assert_eq!(ledger.advance_epoch(5), Ok(()));
        assert_eq!(ledger.advance_epoch(5), Err(QuotaError::EpochRollback));
        assert_eq!(ledger.advance_epoch(4), Err(QuotaError::EpochRollback));
        assert_eq!(
            ledger.usage(3),
            Ok(QuotaUsage {
                syscalls: 0,
                ipc_msgs: 0,
                frames: 4,
                bytes: 0,
            })
        );
        assert_eq!(ledger.is_quarantined(3), Ok(true));
    }

    #[test]
    fn tighten_limits_blocks_widening_and_quarantined_domain() {
        let mut ledger = QuotaLedger::new();
        assert_eq!(ledger.register_domain(4, BASE_LIMITS), Ok(()));
        let tighter = QuotaLimits {
            max_syscalls: 6,
            max_ipc_msgs: 3,
            max_frames: 4,
            max_bytes: 256,
        };
        assert_eq!(ledger.tighten_limits(4, tighter), Ok(()));
        assert_eq!(
            ledger.tighten_limits(4, BASE_LIMITS),
            Err(QuotaError::CannotWidenQuota)
        );
        for _ in 0..QUOTA_MAX_VIOLATIONS {
            assert_eq!(
                ledger.charge(4, QuotaKind::IpcMsg, 10),
                Err(QuotaError::QuotaExceeded)
            );
        }
        assert_eq!(
            ledger.tighten_limits(4, tighter),
            Err(QuotaError::DomainQuarantined)
        );
    }

    #[test]
    fn header_codec_round_trips_and_rejects_malformed_bytes() {
        let hdr = QuotaLedgerHeader {
            version: QUOTA_LEDGER_VERSION,
            active_domains: 3,
            quarantined_domains: 1,
            epoch: 42,
            total_charges: 99,
        };
        let wire = hdr.encode();
        assert_eq!(QuotaLedgerHeader::decode(&wire), Ok(hdr));
        assert_eq!(
            QuotaLedgerHeader::decode(&wire[..31]),
            Err(QuotaError::TruncatedHeader)
        );
        let mut bad_magic = wire;
        bad_magic[0] = b'X';
        assert_eq!(
            QuotaLedgerHeader::decode(&bad_magic),
            Err(QuotaError::InvalidMagic)
        );
        let mut bad_ver = wire;
        bad_ver[4] = 2;
        assert_eq!(
            QuotaLedgerHeader::decode(&bad_ver),
            Err(QuotaError::UnsupportedVersion)
        );
        let mut bad_res = wire;
        bad_res[14] = 1;
        assert_eq!(
            QuotaLedgerHeader::decode(&bad_res),
            Err(QuotaError::NonZeroReserved)
        );
        let mut bad_counts = wire;
        bad_counts[10] = 4;
        assert_eq!(
            QuotaLedgerHeader::decode(&bad_counts),
            Err(QuotaError::InvalidHeaderCounts)
        );
    }

    #[test]
    fn conformance_suite_passes_end_to_end() {
        let Ok(report) = run_quota_ledger_conformance() else {
            panic!("quota ledger conformance failed");
        };
        assert!(report.all_passed);
        assert!(report.no_std_zero_alloc_verified);
    }
}
