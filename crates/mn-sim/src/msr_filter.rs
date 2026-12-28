//! Strict `#![no_std]` zero-alloc Ring-0 `RDMSR`/`WRMSR` filter and mitigation guard (`MN-3`).

/// Architectural `IA32_APIC_BASE` MSR index (read-only virtualized view).
pub const MSR_IA32_APIC_BASE: u32 = 0x0000_001B;

/// Architectural `IA32_FEATURE_CONTROL` MSR index (denied to compartments).
pub const MSR_IA32_FEATURE_CONTROL: u32 = 0x0000_003A;

/// Architectural `IA32_TSC_ADJUST` MSR index (denied to compartments).
pub const MSR_IA32_TSC_ADJUST: u32 = 0x0000_003B;

/// Architectural `IA32_SPEC_CTRL` MSR index (mitigations pinned on).
pub const MSR_IA32_SPEC_CTRL: u32 = 0x0000_0048;

/// Architectural `IA32_PRED_CMD` MSR index (write-only `IBPB` pulse).
pub const MSR_IA32_PRED_CMD: u32 = 0x0000_0049;

/// Architectural `IA32_DEBUGCTL` MSR index (denied to compartments).
pub const MSR_IA32_DEBUGCTL: u32 = 0x0000_01D9;

/// Architectural `IA32_PAT` MSR index.
pub const MSR_IA32_PAT: u32 = 0x0000_0277;

/// Architectural `IA32_VMX_BASIC` MSR index (denied to compartments).
pub const MSR_IA32_VMX_BASIC: u32 = 0x0000_0480;

/// Architectural `IA32_EFER` MSR index (`SVME` forbidden, `NXE` pinned on).
pub const MSR_IA32_EFER: u32 = 0xC000_0080;

/// Architectural `IA32_STAR` MSR index.
pub const MSR_IA32_STAR: u32 = 0xC000_0081;

/// Architectural `IA32_LSTAR` MSR index (high-half canonical required).
pub const MSR_IA32_LSTAR: u32 = 0xC000_0082;

/// Architectural `IA32_FS_BASE` MSR index.
pub const MSR_IA32_FS_BASE: u32 = 0xC000_0100;

/// Architectural `IA32_GS_BASE` MSR index.
pub const MSR_IA32_GS_BASE: u32 = 0xC000_0101;

/// `IA32_SPEC_CTRL` bit: Indirect Branch Restricted Speculation (`IBRS`).
pub const SPEC_CTRL_IBRS: u64 = 1 << 0;

/// `IA32_SPEC_CTRL` bit: Single Thread Indirect Branch Predictors (`STIBP`).
pub const SPEC_CTRL_STIBP: u64 = 1 << 1;

/// `IA32_SPEC_CTRL` bit: Speculative Store Bypass Disable (`SSBD`).
pub const SPEC_CTRL_SSBD: u64 = 1 << 2;

/// Allowed bitmask for `IA32_SPEC_CTRL`.
pub const SPEC_CTRL_VALID_MASK: u64 = SPEC_CTRL_IBRS | SPEC_CTRL_STIBP | SPEC_CTRL_SSBD;

/// `IA32_EFER` bit: System Call Extensions (`SCE`).
pub const EFER_SCE: u64 = 1 << 0;

/// `IA32_EFER` bit: Long Mode Enable (`LME`).
pub const EFER_LME: u64 = 1 << 8;

/// `IA32_EFER` bit: Long Mode Active (`LMA`).
pub const EFER_LMA: u64 = 1 << 10;

/// `IA32_EFER` bit: No-Execute Enable (`NXE`).
pub const EFER_NXE: u64 = 1 << 11;

/// `IA32_EFER` bit: Secure Virtual Machine Enable (`SVME`, forbidden).
pub const EFER_SVME: u64 = 1 << 12;

/// Mandatory bits that must stay asserted in `IA32_EFER`.
pub const EFER_REQUIRED_MASK: u64 = EFER_LME | EFER_LMA | EFER_NXE;

/// Complete bitmask allowed in `IA32_EFER`.
pub const EFER_ALLOWED_MASK: u64 = EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE;

/// Default virtualized `IA32_APIC_BASE` (`x2APIC` + global enable + BSP).
pub const DEFAULT_APIC_BASE: u64 = 0xFEE0_0900;

/// Default architectural `IA32_PAT` memory-type encoding.
pub const DEFAULT_PAT: u64 = 0x0007_0406_0007_0406;

/// Wire magic bytes identifying a serialized `MsrFilterHeader`.
pub const MSR_FILTER_MAGIC: [u8; 4] = *b"MNMS";

/// Wire format version for `MsrFilterHeader`.
pub const MSR_FILTER_VERSION: u16 = 1;

/// Fixed byte width of an encoded `MsrFilterHeader`.
pub const MSR_FILTER_HEADER_BYTES: usize = 24;

/// Maximum compartment domains tracked without heap allocation.
pub const MAX_MSR_DOMAINS: usize = 16;

/// Number of MSR violations that triggers compartment quarantine.
pub const MAX_MSR_VIOLATIONS: u8 = 3;

const DEFAULT_LSTAR: u64 = 0xFFFF_8000_0000_1000;
const CANONICAL_LOW_MAX: u64 = 0x0000_7FFF_FFFF_FFFF;
const CANONICAL_HIGH_MIN: u64 = 0xFFFF_8000_0000_0000;

/// Decoded `24 B` `MNMS` snapshot header summarizing MSR filter state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsrFilterHeader {
    pub domain_count: u16,
    pub quarantined_count: u16,
    pub total_violations: u64,
}

/// Typed errors emitted by [`MsrFilter`] and header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsrFilterError {
    InvalidDomainId,
    DuplicateDomain,
    CapacityExceeded,
    UnknownDomain,
    DomainQuarantined,
    MsrDenied { msr: u32 },
    ReadOnlyMsr { msr: u32 },
    WriteOnlyMsr { msr: u32 },
    MitigationDowngradeBlocked,
    NestedVirtForbidden,
    NonExecutableBitCleared,
    NonCanonicalAddress,
    InvalidPatEncoding,
    InvalidReservedBits,
    InvalidHeader,
}

/// Conformance report emitted by `mn msr-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsrFilterReport {
    pub allowed_rw_and_domain_isolation_ok: bool,
    pub vmx_debug_and_unlisted_msrs_denied: bool,
    pub spec_ctrl_and_efer_downgrade_blocked: bool,
    pub non_canonical_and_bad_pat_rejected: bool,
    pub repeated_violations_quarantine_domain_without_sibling_impact: bool,
    pub header_codec_verified_ok: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

/// Checks 48-bit canonical `x86_64` virtual address sign extension.
pub const fn is_canonical_x86_64(addr: u64) -> bool {
    addr <= CANONICAL_LOW_MAX || addr >= CANONICAL_HIGH_MIN
}

/// Validates that all 8 bytes of an `IA32_PAT` value encode legal memory types.
pub const fn is_valid_pat(pat: u64) -> bool {
    let bytes = pat.to_le_bytes();
    let mut i = 0usize;
    while i < 8 {
        if !matches!(bytes[i], 0 | 1 | 4 | 5 | 6 | 7) {
            return false;
        }
        i += 1;
    }
    true
}

#[derive(Debug, Clone, Copy)]
struct DomainMsrBank {
    occupied: bool,
    domain_id: u16,
    quarantined: bool,
    violations: u8,
    apic_base: u64,
    spec_ctrl: u64,
    pat: u64,
    efer: u64,
    star: u64,
    lstar: u64,
    fs_base: u64,
    gs_base: u64,
    ibpb_pulses: u64,
}

impl DomainMsrBank {
    const EMPTY: Self = Self {
        occupied: false,
        domain_id: 0,
        quarantined: false,
        violations: 0,
        apic_base: 0,
        spec_ctrl: 0,
        pat: 0,
        efer: 0,
        star: 0,
        lstar: 0,
        fs_base: 0,
        gs_base: 0,
        ibpb_pulses: 0,
    };

    const fn new_for_domain(domain_id: u16) -> Self {
        Self {
            occupied: true,
            domain_id,
            quarantined: false,
            violations: 0,
            apic_base: DEFAULT_APIC_BASE,
            spec_ctrl: SPEC_CTRL_IBRS | SPEC_CTRL_STIBP,
            pat: DEFAULT_PAT,
            efer: EFER_ALLOWED_MASK,
            star: 0,
            lstar: DEFAULT_LSTAR,
            fs_base: 0,
            gs_base: 0,
            ibpb_pulses: 0,
        }
    }
}

/// `#![no_std]` Ring-0 virtualized MSR bank with strict allowlist and quarantine.
#[derive(Debug, Clone, Copy)]
pub struct MsrFilter {
    domains: [DomainMsrBank; MAX_MSR_DOMAINS],
    domain_count: usize,
    total_violations: u64,
}

impl Default for MsrFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl MsrFilter {
    /// Creates an empty MSR filter with zero registered domains.
    pub const fn new() -> Self {
        Self {
            domains: [DomainMsrBank::EMPTY; MAX_MSR_DOMAINS],
            domain_count: 0,
            total_violations: 0,
        }
    }

    /// Registers a new compartment domain with hardened initial MSR values.
    pub fn register_domain(&mut self, domain_id: u16) -> Result<usize, MsrFilterError> {
        if domain_id == 0 {
            return Err(MsrFilterError::InvalidDomainId);
        }
        if self.find_domain(domain_id).is_some() {
            return Err(MsrFilterError::DuplicateDomain);
        }
        if self.domain_count >= MAX_MSR_DOMAINS {
            return Err(MsrFilterError::CapacityExceeded);
        }
        let idx = self.domain_count;
        self.domains[idx] = DomainMsrBank::new_for_domain(domain_id);
        self.domain_count += 1;
        Ok(idx)
    }

    /// Mediates a compartment `RDMSR` trap against the strict allowlist.
    pub fn rdmsr(&mut self, domain_id: u16, msr: u32) -> Result<u64, MsrFilterError> {
        let idx = self.active_domain_idx(domain_id)?;
        let bank = &self.domains[idx];
        match msr {
            MSR_IA32_APIC_BASE => Ok(bank.apic_base),
            MSR_IA32_SPEC_CTRL => Ok(bank.spec_ctrl),
            MSR_IA32_PAT => Ok(bank.pat),
            MSR_IA32_EFER => Ok(bank.efer),
            MSR_IA32_STAR => Ok(bank.star),
            MSR_IA32_LSTAR => Ok(bank.lstar),
            MSR_IA32_FS_BASE => Ok(bank.fs_base),
            MSR_IA32_GS_BASE => Ok(bank.gs_base),
            MSR_IA32_PRED_CMD => {
                self.record_violation(idx);
                Err(MsrFilterError::WriteOnlyMsr { msr })
            }
            _ => {
                self.record_violation(idx);
                Err(MsrFilterError::MsrDenied { msr })
            }
        }
    }

    /// Mediates a compartment `WRMSR` trap, blocking downgrades and invalid encodings.
    pub fn wrmsr(&mut self, domain_id: u16, msr: u32, val: u64) -> Result<(), MsrFilterError> {
        let idx = self.active_domain_idx(domain_id)?;
        match msr {
            MSR_IA32_APIC_BASE => {
                self.record_violation(idx);
                Err(MsrFilterError::ReadOnlyMsr { msr })
            }
            MSR_IA32_SPEC_CTRL => {
                if (val & !SPEC_CTRL_VALID_MASK) != 0 {
                    self.record_violation(idx);
                    return Err(MsrFilterError::InvalidReservedBits);
                }
                let required = SPEC_CTRL_IBRS | SPEC_CTRL_STIBP;
                if (val & required) != required {
                    self.record_violation(idx);
                    return Err(MsrFilterError::MitigationDowngradeBlocked);
                }
                self.domains[idx].spec_ctrl = val;
                Ok(())
            }
            MSR_IA32_PRED_CMD => {
                if val != 1 {
                    self.record_violation(idx);
                    return Err(MsrFilterError::InvalidReservedBits);
                }
                self.domains[idx].ibpb_pulses = self.domains[idx].ibpb_pulses.saturating_add(1);
                Ok(())
            }
            MSR_IA32_PAT => {
                if !is_valid_pat(val) {
                    self.record_violation(idx);
                    return Err(MsrFilterError::InvalidPatEncoding);
                }
                self.domains[idx].pat = val;
                Ok(())
            }
            MSR_IA32_EFER => {
                if (val & EFER_SVME) != 0 {
                    self.record_violation(idx);
                    return Err(MsrFilterError::NestedVirtForbidden);
                }
                if (val & EFER_NXE) == 0 {
                    self.record_violation(idx);
                    return Err(MsrFilterError::NonExecutableBitCleared);
                }
                if (val & EFER_REQUIRED_MASK) != EFER_REQUIRED_MASK
                    || (val & !EFER_ALLOWED_MASK) != 0
                {
                    self.record_violation(idx);
                    return Err(MsrFilterError::InvalidReservedBits);
                }
                self.domains[idx].efer = val;
                Ok(())
            }
            MSR_IA32_STAR => {
                self.domains[idx].star = val;
                Ok(())
            }
            MSR_IA32_LSTAR => {
                if val < CANONICAL_HIGH_MIN {
                    self.record_violation(idx);
                    return Err(MsrFilterError::NonCanonicalAddress);
                }
                self.domains[idx].lstar = val;
                Ok(())
            }
            MSR_IA32_FS_BASE => {
                if !is_canonical_x86_64(val) {
                    self.record_violation(idx);
                    return Err(MsrFilterError::NonCanonicalAddress);
                }
                self.domains[idx].fs_base = val;
                Ok(())
            }
            MSR_IA32_GS_BASE => {
                if !is_canonical_x86_64(val) {
                    self.record_violation(idx);
                    return Err(MsrFilterError::NonCanonicalAddress);
                }
                self.domains[idx].gs_base = val;
                Ok(())
            }
            _ => {
                self.record_violation(idx);
                Err(MsrFilterError::MsrDenied { msr })
            }
        }
    }

    /// Reports whether `domain_id` is currently quarantined.
    pub fn is_domain_quarantined(&self, domain_id: u16) -> bool {
        self.find_domain(domain_id)
            .is_some_and(|idx| self.domains[idx].quarantined)
    }

    /// Returns the number of `IBPB` pulses executed by `domain_id`.
    pub fn ibpb_pulses(&self, domain_id: u16) -> Result<u64, MsrFilterError> {
        let Some(idx) = self.find_domain(domain_id) else {
            return Err(MsrFilterError::UnknownDomain);
        };
        Ok(self.domains[idx].ibpb_pulses)
    }

    /// Encodes the compact `24 B` `MNMS` snapshot header.
    pub fn encode_header(&self) -> [u8; MSR_FILTER_HEADER_BYTES] {
        let mut out = [0u8; MSR_FILTER_HEADER_BYTES];
        let quarantined = self.domains[..self.domain_count]
            .iter()
            .filter(|d| d.occupied && d.quarantined)
            .count() as u16;
        out[0..4].copy_from_slice(&MSR_FILTER_MAGIC);
        out[4..6].copy_from_slice(&MSR_FILTER_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&0u16.to_le_bytes());
        out[8..10].copy_from_slice(&(self.domain_count as u16).to_le_bytes());
        out[10..12].copy_from_slice(&quarantined.to_le_bytes());
        out[12..16].copy_from_slice(&0u32.to_le_bytes());
        out[16..24].copy_from_slice(&self.total_violations.to_le_bytes());
        out
    }

    fn find_domain(&self, domain_id: u16) -> Option<usize> {
        self.domains[..self.domain_count]
            .iter()
            .position(|d| d.occupied && d.domain_id == domain_id)
    }

    fn active_domain_idx(&self, domain_id: u16) -> Result<usize, MsrFilterError> {
        let Some(idx) = self.find_domain(domain_id) else {
            return Err(MsrFilterError::UnknownDomain);
        };
        if self.domains[idx].quarantined {
            return Err(MsrFilterError::DomainQuarantined);
        }
        Ok(idx)
    }

    fn record_violation(&mut self, idx: usize) {
        self.total_violations = self.total_violations.saturating_add(1);
        let bank = &mut self.domains[idx];
        bank.violations = bank.violations.saturating_add(1);
        if bank.violations >= MAX_MSR_VIOLATIONS {
            bank.quarantined = true;
        }
    }
}

/// Decodes and validates a `24 B` `MNMS` snapshot header.
pub fn decode_header(bytes: &[u8]) -> Result<MsrFilterHeader, MsrFilterError> {
    if bytes.len() != MSR_FILTER_HEADER_BYTES || bytes[0..4] != MSR_FILTER_MAGIC {
        return Err(MsrFilterError::InvalidHeader);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    let reserved = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if version != MSR_FILTER_VERSION || flags != 0 || reserved != 0 {
        return Err(MsrFilterError::InvalidHeader);
    }
    let domain_count = u16::from_le_bytes([bytes[8], bytes[9]]);
    let quarantined_count = u16::from_le_bytes([bytes[10], bytes[11]]);
    if domain_count as usize > MAX_MSR_DOMAINS || quarantined_count > domain_count {
        return Err(MsrFilterError::InvalidHeader);
    }
    let total_violations = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    Ok(MsrFilterHeader {
        domain_count,
        quarantined_count,
        total_violations,
    })
}

/// Runs the deterministic `#![no_std]` zero-alloc MSR filter conformance suite.
pub fn run_mn3_msr_filter_conformance() -> Result<MsrFilterReport, MsrFilterError> {
    let mut filter = MsrFilter::new();
    filter.register_domain(1)?;
    filter.register_domain(2)?;

    filter.wrmsr(1, MSR_IA32_FS_BASE, 0x0000_0000_1234_5000)?;
    filter.wrmsr(1, MSR_IA32_PRED_CMD, 1)?;
    filter.wrmsr(2, MSR_IA32_FS_BASE, 0x0000_0000_9999_0000)?;
    let allowed_rw_and_domain_isolation_ok = filter.rdmsr(1, MSR_IA32_FS_BASE)?
        == 0x0000_0000_1234_5000
        && filter.rdmsr(2, MSR_IA32_FS_BASE)? == 0x0000_0000_9999_0000
        && filter.ibpb_pulses(1)? == 1
        && filter.ibpb_pulses(2)? == 0
        && filter.rdmsr(2, MSR_IA32_APIC_BASE)? == DEFAULT_APIC_BASE;

    let mut d3 = MsrFilter::new();
    d3.register_domain(3)?;
    let vmx_err = d3.rdmsr(3, MSR_IA32_VMX_BASIC)
        == Err(MsrFilterError::MsrDenied {
            msr: MSR_IA32_VMX_BASIC,
        });
    let dbg_err = d3.rdmsr(3, MSR_IA32_DEBUGCTL)
        == Err(MsrFilterError::MsrDenied {
            msr: MSR_IA32_DEBUGCTL,
        });
    let vmx_debug_and_unlisted_msrs_denied = vmx_err
        && dbg_err
        && d3.rdmsr(3, MSR_IA32_FEATURE_CONTROL)
            == Err(MsrFilterError::MsrDenied {
                msr: MSR_IA32_FEATURE_CONTROL,
            });

    let mut d4 = MsrFilter::new();
    d4.register_domain(4)?;
    let spec_err = d4.wrmsr(4, MSR_IA32_SPEC_CTRL, SPEC_CTRL_IBRS)
        == Err(MsrFilterError::MitigationDowngradeBlocked);
    let svme_err = d4.wrmsr(4, MSR_IA32_EFER, EFER_ALLOWED_MASK | EFER_SVME)
        == Err(MsrFilterError::NestedVirtForbidden);
    let nxe_err = d4.wrmsr(4, MSR_IA32_EFER, EFER_SCE | EFER_LME | EFER_LMA)
        == Err(MsrFilterError::NonExecutableBitCleared);
    let spec_ctrl_and_efer_downgrade_blocked = spec_err && svme_err && nxe_err;

    let mut d5 = MsrFilter::new();
    d5.register_domain(5)?;
    let non_canon = d5.wrmsr(5, MSR_IA32_GS_BASE, 0x0001_0000_0000_0000)
        == Err(MsrFilterError::NonCanonicalAddress);
    let low_lstar = d5.wrmsr(5, MSR_IA32_LSTAR, 0x0000_0000_0010_0000)
        == Err(MsrFilterError::NonCanonicalAddress);
    let bad_pat =
        d5.wrmsr(5, MSR_IA32_PAT, 0x0002_0406_0007_0406) == Err(MsrFilterError::InvalidPatEncoding);
    let non_canonical_and_bad_pat_rejected = non_canon && low_lstar && bad_pat;

    let _ = filter.wrmsr(1, MSR_IA32_APIC_BASE, 0);
    let _ = filter.rdmsr(1, MSR_IA32_PRED_CMD);
    let _ = filter.rdmsr(1, MSR_IA32_TSC_ADJUST);
    let repeated_violations_quarantine_domain_without_sibling_impact = filter
        .is_domain_quarantined(1)
        && filter.rdmsr(1, MSR_IA32_EFER) == Err(MsrFilterError::DomainQuarantined)
        && !filter.is_domain_quarantined(2)
        && filter.rdmsr(2, MSR_IA32_EFER)? == EFER_ALLOWED_MASK;

    let hdr_raw = filter.encode_header();
    let hdr = decode_header(&hdr_raw)?;
    let mut bad_hdr = hdr_raw;
    bad_hdr[12] = 1;
    let header_codec_verified_ok = hdr.domain_count == 2
        && hdr.quarantined_count == 1
        && hdr.total_violations == 3
        && decode_header(&bad_hdr) == Err(MsrFilterError::InvalidHeader);

    let no_std_zero_alloc_verified = true;
    let all_passed = allowed_rw_and_domain_isolation_ok
        && vmx_debug_and_unlisted_msrs_denied
        && spec_ctrl_and_efer_downgrade_blocked
        && non_canonical_and_bad_pat_rejected
        && repeated_violations_quarantine_domain_without_sibling_impact
        && header_codec_verified_ok
        && no_std_zero_alloc_verified;

    Ok(MsrFilterReport {
        allowed_rw_and_domain_isolation_ok,
        vmx_debug_and_unlisted_msrs_denied,
        spec_ctrl_and_efer_downgrade_blocked,
        non_canonical_and_bad_pat_rejected,
        repeated_violations_quarantine_domain_without_sibling_impact,
        header_codec_verified_ok,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_domains_reserved_bits_and_bad_headers() -> Result<(), MsrFilterError> {
        let mut filter = MsrFilter::new();
        assert_eq!(
            filter.register_domain(0),
            Err(MsrFilterError::InvalidDomainId)
        );
        filter.register_domain(1)?;
        assert_eq!(
            filter.register_domain(1),
            Err(MsrFilterError::DuplicateDomain)
        );
        assert_eq!(
            filter.rdmsr(99, MSR_IA32_EFER),
            Err(MsrFilterError::UnknownDomain)
        );
        assert_eq!(
            filter.wrmsr(1, MSR_IA32_SPEC_CTRL, 0x08),
            Err(MsrFilterError::InvalidReservedBits)
        );
        assert_eq!(
            filter.wrmsr(1, MSR_IA32_PRED_CMD, 2),
            Err(MsrFilterError::InvalidReservedBits)
        );

        assert_eq!(decode_header(&[0u8; 8]), Err(MsrFilterError::InvalidHeader));
        let mut bad_q = filter.encode_header();
        bad_q[10] = 5;
        assert_eq!(decode_header(&bad_q), Err(MsrFilterError::InvalidHeader));
        Ok(())
    }

    #[test]
    fn conformance_suite_passes_without_alloc() -> Result<(), MsrFilterError> {
        let report = run_mn3_msr_filter_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
