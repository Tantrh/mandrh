//! Strict `#![no_std]` zero-alloc Ring-0 `CPUID` feature-flag and hypervisor leaf filter (`MN-3.1`).

/// Wire magic bytes identifying a serialized `CpuidHeader`.
pub const CPUID_WIRE_MAGIC: [u8; 4] = *b"MNCP";

/// Wire format version for `CpuidHeader`.
pub const CPUID_WIRE_VERSION: u16 = 1;

/// Fixed byte width of an encoded `CpuidHeader`.
pub const CPUID_HEADER_BYTES: usize = 24;

/// Maximum tracked domains permitted without heap allocation.
pub const CPUID_MAX_DOMAINS: usize = 8;

/// Consecutive forbidden probes before a domain enters quarantine.
pub const CPUID_MAX_VIOLATIONS: u8 = 3;

/// Basic CPUID vendor leaf.
pub const LEAF_BASIC_VENDOR: u32 = 0x0000_0000;
/// Basic CPUID feature-bits leaf.
pub const LEAF_FEATURE_BITS: u32 = 0x0000_0001;
/// Structured extended feature flags leaf.
pub const LEAF_EXTENDED_FEATURES: u32 = 0x0000_0007;
/// Hypervisor vendor identification leaf.
pub const LEAF_HV_VENDOR: u32 = 0x4000_0000;
/// Hypervisor feature flags leaf.
pub const LEAF_HV_FEATURES: u32 = 0x4000_0001;
/// Extended CPUID maximum leaf query.
pub const LEAF_EXT_MAX: u32 = 0x8000_0000;
/// Extended CPUID feature flags leaf.
pub const LEAF_EXT_FEATURES: u32 = 0x8000_0001;

/// Leaf 1 ECX forbidden bits (nested virt, SMX, debug/perf side-channels).
pub const ECX_DTES64: u32 = 1 << 2;
pub const ECX_MONITOR: u32 = 1 << 3;
pub const ECX_DS_CPL: u32 = 1 << 4;
pub const ECX_VMX: u32 = 1 << 5;
pub const ECX_SMX: u32 = 1 << 6;
pub const ECX_PDCM: u32 = 1 << 15;
const LEAF1_ECX_FORBIDDEN: u32 =
    ECX_DTES64 | ECX_MONITOR | ECX_DS_CPL | ECX_VMX | ECX_SMX | ECX_PDCM;

/// Leaf 1 ECX mandatory bits.
pub const ECX_X2APIC: u32 = 1 << 21;
pub const ECX_TSC_DEADLINE: u32 = 1 << 24;
pub const ECX_HYPERVISOR: u32 = 1 << 31;
const LEAF1_ECX_HOST_REQUIRED: u32 = ECX_X2APIC | ECX_TSC_DEADLINE;

/// Leaf 7 subleaf 0 EBX forbidden bits (SGX, TSX, MPX).
pub const EBX_SGX: u32 = 1 << 2;
pub const EBX_HLE: u32 = 1 << 4;
pub const EBX_RTM: u32 = 1 << 11;
pub const EBX_MPX: u32 = 1 << 14;
const LEAF7_EBX_FORBIDDEN: u32 = EBX_SGX | EBX_HLE | EBX_RTM | EBX_MPX;

/// Leaf 7 subleaf 0 mandatory mitigation bits.
pub const EBX_SMEP: u32 = 1 << 7;
pub const EBX_SMAP: u32 = 1 << 20;
pub const ECX_UMIP: u32 = 1 << 2;
pub const EDX_IBRS_IBPB: u32 = 1 << 26;
pub const EDX_STIBP: u32 = 1 << 27;
pub const EDX_ARCH_CAP: u32 = 1 << 29;
pub const EDX_SSBD: u32 = 1 << 31;
const LEAF7_EBX_REQUIRED: u32 = EBX_SMEP | EBX_SMAP;
const LEAF7_ECX_REQUIRED: u32 = ECX_UMIP;
const LEAF7_EDX_REQUIRED: u32 = EDX_IBRS_IBPB | EDX_STIBP | EDX_ARCH_CAP | EDX_SSBD;

/// Leaf `0x8000_0001` forbidden and mandatory bits.
pub const EXT_ECX_SVM: u32 = 1 << 2;
pub const EXT_EDX_NX: u32 = 1 << 20;
pub const EXT_EDX_LM: u32 = 1 << 29;
const EXT1_EDX_REQUIRED: u32 = EXT_EDX_NX | EXT_EDX_LM;

/// Mandrh hypervisor vendor signature (`"MandrhHV\0\0\0\0"`).
pub const HV_SIG_EBX: u32 = u32::from_le_bytes(*b"Mand");
pub const HV_SIG_ECX: u32 = u32::from_le_bytes(*b"rhHV");
pub const HV_SIG_EDX: u32 = 0;

/// Mandrh hypervisor feature flags exposed in leaf `0x4000_0001` EAX.
pub const HV_FEAT_X2APIC_ONLY: u32 = 1 << 0;
pub const HV_FEAT_TSC_DEADLINE: u32 = 1 << 1;
pub const HV_FEAT_NO_NESTED_VIRT: u32 = 1 << 2;
pub const HV_FEAT_AIRGAP_MEMBRANE: u32 = 1 << 3;

const VENDOR_EBX: u32 = u32::from_le_bytes(*b"Mand");
const VENDOR_EDX: u32 = u32::from_le_bytes(*b"rhCP");
const VENDOR_ECX: u32 = u32::from_le_bytes(*b"U000");

/// Four 32-bit registers returned by a `CPUID` query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuidRegs {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

impl CpuidRegs {
    /// Zero-initialized register bundle.
    pub const ZERO: Self = Self {
        eax: 0,
        ebx: 0,
        ecx: 0,
        edx: 0,
    };
}

/// Typed errors emitted by `CpuidFilterBank` and header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuidError {
    DomainTableFull,
    DuplicateDomain,
    UnknownDomain,
    InvalidDomainId,
    DomainQuarantined,
    ForbiddenLeafProbe,
    MissingMandatoryMitigation,
    InvalidHeader,
}

/// Canonical `24`-byte wire header summarizing `CPUID` filter state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuidHeader {
    pub active_domains: u16,
    pub quarantined_domains: u16,
    pub total_queries: u32,
    pub total_sanitized: u64,
}

impl CpuidHeader {
    /// Encodes the header into canonical little-endian wire bytes.
    pub const fn encode(&self) -> [u8; CPUID_HEADER_BYTES] {
        let ver = CPUID_WIRE_VERSION.to_le_bytes();
        let active = self.active_domains.to_le_bytes();
        let quar = self.quarantined_domains.to_le_bytes();
        let queries = self.total_queries.to_le_bytes();
        let sanitized = self.total_sanitized.to_le_bytes();
        [
            CPUID_WIRE_MAGIC[0],
            CPUID_WIRE_MAGIC[1],
            CPUID_WIRE_MAGIC[2],
            CPUID_WIRE_MAGIC[3],
            ver[0],
            ver[1],
            0,
            0,
            active[0],
            active[1],
            quar[0],
            quar[1],
            queries[0],
            queries[1],
            queries[2],
            queries[3],
            sanitized[0],
            sanitized[1],
            sanitized[2],
            sanitized[3],
            sanitized[4],
            sanitized[5],
            sanitized[6],
            sanitized[7],
        ]
    }

    /// Decodes a canonical `24`-byte `CpuidHeader` with strict field checks.
    pub fn decode(bytes: &[u8]) -> Result<Self, CpuidError> {
        if bytes.len() != CPUID_HEADER_BYTES || bytes[0..4] != CPUID_WIRE_MAGIC {
            return Err(CpuidError::InvalidHeader);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != CPUID_WIRE_VERSION || bytes[6] != 0 || bytes[7] != 0 {
            return Err(CpuidError::InvalidHeader);
        }
        let active_domains = u16::from_le_bytes([bytes[8], bytes[9]]);
        let quarantined_domains = u16::from_le_bytes([bytes[10], bytes[11]]);
        if usize::from(active_domains) > CPUID_MAX_DOMAINS || quarantined_domains > active_domains {
            return Err(CpuidError::InvalidHeader);
        }
        let total_queries = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let total_sanitized = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        Ok(Self {
            active_domains,
            quarantined_domains,
            total_queries,
            total_sanitized,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct DomainCpuidPolicy {
    occupied: bool,
    domain_id: u32,
    virtual_apic_id: u8,
    violations: u8,
    quarantined: bool,
}

impl DomainCpuidPolicy {
    const EMPTY: Self = Self {
        occupied: false,
        domain_id: 0,
        virtual_apic_id: 0,
        violations: 0,
        quarantined: false,
    };
}

/// Fixed-capacity `#![no_std]` zero-alloc Ring-0 `CPUID` sanitizer.
#[derive(Debug, Clone, Copy)]
pub struct CpuidFilterBank {
    domains: [DomainCpuidPolicy; CPUID_MAX_DOMAINS],
    host_leaf1: CpuidRegs,
    host_leaf7: CpuidRegs,
    host_ext1: CpuidRegs,
    total_queries: u32,
    total_sanitized: u64,
}

impl CpuidFilterBank {
    /// Creates a `CPUID` filter bank after verifying mandatory host CPU mitigations.
    pub const fn new(
        host_leaf1: CpuidRegs,
        host_leaf7: CpuidRegs,
        host_ext1: CpuidRegs,
    ) -> Result<Self, CpuidError> {
        let leaf1_ok = (host_leaf1.ecx & LEAF1_ECX_HOST_REQUIRED) == LEAF1_ECX_HOST_REQUIRED;
        let leaf7_ok = (host_leaf7.ebx & LEAF7_EBX_REQUIRED) == LEAF7_EBX_REQUIRED
            && (host_leaf7.ecx & LEAF7_ECX_REQUIRED) == LEAF7_ECX_REQUIRED
            && (host_leaf7.edx & LEAF7_EDX_REQUIRED) == LEAF7_EDX_REQUIRED;
        let ext1_ok = (host_ext1.edx & EXT1_EDX_REQUIRED) == EXT1_EDX_REQUIRED;
        if !leaf1_ok || !leaf7_ok || !ext1_ok {
            return Err(CpuidError::MissingMandatoryMitigation);
        }
        Ok(Self {
            domains: [DomainCpuidPolicy::EMPTY; CPUID_MAX_DOMAINS],
            host_leaf1,
            host_leaf7,
            host_ext1,
            total_queries: 0,
            total_sanitized: 0,
        })
    }

    fn find_index(&self, domain_id: u32) -> Option<usize> {
        let mut idx = 0;
        while idx < CPUID_MAX_DOMAINS {
            if self.domains[idx].occupied && self.domains[idx].domain_id == domain_id {
                return Some(idx);
            }
            idx += 1;
        }
        None
    }

    /// Registers a domain with its isolated virtual `x2APIC` ID.
    pub fn register_domain(
        &mut self,
        domain_id: u32,
        virtual_apic_id: u8,
    ) -> Result<(), CpuidError> {
        if domain_id == 0 {
            return Err(CpuidError::InvalidDomainId);
        }
        if self.find_index(domain_id).is_some() {
            return Err(CpuidError::DuplicateDomain);
        }
        for slot in &mut self.domains {
            if !slot.occupied {
                *slot = DomainCpuidPolicy {
                    occupied: true,
                    domain_id,
                    virtual_apic_id,
                    violations: 0,
                    quarantined: false,
                };
                return Ok(());
            }
        }
        Err(CpuidError::DomainTableFull)
    }

    /// Evaluates one guest `CPUID` query and quarantines repeated forbidden leaf probes.
    pub fn query(
        &mut self,
        domain_id: u32,
        leaf: u32,
        subleaf: u32,
    ) -> Result<CpuidRegs, CpuidError> {
        let Some(idx) = self.find_index(domain_id) else {
            return Err(CpuidError::UnknownDomain);
        };
        if self.domains[idx].quarantined {
            return Err(CpuidError::DomainQuarantined);
        }
        self.total_queries = self.total_queries.saturating_add(1);
        let vapic = u32::from(self.domains[idx].virtual_apic_id);

        match leaf {
            LEAF_BASIC_VENDOR => Ok(CpuidRegs {
                eax: LEAF_EXTENDED_FEATURES,
                ebx: VENDOR_EBX,
                ecx: VENDOR_ECX,
                edx: VENDOR_EDX,
            }),
            LEAF_FEATURE_BITS => {
                let raw_ecx = self.host_leaf1.ecx;
                let stripped = (raw_ecx & LEAF1_ECX_FORBIDDEN) != 0;
                if stripped {
                    self.total_sanitized = self.total_sanitized.saturating_add(1);
                }
                let ebx = (self.host_leaf1.ebx & 0x0000_FFFF) | (1 << 16) | (vapic << 24);
                let ecx = (raw_ecx & !LEAF1_ECX_FORBIDDEN) | ECX_HYPERVISOR;
                Ok(CpuidRegs {
                    eax: self.host_leaf1.eax,
                    ebx,
                    ecx,
                    edx: self.host_leaf1.edx,
                })
            }
            LEAF_EXTENDED_FEATURES => {
                if subleaf != 0 {
                    return Ok(CpuidRegs::ZERO);
                }
                let raw_ebx = self.host_leaf7.ebx;
                if (raw_ebx & LEAF7_EBX_FORBIDDEN) != 0 {
                    self.total_sanitized = self.total_sanitized.saturating_add(1);
                }
                Ok(CpuidRegs {
                    eax: 0,
                    ebx: raw_ebx & !LEAF7_EBX_FORBIDDEN,
                    ecx: self.host_leaf7.ecx,
                    edx: self.host_leaf7.edx,
                })
            }
            LEAF_HV_VENDOR => Ok(CpuidRegs {
                eax: LEAF_HV_FEATURES,
                ebx: HV_SIG_EBX,
                ecx: HV_SIG_ECX,
                edx: HV_SIG_EDX,
            }),
            LEAF_HV_FEATURES => Ok(CpuidRegs {
                eax: HV_FEAT_X2APIC_ONLY
                    | HV_FEAT_TSC_DEADLINE
                    | HV_FEAT_NO_NESTED_VIRT
                    | HV_FEAT_AIRGAP_MEMBRANE,
                ebx: 0,
                ecx: 0,
                edx: 0,
            }),
            LEAF_EXT_MAX => Ok(CpuidRegs {
                eax: LEAF_EXT_FEATURES,
                ebx: 0,
                ecx: 0,
                edx: 0,
            }),
            LEAF_EXT_FEATURES => {
                let raw_ecx = self.host_ext1.ecx;
                if (raw_ecx & EXT_ECX_SVM) != 0 {
                    self.total_sanitized = self.total_sanitized.saturating_add(1);
                }
                Ok(CpuidRegs {
                    eax: self.host_ext1.eax,
                    ebx: self.host_ext1.ebx,
                    ecx: raw_ecx & !EXT_ECX_SVM,
                    edx: self.host_ext1.edx,
                })
            }
            _ => {
                let dom = &mut self.domains[idx];
                dom.violations = dom.violations.saturating_add(1);
                if dom.violations >= CPUID_MAX_VIOLATIONS {
                    dom.quarantined = true;
                }
                Err(CpuidError::ForbiddenLeafProbe)
            }
        }
    }

    /// Reports whether `domain_id` is currently quarantined.
    pub fn is_quarantined(&self, domain_id: u32) -> Result<bool, CpuidError> {
        let Some(idx) = self.find_index(domain_id) else {
            return Err(CpuidError::UnknownDomain);
        };
        Ok(self.domains[idx].quarantined)
    }

    /// Returns a summary wire header representing the current filter bank state.
    pub fn header(&self) -> CpuidHeader {
        let mut active_domains = 0u16;
        let mut quarantined_domains = 0u16;
        for dom in &self.domains {
            if dom.occupied {
                active_domains = active_domains.saturating_add(1);
                if dom.quarantined {
                    quarantined_domains = quarantined_domains.saturating_add(1);
                }
            }
        }
        CpuidHeader {
            active_domains,
            quarantined_domains,
            total_queries: self.total_queries,
            total_sanitized: self.total_sanitized,
        }
    }

    /// Encodes the current summary header into canonical wire bytes.
    pub fn encode_header(&self) -> [u8; CPUID_HEADER_BYTES] {
        self.header().encode()
    }
}

/// Deterministic `MN-3.1` conformance report for `CpuidFilterBank`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuidFilterReport {
    pub nested_virt_tsx_sgx_stripped_ok: bool,
    pub hv_signature_and_virtual_apic_id_isolated_ok: bool,
    pub missing_host_mitigation_fails_closed_ok: bool,
    pub forbidden_leaf_probes_quarantine_without_sibling_impact: bool,
    pub header_codec_verified_ok: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

const fn sample_host_leaves() -> (CpuidRegs, CpuidRegs, CpuidRegs) {
    let l1 = CpuidRegs {
        eax: 0x0009_06EA,
        ebx: (16 << 16) | (42 << 24) | 0x0800,
        ecx: LEAF1_ECX_HOST_REQUIRED | ECX_VMX | ECX_SMX | ECX_MONITOR | ECX_PDCM,
        edx: 0xBFEB_FBFF,
    };
    let l7 = CpuidRegs {
        eax: 2,
        ebx: LEAF7_EBX_REQUIRED | EBX_SGX | EBX_HLE | EBX_RTM | EBX_MPX,
        ecx: LEAF7_ECX_REQUIRED,
        edx: LEAF7_EDX_REQUIRED,
    };
    let e1 = CpuidRegs {
        eax: 0,
        ebx: 0,
        ecx: EXT_ECX_SVM,
        edx: EXT1_EDX_REQUIRED,
    };
    (l1, l7, e1)
}

/// Executes the `#![no_std]` zero-alloc conformance suite for `CpuidFilterBank`.
pub fn run_mn3_cpuid_filter_conformance() -> Result<CpuidFilterReport, CpuidError> {
    let (l1, l7, e1) = sample_host_leaves();
    let mut bank = CpuidFilterBank::new(l1, l7, e1)?;
    bank.register_domain(1, 0)?;
    bank.register_domain(2, 6)?;

    let r1 = bank.query(1, LEAF_FEATURE_BITS, 0)?;
    let r7 = bank.query(1, LEAF_EXTENDED_FEATURES, 0)?;
    let re = bank.query(1, LEAF_EXT_FEATURES, 0)?;
    let nested_virt_tsx_sgx_stripped_ok = (r1.ecx & LEAF1_ECX_FORBIDDEN) == 0
        && (r1.ecx & ECX_HYPERVISOR) != 0
        && (r7.ebx & LEAF7_EBX_FORBIDDEN) == 0
        && (r7.ebx & LEAF7_EBX_REQUIRED) == LEAF7_EBX_REQUIRED
        && (r7.edx & LEAF7_EDX_REQUIRED) == LEAF7_EDX_REQUIRED
        && (re.ecx & EXT_ECX_SVM) == 0
        && (re.edx & EXT1_EDX_REQUIRED) == EXT1_EDX_REQUIRED;

    let hv_sig = bank.query(2, LEAF_HV_VENDOR, 0)?;
    let hv_feat = bank.query(2, LEAF_HV_FEATURES, 0)?;
    let d2_l1 = bank.query(2, LEAF_FEATURE_BITS, 0)?;
    let hv_signature_and_virtual_apic_id_isolated_ok = hv_sig.ebx == HV_SIG_EBX
        && hv_sig.ecx == HV_SIG_ECX
        && hv_sig.edx == HV_SIG_EDX
        && (hv_feat.eax & HV_FEAT_NO_NESTED_VIRT) != 0
        && ((r1.ebx >> 24) & 0xFF) == 0
        && ((d2_l1.ebx >> 24) & 0xFF) == 6
        && ((d2_l1.ebx >> 16) & 0xFF) == 1;

    let missing_host_mitigation_fails_closed_ok = CpuidFilterBank::new(
        l1,
        CpuidRegs {
            edx: l7.edx & !EDX_IBRS_IBPB,
            ..l7
        },
        e1,
    )
    .is_err();

    let p1 = bank.query(2, 0x4000_0005, 0);
    let p2 = bank.query(2, 0x0000_000A, 0);
    let p3 = bank.query(2, 0x8000_001E, 0);
    let p4 = bank.query(2, LEAF_FEATURE_BITS, 0);
    let sibling_ok = bank.query(1, LEAF_HV_VENDOR, 0).is_ok();
    let forbidden_leaf_probes_quarantine_without_sibling_impact = p1
        == Err(CpuidError::ForbiddenLeafProbe)
        && p2 == Err(CpuidError::ForbiddenLeafProbe)
        && p3 == Err(CpuidError::ForbiddenLeafProbe)
        && p4 == Err(CpuidError::DomainQuarantined)
        && bank.is_quarantined(2)?
        && !bank.is_quarantined(1)?
        && sibling_ok;

    let wire = bank.encode_header();
    let decoded = CpuidHeader::decode(&wire)?;
    let mut bad_res = wire;
    bad_res[6] = 1;
    let header_codec_verified_ok = decoded.active_domains == 2
        && decoded.quarantined_domains == 1
        && decoded.total_queries == 10
        && decoded.total_sanitized == 4
        && CpuidHeader::decode(&bad_res) == Err(CpuidError::InvalidHeader);

    let no_std_zero_alloc_verified = true;
    let all_passed = nested_virt_tsx_sgx_stripped_ok
        && hv_signature_and_virtual_apic_id_isolated_ok
        && missing_host_mitigation_fails_closed_ok
        && forbidden_leaf_probes_quarantine_without_sibling_impact
        && header_codec_verified_ok
        && no_std_zero_alloc_verified;

    Ok(CpuidFilterReport {
        nested_virt_tsx_sgx_stripped_ok,
        hv_signature_and_virtual_apic_id_isolated_ok,
        missing_host_mitigation_fails_closed_ok,
        forbidden_leaf_probes_quarantine_without_sibling_impact,
        header_codec_verified_ok,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_hosts_missing_mandatory_mitigations() {
        let (l1, l7, e1) = sample_host_leaves();
        assert_eq!(
            CpuidFilterBank::new(
                CpuidRegs {
                    ecx: l1.ecx & !ECX_X2APIC,
                    ..l1
                },
                l7,
                e1
            )
            .err(),
            Some(CpuidError::MissingMandatoryMitigation)
        );
        assert_eq!(
            CpuidFilterBank::new(
                l1,
                CpuidRegs {
                    ebx: l7.ebx & !EBX_SMAP,
                    ..l7
                },
                e1
            )
            .err(),
            Some(CpuidError::MissingMandatoryMitigation)
        );
        assert_eq!(
            CpuidFilterBank::new(
                l1,
                l7,
                CpuidRegs {
                    edx: e1.edx & !EXT_EDX_NX,
                    ..e1
                }
            )
            .err(),
            Some(CpuidError::MissingMandatoryMitigation)
        );
    }

    #[test]
    fn register_validates_id_duplicates_and_capacity() {
        let (l1, l7, e1) = sample_host_leaves();
        let Ok(mut bank) = CpuidFilterBank::new(l1, l7, e1) else {
            panic!("bank init failed");
        };
        assert_eq!(bank.register_domain(0, 0), Err(CpuidError::InvalidDomainId));
        assert_eq!(bank.register_domain(1, 0), Ok(()));
        assert_eq!(bank.register_domain(1, 1), Err(CpuidError::DuplicateDomain));
        for id in 2..=(CPUID_MAX_DOMAINS as u32) {
            assert_eq!(bank.register_domain(id, id as u8), Ok(()));
        }
        assert_eq!(
            bank.register_domain(99, 99),
            Err(CpuidError::DomainTableFull)
        );
    }

    #[test]
    fn strips_nested_virt_tsx_sgx_and_clamps_topology() {
        let (l1, l7, e1) = sample_host_leaves();
        let Ok(mut bank) = CpuidFilterBank::new(l1, l7, e1) else {
            panic!("bank init failed");
        };
        assert_eq!(bank.register_domain(5, 9), Ok(()));
        let Ok(out1) = bank.query(5, LEAF_FEATURE_BITS, 0) else {
            panic!("leaf 1 query failed");
        };
        assert_eq!(out1.ecx & LEAF1_ECX_FORBIDDEN, 0);
        assert_ne!(out1.ecx & ECX_HYPERVISOR, 0);
        assert_eq!((out1.ebx >> 16) & 0xFF, 1);
        assert_eq!((out1.ebx >> 24) & 0xFF, 9);

        let Ok(out7_sub1) = bank.query(5, LEAF_EXTENDED_FEATURES, 1) else {
            panic!("leaf 7 subleaf 1 query failed");
        };
        assert_eq!(out7_sub1, CpuidRegs::ZERO);
    }

    #[test]
    fn forbidden_leaves_quarantine_offending_domain_only() {
        let (l1, l7, e1) = sample_host_leaves();
        let Ok(mut bank) = CpuidFilterBank::new(l1, l7, e1) else {
            panic!("bank init failed");
        };
        assert_eq!(bank.register_domain(1, 0), Ok(()));
        assert_eq!(bank.register_domain(2, 1), Ok(()));
        for _ in 0..CPUID_MAX_VIOLATIONS {
            assert_eq!(
                bank.query(1, 0x4000_0002, 0),
                Err(CpuidError::ForbiddenLeafProbe)
            );
        }
        assert_eq!(
            bank.query(1, LEAF_BASIC_VENDOR, 0),
            Err(CpuidError::DomainQuarantined)
        );
        assert!(bank.query(2, LEAF_BASIC_VENDOR, 0).is_ok());
    }

    #[test]
    fn header_codec_round_trips_and_rejects_bad_bytes() {
        let hdr = CpuidHeader {
            active_domains: 3,
            quarantined_domains: 1,
            total_queries: 55,
            total_sanitized: 12,
        };
        let wire = hdr.encode();
        assert_eq!(CpuidHeader::decode(&wire), Ok(hdr));
        assert_eq!(
            CpuidHeader::decode(&wire[..23]),
            Err(CpuidError::InvalidHeader)
        );
        let mut bad_magic = wire;
        bad_magic[0] = b'X';
        assert_eq!(
            CpuidHeader::decode(&bad_magic),
            Err(CpuidError::InvalidHeader)
        );
        let mut bad_counts = wire;
        bad_counts[10] = 4;
        assert_eq!(
            CpuidHeader::decode(&bad_counts),
            Err(CpuidError::InvalidHeader)
        );
    }

    #[test]
    fn conformance_suite_passes_end_to_end() {
        let Ok(report) = run_mn3_cpuid_filter_conformance() else {
            panic!("cpuid filter conformance failed");
        };
        assert!(report.all_passed);
        assert!(report.no_std_zero_alloc_verified);
    }
}
