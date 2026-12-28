//! Pure-Rust vendor hardware TCB component-wise SVN floor evaluator (`MNTC`, `MN-2.1`).
//!
//! Enforces per-vendor minimum security version numbers across `AMD SEV-SNP`, `Intel TDX`, and
//! `ARM CCA`, forbids debug and optional SMT modes, blocks floor downgrades, and validates the
//! canonical `24`-byte offline depot wire format.

/// Magic bytes identifying a Mandrh TCB floor policy record.
pub const TCB_FLOOR_MAGIC: [u8; 4] = *b"MNTC";

/// Frozen wire format version for [`TcbFloorRule`].
pub const TCB_FLOOR_VERSION: u8 = 1;

/// Fixed canonical little-endian byte width of [`TcbFloorRule`].
pub const TCB_FLOOR_WIRE_BYTES: usize = 24;

const FLAG_FORBID_DEBUG: u8 = 1 << 0;
const FLAG_FORBID_SMT: u8 = 1 << 1;
const KNOWN_FLAGS_MASK: u8 = FLAG_FORBID_DEBUG | FLAG_FORBID_SMT;

/// Supported confidential-compute hardware vendor platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VendorPlatform {
    AmdSevSnp = 1,
    IntelTdx = 2,
    ArmCca = 3,
}

impl VendorPlatform {
    const fn to_u8(self) -> u8 {
        self as u8
    }

    const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::AmdSevSnp),
            2 => Some(Self::IntelTdx),
            3 => Some(Self::ArmCca),
            _ => None,
        }
    }

    const fn slot_index(self) -> usize {
        (self as usize) - 1
    }
}

/// Typed errors returned by TCB floor wire decoding, updates, and quote evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcbError {
    InvalidWireFormat,
    MissingVendorFloor,
    FloorDowngradeRejected,
    DebugModeForbidden,
    SmtForbidden,
    StalePolicyEpoch,
    ComponentSvnTooOld(usize),
}

/// Component-wise hardware TCB vector reported by a peer quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcbVector {
    pub svns: [u8; 8],
    pub policy_epoch: u64,
    pub smt_enabled: bool,
    pub debug_enabled: bool,
}

/// Minimum permitted hardware TCB floor for one vendor platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcbFloorRule {
    pub platform: VendorPlatform,
    pub min_svns: [u8; 8],
    pub forbid_debug: bool,
    pub forbid_smt: bool,
    pub min_policy_epoch: u64,
}

impl TcbFloorRule {
    /// Encodes this floor rule into the canonical `24`-byte `MNTC` wire layout.
    pub fn encode(&self) -> [u8; TCB_FLOOR_WIRE_BYTES] {
        let mut flags = 0u8;
        if self.forbid_debug {
            flags |= FLAG_FORBID_DEBUG;
        }
        if self.forbid_smt {
            flags |= FLAG_FORBID_SMT;
        }
        let mut out = [0u8; TCB_FLOOR_WIRE_BYTES];
        out[0..4].copy_from_slice(&TCB_FLOOR_MAGIC);
        out[4] = TCB_FLOOR_VERSION;
        out[5] = self.platform.to_u8();
        out[6] = flags;
        out[7] = 0; // reserved byte
        out[8..16].copy_from_slice(&self.min_policy_epoch.to_le_bytes());
        out[16..24].copy_from_slice(&self.min_svns);
        out
    }

    /// Decodes and strictly validates a `24`-byte `MNTC` floor rule.
    pub fn decode(bytes: &[u8]) -> Result<Self, TcbError> {
        if bytes.len() != TCB_FLOOR_WIRE_BYTES {
            return Err(TcbError::InvalidWireFormat);
        }
        if bytes[0..4] != TCB_FLOOR_MAGIC || bytes[4] != TCB_FLOOR_VERSION {
            return Err(TcbError::InvalidWireFormat);
        }
        let Some(platform) = VendorPlatform::from_u8(bytes[5]) else {
            return Err(TcbError::InvalidWireFormat);
        };
        let flags = bytes[6];
        if (flags & !KNOWN_FLAGS_MASK) != 0 || bytes[7] != 0 {
            return Err(TcbError::InvalidWireFormat);
        }
        let min_policy_epoch = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let mut min_svns = [0u8; 8];
        min_svns.copy_from_slice(&bytes[16..24]);
        Ok(Self {
            platform,
            min_svns,
            forbid_debug: (flags & FLAG_FORBID_DEBUG) != 0,
            forbid_smt: (flags & FLAG_FORBID_SMT) != 0,
            min_policy_epoch,
        })
    }
}

/// Monotonic per-vendor TCB SVN floor policy engine.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcbPolicyEngine {
    floors: [Option<TcbFloorRule>; 3],
}

impl TcbPolicyEngine {
    /// Creates an empty policy engine with no vendor floors configured.
    pub const fn new() -> Self {
        Self {
            floors: [None, None, None],
        }
    }

    /// Installs or monotonically ratchets up the TCB floor for `rule.platform`.
    pub fn set_floor(&mut self, rule: TcbFloorRule) -> Result<(), TcbError> {
        let idx = rule.platform.slot_index();
        if let Some(old) = self.floors[idx] {
            if rule.min_policy_epoch <= old.min_policy_epoch {
                return Err(TcbError::FloorDowngradeRejected);
            }
            if (old.forbid_debug && !rule.forbid_debug) || (old.forbid_smt && !rule.forbid_smt) {
                return Err(TcbError::FloorDowngradeRejected);
            }
            for i in 0..8 {
                if rule.min_svns[i] < old.min_svns[i] {
                    return Err(TcbError::FloorDowngradeRejected);
                }
            }
        }
        self.floors[idx] = Some(rule);
        Ok(())
    }

    /// Evaluates `reported` against the active floor rule for `platform`.
    pub fn evaluate(&self, platform: VendorPlatform, reported: &TcbVector) -> Result<(), TcbError> {
        let rule = self.floors[platform.slot_index()].ok_or(TcbError::MissingVendorFloor)?;
        if rule.forbid_debug && reported.debug_enabled {
            return Err(TcbError::DebugModeForbidden);
        }
        if rule.forbid_smt && reported.smt_enabled {
            return Err(TcbError::SmtForbidden);
        }
        if reported.policy_epoch < rule.min_policy_epoch {
            return Err(TcbError::StalePolicyEpoch);
        }
        for i in 0..8 {
            if reported.svns[i] < rule.min_svns[i] {
                return Err(TcbError::ComponentSvnTooOld(i));
            }
        }
        Ok(())
    }
}

/// Machine-readable report produced by [`run_tcb_policy_conformance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcbPolicyConformanceReport {
    pub all_three_vendors_pass_at_floor_ok: bool,
    pub single_component_ucode_downgrade_rejected: bool,
    pub debug_and_smt_policy_enforced: bool,
    pub monotonic_floor_ratchet_blocks_relaxation: bool,
    pub wire_codec_round_trip_and_tamper_rejected: bool,
    pub all_passed: bool,
}

/// Executes the deterministic vendor hardware TCB SVN policy conformance suite.
pub fn run_tcb_policy_conformance() -> Result<TcbPolicyConformanceReport, TcbError> {
    let mut engine = TcbPolicyEngine::new();
    let snp_floor = TcbFloorRule {
        platform: VendorPlatform::AmdSevSnp,
        min_svns: [3, 1, 2, 115, 0, 0, 0, 0],
        forbid_debug: true,
        forbid_smt: true,
        min_policy_epoch: 10,
    };
    let tdx_floor = TcbFloorRule {
        platform: VendorPlatform::IntelTdx,
        min_svns: [5, 2, 1, 4, 3, 2, 0, 1],
        forbid_debug: true,
        forbid_smt: false,
        min_policy_epoch: 12,
    };
    let cca_floor = TcbFloorRule {
        platform: VendorPlatform::ArmCca,
        min_svns: [2, 2, 4, 1, 0, 0, 0, 0],
        forbid_debug: true,
        forbid_smt: true,
        min_policy_epoch: 7,
    };
    engine.set_floor(snp_floor)?;
    engine.set_floor(tdx_floor)?;
    engine.set_floor(cca_floor)?;

    let snp_vec = TcbVector {
        svns: [3, 1, 2, 115, 0, 0, 0, 0],
        policy_epoch: 10,
        smt_enabled: false,
        debug_enabled: false,
    };
    let tdx_vec = TcbVector {
        svns: [5, 2, 1, 4, 3, 2, 0, 1],
        policy_epoch: 12,
        smt_enabled: true,
        debug_enabled: false,
    };
    let cca_vec = TcbVector {
        svns: [2, 2, 4, 1, 0, 0, 0, 0],
        policy_epoch: 7,
        smt_enabled: false,
        debug_enabled: false,
    };
    let all_three_vendors_pass_at_floor_ok =
        engine.evaluate(VendorPlatform::AmdSevSnp, &snp_vec).is_ok()
            && engine.evaluate(VendorPlatform::IntelTdx, &tdx_vec).is_ok()
            && engine.evaluate(VendorPlatform::ArmCca, &cca_vec).is_ok();

    let mut old_ucode = snp_vec;
    old_ucode.svns[3] = 114;
    let single_component_ucode_downgrade_rejected = engine
        .evaluate(VendorPlatform::AmdSevSnp, &old_ucode)
        == Err(TcbError::ComponentSvnTooOld(3));

    let mut dbg_vec = cca_vec;
    dbg_vec.debug_enabled = true;
    let mut smt_vec = snp_vec;
    smt_vec.smt_enabled = true;
    let debug_and_smt_policy_enforced = engine.evaluate(VendorPlatform::ArmCca, &dbg_vec)
        == Err(TcbError::DebugModeForbidden)
        && engine.evaluate(VendorPlatform::AmdSevSnp, &smt_vec) == Err(TcbError::SmtForbidden);

    let mut bad_svn_floor = snp_floor;
    bad_svn_floor.min_policy_epoch = 11;
    bad_svn_floor.min_svns[3] = 114;
    let mut relax_dbg = snp_floor;
    relax_dbg.min_policy_epoch = 11;
    relax_dbg.forbid_debug = false;
    let monotonic_floor_ratchet_blocks_relaxation = engine.set_floor(bad_svn_floor)
        == Err(TcbError::FloorDowngradeRejected)
        && engine.set_floor(relax_dbg) == Err(TcbError::FloorDowngradeRejected);

    let enc = snp_floor.encode();
    let dec = TcbFloorRule::decode(&enc)?;
    let mut bad_wire = enc;
    bad_wire[7] = 0x01;
    let wire_codec_round_trip_and_tamper_rejected =
        dec == snp_floor && TcbFloorRule::decode(&bad_wire) == Err(TcbError::InvalidWireFormat);

    let all_passed = all_three_vendors_pass_at_floor_ok
        && single_component_ucode_downgrade_rejected
        && debug_and_smt_policy_enforced
        && monotonic_floor_ratchet_blocks_relaxation
        && wire_codec_round_trip_and_tamper_rejected;

    Ok(TcbPolicyConformanceReport {
        all_three_vendors_pass_at_floor_ok,
        single_component_ucode_downgrade_rejected,
        debug_and_smt_policy_enforced,
        monotonic_floor_ratchet_blocks_relaxation,
        wire_codec_round_trip_and_tamper_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_floor_stale_epoch_and_bad_wire_fields() -> Result<(), TcbError> {
        let mut engine = TcbPolicyEngine::new();
        let vec = TcbVector {
            svns: [1; 8],
            policy_epoch: 5,
            smt_enabled: false,
            debug_enabled: false,
        };
        assert_eq!(
            engine.evaluate(VendorPlatform::AmdSevSnp, &vec),
            Err(TcbError::MissingVendorFloor)
        );
        let floor = TcbFloorRule {
            platform: VendorPlatform::AmdSevSnp,
            min_svns: [1; 8],
            forbid_debug: true,
            forbid_smt: false,
            min_policy_epoch: 6,
        };
        engine.set_floor(floor)?;
        assert_eq!(
            engine.evaluate(VendorPlatform::AmdSevSnp, &vec),
            Err(TcbError::StalePolicyEpoch)
        );
        let mut bad_plat = floor.encode();
        bad_plat[5] = 9;
        assert_eq!(
            TcbFloorRule::decode(&bad_plat),
            Err(TcbError::InvalidWireFormat)
        );
        let mut bad_flags = floor.encode();
        bad_flags[6] = 0x80;
        assert_eq!(
            TcbFloorRule::decode(&bad_flags),
            Err(TcbError::InvalidWireFormat)
        );
        Ok(())
    }

    #[test]
    fn tcb_policy_conformance_passes() -> Result<(), TcbError> {
        let report = run_tcb_policy_conformance()?;
        assert!(report.all_passed);
        assert!(report.all_three_vendors_pass_at_floor_ok);
        assert!(report.single_component_ucode_downgrade_rejected);
        assert!(report.debug_and_smt_policy_enforced);
        assert!(report.monotonic_floor_ratchet_blocks_relaxation);
        assert!(report.wire_codec_round_trip_and_tamper_rejected);
        Ok(())
    }
}
