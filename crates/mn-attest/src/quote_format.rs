//! Pure-Rust binary confidential-RAM quote parsers and policy verifiers for `AMD SEV-SNP` v2,
//! `Intel TDX` v4 (`TD10` body), and `ARM CCA` realm tokens (`MN-2.1`).

use crate::blake3::{blake3_hash, ct_eq_32};
use crate::revocation::{CrlError, CrlRegistry};
use crate::{AttestError, QuoteBinding, compute_binding_digest, verify_quote};
use mn_abi::{AttestTier, HardwareTrustAttrs, MemSafety};

/// Expected `AMD SEV-SNP` attestation report ABI version.
pub const SEV_SNP_REPORT_VERSION: u32 = 2;

/// Fixed byte width of an `AMD SEV-SNP` attestation report.
pub const SEV_SNP_REPORT_BYTES: usize = 1184;

/// `SEV-SNP` guest policy bit enabling host debug access (forbidden by Mandrh).
pub const SEV_SNP_POLICY_DEBUG_BIT: u64 = 1 << 19;

/// `SEV-SNP` guest policy bit allowing migration-agent attachment.
pub const SEV_SNP_POLICY_MIGRATE_MA_BIT: u64 = 1 << 18;

/// `SEV-SNP` guest policy bit permitting SMT execution.
pub const SEV_SNP_POLICY_SMT_BIT: u64 = 1 << 16;

/// Expected `Intel TDX` quote header version.
pub const TDX_QUOTE_VERSION: u16 = 4;

/// Expected `Intel TDX` TEE type identifier (`TDX = 0x0000_0081`).
pub const TDX_TEE_TYPE: u32 = 0x0000_0081;

/// Fixed byte width of the `Intel TDX` v4 quote header.
pub const TDX_QUOTE_HEADER_BYTES: usize = 48;

/// Fixed byte width of the `Intel TDX` v4 `TD10` quote body.
pub const TDX_QUOTE_BODY_BYTES: usize = 584;

/// Minimum byte width of an `Intel TDX` v4 quote header plus `TD10` body (`48 + 584`).
pub const TDX_QUOTE_MIN_BYTES: usize = TDX_QUOTE_HEADER_BYTES + TDX_QUOTE_BODY_BYTES;

/// `Intel TDX` `td_attributes` debug bit (forbidden by Mandrh).
pub const TDX_ATTR_DEBUG_BIT: u64 = 1 << 0;

/// Magic bytes identifying a Mandrh canonical `ARM CCA` realm token digest envelope.
pub const CCA_TOKEN_MAGIC: [u8; 4] = *b"MCCA";

/// Frozen wire version for [`CcaRealmToken`].
pub const CCA_TOKEN_VERSION: u8 = 1;

/// Fixed byte width of [`CcaRealmToken`] (`magic(4)+ver(1)+challenge(64)+rim(32)+rpv(32)+tcb(8)`).
pub const CCA_TOKEN_BYTES: usize = 141;

/// Typed errors returned by TEE quote codecs and policy verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuoteFormatError {
    InvalidLength,
    UnsupportedVersion,
    UnsupportedTeeType,
    NonZeroVmpl,
    DebugGuestForbidden,
    MigrationAgentForbidden,
    NonZeroReportDataPadding,
    TcbVersionTooOld,
    MeasurementMismatch,
    RevokedChipOrKey,
    BindingMismatch,
    Attest(AttestError),
    Crl(CrlError),
}

impl From<AttestError> for QuoteFormatError {
    fn from(err: AttestError) -> Self {
        match err {
            AttestError::BindingMismatch => Self::BindingMismatch,
            other => Self::Attest(other),
        }
    }
}

impl From<CrlError> for QuoteFormatError {
    fn from(err: CrlError) -> Self {
        match err {
            CrlError::KeyRevoked => Self::RevokedChipOrKey,
            CrlError::KeyEpochTooOld => Self::TcbVersionTooOld,
            other => Self::Crl(other),
        }
    }
}

fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

fn ct_eq_48(a: &[u8; 48], b: &[u8; 48]) -> bool {
    let mut diff = 0u8;
    for i in 0..48 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn split_report_data_32(data: &[u8; 64]) -> Result<[u8; 32], QuoteFormatError> {
    if !is_all_zero(&data[32..64]) {
        return Err(QuoteFormatError::NonZeroReportDataPadding);
    }
    let mut head = [0u8; 32];
    head.copy_from_slice(&data[0..32]);
    Ok(head)
}

fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

/// Subset of the `1184`-byte `AMD SEV-SNP` v2 attestation report parsed at ABI offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SevSnpReport {
    pub version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub vmpl: u32,
    pub reported_tcb: u64,
    pub report_data: [u8; 64],
    pub measurement: [u8; 48],
    pub chip_id: [u8; 64],
}

impl SevSnpReport {
    /// Encodes the report at canonical `AMD SEV-SNP` v2 ABI offsets (`1184 B`).
    pub fn encode(&self) -> [u8; SEV_SNP_REPORT_BYTES] {
        let mut out = [0u8; SEV_SNP_REPORT_BYTES];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.guest_svn.to_le_bytes());
        out[8..16].copy_from_slice(&self.policy.to_le_bytes());
        out[48..52].copy_from_slice(&self.vmpl.to_le_bytes());
        out[80..144].copy_from_slice(&self.report_data);
        out[144..192].copy_from_slice(&self.measurement);
        out[384..392].copy_from_slice(&self.reported_tcb.to_le_bytes());
        out[416..480].copy_from_slice(&self.chip_id);
        out
    }

    /// Decodes a `1184`-byte `AMD SEV-SNP` v2 report, rejecting wrong length or version.
    pub fn decode(bytes: &[u8]) -> Result<Self, QuoteFormatError> {
        if bytes.len() != SEV_SNP_REPORT_BYTES {
            return Err(QuoteFormatError::InvalidLength);
        }
        let version = read_u32_le(bytes, 0);
        if version != SEV_SNP_REPORT_VERSION {
            return Err(QuoteFormatError::UnsupportedVersion);
        }
        let mut report_data = [0u8; 64];
        report_data.copy_from_slice(&bytes[80..144]);
        let mut measurement = [0u8; 48];
        measurement.copy_from_slice(&bytes[144..192]);
        let mut chip_id = [0u8; 64];
        chip_id.copy_from_slice(&bytes[416..480]);
        Ok(Self {
            version,
            guest_svn: read_u32_le(bytes, 4),
            policy: read_u64_le(bytes, 8),
            vmpl: read_u32_le(bytes, 48),
            reported_tcb: read_u64_le(bytes, 384),
            report_data,
            measurement,
            chip_id,
        })
    }

    /// Verifies guest policy, VMPL, TCB floor, padding hygiene, measurement, CRL, and binding.
    pub fn verify_against_policy(
        &self,
        binding: &QuoteBinding,
        min_tcb: u64,
        allow_migrate_ma: bool,
        expected_measurement: Option<&[u8; 48]>,
        crl: &CrlRegistry,
    ) -> Result<AttestTier, QuoteFormatError> {
        if self.version != SEV_SNP_REPORT_VERSION {
            return Err(QuoteFormatError::UnsupportedVersion);
        }
        if (self.policy & SEV_SNP_POLICY_DEBUG_BIT) != 0 {
            return Err(QuoteFormatError::DebugGuestForbidden);
        }
        if !allow_migrate_ma && (self.policy & SEV_SNP_POLICY_MIGRATE_MA_BIT) != 0 {
            return Err(QuoteFormatError::MigrationAgentForbidden);
        }
        if self.vmpl != 0 {
            return Err(QuoteFormatError::NonZeroVmpl);
        }
        if self.reported_tcb < min_tcb {
            return Err(QuoteFormatError::TcbVersionTooOld);
        }
        let digest = split_report_data_32(&self.report_data)?;
        if let Some(expected) = expected_measurement
            && !ct_eq_48(&self.measurement, expected)
        {
            return Err(QuoteFormatError::MeasurementMismatch);
        }
        let chip_digest = blake3_hash(&self.chip_id);
        crl.check_key_allowed(&chip_digest, self.reported_tcb)?;
        let attrs = HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::None,
        };
        Ok(verify_quote(
            binding,
            &digest,
            attrs,
            AttestTier::ConfidentialRam,
            false,
        )?)
    }
}

/// Subset of the `Intel TDX` v4 quote header and `TD10` body (`632 B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdxQuoteV4 {
    pub version: u16,
    pub tee_type: u32,
    pub tee_tcb_svn: [u8; 16],
    pub td_attributes: u64,
    pub mrtd: [u8; 48],
    pub report_data: [u8; 64],
}

impl TdxQuoteV4 {
    /// Encodes the quote header and `TD10` body into canonical little-endian bytes (`632 B`).
    pub fn encode(&self) -> [u8; TDX_QUOTE_MIN_BYTES] {
        let mut out = [0u8; TDX_QUOTE_MIN_BYTES];
        out[0..2].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.tee_type.to_le_bytes());
        let body = TDX_QUOTE_HEADER_BYTES;
        out[body..body + 16].copy_from_slice(&self.tee_tcb_svn);
        out[body + 120..body + 128].copy_from_slice(&self.td_attributes.to_le_bytes());
        out[body + 136..body + 184].copy_from_slice(&self.mrtd);
        out[body + 520..body + 584].copy_from_slice(&self.report_data);
        out
    }

    /// Decodes a `632`-byte `Intel TDX` v4 header and `TD10` body.
    pub fn decode(bytes: &[u8]) -> Result<Self, QuoteFormatError> {
        if bytes.len() != TDX_QUOTE_MIN_BYTES {
            return Err(QuoteFormatError::InvalidLength);
        }
        let version = read_u16_le(bytes, 0);
        if version != TDX_QUOTE_VERSION {
            return Err(QuoteFormatError::UnsupportedVersion);
        }
        let tee_type = read_u32_le(bytes, 4);
        if tee_type != TDX_TEE_TYPE {
            return Err(QuoteFormatError::UnsupportedTeeType);
        }
        let body = TDX_QUOTE_HEADER_BYTES;
        let mut tee_tcb_svn = [0u8; 16];
        tee_tcb_svn.copy_from_slice(&bytes[body..body + 16]);
        let td_attributes = read_u64_le(bytes, body + 120);
        let mut mrtd = [0u8; 48];
        mrtd.copy_from_slice(&bytes[body + 136..body + 184]);
        let mut report_data = [0u8; 64];
        report_data.copy_from_slice(&bytes[body + 520..body + 584]);
        Ok(Self {
            version,
            tee_type,
            tee_tcb_svn,
            td_attributes,
            mrtd,
            report_data,
        })
    }

    /// Verifies `TDX` attributes, padding hygiene, TCB epoch, `MRTD`, CRL, and channel binding.
    pub fn verify_against_policy(
        &self,
        binding: &QuoteBinding,
        min_tcb_epoch: u64,
        expected_mrtd: Option<&[u8; 48]>,
        crl: &CrlRegistry,
    ) -> Result<AttestTier, QuoteFormatError> {
        if self.version != TDX_QUOTE_VERSION {
            return Err(QuoteFormatError::UnsupportedVersion);
        }
        if self.tee_type != TDX_TEE_TYPE {
            return Err(QuoteFormatError::UnsupportedTeeType);
        }
        if (self.td_attributes & TDX_ATTR_DEBUG_BIT) != 0 {
            return Err(QuoteFormatError::DebugGuestForbidden);
        }
        let tcb_epoch = u64::from_le_bytes([
            self.tee_tcb_svn[0],
            self.tee_tcb_svn[1],
            self.tee_tcb_svn[2],
            self.tee_tcb_svn[3],
            self.tee_tcb_svn[4],
            self.tee_tcb_svn[5],
            self.tee_tcb_svn[6],
            self.tee_tcb_svn[7],
        ]);
        if tcb_epoch < min_tcb_epoch {
            return Err(QuoteFormatError::TcbVersionTooOld);
        }
        let digest = split_report_data_32(&self.report_data)?;
        if let Some(expected) = expected_mrtd
            && !ct_eq_48(&self.mrtd, expected)
        {
            return Err(QuoteFormatError::MeasurementMismatch);
        }
        let mrtd_digest = blake3_hash(&self.mrtd);
        crl.check_key_allowed(&mrtd_digest, tcb_epoch)?;
        let attrs = HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::None,
        };
        Ok(verify_quote(
            binding,
            &digest,
            attrs,
            AttestTier::ConfidentialRam,
            false,
        )?)
    }
}

/// Canonical `ARM CCA` realm token digest envelope (`141 B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CcaRealmToken {
    pub challenge: [u8; 64],
    pub rim: [u8; 32],
    pub rpv: [u8; 32],
    pub tcb_epoch: u64,
}

impl CcaRealmToken {
    /// Encodes the realm token digest envelope (`MCCA` + version + fields).
    pub fn encode(&self) -> [u8; CCA_TOKEN_BYTES] {
        let mut out = [0u8; CCA_TOKEN_BYTES];
        out[0..4].copy_from_slice(&CCA_TOKEN_MAGIC);
        out[4] = CCA_TOKEN_VERSION;
        out[5..69].copy_from_slice(&self.challenge);
        out[69..101].copy_from_slice(&self.rim);
        out[101..133].copy_from_slice(&self.rpv);
        out[133..141].copy_from_slice(&self.tcb_epoch.to_le_bytes());
        out
    }

    /// Decodes a `141`-byte `MCCA` realm token digest envelope.
    pub fn decode(bytes: &[u8]) -> Result<Self, QuoteFormatError> {
        if bytes.len() != CCA_TOKEN_BYTES {
            return Err(QuoteFormatError::InvalidLength);
        }
        if bytes[0..4] != CCA_TOKEN_MAGIC || bytes[4] != CCA_TOKEN_VERSION {
            return Err(QuoteFormatError::UnsupportedVersion);
        }
        let mut challenge = [0u8; 64];
        challenge.copy_from_slice(&bytes[5..69]);
        let mut rim = [0u8; 32];
        rim.copy_from_slice(&bytes[69..101]);
        let mut rpv = [0u8; 32];
        rpv.copy_from_slice(&bytes[101..133]);
        let tcb_epoch = read_u64_le(bytes, 133);
        Ok(Self {
            challenge,
            rim,
            rpv,
            tcb_epoch,
        })
    }

    /// Verifies `ARM CCA` challenge padding, TCB epoch, `RIM`, CRL, and channel binding.
    pub fn verify_against_policy(
        &self,
        binding: &QuoteBinding,
        min_tcb_epoch: u64,
        expected_rim: Option<&[u8; 32]>,
        crl: &CrlRegistry,
    ) -> Result<AttestTier, QuoteFormatError> {
        if self.tcb_epoch < min_tcb_epoch {
            return Err(QuoteFormatError::TcbVersionTooOld);
        }
        let digest = split_report_data_32(&self.challenge)?;
        if let Some(expected) = expected_rim
            && !ct_eq_32(&self.rim, expected)
        {
            return Err(QuoteFormatError::MeasurementMismatch);
        }
        crl.check_key_allowed(&self.rim, self.tcb_epoch)?;
        let attrs = HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::None,
        };
        Ok(verify_quote(
            binding,
            &digest,
            attrs,
            AttestTier::ConfidentialRam,
            false,
        )?)
    }
}

/// Deterministic conformance report for `SEV-SNP` v2, `TDX` v4, and `ARM CCA` quote parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuoteFormatConformanceReport {
    pub sev_snp_v2_verified: bool,
    pub tdx_v4_verified: bool,
    pub cca_realm_verified: bool,
    pub debug_and_padding_tamper_rejected: bool,
    pub tcb_rollback_and_crl_revocation_rejected: bool,
    pub all_passed: bool,
}

fn padded_digest_64(digest: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[0..32].copy_from_slice(digest);
    out
}

/// Executes the deterministic `MN-2.1` confidential-RAM quote-format conformance suite.
pub fn run_quote_format_conformance() -> Result<QuoteFormatConformanceReport, QuoteFormatError> {
    let binding = QuoteBinding {
        verifier_nonce: [0x12u8; 32],
        peer_iroh_node_id: [0x34u8; 32],
        tls_exporter_key: [0x56u8; 32],
    };
    let digest = compute_binding_digest(&binding);
    let report_data = padded_digest_64(&digest);
    let crl = CrlRegistry::new(1, 1);

    let snp = SevSnpReport {
        version: SEV_SNP_REPORT_VERSION,
        guest_svn: 3,
        policy: SEV_SNP_POLICY_SMT_BIT,
        vmpl: 0,
        reported_tcb: 10,
        report_data,
        measurement: [0xAAu8; 48],
        chip_id: [0xBBu8; 64],
    };
    let snp_dec = SevSnpReport::decode(&snp.encode())?;
    let sev_snp_v2_verified = snp_dec == snp
        && snp_dec.verify_against_policy(&binding, 5, false, Some(&[0xAAu8; 48]), &crl)?
            == AttestTier::ConfidentialRam;

    let mut tdx_svn = [0u8; 16];
    tdx_svn[0..8].copy_from_slice(&12u64.to_le_bytes());
    let tdx = TdxQuoteV4 {
        version: TDX_QUOTE_VERSION,
        tee_type: TDX_TEE_TYPE,
        tee_tcb_svn: tdx_svn,
        td_attributes: 0,
        mrtd: [0xCCu8; 48],
        report_data,
    };
    let tdx_dec = TdxQuoteV4::decode(&tdx.encode())?;
    let tdx_v4_verified = tdx_dec == tdx
        && tdx_dec.verify_against_policy(&binding, 5, Some(&[0xCCu8; 48]), &crl)?
            == AttestTier::ConfidentialRam;

    let cca = CcaRealmToken {
        challenge: report_data,
        rim: [0xDDu8; 32],
        rpv: [0xEEu8; 32],
        tcb_epoch: 15,
    };
    let cca_dec = CcaRealmToken::decode(&cca.encode())?;
    let cca_realm_verified = cca_dec == cca
        && cca_dec.verify_against_policy(&binding, 5, Some(&[0xDDu8; 32]), &crl)?
            == AttestTier::ConfidentialRam;

    let debug_snp = SevSnpReport {
        policy: SEV_SNP_POLICY_DEBUG_BIT,
        ..snp
    };
    let debug_tdx = TdxQuoteV4 {
        td_attributes: TDX_ATTR_DEBUG_BIT,
        ..tdx
    };
    let mut dirty_data = report_data;
    dirty_data[63] = 0x01;
    let dirty_cca = CcaRealmToken {
        challenge: dirty_data,
        ..cca
    };
    let debug_and_padding_tamper_rejected = debug_snp
        .verify_against_policy(&binding, 5, false, None, &crl)
        == Err(QuoteFormatError::DebugGuestForbidden)
        && debug_tdx.verify_against_policy(&binding, 5, None, &crl)
            == Err(QuoteFormatError::DebugGuestForbidden)
        && dirty_cca.verify_against_policy(&binding, 5, None, &crl)
            == Err(QuoteFormatError::NonZeroReportDataPadding);

    let mut revoked_crl = CrlRegistry::new(2, 12);
    revoked_crl.revoke_key(
        blake3_hash(&snp.chip_id),
        2,
        crate::revocation::RevocationReason::HardwareRecall,
    )?;
    let tcb_rollback_and_crl_revocation_rejected =
        snp.verify_against_policy(&binding, 5, false, None, &revoked_crl)
            == Err(QuoteFormatError::RevokedChipOrKey)
            && tdx.verify_against_policy(&binding, 13, None, &crl)
                == Err(QuoteFormatError::TcbVersionTooOld)
            && cca.verify_against_policy(&binding, 16, None, &crl)
                == Err(QuoteFormatError::TcbVersionTooOld);

    let all_passed = sev_snp_v2_verified
        && tdx_v4_verified
        && cca_realm_verified
        && debug_and_padding_tamper_rejected
        && tcb_rollback_and_crl_revocation_rejected;

    Ok(QuoteFormatConformanceReport {
        sev_snp_v2_verified,
        tdx_v4_verified,
        cca_realm_verified,
        debug_and_padding_tamper_rejected,
        tcb_rollback_and_crl_revocation_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_binding() -> QuoteBinding {
        QuoteBinding {
            verifier_nonce: [7u8; 32],
            peer_iroh_node_id: [8u8; 32],
            tls_exporter_key: [9u8; 32],
        }
    }

    #[test]
    fn sev_snp_rejects_vmpl_migrate_ma_bad_version_and_measurement() -> Result<(), QuoteFormatError>
    {
        let binding = sample_binding();
        let digest = compute_binding_digest(&binding);
        let crl = CrlRegistry::new(1, 0);
        let base = SevSnpReport {
            version: SEV_SNP_REPORT_VERSION,
            guest_svn: 1,
            policy: 0,
            vmpl: 0,
            reported_tcb: 8,
            report_data: padded_digest_64(&digest),
            measurement: [0x11u8; 48],
            chip_id: [0x22u8; 64],
        };

        let mut bad_ver = base.encode();
        bad_ver[0] = 1;
        assert_eq!(
            SevSnpReport::decode(&bad_ver),
            Err(QuoteFormatError::UnsupportedVersion)
        );
        assert_eq!(
            SevSnpReport::decode(&bad_ver[..1183]),
            Err(QuoteFormatError::InvalidLength)
        );

        let nonzero_vmpl = SevSnpReport { vmpl: 1, ..base };
        assert_eq!(
            nonzero_vmpl.verify_against_policy(&binding, 1, false, None, &crl),
            Err(QuoteFormatError::NonZeroVmpl)
        );

        let migrate_ma = SevSnpReport {
            policy: SEV_SNP_POLICY_MIGRATE_MA_BIT,
            ..base
        };
        assert_eq!(
            migrate_ma.verify_against_policy(&binding, 1, false, None, &crl),
            Err(QuoteFormatError::MigrationAgentForbidden)
        );
        assert_eq!(
            migrate_ma.verify_against_policy(&binding, 1, true, None, &crl)?,
            AttestTier::ConfidentialRam
        );

        assert_eq!(
            base.verify_against_policy(&binding, 1, false, Some(&[0x99u8; 48]), &crl),
            Err(QuoteFormatError::MeasurementMismatch)
        );
        Ok(())
    }

    #[test]
    fn tdx_and_cca_reject_bad_headers_and_revoked_measurements() -> Result<(), QuoteFormatError> {
        let binding = sample_binding();
        let digest = compute_binding_digest(&binding);
        let mut svn = [0u8; 16];
        svn[0..8].copy_from_slice(&4u64.to_le_bytes());
        let tdx = TdxQuoteV4 {
            version: TDX_QUOTE_VERSION,
            tee_type: TDX_TEE_TYPE,
            tee_tcb_svn: svn,
            td_attributes: 0,
            mrtd: [0x44u8; 48],
            report_data: padded_digest_64(&digest),
        };
        let mut bad_tee = tdx.encode();
        bad_tee[4] = 0x00;
        assert_eq!(
            TdxQuoteV4::decode(&bad_tee),
            Err(QuoteFormatError::UnsupportedTeeType)
        );

        let mut crl = CrlRegistry::new(1, 1);
        crl.revoke_key(
            blake3_hash(&tdx.mrtd),
            1,
            crate::revocation::RevocationReason::Compromised,
        )?;
        assert_eq!(
            tdx.verify_against_policy(&binding, 1, None, &crl),
            Err(QuoteFormatError::RevokedChipOrKey)
        );

        let cca = CcaRealmToken {
            challenge: padded_digest_64(&digest),
            rim: [0x55u8; 32],
            rpv: [0x66u8; 32],
            tcb_epoch: 3,
        };
        let mut bad_magic = cca.encode();
        bad_magic[0] = b'X';
        assert_eq!(
            CcaRealmToken::decode(&bad_magic),
            Err(QuoteFormatError::UnsupportedVersion)
        );
        assert_eq!(
            cca.verify_against_policy(&binding, 1, Some(&[0x77u8; 32]), &crl),
            Err(QuoteFormatError::MeasurementMismatch)
        );
        Ok(())
    }

    #[test]
    fn quote_format_conformance_passes() -> Result<(), QuoteFormatError> {
        let report = run_quote_format_conformance()?;
        assert!(report.all_passed);
        assert!(report.sev_snp_v2_verified);
        assert!(report.tdx_v4_verified);
        assert!(report.cca_realm_verified);
        assert!(report.debug_and_padding_tamper_rejected);
        assert!(report.tcb_rollback_and_crl_revocation_rejected);
        Ok(())
    }
}
