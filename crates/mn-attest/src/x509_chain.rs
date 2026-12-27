//! Pure-Rust strict ASN.1 DER TLV codec and offline 3-level hardware attestation certificate-chain
//! verifier (`Root -> Intermediate -> Leaf Chip`) with `CrlRegistry` revocation (`MN-2.1`).

use crate::blake3::{blake3_hash, ct_eq_32};
use crate::revocation::{CrlError, CrlRegistry};

/// ASN.1 DER tag for `BOOLEAN`.
pub const DER_TAG_BOOLEAN: u8 = 0x01;

/// ASN.1 DER tag for `INTEGER`.
pub const DER_TAG_INTEGER: u8 = 0x02;

/// ASN.1 DER tag for `OCTET STRING`.
pub const DER_TAG_OCTET_STRING: u8 = 0x04;

/// ASN.1 DER tag for `SEQUENCE`.
pub const DER_TAG_SEQUENCE: u8 = 0x30;

/// Expected X.509 certificate structure version (`v3`).
pub const X509_CERT_VERSION: u8 = 3;

const SIG_DOMAIN_TAG: &[u8] = b"MN-X509-SIG-V1";

/// Typed errors returned by strict DER parsing and certificate-chain verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertChainError {
    InvalidDerEncoding,
    InvalidChainLength,
    UntrustedRootPin,
    RootMustBeSelfIssued,
    IssuerSubjectMismatch,
    InvalidSignature,
    NotYetValid,
    Expired,
    NonCaIssuerForbidden,
    LeafCannotBeCa,
    MissingKeyUsage,
    PathLenExceeded,
    RevokedInChain,
    TcbEpochTooOld,
}

/// Encodes one canonical ASN.1 DER TLV element with minimal definite length.
pub fn encode_der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

/// Decodes one strict ASN.1 DER TLV element, rejecting BER indefinite and non-minimal lengths.
pub fn decode_der_tlv(bytes: &[u8]) -> Result<(u8, &[u8], &[u8]), CertChainError> {
    let (&tag, rest) = bytes
        .split_first()
        .ok_or(CertChainError::InvalidDerEncoding)?;
    let (&first_len, rest) = rest
        .split_first()
        .ok_or(CertChainError::InvalidDerEncoding)?;

    let (value_len, body) = if first_len < 128 {
        (usize::from(first_len), rest)
    } else if first_len == 0x80 {
        // BER indefinite length is forbidden in DER.
        return Err(CertChainError::InvalidDerEncoding);
    } else {
        let len_count = usize::from(first_len & 0x7F);
        if len_count == 0 || len_count > 4 || rest.len() < len_count {
            return Err(CertChainError::InvalidDerEncoding);
        }
        let len_bytes = &rest[..len_count];
        // Leading zero byte indicates non-minimal length encoding.
        if len_bytes[0] == 0 {
            return Err(CertChainError::InvalidDerEncoding);
        }
        let mut val = 0usize;
        for &b in len_bytes {
            val = val
                .checked_shl(8)
                .and_then(|v| v.checked_add(usize::from(b)))
                .ok_or(CertChainError::InvalidDerEncoding)?;
        }
        if val < 128 {
            return Err(CertChainError::InvalidDerEncoding);
        }
        (val, &rest[len_count..])
    };

    if body.len() < value_len {
        return Err(CertChainError::InvalidDerEncoding);
    }
    Ok((tag, &body[..value_len], &body[value_len..]))
}

fn expect_tag(bytes: &[u8], expected: u8) -> Result<(&[u8], &[u8]), CertChainError> {
    let (tag, val, rest) = decode_der_tlv(bytes)?;
    if tag != expected {
        return Err(CertChainError::InvalidDerEncoding);
    }
    Ok((val, rest))
}

fn encode_der_bool(value: bool) -> Vec<u8> {
    encode_der_tlv(DER_TAG_BOOLEAN, &[if value { 0xFF } else { 0x00 }])
}

fn decode_der_bool(bytes: &[u8]) -> Result<(bool, &[u8]), CertChainError> {
    let (val, rest) = expect_tag(bytes, DER_TAG_BOOLEAN)?;
    match val {
        [0x00] => Ok((false, rest)),
        [0xFF] => Ok((true, rest)),
        _ => Err(CertChainError::InvalidDerEncoding),
    }
}

fn copy_16(slice: &[u8]) -> Result<[u8; 16], CertChainError> {
    if slice.len() != 16 {
        return Err(CertChainError::InvalidDerEncoding);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(slice);
    Ok(out)
}

fn copy_32(slice: &[u8]) -> Result<[u8; 32], CertChainError> {
    if slice.len() != 32 {
        return Err(CertChainError::InvalidDerEncoding);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(slice);
    Ok(out)
}

fn copy_u64_be(slice: &[u8]) -> Result<u64, CertChainError> {
    if slice.len() != 8 {
        return Err(CertChainError::InvalidDerEncoding);
    }
    Ok(u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Hardware attestation certificate record serialized with strict ASN.1 DER framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestCertRecord {
    pub version: u8,
    pub serial: [u8; 16],
    pub subject_hash: [u8; 32],
    pub issuer_hash: [u8; 32],
    pub not_before_secs: u64,
    pub not_after_secs: u64,
    pub is_ca: bool,
    pub path_len_constraint: Option<u8>,
    pub key_usage_cert_sign: bool,
    pub key_usage_digital_sig: bool,
    pub pubkey_digest: [u8; 32],
    pub tcb_epoch: u64,
    pub issuer_sig_tag: [u8; 32],
}

impl AttestCertRecord {
    /// Encodes the TBS (`to-be-signed`) certificate body in canonical DER.
    pub fn encode_tbs_der(&self) -> Vec<u8> {
        let mut inner = Vec::new();
        inner.extend_from_slice(&encode_der_tlv(DER_TAG_INTEGER, &[self.version]));
        inner.extend_from_slice(&encode_der_tlv(DER_TAG_OCTET_STRING, &self.serial));
        inner.extend_from_slice(&encode_der_tlv(DER_TAG_OCTET_STRING, &self.subject_hash));
        inner.extend_from_slice(&encode_der_tlv(DER_TAG_OCTET_STRING, &self.issuer_hash));
        inner.extend_from_slice(&encode_der_tlv(
            DER_TAG_OCTET_STRING,
            &self.not_before_secs.to_be_bytes(),
        ));
        inner.extend_from_slice(&encode_der_tlv(
            DER_TAG_OCTET_STRING,
            &self.not_after_secs.to_be_bytes(),
        ));
        inner.extend_from_slice(&encode_der_bool(self.is_ca));
        let path_bytes = match self.path_len_constraint {
            Some(v) => vec![v],
            None => Vec::new(),
        };
        inner.extend_from_slice(&encode_der_tlv(DER_TAG_OCTET_STRING, &path_bytes));
        inner.extend_from_slice(&encode_der_bool(self.key_usage_cert_sign));
        inner.extend_from_slice(&encode_der_bool(self.key_usage_digital_sig));
        inner.extend_from_slice(&encode_der_tlv(DER_TAG_OCTET_STRING, &self.pubkey_digest));
        inner.extend_from_slice(&encode_der_tlv(
            DER_TAG_OCTET_STRING,
            &self.tcb_epoch.to_be_bytes(),
        ));
        encode_der_tlv(DER_TAG_SEQUENCE, &inner)
    }

    /// Computes the `BLAKE3` domain-separated issuer signature tag over `encode_tbs_der()`.
    pub fn compute_sig_tag(&self, issuer_pubkey_digest: &[u8; 32]) -> [u8; 32] {
        let tbs = self.encode_tbs_der();
        let mut buf = Vec::with_capacity(SIG_DOMAIN_TAG.len() + 32 + tbs.len());
        buf.extend_from_slice(SIG_DOMAIN_TAG);
        buf.extend_from_slice(issuer_pubkey_digest);
        buf.extend_from_slice(&tbs);
        blake3_hash(&buf)
    }

    /// Returns a copy signed with `issuer_pubkey_digest`.
    pub fn sign_with_issuer(mut self, issuer_pubkey_digest: &[u8; 32]) -> Self {
        self.issuer_sig_tag = self.compute_sig_tag(issuer_pubkey_digest);
        self
    }

    /// Encodes the full certificate (`SEQUENCE(tbs_der || OCTET_STRING(issuer_sig_tag))`).
    pub fn encode_der(&self) -> Vec<u8> {
        let mut body = self.encode_tbs_der();
        body.extend_from_slice(&encode_der_tlv(DER_TAG_OCTET_STRING, &self.issuer_sig_tag));
        encode_der_tlv(DER_TAG_SEQUENCE, &body)
    }

    /// Decodes a strict ASN.1 DER certificate, rejecting trailing bytes and BER malleability.
    pub fn decode_der(bytes: &[u8]) -> Result<Self, CertChainError> {
        let (outer, trailing) = expect_tag(bytes, DER_TAG_SEQUENCE)?;
        if !trailing.is_empty() {
            return Err(CertChainError::InvalidDerEncoding);
        }
        let (tbs, rest) = expect_tag(outer, DER_TAG_SEQUENCE)?;
        let (sig_bytes, after_sig) = expect_tag(rest, DER_TAG_OCTET_STRING)?;
        if !after_sig.is_empty() {
            return Err(CertChainError::InvalidDerEncoding);
        }
        let issuer_sig_tag = copy_32(sig_bytes)?;

        let (ver_bytes, r) = expect_tag(tbs, DER_TAG_INTEGER)?;
        let &[version] = ver_bytes else {
            return Err(CertChainError::InvalidDerEncoding);
        };
        if version != X509_CERT_VERSION {
            return Err(CertChainError::InvalidDerEncoding);
        }
        let (serial_b, r) = expect_tag(r, DER_TAG_OCTET_STRING)?;
        let (subj_b, r) = expect_tag(r, DER_TAG_OCTET_STRING)?;
        let (iss_b, r) = expect_tag(r, DER_TAG_OCTET_STRING)?;
        let (nb_b, r) = expect_tag(r, DER_TAG_OCTET_STRING)?;
        let (na_b, r) = expect_tag(r, DER_TAG_OCTET_STRING)?;
        let (is_ca, r) = decode_der_bool(r)?;
        let (path_b, r) = expect_tag(r, DER_TAG_OCTET_STRING)?;
        let (key_usage_cert_sign, r) = decode_der_bool(r)?;
        let (key_usage_digital_sig, r) = decode_der_bool(r)?;
        let (pk_b, r) = expect_tag(r, DER_TAG_OCTET_STRING)?;
        let (tcb_b, r) = expect_tag(r, DER_TAG_OCTET_STRING)?;
        if !r.is_empty() {
            return Err(CertChainError::InvalidDerEncoding);
        }

        let path_len_constraint = match path_b {
            [] => None,
            [v] => Some(*v),
            _ => return Err(CertChainError::InvalidDerEncoding),
        };

        Ok(Self {
            version,
            serial: copy_16(serial_b)?,
            subject_hash: copy_32(subj_b)?,
            issuer_hash: copy_32(iss_b)?,
            not_before_secs: copy_u64_be(nb_b)?,
            not_after_secs: copy_u64_be(na_b)?,
            is_ca,
            path_len_constraint,
            key_usage_cert_sign,
            key_usage_digital_sig,
            pubkey_digest: copy_32(pk_b)?,
            tcb_epoch: copy_u64_be(tcb_b)?,
            issuer_sig_tag,
        })
    }
}

/// Verified hardware attestation leaf certificate summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedChipCert {
    pub leaf_subject_hash: [u8; 32],
    pub leaf_pubkey_digest: [u8; 32],
    pub chain_depth: usize,
    pub min_tcb_epoch: u64,
}

fn check_validity_and_crl(
    cert: &AttestCertRecord,
    now_secs: u64,
    crl: &CrlRegistry,
) -> Result<(), CertChainError> {
    if cert.not_before_secs > cert.not_after_secs || now_secs < cert.not_before_secs {
        return Err(CertChainError::NotYetValid);
    }
    if now_secs >= cert.not_after_secs {
        return Err(CertChainError::Expired);
    }
    crl.check_key_allowed(&cert.pubkey_digest, cert.tcb_epoch)
        .map_err(|err| match err {
            CrlError::KeyRevoked => CertChainError::RevokedInChain,
            CrlError::KeyEpochTooOld => CertChainError::TcbEpochTooOld,
            _ => CertChainError::RevokedInChain,
        })
}

/// Verifies an ordered certificate chain (`[Root, Intermediate..., Leaf]`) against a pinned root
/// digest, validity window, CA/`pathLenConstraint`, `KeyUsage`, signatures, and `CrlRegistry`.
pub fn verify_cert_chain(
    root_pin_digest: &[u8; 32],
    chain: &[AttestCertRecord],
    now_secs: u64,
    crl: &CrlRegistry,
) -> Result<VerifiedChipCert, CertChainError> {
    if !(2..=4).contains(&chain.len()) {
        return Err(CertChainError::InvalidChainLength);
    }

    let root = &chain[0];
    if !ct_eq_32(&root.pubkey_digest, root_pin_digest) {
        return Err(CertChainError::UntrustedRootPin);
    }
    if !ct_eq_32(&root.subject_hash, &root.issuer_hash) {
        return Err(CertChainError::RootMustBeSelfIssued);
    }
    if !root.is_ca {
        return Err(CertChainError::NonCaIssuerForbidden);
    }
    if !root.key_usage_cert_sign {
        return Err(CertChainError::MissingKeyUsage);
    }
    let expected_root_sig = root.compute_sig_tag(&root.pubkey_digest);
    if !ct_eq_32(&root.issuer_sig_tag, &expected_root_sig) {
        return Err(CertChainError::InvalidSignature);
    }
    check_validity_and_crl(root, now_secs, crl)?;

    let mut min_tcb = root.tcb_epoch;
    let leaf_idx = chain.len() - 1;

    for i in 0..leaf_idx {
        let parent = &chain[i];
        let child = &chain[i + 1];

        if !parent.is_ca {
            return Err(CertChainError::NonCaIssuerForbidden);
        }
        if !parent.key_usage_cert_sign {
            return Err(CertChainError::MissingKeyUsage);
        }
        if !ct_eq_32(&child.issuer_hash, &parent.subject_hash) {
            return Err(CertChainError::IssuerSubjectMismatch);
        }
        if let Some(max_intermediates) = parent.path_len_constraint {
            let intermediates_below = leaf_idx - (i + 1);
            if intermediates_below > usize::from(max_intermediates) {
                return Err(CertChainError::PathLenExceeded);
            }
        }
        let expected_sig = child.compute_sig_tag(&parent.pubkey_digest);
        if !ct_eq_32(&child.issuer_sig_tag, &expected_sig) {
            return Err(CertChainError::InvalidSignature);
        }
        check_validity_and_crl(child, now_secs, crl)?;
        min_tcb = min_tcb.min(child.tcb_epoch);
    }

    let leaf = &chain[leaf_idx];
    if leaf.is_ca {
        return Err(CertChainError::LeafCannotBeCa);
    }
    if !leaf.key_usage_digital_sig {
        return Err(CertChainError::MissingKeyUsage);
    }

    Ok(VerifiedChipCert {
        leaf_subject_hash: leaf.subject_hash,
        leaf_pubkey_digest: leaf.pubkey_digest,
        chain_depth: chain.len(),
        min_tcb_epoch: min_tcb,
    })
}

/// Deterministic conformance report for strict DER X.509 certificate chains (`MN-2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertChainConformanceReport {
    pub der_codec_and_ber_malleability_rejected_ok: bool,
    pub three_level_chain_verified_ok: bool,
    pub non_ca_issuer_and_path_len_enforced: bool,
    pub expired_and_untrusted_root_rejected: bool,
    pub intermediate_crl_revocation_cascades_ok: bool,
    pub all_passed: bool,
}

fn build_sample_chain() -> (AttestCertRecord, AttestCertRecord, AttestCertRecord) {
    let root_pk = blake3_hash(b"mandrh-vendor-root-pk");
    let inter_pk = blake3_hash(b"mandrh-vendor-inter-pk");
    let leaf_pk = blake3_hash(b"mandrh-chip-leaf-pk");
    let root_subj = blake3_hash(b"CN=Vendor-ARK");
    let inter_subj = blake3_hash(b"CN=Vendor-ASK");
    let leaf_subj = blake3_hash(b"CN=Chip-VCEK");

    let root = AttestCertRecord {
        version: X509_CERT_VERSION,
        serial: [0x01u8; 16],
        subject_hash: root_subj,
        issuer_hash: root_subj,
        not_before_secs: 1_000,
        not_after_secs: 10_000,
        is_ca: true,
        path_len_constraint: Some(1),
        key_usage_cert_sign: true,
        key_usage_digital_sig: false,
        pubkey_digest: root_pk,
        tcb_epoch: 10,
        issuer_sig_tag: [0u8; 32],
    }
    .sign_with_issuer(&root_pk);

    let inter = AttestCertRecord {
        version: X509_CERT_VERSION,
        serial: [0x02u8; 16],
        subject_hash: inter_subj,
        issuer_hash: root_subj,
        not_before_secs: 1_000,
        not_after_secs: 5_000,
        is_ca: true,
        path_len_constraint: Some(0),
        key_usage_cert_sign: true,
        key_usage_digital_sig: false,
        pubkey_digest: inter_pk,
        tcb_epoch: 8,
        issuer_sig_tag: [0u8; 32],
    }
    .sign_with_issuer(&root_pk);

    let leaf = AttestCertRecord {
        version: X509_CERT_VERSION,
        serial: [0x03u8; 16],
        subject_hash: leaf_subj,
        issuer_hash: inter_subj,
        not_before_secs: 1_500,
        not_after_secs: 4_000,
        is_ca: false,
        path_len_constraint: None,
        key_usage_cert_sign: false,
        key_usage_digital_sig: true,
        pubkey_digest: leaf_pk,
        tcb_epoch: 6,
        issuer_sig_tag: [0u8; 32],
    }
    .sign_with_issuer(&inter_pk);

    (root, inter, leaf)
}

/// Executes the deterministic strict DER X.509 attestation chain conformance suite.
pub fn run_cert_chain_conformance() -> Result<CertChainConformanceReport, CertChainError> {
    let (root, inter, leaf) = build_sample_chain();
    let crl = CrlRegistry::new(1, 5);

    let der = leaf.encode_der();
    let decoded = AttestCertRecord::decode_der(&der)?;
    let der_codec_and_ber_malleability_rejected_ok = decoded == leaf
        && decode_der_tlv(&[0x30, 0x80, 0x00, 0x00]) == Err(CertChainError::InvalidDerEncoding)
        && decode_der_tlv(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5])
            == Err(CertChainError::InvalidDerEncoding);

    let verified = verify_cert_chain(&root.pubkey_digest, &[root, inter, leaf], 2_000, &crl)?;
    let three_level_chain_verified_ok = verified.chain_depth == 3
        && verified.min_tcb_epoch == 6
        && ct_eq_32(&verified.leaf_pubkey_digest, &leaf.pubkey_digest);

    let mut bad_root_path = root;
    bad_root_path.path_len_constraint = Some(0);
    let bad_root_path = bad_root_path.sign_with_issuer(&root.pubkey_digest);
    let re_inter = inter.sign_with_issuer(&bad_root_path.pubkey_digest);
    let mut non_ca_inter = inter;
    non_ca_inter.is_ca = false;
    let non_ca_inter = non_ca_inter.sign_with_issuer(&root.pubkey_digest);
    let non_ca_issuer_and_path_len_enforced = verify_cert_chain(
        &root.pubkey_digest,
        &[bad_root_path, re_inter, leaf],
        2_000,
        &crl,
    ) == Err(CertChainError::PathLenExceeded)
        && verify_cert_chain(
            &root.pubkey_digest,
            &[root, non_ca_inter, leaf],
            2_000,
            &crl,
        ) == Err(CertChainError::NonCaIssuerForbidden);

    let expired_and_untrusted_root_rejected =
        verify_cert_chain(&root.pubkey_digest, &[root, inter, leaf], 4_000, &crl)
            == Err(CertChainError::Expired)
            && verify_cert_chain(&[0xFFu8; 32], &[root, inter, leaf], 2_000, &crl)
                == Err(CertChainError::UntrustedRootPin);

    let mut revoked_crl = CrlRegistry::new(2, 5);
    revoked_crl
        .revoke_key(
            inter.pubkey_digest,
            2,
            crate::revocation::RevocationReason::Compromised,
        )
        .map_err(|_| CertChainError::RevokedInChain)?;
    let intermediate_crl_revocation_cascades_ok = verify_cert_chain(
        &root.pubkey_digest,
        &[root, inter, leaf],
        2_000,
        &revoked_crl,
    ) == Err(CertChainError::RevokedInChain);

    let all_passed = der_codec_and_ber_malleability_rejected_ok
        && three_level_chain_verified_ok
        && non_ca_issuer_and_path_len_enforced
        && expired_and_untrusted_root_rejected
        && intermediate_crl_revocation_cascades_ok;

    Ok(CertChainConformanceReport {
        der_codec_and_ber_malleability_rejected_ok,
        three_level_chain_verified_ok,
        non_ca_issuer_and_path_len_enforced,
        expired_and_untrusted_root_rejected,
        intermediate_crl_revocation_cascades_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_trailing_der_bytes_leaf_as_ca_and_bad_signature() -> Result<(), CertChainError> {
        let (root, inter, leaf) = build_sample_chain();
        let crl = CrlRegistry::new(1, 0);

        let mut trailing = leaf.encode_der();
        trailing.push(0x00);
        assert_eq!(
            AttestCertRecord::decode_der(&trailing),
            Err(CertChainError::InvalidDerEncoding)
        );

        let mut ca_leaf = leaf;
        ca_leaf.is_ca = true;
        let ca_leaf = ca_leaf.sign_with_issuer(&inter.pubkey_digest);
        assert_eq!(
            verify_cert_chain(&root.pubkey_digest, &[root, inter, ca_leaf], 2_000, &crl),
            Err(CertChainError::LeafCannotBeCa)
        );

        let mut bad_sig = leaf;
        bad_sig.issuer_sig_tag[0] ^= 0x01;
        assert_eq!(
            verify_cert_chain(&root.pubkey_digest, &[root, inter, bad_sig], 2_000, &crl),
            Err(CertChainError::InvalidSignature)
        );
        Ok(())
    }

    #[test]
    fn cert_chain_conformance_passes() -> Result<(), CertChainError> {
        let report = run_cert_chain_conformance()?;
        assert!(report.all_passed);
        assert!(report.der_codec_and_ber_malleability_rejected_ok);
        assert!(report.three_level_chain_verified_ok);
        assert!(report.non_ca_issuer_and_path_len_enforced);
        assert!(report.expired_and_untrusted_root_rejected);
        assert!(report.intermediate_crl_revocation_cascades_ok);
        Ok(())
    }
}
