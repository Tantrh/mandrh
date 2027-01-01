//! `TPM` endorsement key certificate chains, verified to pinned vendor roots.
//!
//! The verifier applies the `RFC 5280` rules that an `EK` chain needs. It does not check
//! revocation, name constraints, or certificate policies.

use der::asn1::ObjectIdentifier;
use der::{Decode, Encode, Reader, SliceReader};
use mn_crypto::{CertSignature, CertSignatureAlgorithm, VerifyCertSignature};
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};

#[cfg(test)]
mod tests;

/// Largest accepted certificate.
pub const MAX_EK_CERT_BYTES: usize = 4096;
/// Largest number of intermediate certificates.
pub const MAX_EK_INTERMEDIATES: usize = 3;

const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

/// `tcg-kp-EKCertificate`.
const TCG_KP_EK_CERTIFICATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.8.1");

/// The critical extensions that the verifier accepts. An unknown one refuses the chain.
const KNOWN_CRITICAL: [ObjectIdentifier; 5] = [
    ObjectIdentifier::new_unwrap("2.5.29.15"), // keyUsage
    ObjectIdentifier::new_unwrap("2.5.29.17"), // subjectAltName
    ObjectIdentifier::new_unwrap("2.5.29.19"), // basicConstraints
    ObjectIdentifier::new_unwrap("2.5.29.32"), // certificatePolicies: any policy is accepted
    ObjectIdentifier::new_unwrap("2.5.29.37"), // extendedKeyUsage
];

/// Vendor roots that this build trusts. A caller cannot add a root.
const PINNED_ROOTS: [(EkVendor, &[u8]); 2] = [
    (EkVendor::Intel, include_bytes!("roots/intel_ek_root.der")),
    (
        EkVendor::GoogleVtpm,
        include_bytes!("roots/google_vtpm_ek_root.der"),
    ),
];

/// The vendor whose pinned root anchors a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EkVendor {
    /// Intel firmware `TPM`.
    Intel,
    /// Google Cloud virtual `TPM`.
    GoogleVtpm,
}

/// An endorsement key whose certificate chain verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EkIdentity {
    pub vendor: EkVendor,
    /// `SubjectPublicKeyInfo` of the endorsement key.
    pub public_key_der: Vec<u8>,
}

/// The reason for a refused chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EkChainError {
    TooLong,
    Malformed,
    UnsupportedAlgorithm,
    UntrustedIssuer,
    BadSignature,
    NotYetValid,
    Expired,
    IssuerNotCa,
    PathLenExceeded,
    LeafIsCa,
    UnknownCriticalExtension,
    WrongKeyPurpose,
}

struct Parsed<'a> {
    certificate: Certificate,
    /// The signed bytes, exactly as received.
    tbs: &'a [u8],
}

/// Verifies an `EK` certificate to a pinned vendor root.
///
/// `intermediates` starts with the issuer of `leaf` and does not include the root.
/// `now_unix_secs` must come from a trusted clock. Remove `TPM` NV padding before the call.
///
/// A verified chain does not prove that the caller holds the private key. Use credential
/// activation for that proof.
pub fn verify_ek_chain(
    leaf: &[u8],
    intermediates: &[&[u8]],
    now_unix_secs: u64,
) -> Result<EkIdentity, EkChainError> {
    let anchors = PINNED_ROOTS.map(|(_, der)| der);
    let (anchor, public_key_der) = verify_to_anchors(leaf, intermediates, &anchors, now_unix_secs)?;
    Ok(EkIdentity {
        vendor: PINNED_ROOTS[anchor].0,
        public_key_der,
    })
}

/// Returns the index of the anchor and the public key of the leaf.
fn verify_to_anchors(
    leaf: &[u8],
    intermediates: &[&[u8]],
    anchors: &[&[u8]],
    now: u64,
) -> Result<(usize, Vec<u8>), EkChainError> {
    if intermediates.len() > MAX_EK_INTERMEDIATES {
        return Err(EkChainError::TooLong);
    }
    let leaf = parse(leaf)?;
    check_certificate(&leaf.certificate, now)?;
    check_leaf(&leaf.certificate)?;
    let public_key_der = spki(&leaf.certificate)?;

    let mut subject = leaf;
    for (below, der) in intermediates.iter().enumerate() {
        let issuer = parse(der)?;
        check_issued_by(&subject, &issuer.certificate, below, now)?;
        subject = issuer;
    }

    let wanted = subject.certificate.tbs_certificate().issuer();
    for (index, der) in anchors.iter().enumerate() {
        let anchor = parse(der)?;
        if anchor.certificate.tbs_certificate().subject() == wanted {
            check_issued_by(&subject, &anchor.certificate, intermediates.len(), now)?;
            return Ok((index, public_key_der));
        }
    }
    Err(EkChainError::UntrustedIssuer)
}

/// Strict `DER`: trailing bytes refuse the certificate.
fn parse(der: &[u8]) -> Result<Parsed<'_>, EkChainError> {
    if der.len() > MAX_EK_CERT_BYTES {
        return Err(EkChainError::TooLong);
    }
    let certificate = Certificate::from_der(der).map_err(|_| EkChainError::Malformed)?;
    let tbs = signed_bytes(der).map_err(|_| EkChainError::Malformed)?;
    Ok(Parsed { certificate, tbs })
}

/// The first element inside the outer `SEQUENCE`.
fn signed_bytes(der: &[u8]) -> der::Result<&[u8]> {
    let mut reader = SliceReader::new(der)?;
    der::Header::decode(&mut reader)?;
    reader.tlv_bytes()
}

fn spki(certificate: &Certificate) -> Result<Vec<u8>, EkChainError> {
    certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| EkChainError::Malformed)
}

/// Rules for every certificate in the chain.
fn check_certificate(certificate: &Certificate, now: u64) -> Result<(), EkChainError> {
    let tbs = certificate.tbs_certificate();
    let validity = tbs.validity();
    if now < validity.not_before.to_unix_duration().as_secs() {
        return Err(EkChainError::NotYetValid);
    }
    if now > validity.not_after.to_unix_duration().as_secs() {
        return Err(EkChainError::Expired);
    }
    let unknown = tbs
        .extensions()
        .into_iter()
        .flatten()
        .any(|ext| ext.critical && !KNOWN_CRITICAL.contains(&ext.extn_id));
    if unknown {
        return Err(EkChainError::UnknownCriticalExtension);
    }
    Ok(())
}

fn check_leaf(leaf: &Certificate) -> Result<(), EkChainError> {
    let tbs = leaf.tbs_certificate();
    let constraints = tbs
        .get_extension::<BasicConstraints>()
        .map_err(|_| EkChainError::Malformed)?;
    if constraints.is_some_and(|(_, constraints)| constraints.ca) {
        return Err(EkChainError::LeafIsCa);
    }
    let purposes = tbs
        .get_extension::<ExtendedKeyUsage>()
        .map_err(|_| EkChainError::Malformed)?;
    if purposes.is_some_and(|(_, purposes)| !purposes.0.contains(&TCG_KP_EK_CERTIFICATE)) {
        return Err(EkChainError::WrongKeyPurpose);
    }

    // An endorsement key decrypts. A vendor root can also certify signing keys, such as an `AK`.
    let usage = tbs
        .get_extension::<KeyUsage>()
        .map_err(|_| EkChainError::Malformed)?;
    let Some((_, usage)) = usage else {
        return Err(EkChainError::WrongKeyPurpose);
    };
    let required = match tbs.subject_public_key_info().algorithm.oid {
        RSA_ENCRYPTION => KeyUsages::KeyEncipherment,
        EC_PUBLIC_KEY => KeyUsages::KeyAgreement,
        _ => return Err(EkChainError::WrongKeyPurpose),
    };
    if !usage.0.contains(required)
        || usage.0.contains(KeyUsages::DigitalSignature)
        || usage.0.contains(KeyUsages::KeyCertSign)
    {
        return Err(EkChainError::WrongKeyPurpose);
    }
    Ok(())
}

/// `below` is the number of intermediate certificates between `issuer` and the leaf.
fn check_issued_by(
    subject: &Parsed<'_>,
    issuer: &Certificate,
    below: usize,
    now: u64,
) -> Result<(), EkChainError> {
    let certificate = &subject.certificate;
    let tbs = issuer.tbs_certificate();
    if certificate.tbs_certificate().issuer() != tbs.subject() {
        return Err(EkChainError::UntrustedIssuer);
    }
    check_certificate(issuer, now)?;

    let constraints = tbs
        .get_extension::<BasicConstraints>()
        .map_err(|_| EkChainError::Malformed)?;
    let Some((_, constraints)) = constraints.filter(|(_, constraints)| constraints.ca) else {
        return Err(EkChainError::IssuerNotCa);
    };
    let usage = tbs
        .get_extension::<KeyUsage>()
        .map_err(|_| EkChainError::Malformed)?;
    if usage.is_some_and(|(_, usage)| !usage.0.contains(KeyUsages::KeyCertSign)) {
        return Err(EkChainError::IssuerNotCa);
    }
    if constraints
        .path_len_constraint
        .is_some_and(|limit| below > usize::from(limit))
    {
        return Err(EkChainError::PathLenExceeded);
    }

    // The unsigned outer algorithm must match the signed one.
    let algorithm = certificate.signature_algorithm();
    if algorithm != certificate.tbs_certificate().signature() {
        return Err(EkChainError::Malformed);
    }
    let algorithm = signature_algorithm(&algorithm.oid)?;
    let signature = certificate
        .signature()
        .as_bytes()
        .ok_or(EkChainError::Malformed)?;
    if !CertSignature::verify(algorithm, &spki(issuer)?, subject.tbs, signature) {
        return Err(EkChainError::BadSignature);
    }
    Ok(())
}

fn signature_algorithm(oid: &ObjectIdentifier) -> Result<CertSignatureAlgorithm, EkChainError> {
    use CertSignatureAlgorithm as Alg;
    const ACCEPTED: [(ObjectIdentifier, CertSignatureAlgorithm); 5] = [
        (
            ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            Alg::EcdsaSha256,
        ),
        (
            ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"),
            Alg::EcdsaSha384,
        ),
        (
            ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
            Alg::RsaPkcs1Sha256,
        ),
        (
            ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12"),
            Alg::RsaPkcs1Sha384,
        ),
        (
            ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13"),
            Alg::RsaPkcs1Sha512,
        ),
    ];
    ACCEPTED
        .iter()
        .find(|(accepted, _)| accepted == oid)
        .map(|(_, algorithm)| *algorithm)
        .ok_or(EkChainError::UnsupportedAlgorithm)
}
