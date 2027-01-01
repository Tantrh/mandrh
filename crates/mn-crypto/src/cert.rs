//! Verification of the signatures on `X.509` certificates.

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, PublicKey};
use sha2::{Digest, Sha256, Sha384, Sha512};

/// Smallest accepted `RSA` modulus: 2048 bits.
const MIN_RSA_BYTES: usize = 256;

/// The certificate signature algorithms that Mandrh accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertSignatureAlgorithm {
    EcdsaSha256,
    EcdsaSha384,
    RsaPkcs1Sha256,
    RsaPkcs1Sha384,
    RsaPkcs1Sha512,
}

/// Verification of a signature with the public key of a certificate issuer.
pub trait VerifyCertSignature {
    /// Returns `true` only for a valid signature on `message`.
    ///
    /// `public_key_der` is a `SubjectPublicKeyInfo`. `ECDSA` keys are `P-256` or `P-384`,
    /// with `DER` signatures.
    fn verify(
        algorithm: CertSignatureAlgorithm,
        public_key_der: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// `ECDSA` and `RSA` PKCS#1 v1.5 verification.
pub struct CertSignature;

impl VerifyCertSignature for CertSignature {
    fn verify(
        algorithm: CertSignatureAlgorithm,
        public_key_der: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        use CertSignatureAlgorithm as Alg;
        match algorithm {
            Alg::EcdsaSha256 => ecdsa(public_key_der, &Sha256::digest(message), signature),
            Alg::EcdsaSha384 => ecdsa(public_key_der, &Sha384::digest(message), signature),
            Alg::RsaPkcs1Sha256 => rsa(
                public_key_der,
                Pkcs1v15Sign::new::<Sha256>(),
                &Sha256::digest(message),
                signature,
            ),
            Alg::RsaPkcs1Sha384 => rsa(
                public_key_der,
                Pkcs1v15Sign::new::<Sha384>(),
                &Sha384::digest(message),
                signature,
            ),
            Alg::RsaPkcs1Sha512 => rsa(
                public_key_der,
                Pkcs1v15Sign::new::<Sha512>(),
                &Sha512::digest(message),
                signature,
            ),
        }
    }
}

/// The curve comes from the key, so either hash length works with either curve.
fn ecdsa(public_key_der: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    if let Ok(key) = p256::ecdsa::VerifyingKey::from_public_key_der(public_key_der) {
        p256::ecdsa::Signature::from_der(signature)
            .is_ok_and(|signature| key.verify_prehash(digest, &signature).is_ok())
    } else if let Ok(key) = p384::ecdsa::VerifyingKey::from_public_key_der(public_key_der) {
        p384::ecdsa::Signature::from_der(signature)
            .is_ok_and(|signature| key.verify_prehash(digest, &signature).is_ok())
    } else {
        false
    }
}

fn rsa(public_key_der: &[u8], scheme: Pkcs1v15Sign, digest: &[u8], signature: &[u8]) -> bool {
    PublicKey::from_public_key_der(public_key_der).is_ok_and(|key| {
        key.size() >= MIN_RSA_BYTES && key.verify(scheme, digest, signature).is_ok()
    })
}
