//! First-party interfaces for standard cryptographic primitives.

#![no_std]

mod cert;
mod entropy;
pub use cert::{CertSignature, CertSignatureAlgorithm, VerifyCertSignature};
pub use entropy::{Entropy32, OsEntropy};

use hmac::{KeyInit, Mac};
use sha2::Digest;

/// A hash function with a 32-byte digest.
pub trait Hash32 {
    /// Computes a digest of `input`.
    fn hash(input: &[u8]) -> [u8; 32];
}

/// A message authentication code with a 32-byte tag.
pub trait Mac32 {
    /// Computes a tag for `input` with `key`.
    fn mac(key: &[u8], input: &[u8]) -> [u8; 32];
}

/// A key derivation function with 32-byte extract and expand outputs.
pub trait Kdf32 {
    /// Extracts a pseudorandom key from input key material.
    fn extract(salt: &[u8], ikm: &[u8]) -> [u8; 32];

    /// Expands a pseudorandom key to 32 bytes for the given context.
    fn expand(prk: &[u8; 32], info: &[u8]) -> [u8; 32];
}

/// FIPS 180-4 SHA-256.
pub struct Sha256;

impl Hash32 for Sha256 {
    fn hash(input: &[u8]) -> [u8; 32] {
        sha2::Sha256::digest(input).into()
    }
}

/// SHA-256 state for inputs supplied in sections.
#[derive(Default)]
pub struct Sha256Hasher(sha2::Sha256);

impl Sha256Hasher {
    /// Starts an empty hash.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `input` to the hash.
    pub fn update(&mut self, input: &[u8]) {
        self.0.update(input);
    }

    /// Returns the digest of all input.
    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// BLAKE3 with a 32-byte digest.
pub struct Blake3;

impl Hash32 for Blake3 {
    fn hash(input: &[u8]) -> [u8; 32] {
        *blake3::hash(input).as_bytes()
    }
}

/// HMAC with SHA-256.
pub struct HmacSha256;

impl Mac32 for HmacSha256 {
    fn mac(key: &[u8], input: &[u8]) -> [u8; 32] {
        let Ok(mut mac) = hmac::Hmac::<sha2::Sha256>::new_from_slice(key) else {
            unreachable!("HMAC accepts all key lengths");
        };
        mac.update(input);
        mac.finalize().into_bytes().into()
    }
}

/// RFC 5869 HKDF with SHA-256.
pub struct HkdfSha256;

impl Kdf32 for HkdfSha256 {
    fn extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
        let (prk, _) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(salt), ikm);
        prk.into()
    }

    fn expand(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
        let Ok(hkdf) = hkdf::Hkdf::<sha2::Sha256>::from_prk(prk) else {
            unreachable!("HKDF-SHA-256 accepts a 32-byte PRK");
        };
        let mut out = [0; 32];
        if hkdf.expand(info, &mut out).is_err() {
            unreachable!("HKDF-SHA-256 accepts a 32-byte output");
        }
        out
    }
}

/// Computes the FIPS 180-4 SHA-512 digest of `input`.
pub fn sha512(input: &[u8]) -> [u8; 64] {
    sha2::Sha512::digest(input).into()
}

/// Verification of a signature on Curve25519 keys.
pub trait Verify25519 {
    /// Returns `true` only for a valid signature on `message` by `public_key`.
    fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool;
}

/// RFC 8032 Ed25519 with strict verification: small-order keys and points are rejected.
pub struct Ed25519;

impl Verify25519 for Ed25519 {
    fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(public_key) else {
            return false;
        };
        let signature = ed25519_dalek::Signature::from_bytes(signature);
        key.verify_strict(message, &signature).is_ok()
    }
}

/// Error returned when authenticated encryption or tag verification fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadError;

/// Authenticated encryption with a 32-byte key, 24-byte nonce, and 16-byte tag.
pub trait Aead24 {
    /// Encrypts `buffer` in place and returns its 16-byte authentication tag.
    fn seal_in_place(
        key: &[u8; 32],
        nonce: &[u8; 24],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], AeadError>;

    /// Verifies `tag` before decrypting `buffer` in place.
    fn open_in_place(
        key: &[u8; 32],
        nonce: &[u8; 24],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError>;
}

/// `draft-irtf-cfrg-xchacha` XChaCha20-Poly1305 AEAD.
pub struct XChaCha20Poly1305;

impl Aead24 for XChaCha20Poly1305 {
    fn seal_in_place(
        key: &[u8; 32],
        nonce: &[u8; 24],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], AeadError> {
        use chacha20poly1305::aead::{AeadInOut, KeyInit};
        let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
        let tag = cipher
            .encrypt_inout_detached(nonce.into(), aad, buffer.into())
            .map_err(|_| AeadError)?;
        Ok(tag.into())
    }

    fn open_in_place(
        key: &[u8; 32],
        nonce: &[u8; 24],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        use chacha20poly1305::aead::{AeadInOut, KeyInit};
        let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
        cipher
            .decrypt_inout_detached(nonce.into(), aad, buffer.into(), tag.into())
            .map_err(|_| AeadError)
    }
}
