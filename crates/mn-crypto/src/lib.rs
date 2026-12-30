//! First-party interfaces for standard cryptographic primitives.

#![no_std]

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
