//! `BLAKE3` hash, constant-time equality, and hex encoding.

use mn_crypto::{Blake3, Hash32};

/// Computes the 32-byte `BLAKE3` digest of `input`.
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    Blake3::hash(input)
}

/// Compares two 32-byte digests in constant time using an XOR fold.
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Encodes a 32-byte digest as lowercase hexadecimal text.
pub fn to_lower_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_matches_official_test_vectors() {
        assert_eq!(
            to_lower_hex_32(&blake3_hash(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            to_lower_hex_32(&blake3_hash(b"abc")),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        let two_chunks: Vec<u8> = (0..2048).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            to_lower_hex_32(&blake3_hash(&two_chunks)),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
        );
    }

    #[test]
    fn ct_eq_32_rejects_single_bit_difference() {
        let a = blake3_hash(b"mandrh");
        let mut b = a;
        assert!(ct_eq_32(&a, &b));
        b[17] ^= 0x01;
        assert!(!ct_eq_32(&a, &b));
    }
}
