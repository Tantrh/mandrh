//! SHA-256, HMAC-SHA256, and constant-time equality.

use mn_crypto::{Hash32, HmacSha256, Mac32, Sha256 as Sha256Digest};

pub(crate) use mn_crypto::Sha256Hasher as Sha256;

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256Digest::hash(data)
}

/// Computes the RFC 2104 HMAC-SHA256 authentication tag of `data` under `key`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    HmacSha256::mac(key, data)
}

/// Compares two 32-byte digests in constant time using an XOR fold.
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Extends a TPM PCR value as `SHA256(current || SHA256(event))`.
pub fn pcr_extend(current: &[u8; 32], event: &[u8]) -> [u8; 32] {
    let event_digest = sha256(event);
    let mut hasher = Sha256::new();
    hasher.update(current);
    hasher.update(&event_digest);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8; 32]) -> String {
        let mut out = String::with_capacity(64);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_vectors() {
        let key1 = [0x0bu8; 20];
        assert_eq!(
            to_hex(&hmac_sha256(&key1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn ct_eq_and_pcr_extend_behave_deterministically() {
        let zero = [0u8; 32];
        assert!(ct_eq_32(&zero, &[0u8; 32]));
        let mut altered = zero;
        altered[31] = 1;
        assert!(!ct_eq_32(&zero, &altered));

        let first = pcr_extend(&zero, b"slot-a-kernel");
        let second = pcr_extend(&first, b"MN-PCR11-LOCK-V1");
        assert_ne!(first, zero);
        assert_ne!(second, first);
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&zero);
        combined[32..].copy_from_slice(&sha256(b"slot-a-kernel"));
        assert_eq!(first, sha256(&combined));
    }
}
