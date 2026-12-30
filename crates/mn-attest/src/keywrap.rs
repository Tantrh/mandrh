//! Pure-Rust invertible `BLAKE3` Encrypt-then-MAC `K_comp` key-wrap envelope (`MN-2.1`).

use crate::blake3::{blake3_hash, ct_eq_32};

/// Magic bytes identifying a Mandrh `K_comp` key-wrap envelope.
pub const KEYWRAP_MAGIC: [u8; 4] = *b"MNKW";

/// Frozen wire version for [`KeyWrapEnvelope`].
pub const KEYWRAP_VERSION: u8 = 1;

/// Fixed wire frame width: `magic(4)+ver(1)+dst_node(32)+dst_quote(32)+nonce(16)+sealed(32)+mac(32)`.
pub const KEYWRAP_FRAME_BYTES: usize = 149;

/// Typed errors emitted by `K_comp` wrapping, unwrapping, and wire-frame decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyWrapError {
    ZeroSharedSecret,
    ZeroOriginKey,
    ZeroNonce,
    MalformedFrame,
    InvalidMagicOrVersion,
    DestinationNodeMismatch,
    DestinationQuoteMismatch,
    AuthenticationFailed,
}

fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

fn derive_key(
    domain: &[u8],
    shared_secret: &[u8; 32],
    dst_node_id: &[u8; 32],
    dst_quote_digest: &[u8; 32],
    migration_nonce: &[u8; 16],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(domain.len() + 32 + 32 + 32 + 16);
    buf.extend_from_slice(domain);
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(dst_node_id);
    buf.extend_from_slice(dst_quote_digest);
    buf.extend_from_slice(migration_nonce);
    blake3_hash(&buf)
}

fn compute_mac(
    mac_key: &[u8; 32],
    dst_node_id: &[u8; 32],
    dst_quote_digest: &[u8; 32],
    migration_nonce: &[u8; 16],
    sealed_k_comp: &[u8; 32],
) -> [u8; 32] {
    let domain = b"MN-KW-TAG-V1";
    let mut buf = Vec::with_capacity(domain.len() + 32 + 4 + 1 + 32 + 32 + 16 + 32);
    buf.extend_from_slice(domain);
    buf.extend_from_slice(mac_key);
    buf.extend_from_slice(&KEYWRAP_MAGIC);
    buf.push(KEYWRAP_VERSION);
    buf.extend_from_slice(dst_node_id);
    buf.extend_from_slice(dst_quote_digest);
    buf.extend_from_slice(migration_nonce);
    buf.extend_from_slice(sealed_k_comp);
    blake3_hash(&buf)
}

/// Destination-bound Encrypt-then-MAC `K_comp` key-wrap envelope for warm microVM migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyWrapEnvelope {
    pub dst_node_id: [u8; 32],
    pub dst_quote_digest: [u8; 32],
    pub migration_nonce: [u8; 16],
    pub sealed_k_comp: [u8; 32],
    pub mac_tag: [u8; 32],
}

impl KeyWrapEnvelope {
    /// Seals `origin_k_comp` bound to destination node, quote digest, and nonce; zeroes origin when requested.
    pub fn wrap_k_comp(
        shared_secret: &[u8; 32],
        dst_node_id: [u8; 32],
        dst_quote_digest: [u8; 32],
        migration_nonce: [u8; 16],
        origin_k_comp: &mut [u8; 32],
        zeroize_origin: bool,
    ) -> Result<Self, KeyWrapError> {
        if is_all_zero(shared_secret) {
            return Err(KeyWrapError::ZeroSharedSecret);
        }
        if is_all_zero(origin_k_comp) {
            return Err(KeyWrapError::ZeroOriginKey);
        }
        if is_all_zero(&migration_nonce) {
            return Err(KeyWrapError::ZeroNonce);
        }

        let enc_key = derive_key(
            b"MN-KW-ENC-V1",
            shared_secret,
            &dst_node_id,
            &dst_quote_digest,
            &migration_nonce,
        );
        let mac_key = derive_key(
            b"MN-KW-MAC-V1",
            shared_secret,
            &dst_node_id,
            &dst_quote_digest,
            &migration_nonce,
        );

        let mut sealed_k_comp = [0u8; 32];
        for i in 0..32 {
            sealed_k_comp[i] = origin_k_comp[i] ^ enc_key[i];
        }
        let mac_tag = compute_mac(
            &mac_key,
            &dst_node_id,
            &dst_quote_digest,
            &migration_nonce,
            &sealed_k_comp,
        );
        if zeroize_origin {
            origin_k_comp.fill(0);
        }

        Ok(Self {
            dst_node_id,
            dst_quote_digest,
            migration_nonce,
            sealed_k_comp,
            mac_tag,
        })
    }

    /// Checks destination bindings and constant-time MAC before recovering `K_comp`.
    pub fn unwrap_k_comp(
        &self,
        shared_secret: &[u8; 32],
        expected_dst_node_id: &[u8; 32],
        expected_dst_quote_digest: &[u8; 32],
    ) -> Result<[u8; 32], KeyWrapError> {
        if is_all_zero(shared_secret) {
            return Err(KeyWrapError::ZeroSharedSecret);
        }
        if !ct_eq_32(&self.dst_node_id, expected_dst_node_id) {
            return Err(KeyWrapError::DestinationNodeMismatch);
        }
        if !ct_eq_32(&self.dst_quote_digest, expected_dst_quote_digest) {
            return Err(KeyWrapError::DestinationQuoteMismatch);
        }

        let mac_key = derive_key(
            b"MN-KW-MAC-V1",
            shared_secret,
            &self.dst_node_id,
            &self.dst_quote_digest,
            &self.migration_nonce,
        );
        let expected_tag = compute_mac(
            &mac_key,
            &self.dst_node_id,
            &self.dst_quote_digest,
            &self.migration_nonce,
            &self.sealed_k_comp,
        );
        if !ct_eq_32(&expected_tag, &self.mac_tag) {
            return Err(KeyWrapError::AuthenticationFailed);
        }

        let enc_key = derive_key(
            b"MN-KW-ENC-V1",
            shared_secret,
            &self.dst_node_id,
            &self.dst_quote_digest,
            &self.migration_nonce,
        );
        let mut recovered = [0u8; 32];
        for i in 0..32 {
            recovered[i] = self.sealed_k_comp[i] ^ enc_key[i];
        }
        Ok(recovered)
    }

    /// Serializes the envelope into a fixed `149`-byte wire frame.
    pub fn encode(&self) -> [u8; KEYWRAP_FRAME_BYTES] {
        let mut out = [0u8; KEYWRAP_FRAME_BYTES];
        out[0..4].copy_from_slice(&KEYWRAP_MAGIC);
        out[4] = KEYWRAP_VERSION;
        out[5..37].copy_from_slice(&self.dst_node_id);
        out[37..69].copy_from_slice(&self.dst_quote_digest);
        out[69..85].copy_from_slice(&self.migration_nonce);
        out[85..117].copy_from_slice(&self.sealed_k_comp);
        out[117..149].copy_from_slice(&self.mac_tag);
        out
    }

    /// Parses and validates the fixed `149`-byte wire frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, KeyWrapError> {
        if bytes.len() != KEYWRAP_FRAME_BYTES {
            return Err(KeyWrapError::MalformedFrame);
        }
        if bytes[0..4] != KEYWRAP_MAGIC || bytes[4] != KEYWRAP_VERSION {
            return Err(KeyWrapError::InvalidMagicOrVersion);
        }
        let mut dst_node_id = [0u8; 32];
        let mut dst_quote_digest = [0u8; 32];
        let mut migration_nonce = [0u8; 16];
        let mut sealed_k_comp = [0u8; 32];
        let mut mac_tag = [0u8; 32];
        dst_node_id.copy_from_slice(&bytes[5..37]);
        dst_quote_digest.copy_from_slice(&bytes[37..69]);
        migration_nonce.copy_from_slice(&bytes[69..85]);
        sealed_k_comp.copy_from_slice(&bytes[85..117]);
        mac_tag.copy_from_slice(&bytes[117..149]);
        Ok(Self {
            dst_node_id,
            dst_quote_digest,
            migration_nonce,
            sealed_k_comp,
            mac_tag,
        })
    }
}

/// Modelled conformance report covering `K_comp` key-wrap invariants (`MN-2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyWrapConformanceReport {
    pub wrap_unwrap_roundtrip_and_zeroize_ok: bool,
    pub wrong_destination_and_quote_rejected: bool,
    pub single_bit_tamper_rejected: bool,
    pub wire_frame_codec_verified: bool,
    pub all_passed: bool,
}

/// Executes deterministic `K_comp` authenticated key-wrap conformance checks.
pub fn run_keywrap_conformance() -> Result<KeyWrapConformanceReport, KeyWrapError> {
    let shared_secret = [0x42u8; 32];
    let dst_node = [0xAAu8; 32];
    let dst_quote = [0xBBu8; 32];
    let nonce = [0x17u8; 16];
    let original_key = [0x7Eu8; 32];
    let mut origin_key = original_key;

    let env = KeyWrapEnvelope::wrap_k_comp(
        &shared_secret,
        dst_node,
        dst_quote,
        nonce,
        &mut origin_key,
        true,
    )?;
    let recovered = env.unwrap_k_comp(&shared_secret, &dst_node, &dst_quote)?;
    let wrap_unwrap_roundtrip_and_zeroize_ok =
        is_all_zero(&origin_key) && ct_eq_32(&recovered, &original_key);

    let wrong_node = env.unwrap_k_comp(&shared_secret, &[0xCCu8; 32], &dst_quote)
        == Err(KeyWrapError::DestinationNodeMismatch);
    let wrong_quote = env.unwrap_k_comp(&shared_secret, &dst_node, &[0xDDu8; 32])
        == Err(KeyWrapError::DestinationQuoteMismatch);
    let wrong_destination_and_quote_rejected = wrong_node && wrong_quote;

    let mut tampered = env;
    tampered.sealed_k_comp[0] ^= 0x01;
    let single_bit_tamper_rejected = tampered.unwrap_k_comp(&shared_secret, &dst_node, &dst_quote)
        == Err(KeyWrapError::AuthenticationFailed);

    let encoded = env.encode();
    let decoded = KeyWrapEnvelope::decode(&encoded)?;
    let wire_frame_codec_verified = decoded == env;

    let all_passed = wrap_unwrap_roundtrip_and_zeroize_ok
        && wrong_destination_and_quote_rejected
        && single_bit_tamper_rejected
        && wire_frame_codec_verified;

    Ok(KeyWrapConformanceReport {
        wrap_unwrap_roundtrip_and_zeroize_ok,
        wrong_destination_and_quote_rejected,
        single_bit_tamper_rejected,
        wire_frame_codec_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_inputs_and_malformed_frames() -> Result<(), KeyWrapError> {
        let mut key = [0x11u8; 32];
        assert_eq!(
            KeyWrapEnvelope::wrap_k_comp(
                &[0u8; 32], [1u8; 32], [2u8; 32], [3u8; 16], &mut key, true
            ),
            Err(KeyWrapError::ZeroSharedSecret)
        );
        let mut zero_key = [0u8; 32];
        assert_eq!(
            KeyWrapEnvelope::wrap_k_comp(
                &[1u8; 32],
                [2u8; 32],
                [3u8; 32],
                [4u8; 16],
                &mut zero_key,
                true
            ),
            Err(KeyWrapError::ZeroOriginKey)
        );
        assert_eq!(
            KeyWrapEnvelope::wrap_k_comp(
                &[1u8; 32], [2u8; 32], [3u8; 32], [0u8; 16], &mut key, true
            ),
            Err(KeyWrapError::ZeroNonce)
        );

        let env = KeyWrapEnvelope::wrap_k_comp(
            &[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 16], &mut key, false,
        )?;
        assert_eq!(key, [0x11u8; 32]);
        let mut frame = env.encode();
        assert_eq!(
            KeyWrapEnvelope::decode(&frame[..KEYWRAP_FRAME_BYTES - 1]),
            Err(KeyWrapError::MalformedFrame)
        );
        frame[0] = b'X';
        assert_eq!(
            KeyWrapEnvelope::decode(&frame),
            Err(KeyWrapError::InvalidMagicOrVersion)
        );
        assert_eq!(
            env.unwrap_k_comp(&[0u8; 32], &[2u8; 32], &[3u8; 32]),
            Err(KeyWrapError::ZeroSharedSecret)
        );
        assert_eq!(
            env.unwrap_k_comp(&[9u8; 32], &[2u8; 32], &[3u8; 32]),
            Err(KeyWrapError::AuthenticationFailed)
        );
        Ok(())
    }

    #[test]
    fn keywrap_conformance_passes() -> Result<(), KeyWrapError> {
        let report = run_keywrap_conformance()?;
        assert!(report.all_passed);
        assert!(report.wrap_unwrap_roundtrip_and_zeroize_ok);
        assert!(report.wrong_destination_and_quote_rejected);
        assert!(report.single_bit_tamper_rejected);
        assert!(report.wire_frame_codec_verified);
        Ok(())
    }
}
