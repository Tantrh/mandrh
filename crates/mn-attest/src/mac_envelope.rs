//! Mandrh MAC envelope with deterministic RFC 8949 `CBOR` encoding.

use crate::blake3::{blake3_hash, ct_eq_32};

/// CBOR tag retained for compatibility with existing Mandrh envelopes.
pub const CBOR_TAG_MAC_ENVELOPE: u64 = 18;

/// Envelope header label for the algorithm (`alg`).
pub const ENVELOPE_HDR_ALG: i64 = 1;

/// Envelope header label for the key identifier (`kid`).
pub const ENVELOPE_HDR_KID: i64 = 4;

/// Legacy `ES256` header value. The verifier does not accept it.
pub const ENVELOPE_ALG_ES256: i64 = -7;

/// Legacy `EdDSA` header value. The verifier does not accept it.
pub const ENVELOPE_ALG_EDDSA: i64 = -8;

/// Mandrh algorithm identifier for the `BLAKE3` MAC.
pub const ENVELOPE_ALG_MN_BLAKE3_MAC_V1: i64 = -65_537;

/// Maximum encoded envelope size in bytes.
pub const MAX_ENVELOPE_FRAME_BYTES: usize = 8_192;

/// Maximum envelope payload size in bytes.
pub const MAX_ENVELOPE_PAYLOAD_BYTES: usize = 4_096;

/// Maximum key identifier length in bytes.
pub const MAX_ENVELOPE_KID_BYTES: usize = 32;

/// Parsed protected header of a MAC envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeHeader {
    pub alg: i64,
    pub kid: Option<Vec<u8>>,
}

/// Parsed Mandrh MAC envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacEnvelope {
    pub protected_bytes: Vec<u8>,
    pub protected_header: EnvelopeHeader,
    pub payload: Vec<u8>,
    pub tag: Vec<u8>,
}

/// Errors from the CBOR codec and envelope verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    FrameTooLarge,
    TruncatedCbor,
    IndefiniteLengthForbidden,
    NonCanonicalIntEncoding,
    TrailingBytes,
    MissingEnvelopeTag,
    InvalidStructure,
    DuplicateOrUnsortedMapKey,
    UnsupportedAlgorithm(i64),
    AlgorithmInUnprotectedHeader,
    InvalidKid,
    EmptyPayload,
    InvalidKey,
    TagMismatch,
}

/// Conformance report for `mn envelope-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeReport {
    pub encode_decode_and_blake3_verify_ok: bool,
    pub payload_header_and_aad_tamper_rejected: bool,
    pub non_canonical_and_indefinite_cbor_rejected: bool,
    pub unprotected_alg_and_weak_alg_rejected: bool,
    pub mac_input_deterministic_ok: bool,
    pub all_passed: bool,
}

fn is_supported_alg(alg: i64) -> bool {
    matches!(
        alg,
        ENVELOPE_ALG_ES256 | ENVELOPE_ALG_EDDSA | ENVELOPE_ALG_MN_BLAKE3_MAC_V1
    )
}

/// Encodes a deterministic RFC 8949 major-type + unsigned integer argument.
pub fn cbor_encode_uint(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Encodes a deterministic RFC 8949 signed integer (`major 0` or `major 1`).
pub fn cbor_encode_int(val: i64, out: &mut Vec<u8>) {
    if val >= 0 {
        cbor_encode_uint(0, val as u64, out);
    } else {
        let mag = (-1i128 - i128::from(val)) as u64;
        cbor_encode_uint(1, mag, out);
    }
}

/// Encodes a deterministic RFC 8949 byte string (`major 2`).
pub fn cbor_encode_bstr(bytes: &[u8], out: &mut Vec<u8>) {
    cbor_encode_uint(2, bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

/// Encodes a deterministic RFC 8949 UTF-8 text string (`major 3`).
pub fn cbor_encode_tstr(s: &str, out: &mut Vec<u8>) {
    cbor_encode_uint(3, s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

struct CborReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CborReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, EnvelopeError> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(EnvelopeError::TruncatedCbor);
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], EnvelopeError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(EnvelopeError::TruncatedCbor)?;
        let Some(slice) = self.buf.get(self.pos..end) else {
            return Err(EnvelopeError::TruncatedCbor);
        };
        self.pos = end;
        Ok(slice)
    }

    fn read_head(&mut self) -> Result<(u8, u64), EnvelopeError> {
        let initial = self.read_u8()?;
        let major = initial >> 5;
        let ai = initial & 0x1F;
        let val = match ai {
            0..=23 => u64::from(ai),
            24 => {
                let v = u64::from(self.read_u8()?);
                if v < 24 {
                    return Err(EnvelopeError::NonCanonicalIntEncoding);
                }
                v
            }
            25 => {
                let b = self.read_slice(2)?;
                let v = u64::from(u16::from_be_bytes([b[0], b[1]]));
                if v <= u64::from(u8::MAX) {
                    return Err(EnvelopeError::NonCanonicalIntEncoding);
                }
                v
            }
            26 => {
                let b = self.read_slice(4)?;
                let v = u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                if v <= u64::from(u16::MAX) {
                    return Err(EnvelopeError::NonCanonicalIntEncoding);
                }
                v
            }
            27 => {
                let b = self.read_slice(8)?;
                let v = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                if v <= u64::from(u32::MAX) {
                    return Err(EnvelopeError::NonCanonicalIntEncoding);
                }
                v
            }
            31 => return Err(EnvelopeError::IndefiniteLengthForbidden),
            _ => return Err(EnvelopeError::InvalidStructure),
        };
        Ok((major, val))
    }

    fn read_i64(&mut self) -> Result<i64, EnvelopeError> {
        let (major, arg) = self.read_head()?;
        match major {
            0 => i64::try_from(arg).map_err(|_| EnvelopeError::InvalidStructure),
            1 => {
                let v = -1i128 - i128::from(arg);
                i64::try_from(v).map_err(|_| EnvelopeError::InvalidStructure)
            }
            _ => Err(EnvelopeError::InvalidStructure),
        }
    }

    fn read_bstr(&mut self) -> Result<&'a [u8], EnvelopeError> {
        let (major, len_u64) = self.read_head()?;
        if major != 2 {
            return Err(EnvelopeError::InvalidStructure);
        }
        let len = usize::try_from(len_u64).map_err(|_| EnvelopeError::FrameTooLarge)?;
        self.read_slice(len)
    }

    fn skip_canonical_item(&mut self, depth: u8) -> Result<(), EnvelopeError> {
        if depth > 4 {
            return Err(EnvelopeError::InvalidStructure);
        }
        let (major, arg) = self.read_head()?;
        match major {
            0 | 1 | 7 => Ok(()),
            2 | 3 => {
                let len = usize::try_from(arg).map_err(|_| EnvelopeError::FrameTooLarge)?;
                let _ = self.read_slice(len)?;
                Ok(())
            }
            4 => {
                for _ in 0..arg {
                    self.skip_canonical_item(depth + 1)?;
                }
                Ok(())
            }
            5 => {
                for _ in 0..arg {
                    self.skip_canonical_item(depth + 1)?;
                    self.skip_canonical_item(depth + 1)?;
                }
                Ok(())
            }
            6 => self.skip_canonical_item(depth + 1),
            _ => Err(EnvelopeError::InvalidStructure),
        }
    }

    fn expect_eof(&self) -> Result<(), EnvelopeError> {
        if self.pos != self.buf.len() {
            return Err(EnvelopeError::TrailingBytes);
        }
        Ok(())
    }
}

/// Encodes a protected header map with sorted integer keys.
pub fn encode_protected_header(hdr: &EnvelopeHeader) -> Result<Vec<u8>, EnvelopeError> {
    if !is_supported_alg(hdr.alg) {
        return Err(EnvelopeError::UnsupportedAlgorithm(hdr.alg));
    }
    let count = if let Some(ref kid) = hdr.kid {
        if kid.is_empty() || kid.len() > MAX_ENVELOPE_KID_BYTES {
            return Err(EnvelopeError::InvalidKid);
        }
        2u64
    } else {
        1u64
    };
    let mut out = Vec::new();
    cbor_encode_uint(5, count, &mut out);
    cbor_encode_int(ENVELOPE_HDR_ALG, &mut out);
    cbor_encode_int(hdr.alg, &mut out);
    if let Some(ref kid) = hdr.kid {
        cbor_encode_int(ENVELOPE_HDR_KID, &mut out);
        cbor_encode_bstr(kid, &mut out);
    }
    Ok(out)
}

/// Decodes and validates a protected header map.
pub fn decode_protected_header(bytes: &[u8]) -> Result<EnvelopeHeader, EnvelopeError> {
    let mut reader = CborReader::new(bytes);
    let (major, map_len) = reader.read_head()?;
    if major != 5 || map_len == 0 {
        return Err(EnvelopeError::InvalidStructure);
    }
    let mut prev_key: Option<i64> = None;
    let mut alg: Option<i64> = None;
    let mut kid: Option<Vec<u8>> = None;

    for _ in 0..map_len {
        let key = reader.read_i64()?;
        if let Some(prev) = prev_key
            && key <= prev
        {
            return Err(EnvelopeError::DuplicateOrUnsortedMapKey);
        }
        prev_key = Some(key);
        match key {
            ENVELOPE_HDR_ALG => {
                let val = reader.read_i64()?;
                if !is_supported_alg(val) {
                    return Err(EnvelopeError::UnsupportedAlgorithm(val));
                }
                alg = Some(val);
            }
            ENVELOPE_HDR_KID => {
                let val = reader.read_bstr()?;
                if val.is_empty() || val.len() > MAX_ENVELOPE_KID_BYTES {
                    return Err(EnvelopeError::InvalidKid);
                }
                kid = Some(val.to_vec());
            }
            _ => {
                reader.skip_canonical_item(0)?;
            }
        }
    }
    reader.expect_eof()?;
    let Some(alg_val) = alg else {
        return Err(EnvelopeError::InvalidStructure);
    };
    Ok(EnvelopeHeader { alg: alg_val, kid })
}

/// Encodes the header, external AAD, and payload for the MAC.
pub fn build_mac_input(protected_bytes: &[u8], external_aad: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_encode_uint(4, 4, &mut out);
    cbor_encode_tstr("Signature1", &mut out);
    cbor_encode_bstr(protected_bytes, &mut out);
    cbor_encode_bstr(external_aad, &mut out);
    cbor_encode_bstr(payload, &mut out);
    out
}

fn compute_envelope_blake3_mac(key: &[u8; 32], mac_input: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(17 + 32 + mac_input.len());
    buf.extend_from_slice(b"MN-COSE-SIGN1-V1");
    buf.push(0);
    buf.extend_from_slice(key);
    buf.extend_from_slice(mac_input);
    blake3_hash(&buf)
}

/// Seals `payload` and binds `external_aad` with the Mandrh MAC.
pub fn seal_envelope_blake3(
    key: &[u8; 32],
    kid: Option<&[u8]>,
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    if *key == [0u8; 32] {
        return Err(EnvelopeError::InvalidKey);
    }
    if payload.is_empty() {
        return Err(EnvelopeError::EmptyPayload);
    }
    if payload.len() > MAX_ENVELOPE_PAYLOAD_BYTES {
        return Err(EnvelopeError::FrameTooLarge);
    }
    let protected_bytes = encode_protected_header(&EnvelopeHeader {
        alg: ENVELOPE_ALG_MN_BLAKE3_MAC_V1,
        kid: kid.map(|k| k.to_vec()),
    })?;
    let mac_input = build_mac_input(&protected_bytes, external_aad, payload);
    let mac = compute_envelope_blake3_mac(key, &mac_input);

    let mut out = Vec::new();
    cbor_encode_uint(6, CBOR_TAG_MAC_ENVELOPE, &mut out);
    cbor_encode_uint(4, 4, &mut out);
    cbor_encode_bstr(&protected_bytes, &mut out);
    cbor_encode_uint(5, 0, &mut out); // Empty unprotected header map
    cbor_encode_bstr(payload, &mut out);
    cbor_encode_bstr(&mac, &mut out);
    if out.len() > MAX_ENVELOPE_FRAME_BYTES {
        return Err(EnvelopeError::FrameTooLarge);
    }
    Ok(out)
}

/// Decodes and validates the envelope structure without checking its MAC.
pub fn decode_mac_envelope(bytes: &[u8]) -> Result<MacEnvelope, EnvelopeError> {
    if bytes.len() > MAX_ENVELOPE_FRAME_BYTES {
        return Err(EnvelopeError::FrameTooLarge);
    }
    let mut reader = CborReader::new(bytes);
    let (tag_major, tag_val) = reader.read_head()?;
    if tag_major != 6 || tag_val != CBOR_TAG_MAC_ENVELOPE {
        return Err(EnvelopeError::MissingEnvelopeTag);
    }
    let (arr_major, arr_len) = reader.read_head()?;
    if arr_major != 4 || arr_len != 4 {
        return Err(EnvelopeError::InvalidStructure);
    }
    let protected_bytes = reader.read_bstr()?.to_vec();
    let protected_header = decode_protected_header(&protected_bytes)?;

    let (unp_major, unp_len) = reader.read_head()?;
    if unp_major != 5 {
        return Err(EnvelopeError::InvalidStructure);
    }
    let mut prev_unp_key: Option<i64> = None;
    for _ in 0..unp_len {
        let key = reader.read_i64()?;
        if let Some(prev) = prev_unp_key
            && key <= prev
        {
            return Err(EnvelopeError::DuplicateOrUnsortedMapKey);
        }
        prev_unp_key = Some(key);
        if key == ENVELOPE_HDR_ALG {
            return Err(EnvelopeError::AlgorithmInUnprotectedHeader);
        }
        reader.skip_canonical_item(0)?;
    }

    let payload = reader.read_bstr()?;
    if payload.is_empty() {
        return Err(EnvelopeError::EmptyPayload);
    }
    let tag = reader.read_bstr()?;
    reader.expect_eof()?;

    Ok(MacEnvelope {
        protected_bytes,
        protected_header,
        payload: payload.to_vec(),
        tag: tag.to_vec(),
    })
}

/// Verifies an envelope with the Mandrh `BLAKE3` MAC.
pub fn verify_envelope_blake3(
    bytes: &[u8],
    key: &[u8; 32],
    external_aad: &[u8],
) -> Result<MacEnvelope, EnvelopeError> {
    if *key == [0u8; 32] {
        return Err(EnvelopeError::InvalidKey);
    }
    let msg = decode_mac_envelope(bytes)?;
    if msg.protected_header.alg != ENVELOPE_ALG_MN_BLAKE3_MAC_V1 {
        return Err(EnvelopeError::UnsupportedAlgorithm(
            msg.protected_header.alg,
        ));
    }
    let tag: [u8; 32] = msg
        .tag
        .as_slice()
        .try_into()
        .map_err(|_| EnvelopeError::TagMismatch)?;
    let mac_input = build_mac_input(&msg.protected_bytes, external_aad, &msg.payload);
    let expected = compute_envelope_blake3_mac(key, &mac_input);
    if !ct_eq_32(&expected, &tag) {
        return Err(EnvelopeError::TagMismatch);
    }
    Ok(msg)
}

/// Runs the MAC envelope checks.
pub fn run_envelope_conformance() -> Result<EnvelopeReport, EnvelopeError> {
    let key = [0x55u8; 32];
    let kid = b"mandrh-k1";
    let aad = b"MN-ATTEST-V1";
    let payload = b"{\"tier\":2,\"quote\":\"ok\"}";

    let frame = seal_envelope_blake3(&key, Some(kid), aad, payload)?;
    let verified = verify_envelope_blake3(&frame, &key, aad)?;
    let encode_decode_and_blake3_verify_ok = verified.payload == payload
        && verified.protected_header.alg == ENVELOPE_ALG_MN_BLAKE3_MAC_V1
        && verified.protected_header.kid.as_deref() == Some(kid.as_slice());

    let mut bad_payload = frame.clone();
    let payload_byte_idx = frame.len() - 36;
    bad_payload[payload_byte_idx] ^= 0x01;
    let payload_err =
        verify_envelope_blake3(&bad_payload, &key, aad) == Err(EnvelopeError::TagMismatch);
    let aad_err =
        verify_envelope_blake3(&frame, &key, b"WRONG-AAD") == Err(EnvelopeError::TagMismatch);
    let mut bad_hdr_key = frame.clone();
    bad_hdr_key[6] ^= 0x01;
    let hdr_err = verify_envelope_blake3(&bad_hdr_key, &key, aad).is_err();
    let payload_header_and_aad_tamper_rejected = payload_err && aad_err && hdr_err;

    let mut non_canon = Vec::new();
    non_canon.extend_from_slice(&[0xD8, 18]); // Non-minimal tag(18)
    let mut indef = frame.clone();
    indef[1] = 0x9F; // Indefinite-length array
    let non_canonical_and_indefinite_cbor_rejected = decode_mac_envelope(&non_canon)
        == Err(EnvelopeError::NonCanonicalIntEncoding)
        && decode_mac_envelope(&indef) == Err(EnvelopeError::IndefiniteLengthForbidden);

    let weak_alg = encode_protected_header(&EnvelopeHeader {
        alg: -257, // RS256 forbidden
        kid: None,
    });
    let mut unp_alg_frame = Vec::new();
    let valid_prot = encode_protected_header(&EnvelopeHeader {
        alg: ENVELOPE_ALG_EDDSA,
        kid: None,
    })?;
    cbor_encode_uint(6, CBOR_TAG_MAC_ENVELOPE, &mut unp_alg_frame);
    cbor_encode_uint(4, 4, &mut unp_alg_frame);
    cbor_encode_bstr(&valid_prot, &mut unp_alg_frame);
    cbor_encode_uint(5, 1, &mut unp_alg_frame);
    cbor_encode_int(ENVELOPE_HDR_ALG, &mut unp_alg_frame);
    cbor_encode_int(ENVELOPE_ALG_EDDSA, &mut unp_alg_frame);
    cbor_encode_bstr(payload, &mut unp_alg_frame);
    cbor_encode_bstr(&[0u8; 32], &mut unp_alg_frame);
    let unprotected_alg_and_weak_alg_rejected = weak_alg
        == Err(EnvelopeError::UnsupportedAlgorithm(-257))
        && decode_mac_envelope(&unp_alg_frame) == Err(EnvelopeError::AlgorithmInUnprotectedHeader);

    let s1 = build_mac_input(&verified.protected_bytes, aad, payload);
    let s2 = build_mac_input(&verified.protected_bytes, aad, payload);
    let mac_input_deterministic_ok = s1 == s2 && s1.starts_with(&[0x84, 0x6A]);

    let all_passed = encode_decode_and_blake3_verify_ok
        && payload_header_and_aad_tamper_rejected
        && non_canonical_and_indefinite_cbor_rejected
        && unprotected_alg_and_weak_alg_rejected
        && mac_input_deterministic_ok;

    Ok(EnvelopeReport {
        encode_decode_and_blake3_verify_ok,
        payload_header_and_aad_tamper_rejected,
        non_canonical_and_indefinite_cbor_rejected,
        unprotected_alg_and_weak_alg_rejected,
        mac_input_deterministic_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsorted_keys_missing_tag_and_trailing_bytes() -> Result<(), EnvelopeError> {
        let mut unsorted = Vec::new();
        cbor_encode_uint(5, 2, &mut unsorted);
        cbor_encode_int(ENVELOPE_HDR_KID, &mut unsorted);
        cbor_encode_bstr(b"k1", &mut unsorted);
        cbor_encode_int(ENVELOPE_HDR_ALG, &mut unsorted);
        cbor_encode_int(ENVELOPE_ALG_EDDSA, &mut unsorted);
        assert_eq!(
            decode_protected_header(&unsorted),
            Err(EnvelopeError::DuplicateOrUnsortedMapKey)
        );

        let key = [7u8; 32];
        let mut frame = seal_envelope_blake3(&key, None, b"aad", b"body")?;
        frame.push(0x00);
        assert_eq!(
            decode_mac_envelope(&frame),
            Err(EnvelopeError::TrailingBytes)
        );

        assert_eq!(
            decode_mac_envelope(&[0x84, 0x40, 0xA0, 0x41, 0x01, 0x40]),
            Err(EnvelopeError::MissingEnvelopeTag)
        );
        assert_eq!(
            seal_envelope_blake3(&[0u8; 32], None, b"aad", b"body"),
            Err(EnvelopeError::InvalidKey)
        );
        assert_eq!(
            seal_envelope_blake3(&key, None, b"aad", b""),
            Err(EnvelopeError::EmptyPayload)
        );
        Ok(())
    }

    #[test]
    fn conformance_suite_passes() -> Result<(), EnvelopeError> {
        let report = run_envelope_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
