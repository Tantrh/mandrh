//! Deterministic RFC 8949 `CBOR` and RFC 9052 `COSE_Sign1` envelope codec and verifier (`MN-2`).

use crate::blake3::{blake3_hash, ct_eq_32};

/// RFC 9052 CBOR tag identifying a `COSE_Sign1` single-signer message.
pub const CBOR_TAG_COSE_SIGN1: u64 = 18;

/// COSE header parameter label: cryptographic algorithm (`alg`).
pub const COSE_HDR_ALG: i64 = 1;

/// COSE header parameter label: key identifier (`kid`).
pub const COSE_HDR_KID: i64 = 4;

/// COSE algorithm identifier: `ES256` (ECDSA w/ SHA-256).
pub const COSE_ALG_ES256: i64 = -7;

/// COSE algorithm identifier: `EdDSA` (`Ed25519` / `Ed448`).
pub const COSE_ALG_EDDSA: i64 = -8;

/// Mandrh private-use algorithm identifier for symmetric `BLAKE3` `COSE_Sign1` verification.
pub const COSE_ALG_MN_BLAKE3_MAC_V1: i64 = -65_537;

/// Maximum encoded `COSE_Sign1` frame size in bytes.
pub const MAX_COSE_FRAME_BYTES: usize = 8_192;

/// Maximum payload size accepted inside a `COSE_Sign1` envelope.
pub const MAX_COSE_PAYLOAD_BYTES: usize = 4_096;

/// Maximum key identifier length in bytes.
pub const MAX_COSE_KID_BYTES: usize = 32;

/// Parsed canonical `COSE_Sign1` protected header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseProtectedHeader {
    pub alg: i64,
    pub kid: Option<Vec<u8>>,
}

/// Verified or structurally parsed RFC 9052 `COSE_Sign1` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseSign1 {
    pub protected_bytes: Vec<u8>,
    pub protected_header: CoseProtectedHeader,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Typed errors emitted by the deterministic CBOR and `COSE_Sign1` codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoseError {
    FrameTooLarge,
    TruncatedCbor,
    IndefiniteLengthForbidden,
    NonCanonicalIntEncoding,
    TrailingBytes,
    MissingCoseSign1Tag,
    InvalidStructure,
    DuplicateOrUnsortedMapKey,
    UnsupportedAlgorithm(i64),
    AlgorithmInUnprotectedHeader,
    InvalidKid,
    EmptyPayload,
    InvalidKey,
    SignatureMismatch,
}

/// Conformance report emitted by `mn cose-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoseSign1Report {
    pub encode_decode_and_blake3_verify_ok: bool,
    pub payload_header_and_aad_tamper_rejected: bool,
    pub non_canonical_and_indefinite_cbor_rejected: bool,
    pub unprotected_alg_and_weak_alg_rejected: bool,
    pub sig_structure_deterministic_ok: bool,
    pub all_passed: bool,
}

fn is_supported_alg(alg: i64) -> bool {
    matches!(
        alg,
        COSE_ALG_ES256 | COSE_ALG_EDDSA | COSE_ALG_MN_BLAKE3_MAC_V1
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

    fn read_u8(&mut self) -> Result<u8, CoseError> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(CoseError::TruncatedCbor);
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], CoseError> {
        let end = self.pos.checked_add(len).ok_or(CoseError::TruncatedCbor)?;
        let Some(slice) = self.buf.get(self.pos..end) else {
            return Err(CoseError::TruncatedCbor);
        };
        self.pos = end;
        Ok(slice)
    }

    fn read_head(&mut self) -> Result<(u8, u64), CoseError> {
        let initial = self.read_u8()?;
        let major = initial >> 5;
        let ai = initial & 0x1F;
        let val = match ai {
            0..=23 => u64::from(ai),
            24 => {
                let v = u64::from(self.read_u8()?);
                if v < 24 {
                    return Err(CoseError::NonCanonicalIntEncoding);
                }
                v
            }
            25 => {
                let b = self.read_slice(2)?;
                let v = u64::from(u16::from_be_bytes([b[0], b[1]]));
                if v <= u64::from(u8::MAX) {
                    return Err(CoseError::NonCanonicalIntEncoding);
                }
                v
            }
            26 => {
                let b = self.read_slice(4)?;
                let v = u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                if v <= u64::from(u16::MAX) {
                    return Err(CoseError::NonCanonicalIntEncoding);
                }
                v
            }
            27 => {
                let b = self.read_slice(8)?;
                let v = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                if v <= u64::from(u32::MAX) {
                    return Err(CoseError::NonCanonicalIntEncoding);
                }
                v
            }
            31 => return Err(CoseError::IndefiniteLengthForbidden),
            _ => return Err(CoseError::InvalidStructure),
        };
        Ok((major, val))
    }

    fn read_i64(&mut self) -> Result<i64, CoseError> {
        let (major, arg) = self.read_head()?;
        match major {
            0 => i64::try_from(arg).map_err(|_| CoseError::InvalidStructure),
            1 => {
                let v = -1i128 - i128::from(arg);
                i64::try_from(v).map_err(|_| CoseError::InvalidStructure)
            }
            _ => Err(CoseError::InvalidStructure),
        }
    }

    fn read_bstr(&mut self) -> Result<&'a [u8], CoseError> {
        let (major, len_u64) = self.read_head()?;
        if major != 2 {
            return Err(CoseError::InvalidStructure);
        }
        let len = usize::try_from(len_u64).map_err(|_| CoseError::FrameTooLarge)?;
        self.read_slice(len)
    }

    fn skip_canonical_item(&mut self, depth: u8) -> Result<(), CoseError> {
        if depth > 4 {
            return Err(CoseError::InvalidStructure);
        }
        let (major, arg) = self.read_head()?;
        match major {
            0 | 1 | 7 => Ok(()),
            2 | 3 => {
                let len = usize::try_from(arg).map_err(|_| CoseError::FrameTooLarge)?;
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
            _ => Err(CoseError::InvalidStructure),
        }
    }

    fn expect_eof(&self) -> Result<(), CoseError> {
        if self.pos != self.buf.len() {
            return Err(CoseError::TrailingBytes);
        }
        Ok(())
    }
}

/// Encodes a canonical `COSE_Sign1` protected header map with sorted integer keys.
pub fn encode_protected_header(hdr: &CoseProtectedHeader) -> Result<Vec<u8>, CoseError> {
    if !is_supported_alg(hdr.alg) {
        return Err(CoseError::UnsupportedAlgorithm(hdr.alg));
    }
    let count = if let Some(ref kid) = hdr.kid {
        if kid.is_empty() || kid.len() > MAX_COSE_KID_BYTES {
            return Err(CoseError::InvalidKid);
        }
        2u64
    } else {
        1u64
    };
    let mut out = Vec::new();
    cbor_encode_uint(5, count, &mut out);
    cbor_encode_int(COSE_HDR_ALG, &mut out);
    cbor_encode_int(hdr.alg, &mut out);
    if let Some(ref kid) = hdr.kid {
        cbor_encode_int(COSE_HDR_KID, &mut out);
        cbor_encode_bstr(kid, &mut out);
    }
    Ok(out)
}

/// Decodes and validates a canonical `COSE_Sign1` protected header map.
pub fn decode_protected_header(bytes: &[u8]) -> Result<CoseProtectedHeader, CoseError> {
    let mut reader = CborReader::new(bytes);
    let (major, map_len) = reader.read_head()?;
    if major != 5 || map_len == 0 {
        return Err(CoseError::InvalidStructure);
    }
    let mut prev_key: Option<i64> = None;
    let mut alg: Option<i64> = None;
    let mut kid: Option<Vec<u8>> = None;

    for _ in 0..map_len {
        let key = reader.read_i64()?;
        if let Some(prev) = prev_key
            && key <= prev
        {
            return Err(CoseError::DuplicateOrUnsortedMapKey);
        }
        prev_key = Some(key);
        match key {
            COSE_HDR_ALG => {
                let val = reader.read_i64()?;
                if !is_supported_alg(val) {
                    return Err(CoseError::UnsupportedAlgorithm(val));
                }
                alg = Some(val);
            }
            COSE_HDR_KID => {
                let val = reader.read_bstr()?;
                if val.is_empty() || val.len() > MAX_COSE_KID_BYTES {
                    return Err(CoseError::InvalidKid);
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
        return Err(CoseError::InvalidStructure);
    };
    Ok(CoseProtectedHeader { alg: alg_val, kid })
}

/// Builds the canonical RFC 9052 `Sig_structure` array bytes for `COSE_Sign1`.
pub fn build_sig_structure(protected_bytes: &[u8], external_aad: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_encode_uint(4, 4, &mut out);
    cbor_encode_tstr("Signature1", &mut out);
    cbor_encode_bstr(protected_bytes, &mut out);
    cbor_encode_bstr(external_aad, &mut out);
    cbor_encode_bstr(payload, &mut out);
    out
}

fn compute_cose_blake3_mac(key: &[u8; 32], sig_structure: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(17 + 32 + sig_structure.len());
    buf.extend_from_slice(b"MN-COSE-SIGN1-V1");
    buf.push(0);
    buf.extend_from_slice(key);
    buf.extend_from_slice(sig_structure);
    blake3_hash(&buf)
}

/// Signs `payload` and `external_aad` into a tagged deterministic RFC 9052 `COSE_Sign1` frame.
pub fn sign_cose_blake3(
    key: &[u8; 32],
    kid: Option<&[u8]>,
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, CoseError> {
    if *key == [0u8; 32] {
        return Err(CoseError::InvalidKey);
    }
    if payload.is_empty() {
        return Err(CoseError::EmptyPayload);
    }
    if payload.len() > MAX_COSE_PAYLOAD_BYTES {
        return Err(CoseError::FrameTooLarge);
    }
    let protected_bytes = encode_protected_header(&CoseProtectedHeader {
        alg: COSE_ALG_MN_BLAKE3_MAC_V1,
        kid: kid.map(|k| k.to_vec()),
    })?;
    let sig_structure = build_sig_structure(&protected_bytes, external_aad, payload);
    let mac = compute_cose_blake3_mac(key, &sig_structure);

    let mut out = Vec::new();
    cbor_encode_uint(6, CBOR_TAG_COSE_SIGN1, &mut out);
    cbor_encode_uint(4, 4, &mut out);
    cbor_encode_bstr(&protected_bytes, &mut out);
    cbor_encode_uint(5, 0, &mut out); // Empty unprotected header map
    cbor_encode_bstr(payload, &mut out);
    cbor_encode_bstr(&mac, &mut out);
    if out.len() > MAX_COSE_FRAME_BYTES {
        return Err(CoseError::FrameTooLarge);
    }
    Ok(out)
}

/// Decodes and strictly validates a tagged RFC 9052 `COSE_Sign1` envelope.
pub fn decode_cose_sign1(bytes: &[u8]) -> Result<CoseSign1, CoseError> {
    if bytes.len() > MAX_COSE_FRAME_BYTES {
        return Err(CoseError::FrameTooLarge);
    }
    let mut reader = CborReader::new(bytes);
    let (tag_major, tag_val) = reader.read_head()?;
    if tag_major != 6 || tag_val != CBOR_TAG_COSE_SIGN1 {
        return Err(CoseError::MissingCoseSign1Tag);
    }
    let (arr_major, arr_len) = reader.read_head()?;
    if arr_major != 4 || arr_len != 4 {
        return Err(CoseError::InvalidStructure);
    }
    let protected_bytes = reader.read_bstr()?.to_vec();
    let protected_header = decode_protected_header(&protected_bytes)?;

    let (unp_major, unp_len) = reader.read_head()?;
    if unp_major != 5 {
        return Err(CoseError::InvalidStructure);
    }
    let mut prev_unp_key: Option<i64> = None;
    for _ in 0..unp_len {
        let key = reader.read_i64()?;
        if let Some(prev) = prev_unp_key
            && key <= prev
        {
            return Err(CoseError::DuplicateOrUnsortedMapKey);
        }
        prev_unp_key = Some(key);
        if key == COSE_HDR_ALG {
            return Err(CoseError::AlgorithmInUnprotectedHeader);
        }
        reader.skip_canonical_item(0)?;
    }

    let payload = reader.read_bstr()?;
    if payload.is_empty() {
        return Err(CoseError::EmptyPayload);
    }
    let signature = reader.read_bstr()?;
    reader.expect_eof()?;

    Ok(CoseSign1 {
        protected_bytes,
        protected_header,
        payload: payload.to_vec(),
        signature: signature.to_vec(),
    })
}

/// Verifies a `COSE_Sign1` envelope authenticated with `COSE_ALG_MN_BLAKE3_MAC_V1`.
pub fn verify_cose_blake3(
    bytes: &[u8],
    key: &[u8; 32],
    external_aad: &[u8],
) -> Result<CoseSign1, CoseError> {
    if *key == [0u8; 32] {
        return Err(CoseError::InvalidKey);
    }
    let msg = decode_cose_sign1(bytes)?;
    if msg.protected_header.alg != COSE_ALG_MN_BLAKE3_MAC_V1 {
        return Err(CoseError::UnsupportedAlgorithm(msg.protected_header.alg));
    }
    let sig_arr: [u8; 32] = msg
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| CoseError::SignatureMismatch)?;
    let sig_structure = build_sig_structure(&msg.protected_bytes, external_aad, &msg.payload);
    let expected = compute_cose_blake3_mac(key, &sig_structure);
    if !ct_eq_32(&expected, &sig_arr) {
        return Err(CoseError::SignatureMismatch);
    }
    Ok(msg)
}

/// Runs the deterministic `MN-2` RFC 8949/9052 `COSE_Sign1` conformance suite.
pub fn run_cose_sign1_conformance() -> Result<CoseSign1Report, CoseError> {
    let key = [0x55u8; 32];
    let kid = b"mandrh-k1";
    let aad = b"MN-ATTEST-V1";
    let payload = b"{\"tier\":2,\"quote\":\"ok\"}";

    let frame = sign_cose_blake3(&key, Some(kid), aad, payload)?;
    let verified = verify_cose_blake3(&frame, &key, aad)?;
    let encode_decode_and_blake3_verify_ok = verified.payload == payload
        && verified.protected_header.alg == COSE_ALG_MN_BLAKE3_MAC_V1
        && verified.protected_header.kid.as_deref() == Some(kid.as_slice());

    let mut bad_payload = frame.clone();
    let payload_byte_idx = frame.len() - 36;
    bad_payload[payload_byte_idx] ^= 0x01;
    let payload_err =
        verify_cose_blake3(&bad_payload, &key, aad) == Err(CoseError::SignatureMismatch);
    let aad_err =
        verify_cose_blake3(&frame, &key, b"WRONG-AAD") == Err(CoseError::SignatureMismatch);
    let mut bad_hdr_key = frame.clone();
    bad_hdr_key[6] ^= 0x01;
    let hdr_err = verify_cose_blake3(&bad_hdr_key, &key, aad).is_err();
    let payload_header_and_aad_tamper_rejected = payload_err && aad_err && hdr_err;

    let mut non_canon = Vec::new();
    non_canon.extend_from_slice(&[0xD8, 18]); // Non-minimal tag(18)
    let mut indef = frame.clone();
    indef[1] = 0x9F; // Indefinite-length array
    let non_canonical_and_indefinite_cbor_rejected = decode_cose_sign1(&non_canon)
        == Err(CoseError::NonCanonicalIntEncoding)
        && decode_cose_sign1(&indef) == Err(CoseError::IndefiniteLengthForbidden);

    let weak_alg = encode_protected_header(&CoseProtectedHeader {
        alg: -257, // RS256 forbidden
        kid: None,
    });
    let mut unp_alg_frame = Vec::new();
    let valid_prot = encode_protected_header(&CoseProtectedHeader {
        alg: COSE_ALG_EDDSA,
        kid: None,
    })?;
    cbor_encode_uint(6, CBOR_TAG_COSE_SIGN1, &mut unp_alg_frame);
    cbor_encode_uint(4, 4, &mut unp_alg_frame);
    cbor_encode_bstr(&valid_prot, &mut unp_alg_frame);
    cbor_encode_uint(5, 1, &mut unp_alg_frame);
    cbor_encode_int(COSE_HDR_ALG, &mut unp_alg_frame);
    cbor_encode_int(COSE_ALG_EDDSA, &mut unp_alg_frame);
    cbor_encode_bstr(payload, &mut unp_alg_frame);
    cbor_encode_bstr(&[0u8; 32], &mut unp_alg_frame);
    let unprotected_alg_and_weak_alg_rejected = weak_alg
        == Err(CoseError::UnsupportedAlgorithm(-257))
        && decode_cose_sign1(&unp_alg_frame) == Err(CoseError::AlgorithmInUnprotectedHeader);

    let s1 = build_sig_structure(&verified.protected_bytes, aad, payload);
    let s2 = build_sig_structure(&verified.protected_bytes, aad, payload);
    let sig_structure_deterministic_ok = s1 == s2 && s1.starts_with(&[0x84, 0x6A]);

    let all_passed = encode_decode_and_blake3_verify_ok
        && payload_header_and_aad_tamper_rejected
        && non_canonical_and_indefinite_cbor_rejected
        && unprotected_alg_and_weak_alg_rejected
        && sig_structure_deterministic_ok;

    Ok(CoseSign1Report {
        encode_decode_and_blake3_verify_ok,
        payload_header_and_aad_tamper_rejected,
        non_canonical_and_indefinite_cbor_rejected,
        unprotected_alg_and_weak_alg_rejected,
        sig_structure_deterministic_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsorted_keys_missing_tag_and_trailing_bytes() -> Result<(), CoseError> {
        let mut unsorted = Vec::new();
        cbor_encode_uint(5, 2, &mut unsorted);
        cbor_encode_int(COSE_HDR_KID, &mut unsorted);
        cbor_encode_bstr(b"k1", &mut unsorted);
        cbor_encode_int(COSE_HDR_ALG, &mut unsorted);
        cbor_encode_int(COSE_ALG_EDDSA, &mut unsorted);
        assert_eq!(
            decode_protected_header(&unsorted),
            Err(CoseError::DuplicateOrUnsortedMapKey)
        );

        let key = [7u8; 32];
        let mut frame = sign_cose_blake3(&key, None, b"aad", b"body")?;
        frame.push(0x00);
        assert_eq!(decode_cose_sign1(&frame), Err(CoseError::TrailingBytes));

        assert_eq!(
            decode_cose_sign1(&[0x84, 0x40, 0xA0, 0x41, 0x01, 0x40]),
            Err(CoseError::MissingCoseSign1Tag)
        );
        assert_eq!(
            sign_cose_blake3(&[0u8; 32], None, b"aad", b"body"),
            Err(CoseError::InvalidKey)
        );
        assert_eq!(
            sign_cose_blake3(&key, None, b"aad", b""),
            Err(CoseError::EmptyPayload)
        );
        Ok(())
    }

    #[test]
    fn conformance_suite_passes() -> Result<(), CoseError> {
        let report = run_cose_sign1_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
