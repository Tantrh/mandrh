//! Deterministic RFC 9711 Entity Attestation Token (`EAT`) claim codec and verifier (`MN-2.1`).

use crate::blake3::ct_eq_32;
use crate::mac_envelope::{
    EnvelopeError, cbor_encode_bstr, cbor_encode_tstr, cbor_encode_uint, seal_envelope_blake3,
    verify_envelope_blake3,
};

/// Mandatory Mandrh EAT profile URI (`eat_profile`, claim `265`).
pub const EAT_PROFILE_MANDRH_V1: &str = "urn:mandrh:eat:profile:v1";

/// Maximum permitted lifetime between `iat` and `exp` in seconds.
pub const EAT_MAX_TTL_SECS: u64 = 900;

/// Minimum RFC 9711 `ueid` byte length (1 type byte + >= 6 ID bytes).
pub const EAT_MIN_UEID_BYTES: usize = 7;

/// Maximum RFC 9711 `ueid` byte length (1 type byte + <= 32 ID bytes).
pub const EAT_MAX_UEID_BYTES: usize = 33;

/// Fixed nonce byte width required for channel freshness.
pub const EAT_NONCE_BYTES: usize = 32;

/// Maximum UTF-8 byte length permitted for string EAT claims.
pub const EAT_MAX_STR_BYTES: usize = 128;

/// RFC 9711 / CWT claim key for issuer (`iss`).
pub const CLAIM_ISS: u64 = 1;
/// RFC 9711 / CWT claim key for subject (`sub`).
pub const CLAIM_SUB: u64 = 2;
/// RFC 9711 / CWT claim key for audience (`aud`).
pub const CLAIM_AUD: u64 = 3;
/// RFC 9711 / CWT claim key for expiration time (`exp`).
pub const CLAIM_EXP: u64 = 4;
/// RFC 9711 / CWT claim key for issued-at time (`iat`).
pub const CLAIM_IAT: u64 = 6;
/// RFC 9711 claim key for freshness nonce (`nonce`).
pub const CLAIM_NONCE: u64 = 10;
/// RFC 9711 claim key for Universal Entity ID (`ueid`).
pub const CLAIM_UEID: u64 = 256;
/// RFC 9711 claim key for hardware model (`hwmodel`).
pub const CLAIM_HWMODEL: u64 = 260;
/// RFC 9711 claim key for secure boot state (`secboot`).
pub const CLAIM_SECBOOT: u64 = 262;
/// RFC 9711 claim key for debug status (`dbgstat`).
pub const CLAIM_DBGSTAT: u64 = 263;
/// RFC 9711 claim key for EAT profile (`eat_profile`).
pub const CLAIM_EAT_PROFILE: u64 = 265;

const EAT_CLAIM_COUNT: u64 = 11;
const UEID_TYPE_RAND: u8 = 0x01;
const UEID_TYPE_IEEE_EUI: u8 = 0x02;

/// RFC 9711 `dbgstat` claim values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum EatDebugStatus {
    Enabled = 0,
    Disabled = 1,
    DisabledSinceBoot = 2,
    DisabledPermanently = 3,
    DisabledFullyAndPermanently = 4,
}

impl EatDebugStatus {
    /// Parses a raw RFC 9711 `dbgstat` integer.
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Enabled),
            1 => Some(Self::Disabled),
            2 => Some(Self::DisabledSinceBoot),
            3 => Some(Self::DisabledPermanently),
            4 => Some(Self::DisabledFullyAndPermanently),
            _ => None,
        }
    }

    /// Returns `true` when debug access is permanently disabled.
    pub const fn is_permanently_disabled(self) -> bool {
        (self as u64) >= (Self::DisabledPermanently as u64)
    }
}

/// Typed errors returned by RFC 9711 `EAT` encoding, decoding, and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EatError {
    Envelope(EnvelopeError),
    MalformedCbor,
    NonCanonicalInt,
    IndefiniteLength,
    DuplicateOrUnsortedKey,
    TrailingBytes,
    MissingMandatoryClaim,
    InvalidString,
    InvalidUeid,
    InvalidNonceLength,
    InvalidTimeRange,
    ExcessiveTtl,
    TokenExpired,
    NotYetValid,
    AudienceMismatch,
    NonceMismatch,
    SecureBootDisabled,
    DebugNotPermanentlyDisabled,
    ProfileMismatch,
}

impl From<EnvelopeError> for EatError {
    fn from(value: EnvelopeError) -> Self {
        Self::Envelope(value)
    }
}

/// RFC 9711 claims that the Mandrh MAC envelope carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EatClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub nonce: [u8; EAT_NONCE_BYTES],
    pub ueid: Vec<u8>,
    pub hwmodel: String,
    pub secboot: bool,
    pub dbgstat: EatDebugStatus,
    pub eat_profile: String,
}

fn validate_claim_str(s: &str) -> Result<(), EatError> {
    if s.is_empty() || s.len() > EAT_MAX_STR_BYTES {
        return Err(EatError::InvalidString);
    }
    if s.chars().any(char::is_control) {
        return Err(EatError::InvalidString);
    }
    Ok(())
}

fn validate_ueid(ueid: &[u8]) -> Result<(), EatError> {
    if ueid.len() < EAT_MIN_UEID_BYTES || ueid.len() > EAT_MAX_UEID_BYTES {
        return Err(EatError::InvalidUeid);
    }
    let kind = ueid[0];
    if kind != UEID_TYPE_RAND && kind != UEID_TYPE_IEEE_EUI {
        return Err(EatError::InvalidUeid);
    }
    if ueid[1..].iter().all(|&b| b == 0) {
        return Err(EatError::InvalidUeid);
    }
    Ok(())
}

impl EatClaims {
    /// Encodes all 11 mandatory claims as a deterministic RFC 8949 CBOR map.
    pub fn encode_cbor(&self) -> Result<Vec<u8>, EatError> {
        validate_claim_str(&self.iss)?;
        validate_claim_str(&self.sub)?;
        validate_claim_str(&self.aud)?;
        validate_claim_str(&self.hwmodel)?;
        validate_claim_str(&self.eat_profile)?;
        validate_ueid(&self.ueid)?;
        if self.exp <= self.iat {
            return Err(EatError::InvalidTimeRange);
        }
        if self.exp - self.iat > EAT_MAX_TTL_SECS {
            return Err(EatError::ExcessiveTtl);
        }

        let mut out = Vec::new();
        cbor_encode_uint(5, EAT_CLAIM_COUNT, &mut out);
        cbor_encode_uint(0, CLAIM_ISS, &mut out);
        cbor_encode_tstr(&self.iss, &mut out);
        cbor_encode_uint(0, CLAIM_SUB, &mut out);
        cbor_encode_tstr(&self.sub, &mut out);
        cbor_encode_uint(0, CLAIM_AUD, &mut out);
        cbor_encode_tstr(&self.aud, &mut out);
        cbor_encode_uint(0, CLAIM_EXP, &mut out);
        cbor_encode_uint(0, self.exp, &mut out);
        cbor_encode_uint(0, CLAIM_IAT, &mut out);
        cbor_encode_uint(0, self.iat, &mut out);
        cbor_encode_uint(0, CLAIM_NONCE, &mut out);
        cbor_encode_bstr(&self.nonce, &mut out);
        cbor_encode_uint(0, CLAIM_UEID, &mut out);
        cbor_encode_bstr(&self.ueid, &mut out);
        cbor_encode_uint(0, CLAIM_HWMODEL, &mut out);
        cbor_encode_tstr(&self.hwmodel, &mut out);
        cbor_encode_uint(0, CLAIM_SECBOOT, &mut out);
        out.push(if self.secboot { 0xF5 } else { 0xF4 });
        cbor_encode_uint(0, CLAIM_DBGSTAT, &mut out);
        cbor_encode_uint(0, self.dbgstat as u64, &mut out);
        cbor_encode_uint(0, CLAIM_EAT_PROFILE, &mut out);
        cbor_encode_tstr(&self.eat_profile, &mut out);
        Ok(out)
    }

    /// Decodes a deterministic RFC 8949 CBOR map containing all 11 mandatory claims.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, EatError> {
        let mut r = EatReader::new(bytes);
        let (major, map_len) = r.read_head()?;
        if major != 5 || map_len != EAT_CLAIM_COUNT {
            return Err(EatError::MissingMandatoryClaim);
        }

        let mut prev_key: Option<u64> = None;
        let mut iss: Option<String> = None;
        let mut sub: Option<String> = None;
        let mut aud: Option<String> = None;
        let mut exp: Option<u64> = None;
        let mut iat: Option<u64> = None;
        let mut nonce: Option<[u8; EAT_NONCE_BYTES]> = None;
        let mut ueid: Option<Vec<u8>> = None;
        let mut hwmodel: Option<String> = None;
        let mut secboot: Option<bool> = None;
        let mut dbgstat: Option<EatDebugStatus> = None;
        let mut eat_profile: Option<String> = None;

        for _ in 0..map_len {
            let key = r.read_uint()?;
            if let Some(prev) = prev_key
                && key <= prev
            {
                return Err(EatError::DuplicateOrUnsortedKey);
            }
            prev_key = Some(key);
            match key {
                CLAIM_ISS => iss = Some(r.read_tstr()?),
                CLAIM_SUB => sub = Some(r.read_tstr()?),
                CLAIM_AUD => aud = Some(r.read_tstr()?),
                CLAIM_EXP => exp = Some(r.read_uint()?),
                CLAIM_IAT => iat = Some(r.read_uint()?),
                CLAIM_NONCE => {
                    let raw = r.read_bstr()?;
                    let Ok(arr) = <[u8; EAT_NONCE_BYTES]>::try_from(raw) else {
                        return Err(EatError::InvalidNonceLength);
                    };
                    nonce = Some(arr);
                }
                CLAIM_UEID => {
                    let raw = r.read_bstr()?;
                    validate_ueid(raw)?;
                    ueid = Some(raw.to_vec());
                }
                CLAIM_HWMODEL => hwmodel = Some(r.read_tstr()?),
                CLAIM_SECBOOT => secboot = Some(r.read_bool()?),
                CLAIM_DBGSTAT => {
                    let raw = r.read_uint()?;
                    dbgstat = Some(EatDebugStatus::from_u64(raw).ok_or(EatError::MalformedCbor)?);
                }
                CLAIM_EAT_PROFILE => eat_profile = Some(r.read_tstr()?),
                _ => return Err(EatError::MalformedCbor),
            }
        }
        r.expect_eof()?;

        Ok(Self {
            iss: iss.ok_or(EatError::MissingMandatoryClaim)?,
            sub: sub.ok_or(EatError::MissingMandatoryClaim)?,
            aud: aud.ok_or(EatError::MissingMandatoryClaim)?,
            exp: exp.ok_or(EatError::MissingMandatoryClaim)?,
            iat: iat.ok_or(EatError::MissingMandatoryClaim)?,
            nonce: nonce.ok_or(EatError::MissingMandatoryClaim)?,
            ueid: ueid.ok_or(EatError::MissingMandatoryClaim)?,
            hwmodel: hwmodel.ok_or(EatError::MissingMandatoryClaim)?,
            secboot: secboot.ok_or(EatError::MissingMandatoryClaim)?,
            dbgstat: dbgstat.ok_or(EatError::MissingMandatoryClaim)?,
            eat_profile: eat_profile.ok_or(EatError::MissingMandatoryClaim)?,
        })
    }
}

struct EatReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> EatReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, EatError> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(EatError::MalformedCbor);
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], EatError> {
        let end = self.pos.checked_add(len).ok_or(EatError::MalformedCbor)?;
        let Some(slice) = self.buf.get(self.pos..end) else {
            return Err(EatError::MalformedCbor);
        };
        self.pos = end;
        Ok(slice)
    }

    fn read_head(&mut self) -> Result<(u8, u64), EatError> {
        let initial = self.read_u8()?;
        let major = initial >> 5;
        let ai = initial & 0x1F;
        let val = match ai {
            0..=23 => u64::from(ai),
            24 => {
                let v = u64::from(self.read_u8()?);
                if v < 24 {
                    return Err(EatError::NonCanonicalInt);
                }
                v
            }
            25 => {
                let b = self.read_slice(2)?;
                let v = u64::from(u16::from_be_bytes([b[0], b[1]]));
                if v <= u64::from(u8::MAX) {
                    return Err(EatError::NonCanonicalInt);
                }
                v
            }
            26 => {
                let b = self.read_slice(4)?;
                let v = u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                if v <= u64::from(u16::MAX) {
                    return Err(EatError::NonCanonicalInt);
                }
                v
            }
            27 => {
                let b = self.read_slice(8)?;
                let v = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                if v <= u64::from(u32::MAX) {
                    return Err(EatError::NonCanonicalInt);
                }
                v
            }
            31 => return Err(EatError::IndefiniteLength),
            _ => return Err(EatError::MalformedCbor),
        };
        Ok((major, val))
    }

    fn read_uint(&mut self) -> Result<u64, EatError> {
        let (major, val) = self.read_head()?;
        if major != 0 {
            return Err(EatError::MalformedCbor);
        }
        Ok(val)
    }

    fn read_bstr(&mut self) -> Result<&'a [u8], EatError> {
        let (major, len_u64) = self.read_head()?;
        if major != 2 {
            return Err(EatError::MalformedCbor);
        }
        let len = usize::try_from(len_u64).map_err(|_| EatError::MalformedCbor)?;
        self.read_slice(len)
    }

    fn read_tstr(&mut self) -> Result<String, EatError> {
        let (major, len_u64) = self.read_head()?;
        if major != 3 {
            return Err(EatError::MalformedCbor);
        }
        let len = usize::try_from(len_u64).map_err(|_| EatError::InvalidString)?;
        let raw = self.read_slice(len)?;
        let Ok(s) = core::str::from_utf8(raw) else {
            return Err(EatError::InvalidString);
        };
        validate_claim_str(s)?;
        Ok(s.to_owned())
    }

    fn read_bool(&mut self) -> Result<bool, EatError> {
        match self.read_u8()? {
            0xF4 => Ok(false),
            0xF5 => Ok(true),
            _ => Err(EatError::MalformedCbor),
        }
    }

    fn expect_eof(&self) -> Result<(), EatError> {
        if self.pos != self.buf.len() {
            return Err(EatError::TrailingBytes);
        }
        Ok(())
    }
}

/// Verification parameters supplied by the relying party.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EatVerifyContext<'a> {
    pub expected_aud: &'a str,
    pub expected_nonce: &'a [u8; EAT_NONCE_BYTES],
    pub now_secs: u64,
    pub external_aad: &'a [u8],
}

/// Encodes `claims` as canonical CBOR and seals them in a Mandrh MAC envelope.
pub fn encode_signed_eat(
    claims: &EatClaims,
    key: &[u8; 32],
    kid: Option<&[u8]>,
    external_aad: &[u8],
) -> Result<Vec<u8>, EatError> {
    let payload = claims.encode_cbor()?;
    Ok(seal_envelope_blake3(key, kid, external_aad, &payload)?)
}

/// Verifies the MAC envelope and checks the claims against `ctx`.
pub fn verify_signed_eat(
    envelope_bytes: &[u8],
    key: &[u8; 32],
    ctx: &EatVerifyContext<'_>,
) -> Result<EatClaims, EatError> {
    let msg = verify_envelope_blake3(envelope_bytes, key, ctx.external_aad)?;
    let claims = EatClaims::decode_cbor(&msg.payload)?;
    if claims.eat_profile != EAT_PROFILE_MANDRH_V1 {
        return Err(EatError::ProfileMismatch);
    }
    if !claims.secboot {
        return Err(EatError::SecureBootDisabled);
    }
    if !claims.dbgstat.is_permanently_disabled() {
        return Err(EatError::DebugNotPermanentlyDisabled);
    }
    if claims.aud != ctx.expected_aud {
        return Err(EatError::AudienceMismatch);
    }
    if !ct_eq_32(&claims.nonce, ctx.expected_nonce) {
        return Err(EatError::NonceMismatch);
    }
    if claims.exp <= claims.iat {
        return Err(EatError::InvalidTimeRange);
    }
    if claims.exp - claims.iat > EAT_MAX_TTL_SECS {
        return Err(EatError::ExcessiveTtl);
    }
    if ctx.now_secs < claims.iat {
        return Err(EatError::NotYetValid);
    }
    if ctx.now_secs > claims.exp {
        return Err(EatError::TokenExpired);
    }
    Ok(claims)
}

/// Conformance report emitted by `mn eat-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EatClaimsReport {
    pub sign_verify_and_cbor_round_trip_ok: bool,
    pub secboot_false_and_debug_enabled_rejected: bool,
    pub nonce_aud_profile_and_aad_mismatch_rejected: bool,
    pub ttl_expiry_and_not_yet_valid_rejected: bool,
    pub unsorted_keys_bad_ueid_and_trailing_bytes_rejected: bool,
    pub all_passed: bool,
}

fn sample_claims() -> EatClaims {
    EatClaims {
        iss: "mandrh-attester".to_owned(),
        sub: "node-alpha".to_owned(),
        aud: "mandrh-verifier".to_owned(),
        exp: 1_600,
        iat: 1_000,
        nonce: [0x5Au8; EAT_NONCE_BYTES],
        ueid: vec![UEID_TYPE_RAND, 1, 2, 3, 4, 5, 6, 7],
        hwmodel: "mandrh-sev-snp-v2".to_owned(),
        secboot: true,
        dbgstat: EatDebugStatus::DisabledPermanently,
        eat_profile: EAT_PROFILE_MANDRH_V1.to_owned(),
    }
}

/// Runs the deterministic RFC 9711 `EAT` claims conformance suite.
pub fn run_eat_claims_conformance() -> Result<EatClaimsReport, EatError> {
    let key = [0x33u8; 32];
    let aad = b"tls-exporter-channel-v1";
    let base = sample_claims();
    let ctx = EatVerifyContext {
        expected_aud: "mandrh-verifier",
        expected_nonce: &[0x5Au8; EAT_NONCE_BYTES],
        now_secs: 1_200,
        external_aad: aad,
    };

    let wire = encode_signed_eat(&base, &key, Some(b"kid-1"), aad)?;
    let verified = verify_signed_eat(&wire, &key, &ctx)?;
    let sign_verify_and_cbor_round_trip_ok = verified == base;

    let no_sb = encode_signed_eat(
        &EatClaims {
            secboot: false,
            ..base.clone()
        },
        &key,
        None,
        aad,
    )?;
    let dbg_on = encode_signed_eat(
        &EatClaims {
            dbgstat: EatDebugStatus::DisabledSinceBoot,
            ..base.clone()
        },
        &key,
        None,
        aad,
    )?;
    let secboot_false_and_debug_enabled_rejected = verify_signed_eat(&no_sb, &key, &ctx)
        == Err(EatError::SecureBootDisabled)
        && verify_signed_eat(&dbg_on, &key, &ctx) == Err(EatError::DebugNotPermanentlyDisabled);

    let bad_profile = encode_signed_eat(
        &EatClaims {
            eat_profile: "urn:other:profile".to_owned(),
            ..base.clone()
        },
        &key,
        None,
        aad,
    )?;
    let nonce_aud_profile_and_aad_mismatch_rejected = verify_signed_eat(
        &wire,
        &key,
        &EatVerifyContext {
            expected_nonce: &[0xAAu8; EAT_NONCE_BYTES],
            ..ctx
        },
    ) == Err(EatError::NonceMismatch)
        && verify_signed_eat(
            &wire,
            &key,
            &EatVerifyContext {
                expected_aud: "wrong-aud",
                ..ctx
            },
        ) == Err(EatError::AudienceMismatch)
        && verify_signed_eat(&bad_profile, &key, &ctx) == Err(EatError::ProfileMismatch)
        && verify_signed_eat(
            &wire,
            &key,
            &EatVerifyContext {
                external_aad: b"other-aad",
                ..ctx
            },
        )
        .is_err();

    let excessive = encode_signed_eat(
        &EatClaims {
            exp: 1_000 + EAT_MAX_TTL_SECS + 1,
            ..base.clone()
        },
        &key,
        None,
        aad,
    );
    let ttl_expiry_and_not_yet_valid_rejected = excessive == Err(EatError::ExcessiveTtl)
        && verify_signed_eat(
            &wire,
            &key,
            &EatVerifyContext {
                now_secs: 999,
                ..ctx
            },
        ) == Err(EatError::NotYetValid)
        && verify_signed_eat(
            &wire,
            &key,
            &EatVerifyContext {
                now_secs: 1_601,
                ..ctx
            },
        ) == Err(EatError::TokenExpired);

    let mut raw_cbor = base.encode_cbor()?;
    raw_cbor.push(0x00);
    let trailing_err = EatClaims::decode_cbor(&raw_cbor);
    let bad_ueid_err = (EatClaims {
        ueid: vec![0x09, 1, 2, 3, 4, 5, 6],
        ..base
    })
    .encode_cbor();
    // Map with 11 entries starting with key 2 before key 1.
    let unsorted = [0xAB, 0x02, 0x61, b'a', 0x01, 0x61, b'b'];
    let unsorted_keys_bad_ueid_and_trailing_bytes_rejected = trailing_err
        == Err(EatError::TrailingBytes)
        && bad_ueid_err == Err(EatError::InvalidUeid)
        && EatClaims::decode_cbor(&unsorted) == Err(EatError::DuplicateOrUnsortedKey);

    let all_passed = sign_verify_and_cbor_round_trip_ok
        && secboot_false_and_debug_enabled_rejected
        && nonce_aud_profile_and_aad_mismatch_rejected
        && ttl_expiry_and_not_yet_valid_rejected
        && unsorted_keys_bad_ueid_and_trailing_bytes_rejected;

    Ok(EatClaimsReport {
        sign_verify_and_cbor_round_trip_ok,
        secboot_false_and_debug_enabled_rejected,
        nonce_aud_profile_and_aad_mismatch_rejected,
        ttl_expiry_and_not_yet_valid_rejected,
        unsorted_keys_bad_ueid_and_trailing_bytes_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(aad: &'a [u8], nonce: &'a [u8; EAT_NONCE_BYTES]) -> EatVerifyContext<'a> {
        EatVerifyContext {
            expected_aud: "mandrh-verifier",
            expected_nonce: nonce,
            now_secs: 1_200,
            external_aad: aad,
        }
    }

    #[test]
    fn signed_eat_round_trips_and_verifies() -> Result<(), EatError> {
        let key = [0x77u8; 32];
        let nonce = [0x5Au8; EAT_NONCE_BYTES];
        let aad = b"exporter";
        let claims = sample_claims();
        let token = encode_signed_eat(&claims, &key, Some(b"k1"), aad)?;
        assert_eq!(verify_signed_eat(&token, &key, &ctx(aad, &nonce))?, claims);
        Ok(())
    }

    #[test]
    fn secboot_false_and_non_permanent_debug_rejected() -> Result<(), EatError> {
        let key = [0x44u8; 32];
        let nonce = [0x5Au8; EAT_NONCE_BYTES];
        let aad = b"exporter";
        let no_sb = encode_signed_eat(
            &EatClaims {
                secboot: false,
                ..sample_claims()
            },
            &key,
            None,
            aad,
        )?;
        assert_eq!(
            verify_signed_eat(&no_sb, &key, &ctx(aad, &nonce)),
            Err(EatError::SecureBootDisabled)
        );
        for status in [
            EatDebugStatus::Enabled,
            EatDebugStatus::Disabled,
            EatDebugStatus::DisabledSinceBoot,
        ] {
            let tok = encode_signed_eat(
                &EatClaims {
                    dbgstat: status,
                    ..sample_claims()
                },
                &key,
                None,
                aad,
            )?;
            assert_eq!(
                verify_signed_eat(&tok, &key, &ctx(aad, &nonce)),
                Err(EatError::DebugNotPermanentlyDisabled)
            );
        }
        Ok(())
    }

    #[test]
    fn nonce_audience_profile_and_aad_mismatches_rejected() -> Result<(), EatError> {
        let key = [0x12u8; 32];
        let nonce = [0x5Au8; EAT_NONCE_BYTES];
        let bad_nonce = [0x99u8; EAT_NONCE_BYTES];
        let aad = b"exporter";
        let tok = encode_signed_eat(&sample_claims(), &key, None, aad)?;
        assert_eq!(
            verify_signed_eat(&tok, &key, &ctx(aad, &bad_nonce)),
            Err(EatError::NonceMismatch)
        );
        assert_eq!(
            verify_signed_eat(
                &tok,
                &key,
                &EatVerifyContext {
                    expected_aud: "other",
                    ..ctx(aad, &nonce)
                }
            ),
            Err(EatError::AudienceMismatch)
        );
        assert!(verify_signed_eat(&tok, &key, &ctx(b"wrong-aad", &nonce)).is_err());
        let bad_prof = encode_signed_eat(
            &EatClaims {
                eat_profile: "urn:bad".to_owned(),
                ..sample_claims()
            },
            &key,
            None,
            aad,
        )?;
        assert_eq!(
            verify_signed_eat(&bad_prof, &key, &ctx(aad, &nonce)),
            Err(EatError::ProfileMismatch)
        );
        Ok(())
    }

    #[test]
    fn ttl_expiry_and_not_yet_valid_enforced() -> Result<(), EatError> {
        let key = [0x21u8; 32];
        let nonce = [0x5Au8; EAT_NONCE_BYTES];
        let aad = b"exp";
        let tok = encode_signed_eat(&sample_claims(), &key, None, aad)?;
        assert_eq!(
            (EatClaims {
                exp: 1_000,
                ..sample_claims()
            })
            .encode_cbor(),
            Err(EatError::InvalidTimeRange)
        );
        assert_eq!(
            (EatClaims {
                exp: 1_000 + EAT_MAX_TTL_SECS + 1,
                ..sample_claims()
            })
            .encode_cbor(),
            Err(EatError::ExcessiveTtl)
        );
        assert_eq!(
            verify_signed_eat(
                &tok,
                &key,
                &EatVerifyContext {
                    now_secs: 999,
                    ..ctx(aad, &nonce)
                }
            ),
            Err(EatError::NotYetValid)
        );
        assert_eq!(
            verify_signed_eat(
                &tok,
                &key,
                &EatVerifyContext {
                    now_secs: 1_601,
                    ..ctx(aad, &nonce)
                }
            ),
            Err(EatError::TokenExpired)
        );
        Ok(())
    }

    #[test]
    fn non_canonical_indefinite_duplicate_and_unsorted_cbor_rejected() {
        assert_eq!(
            EatClaims::decode_cbor(&[0xBF, 0xFF]),
            Err(EatError::IndefiniteLength)
        );
        // 11-entry map with non-canonical uint key encoding (0x18 0x01 for 1).
        assert_eq!(
            EatClaims::decode_cbor(&[0xAB, 0x18, 0x01]),
            Err(EatError::NonCanonicalInt)
        );
        // Duplicate key 1.
        assert_eq!(
            EatClaims::decode_cbor(&[0xAB, 0x01, 0x61, b'a', 0x01, 0x61, b'b']),
            Err(EatError::DuplicateOrUnsortedKey)
        );
    }

    #[test]
    fn ueid_type_length_and_zero_tail_validated() {
        assert_eq!(
            (EatClaims {
                ueid: vec![UEID_TYPE_RAND, 1, 2, 3, 4, 5],
                ..sample_claims()
            })
            .encode_cbor(),
            Err(EatError::InvalidUeid)
        );
        assert_eq!(
            (EatClaims {
                ueid: vec![0x03, 1, 2, 3, 4, 5, 6],
                ..sample_claims()
            })
            .encode_cbor(),
            Err(EatError::InvalidUeid)
        );
        assert_eq!(
            (EatClaims {
                ueid: vec![UEID_TYPE_IEEE_EUI, 0, 0, 0, 0, 0, 0],
                ..sample_claims()
            })
            .encode_cbor(),
            Err(EatError::InvalidUeid)
        );
    }

    #[test]
    fn conformance_suite_passes_end_to_end() -> Result<(), EatError> {
        let report = run_eat_claims_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
