//! Minimal TPM 2.0 wire codec for live `swtpm` sessions (`MN-1`).
//!
//! Encodes `TPM2_Startup`, `TPM2_GetRandom`, `TPM2_PCR_Read`, `TPM2_PCR_Extend`,
//! `TPM2_NV_DefineSpace`, `TPM2_NV_Increment`, `TPM2_NV_Read`, and `TPM2_NV_UndefineSpace`.
//! Uses big-endian TPM integers. Rejects truncated or oversized responses.

/// `TPM_ST_NO_SESSIONS` command tag.
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
/// `TPM_ST_SESSIONS` command tag.
pub const TPM_ST_SESSIONS: u16 = 0x8002;
/// `TPM_RS_PW` password session handle.
pub const TPM_RS_PW: u32 = 0x4000_0009;
/// `TPM_CC_Startup`.
pub const TPM_CC_STARTUP: u32 = 0x0000_0144;
/// `TPM_CC_GetRandom`.
pub const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
/// `TPM_CC_PCR_Read`.
pub const TPM_CC_PCR_READ: u32 = 0x0000_017E;
/// `TPM_CC_PCR_Extend`.
pub const TPM_CC_PCR_EXTEND: u32 = 0x0000_0182;
/// `TPM_CC_NV_UndefineSpace`.
pub const TPM_CC_NV_UNDEFINE_SPACE: u32 = 0x0000_0122;
/// `TPM_CC_NV_DefineSpace`.
pub const TPM_CC_NV_DEFINE_SPACE: u32 = 0x0000_012A;
/// `TPM_CC_NV_Increment`.
pub const TPM_CC_NV_INCREMENT: u32 = 0x0000_0134;
/// `TPM_CC_NV_Read`.
pub const TPM_CC_NV_READ: u32 = 0x0000_014E;
/// `TPM_RH_OWNER`.
pub const TPM_RH_OWNER: u32 = 0x4000_0001;
/// `TPM_SU_CLEAR`.
pub const TPM_SU_CLEAR: u16 = 0x0000;
/// SHA-256 algorithm identifier.
pub const TPM_ALG_SHA256: u16 = 0x000B;
/// PCR 11 index used by Mandrh boot policy.
pub const PCR11_INDEX: u32 = 11;
/// SHA-256 digest length.
pub const SHA256_LEN: usize = 32;
/// NV monotonic counter width.
pub const NV_COUNTER_LEN: usize = 8;
/// Mandrh live NV counter index inside the frozen handle range.
pub const NV_COUNTER_INDEX: u32 = 0x0140_0001;
/// `TPMA_NV` bits: owner/auth read+write and `TPM_NT_COUNTER`.
pub const NV_COUNTER_ATTRS: u32 = (1 << 1) | (1 << 2) | (1 << 4) | (1 << 17) | (1 << 18);
/// Maximum accepted TPM response size.
pub const MAX_TPM_RESPONSE: usize = 4_096;

/// Typed TPM 2.0 codec and transport errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tpm2Error {
    Truncated,
    Oversized,
    BadTag,
    TpmRc(u32),
    ShortDigest,
}

fn push_u16(buf: &mut Vec<u8>, value: u16) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn push_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn finish_command(tag: u16, body: &[u8]) -> Vec<u8> {
    // `body` already includes the 4-byte command code, so the packet is tag+size+body.
    let size = 6u32.saturating_add(body.len() as u32);
    let mut out = Vec::with_capacity(size as usize);
    push_u16(&mut out, tag);
    push_u32(&mut out, size);
    out.extend_from_slice(body);
    out
}

/// Encodes `TPM2_Startup(TPM_SU_CLEAR)`.
pub fn encode_startup_clear() -> Vec<u8> {
    let mut body = Vec::with_capacity(6);
    push_u32(&mut body, TPM_CC_STARTUP);
    push_u16(&mut body, TPM_SU_CLEAR);
    finish_command(TPM_ST_NO_SESSIONS, &body)
}

/// Encodes `TPM2_GetRandom` for `count` bytes.
pub fn encode_getrandom(count: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(6);
    push_u32(&mut body, TPM_CC_GET_RANDOM);
    push_u16(&mut body, count);
    finish_command(TPM_ST_NO_SESSIONS, &body)
}

fn push_pw_auth(body: &mut Vec<u8>) {
    // authorization area: one TPM_RS_PW session, empty nonce, empty hmac
    push_u32(body, 9);
    push_u32(body, TPM_RS_PW);
    push_u16(body, 0); // nonce size
    body.push(0); // sessionAttributes
    push_u16(body, 0); // hmac size
}

fn pcr11_select() -> [u8; 3] {
    // PCR 11 lives in byte 1, bit 3.
    [0x00, 0x08, 0x00]
}

/// Encodes `TPM2_PCR_Read` for SHA-256 bank PCR 11.
pub fn encode_pcr11_read() -> Vec<u8> {
    let mut body = Vec::with_capacity(18);
    push_u32(&mut body, TPM_CC_PCR_READ);
    push_u32(&mut body, 1); // TPML_PCR_SELECTION.count
    push_u16(&mut body, TPM_ALG_SHA256);
    body.push(3); // sizeofSelect
    body.extend_from_slice(&pcr11_select());
    finish_command(TPM_ST_NO_SESSIONS, &body)
}

/// Encodes `TPM2_PCR_Extend` for SHA-256 bank PCR 11 with an empty password session.
pub fn encode_pcr11_extend(digest: &[u8; SHA256_LEN]) -> Vec<u8> {
    let mut body = Vec::with_capacity(64);
    push_u32(&mut body, TPM_CC_PCR_EXTEND);
    push_u32(&mut body, PCR11_INDEX);
    push_pw_auth(&mut body);
    push_u32(&mut body, 1); // TPML_DIGEST_VALUES.count
    push_u16(&mut body, TPM_ALG_SHA256);
    body.extend_from_slice(digest);
    finish_command(TPM_ST_SESSIONS, &body)
}

/// Encodes `TPM2_NV_DefineSpace` for an 8-byte owner/auth counter index.
pub fn encode_nv_define_counter(nv_index: u32) -> Vec<u8> {
    let mut public = Vec::with_capacity(14);
    push_u32(&mut public, nv_index);
    push_u16(&mut public, TPM_ALG_SHA256);
    push_u32(&mut public, NV_COUNTER_ATTRS);
    push_u16(&mut public, 0); // empty authPolicy
    push_u16(&mut public, NV_COUNTER_LEN as u16);
    let mut body = Vec::with_capacity(48);
    push_u32(&mut body, TPM_CC_NV_DEFINE_SPACE);
    push_u32(&mut body, TPM_RH_OWNER);
    push_pw_auth(&mut body);
    push_u16(&mut body, 0); // empty NV auth
    push_u16(&mut body, public.len() as u16);
    body.extend_from_slice(&public);
    finish_command(TPM_ST_SESSIONS, &body)
}

/// Encodes `TPM2_NV_Increment` authorized by the NV index password.
pub fn encode_nv_increment(nv_index: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    push_u32(&mut body, TPM_CC_NV_INCREMENT);
    push_u32(&mut body, nv_index);
    push_u32(&mut body, nv_index);
    push_pw_auth(&mut body);
    finish_command(TPM_ST_SESSIONS, &body)
}

/// Encodes `TPM2_NV_Read` of the 8-byte counter authorized by the NV index password.
pub fn encode_nv_read_counter(nv_index: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(36);
    push_u32(&mut body, TPM_CC_NV_READ);
    push_u32(&mut body, nv_index);
    push_u32(&mut body, nv_index);
    push_pw_auth(&mut body);
    push_u16(&mut body, NV_COUNTER_LEN as u16);
    push_u16(&mut body, 0);
    finish_command(TPM_ST_SESSIONS, &body)
}

/// Encodes `TPM2_NV_UndefineSpace` for the owner hierarchy.
pub fn encode_nv_undefine(nv_index: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    push_u32(&mut body, TPM_CC_NV_UNDEFINE_SPACE);
    push_u32(&mut body, TPM_RH_OWNER);
    push_u32(&mut body, nv_index);
    push_pw_auth(&mut body);
    finish_command(TPM_ST_SESSIONS, &body)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, Tpm2Error> {
    let slice = bytes.get(offset..offset + 2).ok_or(Tpm2Error::Truncated)?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, Tpm2Error> {
    let slice = bytes.get(offset..offset + 4).ok_or(Tpm2Error::Truncated)?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Parses a TPM response header and returns `(tag, size, rc)`.
pub fn parse_response_header(bytes: &[u8]) -> Result<(u16, u32, u32), Tpm2Error> {
    if bytes.len() < 10 {
        return Err(Tpm2Error::Truncated);
    }
    let tag = read_u16(bytes, 0)?;
    let size = read_u32(bytes, 2)?;
    let rc = read_u32(bytes, 6)?;
    if size < 10 || size as usize > MAX_TPM_RESPONSE {
        return Err(Tpm2Error::Oversized);
    }
    if bytes.len() < size as usize {
        return Err(Tpm2Error::Truncated);
    }
    if rc != 0 {
        return Err(Tpm2Error::TpmRc(rc));
    }
    if tag != TPM_ST_NO_SESSIONS && tag != TPM_ST_SESSIONS {
        return Err(Tpm2Error::BadTag);
    }
    Ok((tag, size, rc))
}

/// Extracts the first SHA-256 PCR digest from a `TPM2_PCR_Read` response.
pub fn parse_pcr11_read(bytes: &[u8]) -> Result<[u8; SHA256_LEN], Tpm2Error> {
    let (_tag, size, _rc) = parse_response_header(bytes)?;
    let body = bytes.get(10..size as usize).ok_or(Tpm2Error::Truncated)?;
    // pcrUpdateCounter (4) + TPML_PCR_SELECTION + TPML_DIGEST
    if body.len() < 4 + 4 + 2 + 1 + 3 + 4 + 2 + SHA256_LEN {
        return Err(Tpm2Error::Truncated);
    }
    let digest_count_off = {
        let sel_count = read_u32(body, 4)?;
        let mut off = 8usize;
        for _ in 0..sel_count {
            let sizeof_select = *body.get(off + 2).ok_or(Tpm2Error::Truncated)? as usize;
            off = off
                .checked_add(3 + sizeof_select)
                .ok_or(Tpm2Error::Truncated)?;
        }
        off
    };
    let digest_count = read_u32(body, digest_count_off)?;
    if digest_count == 0 {
        return Err(Tpm2Error::ShortDigest);
    }
    let digest_size_off = digest_count_off + 4;
    let digest_size = read_u16(body, digest_size_off)? as usize;
    if digest_size != SHA256_LEN {
        return Err(Tpm2Error::ShortDigest);
    }
    let start = digest_size_off + 2;
    let slice = body
        .get(start..start + SHA256_LEN)
        .ok_or(Tpm2Error::Truncated)?;
    let mut out = [0u8; SHA256_LEN];
    out.copy_from_slice(slice);
    Ok(out)
}

/// Extracts the big-endian `u64` counter from a `TPM2_NV_Read` response.
pub fn parse_nv_counter_read(bytes: &[u8]) -> Result<u64, Tpm2Error> {
    let (tag, size, _rc) = parse_response_header(bytes)?;
    let mut body = bytes.get(10..size as usize).ok_or(Tpm2Error::Truncated)?;
    if tag == TPM_ST_SESSIONS {
        let param_size = read_u32(body, 0)? as usize;
        body = body.get(4..).ok_or(Tpm2Error::Truncated)?;
        if param_size < 2 + NV_COUNTER_LEN {
            return Err(Tpm2Error::ShortDigest);
        }
    }
    let len = read_u16(body, 0)? as usize;
    if len != NV_COUNTER_LEN {
        return Err(Tpm2Error::ShortDigest);
    }
    let data = body
        .get(2..2 + NV_COUNTER_LEN)
        .ok_or(Tpm2Error::Truncated)?;
    Ok(u64::from_be_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]))
}

/// Extracts random bytes from a `TPM2_GetRandom` response.
pub fn parse_getrandom(bytes: &[u8], expect: usize) -> Result<Vec<u8>, Tpm2Error> {
    let (_tag, size, _rc) = parse_response_header(bytes)?;
    let body = bytes.get(10..size as usize).ok_or(Tpm2Error::Truncated)?;
    if body.len() < 2 {
        return Err(Tpm2Error::Truncated);
    }
    let len = read_u16(body, 0)? as usize;
    if len < expect {
        return Err(Tpm2Error::ShortDigest);
    }
    let data = body.get(2..2 + len).ok_or(Tpm2Error::Truncated)?;
    Ok(data[..expect].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_startup_and_pcr11_select() {
        let startup = encode_startup_clear();
        assert_eq!(&startup[0..2], &TPM_ST_NO_SESSIONS.to_be_bytes());
        assert_eq!(&startup[2..6], &(startup.len() as u32).to_be_bytes());
        assert_eq!(&startup[6..10], &TPM_CC_STARTUP.to_be_bytes());
        let random = encode_getrandom(16);
        assert_eq!(random.len(), 12);
        assert_eq!(&random[2..6], &12u32.to_be_bytes());
        let read = encode_pcr11_read();
        assert!(read.windows(3).any(|w| w == [0x00, 0x08, 0x00]));
        let extend = encode_pcr11_extend(&[0x11; 32]);
        assert_eq!(&extend[0..2], &TPM_ST_SESSIONS.to_be_bytes());
        assert_eq!(&extend[6..10], &TPM_CC_PCR_EXTEND.to_be_bytes());
        let define = encode_nv_define_counter(NV_COUNTER_INDEX);
        assert_eq!(&define[6..10], &TPM_CC_NV_DEFINE_SPACE.to_be_bytes());
        let increment = encode_nv_increment(NV_COUNTER_INDEX);
        assert_eq!(&increment[6..10], &TPM_CC_NV_INCREMENT.to_be_bytes());
        let read = encode_nv_read_counter(NV_COUNTER_INDEX);
        assert_eq!(&read[6..10], &TPM_CC_NV_READ.to_be_bytes());
        let undefine = encode_nv_undefine(NV_COUNTER_INDEX);
        assert_eq!(&undefine[6..10], &TPM_CC_NV_UNDEFINE_SPACE.to_be_bytes());
    }

    #[test]
    fn parses_session_nv_counter_read() {
        let mut resp = vec![0u8; 29];
        resp[0..2].copy_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
        resp[2..6].copy_from_slice(&29u32.to_be_bytes());
        resp[10..14].copy_from_slice(&10u32.to_be_bytes());
        resp[14..16].copy_from_slice(&8u16.to_be_bytes());
        resp[16..24].copy_from_slice(&2u64.to_be_bytes());
        assert_eq!(parse_nv_counter_read(&resp), Ok(2));
    }

    #[test]
    fn rejects_nonzero_rc_and_truncated_header() {
        assert_eq!(parse_response_header(&[0u8; 4]), Err(Tpm2Error::Truncated));
        let mut bad = vec![0u8; 10];
        bad[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        bad[2..6].copy_from_slice(&10u32.to_be_bytes());
        bad[6..10].copy_from_slice(&0x0000_0101u32.to_be_bytes());
        assert_eq!(parse_response_header(&bad), Err(Tpm2Error::TpmRc(0x101)));
    }
}
