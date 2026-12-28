//! Pure-Rust Linux `LUKS2` `4096`-byte binary header and policy verifier (`MN-1`).

use crate::sha256::{ct_eq_32, sha256};

/// Primary `LUKS2` on-disk magic bytes (`"LUKS\xba\xbe"`).
pub const LUKS2_MAGIC_PRIMARY: [u8; 6] = *b"LUKS\xba\xbe";

/// Secondary `LUKS2` on-disk magic bytes (`"SKUL\xba\xbe"`).
pub const LUKS2_MAGIC_SECONDARY: [u8; 6] = *b"SKUL\xba\xbe";

/// Supported `LUKS2` binary header format version.
pub const LUKS2_VERSION: u16 = 2;

/// Fixed byte width of the `LUKS2` binary header area.
pub const LUKS2_BINARY_HEADER_BYTES: usize = 4_096;

/// Default total `LUKS2` header size (binary header + JSON area).
pub const LUKS2_DEFAULT_HDR_SIZE: u64 = 16_384;

/// Minimum permitted `LUKS2` header size (`16 KiB`).
pub const LUKS2_MIN_HDR_SIZE: u64 = 16_384;

/// Maximum permitted `LUKS2` header size (`4 MiB`).
pub const LUKS2_MAX_HDR_SIZE: u64 = 4_194_304;

/// Byte offset of the `64`-byte checksum field inside the binary header.
pub const LUKS2_CSUM_OFFSET: usize = 448;

/// Byte width of the checksum field inside the binary header.
pub const LUKS2_CSUM_BYTES: usize = 64;

/// Mandatory sector size for Mandrh `STATE` volumes (`4 KiB`).
pub const LUKS2_REQUIRED_SECTOR_SIZE: u32 = 4_096;

/// Minimum key width for `aes-xts-plain64` (`512` bits = two `256`-bit keys).
pub const LUKS2_MIN_KEY_BITS: u32 = 512;

/// Minimum `Argon2id` memory cost in `KiB` (`64 MiB`).
pub const LUKS2_MIN_ARGON2_MEMORY_KIB: u32 = 65_536;

/// Minimum `Argon2id` iteration count.
pub const LUKS2_MIN_ARGON2_TIME: u32 = 3;

/// Minimum `Argon2id` parallelism factor.
pub const LUKS2_MIN_ARGON2_PARALLEL: u32 = 1;

const MANDRH_CIPHER: &str = "aes-xts-plain64";
const MANDRH_INTEGRITY: &str = "hmac(sha256)";
const MANDRH_KDF: &str = "argon2id";
const CSUM_ALG_SHA256: &str = "sha256";

/// Identifies either the primary or secondary redundant `LUKS2` header copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Luks2HeaderSlot {
    Primary,
    Secondary,
}

/// Typed errors emitted by `LUKS2` header encoding, parsing, and recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Luks2Error {
    TruncatedHeader,
    InvalidMagic,
    UnsupportedVersion,
    InvalidHeaderSize,
    InvalidSeqId,
    InvalidHeaderOffset,
    UnsupportedChecksumAlg,
    ZeroSalt,
    InvalidUuid,
    InvalidLabel,
    NonZeroReserved,
    ChecksumMismatch,
    InvalidJsonMetadata,
    WeakCipherOrIntegrity,
    WeakSectorSize,
    WeakKdf,
    BothHeadersCorrupt,
    SeqIdRollback,
    UuidMismatch,
}

/// Security-critical subset of `LUKS2` JSON metadata enforced for Mandrh `STATE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2MetadataPolicy {
    pub cipher: String,
    pub integrity: String,
    pub key_size_bits: u32,
    pub sector_size: u32,
    pub kdf_type: String,
    pub argon2_memory_kib: u32,
    pub argon2_time: u32,
    pub argon2_parallel: u32,
    pub tpm2_token_bound: bool,
}

impl Luks2MetadataPolicy {
    /// Returns the normative hardened `LUKS2` profile for Mandrh `STATE`.
    pub fn mandrh_state_default() -> Self {
        Self {
            cipher: MANDRH_CIPHER.to_owned(),
            integrity: MANDRH_INTEGRITY.to_owned(),
            key_size_bits: LUKS2_MIN_KEY_BITS,
            sector_size: LUKS2_REQUIRED_SECTOR_SIZE,
            kdf_type: MANDRH_KDF.to_owned(),
            argon2_memory_kib: LUKS2_MIN_ARGON2_MEMORY_KIB,
            argon2_time: LUKS2_MIN_ARGON2_TIME,
            argon2_parallel: LUKS2_MIN_ARGON2_PARALLEL,
            tpm2_token_bound: true,
        }
    }

    /// Rejects weak ciphers, missing AEAD/integrity, `512 B` sectors, and weak KDFs.
    pub fn validate(&self) -> Result<(), Luks2Error> {
        if self.cipher != MANDRH_CIPHER
            || self.integrity != MANDRH_INTEGRITY
            || self.key_size_bits < LUKS2_MIN_KEY_BITS
        {
            return Err(Luks2Error::WeakCipherOrIntegrity);
        }
        if self.sector_size != LUKS2_REQUIRED_SECTOR_SIZE {
            return Err(Luks2Error::WeakSectorSize);
        }
        if self.kdf_type != MANDRH_KDF
            || self.argon2_memory_kib < LUKS2_MIN_ARGON2_MEMORY_KIB
            || self.argon2_time < LUKS2_MIN_ARGON2_TIME
            || self.argon2_parallel < LUKS2_MIN_ARGON2_PARALLEL
        {
            return Err(Luks2Error::WeakKdf);
        }
        Ok(())
    }

    /// Serializes the metadata policy into canonical single-line JSON.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"cipher\":\"{}\",\"integrity\":\"{}\",\"key_size_bits\":{},\"sector_size\":{},\"kdf_type\":\"{}\",\"argon2_memory_kib\":{},\"argon2_time\":{},\"argon2_parallel\":{},\"tpm2_token_bound\":{}}}",
            self.cipher,
            self.integrity,
            self.key_size_bits,
            self.sector_size,
            self.kdf_type,
            self.argon2_memory_kib,
            self.argon2_time,
            self.argon2_parallel,
            self.tpm2_token_bound
        )
    }

    /// Parses the canonical single-line JSON metadata block strictly.
    pub fn from_json(raw: &str) -> Result<Self, Luks2Error> {
        let trimmed = raw.trim();
        let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
            return Err(Luks2Error::InvalidJsonMetadata);
        };
        let mut cipher = None;
        let mut integrity = None;
        let mut key_size_bits = None;
        let mut sector_size = None;
        let mut kdf_type = None;
        let mut argon2_memory_kib = None;
        let mut argon2_time = None;
        let mut argon2_parallel = None;
        let mut tpm2_token_bound = None;

        for pair in inner.split(',') {
            let Some((k_raw, v_raw)) = pair.split_once(':') else {
                return Err(Luks2Error::InvalidJsonMetadata);
            };
            let key = parse_json_str(k_raw.trim())?;
            let val = v_raw.trim();
            match key {
                "cipher" => cipher = Some(parse_json_str(val)?.to_owned()),
                "integrity" => integrity = Some(parse_json_str(val)?.to_owned()),
                "key_size_bits" => {
                    key_size_bits = Some(
                        val.parse::<u32>()
                            .map_err(|_| Luks2Error::InvalidJsonMetadata)?,
                    );
                }
                "sector_size" => {
                    sector_size = Some(
                        val.parse::<u32>()
                            .map_err(|_| Luks2Error::InvalidJsonMetadata)?,
                    );
                }
                "kdf_type" => kdf_type = Some(parse_json_str(val)?.to_owned()),
                "argon2_memory_kib" => {
                    argon2_memory_kib = Some(
                        val.parse::<u32>()
                            .map_err(|_| Luks2Error::InvalidJsonMetadata)?,
                    );
                }
                "argon2_time" => {
                    argon2_time = Some(
                        val.parse::<u32>()
                            .map_err(|_| Luks2Error::InvalidJsonMetadata)?,
                    );
                }
                "argon2_parallel" => {
                    argon2_parallel = Some(
                        val.parse::<u32>()
                            .map_err(|_| Luks2Error::InvalidJsonMetadata)?,
                    );
                }
                "tpm2_token_bound" => {
                    tpm2_token_bound = Some(match val {
                        "true" => true,
                        "false" => false,
                        _ => return Err(Luks2Error::InvalidJsonMetadata),
                    });
                }
                _ => return Err(Luks2Error::InvalidJsonMetadata),
            }
        }

        let policy = Self {
            cipher: cipher.ok_or(Luks2Error::InvalidJsonMetadata)?,
            integrity: integrity.ok_or(Luks2Error::InvalidJsonMetadata)?,
            key_size_bits: key_size_bits.ok_or(Luks2Error::InvalidJsonMetadata)?,
            sector_size: sector_size.ok_or(Luks2Error::InvalidJsonMetadata)?,
            kdf_type: kdf_type.ok_or(Luks2Error::InvalidJsonMetadata)?,
            argon2_memory_kib: argon2_memory_kib.ok_or(Luks2Error::InvalidJsonMetadata)?,
            argon2_time: argon2_time.ok_or(Luks2Error::InvalidJsonMetadata)?,
            argon2_parallel: argon2_parallel.ok_or(Luks2Error::InvalidJsonMetadata)?,
            tpm2_token_bound: tpm2_token_bound.ok_or(Luks2Error::InvalidJsonMetadata)?,
        };
        policy.validate()?;
        Ok(policy)
    }
}

fn parse_json_str(raw: &str) -> Result<&str, Luks2Error> {
    let Some(s) = raw.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
        return Err(Luks2Error::InvalidJsonMetadata);
    };
    if s.contains('"') || s.contains('\\') || s.chars().any(char::is_control) {
        return Err(Luks2Error::InvalidJsonMetadata);
    }
    Ok(s)
}

fn is_valid_hdr_size(size: u64) -> bool {
    (LUKS2_MIN_HDR_SIZE..=LUKS2_MAX_HDR_SIZE).contains(&size) && size.is_power_of_two()
}

fn is_valid_uuid(uuid: &str) -> bool {
    let bytes = uuid.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_dash = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash {
            if b != b'-' {
                return false;
            }
        } else if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return false;
        }
    }
    true
}

fn is_valid_label(label: &str, max_bytes: usize) -> bool {
    label.len() <= max_bytes && label.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

fn write_nul_padded(dst: &mut [u8], value: &str) {
    let raw = value.as_bytes();
    let len = raw.len().min(dst.len());
    dst[..len].copy_from_slice(&raw[..len]);
}

fn read_nul_padded(src: &[u8]) -> Result<&str, Luks2Error> {
    let end = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    if src[end..].iter().any(|&b| b != 0) {
        return Err(Luks2Error::NonZeroReserved);
    }
    core::str::from_utf8(&src[..end]).map_err(|_| Luks2Error::InvalidLabel)
}

/// Decoded `LUKS2` binary header paired with validated JSON metadata policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2Header {
    pub slot: Luks2HeaderSlot,
    pub hdr_size: u64,
    pub seqid: u64,
    pub label: String,
    pub salt: [u8; 64],
    pub uuid: String,
    pub subsystem: String,
    pub metadata: Luks2MetadataPolicy,
}

impl Luks2Header {
    /// Encodes a validated `LUKS2` header with `SHA-256` checksum over the full buffer.
    pub fn encode(&self) -> Result<Vec<u8>, Luks2Error> {
        if !is_valid_hdr_size(self.hdr_size) {
            return Err(Luks2Error::InvalidHeaderSize);
        }
        if self.seqid == 0 {
            return Err(Luks2Error::InvalidSeqId);
        }
        if self.salt.iter().all(|&b| b == 0) {
            return Err(Luks2Error::ZeroSalt);
        }
        if !is_valid_uuid(&self.uuid) {
            return Err(Luks2Error::InvalidUuid);
        }
        if !is_valid_label(&self.label, 47) || !is_valid_label(&self.subsystem, 47) {
            return Err(Luks2Error::InvalidLabel);
        }
        self.metadata.validate()?;

        let total = usize::try_from(self.hdr_size).map_err(|_| Luks2Error::InvalidHeaderSize)?;
        let json = self.metadata.to_json();
        let json_bytes = json.as_bytes();
        if LUKS2_BINARY_HEADER_BYTES.saturating_add(json_bytes.len()) >= total {
            return Err(Luks2Error::InvalidJsonMetadata);
        }

        let mut buf = vec![0u8; total];
        let magic = match self.slot {
            Luks2HeaderSlot::Primary => LUKS2_MAGIC_PRIMARY,
            Luks2HeaderSlot::Secondary => LUKS2_MAGIC_SECONDARY,
        };
        let hdr_offset = match self.slot {
            Luks2HeaderSlot::Primary => 0u64,
            Luks2HeaderSlot::Secondary => self.hdr_size,
        };
        buf[0..6].copy_from_slice(&magic);
        buf[6..8].copy_from_slice(&LUKS2_VERSION.to_be_bytes());
        buf[8..16].copy_from_slice(&self.hdr_size.to_be_bytes());
        buf[16..24].copy_from_slice(&self.seqid.to_be_bytes());
        write_nul_padded(&mut buf[24..72], &self.label);
        write_nul_padded(&mut buf[72..104], CSUM_ALG_SHA256);
        buf[104..168].copy_from_slice(&self.salt);
        write_nul_padded(&mut buf[168..208], &self.uuid);
        write_nul_padded(&mut buf[208..256], &self.subsystem);
        buf[256..264].copy_from_slice(&hdr_offset.to_be_bytes());

        let meta_end = LUKS2_BINARY_HEADER_BYTES + json_bytes.len();
        buf[LUKS2_BINARY_HEADER_BYTES..meta_end].copy_from_slice(json_bytes);

        let digest = sha256(&buf);
        buf[LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET + 32].copy_from_slice(&digest);
        Ok(buf)
    }

    /// Parses and strictly verifies a `LUKS2` header copy against `expected_slot`.
    pub fn decode(bytes: &[u8], expected_slot: Luks2HeaderSlot) -> Result<Self, Luks2Error> {
        if bytes.len() < LUKS2_MIN_HDR_SIZE as usize {
            return Err(Luks2Error::TruncatedHeader);
        }
        let expected_magic = match expected_slot {
            Luks2HeaderSlot::Primary => LUKS2_MAGIC_PRIMARY,
            Luks2HeaderSlot::Secondary => LUKS2_MAGIC_SECONDARY,
        };
        if bytes[0..6] != expected_magic {
            return Err(Luks2Error::InvalidMagic);
        }
        let version = u16::from_be_bytes([bytes[6], bytes[7]]);
        if version != LUKS2_VERSION {
            return Err(Luks2Error::UnsupportedVersion);
        }
        let hdr_size = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        if !is_valid_hdr_size(hdr_size) || hdr_size != bytes.len() as u64 {
            return Err(Luks2Error::InvalidHeaderSize);
        }
        let seqid = u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        if seqid == 0 {
            return Err(Luks2Error::InvalidSeqId);
        }
        let label = read_nul_padded(&bytes[24..72])?;
        if !is_valid_label(label, 47) {
            return Err(Luks2Error::InvalidLabel);
        }
        let csum_alg = read_nul_padded(&bytes[72..104])?;
        if csum_alg != CSUM_ALG_SHA256 {
            return Err(Luks2Error::UnsupportedChecksumAlg);
        }
        let mut salt = [0u8; 64];
        salt.copy_from_slice(&bytes[104..168]);
        if salt.iter().all(|&b| b == 0) {
            return Err(Luks2Error::ZeroSalt);
        }
        let uuid = read_nul_padded(&bytes[168..208])?;
        if !is_valid_uuid(uuid) {
            return Err(Luks2Error::InvalidUuid);
        }
        let subsystem = read_nul_padded(&bytes[208..256])?;
        if !is_valid_label(subsystem, 47) {
            return Err(Luks2Error::InvalidLabel);
        }
        let hdr_offset = u64::from_be_bytes([
            bytes[256], bytes[257], bytes[258], bytes[259], bytes[260], bytes[261], bytes[262],
            bytes[263],
        ]);
        let expected_offset = match expected_slot {
            Luks2HeaderSlot::Primary => 0,
            Luks2HeaderSlot::Secondary => hdr_size,
        };
        if hdr_offset != expected_offset {
            return Err(Luks2Error::InvalidHeaderOffset);
        }
        if bytes[264..LUKS2_CSUM_OFFSET].iter().any(|&b| b != 0)
            || bytes[LUKS2_CSUM_OFFSET + 32..LUKS2_CSUM_OFFSET + LUKS2_CSUM_BYTES]
                .iter()
                .any(|&b| b != 0)
            || bytes[LUKS2_CSUM_OFFSET + LUKS2_CSUM_BYTES..LUKS2_BINARY_HEADER_BYTES]
                .iter()
                .any(|&b| b != 0)
        {
            return Err(Luks2Error::NonZeroReserved);
        }

        let mut stored_csum = [0u8; 32];
        stored_csum.copy_from_slice(&bytes[LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET + 32]);
        let mut copy = bytes.to_vec();
        copy[LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET + LUKS2_CSUM_BYTES].fill(0);
        let computed = sha256(&copy);
        if !ct_eq_32(&stored_csum, &computed) {
            return Err(Luks2Error::ChecksumMismatch);
        }

        let json_raw = read_nul_padded(&bytes[LUKS2_BINARY_HEADER_BYTES..])?;
        let metadata = Luks2MetadataPolicy::from_json(json_raw)?;

        Ok(Self {
            slot: expected_slot,
            hdr_size,
            seqid,
            label: label.to_owned(),
            salt,
            uuid: uuid.to_owned(),
            subsystem: subsystem.to_owned(),
            metadata,
        })
    }
}

/// Selects the highest-`seqid` valid header across primary/secondary copies with rollback checks.
pub fn select_authoritative_header(
    primary_bytes: &[u8],
    secondary_bytes: &[u8],
    min_seqid: u64,
) -> Result<Luks2Header, Luks2Error> {
    let primary = Luks2Header::decode(primary_bytes, Luks2HeaderSlot::Primary).ok();
    let secondary = Luks2Header::decode(secondary_bytes, Luks2HeaderSlot::Secondary).ok();
    let selected = match (primary, secondary) {
        (Some(p), Some(s)) => {
            if p.uuid != s.uuid {
                return Err(Luks2Error::UuidMismatch);
            }
            if s.seqid > p.seqid { s } else { p }
        }
        (Some(p), None) => p,
        (None, Some(s)) => s,
        (None, None) => return Err(Luks2Error::BothHeadersCorrupt),
    };
    if selected.seqid < min_seqid {
        return Err(Luks2Error::SeqIdRollback);
    }
    Ok(selected)
}

/// Conformance report emitted by `mn luks-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Luks2HeaderReport {
    pub encode_decode_and_sha256_csum_ok: bool,
    pub single_bit_tamper_and_reserved_bytes_rejected: bool,
    pub weak_cipher_sector_and_kdf_rejected: bool,
    pub dual_header_torn_write_recovery_ok: bool,
    pub seqid_rollback_and_uuid_mismatch_rejected: bool,
    pub all_passed: bool,
}

fn sample_header(slot: Luks2HeaderSlot, seqid: u64) -> Luks2Header {
    Luks2Header {
        slot,
        hdr_size: LUKS2_DEFAULT_HDR_SIZE,
        seqid,
        label: "MANDRH-STATE".to_owned(),
        salt: [0xA5u8; 64],
        uuid: "12345678-1234-4123-8123-123456789abc".to_owned(),
        subsystem: "mandrh-init".to_owned(),
        metadata: Luks2MetadataPolicy::mandrh_state_default(),
    }
}

/// Runs the deterministic `LUKS2` header and torn-write recovery conformance suite.
pub fn run_luks2_header_conformance() -> Result<Luks2HeaderReport, Luks2Error> {
    let p_hdr = sample_header(Luks2HeaderSlot::Primary, 5);
    let s_hdr = sample_header(Luks2HeaderSlot::Secondary, 6);
    let p_bytes = p_hdr.encode()?;
    let s_bytes = s_hdr.encode()?;
    let encode_decode_and_sha256_csum_ok = Luks2Header::decode(&p_bytes, Luks2HeaderSlot::Primary)?
        == p_hdr
        && Luks2Header::decode(&s_bytes, Luks2HeaderSlot::Secondary)? == s_hdr;

    let mut tampered = p_bytes.clone();
    tampered[LUKS2_BINARY_HEADER_BYTES + 10] ^= 0x01;
    let mut bad_res = p_bytes.clone();
    bad_res[300] = 1;
    let single_bit_tamper_and_reserved_bytes_rejected =
        Luks2Header::decode(&tampered, Luks2HeaderSlot::Primary)
            == Err(Luks2Error::ChecksumMismatch)
            && Luks2Header::decode(&bad_res, Luks2HeaderSlot::Primary)
                == Err(Luks2Error::NonZeroReserved);

    let weak_cipher = Luks2MetadataPolicy {
        integrity: "none".to_owned(),
        ..Luks2MetadataPolicy::mandrh_state_default()
    };
    let weak_sector = Luks2MetadataPolicy {
        sector_size: 512,
        ..Luks2MetadataPolicy::mandrh_state_default()
    };
    let weak_kdf = Luks2MetadataPolicy {
        kdf_type: "pbkdf2".to_owned(),
        ..Luks2MetadataPolicy::mandrh_state_default()
    };
    let weak_cipher_sector_and_kdf_rejected = weak_cipher.validate()
        == Err(Luks2Error::WeakCipherOrIntegrity)
        && weak_sector.validate() == Err(Luks2Error::WeakSectorSize)
        && weak_kdf.validate() == Err(Luks2Error::WeakKdf);

    let rec_from_sec = select_authoritative_header(&tampered, &s_bytes, 5)?;
    let mut bad_sec = s_bytes.clone();
    bad_sec[0] = b'X';
    let rec_from_pri = select_authoritative_header(&p_bytes, &bad_sec, 5)?;
    let both_bad = select_authoritative_header(&tampered, &bad_sec, 5);
    let dual_header_torn_write_recovery_ok = rec_from_sec.slot == Luks2HeaderSlot::Secondary
        && rec_from_sec.seqid == 6
        && rec_from_pri.slot == Luks2HeaderSlot::Primary
        && rec_from_pri.seqid == 5
        && both_bad == Err(Luks2Error::BothHeadersCorrupt);

    let rollback = select_authoritative_header(&p_bytes, &s_bytes, 7);
    let mut other_uuid_hdr = s_hdr;
    other_uuid_hdr.uuid = "87654321-4321-4321-8321-cba987654321".to_owned();
    let other_uuid_bytes = other_uuid_hdr.encode()?;
    let mismatch = select_authoritative_header(&p_bytes, &other_uuid_bytes, 1);
    let seqid_rollback_and_uuid_mismatch_rejected =
        rollback == Err(Luks2Error::SeqIdRollback) && mismatch == Err(Luks2Error::UuidMismatch);

    let all_passed = encode_decode_and_sha256_csum_ok
        && single_bit_tamper_and_reserved_bytes_rejected
        && weak_cipher_sector_and_kdf_rejected
        && dual_header_torn_write_recovery_ok
        && seqid_rollback_and_uuid_mismatch_rejected;

    Ok(Luks2HeaderReport {
        encode_decode_and_sha256_csum_ok,
        single_bit_tamper_and_reserved_bytes_rejected,
        weak_cipher_sector_and_kdf_rejected,
        dual_header_torn_write_recovery_ok,
        seqid_rollback_and_uuid_mismatch_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primary_and_secondary_round_trip() -> Result<(), Luks2Error> {
        let p = sample_header(Luks2HeaderSlot::Primary, 1);
        let s = sample_header(Luks2HeaderSlot::Secondary, 2);
        let pb = p.encode()?;
        let sb = s.encode()?;
        assert_eq!(Luks2Header::decode(&pb, Luks2HeaderSlot::Primary)?, p);
        assert_eq!(Luks2Header::decode(&sb, Luks2HeaderSlot::Secondary)?, s);
        assert_eq!(
            Luks2Header::decode(&pb, Luks2HeaderSlot::Secondary),
            Err(Luks2Error::InvalidMagic)
        );
        Ok(())
    }

    #[test]
    fn single_bit_tamper_and_reserved_bytes_rejected() -> Result<(), Luks2Error> {
        let pb = sample_header(Luks2HeaderSlot::Primary, 3).encode()?;
        let mut flipped = pb.clone();
        flipped[120] ^= 0x80;
        assert_eq!(
            Luks2Header::decode(&flipped, Luks2HeaderSlot::Primary),
            Err(Luks2Error::ChecksumMismatch)
        );
        let mut res = pb;
        res[LUKS2_CSUM_OFFSET + 40] = 0xFF;
        assert_eq!(
            Luks2Header::decode(&res, Luks2HeaderSlot::Primary),
            Err(Luks2Error::NonZeroReserved)
        );
        Ok(())
    }

    #[test]
    fn weak_cipher_sector_and_kdf_rejected() {
        let base = Luks2MetadataPolicy::mandrh_state_default();
        assert!(base.validate().is_ok());
        assert_eq!(
            (Luks2MetadataPolicy {
                key_size_bits: 256,
                ..base.clone()
            })
            .validate(),
            Err(Luks2Error::WeakCipherOrIntegrity)
        );
        assert_eq!(
            (Luks2MetadataPolicy {
                sector_size: 512,
                ..base.clone()
            })
            .validate(),
            Err(Luks2Error::WeakSectorSize)
        );
        assert_eq!(
            (Luks2MetadataPolicy {
                argon2_memory_kib: 16_384,
                ..base
            })
            .validate(),
            Err(Luks2Error::WeakKdf)
        );
    }

    #[test]
    fn torn_write_recovery_picks_surviving_or_newer_header() -> Result<(), Luks2Error> {
        let pb = sample_header(Luks2HeaderSlot::Primary, 10).encode()?;
        let sb = sample_header(Luks2HeaderSlot::Secondary, 11).encode()?;
        let picked = select_authoritative_header(&pb, &sb, 10)?;
        assert_eq!(picked.seqid, 11);

        let mut bad_p = pb.clone();
        bad_p[5] = 0;
        assert_eq!(
            select_authoritative_header(&bad_p, &sb, 10)?.slot,
            Luks2HeaderSlot::Secondary
        );
        let mut bad_s = sb;
        bad_s[5] = 0;
        assert_eq!(
            select_authoritative_header(&pb, &bad_s, 10)?.slot,
            Luks2HeaderSlot::Primary
        );
        assert_eq!(
            select_authoritative_header(&bad_p, &bad_s, 10),
            Err(Luks2Error::BothHeadersCorrupt)
        );
        Ok(())
    }

    #[test]
    fn rollback_uuid_mismatch_and_invalid_fields_rejected() -> Result<(), Luks2Error> {
        let pb = sample_header(Luks2HeaderSlot::Primary, 4).encode()?;
        let mut s_hdr = sample_header(Luks2HeaderSlot::Secondary, 5);
        s_hdr.uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_owned();
        let sb = s_hdr.encode()?;
        assert_eq!(
            select_authoritative_header(&pb, &sb, 1),
            Err(Luks2Error::UuidMismatch)
        );
        let good_s = sample_header(Luks2HeaderSlot::Secondary, 4).encode()?;
        assert_eq!(
            select_authoritative_header(&pb, &good_s, 5),
            Err(Luks2Error::SeqIdRollback)
        );
        assert_eq!(
            (Luks2Header {
                salt: [0u8; 64],
                ..sample_header(Luks2HeaderSlot::Primary, 1)
            })
            .encode(),
            Err(Luks2Error::ZeroSalt)
        );
        assert_eq!(
            (Luks2Header {
                uuid: "not-a-uuid".to_owned(),
                ..sample_header(Luks2HeaderSlot::Primary, 1)
            })
            .encode(),
            Err(Luks2Error::InvalidUuid)
        );
        Ok(())
    }

    #[test]
    fn conformance_suite_passes_end_to_end() -> Result<(), Luks2Error> {
        let report = run_luks2_header_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
