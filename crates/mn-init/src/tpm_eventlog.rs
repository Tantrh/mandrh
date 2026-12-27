//! Pure-Rust TCG TPM 2.0 Crypto-Agile (`TCG_PCR_EVENT2`) event-log codec, `SHA-256` replay
//! engine, and `PCR 11` pre-`srxd` lock ordering verifier (`MN-1.1` / `MN-1.2`).

use crate::PCR11_LOCK_SEPARATOR;
use crate::sha256::{ct_eq_32, sha256};

/// Number of PCR registers in a standard TPM 2.0 bank.
pub const TPM_PCR_COUNT: usize = 24;

/// TCG algorithm identifier for `SHA-256`.
pub const TPM_ALG_SHA256: u16 = 0x000B;

/// TCG algorithm identifier for `SHA-1` (skipped when present in multi-bank logs).
const TPM_ALG_SHA1: u16 = 0x0004;

/// TCG algorithm identifier for `SHA-384` (skipped when present in multi-bank logs).
const TPM_ALG_SHA384: u16 = 0x000C;

/// TCG algorithm identifier for `SHA-512` (skipped when present in multi-bank logs).
const TPM_ALG_SHA512: u16 = 0x000D;

/// TCG `EV_SEPARATOR` event type required on PCR `0..=7`.
pub const EV_SEPARATOR: u32 = 0x0000_0004;

/// TCG `EV_EVENT_TAG` event type used for Mandrh lifecycle markers.
pub const EV_EVENT_TAG: u32 = 0x0000_0006;

/// TCG `EV_IPL` event type for bootloader/initramfs payloads.
pub const EV_IPL: u32 = 0x0000_000D;

/// TCG `EV_EFI_BOOT_SERVICES_APPLICATION` event type for UKI binaries.
pub const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;

/// Hard upper bound on a single event's raw data payload.
pub const MAX_EVENT_DATA_BYTES: usize = 4_096;

/// Hard upper bound on events accepted in one boot event log.
pub const MAX_LOG_EVENTS: usize = 256;

/// Event-data marker emitted when `srxd` begins execution (must follow `PCR 11` lock).
pub const SRXD_START_EVENT_TAG: &[u8] = b"MN-SRXD-START-V1";

/// Typed errors emitted during `TCG_PCR_EVENT2` decoding, replay, or lock-order checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmLogError {
    MalformedLog,
    InvalidPcrIndex,
    MissingSha256Digest,
    EventTooLarge,
    TooManyEvents,
    InvalidSeparatorPayload,
    PcrBankMismatch { pcr: u8 },
    MissingCoreSeparator { pcr: u8 },
    MissingPcr11Lock,
    SrxdStartedBeforePcr11Lock,
    DuplicatePcr11Lock,
}

/// One decoded `TCG_PCR_EVENT2` entry retaining its `SHA-256` digest and event payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmEvent2 {
    pub pcr_index: u8,
    pub event_type: u32,
    pub sha256_digest: [u8; 32],
    pub event_data: Vec<u8>,
}

impl TpmEvent2 {
    /// Builds a `TpmEvent2` entry with `sha256_digest = SHA256(event_data)`.
    pub fn new_hashed(
        pcr_index: u8,
        event_type: u32,
        event_data: Vec<u8>,
    ) -> Result<Self, TpmLogError> {
        if usize::from(pcr_index) >= TPM_PCR_COUNT {
            return Err(TpmLogError::InvalidPcrIndex);
        }
        if event_data.len() > MAX_EVENT_DATA_BYTES {
            return Err(TpmLogError::EventTooLarge);
        }
        let sha256_digest = sha256(&event_data);
        Ok(Self {
            pcr_index,
            event_type,
            sha256_digest,
            event_data,
        })
    }
}

/// Replayed 24-register `SHA-256` TPM 2.0 PCR bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcrBank {
    pub values: [[u8; 32]; TPM_PCR_COUNT],
}

impl Default for PcrBank {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl PcrBank {
    /// Creates an all-zero PCR bank matching initial hardware reset state.
    pub const fn zeroed() -> Self {
        Self {
            values: [[0u8; 32]; TPM_PCR_COUNT],
        }
    }
}

fn extend_digest(current: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(current);
    combined[32..].copy_from_slice(digest);
    sha256(&combined)
}

fn digest_len_for_alg(alg_id: u16) -> Option<usize> {
    match alg_id {
        TPM_ALG_SHA1 => Some(20),
        TPM_ALG_SHA256 => Some(32),
        TPM_ALG_SHA384 => Some(48),
        TPM_ALG_SHA512 => Some(64),
        _ => None,
    }
}

fn read_u16_le(bytes: &[u8], offset: &mut usize) -> Result<u16, TpmLogError> {
    let end = offset.checked_add(2).ok_or(TpmLogError::MalformedLog)?;
    let slice = bytes.get(*offset..end).ok_or(TpmLogError::MalformedLog)?;
    *offset = end;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: &mut usize) -> Result<u32, TpmLogError> {
    let end = offset.checked_add(4).ok_or(TpmLogError::MalformedLog)?;
    let slice = bytes.get(*offset..end).ok_or(TpmLogError::MalformedLog)?;
    *offset = end;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Encodes `events` as canonical single-bank (`SHA-256`) binary `TCG_PCR_EVENT2` frames.
pub fn encode_event_log(events: &[TpmEvent2]) -> Result<Vec<u8>, TpmLogError> {
    if events.len() > MAX_LOG_EVENTS {
        return Err(TpmLogError::TooManyEvents);
    }
    let mut out = Vec::new();
    for ev in events {
        if usize::from(ev.pcr_index) >= TPM_PCR_COUNT {
            return Err(TpmLogError::InvalidPcrIndex);
        }
        if ev.event_data.len() > MAX_EVENT_DATA_BYTES {
            return Err(TpmLogError::EventTooLarge);
        }
        out.extend_from_slice(&u32::from(ev.pcr_index).to_le_bytes());
        out.extend_from_slice(&ev.event_type.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // digest_count = 1
        out.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
        out.extend_from_slice(&ev.sha256_digest);
        out.extend_from_slice(&(ev.event_data.len() as u32).to_le_bytes());
        out.extend_from_slice(&ev.event_data);
    }
    Ok(out)
}

/// Decodes binary `TCG_PCR_EVENT2` frames, extracting `SHA-256` digests and skipping known
/// secondary fixed-width digest banks while failing closed on unknown algorithms or truncation.
pub fn decode_event_log(bytes: &[u8]) -> Result<Vec<TpmEvent2>, TpmLogError> {
    let mut offset = 0usize;
    let mut events = Vec::new();
    while offset < bytes.len() {
        if events.len() >= MAX_LOG_EVENTS {
            return Err(TpmLogError::TooManyEvents);
        }
        let pcr_u32 = read_u32_le(bytes, &mut offset)?;
        if pcr_u32 >= TPM_PCR_COUNT as u32 {
            return Err(TpmLogError::InvalidPcrIndex);
        }
        let pcr_index = pcr_u32 as u8;
        let event_type = read_u32_le(bytes, &mut offset)?;
        let digest_count = read_u32_le(bytes, &mut offset)?;
        if digest_count == 0 {
            return Err(TpmLogError::MissingSha256Digest);
        }

        let mut sha256_digest: Option<[u8; 32]> = None;
        for _ in 0..digest_count {
            let alg_id = read_u16_le(bytes, &mut offset)?;
            let dlen = digest_len_for_alg(alg_id).ok_or(TpmLogError::MalformedLog)?;
            let end = offset.checked_add(dlen).ok_or(TpmLogError::MalformedLog)?;
            let digest_slice = bytes.get(offset..end).ok_or(TpmLogError::MalformedLog)?;
            offset = end;
            if alg_id == TPM_ALG_SHA256 {
                let mut d = [0u8; 32];
                d.copy_from_slice(digest_slice);
                sha256_digest = Some(d);
            }
        }
        let sha256_digest = sha256_digest.ok_or(TpmLogError::MissingSha256Digest)?;

        let event_size_u32 = read_u32_le(bytes, &mut offset)?;
        let event_size = usize::try_from(event_size_u32).map_err(|_| TpmLogError::EventTooLarge)?;
        if event_size > MAX_EVENT_DATA_BYTES {
            return Err(TpmLogError::EventTooLarge);
        }
        let end = offset
            .checked_add(event_size)
            .ok_or(TpmLogError::MalformedLog)?;
        let data_slice = bytes.get(offset..end).ok_or(TpmLogError::MalformedLog)?;
        offset = end;

        events.push(TpmEvent2 {
            pcr_index,
            event_type,
            sha256_digest,
            event_data: data_slice.to_vec(),
        });
    }
    Ok(events)
}

/// Replays `events` into a fresh zeroed `SHA-256` [`PcrBank`] using raw `SHA256(old || digest)`.
pub fn replay_event_log(events: &[TpmEvent2]) -> Result<PcrBank, TpmLogError> {
    if events.len() > MAX_LOG_EVENTS {
        return Err(TpmLogError::TooManyEvents);
    }
    let mut bank = PcrBank::zeroed();
    for ev in events {
        let idx = usize::from(ev.pcr_index);
        if idx >= TPM_PCR_COUNT {
            return Err(TpmLogError::InvalidPcrIndex);
        }
        if ev.event_data.len() > MAX_EVENT_DATA_BYTES {
            return Err(TpmLogError::EventTooLarge);
        }
        bank.values[idx] = extend_digest(&bank.values[idx], &ev.sha256_digest);
    }
    Ok(bank)
}

/// Replays and verifies separator hygiene, mandatory `PCR 11` lock before `srxd`, and expected
/// quote PCR registers in constant time.
pub fn verify_boot_event_log(
    events: &[TpmEvent2],
    expected_pcrs: &[(u8, [u8; 32])],
    require_core_separators: bool,
) -> Result<PcrBank, TpmLogError> {
    let bank = replay_event_log(events)?;
    let lock_digest = sha256(PCR11_LOCK_SEPARATOR);
    let mut core_separators = [false; 8];
    let mut pcr11_locked = false;

    for ev in events {
        if ev.event_type == EV_SEPARATOR {
            let valid_sep = ev.event_data == [0x00, 0x00, 0x00, 0x00]
                || ev.event_data == [0xFF, 0xFF, 0xFF, 0xFF];
            if !valid_sep || !ct_eq_32(&ev.sha256_digest, &sha256(&ev.event_data)) {
                return Err(TpmLogError::InvalidSeparatorPayload);
            }
            if ev.pcr_index < 8 {
                core_separators[usize::from(ev.pcr_index)] = true;
            }
        }

        if ev.pcr_index == 11
            && ev.event_type == EV_EVENT_TAG
            && ev.event_data == PCR11_LOCK_SEPARATOR
            && ct_eq_32(&ev.sha256_digest, &lock_digest)
        {
            if pcr11_locked {
                return Err(TpmLogError::DuplicatePcr11Lock);
            }
            pcr11_locked = true;
        }

        if ev.event_type == EV_EVENT_TAG && ev.event_data == SRXD_START_EVENT_TAG && !pcr11_locked {
            return Err(TpmLogError::SrxdStartedBeforePcr11Lock);
        }
    }

    if require_core_separators {
        for (pcr, seen) in core_separators.iter().enumerate() {
            if !seen {
                return Err(TpmLogError::MissingCoreSeparator { pcr: pcr as u8 });
            }
        }
    }

    if !pcr11_locked {
        return Err(TpmLogError::MissingPcr11Lock);
    }

    for &(pcr, ref expected) in expected_pcrs {
        let idx = usize::from(pcr);
        if idx >= TPM_PCR_COUNT {
            return Err(TpmLogError::InvalidPcrIndex);
        }
        if !ct_eq_32(&bank.values[idx], expected) {
            return Err(TpmLogError::PcrBankMismatch { pcr });
        }
    }

    Ok(bank)
}

/// Deterministic conformance report for `MN-1.1` / `MN-1.2` TPM 2.0 event-log verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpmLogConformanceReport {
    pub round_trip_and_replay_ok: bool,
    pub pcr_mismatch_rejected: bool,
    pub core_separators_enforced: bool,
    pub pcr11_lock_before_srxd_enforced: bool,
    pub malformed_and_missing_sha256_rejected: bool,
    pub all_passed: bool,
}

fn build_valid_boot_log() -> Result<Vec<TpmEvent2>, TpmLogError> {
    let mut events = Vec::new();
    events.push(TpmEvent2::new_hashed(
        4,
        EV_EFI_BOOT_SERVICES_APPLICATION,
        b"mandrh-0.0.1-slota.efi".to_vec(),
    )?);
    events.push(TpmEvent2::new_hashed(
        9,
        EV_IPL,
        b"mandrh-erofs-root-hash".to_vec(),
    )?);
    for pcr in 0u8..8 {
        events.push(TpmEvent2::new_hashed(
            pcr,
            EV_SEPARATOR,
            vec![0x00, 0x00, 0x00, 0x00],
        )?);
    }
    events.push(TpmEvent2::new_hashed(
        11,
        EV_EVENT_TAG,
        PCR11_LOCK_SEPARATOR.to_vec(),
    )?);
    events.push(TpmEvent2::new_hashed(
        11,
        EV_EVENT_TAG,
        SRXD_START_EVENT_TAG.to_vec(),
    )?);
    Ok(events)
}

/// Executes the deterministic TPM 2.0 event-log replay and `PCR 11` ordering conformance suite.
pub fn run_tpm_log_conformance() -> Result<TpmLogConformanceReport, TpmLogError> {
    let events = build_valid_boot_log()?;
    let encoded = encode_event_log(&events)?;
    let decoded = decode_event_log(&encoded)?;
    let bank = replay_event_log(&decoded)?;
    let expected = [
        (4u8, bank.values[4]),
        (7u8, bank.values[7]),
        (11u8, bank.values[11]),
    ];
    let verified_bank = verify_boot_event_log(&decoded, &expected, true)?;
    let round_trip_and_replay_ok = decoded == events && verified_bank == bank;

    let mut wrong_pcr = bank.values[11];
    wrong_pcr[0] ^= 0x01;
    let pcr_mismatch_rejected = verify_boot_event_log(&decoded, &[(11u8, wrong_pcr)], true)
        == Err(TpmLogError::PcrBankMismatch { pcr: 11 });

    let mut missing_sep = decoded.clone();
    missing_sep.retain(|ev| !(ev.pcr_index == 3 && ev.event_type == EV_SEPARATOR));
    let core_separators_enforced = verify_boot_event_log(&missing_sep, &[], true)
        == Err(TpmLogError::MissingCoreSeparator { pcr: 3 });

    let mut early_srxd = decoded.clone();
    let lock_pos = early_srxd
        .iter()
        .position(|ev| ev.pcr_index == 11 && ev.event_data == PCR11_LOCK_SEPARATOR)
        .ok_or(TpmLogError::MissingPcr11Lock)?;
    early_srxd.insert(
        lock_pos,
        TpmEvent2::new_hashed(11, EV_EVENT_TAG, SRXD_START_EVENT_TAG.to_vec())?,
    );
    let pcr11_lock_before_srxd_enforced = verify_boot_event_log(&early_srxd, &[], true)
        == Err(TpmLogError::SrxdStartedBeforePcr11Lock);

    let mut sha1_only = Vec::new();
    sha1_only.extend_from_slice(&0u32.to_le_bytes()); // pcr 0
    sha1_only.extend_from_slice(&EV_IPL.to_le_bytes());
    sha1_only.extend_from_slice(&1u32.to_le_bytes()); // digest_count = 1
    sha1_only.extend_from_slice(&TPM_ALG_SHA1.to_le_bytes());
    sha1_only.extend_from_slice(&[0xAAu8; 20]);
    sha1_only.extend_from_slice(&0u32.to_le_bytes()); // event_size = 0
    let malformed_and_missing_sha256_rejected = decode_event_log(&encoded[..encoded.len() - 1])
        == Err(TpmLogError::MalformedLog)
        && decode_event_log(&sha1_only) == Err(TpmLogError::MissingSha256Digest);

    let all_passed = round_trip_and_replay_ok
        && pcr_mismatch_rejected
        && core_separators_enforced
        && pcr11_lock_before_srxd_enforced
        && malformed_and_missing_sha256_rejected;

    Ok(TpmLogConformanceReport {
        round_trip_and_replay_ok,
        pcr_mismatch_rejected,
        core_separators_enforced,
        pcr11_lock_before_srxd_enforced,
        malformed_and_missing_sha256_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_multi_bank_entry_and_skips_sha1_sha384_sha512() -> Result<(), TpmLogError> {
        let payload = b"multi-bank-uki".to_vec();
        let sha256_digest = sha256(&payload);
        let mut raw = Vec::new();
        raw.extend_from_slice(&4u32.to_le_bytes());
        raw.extend_from_slice(&EV_EFI_BOOT_SERVICES_APPLICATION.to_le_bytes());
        raw.extend_from_slice(&4u32.to_le_bytes()); // digest_count = 4
        raw.extend_from_slice(&TPM_ALG_SHA1.to_le_bytes());
        raw.extend_from_slice(&[0x11u8; 20]);
        raw.extend_from_slice(&TPM_ALG_SHA384.to_le_bytes());
        raw.extend_from_slice(&[0x33u8; 48]);
        raw.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
        raw.extend_from_slice(&sha256_digest);
        raw.extend_from_slice(&TPM_ALG_SHA512.to_le_bytes());
        raw.extend_from_slice(&[0x55u8; 64]);
        raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw.extend_from_slice(&payload);

        let decoded = decode_event_log(&raw)?;
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].pcr_index, 4);
        assert_eq!(decoded[0].sha256_digest, sha256_digest);
        assert_eq!(decoded[0].event_data, payload);

        let bank = replay_event_log(&decoded)?;
        assert_eq!(bank.values[4], extend_digest(&[0u8; 32], &sha256_digest));
        Ok(())
    }

    #[test]
    fn rejects_unknown_alg_bad_separator_and_duplicate_or_missing_lock() -> Result<(), TpmLogError>
    {
        let mut unknown_alg = Vec::new();
        unknown_alg.extend_from_slice(&0u32.to_le_bytes());
        unknown_alg.extend_from_slice(&EV_IPL.to_le_bytes());
        unknown_alg.extend_from_slice(&1u32.to_le_bytes());
        unknown_alg.extend_from_slice(&0x9999u16.to_le_bytes());
        assert_eq!(
            decode_event_log(&unknown_alg),
            Err(TpmLogError::MalformedLog)
        );

        let mut bad_sep = build_valid_boot_log()?;
        bad_sep.push(TpmEvent2::new_hashed(
            2,
            EV_SEPARATOR,
            vec![0x01, 0x02, 0x03, 0x04],
        )?);
        assert_eq!(
            verify_boot_event_log(&bad_sep, &[], true),
            Err(TpmLogError::InvalidSeparatorPayload)
        );

        let mut no_lock = build_valid_boot_log()?;
        no_lock.retain(|ev| {
            ev.event_data != PCR11_LOCK_SEPARATOR && ev.event_data != SRXD_START_EVENT_TAG
        });
        assert_eq!(
            verify_boot_event_log(&no_lock, &[], true),
            Err(TpmLogError::MissingPcr11Lock)
        );

        let mut dup_lock = build_valid_boot_log()?;
        dup_lock.push(TpmEvent2::new_hashed(
            11,
            EV_EVENT_TAG,
            PCR11_LOCK_SEPARATOR.to_vec(),
        )?);
        assert_eq!(
            verify_boot_event_log(&dup_lock, &[], true),
            Err(TpmLogError::DuplicatePcr11Lock)
        );
        Ok(())
    }

    #[test]
    fn enforces_bounds_and_passes_conformance() -> Result<(), TpmLogError> {
        assert_eq!(
            TpmEvent2::new_hashed(24, EV_IPL, Vec::new()),
            Err(TpmLogError::InvalidPcrIndex)
        );
        assert_eq!(
            TpmEvent2::new_hashed(0, EV_IPL, vec![0u8; MAX_EVENT_DATA_BYTES + 1]),
            Err(TpmLogError::EventTooLarge)
        );
        let report = run_tpm_log_conformance()?;
        assert!(report.all_passed);
        assert!(report.round_trip_and_replay_ok);
        assert!(report.pcr_mismatch_rejected);
        assert!(report.core_separators_enforced);
        assert!(report.pcr11_lock_before_srxd_enforced);
        assert!(report.malformed_and_missing_sha256_rejected);
        Ok(())
    }
}
