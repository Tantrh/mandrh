//! Pure-Rust TPM 2.0 NV monotonic counter and dual-slot journal verifier (`MNNV`, `MN-1.1` / `MN-1.2`).
//!
//! Enforces the allowed TPM NV handle range, `TPMA_NV_WRITELOCKED` post-boot sealing, `64`-byte
//! `SHA-256`-authenticated records, dual-slot torn-write recovery, and anti-rollback checks.

use crate::sha256::{ct_eq_32, sha256};

/// Magic bytes identifying a Mandrh TPM NV counter record.
pub const NV_RECORD_MAGIC: [u8; 4] = *b"MNNV";

/// Frozen binary format version for [`NvCounterRecord`].
pub const NV_RECORD_VERSION: u8 = 1;

/// Fixed canonical byte width of [`NvCounterRecord`].
pub const NV_RECORD_BYTES: usize = 64;

/// Lowest permitted TPM 2.0 NV monotonic counter handle index.
pub const NV_HANDLE_MIN: u32 = 0x0140_0000;

/// Highest permitted TPM 2.0 NV monotonic counter handle index.
pub const NV_HANDLE_MAX: u32 = 0x0140_00FF;

/// Record flag marking `TPMA_NV_WRITELOCKED` active.
pub const NV_FLAG_WRITE_LOCKED: u8 = 1 << 0;

const RECORD_TAG_DOMAIN: &[u8] = b"MN-NV-REC-V1";

/// Typed errors returned by TPM NV counter updates, record decoding, and journal recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvError {
    InvalidHandleRange,
    WriteLocked,
    CounterExhausted,
    InvalidRecordLength,
    InvalidMagicOrVersion,
    IntegrityTagMismatch,
    RollbackDetected,
    BothJournalSlotsCorrupt,
    CounterDesyncAhead,
}

fn compute_record_tag(header_32: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 44];
    buf[0..12].copy_from_slice(RECORD_TAG_DOMAIN);
    buf[12..44].copy_from_slice(header_32);
    sha256(&buf)
}

/// Authenticated `64`-byte on-disk journal snapshot of a TPM 2.0 NV counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvCounterRecord {
    pub handle: u32,
    pub counter: u64,
    pub slot_gen: u64,
    pub write_locked: bool,
}

impl NvCounterRecord {
    /// Encodes the record into canonical `64`-byte little-endian format with a `SHA-256` tag.
    pub fn encode(&self) -> Result<[u8; NV_RECORD_BYTES], NvError> {
        if !(NV_HANDLE_MIN..=NV_HANDLE_MAX).contains(&self.handle) {
            return Err(NvError::InvalidHandleRange);
        }
        let mut hdr = [0u8; 32];
        hdr[0..4].copy_from_slice(&NV_RECORD_MAGIC);
        hdr[4] = NV_RECORD_VERSION;
        hdr[5] = if self.write_locked {
            NV_FLAG_WRITE_LOCKED
        } else {
            0
        };
        // hdr[6..8] reserved zeros
        hdr[8..12].copy_from_slice(&self.handle.to_le_bytes());
        hdr[12..20].copy_from_slice(&self.counter.to_le_bytes());
        hdr[20..28].copy_from_slice(&self.slot_gen.to_le_bytes());
        // hdr[28..32] reserved padding zeros
        let tag = compute_record_tag(&hdr);
        let mut out = [0u8; NV_RECORD_BYTES];
        out[0..32].copy_from_slice(&hdr);
        out[32..64].copy_from_slice(&tag);
        Ok(out)
    }

    /// Decodes and verifies header bounds, reserved fields, and constant-time `SHA-256` tag.
    pub fn decode_and_verify(bytes: &[u8]) -> Result<Self, NvError> {
        if bytes.len() != NV_RECORD_BYTES {
            return Err(NvError::InvalidRecordLength);
        }
        let mut hdr = [0u8; 32];
        hdr.copy_from_slice(&bytes[0..32]);
        if hdr[0..4] != NV_RECORD_MAGIC || hdr[4] != NV_RECORD_VERSION {
            return Err(NvError::InvalidMagicOrVersion);
        }
        let flags = hdr[5];
        if (flags & !NV_FLAG_WRITE_LOCKED) != 0
            || hdr[6..8] != [0, 0]
            || hdr[28..32] != [0, 0, 0, 0]
        {
            return Err(NvError::InvalidMagicOrVersion);
        }
        let mut tag = [0u8; 32];
        tag.copy_from_slice(&bytes[32..64]);
        let expected_tag = compute_record_tag(&hdr);
        if !ct_eq_32(&tag, &expected_tag) {
            return Err(NvError::IntegrityTagMismatch);
        }
        let handle = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        if !(NV_HANDLE_MIN..=NV_HANDLE_MAX).contains(&handle) {
            return Err(NvError::InvalidHandleRange);
        }
        let counter = u64::from_le_bytes([
            hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17], hdr[18], hdr[19],
        ]);
        let slot_gen = u64::from_le_bytes([
            hdr[20], hdr[21], hdr[22], hdr[23], hdr[24], hdr[25], hdr[26], hdr[27],
        ]);
        Ok(Self {
            handle,
            counter,
            slot_gen,
            write_locked: (flags & NV_FLAG_WRITE_LOCKED) != 0,
        })
    }
}

/// Deterministic software model of one TPM 2.0 NV monotonic counter index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpmNvCounter {
    handle: u32,
    value: u64,
    write_locked: bool,
}

impl TpmNvCounter {
    /// Creates a new NV counter inside the allowed Mandrh handle range.
    pub fn new(handle: u32, initial: u64) -> Result<Self, NvError> {
        if !(NV_HANDLE_MIN..=NV_HANDLE_MAX).contains(&handle) {
            return Err(NvError::InvalidHandleRange);
        }
        Ok(Self {
            handle,
            value: initial,
            write_locked: false,
        })
    }

    /// Increments the monotonic counter unless write-locked or exhausted.
    pub fn increment(&mut self) -> Result<u64, NvError> {
        if self.write_locked {
            return Err(NvError::WriteLocked);
        }
        let next = self.value.checked_add(1).ok_or(NvError::CounterExhausted)?;
        self.value = next;
        Ok(next)
    }

    /// Seals the counter with `TPMA_NV_WRITELOCKED` until the next boot cycle.
    pub fn lock_writes(&mut self) {
        self.write_locked = true;
    }

    /// Returns the NV counter handle index.
    pub const fn handle(&self) -> u32 {
        self.handle
    }

    /// Returns the current monotonic counter value.
    pub const fn value(&self) -> u64 {
        self.value
    }

    /// Returns true if write locking is currently active.
    pub const fn is_write_locked(&self) -> bool {
        self.write_locked
    }
}

/// Reconciles primary and backup NV journal slots against the hardware TPM counter.
pub fn reconcile_dual_slot_journal(
    tpm: &TpmNvCounter,
    primary: &[u8],
    backup: &[u8],
) -> Result<(NvCounterRecord, bool), NvError> {
    let p_ok = NvCounterRecord::decode_and_verify(primary)
        .ok()
        .filter(|r| r.handle == tpm.handle());
    let b_ok = NvCounterRecord::decode_and_verify(backup)
        .ok()
        .filter(|r| r.handle == tpm.handle());

    let (best, recovered) = match (p_ok, b_ok) {
        (None, None) => return Err(NvError::BothJournalSlotsCorrupt),
        (Some(p), None) => (p, true),
        (None, Some(b)) => (b, true),
        (Some(p), Some(b)) => {
            if (p.counter, p.slot_gen) >= (b.counter, b.slot_gen) {
                (p, p.counter != b.counter || p.slot_gen != b.slot_gen)
            } else {
                (b, true)
            }
        }
    };

    if best.counter < tpm.value() {
        return Err(NvError::RollbackDetected);
    }
    if best.counter > tpm.value() {
        return Err(NvError::CounterDesyncAhead);
    }
    Ok((best, recovered))
}

/// Machine-readable report produced by [`run_nv_counter_conformance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvCounterConformanceReport {
    pub nv_record_codec_and_increment_ok: bool,
    pub write_lock_blocks_post_boot_increment: bool,
    pub handle_range_and_overflow_guarded: bool,
    pub dual_slot_torn_write_recovery_ok: bool,
    pub disk_behind_tpm_rollback_rejected: bool,
    pub all_passed: bool,
}

/// Executes the deterministic TPM 2.0 NV monotonic counter conformance suite.
pub fn run_nv_counter_conformance() -> Result<NvCounterConformanceReport, NvError> {
    let mut tpm = TpmNvCounter::new(NV_HANDLE_MIN, 4)?;
    let v = tpm.increment()?;
    let rec = NvCounterRecord {
        handle: tpm.handle(),
        counter: v,
        slot_gen: 10,
        write_locked: false,
    };
    let enc = rec.encode()?;
    let dec = NvCounterRecord::decode_and_verify(&enc)?;
    let nv_record_codec_and_increment_ok = v == 5 && dec == rec;

    let mut locked_tpm = tpm;
    locked_tpm.lock_writes();
    let write_lock_blocks_post_boot_increment =
        locked_tpm.is_write_locked() && locked_tpm.increment() == Err(NvError::WriteLocked);

    let mut max_tpm = TpmNvCounter::new(NV_HANDLE_MAX, u64::MAX)?;
    let handle_range_and_overflow_guarded = TpmNvCounter::new(NV_HANDLE_MIN - 1, 0)
        == Err(NvError::InvalidHandleRange)
        && TpmNvCounter::new(NV_HANDLE_MAX + 1, 0) == Err(NvError::InvalidHandleRange)
        && max_tpm.increment() == Err(NvError::CounterExhausted);

    let mut torn_primary = enc;
    torn_primary[15] ^= 0xFF;
    let (recovered_rec, was_recovered) = reconcile_dual_slot_journal(&tpm, &torn_primary, &enc)?;
    let dual_slot_torn_write_recovery_ok = recovered_rec == rec && was_recovered;

    let old_rec = NvCounterRecord {
        handle: tpm.handle(),
        counter: 4,
        slot_gen: 9,
        write_locked: false,
    }
    .encode()?;
    let disk_behind_tpm_rollback_rejected =
        reconcile_dual_slot_journal(&tpm, &old_rec, &old_rec) == Err(NvError::RollbackDetected);

    let all_passed = nv_record_codec_and_increment_ok
        && write_lock_blocks_post_boot_increment
        && handle_range_and_overflow_guarded
        && dual_slot_torn_write_recovery_ok
        && disk_behind_tpm_rollback_rejected;

    Ok(NvCounterConformanceReport {
        nv_record_codec_and_increment_ok,
        write_lock_blocks_post_boot_increment,
        handle_range_and_overflow_guarded,
        dual_slot_torn_write_recovery_ok,
        disk_behind_tpm_rollback_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_both_corrupt_desync_ahead_and_bad_tag() -> Result<(), NvError> {
        let tpm = TpmNvCounter::new(NV_HANDLE_MIN + 1, 3)?;
        let ahead = NvCounterRecord {
            handle: tpm.handle(),
            counter: 4,
            slot_gen: 1,
            write_locked: false,
        }
        .encode()?;
        assert_eq!(
            reconcile_dual_slot_journal(&tpm, &ahead, &ahead),
            Err(NvError::CounterDesyncAhead)
        );
        let mut bad = ahead;
        bad[40] ^= 0x01;
        assert_eq!(
            NvCounterRecord::decode_and_verify(&bad),
            Err(NvError::IntegrityTagMismatch)
        );
        assert_eq!(
            reconcile_dual_slot_journal(&tpm, &bad, &bad),
            Err(NvError::BothJournalSlotsCorrupt)
        );
        Ok(())
    }

    #[test]
    fn nv_counter_conformance_passes() -> Result<(), NvError> {
        let report = run_nv_counter_conformance()?;
        assert!(report.all_passed);
        assert!(report.nv_record_codec_and_increment_ok);
        assert!(report.write_lock_blocks_post_boot_increment);
        assert!(report.handle_range_and_overflow_guarded);
        assert!(report.dual_slot_torn_write_recovery_ok);
        assert!(report.disk_behind_tpm_rollback_rejected);
        Ok(())
    }
}
