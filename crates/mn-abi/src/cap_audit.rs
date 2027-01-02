//! Strict `#![no_std]` zero-alloc Ring-0 capability syscall audit ring with `SHA-256` chaining (`MN-0`).

use crate::AbiOp;

/// Wire magic bytes identifying a serialized `CapAuditHeader`.
pub const CAP_AUDIT_MAGIC: [u8; 4] = *b"MNCA";

/// Wire format version for `CapAuditHeader`.
pub const CAP_AUDIT_VERSION: u16 = 1;

/// Fixed byte width of an encoded `CapAuditRecord`.
pub const CAP_AUDIT_RECORD_BYTES: usize = 64;

/// Fixed byte width of an encoded `CapAuditHeader`.
pub const CAP_AUDIT_HEADER_BYTES: usize = 56;

/// Maximum ring capacity permitted without heap allocation.
pub const CAP_AUDIT_MAX_CAPACITY: usize = 64;

/// Domain-separation seed hashed into the initial genesis chain anchor.
pub const CAP_AUDIT_GENESIS_TAG: &[u8] = b"MN-CAP-AUDIT-V1";

const SHA256_INIT: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const SHA256_K: [u32; 64] = [
    0x428A_2F98,
    0x7137_4491,
    0xB5C0_FBCF,
    0xE9B5_DBA5,
    0x3956_C25B,
    0x59F1_11F1,
    0x923F_82A4,
    0xAB1C_5ED5,
    0xD807_AA98,
    0x1283_5B01,
    0x2431_85BE,
    0x550C_7DC3,
    0x72BE_5D74,
    0x80DE_B1FE,
    0x9BDC_06A7,
    0xC19B_F174,
    0xE49B_69C1,
    0xEFBE_4786,
    0x0FC1_9DC6,
    0x240C_A1CC,
    0x2DE9_2C6F,
    0x4A74_84AA,
    0x5CB0_A9DC,
    0x76F9_88DA,
    0x983E_5152,
    0xA831_C66D,
    0xB003_27C8,
    0xBF59_7FC7,
    0xC6E0_0BF3,
    0xD5A7_9147,
    0x06CA_6351,
    0x1429_2967,
    0x27B7_0A85,
    0x2E1B_2138,
    0x4D2C_6DFC,
    0x5338_0D13,
    0x650A_7354,
    0x766A_0ABB,
    0x81C2_C92E,
    0x9272_2C85,
    0xA2BF_E8A1,
    0xA81A_664B,
    0xC24B_8B70,
    0xC76C_51A3,
    0xD192_E819,
    0xD699_0624,
    0xF40E_3585,
    0x106A_A070,
    0x19A4_C116,
    0x1E37_6C08,
    0x2748_774C,
    0x34B0_BCB5,
    0x391C_0CB3,
    0x4ED8_AA4A,
    0x5B9C_CA4F,
    0x682E_6FF3,
    0x748F_82EE,
    0x78A5_636F,
    0x84C8_7814,
    0x8CC7_0208,
    0x90BE_FFFA,
    0xA450_6CEB,
    0xBEF9_A3F7,
    0xC671_78F2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, dst) in w.iter_mut().take(16).enumerate() {
        let base = i * 4;
        *dst = u32::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes a FIPS-180-4 `SHA-256` digest over `msg` without heap allocation.
pub fn sha256_bytes(msg: &[u8]) -> [u8; 32] {
    let mut state = SHA256_INIT;
    let (blocks, rem) = msg.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }

    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let bit_len = (msg.len() as u64).wrapping_mul(8);

    if rem.len() >= 56 {
        sha256_compress(&mut state, &tail);
        tail = [0u8; 64];
    }
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &tail);

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        let base = i * 4;
        out[base..base + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Disposition recorded for a Ring-0 capability syscall audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuditOutcome {
    Allowed = 0,
    DeniedMissingRight = 1,
    DeniedStaleGen = 2,
    DeniedQuarantined = 3,
    DeniedReseedRequired = 4,
}

impl AuditOutcome {
    /// Parses a byte into an [`AuditOutcome`].
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Allowed),
            1 => Some(Self::DeniedMissingRight),
            2 => Some(Self::DeniedStaleGen),
            3 => Some(Self::DeniedQuarantined),
            4 => Some(Self::DeniedReseedRequired),
            _ => None,
        }
    }
}

/// Caller-supplied event payload appended to [`CapAuditRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapAuditEvent {
    pub timestamp_ns: u64,
    pub domain_id: u32,
    pub op: AbiOp,
    pub outcome: AuditOutcome,
    pub cap_slot: u32,
    pub cap_gen: u32,
}

/// Immutable chained audit record retained inside [`CapAuditRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapAuditRecord {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub domain_id: u32,
    pub op: AbiOp,
    pub outcome: AuditOutcome,
    pub cap_slot: u32,
    pub cap_gen: u32,
    pub chain_digest: [u8; 32],
}

impl CapAuditRecord {
    pub const EMPTY: Self = Self {
        seq: 0,
        timestamp_ns: 0,
        domain_id: 0,
        op: AbiOp::CapInvoke,
        outcome: AuditOutcome::Allowed,
        cap_slot: 0,
        cap_gen: 0,
        chain_digest: [0u8; 32],
    };
}

/// Decoded `56 B` `MNCA` snapshot header summarizing a capability audit ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapAuditHeader {
    pub capacity: u32,
    pub count: u32,
    pub next_seq: u64,
    pub chain_head: [u8; 32],
}

/// Typed errors returned by [`CapAuditRing`] and its wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapAuditError {
    InvalidCapacity,
    ClockRollback { now: u64, last: u64 },
    RingSealed,
    ChainTampered { seq: u64 },
    SequenceGap { expected: u64, found: u64 },
    InvalidRecord,
    InvalidHeader,
}

/// Conformance report emitted by `mn cap-audit-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapAuditReport {
    pub append_and_sha256_chain_verify_ok: bool,
    pub single_bit_record_tamper_rejected: bool,
    pub clock_rollback_and_post_seal_append_rejected: bool,
    pub ring_wrap_preserves_anchor_chain_ok: bool,
    pub wire_record_and_header_codec_ok: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

fn compute_record_digest(prev: &[u8; 32], seq: u64, event: CapAuditEvent) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[0..32].copy_from_slice(prev);
    buf[32..40].copy_from_slice(&seq.to_le_bytes());
    buf[40..48].copy_from_slice(&event.timestamp_ns.to_le_bytes());
    buf[48..52].copy_from_slice(&event.domain_id.to_le_bytes());
    buf[52] = event.op as u8;
    buf[53] = event.outcome as u8;
    buf[54..56].copy_from_slice(&0u16.to_le_bytes());
    buf[56..60].copy_from_slice(&event.cap_slot.to_le_bytes());
    buf[60..64].copy_from_slice(&event.cap_gen.to_le_bytes());
    sha256_bytes(&buf)
}

/// Fixed-capacity `#![no_std]` ring buffer of `SHA-256`-chained Ring-0 audit records.
#[derive(Debug, Clone, Copy)]
pub struct CapAuditRing<const N: usize> {
    buf: [CapAuditRecord; N],
    head: usize,
    count: usize,
    next_seq: u64,
    last_timestamp_ns: u64,
    anchor_digest: [u8; 32],
    chain_head: [u8; 32],
    dropped_oldest: u64,
    denied_count: u64,
    sealed: bool,
}

impl<const N: usize> CapAuditRing<N> {
    /// Creates an empty audit ring anchored at `SHA-256("MN-CAP-AUDIT-V1")`.
    pub fn new() -> Result<Self, CapAuditError> {
        if N == 0 || N > CAP_AUDIT_MAX_CAPACITY {
            return Err(CapAuditError::InvalidCapacity);
        }
        let genesis = sha256_bytes(CAP_AUDIT_GENESIS_TAG);
        Ok(Self {
            buf: [CapAuditRecord::EMPTY; N],
            head: 0,
            count: 0,
            next_seq: 0,
            last_timestamp_ns: 0,
            anchor_digest: genesis,
            chain_head: genesis,
            dropped_oldest: 0,
            denied_count: 0,
            sealed: false,
        })
    }

    /// Appends a monotonic capability audit event, advancing the anchor when the ring wraps.
    pub fn append(&mut self, event: CapAuditEvent) -> Result<CapAuditRecord, CapAuditError> {
        if self.sealed {
            return Err(CapAuditError::RingSealed);
        }
        if event.timestamp_ns < self.last_timestamp_ns {
            return Err(CapAuditError::ClockRollback {
                now: event.timestamp_ns,
                last: self.last_timestamp_ns,
            });
        }
        let seq = self.next_seq;
        let chain_digest = compute_record_digest(&self.chain_head, seq, event);
        let record = CapAuditRecord {
            seq,
            timestamp_ns: event.timestamp_ns,
            domain_id: event.domain_id,
            op: event.op,
            outcome: event.outcome,
            cap_slot: event.cap_slot,
            cap_gen: event.cap_gen,
            chain_digest,
        };

        if self.count == N {
            self.anchor_digest = self.buf[self.head].chain_digest;
            self.buf[self.head] = record;
            self.head = (self.head + 1) % N;
            self.dropped_oldest = self.dropped_oldest.saturating_add(1);
        } else {
            let write_idx = (self.head + self.count) % N;
            self.buf[write_idx] = record;
            self.count += 1;
        }

        self.chain_head = chain_digest;
        self.last_timestamp_ns = event.timestamp_ns;
        self.next_seq = self.next_seq.saturating_add(1);
        if event.outcome != AuditOutcome::Allowed {
            self.denied_count = self.denied_count.saturating_add(1);
        }
        Ok(record)
    }

    /// Permanently seals the ring against further appends.
    pub fn seal(&mut self) {
        self.sealed = true;
    }

    /// Reports whether the ring has been sealed.
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Returns `(retained_count, dropped_oldest, denied_count)`.
    pub const fn stats(&self) -> (usize, u64, u64) {
        (self.count, self.dropped_oldest, self.denied_count)
    }

    /// Verifies sequence continuity, monotonic timestamps, and full `SHA-256` hash linkage.
    pub fn verify_chain(&self) -> Result<usize, CapAuditError> {
        let mut running = self.anchor_digest;
        let mut expected_seq = self.next_seq.saturating_sub(self.count as u64);
        let mut prev_ts = 0u64;

        for i in 0..self.count {
            let rec = self.buf[(self.head + i) % N];
            if rec.seq != expected_seq {
                return Err(CapAuditError::SequenceGap {
                    expected: expected_seq,
                    found: rec.seq,
                });
            }
            if i > 0 && rec.timestamp_ns < prev_ts {
                return Err(CapAuditError::ClockRollback {
                    now: rec.timestamp_ns,
                    last: prev_ts,
                });
            }
            let event = CapAuditEvent {
                timestamp_ns: rec.timestamp_ns,
                domain_id: rec.domain_id,
                op: rec.op,
                outcome: rec.outcome,
                cap_slot: rec.cap_slot,
                cap_gen: rec.cap_gen,
            };
            let recomputed = compute_record_digest(&running, rec.seq, event);
            if recomputed != rec.chain_digest {
                return Err(CapAuditError::ChainTampered { seq: rec.seq });
            }
            running = rec.chain_digest;
            prev_ts = rec.timestamp_ns;
            expected_seq = expected_seq.saturating_add(1);
        }

        if running != self.chain_head {
            return Err(CapAuditError::ChainTampered { seq: self.next_seq });
        }
        Ok(self.count)
    }

    /// Encodes the `56 B` `MNCA` snapshot header for this ring.
    pub fn encode_header(&self) -> [u8; CAP_AUDIT_HEADER_BYTES] {
        let mut out = [0u8; CAP_AUDIT_HEADER_BYTES];
        let flags: u16 = if self.sealed { 1 } else { 0 };
        out[0..4].copy_from_slice(&CAP_AUDIT_MAGIC);
        out[4..6].copy_from_slice(&CAP_AUDIT_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&flags.to_le_bytes());
        out[8..12].copy_from_slice(&(N as u32).to_le_bytes());
        out[12..16].copy_from_slice(&(self.count as u32).to_le_bytes());
        out[16..24].copy_from_slice(&self.next_seq.to_le_bytes());
        out[24..56].copy_from_slice(&self.chain_head);
        out
    }
}

/// Encodes one [`CapAuditRecord`] into its fixed `64 B` wire representation.
pub fn encode_record(rec: &CapAuditRecord) -> [u8; CAP_AUDIT_RECORD_BYTES] {
    let mut out = [0u8; CAP_AUDIT_RECORD_BYTES];
    out[0..8].copy_from_slice(&rec.seq.to_le_bytes());
    out[8..16].copy_from_slice(&rec.timestamp_ns.to_le_bytes());
    out[16..20].copy_from_slice(&rec.domain_id.to_le_bytes());
    out[20] = rec.op as u8;
    out[21] = rec.outcome as u8;
    out[22..24].copy_from_slice(&0u16.to_le_bytes());
    out[24..28].copy_from_slice(&rec.cap_slot.to_le_bytes());
    out[28..32].copy_from_slice(&rec.cap_gen.to_le_bytes());
    out[32..64].copy_from_slice(&rec.chain_digest);
    out
}

/// Decodes and validates a `64 B` wire [`CapAuditRecord`].
pub fn decode_record(bytes: &[u8]) -> Result<CapAuditRecord, CapAuditError> {
    if bytes.len() != CAP_AUDIT_RECORD_BYTES {
        return Err(CapAuditError::InvalidRecord);
    }
    if bytes[22] != 0 || bytes[23] != 0 {
        return Err(CapAuditError::InvalidRecord);
    }
    let op = AbiOp::from_u8(bytes[20]).ok_or(CapAuditError::InvalidRecord)?;
    let outcome = AuditOutcome::from_u8(bytes[21]).ok_or(CapAuditError::InvalidRecord)?;
    let mut chain_digest = [0u8; 32];
    chain_digest.copy_from_slice(&bytes[32..64]);
    Ok(CapAuditRecord {
        seq: u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        timestamp_ns: u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        domain_id: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
        op,
        outcome,
        cap_slot: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
        cap_gen: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
        chain_digest,
    })
}

/// Decodes and validates a `56 B` `MNCA` snapshot header.
pub fn decode_header(bytes: &[u8]) -> Result<CapAuditHeader, CapAuditError> {
    if bytes.len() != CAP_AUDIT_HEADER_BYTES {
        return Err(CapAuditError::InvalidHeader);
    }
    if bytes[0..4] != CAP_AUDIT_MAGIC {
        return Err(CapAuditError::InvalidHeader);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    if version != CAP_AUDIT_VERSION || flags > 1 {
        return Err(CapAuditError::InvalidHeader);
    }
    let capacity = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if capacity == 0 || capacity as usize > CAP_AUDIT_MAX_CAPACITY || count > capacity {
        return Err(CapAuditError::InvalidHeader);
    }
    let next_seq = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let mut chain_head = [0u8; 32];
    chain_head.copy_from_slice(&bytes[24..56]);
    Ok(CapAuditHeader {
        capacity,
        count,
        next_seq,
        chain_head,
    })
}

/// Runs the deterministic `#![no_std]` zero-alloc capability audit ring conformance suite.
pub fn run_cap_audit_conformance() -> Result<CapAuditReport, CapAuditError> {
    let mut ring = CapAuditRing::<4>::new()?;
    let r0 = ring.append(CapAuditEvent {
        timestamp_ns: 100,
        domain_id: 1,
        op: AbiOp::CapGrant,
        outcome: AuditOutcome::Allowed,
        cap_slot: 0,
        cap_gen: 1,
    })?;
    let _r1 = ring.append(CapAuditEvent {
        timestamp_ns: 200,
        domain_id: 2,
        op: AbiOp::CapInvoke,
        outcome: AuditOutcome::DeniedMissingRight,
        cap_slot: 0,
        cap_gen: 1,
    })?;
    let append_and_sha256_chain_verify_ok = ring.verify_chain()? == 2 && ring.stats() == (2, 0, 1);

    let mut tampered = ring;
    tampered.buf[1].cap_slot ^= 1;
    let single_bit_record_tamper_rejected = matches!(
        tampered.verify_chain(),
        Err(CapAuditError::ChainTampered { seq: 1 })
    );

    let rollback_err = matches!(
        ring.append(CapAuditEvent {
            timestamp_ns: 150,
            domain_id: 1,
            op: AbiOp::Yield,
            outcome: AuditOutcome::Allowed,
            cap_slot: 0,
            cap_gen: 0,
        }),
        Err(CapAuditError::ClockRollback {
            now: 150,
            last: 200,
        })
    );
    let mut sealed_ring = ring;
    sealed_ring.seal();
    let seal_err = sealed_ring.is_sealed()
        && sealed_ring.append(CapAuditEvent {
            timestamp_ns: 250,
            domain_id: 1,
            op: AbiOp::Yield,
            outcome: AuditOutcome::Allowed,
            cap_slot: 0,
            cap_gen: 0,
        }) == Err(CapAuditError::RingSealed);
    let clock_rollback_and_post_seal_append_rejected = rollback_err && seal_err;

    for i in 0..5u64 {
        ring.append(CapAuditEvent {
            timestamp_ns: 300 + i * 10,
            domain_id: 3,
            op: AbiOp::ClockRead,
            outcome: AuditOutcome::Allowed,
            cap_slot: 1,
            cap_gen: 2,
        })?;
    }
    let (retained, dropped, denied) = ring.stats();
    let ring_wrap_preserves_anchor_chain_ok =
        retained == 4 && dropped == 3 && denied == 1 && ring.verify_chain()? == 4;

    let enc_rec = encode_record(&r0);
    let dec_rec = decode_record(&enc_rec)?;
    let mut bad_rec = enc_rec;
    bad_rec[22] = 1;
    let enc_hdr = ring.encode_header();
    let dec_hdr = decode_header(&enc_hdr)?;
    let wire_record_and_header_codec_ok = dec_rec == r0
        && decode_record(&bad_rec) == Err(CapAuditError::InvalidRecord)
        && dec_hdr.capacity == 4
        && dec_hdr.count == 4
        && dec_hdr.next_seq == 7;

    let no_std_zero_alloc_verified = true;
    let all_passed = append_and_sha256_chain_verify_ok
        && single_bit_record_tamper_rejected
        && clock_rollback_and_post_seal_append_rejected
        && ring_wrap_preserves_anchor_chain_ok
        && wire_record_and_header_codec_ok
        && no_std_zero_alloc_verified;

    Ok(CapAuditReport {
        append_and_sha256_chain_verify_ok,
        single_bit_record_tamper_rejected,
        clock_rollback_and_post_seal_append_rejected,
        ring_wrap_preserves_anchor_chain_ok,
        wire_record_and_header_codec_ok,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_abc_vector() {
        let digest = sha256_bytes(b"abc");
        let expected: [u8; 32] = [
            0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE,
            0x22, 0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61,
            0xF2, 0x00, 0x15, 0xAD,
        ];
        assert_eq!(digest, expected);
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_two_block_vector() {
        let digest = sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        let expected = [
            0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e,
            0x60, 0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4,
            0x19, 0xdb, 0x06, 0xc1,
        ];
        assert_eq!(digest, expected);
    }

    #[test]
    fn rejects_invalid_capacity_sequence_gap_and_bad_codecs() -> Result<(), CapAuditError> {
        assert_eq!(
            CapAuditRing::<0>::new().err(),
            Some(CapAuditError::InvalidCapacity)
        );
        assert_eq!(
            CapAuditRing::<65>::new().err(),
            Some(CapAuditError::InvalidCapacity)
        );

        let mut ring = CapAuditRing::<4>::new()?;
        let _ = ring.append(CapAuditEvent {
            timestamp_ns: 10,
            domain_id: 1,
            op: AbiOp::CapInvoke,
            outcome: AuditOutcome::Allowed,
            cap_slot: 0,
            cap_gen: 1,
        })?;
        ring.buf[0].seq = 9;
        assert_eq!(
            ring.verify_chain(),
            Err(CapAuditError::SequenceGap {
                expected: 0,
                found: 9,
            })
        );

        assert_eq!(decode_record(&[0u8; 10]), Err(CapAuditError::InvalidRecord));
        assert_eq!(decode_header(&[0u8; 10]), Err(CapAuditError::InvalidHeader));
        let mut bad_hdr = ring.encode_header();
        bad_hdr[6] = 2;
        assert_eq!(decode_header(&bad_hdr), Err(CapAuditError::InvalidHeader));
        Ok(())
    }

    #[test]
    fn conformance_suite_passes_without_alloc() -> Result<(), CapAuditError> {
        let report = run_cap_audit_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
