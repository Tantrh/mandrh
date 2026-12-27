//! Symmetric `BLAKE3` forward-secret key-ratchet session channel (`MNRT`, `MN-2.1`).
//!
//! Enforces directional anti-reflection keys, `MNRT` Encrypt-then-MAC framing, a `64`-message
//! sliding anti-replay window with out-of-order skipped-key caching, constant-time MAC checks
//! before state advancement, attested epoch rekeying, and zeroization on close.

use crate::blake3::{blake3_hash, ct_eq_32};
use std::collections::BTreeMap;

/// Magic bytes identifying a Mandrh ratchet frame header.
pub const RATCHET_MAGIC: [u8; 4] = *b"MNRT";

/// Frozen wire format version for [`RatchetSession`] frames.
pub const RATCHET_VERSION: u8 = 1;

/// Fixed byte width of the `MNRT` header (`magic(4)+ver(1)+dir(1)+epoch(2)+seq(8)+len(4)`).
pub const RATCHET_HEADER_BYTES: usize = 20;

/// Fixed byte width of the trailing `BLAKE3` MAC tag.
pub const RATCHET_MAC_BYTES: usize = 32;

/// Width of the sliding anti-replay window and maximum skipped-key cache size.
pub const REPLAY_WINDOW_SIZE: u64 = 64;

/// Maximum plaintext payload length inside one `MNRT` frame (`16 KiB`).
pub const MAX_FRAME_PAYLOAD_BYTES: usize = 16 * 1024;

/// Default maximum messages sent per epoch before forcing a rekey.
pub const DEFAULT_MAX_EPOCH_MESSAGES: u64 = 1024;

const DIR_INITIATOR_TO_RESPONDER: u8 = 0x01;
const DIR_RESPONDER_TO_INITIATOR: u8 = 0x02;

/// Endpoint role determining directional send and receive chain keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    Initiator,
    Responder,
}

impl SessionRole {
    const fn send_dir(self) -> u8 {
        match self {
            Self::Initiator => DIR_INITIATOR_TO_RESPONDER,
            Self::Responder => DIR_RESPONDER_TO_INITIATOR,
        }
    }

    const fn recv_dir(self) -> u8 {
        match self {
            Self::Initiator => DIR_RESPONDER_TO_INITIATOR,
            Self::Responder => DIR_INITIATOR_TO_RESPONDER,
        }
    }
}

/// Typed errors returned by ratchet session setup, seal, open, and rekey paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RatchetError {
    InvalidKeyMaterial,
    SessionClosed,
    RekeyRequired,
    PayloadTooLarge,
    InvalidFrame,
    ReflectionRejected,
    EpochMismatch,
    ReplayDetected,
    WindowExpired,
    MacMismatch,
}

#[derive(Debug, Clone, Copy)]
struct ReplayWindow {
    highest_seq: u64,
    initialized: bool,
    bitmap: u64,
}

impl ReplayWindow {
    const fn new() -> Self {
        Self {
            highest_seq: 0,
            initialized: false,
            bitmap: 0,
        }
    }

    fn check(&self, seq: u64) -> Result<(), RatchetError> {
        if !self.initialized {
            return Ok(());
        }
        if seq > self.highest_seq {
            return Ok(());
        }
        let delta = self.highest_seq - seq;
        if delta >= REPLAY_WINDOW_SIZE {
            return Err(RatchetError::WindowExpired);
        }
        if (self.bitmap & (1u64 << delta)) != 0 {
            return Err(RatchetError::ReplayDetected);
        }
        Ok(())
    }

    fn accept(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            return;
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= REPLAY_WINDOW_SIZE {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
        } else {
            let delta = self.highest_seq - seq;
            if delta < REPLAY_WINDOW_SIZE {
                self.bitmap |= 1u64 << delta;
            }
        }
    }
}

fn is_all_zero(bytes: &[u8; 32]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn zeroize_32(buf: &mut [u8; 32]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
}

fn kdf_chain(
    label: &[u8],
    k_shared: &[u8; 32],
    binding_digest: &[u8; 32],
    initiator_id: &[u8; 32],
    responder_id: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(label.len() + 128);
    buf.extend_from_slice(label);
    buf.extend_from_slice(k_shared);
    buf.extend_from_slice(binding_digest);
    buf.extend_from_slice(initiator_id);
    buf.extend_from_slice(responder_id);
    blake3_hash(&buf)
}

fn step_chain(chain_key: &[u8; 32], seq: u64) -> ([u8; 32], [u8; 32]) {
    let seq_bytes = seq.to_le_bytes();
    let mut mk_in = [0u8; 56];
    mk_in[0..16].copy_from_slice(b"MNRT-MSG-KEY-V01");
    mk_in[16..48].copy_from_slice(chain_key);
    mk_in[48..56].copy_from_slice(&seq_bytes);
    let msg_key = blake3_hash(&mk_in);

    let mut ck_in = [0u8; 56];
    ck_in[0..16].copy_from_slice(b"MNRT-NXT-KEY-V01");
    ck_in[16..48].copy_from_slice(chain_key);
    ck_in[48..56].copy_from_slice(&seq_bytes);
    let next_ck = blake3_hash(&ck_in);

    (msg_key, next_ck)
}

fn xor_keystream(msg_key: &[u8; 32], epoch: u16, dir: u8, seq: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut block_idx = 0u64;
    let mut offset = 0usize;
    while offset < data.len() {
        let mut in_buf = [0u8; 67];
        in_buf[0..16].copy_from_slice(b"MNRT-KEYSTRM-V01");
        in_buf[16..48].copy_from_slice(msg_key);
        in_buf[48..50].copy_from_slice(&epoch.to_le_bytes());
        in_buf[50] = dir;
        in_buf[51..59].copy_from_slice(&seq.to_le_bytes());
        in_buf[59..67].copy_from_slice(&block_idx.to_le_bytes());
        let stream = blake3_hash(&in_buf);
        let take = (data.len() - offset).min(32);
        for i in 0..take {
            out.push(data[offset + i] ^ stream[i]);
        }
        offset += take;
        block_idx = block_idx.wrapping_add(1);
    }
    out
}

fn compute_mac(
    msg_key: &[u8; 32],
    header: &[u8; RATCHET_HEADER_BYTES],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut buf =
        Vec::with_capacity(16 + 32 + RATCHET_HEADER_BYTES + 8 + aad.len() + ciphertext.len());
    buf.extend_from_slice(b"MNRT-MAC-TAG-V01");
    buf.extend_from_slice(msg_key);
    buf.extend_from_slice(header);
    buf.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    buf.extend_from_slice(aad);
    buf.extend_from_slice(ciphertext);
    blake3_hash(&buf)
}

fn encode_header(dir: u8, epoch: u16, seq: u64, payload_len: u32) -> [u8; RATCHET_HEADER_BYTES] {
    let mut out = [0u8; RATCHET_HEADER_BYTES];
    out[0..4].copy_from_slice(&RATCHET_MAGIC);
    out[4] = RATCHET_VERSION;
    out[5] = dir;
    out[6..8].copy_from_slice(&epoch.to_le_bytes());
    out[8..16].copy_from_slice(&seq.to_le_bytes());
    out[16..20].copy_from_slice(&payload_len.to_le_bytes());
    out
}

fn decode_header(bytes: &[u8]) -> Result<(u8, u16, u64, u32), RatchetError> {
    if bytes.len() != RATCHET_HEADER_BYTES {
        return Err(RatchetError::InvalidFrame);
    }
    if bytes[0..4] != RATCHET_MAGIC || bytes[4] != RATCHET_VERSION {
        return Err(RatchetError::InvalidFrame);
    }
    let dir = bytes[5];
    if dir != DIR_INITIATOR_TO_RESPONDER && dir != DIR_RESPONDER_TO_INITIATOR {
        return Err(RatchetError::InvalidFrame);
    }
    let epoch = u16::from_le_bytes([bytes[6], bytes[7]]);
    let seq = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let payload_len = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    Ok((dir, epoch, seq, payload_len))
}

/// Forward-secret directional `BLAKE3` ratchet channel with anti-replay and epoch rekeying.
pub struct RatchetSession {
    role: SessionRole,
    epoch: u16,
    max_epoch_messages: u64,
    send_chain_key: [u8; 32],
    send_seq: u64,
    recv_chain_key: [u8; 32],
    recv_next_seq: u64,
    replay_window: ReplayWindow,
    skipped_keys: BTreeMap<u64, [u8; 32]>,
    closed: bool,
}

impl RatchetSession {
    /// Creates a new ratchet session bound to a shared key, quote digest, and distinct peer IDs.
    pub fn new(
        role: SessionRole,
        k_shared: [u8; 32],
        binding_digest: [u8; 32],
        initiator_id: [u8; 32],
        responder_id: [u8; 32],
        max_epoch_messages: u64,
    ) -> Result<Self, RatchetError> {
        if is_all_zero(&k_shared)
            || is_all_zero(&binding_digest)
            || is_all_zero(&initiator_id)
            || is_all_zero(&responder_id)
            || initiator_id == responder_id
            || max_epoch_messages == 0
        {
            return Err(RatchetError::InvalidKeyMaterial);
        }
        let i2r = kdf_chain(
            b"MNRT-INIT-I2R-V1",
            &k_shared,
            &binding_digest,
            &initiator_id,
            &responder_id,
        );
        let r2i = kdf_chain(
            b"MNRT-INIT-R2I-V1",
            &k_shared,
            &binding_digest,
            &initiator_id,
            &responder_id,
        );
        let (send_chain_key, recv_chain_key) = match role {
            SessionRole::Initiator => (i2r, r2i),
            SessionRole::Responder => (r2i, i2r),
        };
        Ok(Self {
            role,
            epoch: 0,
            max_epoch_messages,
            send_chain_key,
            send_seq: 0,
            recv_chain_key,
            recv_next_seq: 0,
            replay_window: ReplayWindow::new(),
            skipped_keys: BTreeMap::new(),
            closed: false,
        })
    }

    /// Returns true after [`close_and_zeroize`](Self::close_and_zeroize) wipes key state.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Returns the current session epoch counter.
    pub fn epoch(&self) -> u16 {
        self.epoch
    }

    /// Returns a domain-separated digest of the current send chain key for diagnostics.
    pub fn send_chain_key_digest(&self) -> [u8; 32] {
        let mut buf = [0u8; 48];
        buf[0..16].copy_from_slice(b"MNRT-CK-DIAG-V01");
        buf[16..48].copy_from_slice(&self.send_chain_key);
        blake3_hash(&buf)
    }

    /// Encrypts and authenticates `plaintext` into a canonical `MNRT` frame.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, RatchetError> {
        if self.closed {
            return Err(RatchetError::SessionClosed);
        }
        if self.send_seq >= self.max_epoch_messages {
            return Err(RatchetError::RekeyRequired);
        }
        if plaintext.len() > MAX_FRAME_PAYLOAD_BYTES {
            return Err(RatchetError::PayloadTooLarge);
        }
        let seq = self.send_seq;
        let dir = self.role.send_dir();
        let (mut msg_key, next_ck) = step_chain(&self.send_chain_key, seq);
        self.send_chain_key = next_ck;
        self.send_seq = self.send_seq.saturating_add(1);

        let header = encode_header(dir, self.epoch, seq, plaintext.len() as u32);
        let ciphertext = xor_keystream(&msg_key, self.epoch, dir, seq, plaintext);
        let mac = compute_mac(&msg_key, &header, aad, &ciphertext);
        zeroize_32(&mut msg_key);

        let mut frame =
            Vec::with_capacity(RATCHET_HEADER_BYTES + ciphertext.len() + RATCHET_MAC_BYTES);
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&ciphertext);
        frame.extend_from_slice(&mac);
        Ok(frame)
    }

    /// Authenticates and decrypts an `MNRT` frame without mutating state on forged inputs.
    pub fn open(&mut self, aad: &[u8], frame: &[u8]) -> Result<Vec<u8>, RatchetError> {
        if self.closed {
            return Err(RatchetError::SessionClosed);
        }
        if frame.len() < RATCHET_HEADER_BYTES + RATCHET_MAC_BYTES {
            return Err(RatchetError::InvalidFrame);
        }
        let header_slice = &frame[..RATCHET_HEADER_BYTES];
        let (dir, epoch, seq, payload_len) = decode_header(header_slice)?;
        let expected_len = RATCHET_HEADER_BYTES
            .checked_add(payload_len as usize)
            .and_then(|v| v.checked_add(RATCHET_MAC_BYTES))
            .ok_or(RatchetError::InvalidFrame)?;
        if frame.len() != expected_len || payload_len as usize > MAX_FRAME_PAYLOAD_BYTES {
            return Err(RatchetError::InvalidFrame);
        }
        if dir != self.role.recv_dir() {
            return Err(RatchetError::ReflectionRejected);
        }
        if epoch != self.epoch {
            return Err(RatchetError::EpochMismatch);
        }
        self.replay_window.check(seq)?;

        let mut header = [0u8; RATCHET_HEADER_BYTES];
        header.copy_from_slice(header_slice);
        let ct_end = RATCHET_HEADER_BYTES + payload_len as usize;
        let ciphertext = &frame[RATCHET_HEADER_BYTES..ct_end];
        let mut recv_mac = [0u8; RATCHET_MAC_BYTES];
        recv_mac.copy_from_slice(&frame[ct_end..]);

        // Derive candidate message key without committing state changes.
        let mut used_skipped = false;
        let mut pending_skipped: Vec<(u64, [u8; 32])> = Vec::new();
        let mut next_recv_ck = self.recv_chain_key;
        let mut next_recv_seq = self.recv_next_seq;
        let mut candidate_key = if let Some(&sk) = self.skipped_keys.get(&seq) {
            used_skipped = true;
            sk
        } else if seq >= self.recv_next_seq {
            if seq - self.recv_next_seq >= REPLAY_WINDOW_SIZE {
                return Err(RatchetError::WindowExpired);
            }
            let mut cursor = self.recv_next_seq;
            let mut ck = self.recv_chain_key;
            loop {
                let (mk, nxt) = step_chain(&ck, cursor);
                ck = nxt;
                if cursor == seq {
                    next_recv_ck = ck;
                    next_recv_seq = cursor.saturating_add(1);
                    break mk;
                }
                pending_skipped.push((cursor, mk));
                cursor = cursor.saturating_add(1);
            }
        } else {
            return Err(RatchetError::ReplayDetected);
        };

        let expected_mac = compute_mac(&candidate_key, &header, aad, ciphertext);
        if !ct_eq_32(&expected_mac, &recv_mac) {
            zeroize_32(&mut candidate_key);
            for (_, mk) in &mut pending_skipped {
                zeroize_32(mk);
            }
            return Err(RatchetError::MacMismatch);
        }

        // MAC verified: commit key schedule, skipped cache, and replay window state.
        let plaintext = xor_keystream(&candidate_key, epoch, dir, seq, ciphertext);
        zeroize_32(&mut candidate_key);
        if used_skipped {
            if let Some(mut old) = self.skipped_keys.remove(&seq) {
                zeroize_32(&mut old);
            }
        } else {
            self.recv_chain_key = next_recv_ck;
            self.recv_next_seq = next_recv_seq;
            for (k, v) in pending_skipped {
                self.skipped_keys.insert(k, v);
            }
        }
        self.replay_window.accept(seq);
        self.evict_expired_skipped_keys();
        Ok(plaintext)
    }

    fn evict_expired_skipped_keys(&mut self) {
        if !self.replay_window.initialized {
            return;
        }
        let cutoff = self
            .replay_window
            .highest_seq
            .saturating_sub(REPLAY_WINDOW_SIZE.saturating_sub(1));
        let stale: Vec<u64> = self
            .skipped_keys
            .keys()
            .copied()
            .filter(|&k| k < cutoff)
            .collect();
        for key in stale {
            if let Some(mut mk) = self.skipped_keys.remove(&key) {
                zeroize_32(&mut mk);
            }
        }
    }

    /// Rekeys both directional chain keys using a newly attested `binding_digest`.
    pub fn rekey(&mut self, new_binding_digest: [u8; 32]) -> Result<u16, RatchetError> {
        if self.closed {
            return Err(RatchetError::SessionClosed);
        }
        if is_all_zero(&new_binding_digest) {
            return Err(RatchetError::InvalidKeyMaterial);
        }
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(RatchetError::RekeyRequired)?;
        let (old_i2r, old_r2i) = match self.role {
            SessionRole::Initiator => (self.send_chain_key, self.recv_chain_key),
            SessionRole::Responder => (self.recv_chain_key, self.send_chain_key),
        };
        let ep = next_epoch.to_le_bytes();
        let mut i2r_in = [0u8; 114];
        i2r_in[0..16].copy_from_slice(b"MNRT-REKY-I2R-V1");
        i2r_in[16..18].copy_from_slice(&ep);
        i2r_in[18..50].copy_from_slice(&old_i2r);
        i2r_in[50..82].copy_from_slice(&old_r2i);
        i2r_in[82..114].copy_from_slice(&new_binding_digest);
        let new_i2r = blake3_hash(&i2r_in);

        let mut r2i_in = [0u8; 114];
        r2i_in[0..16].copy_from_slice(b"MNRT-REKY-R2I-V1");
        r2i_in[16..18].copy_from_slice(&ep);
        r2i_in[18..50].copy_from_slice(&old_r2i);
        r2i_in[50..82].copy_from_slice(&old_i2r);
        r2i_in[82..114].copy_from_slice(&new_binding_digest);
        let new_r2i = blake3_hash(&r2i_in);

        let (send_ck, recv_ck) = match self.role {
            SessionRole::Initiator => (new_i2r, new_r2i),
            SessionRole::Responder => (new_r2i, new_i2r),
        };
        self.send_chain_key = send_ck;
        self.recv_chain_key = recv_ck;
        self.epoch = next_epoch;
        self.send_seq = 0;
        self.recv_next_seq = 0;
        self.replay_window = ReplayWindow::new();
        for mk in self.skipped_keys.values_mut() {
            zeroize_32(mk);
        }
        self.skipped_keys.clear();
        Ok(next_epoch)
    }

    /// Zeroizes all chain keys and cached skipped message keys and closes the session.
    pub fn close_and_zeroize(&mut self) {
        zeroize_32(&mut self.send_chain_key);
        zeroize_32(&mut self.recv_chain_key);
        for mk in self.skipped_keys.values_mut() {
            zeroize_32(mk);
        }
        self.skipped_keys.clear();
        self.closed = true;
    }
}

/// Machine-readable report produced by [`run_ratchet_session_conformance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RatchetSessionConformanceReport {
    pub bidirectional_encrypt_decrypt_round_trip_ok: bool,
    pub forward_secrecy_advances_chain_key_ok: bool,
    pub out_of_order_and_replay_window_enforced: bool,
    pub tamper_reflection_and_wrong_aad_rejected: bool,
    pub epoch_rekey_and_close_zeroize_ok: bool,
    pub all_passed: bool,
}

fn sample_pair() -> Result<(RatchetSession, RatchetSession), RatchetError> {
    let k_shared = [0x42u8; 32];
    let binding = [0x24u8; 32];
    let init_id = [0xAAu8; 32];
    let resp_id = [0xBBu8; 32];
    let init = RatchetSession::new(
        SessionRole::Initiator,
        k_shared,
        binding,
        init_id,
        resp_id,
        DEFAULT_MAX_EPOCH_MESSAGES,
    )?;
    let resp = RatchetSession::new(
        SessionRole::Responder,
        k_shared,
        binding,
        init_id,
        resp_id,
        DEFAULT_MAX_EPOCH_MESSAGES,
    )?;
    Ok((init, resp))
}

/// Executes the deterministic `BLAKE3` ratchet session conformance suite.
pub fn run_ratchet_session_conformance() -> Result<RatchetSessionConformanceReport, RatchetError> {
    let (mut init, mut resp) = sample_pair()?;
    let aad = b"mn-channel-v1";

    let ck_before = init.send_chain_key_digest();
    let f0 = init.seal(aad, b"hello-mandrh")?;
    let ck_after = init.send_chain_key_digest();
    let forward_secrecy_advances_chain_key_ok = !ct_eq_32(&ck_before, &ck_after);

    let r0 = resp.seal(aad, b"ack-mandrh")?;
    let mut tampered = f0.clone();
    tampered[RATCHET_HEADER_BYTES] ^= 0x01;
    let tamper_reflection_and_wrong_aad_rejected = init.open(aad, &f0)
        == Err(RatchetError::ReflectionRejected)
        && resp.open(aad, &tampered) == Err(RatchetError::MacMismatch)
        && resp.open(b"wrong-aad", &f0) == Err(RatchetError::MacMismatch);

    let p_init = resp.open(aad, &f0)?;
    let p_resp = init.open(aad, &r0)?;
    let bidirectional_encrypt_decrypt_round_trip_ok =
        p_init == b"hello-mandrh" && p_resp == b"ack-mandrh";

    // Out-of-order delivery: seal seq 1, 2, 3 and open 3, 1, 2, then reject replay of 2.
    let f1 = init.seal(aad, b"msg-1")?;
    let f2 = init.seal(aad, b"msg-2")?;
    let f3 = init.seal(aad, b"msg-3")?;
    let o3 = resp.open(aad, &f3)?;
    let o1 = resp.open(aad, &f1)?;
    let o2 = resp.open(aad, &f2)?;
    let out_of_order_and_replay_window_enforced = o1 == b"msg-1"
        && o2 == b"msg-2"
        && o3 == b"msg-3"
        && resp.open(aad, &f2) == Err(RatchetError::ReplayDetected);

    let new_bind = [0x99u8; 32];
    let ep_i = init.rekey(new_bind)?;
    let ep_r = resp.rekey(new_bind)?;
    let old_epoch_rejected = resp.open(aad, &f3) == Err(RatchetError::EpochMismatch);
    let f_new = init.seal(aad, b"post-rekey")?;
    let p_new = resp.open(aad, &f_new)?;
    init.close_and_zeroize();
    resp.close_and_zeroize();
    let epoch_rekey_and_close_zeroize_ok = ep_i == 1
        && ep_r == 1
        && old_epoch_rejected
        && p_new == b"post-rekey"
        && init.is_closed()
        && init.seal(aad, b"nope") == Err(RatchetError::SessionClosed);

    let all_passed = bidirectional_encrypt_decrypt_round_trip_ok
        && forward_secrecy_advances_chain_key_ok
        && out_of_order_and_replay_window_enforced
        && tamper_reflection_and_wrong_aad_rejected
        && epoch_rekey_and_close_zeroize_ok;

    Ok(RatchetSessionConformanceReport {
        bidirectional_encrypt_decrypt_round_trip_ok,
        forward_secrecy_advances_chain_key_ok,
        out_of_order_and_replay_window_enforced,
        tamper_reflection_and_wrong_aad_rejected,
        epoch_rekey_and_close_zeroize_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forged_frame_does_not_poison_replay_window_or_chain() -> Result<(), RatchetError> {
        let (mut init, mut resp) = sample_pair()?;
        let aad = b"aad";
        let valid = init.seal(aad, b"secret")?;
        let mut forged = valid.clone();
        let last_idx = forged.len() - 1;
        forged[last_idx] ^= 0x80;

        assert_eq!(resp.open(aad, &forged), Err(RatchetError::MacMismatch));
        assert_eq!(resp.open(aad, &valid)?, b"secret");
        Ok(())
    }

    #[test]
    fn rejects_invalid_init_and_window_expiration() -> Result<(), RatchetError> {
        assert_eq!(
            RatchetSession::new(
                SessionRole::Initiator,
                [0u8; 32],
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                10,
            )
            .err(),
            Some(RatchetError::InvalidKeyMaterial)
        );

        let (mut init, mut resp) = sample_pair()?;
        let f0 = init.seal(b"a", b"old")?;
        let mut last = Vec::new();
        for _ in 0..=REPLAY_WINDOW_SIZE {
            last = init.seal(b"a", b"cur")?;
        }
        assert_eq!(resp.open(b"a", &last), Err(RatchetError::WindowExpired));
        assert_eq!(resp.open(b"a", &f0)?, b"old");
        Ok(())
    }

    #[test]
    fn ratchet_session_conformance_passes() -> Result<(), RatchetError> {
        let report = run_ratchet_session_conformance()?;
        assert!(report.all_passed);
        assert!(report.bidirectional_encrypt_decrypt_round_trip_ok);
        assert!(report.forward_secrecy_advances_chain_key_ok);
        assert!(report.out_of_order_and_replay_window_enforced);
        assert!(report.tamper_reflection_and_wrong_aad_rejected);
        assert!(report.epoch_rekey_and_close_zeroize_ok);
        Ok(())
    }
}
