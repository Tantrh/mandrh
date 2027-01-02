//! `XChaCha20-Poly1305` `STATE` partition AEAD envelope vault (`MN-1.2`, `ADR-0006`).
//!
//! Format version `2` encrypts `STATE` records with `XChaCha20-Poly1305` under
//! per-epoch `HKDF-SHA256` keys and 24-byte RNG nonces. Version `1` envelopes
//! fail closed with no migration path because `0.0.1` shipped no persistent
//! `STATE` data.

use mn_crypto::{Aead24, Entropy32, HkdfSha256, Kdf32, OsEntropy, XChaCha20Poly1305};

use crate::sha256::ct_eq_32;

/// Magic header identifying a Mandrh `STATE` AEAD envelope.
pub const STATE_AEAD_MAGIC: [u8; 4] = *b"MNSA";

/// Envelope format version `2` (`XChaCha20-Poly1305`; no migration from `v1`).
pub const STATE_AEAD_VERSION: u8 = 2;

/// Fixed `XChaCha20-Poly1305` nonce width in bytes.
pub const STATE_AEAD_NONCE_BYTES: usize = 24;

/// Fixed envelope header width: `magic(4) || ver(1) || kind(1) || epoch(8) || seq(8) || nonce(24)`.
pub const STATE_AEAD_HEADER_BYTES: usize = 46;

/// Fixed `Poly1305` authentication tag width in bytes.
pub const STATE_AEAD_TAG_BYTES: usize = 16;

/// Maximum plaintext record size accepted by [`StateAeadVault`].
pub const MAX_STATE_RECORD_BYTES: usize = 65_536;

/// Domain-separated `STATE` record types bound into authenticated associated data (`AAD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StateRecordKind {
    KernelDb = 1,
    PairedDevices = 2,
    CrlBundle = 3,
    BreakGlassEpoch = 4,
}

impl StateRecordKind {
    const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::KernelDb),
            2 => Some(Self::PairedDevices),
            3 => Some(Self::CrlBundle),
            4 => Some(Self::BreakGlassEpoch),
            _ => None,
        }
    }
}

/// Typed errors emitted by `HKDF-SHA256` derivation and `STATE` AEAD vault operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateAeadError {
    EmptyMasterKey,
    PlaintextTooLarge,
    MalformedEnvelope,
    InvalidMagicOrVersion,
    AuthenticationFailed,
    ReseedRequired,
    EntropyUnavailable,
    RecordKindMismatch {
        expected: StateRecordKind,
        actual: StateRecordKind,
    },
    CounterExhausted,
    EpochRollback {
        envelope_epoch: u64,
        active_epoch: u64,
    },
    EpochAhead {
        envelope_epoch: u64,
        active_epoch: u64,
    },
    NonceReplay {
        epoch: u64,
        seq: u64,
    },
}

/// RFC 5869 `HKDF-Extract` using `HMAC-SHA256`.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    HkdfSha256::extract(salt, ikm)
}

/// RFC 5869 `HKDF-Expand` producing a single 32-byte output key block.
pub fn hkdf_sha256_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    HkdfSha256::expand(prk, info)
}

fn derive_epoch_key(master_key: &[u8], epoch: u64) -> [u8; 32] {
    let prk = hkdf_sha256_extract(&epoch.to_le_bytes(), master_key);
    hkdf_sha256_expand_32(&prk, b"MN-STATE-XCHACHA20POLY1305-V2")
}

fn read_entropy<E: Entropy32>() -> Result<[u8; 32], StateAeadError> {
    E::seed().ok_or(StateAeadError::EntropyUnavailable)
}

fn read_os_entropy() -> Result<[u8; 32], StateAeadError> {
    read_entropy::<OsEntropy>()
}

/// Returns the 24-byte nonce stored in a valid `v2` envelope header.
pub fn envelope_nonce(envelope: &[u8]) -> Result<[u8; STATE_AEAD_NONCE_BYTES], StateAeadError> {
    if envelope.len() < STATE_AEAD_HEADER_BYTES + STATE_AEAD_TAG_BYTES {
        return Err(StateAeadError::MalformedEnvelope);
    }
    if envelope[0..4] != STATE_AEAD_MAGIC || envelope[4] != STATE_AEAD_VERSION {
        return Err(StateAeadError::InvalidMagicOrVersion);
    }
    let mut nonce = [0u8; STATE_AEAD_NONCE_BYTES];
    nonce.copy_from_slice(&envelope[22..STATE_AEAD_HEADER_BYTES]);
    Ok(nonce)
}

/// Epoch-bound `XChaCha20-Poly1305` `STATE` envelope vault chained to a `TPM` NV counter.
#[derive(Debug, Clone)]
pub struct StateAeadVault {
    master_key: Vec<u8>,
    active_epoch: u64,
    next_seq: u64,
    highest_seen_seq: u64,
    rng_key: [u8; 32],
    last_seed: [u8; 32],
    rng_counter: u64,
    fork_generation: u64,
    use_os_entropy: bool,
    reseed_required: bool,
}

impl StateAeadVault {
    /// Creates a new vault bound to `master_key` and `initial_epoch`, seeded from OS entropy.
    pub fn new(master_key: &[u8], initial_epoch: u64) -> Result<Self, StateAeadError> {
        let seed = read_os_entropy()?;
        let mut vault = Self::new_with_seed(master_key, initial_epoch, seed)?;
        vault.use_os_entropy = true;
        Ok(vault)
    }

    /// Creates a new vault with a caller-supplied 32-byte RNG seed.
    pub fn new_with_seed(
        master_key: &[u8],
        initial_epoch: u64,
        seed: [u8; 32],
    ) -> Result<Self, StateAeadError> {
        if master_key.is_empty() {
            return Err(StateAeadError::EmptyMasterKey);
        }
        if seed == [0u8; 32] {
            return Err(StateAeadError::EntropyUnavailable);
        }
        let rng_key = hkdf_sha256_extract(b"MN-STATE-RNG-INIT-V2", &seed);
        Ok(Self {
            master_key: master_key.to_vec(),
            active_epoch: initial_epoch,
            next_seq: 1,
            highest_seen_seq: 0,
            rng_key,
            last_seed: seed,
            rng_counter: 0,
            fork_generation: 0,
            use_os_entropy: false,
            reseed_required: false,
        })
    }

    /// Returns the active `TPM` NV counter epoch.
    pub const fn active_epoch(&self) -> u64 {
        self.active_epoch
    }

    /// Returns `true` when a fork or snapshot restore requires fresh RNG entropy before sealing.
    pub const fn reseed_required(&self) -> bool {
        self.reseed_required
    }

    /// Arms the fork/snapshot reseed barrier on this vault so `seal` fails closed until reseeded.
    pub fn notify_fork(&mut self) {
        self.reseed_required = true;
    }

    /// Clones this vault for a snapshot restore or speculative fork with the reseed barrier armed.
    pub fn snapshot_for_fork(&self) -> Self {
        let mut forked = self.clone();
        forked.reseed_required = true;
        forked
    }

    /// Reseeds the nonce generator after a fork or snapshot restore with fresh 32-byte entropy.
    pub fn reseed(&mut self, fresh_entropy: [u8; 32]) -> Result<(), StateAeadError> {
        if fresh_entropy == [0u8; 32] || ct_eq_32(&fresh_entropy, &self.last_seed) {
            return Err(StateAeadError::EntropyUnavailable);
        }
        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(&self.rng_key);
        ikm[32..].copy_from_slice(&fresh_entropy);
        self.rng_key = hkdf_sha256_extract(b"MN-STATE-RNG-RESEED-V2", &ikm);
        self.last_seed = fresh_entropy;
        self.fork_generation = self.fork_generation.saturating_add(1);
        self.reseed_required = false;
        Ok(())
    }

    /// Reseeds the nonce generator from fresh OS entropy.
    pub fn reseed_from_os(&mut self) -> Result<(), StateAeadError> {
        let fresh = read_os_entropy()?;
        self.reseed(fresh)
    }

    fn next_nonce(
        &mut self,
        epoch: u64,
        seq: u64,
        kind: StateRecordKind,
    ) -> Result<[u8; STATE_AEAD_NONCE_BYTES], StateAeadError> {
        if self.reseed_required {
            return Err(StateAeadError::ReseedRequired);
        }
        if self.use_os_entropy {
            let fresh = read_os_entropy()?;
            let mut ikm = [0u8; 64];
            ikm[..32].copy_from_slice(&self.rng_key);
            ikm[32..].copy_from_slice(&fresh);
            self.rng_key = hkdf_sha256_extract(b"MN-STATE-RNG-MIX-V2", &ikm);
        }
        let mut info = [0u8; 49];
        info[0..16].copy_from_slice(b"MN-STATE-NONCE-2");
        info[16..24].copy_from_slice(&self.fork_generation.to_le_bytes());
        info[24..32].copy_from_slice(&epoch.to_le_bytes());
        info[32..40].copy_from_slice(&seq.to_le_bytes());
        info[40..48].copy_from_slice(&self.rng_counter.to_le_bytes());
        info[48] = kind as u8;

        let material = hkdf_sha256_expand_32(&self.rng_key, &info);
        self.rng_key = hkdf_sha256_expand_32(&self.rng_key, b"MN-STATE-RNG-NEXT-V2");
        self.rng_counter = self.rng_counter.saturating_add(1);

        let mut nonce = [0u8; STATE_AEAD_NONCE_BYTES];
        nonce.copy_from_slice(&material[..STATE_AEAD_NONCE_BYTES]);
        Ok(nonce)
    }

    /// Encrypts and authenticates `plaintext` with `XChaCha20-Poly1305` under header `AAD`.
    pub fn seal(
        &mut self,
        kind: StateRecordKind,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StateAeadError> {
        if plaintext.len() > MAX_STATE_RECORD_BYTES {
            return Err(StateAeadError::PlaintextTooLarge);
        }
        let epoch = self.active_epoch;
        let seq = self.next_seq;
        let nonce = self.next_nonce(epoch, seq, kind)?;
        self.next_seq = self.next_seq.saturating_add(1);
        let key = derive_epoch_key(&self.master_key, epoch);

        let mut out =
            Vec::with_capacity(STATE_AEAD_HEADER_BYTES + plaintext.len() + STATE_AEAD_TAG_BYTES);
        out.extend_from_slice(&STATE_AEAD_MAGIC);
        out.push(STATE_AEAD_VERSION);
        out.push(kind as u8);
        out.extend_from_slice(&epoch.to_le_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&nonce);

        let mut ciphertext = plaintext.to_vec();
        let tag = XChaCha20Poly1305::seal_in_place(&key, &nonce, &out, &mut ciphertext)
            .map_err(|_| StateAeadError::AuthenticationFailed)?;
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Authenticates `envelope` with `XChaCha20-Poly1305`, enforces epoch and sequence monotonicity, and decrypts.
    pub fn open(
        &mut self,
        expected_kind: StateRecordKind,
        envelope: &[u8],
    ) -> Result<Vec<u8>, StateAeadError> {
        if envelope.len() < STATE_AEAD_HEADER_BYTES + STATE_AEAD_TAG_BYTES {
            return Err(StateAeadError::MalformedEnvelope);
        }
        let body_len = envelope.len() - STATE_AEAD_TAG_BYTES;
        let ciphertext_len = body_len - STATE_AEAD_HEADER_BYTES;
        if ciphertext_len > MAX_STATE_RECORD_BYTES {
            return Err(StateAeadError::PlaintextTooLarge);
        }

        if envelope[0..4] != STATE_AEAD_MAGIC || envelope[4] != STATE_AEAD_VERSION {
            return Err(StateAeadError::InvalidMagicOrVersion);
        }

        let mut epoch_bytes = [0u8; 8];
        epoch_bytes.copy_from_slice(&envelope[6..14]);
        let env_epoch = u64::from_le_bytes(epoch_bytes);
        if env_epoch < self.active_epoch {
            return Err(StateAeadError::EpochRollback {
                envelope_epoch: env_epoch,
                active_epoch: self.active_epoch,
            });
        }
        if env_epoch > self.active_epoch {
            return Err(StateAeadError::EpochAhead {
                envelope_epoch: env_epoch,
                active_epoch: self.active_epoch,
            });
        }

        let aad = &envelope[..STATE_AEAD_HEADER_BYTES];
        let mut nonce = [0u8; STATE_AEAD_NONCE_BYTES];
        nonce.copy_from_slice(&envelope[22..STATE_AEAD_HEADER_BYTES]);
        let mut buf = envelope[STATE_AEAD_HEADER_BYTES..body_len].to_vec();
        let mut tag = [0u8; STATE_AEAD_TAG_BYTES];
        tag.copy_from_slice(&envelope[body_len..]);

        let key = derive_epoch_key(&self.master_key, env_epoch);
        XChaCha20Poly1305::open_in_place(&key, &nonce, aad, &mut buf, &tag)
            .map_err(|_| StateAeadError::AuthenticationFailed)?;

        let Some(actual_kind) = StateRecordKind::from_u8(envelope[5]) else {
            return Err(StateAeadError::InvalidMagicOrVersion);
        };
        if actual_kind != expected_kind {
            return Err(StateAeadError::RecordKindMismatch {
                expected: expected_kind,
                actual: actual_kind,
            });
        }

        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&envelope[14..22]);
        let env_seq = u64::from_le_bytes(seq_bytes);
        if env_seq == 0 || env_seq <= self.highest_seen_seq {
            return Err(StateAeadError::NonceReplay {
                epoch: env_epoch,
                seq: env_seq,
            });
        }
        self.highest_seen_seq = env_seq;

        Ok(buf)
    }

    /// Advances the vault epoch and hardware `TPM` NV counter together, resetting sequence guards.
    pub fn advance_epoch(&mut self, hw_tpm_nv_counter: &mut u64) -> Result<u64, StateAeadError> {
        if *hw_tpm_nv_counter < self.active_epoch {
            return Err(StateAeadError::EpochRollback {
                envelope_epoch: *hw_tpm_nv_counter,
                active_epoch: self.active_epoch,
            });
        }
        if *hw_tpm_nv_counter > self.active_epoch {
            return Err(StateAeadError::EpochAhead {
                envelope_epoch: *hw_tpm_nv_counter,
                active_epoch: self.active_epoch,
            });
        }
        let next = self
            .active_epoch
            .checked_add(1)
            .ok_or(StateAeadError::CounterExhausted)?;
        *hw_tpm_nv_counter = next;
        self.active_epoch = next;
        self.next_seq = 1;
        self.highest_seen_seq = 0;
        Ok(next)
    }
}

/// Modelled conformance report covering `STATE` `XChaCha20-Poly1305` AEAD invariants (`MN-1.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateAeadReport {
    pub hkdf_domain_separation_ok: bool,
    pub aead_roundtrip_and_tamper_rejected: bool,
    pub wrong_kind_aad_rejected: bool,
    pub epoch_rollback_and_replay_rejected: bool,
    pub fork_reseed_and_nonce_uniqueness_ok: bool,
    pub legacy_v1_rejected: bool,
    pub all_passed: bool,
}

/// Runs the header, HKDF, and version checks of [`run_state_aead_conformance`].
///
/// The browser island calls this, so that its WASM does not link `XChaCha20-Poly1305`.
pub fn run_state_aead_codec_conformance() -> Result<bool, StateAeadError> {
    let master = b"mandrh-state-aead-conformance-key";
    let key_1 = derive_epoch_key(master, 1);
    let key_2 = derive_epoch_key(master, 2);
    let prk_1 = hkdf_sha256_extract(&1u64.to_le_bytes(), master);
    let hkdf_ok = !ct_eq_32(&key_1, &key_2) && !ct_eq_32(&key_1, &prk_1);

    let mut frame = [0u8; STATE_AEAD_HEADER_BYTES + STATE_AEAD_TAG_BYTES];
    frame[0..4].copy_from_slice(&STATE_AEAD_MAGIC);
    frame[4] = STATE_AEAD_VERSION;
    frame[5] = StateRecordKind::KernelDb as u8;
    let nonce = [0x42u8; STATE_AEAD_NONCE_BYTES];
    frame[22..STATE_AEAD_HEADER_BYTES].copy_from_slice(&nonce);
    let v2_ok = envelope_nonce(&frame)? == nonce;
    frame[4] = 1;
    let v1_rejected = envelope_nonce(&frame) == Err(StateAeadError::InvalidMagicOrVersion);

    Ok(hkdf_ok && v2_ok && v1_rejected)
}

/// Executes the `MN-1.2` `STATE` `XChaCha20-Poly1305` AEAD vault conformance suite.
pub fn run_state_aead_conformance() -> Result<StateAeadReport, StateAeadError> {
    let master = b"mandrh-state-aead-conformance-key";
    let key_1 = derive_epoch_key(master, 1);
    let key_2 = derive_epoch_key(master, 2);
    let prk_1 = hkdf_sha256_extract(&1u64.to_le_bytes(), master);
    let hkdf_domain_separation_ok = !ct_eq_32(&key_1, &key_2) && !ct_eq_32(&key_1, &prk_1);

    let mut vault = StateAeadVault::new(master, 1)?;
    let env_db = vault.seal(StateRecordKind::KernelDb, b"srx-kernel-db-snapshot-v2")?;
    let mut reader = StateAeadVault::new(master, 1)?;
    let plain = reader.open(StateRecordKind::KernelDb, &env_db)?;

    let mut tampered = env_db.clone();
    if let Some(byte) = tampered.get_mut(STATE_AEAD_HEADER_BYTES) {
        *byte ^= 0x01;
    }
    let tamper_rejected = reader.open(StateRecordKind::KernelDb, &tampered)
        == Err(StateAeadError::AuthenticationFailed);
    let aead_roundtrip_and_tamper_rejected =
        plain == b"srx-kernel-db-snapshot-v2" && tamper_rejected;

    let mut legacy_v1 = env_db.clone();
    legacy_v1[4] = 1;
    let legacy_v1_rejected = reader.open(StateRecordKind::KernelDb, &legacy_v1)
        == Err(StateAeadError::InvalidMagicOrVersion);

    let env_devices = vault.seal(StateRecordKind::PairedDevices, b"paired-device-list")?;
    let wrong_kind_aad_rejected = matches!(
        reader.open(StateRecordKind::CrlBundle, &env_devices),
        Err(StateAeadError::RecordKindMismatch {
            expected: StateRecordKind::CrlBundle,
            actual: StateRecordKind::PairedDevices,
        })
    );

    let replay_rejected = matches!(
        reader.open(StateRecordKind::KernelDb, &env_db),
        Err(StateAeadError::NonceReplay { epoch: 1, seq: 1 })
    );

    let mut hw_counter = 1u64;
    let next_epoch = reader.advance_epoch(&mut hw_counter)?;
    let rollback_rejected = matches!(
        reader.open(StateRecordKind::KernelDb, &env_db),
        Err(StateAeadError::EpochRollback {
            envelope_epoch: 1,
            active_epoch: 2,
        })
    );
    let epoch_rollback_and_replay_rejected =
        next_epoch == 2 && replay_rejected && rollback_rejected;

    let mut fork_a = vault.snapshot_for_fork();
    let mut fork_b = vault.snapshot_for_fork();
    let blocked_before_reseed = fork_a.seal(StateRecordKind::KernelDb, b"blocked")
        == Err(StateAeadError::ReseedRequired)
        && fork_b.seal(StateRecordKind::KernelDb, b"blocked")
            == Err(StateAeadError::ReseedRequired);
    fork_a.reseed([0xA1; 32])?;
    fork_b.reseed([0xB2; 32])?;
    let env_a = fork_a.seal(StateRecordKind::KernelDb, b"fork-payload")?;
    let env_b = fork_b.seal(StateRecordKind::KernelDb, b"fork-payload")?;
    let nonce_a = envelope_nonce(&env_a)?;
    let nonce_b = envelope_nonce(&env_b)?;
    let nonce_db = envelope_nonce(&env_db)?;
    let fork_reseed_and_nonce_uniqueness_ok =
        blocked_before_reseed && nonce_a != nonce_b && nonce_a != nonce_db && nonce_b != nonce_db;

    let all_passed = hkdf_domain_separation_ok
        && aead_roundtrip_and_tamper_rejected
        && wrong_kind_aad_rejected
        && epoch_rollback_and_replay_rejected
        && fork_reseed_and_nonce_uniqueness_ok
        && legacy_v1_rejected;

    Ok(StateAeadReport {
        hkdf_domain_separation_ok,
        aead_roundtrip_and_tamper_rejected,
        wrong_kind_aad_rejected,
        epoch_rollback_and_replay_rejected,
        fork_reseed_and_nonce_uniqueness_ok,
        legacy_v1_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    struct NoEntropy;

    impl Entropy32 for NoEntropy {
        fn fill(_: &mut [u8; 32]) -> bool {
            false
        }
    }

    #[test]
    fn a_failed_entropy_source_is_refused() {
        assert_eq!(
            read_entropy::<NoEntropy>(),
            Err(StateAeadError::EntropyUnavailable)
        );
    }

    fn to_hex_32(bytes: &[u8; 32]) -> String {
        let mut out = String::with_capacity(64);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    #[test]
    fn hkdf_extract_matches_rfc5869_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = [
            0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            to_hex_32(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
    }

    #[test]
    fn roundtrip_and_tamper_detection_in_header_nonce_ciphertext_and_tag()
    -> Result<(), StateAeadError> {
        let master = b"test-state-aead-master-key";
        let mut writer = StateAeadVault::new(master, 4)?;
        let env = writer.seal(StateRecordKind::KernelDb, b"mandrh-payload-data-0123456789")?;
        assert_eq!(env[4], STATE_AEAD_VERSION);

        let mut reader = StateAeadVault::new(master, 4)?;
        let mut bad_hdr = env.clone();
        bad_hdr[5] = StateRecordKind::CrlBundle as u8;
        assert_eq!(
            reader.open(StateRecordKind::KernelDb, &bad_hdr),
            Err(StateAeadError::AuthenticationFailed)
        );

        let mut bad_nonce = env.clone();
        bad_nonce[22] ^= 0x01;
        assert_eq!(
            reader.open(StateRecordKind::KernelDb, &bad_nonce),
            Err(StateAeadError::AuthenticationFailed)
        );

        let mut bad_ct = env.clone();
        bad_ct[STATE_AEAD_HEADER_BYTES] ^= 0x80;
        assert_eq!(
            reader.open(StateRecordKind::KernelDb, &bad_ct),
            Err(StateAeadError::AuthenticationFailed)
        );

        let mut bad_tag = env.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        assert_eq!(
            reader.open(StateRecordKind::KernelDb, &bad_tag),
            Err(StateAeadError::AuthenticationFailed)
        );

        assert_eq!(
            reader.open(StateRecordKind::KernelDb, &env)?,
            b"mandrh-payload-data-0123456789"
        );
        Ok(())
    }

    #[test]
    fn rejects_legacy_v1_and_unknown_versions() -> Result<(), StateAeadError> {
        let master = b"test-state-aead-version-key";
        let mut writer = StateAeadVault::new(master, 1)?;
        let env = writer.seal(StateRecordKind::KernelDb, b"payload")?;
        let mut reader = StateAeadVault::new(master, 1)?;

        for bad_ver in [0u8, 1u8, 3u8, 255u8] {
            let mut mutated = env.clone();
            mutated[4] = bad_ver;
            assert_eq!(
                reader.open(StateRecordKind::KernelDb, &mutated),
                Err(StateAeadError::InvalidMagicOrVersion)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_wrong_kind_epoch_rollback_and_replay() -> Result<(), StateAeadError> {
        let master = b"test-state-aead-master-key-2";
        let mut writer = StateAeadVault::new(master, 10)?;
        let env1 = writer.seal(StateRecordKind::PairedDevices, b"dev-1")?;
        let env2 = writer.seal(StateRecordKind::CrlBundle, b"crl-1")?;

        let mut reader = StateAeadVault::new(master, 10)?;
        assert_eq!(
            reader.open(StateRecordKind::KernelDb, &env1),
            Err(StateAeadError::RecordKindMismatch {
                expected: StateRecordKind::KernelDb,
                actual: StateRecordKind::PairedDevices,
            })
        );
        assert_eq!(
            reader.open(StateRecordKind::PairedDevices, &env1)?,
            b"dev-1"
        );
        assert_eq!(
            reader.open(StateRecordKind::PairedDevices, &env1),
            Err(StateAeadError::NonceReplay { epoch: 10, seq: 1 })
        );
        assert_eq!(reader.open(StateRecordKind::CrlBundle, &env2)?, b"crl-1");

        let mut hw = 10u64;
        assert_eq!(reader.advance_epoch(&mut hw)?, 11);
        assert_eq!(
            reader.open(StateRecordKind::CrlBundle, &env2),
            Err(StateAeadError::EpochRollback {
                envelope_epoch: 10,
                active_epoch: 11,
            })
        );
        let future_env = StateAeadVault::new(master, 12)?.seal(StateRecordKind::KernelDb, b"f")?;
        assert_eq!(
            reader.open(StateRecordKind::KernelDb, &future_env),
            Err(StateAeadError::EpochAhead {
                envelope_epoch: 12,
                active_epoch: 11,
            })
        );
        Ok(())
    }

    #[test]
    fn exhausted_epoch_preserves_sequence_state() -> Result<(), StateAeadError> {
        let mut hw = u64::MAX - 1;
        let mut vault = StateAeadVault::new_with_seed(b"test-state-key", hw, [7; 32])?;
        assert_eq!(vault.advance_epoch(&mut hw)?, u64::MAX);
        let kind = StateRecordKind::KernelDb;
        let record = vault.seal(kind, b"data")?;
        assert_eq!(vault.open(kind, &record)?, b"data");
        for _ in 0..2 {
            assert_eq!(
                vault.advance_epoch(&mut hw),
                Err(StateAeadError::CounterExhausted)
            );
            assert_eq!(hw, u64::MAX);
            assert_eq!(vault.active_epoch(), u64::MAX);
            assert_eq!(vault.next_seq, 2);
            assert_eq!(vault.highest_seen_seq, 1);
        }
        Ok(())
    }

    #[test]
    fn nonce_uniqueness_holds_across_epochs_snapshots_and_forks() -> Result<(), StateAeadError> {
        let master = b"test-state-aead-nonce-uniqueness";
        let initial_seed = [0x42; 32];
        assert_eq!(
            StateAeadVault::new_with_seed(master, 1, [0u8; 32]).err(),
            Some(StateAeadError::EntropyUnavailable)
        );

        let mut parent = StateAeadVault::new_with_seed(master, 1, initial_seed)?;
        let mut seen = BTreeSet::new();

        // Sequential records in epoch 1.
        for _ in 0..4 {
            let env = parent.seal(StateRecordKind::KernelDb, b"same-plaintext")?;
            assert!(seen.insert(envelope_nonce(&env)?));
        }

        // Snapshot before epoch advance and fork into two speculative branches.
        let mut fork_a = parent.snapshot_for_fork();
        let mut fork_b = parent.snapshot_for_fork();
        assert!(fork_a.reseed_required());
        assert_eq!(
            fork_a.seal(StateRecordKind::KernelDb, b"same-plaintext"),
            Err(StateAeadError::ReseedRequired)
        );
        assert_eq!(
            fork_a.reseed([0u8; 32]),
            Err(StateAeadError::EntropyUnavailable)
        );
        assert_eq!(
            fork_a.reseed(initial_seed),
            Err(StateAeadError::EntropyUnavailable)
        );

        fork_a.reseed([0x11; 32])?;
        fork_b.reseed([0x22; 32])?;
        for _ in 0..4 {
            let ea = fork_a.seal(StateRecordKind::KernelDb, b"same-plaintext")?;
            let eb = fork_b.seal(StateRecordKind::KernelDb, b"same-plaintext")?;
            assert!(seen.insert(envelope_nonce(&ea)?));
            assert!(seen.insert(envelope_nonce(&eb)?));
        }

        // Advance epoch on parent (resets seq to 1) and verify fresh nonces across epochs.
        let mut nv = 1u64;
        assert_eq!(parent.advance_epoch(&mut nv)?, 2);
        for _ in 0..4 {
            let env = parent.seal(StateRecordKind::KernelDb, b"same-plaintext")?;
            assert!(seen.insert(envelope_nonce(&env)?));
        }

        // Snapshot restore on an OS-entropy vault also enforces reseed barrier.
        let mut live = StateAeadVault::new(master, 2)?;
        live.notify_fork();
        assert_eq!(
            live.seal(StateRecordKind::KernelDb, b"same-plaintext"),
            Err(StateAeadError::ReseedRequired)
        );
        live.reseed_from_os()?;
        let live_env = live.seal(StateRecordKind::KernelDb, b"same-plaintext")?;
        assert!(seen.insert(envelope_nonce(&live_env)?));
        assert_eq!(seen.len(), 17);
        Ok(())
    }

    #[test]
    fn state_aead_conformance_passes() -> Result<(), StateAeadError> {
        let report = run_state_aead_conformance()?;
        assert!(report.all_passed);
        assert!(report.hkdf_domain_separation_ok);
        assert!(report.aead_roundtrip_and_tamper_rejected);
        assert!(report.wrong_kind_aad_rejected);
        assert!(report.epoch_rollback_and_replay_rejected);
        assert!(report.fork_reseed_and_nonce_uniqueness_ok);
        assert!(report.legacy_v1_rejected);
        Ok(())
    }
}
