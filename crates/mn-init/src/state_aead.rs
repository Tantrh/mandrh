//! Pure-Rust `HKDF-SHA256` Encrypt-then-MAC `STATE` partition AEAD envelope vault (`MN-1.2`).

use crate::sha256::{ct_eq_32, hmac_sha256, sha256};

/// Magic header identifying a Mandrh `STATE` AEAD envelope.
pub const STATE_AEAD_MAGIC: [u8; 4] = *b"MNSA";

/// Frozen envelope format version for [`StateAeadVault`].
pub const STATE_AEAD_VERSION: u8 = 1;

/// Fixed envelope header width: `magic(4) || ver(1) || kind(1) || epoch(8) || seq(8) || salt(8)`.
pub const STATE_AEAD_HEADER_BYTES: usize = 30;

/// Fixed `HMAC-SHA256` authentication tag width in bytes.
pub const STATE_AEAD_TAG_BYTES: usize = 32;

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
    RecordKindMismatch {
        expected: StateRecordKind,
        actual: StateRecordKind,
    },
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
    hmac_sha256(salt, ikm)
}

/// RFC 5869 `HKDF-Expand` producing a single 32-byte output key block.
pub fn hkdf_sha256_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(info.len() + 1);
    input.extend_from_slice(info);
    input.push(0x01);
    hmac_sha256(prk, &input)
}

fn derive_epoch_keys(master_key: &[u8], epoch: u64) -> ([u8; 32], [u8; 32]) {
    let prk = hkdf_sha256_extract(&epoch.to_le_bytes(), master_key);
    let enc_key = hkdf_sha256_expand_32(&prk, b"MN-STATE-ENC-V1");
    let mac_key = hkdf_sha256_expand_32(&prk, b"MN-STATE-MAC-V1");
    (enc_key, mac_key)
}

fn derive_nonce_salt(epoch: u64, seq: u64, kind: StateRecordKind) -> [u8; 8] {
    let mut input = [0u8; 28];
    input[0..11].copy_from_slice(b"MN-NONCE-V1");
    input[11..19].copy_from_slice(&epoch.to_le_bytes());
    input[19..27].copy_from_slice(&seq.to_le_bytes());
    input[27] = kind as u8;
    let digest = sha256(&input);
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&digest[..8]);
    salt
}

fn xor_keystream(
    enc_key: &[u8; 32],
    epoch: u64,
    seq: u64,
    nonce_salt: &[u8; 8],
    data: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut block_input = [0u8; 32];
    block_input[0..8].copy_from_slice(&epoch.to_le_bytes());
    block_input[8..16].copy_from_slice(&seq.to_le_bytes());
    block_input[16..24].copy_from_slice(nonce_salt);

    let mut offset = 0usize;
    let mut block_ctr = 0u64;
    while offset < data.len() {
        block_input[24..32].copy_from_slice(&block_ctr.to_le_bytes());
        let stream = hmac_sha256(enc_key, &block_input);
        let take = (data.len() - offset).min(32);
        for i in 0..take {
            out[offset + i] = data[offset + i] ^ stream[i];
        }
        offset += take;
        block_ctr = block_ctr.wrapping_add(1);
    }
    out
}

/// Epoch-bound Encrypt-then-MAC `STATE` envelope vault chained to a `TPM` NV counter.
#[derive(Debug, Clone)]
pub struct StateAeadVault {
    master_key: Vec<u8>,
    active_epoch: u64,
    next_seq: u64,
    highest_seen_seq: u64,
}

impl StateAeadVault {
    /// Creates a new vault bound to `master_key` and initial `TPM` NV `epoch`.
    pub fn new(master_key: &[u8], initial_epoch: u64) -> Result<Self, StateAeadError> {
        if master_key.is_empty() {
            return Err(StateAeadError::EmptyMasterKey);
        }
        Ok(Self {
            master_key: master_key.to_vec(),
            active_epoch: initial_epoch,
            next_seq: 1,
            highest_seen_seq: 0,
        })
    }

    /// Returns the active `TPM` NV counter epoch.
    pub const fn active_epoch(&self) -> u64 {
        self.active_epoch
    }

    /// Encrypts and authenticates `plaintext` under `kind` AAD and the active epoch.
    pub fn seal(
        &mut self,
        kind: StateRecordKind,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StateAeadError> {
        if plaintext.len() > MAX_STATE_RECORD_BYTES {
            return Err(StateAeadError::PlaintextTooLarge);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let epoch = self.active_epoch;
        let nonce_salt = derive_nonce_salt(epoch, seq, kind);
        let (enc_key, mac_key) = derive_epoch_keys(&self.master_key, epoch);

        let mut out =
            Vec::with_capacity(STATE_AEAD_HEADER_BYTES + plaintext.len() + STATE_AEAD_TAG_BYTES);
        out.extend_from_slice(&STATE_AEAD_MAGIC);
        out.push(STATE_AEAD_VERSION);
        out.push(kind as u8);
        out.extend_from_slice(&epoch.to_le_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&nonce_salt);

        let ciphertext = xor_keystream(&enc_key, epoch, seq, &nonce_salt, plaintext);
        out.extend_from_slice(&ciphertext);

        let tag = hmac_sha256(&mac_key, &out);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Authenticates `envelope` in constant time, enforces epoch and nonce monotonicity, and decrypts.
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

        let (enc_key, mac_key) = derive_epoch_keys(&self.master_key, env_epoch);
        let body = &envelope[..body_len];
        let mut provided_tag = [0u8; 32];
        provided_tag.copy_from_slice(&envelope[body_len..]);
        let expected_tag = hmac_sha256(&mac_key, body);
        if !ct_eq_32(&expected_tag, &provided_tag) {
            return Err(StateAeadError::AuthenticationFailed);
        }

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

        let mut nonce_salt = [0u8; 8];
        nonce_salt.copy_from_slice(&envelope[22..30]);
        let ciphertext = &envelope[STATE_AEAD_HEADER_BYTES..body_len];
        Ok(xor_keystream(
            &enc_key,
            env_epoch,
            env_seq,
            &nonce_salt,
            ciphertext,
        ))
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
        let next = self.active_epoch.saturating_add(1);
        *hw_tpm_nv_counter = next;
        self.active_epoch = next;
        self.next_seq = 1;
        self.highest_seen_seq = 0;
        Ok(next)
    }
}

/// Modelled conformance report covering `STATE` AEAD envelope invariants (`MN-1.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateAeadReport {
    pub hkdf_domain_separation_ok: bool,
    pub aead_roundtrip_and_tamper_rejected: bool,
    pub wrong_kind_aad_rejected: bool,
    pub epoch_rollback_and_replay_rejected: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `MN-1.2` `STATE` AEAD vault conformance suite.
pub fn run_state_aead_conformance() -> Result<StateAeadReport, StateAeadError> {
    let master = b"mandrh-state-aead-conformance-key";
    let (enc_1, mac_1) = derive_epoch_keys(master, 1);
    let (enc_2, _mac_2) = derive_epoch_keys(master, 2);
    let hkdf_domain_separation_ok = !ct_eq_32(&enc_1, &mac_1) && !ct_eq_32(&enc_1, &enc_2);

    let mut vault = StateAeadVault::new(master, 1)?;
    let env_db = vault.seal(StateRecordKind::KernelDb, b"srx-kernel-db-snapshot-v1")?;
    let mut reader = StateAeadVault::new(master, 1)?;
    let plain = reader.open(StateRecordKind::KernelDb, &env_db)?;

    let mut tampered = env_db.clone();
    if let Some(byte) = tampered.get_mut(STATE_AEAD_HEADER_BYTES) {
        *byte ^= 0x01;
    }
    let tamper_rejected = reader.open(StateRecordKind::KernelDb, &tampered)
        == Err(StateAeadError::AuthenticationFailed);
    let aead_roundtrip_and_tamper_rejected =
        plain == b"srx-kernel-db-snapshot-v1" && tamper_rejected;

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

    let all_passed = hkdf_domain_separation_ok
        && aead_roundtrip_and_tamper_rejected
        && wrong_kind_aad_rejected
        && epoch_rollback_and_replay_rejected;

    Ok(StateAeadReport {
        hkdf_domain_separation_ok,
        aead_roundtrip_and_tamper_rejected,
        wrong_kind_aad_rejected,
        epoch_rollback_and_replay_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn roundtrip_and_tamper_detection_in_header_ciphertext_and_tag() -> Result<(), StateAeadError> {
        let master = b"test-state-aead-master-key";
        let mut writer = StateAeadVault::new(master, 4)?;
        let env = writer.seal(StateRecordKind::KernelDb, b"mandrh-payload-data-0123456789")?;

        let mut reader = StateAeadVault::new(master, 4)?;
        let mut bad_hdr = env.clone();
        bad_hdr[5] = StateRecordKind::CrlBundle as u8;
        assert_eq!(
            reader.open(StateRecordKind::KernelDb, &bad_hdr),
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
    fn state_aead_conformance_passes() -> Result<(), StateAeadError> {
        let report = run_state_aead_conformance()?;
        assert!(report.all_passed);
        assert!(report.hkdf_domain_separation_ok);
        assert!(report.aead_roundtrip_and_tamper_rejected);
        assert!(report.wrong_kind_aad_rejected);
        assert!(report.epoch_rollback_and_replay_rejected);
        Ok(())
    }
}
