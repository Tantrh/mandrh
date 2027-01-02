//! Hardened zero-SSH boot state machine (`MN-1.1` and `MN-1.2` modelled sub-gates).

pub mod boot_entries;
pub mod breakglass;
pub mod cmdline_policy;
pub mod dm_live;
pub mod erofs;
pub(crate) mod fsio;
pub mod gpt_layout;
pub mod initrd_cpio;
pub mod lockfile;
pub mod luks2_header;
pub mod nv_counter;
pub mod pairing;
pub mod pe_uki;
pub mod secureboot_db;
pub mod sha256;
pub mod sshsig;
pub mod state_aead;
pub mod state_nv_live;
pub mod swtpm_live;
pub mod sysctl_policy;
pub mod tpm2_wire;
pub mod tpm_eventlog;
pub mod tpm_live;
pub mod uki;
pub mod uki_pe_assemble;
pub mod vacuum;
pub mod verity;

use crate::sha256::{ct_eq_32, hmac_sha256, pcr_extend, sha256 as digest_sha256};

/// Domain separator extended into `TPM PCR 11` immediately before locking.
pub const PCR11_LOCK_SEPARATOR: &[u8] = b"MN-PCR11-LOCK-V1";

/// Magic bytes identifying a Mandrh `STATE` integrity superblock.
pub const STATE_SUPERBLOCK_MAGIC: [u8; 8] = *b"MNST0001";

/// Default `systemd-boot` trial counter for newly staged Slot-B `UKI` boots.
pub const DEFAULT_AB_TRIES: u8 = 3;

const FORBIDDEN_SEED_FIELDS: &[&str] = &[
    "private_key",
    "password",
    "secret",
    "token",
    "ssh_authorized_keys",
    "sshd",
    "lan_listener",
];

/// Boot phases ensuring `TPM PCR 11` locks unconditionally on both success and error paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootPhase {
    Initramfs,
    Pcr11Locked,
    StateMounted,
    RecoveryLocked,
    DaemonRunning,
}

/// Active A/B `UKI` slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UkSlot {
    SlotA,
    SlotB,
}

impl UkSlot {
    const fn to_byte(self) -> u8 {
        match self {
            Self::SlotA => 0,
            Self::SlotB => 1,
        }
    }
}

/// Boot decision after evaluating `systemd-boot` `tries-left` and schema compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackOutcome {
    BlessedActiveSlot,
    RollbackRestoreSlotADb,
    RetryNextBoot { tries_left: u8 },
}

/// Typed errors emitted by initramfs `PCR 11`, `STATE`, seed, break-glass, and A/B guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitError {
    Pcr11NotLocked,
    Pcr11AlreadyLocked,
    StateNotMounted,
    IntegrityTagMismatch,
    StateRollbackDetected { disk: u64, tpm: u64 },
    CounterDesyncAhead { disk: u64, tpm: u64 },
    CounterExhausted,
    InvalidMagic,
    BackupDigestMismatch,
    ForbiddenSeedField(&'static str),
    MissingSeedField(&'static str),
    ChallengeExpired,
    ChallengeMismatch,
    TpmBackendFault,
    InvalidBreakGlassDeviceId,
    InvalidBreakGlassAlgorithm,
    InvalidBreakGlassSignature,
    BreakGlassDisabled,
    RevokedKeyEpoch,
    InvalidBreakGlassTtl,
}

/// Hardware or software `TPM PCR 11` backend interface.
pub trait TpmPcrBackend {
    /// Reads the current 32-byte `PCR 11` register value.
    fn read_pcr11(&self) -> [u8; 32];

    /// Extends `PCR 11` with `event` unless locked or faulted.
    fn extend_pcr11(&mut self, event: &[u8]) -> Result<[u8; 32], InitError>;

    /// Locks `PCR 11` unconditionally for the remainder of the boot cycle.
    fn lock_pcr11(&mut self);

    /// Reports whether `PCR 11` is locked against further extends.
    fn is_pcr11_locked(&self) -> bool;
}

/// Deterministic in-memory `TPM PCR 11` backend for conformance and fault-injection tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftwareTpmPcr11 {
    value: [u8; 32],
    locked: bool,
    fail_next_extend: bool,
}

impl Default for SoftwareTpmPcr11 {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftwareTpmPcr11 {
    /// Creates an unlocked zero-initialized software `PCR 11` register.
    pub const fn new() -> Self {
        Self {
            value: [0u8; 32],
            locked: false,
            fail_next_extend: false,
        }
    }

    /// Injects a single fault on the next `extend_pcr11` call.
    pub fn set_fail_next_extend(&mut self, fail: bool) {
        self.fail_next_extend = fail;
    }
}

impl TpmPcrBackend for SoftwareTpmPcr11 {
    fn read_pcr11(&self) -> [u8; 32] {
        self.value
    }

    fn extend_pcr11(&mut self, event: &[u8]) -> Result<[u8; 32], InitError> {
        if self.locked {
            return Err(InitError::Pcr11AlreadyLocked);
        }
        if self.fail_next_extend {
            self.fail_next_extend = false;
            return Err(InitError::TpmBackendFault);
        }
        self.value = pcr_extend(&self.value, event);
        Ok(self.value)
    }

    fn lock_pcr11(&mut self) {
        self.locked = true;
    }

    fn is_pcr11_locked(&self) -> bool {
        self.locked
    }
}

/// Enforces unconditional `TPM PCR 11` lock before any workload or recovery step runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pcr11Ratchet {
    phase: BootPhase,
    pcr11_locked: bool,
    pcr11_value: [u8; 32],
    events_extended: u32,
}

impl Default for Pcr11Ratchet {
    fn default() -> Self {
        Self::new()
    }
}

impl Pcr11Ratchet {
    /// Creates an initial unlocked initramfs state.
    pub const fn new() -> Self {
        Self {
            phase: BootPhase::Initramfs,
            pcr11_locked: false,
            pcr11_value: [0u8; 32],
            events_extended: 0,
        }
    }

    /// Extends the tracked `PCR 11` digest with `event` while still unlocked.
    pub fn extend_event(&mut self, event: &[u8]) -> Result<[u8; 32], InitError> {
        if self.pcr11_locked {
            return Err(InitError::Pcr11AlreadyLocked);
        }
        self.pcr11_value = pcr_extend(&self.pcr11_value, event);
        self.events_extended = self.events_extended.saturating_add(1);
        Ok(self.pcr11_value)
    }

    /// Extends and locks `TPM PCR 11` unconditionally on mount success or mount error.
    pub fn finish_mount_attempt(&mut self, state_mount_ok: bool) -> BootPhase {
        let mut tpm = SoftwareTpmPcr11::new();
        tpm.value = self.pcr11_value;
        self.finish_mount_with_tpm(&mut tpm, state_mount_ok)
    }

    /// Requests the `PCR 11` lock on all paths. Stay in initramfs until the backend confirms it.
    pub fn finish_mount_with_tpm<B: TpmPcrBackend>(
        &mut self,
        tpm: &mut B,
        state_mount_ok: bool,
    ) -> BootPhase {
        let extend_ok = tpm.extend_pcr11(PCR11_LOCK_SEPARATOR).is_ok();
        if extend_ok {
            self.events_extended = self.events_extended.saturating_add(1);
        }
        tpm.lock_pcr11();
        self.pcr11_locked = tpm.is_pcr11_locked();
        self.pcr11_value = tpm.read_pcr11();
        self.phase = if !self.pcr11_locked {
            BootPhase::Initramfs
        } else if state_mount_ok && extend_ok {
            BootPhase::StateMounted
        } else {
            BootPhase::RecoveryLocked
        };
        self.phase
    }

    /// Enters recovery mode only after `PCR 11` is locked.
    pub fn enter_recovery(&mut self) -> Result<BootPhase, InitError> {
        if !self.pcr11_locked {
            return Err(InitError::Pcr11NotLocked);
        }
        self.phase = BootPhase::RecoveryLocked;
        Ok(self.phase)
    }

    /// Starts `srxd` only after `PCR 11` is locked and `STATE` mounted with integrity verification.
    pub fn start_srxd(&mut self) -> Result<BootPhase, &'static str> {
        if !self.pcr11_locked {
            return Err("PCR 11 must lock before starting srxd");
        }
        if !matches!(self.phase, BootPhase::StateMounted) {
            return Err("STATE partition is not mounted");
        }
        self.phase = BootPhase::DaemonRunning;
        Ok(self.phase)
    }

    /// Reports whether `PCR 11` is locked.
    pub const fn is_locked(&self) -> bool {
        self.pcr11_locked
    }

    /// Returns the tracked 32-byte `PCR 11` digest.
    pub const fn pcr11_value(&self) -> [u8; 32] {
        self.pcr11_value
    }

    /// Returns the count of successfully extended `PCR 11` events.
    pub const fn events_extended(&self) -> u32 {
        self.events_extended
    }
}

/// Authenticated `dm-crypt` + `dm-integrity` `STATE` superblock chained to a `TPM` NV counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateSuperblock {
    pub magic: [u8; 8],
    pub schema_version: u32,
    pub tpm_nv_counter: u64,
    pub min_breakglass_key_epoch: u64,
    pub active_slot: UkSlot,
    pub slot_a_db_sha256: [u8; 32],
    pub dm_integrity_tag: [u8; 32],
}

impl StateSuperblock {
    /// Serializes the authenticated superblock fields into canonical little-endian bytes.
    pub fn canonical_payload(&self) -> [u8; 61] {
        let mut out = [0u8; 61];
        out[0..8].copy_from_slice(&self.magic);
        out[8..12].copy_from_slice(&self.schema_version.to_le_bytes());
        out[12..20].copy_from_slice(&self.tpm_nv_counter.to_le_bytes());
        out[20..28].copy_from_slice(&self.min_breakglass_key_epoch.to_le_bytes());
        out[28] = self.active_slot.to_byte();
        out[29..61].copy_from_slice(&self.slot_a_db_sha256);
        out
    }

    /// Computes and stores the `HMAC-SHA256` `dm_integrity_tag` under `key`.
    pub fn seal(&mut self, key: &[u8]) {
        self.dm_integrity_tag = hmac_sha256(key, &self.canonical_payload());
    }

    /// Verifies superblock magic and `dm_integrity_tag` in constant time.
    pub fn verify_integrity(&self, key: &[u8]) -> Result<(), InitError> {
        if self.magic != STATE_SUPERBLOCK_MAGIC {
            return Err(InitError::InvalidMagic);
        }
        let expected = hmac_sha256(key, &self.canonical_payload());
        if !ct_eq_32(&expected, &self.dm_integrity_tag) {
            return Err(InitError::IntegrityTagMismatch);
        }
        Ok(())
    }
}

/// Fail-closed mount and epoch-commit guard chaining `STATE` to a `TPM` NV monotonic counter.
pub struct StateMountGuard;

impl StateMountGuard {
    /// Verifies integrity tag and exact monotonic counter parity before mounting `STATE`.
    pub fn verify_and_mount(
        sb: &StateSuperblock,
        key: &[u8],
        hw_tpm_nv_counter: u64,
    ) -> Result<(), InitError> {
        sb.verify_integrity(key)?;
        if sb.tpm_nv_counter < hw_tpm_nv_counter {
            return Err(InitError::StateRollbackDetected {
                disk: sb.tpm_nv_counter,
                tpm: hw_tpm_nv_counter,
            });
        }
        if sb.tpm_nv_counter > hw_tpm_nv_counter {
            return Err(InitError::CounterDesyncAhead {
                disk: sb.tpm_nv_counter,
                tpm: hw_tpm_nv_counter,
            });
        }
        Ok(())
    }

    /// Advances the hardware `TPM` NV counter and re-seals the `STATE` superblock atomically.
    pub fn commit_state_epoch(
        sb: &mut StateSuperblock,
        key: &[u8],
        hw_tpm_nv_counter: &mut u64,
    ) -> Result<u64, InitError> {
        Self::verify_and_mount(sb, key, *hw_tpm_nv_counter)?;
        let next = hw_tpm_nv_counter
            .checked_add(1)
            .ok_or(InitError::CounterExhausted)?;
        *hw_tpm_nv_counter = next;
        sb.tpm_nv_counter = next;
        sb.seal(key);
        Ok(next)
    }
}

/// Tracks A/B `UKI` staging, `tries-left=3`, and verified Slot-A `VACUUM INTO` database rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbBootManager {
    pub active_slot: UkSlot,
    pub pending_slot: Option<UkSlot>,
    pub tries_left: u8,
    pub slot_a_db_sha256: [u8; 32],
}

impl AbBootManager {
    /// Creates a boot manager running on `active_slot`.
    pub const fn new(active_slot: UkSlot) -> Self {
        Self {
            active_slot,
            pending_slot: None,
            tries_left: 0,
            slot_a_db_sha256: [0u8; 32],
        }
    }

    /// Stages Slot B with `tries_left = 3` and pins the `SHA-256` digest of Slot A's DB backup.
    pub fn stage_slot_b(&mut self, slot_a_vacuum_db: &[u8]) -> [u8; 32] {
        let digest = digest_sha256(slot_a_vacuum_db);
        self.pending_slot = Some(UkSlot::SlotB);
        self.tries_left = DEFAULT_AB_TRIES;
        self.slot_a_db_sha256 = digest;
        digest
    }

    /// Evaluates one boot attempt and verifies Slot A's DB digest before rollback.
    pub fn evaluate_slot_boot(
        &mut self,
        srxd_healthy: bool,
        db_schema_ok: bool,
        slot_a_backup_bytes: &[u8],
    ) -> Result<RollbackOutcome, InitError> {
        if srxd_healthy && db_schema_ok {
            if let Some(pending) = self.pending_slot.take() {
                self.active_slot = pending;
            }
            self.tries_left = 0;
            return Ok(RollbackOutcome::BlessedActiveSlot);
        }

        let testing_slot_b = matches!(self.pending_slot, Some(UkSlot::SlotB))
            || (self.pending_slot.is_none() && matches!(self.active_slot, UkSlot::SlotB));

        if testing_slot_b {
            if self.tries_left <= 1 {
                let actual = digest_sha256(slot_a_backup_bytes);
                if !ct_eq_32(&actual, &self.slot_a_db_sha256) {
                    return Err(InitError::BackupDigestMismatch);
                }
                self.active_slot = UkSlot::SlotA;
                self.pending_slot = None;
                self.tries_left = 0;
                return Ok(RollbackOutcome::RollbackRestoreSlotADb);
            }
            self.tries_left = self.tries_left.saturating_sub(1);
            return Ok(RollbackOutcome::RetryNextBoot {
                tries_left: self.tries_left,
            });
        }

        self.tries_left = self.tries_left.saturating_sub(1);
        Ok(RollbackOutcome::RetryNextBoot {
            tries_left: self.tries_left,
        })
    }
}

/// Validates offline `mandrh-seed.yaml` to forbid plaintext secrets and ambient SSH listeners.
pub fn validate_seed_yaml(raw: &str) -> Result<(), InitError> {
    let mut has_device_id = false;
    let mut has_enrollment_key = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let Some((key_raw, val_raw)) = cleaned.split_once(':') else {
            continue;
        };
        let key = key_raw.trim().to_ascii_lowercase();
        let val = val_raw.trim().trim_matches('"').trim_matches('\'');

        for &forbidden in FORBIDDEN_SEED_FIELDS {
            if key == forbidden {
                return Err(InitError::ForbiddenSeedField(forbidden));
            }
        }
        if key == "device_id" && !val.is_empty() {
            has_device_id = true;
        }
        if (key == "public_key" || key == "spake2_verifier") && !val.is_empty() {
            has_enrollment_key = true;
        }
    }

    if !has_device_id {
        return Err(InitError::MissingSeedField("device_id"));
    }
    if !has_enrollment_key {
        return Err(InitError::MissingSeedField("public_key_or_spake2_verifier"));
    }
    Ok(())
}

/// Interactive break-glass challenge bound to hardware RNG nonce and monotonic TPM counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakGlassChallenge {
    pub hwrng_nonce: [u8; 32],
    pub tpm_nv_counter: u64,
    pub min_key_epoch: u64,
}

impl BreakGlassChallenge {
    /// Rejects replayed or revoked-epoch recovery responses.
    pub const fn verify_envelope(
        &self,
        response_nonce: [u8; 32],
        key_epoch: u64,
        counter: u64,
    ) -> bool {
        let mut i = 0;
        while i < 32 {
            if self.hwrng_nonce[i] != response_nonce[i] {
                return false;
            }
            i += 1;
        }
        counter == self.tpm_nv_counter && key_epoch >= self.min_key_epoch
    }

    /// Serializes `device_id || hwrng_nonce || tpm_counter || scope || monotonic_ttl`.
    pub fn canonical_envelope_bytes(
        &self,
        device_id: &[u8; 16],
        scope: u16,
        monotonic_ttl_secs: u32,
    ) -> [u8; 62] {
        let mut out = [0u8; 62];
        out[0..16].copy_from_slice(device_id);
        out[16..48].copy_from_slice(&self.hwrng_nonce);
        out[48..56].copy_from_slice(&self.tpm_nv_counter.to_le_bytes());
        out[56..58].copy_from_slice(&scope.to_le_bytes());
        out[58..62].copy_from_slice(&monotonic_ttl_secs.to_le_bytes());
        out
    }

    /// Verifies nonce, monotonic counter, key epoch, and bounded TTL in constant time.
    pub fn verify_envelope_with_ttl(
        &self,
        response_nonce: [u8; 32],
        key_epoch: u64,
        counter: u64,
        issued_at_secs: u64,
        now_secs: u64,
        ttl_secs: u32,
    ) -> Result<(), InitError> {
        if !ct_eq_32(&self.hwrng_nonce, &response_nonce)
            || counter != self.tpm_nv_counter
            || key_epoch < self.min_key_epoch
        {
            return Err(InitError::ChallengeMismatch);
        }
        if now_secs < issued_at_secs
            || now_secs.saturating_sub(issued_at_secs) > u64::from(ttl_secs)
        {
            return Err(InitError::ChallengeExpired);
        }
        Ok(())
    }
}

/// Evaluates A/B `UKI` health blessing versus Slot-A `VACUUM INTO` database restoration.
pub const fn evaluate_ab_boot(
    slot: UkSlot,
    tries_left: u8,
    srxd_healthy: bool,
    db_schema_ok: bool,
) -> RollbackOutcome {
    if srxd_healthy && db_schema_ok {
        return RollbackOutcome::BlessedActiveSlot;
    }
    if matches!(slot, UkSlot::SlotB) && tries_left == 0 {
        return RollbackOutcome::RollbackRestoreSlotADb;
    }
    RollbackOutcome::RetryNextBoot {
        tries_left: tries_left.saturating_sub(1),
    }
}

/// Modelled conformance report covering `MN-1.1` and `MN-1.2` host-init invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mn1InitReport {
    pub pcr11_locked_on_error: bool,
    pub pcr11_locked_on_tpm_fault: bool,
    pub rollback_detected: bool,
    pub ab_rollback_verified: bool,
    pub seed_rejects_secrets: bool,
    pub breakglass_ttl_enforced: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `MN-1.1` and `MN-1.2` conformance suite.
pub fn run_mn1_init_conformance() -> Result<Mn1InitReport, InitError> {
    let mut tpm_err = SoftwareTpmPcr11::new();
    let mut r_err = Pcr11Ratchet::new();
    let err_phase = r_err.finish_mount_with_tpm(&mut tpm_err, false);
    let pcr11_locked_on_error = err_phase == BootPhase::RecoveryLocked
        && r_err.is_locked()
        && tpm_err.is_pcr11_locked()
        && tpm_err.extend_pcr11(b"post-lock").is_err()
        && r_err.start_srxd().is_err();

    let mut tpm_fault = SoftwareTpmPcr11::new();
    tpm_fault.set_fail_next_extend(true);
    let mut r_fault = Pcr11Ratchet::new();
    let fault_phase = r_fault.finish_mount_with_tpm(&mut tpm_fault, true);
    let pcr11_locked_on_tpm_fault = fault_phase == BootPhase::RecoveryLocked
        && r_fault.is_locked()
        && tpm_fault.is_pcr11_locked();

    let key = b"mandrh-mn1-state-key";
    let slot_a_db = b"SQLITE-VACUUM-SLOT-A-V1";
    let mut sb = StateSuperblock {
        magic: STATE_SUPERBLOCK_MAGIC,
        schema_version: 1,
        tpm_nv_counter: 10,
        min_breakglass_key_epoch: 2,
        active_slot: UkSlot::SlotA,
        slot_a_db_sha256: digest_sha256(slot_a_db),
        dm_integrity_tag: [0u8; 32],
    };
    sb.seal(key);
    let mut hw_counter = 10u64;
    StateMountGuard::verify_and_mount(&sb, key, hw_counter)?;
    let _next = StateMountGuard::commit_state_epoch(&mut sb, key, &mut hw_counter)?;
    let stale_sb = StateSuperblock {
        tpm_nv_counter: 10,
        ..sb
    };
    let mut stale_sealed = stale_sb;
    stale_sealed.seal(key);
    let rollback_detected = matches!(
        StateMountGuard::verify_and_mount(&stale_sealed, key, hw_counter),
        Err(InitError::StateRollbackDetected { disk: 10, tpm: 11 })
    );

    let mut ab = AbBootManager::new(UkSlot::SlotA);
    ab.stage_slot_b(slot_a_db);
    let retry1 = ab.evaluate_slot_boot(false, true, slot_a_db)?;
    let retry2 = ab.evaluate_slot_boot(false, true, slot_a_db)?;
    let tampered_rejected = matches!(
        ab.evaluate_slot_boot(false, false, b"TAMPERED"),
        Err(InitError::BackupDigestMismatch)
    );
    let rolled_back = ab.evaluate_slot_boot(false, false, slot_a_db)?;
    let ab_rollback_verified = retry1 == RollbackOutcome::RetryNextBoot { tries_left: 2 }
        && retry2 == RollbackOutcome::RetryNextBoot { tries_left: 1 }
        && tampered_rejected
        && rolled_back == RollbackOutcome::RollbackRestoreSlotADb
        && ab.active_slot == UkSlot::SlotA;

    let seed_rejects_secrets =
        matches!(
            validate_seed_yaml("device_id: node-1\nspake2_verifier: abc\npassword: nope\n"),
            Err(InitError::ForbiddenSeedField("password"))
        ) && validate_seed_yaml("device_id: node-1\nspake2_verifier: v1-hex\n").is_ok();

    let ch = BreakGlassChallenge {
        hwrng_nonce: [0x42u8; 32],
        tpm_nv_counter: hw_counter,
        min_key_epoch: 2,
    };
    let breakglass_ttl_enforced = ch
        .verify_envelope_with_ttl([0x42u8; 32], 2, hw_counter, 100, 160, 60)
        .is_ok()
        && matches!(
            ch.verify_envelope_with_ttl([0x42u8; 32], 2, hw_counter, 100, 161, 60),
            Err(InitError::ChallengeExpired)
        );

    let all_passed = pcr11_locked_on_error
        && pcr11_locked_on_tpm_fault
        && rollback_detected
        && ab_rollback_verified
        && seed_rejects_secrets
        && breakglass_ttl_enforced;

    Ok(Mn1InitReport {
        pcr11_locked_on_error,
        pcr11_locked_on_tpm_fault,
        rollback_detected,
        ab_rollback_verified,
        seed_rejects_secrets,
        breakglass_ttl_enforced,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcr11_locks_even_when_state_mount_fails() {
        let mut r = Pcr11Ratchet::new();
        assert_eq!(r.enter_recovery(), Err(InitError::Pcr11NotLocked));
        assert_eq!(r.finish_mount_attempt(false), BootPhase::RecoveryLocked);
        assert!(r.is_locked());
        assert!(r.start_srxd().is_err());
        assert_eq!(r.extend_event(b"late"), Err(InitError::Pcr11AlreadyLocked));
    }

    #[test]
    fn pcr11_requires_lock_confirmation_before_workloads_or_recovery() {
        #[derive(Default)]
        struct UnconfirmedLock {
            register: SoftwareTpmPcr11,
            attempted: bool,
        }

        impl TpmPcrBackend for UnconfirmedLock {
            fn read_pcr11(&self) -> [u8; 32] {
                self.register.read_pcr11()
            }

            fn extend_pcr11(&mut self, event: &[u8]) -> Result<[u8; 32], InitError> {
                self.register.extend_pcr11(event)
            }

            fn lock_pcr11(&mut self) {
                self.attempted = true;
            }

            fn is_pcr11_locked(&self) -> bool {
                self.register.is_pcr11_locked()
            }
        }

        for mount_ok in [true, false] {
            for extend_ok in [true, false] {
                let mut tpm = UnconfirmedLock::default();
                tpm.register.set_fail_next_extend(!extend_ok);
                let mut ratchet = Pcr11Ratchet::new();
                let phase = ratchet.finish_mount_with_tpm(&mut tpm, mount_ok);
                assert!(tpm.attempted);
                assert_eq!(phase, BootPhase::Initramfs);
                assert!(!ratchet.is_locked());
                assert!(ratchet.start_srxd().is_err());
                assert_eq!(ratchet.enter_recovery(), Err(InitError::Pcr11NotLocked));
                assert_eq!(ratchet.events_extended(), u32::from(extend_ok));
                assert_eq!(ratchet.pcr11_value(), tpm.read_pcr11());
            }
        }
    }

    #[test]
    fn pcr11_locks_on_tpm_extend_fault_and_tracks_events() -> Result<(), InitError> {
        let mut tpm = SoftwareTpmPcr11::new();
        let mut r = Pcr11Ratchet::new();
        let before = r.extend_event(b"initramfs-stage")?;
        assert_ne!(before, [0u8; 32]);
        assert_eq!(r.events_extended(), 1);

        tpm.value = before;
        tpm.set_fail_next_extend(true);
        assert_eq!(
            r.finish_mount_with_tpm(&mut tpm, true),
            BootPhase::RecoveryLocked
        );
        assert!(r.is_locked());
        assert!(tpm.is_pcr11_locked());
        assert_eq!(
            tpm.extend_pcr11(b"after-lock"),
            Err(InitError::Pcr11AlreadyLocked)
        );
        assert_eq!(r.enter_recovery(), Ok(BootPhase::RecoveryLocked));
        assert_eq!(r.pcr11_value(), before);
        Ok(())
    }

    #[test]
    fn exhausted_epoch_preserves_superblock() -> Result<(), InitError> {
        let key = b"test-state-key";
        let mut hw = u64::MAX - 1;
        let mut sb = StateSuperblock {
            magic: STATE_SUPERBLOCK_MAGIC,
            schema_version: 1,
            tpm_nv_counter: hw,
            min_breakglass_key_epoch: 1,
            active_slot: UkSlot::SlotA,
            slot_a_db_sha256: [0; 32],
            dm_integrity_tag: [0; 32],
        };
        sb.seal(key);
        assert_eq!(
            StateMountGuard::commit_state_epoch(&mut sb, key, &mut hw)?,
            u64::MAX
        );
        StateMountGuard::verify_and_mount(&sb, key, hw)?;
        let before = sb;
        for _ in 0..2 {
            assert_eq!(
                StateMountGuard::commit_state_epoch(&mut sb, key, &mut hw),
                Err(InitError::CounterExhausted)
            );
            assert_eq!(sb, before);
            assert_eq!(hw, u64::MAX);
        }
        Ok(())
    }

    #[test]
    fn state_superblock_verifies_hmac_and_tpm_counter_monotonicity() -> Result<(), InitError> {
        let key = b"test-dm-integrity-key";
        let mut sb = StateSuperblock {
            magic: STATE_SUPERBLOCK_MAGIC,
            schema_version: 1,
            tpm_nv_counter: 5,
            min_breakglass_key_epoch: 1,
            active_slot: UkSlot::SlotA,
            slot_a_db_sha256: digest_sha256(b"db"),
            dm_integrity_tag: [0u8; 32],
        };
        sb.seal(key);
        let mut hw = 5u64;
        StateMountGuard::verify_and_mount(&sb, key, hw)?;

        let mut bad_magic = sb;
        bad_magic.magic = *b"BADMAGIC";
        assert_eq!(
            StateMountGuard::verify_and_mount(&bad_magic, key, hw),
            Err(InitError::InvalidMagic)
        );

        let mut tampered = sb;
        tampered.schema_version = 9;
        assert_eq!(
            StateMountGuard::verify_and_mount(&tampered, key, hw),
            Err(InitError::IntegrityTagMismatch)
        );

        assert_eq!(
            StateMountGuard::commit_state_epoch(&mut sb, key, &mut hw)?,
            6
        );
        assert_eq!(sb.tpm_nv_counter, 6);
        assert_eq!(hw, 6);

        assert_eq!(
            StateMountGuard::verify_and_mount(&sb, key, 7),
            Err(InitError::StateRollbackDetected { disk: 6, tpm: 7 })
        );
        assert_eq!(
            StateMountGuard::verify_and_mount(&sb, key, 5),
            Err(InitError::CounterDesyncAhead { disk: 6, tpm: 5 })
        );
        Ok(())
    }

    #[test]
    fn ab_boot_manager_blesses_or_rolls_back_with_digest_check() -> Result<(), InitError> {
        let db = b"slot-a-sqlite-vacuum-snapshot";
        let mut ab = AbBootManager::new(UkSlot::SlotA);
        let pinned = ab.stage_slot_b(db);
        assert_eq!(pinned, digest_sha256(db));
        assert_eq!(ab.tries_left, 3);
        assert_eq!(
            ab.evaluate_slot_boot(true, true, db)?,
            RollbackOutcome::BlessedActiveSlot
        );
        assert_eq!(ab.active_slot, UkSlot::SlotB);
        assert_eq!(ab.pending_slot, None);

        let mut rb = AbBootManager::new(UkSlot::SlotA);
        rb.stage_slot_b(db);
        assert_eq!(
            rb.evaluate_slot_boot(false, true, db)?,
            RollbackOutcome::RetryNextBoot { tries_left: 2 }
        );
        assert_eq!(
            rb.evaluate_slot_boot(false, true, db)?,
            RollbackOutcome::RetryNextBoot { tries_left: 1 }
        );
        assert_eq!(
            rb.evaluate_slot_boot(false, false, b"corrupt"),
            Err(InitError::BackupDigestMismatch)
        );
        assert_eq!(
            rb.evaluate_slot_boot(false, false, db)?,
            RollbackOutcome::RollbackRestoreSlotADb
        );
        assert_eq!(rb.active_slot, UkSlot::SlotA);
        Ok(())
    }

    #[test]
    fn seed_validator_blocks_secrets_and_ssh() {
        assert_eq!(
            validate_seed_yaml("device_id: m1\npublic_key: ed25519:AAA\n"),
            Ok(())
        );
        assert_eq!(
            validate_seed_yaml("device_id: m1\nspake2_verifier: v1\n"),
            Ok(())
        );
        assert_eq!(
            validate_seed_yaml("device_id: m1\npublic_key: x\nsshd: true\n"),
            Err(InitError::ForbiddenSeedField("sshd"))
        );
        assert_eq!(
            validate_seed_yaml("device_id: m1\npublic_key: x\nprivate_key: pem\n"),
            Err(InitError::ForbiddenSeedField("private_key"))
        );
        assert_eq!(
            validate_seed_yaml("public_key: x\n"),
            Err(InitError::MissingSeedField("device_id"))
        );
        assert_eq!(
            validate_seed_yaml("device_id: m1\n"),
            Err(InitError::MissingSeedField("public_key_or_spake2_verifier"))
        );
    }

    #[test]
    fn break_glass_rejects_replay_and_revoked_epoch() {
        let ch = BreakGlassChallenge {
            hwrng_nonce: [7u8; 32],
            tpm_nv_counter: 42,
            min_key_epoch: 3,
        };
        assert!(ch.verify_envelope([7u8; 32], 3, 42));
        assert!(!ch.verify_envelope([8u8; 32], 3, 42));
        assert!(!ch.verify_envelope([7u8; 32], 2, 42));
        assert!(!ch.verify_envelope([7u8; 32], 3, 41));

        let env_bytes = ch.canonical_envelope_bytes(&[9u8; 16], 0x0102, 300);
        assert_eq!(env_bytes.len(), 62);
        assert_eq!(&env_bytes[0..16], &[9u8; 16]);
        assert_eq!(&env_bytes[16..48], &[7u8; 32]);
        assert_eq!(
            ch.verify_envelope_with_ttl([7u8; 32], 3, 42, 1000, 1200, 300),
            Ok(())
        );
        assert_eq!(
            ch.verify_envelope_with_ttl([7u8; 32], 3, 42, 1000, 1301, 300),
            Err(InitError::ChallengeExpired)
        );
        assert_eq!(
            ch.verify_envelope_with_ttl([7u8; 32], 3, 42, 1000, 999, 300),
            Err(InitError::ChallengeExpired)
        );
        assert_eq!(
            ch.verify_envelope_with_ttl([8u8; 32], 3, 42, 1000, 1100, 300),
            Err(InitError::ChallengeMismatch)
        );
    }

    #[test]
    fn slot_b_exhausted_tries_restores_slot_a_db() {
        assert_eq!(
            evaluate_ab_boot(UkSlot::SlotB, 0, false, false),
            RollbackOutcome::RollbackRestoreSlotADb
        );
        assert_eq!(
            evaluate_ab_boot(UkSlot::SlotB, 2, false, true),
            RollbackOutcome::RetryNextBoot { tries_left: 1 }
        );
        assert_eq!(
            evaluate_ab_boot(UkSlot::SlotB, 1, true, true),
            RollbackOutcome::BlessedActiveSlot
        );
    }

    #[test]
    fn mn1_init_conformance_suite_passes() -> Result<(), InitError> {
        let report = run_mn1_init_conformance()?;
        assert!(report.all_passed);
        assert!(report.pcr11_locked_on_error);
        assert!(report.pcr11_locked_on_tpm_fault);
        assert!(report.rollback_detected);
        assert!(report.ab_rollback_verified);
        assert!(report.seed_rejects_secrets);
        assert!(report.breakglass_ttl_enforced);
        Ok(())
    }
}
