//! Hardened zero-SSH boot state machine (`MN-1` scaffold).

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

/// Boot decision after evaluating `systemd-boot` `tries-left` and schema compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackOutcome {
    BlessedActiveSlot,
    RollbackRestoreSlotADb,
    RetryNextBoot { tries_left: u8 },
}

/// Enforces unconditional `TPM PCR 11` lock before any workload or recovery step runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pcr11Ratchet {
    phase: BootPhase,
    pcr11_locked: bool,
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
        }
    }

    /// Extends and locks `TPM PCR 11` unconditionally on mount success or mount error.
    pub fn finish_mount_attempt(&mut self, state_mount_ok: bool) -> BootPhase {
        self.pcr11_locked = true;
        self.phase = if state_mount_ok {
            BootPhase::StateMounted
        } else {
            BootPhase::RecoveryLocked
        };
        self.phase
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcr11_locks_even_when_state_mount_fails() {
        let mut r = Pcr11Ratchet::new();
        assert_eq!(r.finish_mount_attempt(false), BootPhase::RecoveryLocked);
        assert!(r.is_locked());
        assert!(r.start_srxd().is_err());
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
}
