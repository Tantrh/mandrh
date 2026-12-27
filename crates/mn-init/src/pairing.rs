//! Zero-TOFU `srx pair` SAS enrollment and zero-LAN maintenance listener guard.

use crate::sha256::sha256;

/// Domain separator prefixed to every 6-digit pairing SAS derivation.
pub const PAIR_SAS_DOMAIN_TAG: &[u8] = b"MN-PAIR-SAS-V1";

/// Maximum consecutive failed SAS confirmation attempts before permanent lockout.
pub const MAX_SAS_ATTEMPTS: u8 = 3;

/// Transport channel requested during headless appliance pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingChannel {
    ConsoleQrSas,
    OptInBle,
    LanMulticast,
    Ipv6LinkLocal,
}

/// Typed errors emitted by zero-TOFU SAS pairing enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingError {
    AmbientLanListenerForbidden,
    TofuForbidden,
    InvalidPublicKey,
    SasMismatch { attempts_left: u8 },
    PairingLockedOut,
    AlreadyPaired,
}

/// Persisted record emitted after SAS verification succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairedControllerRecord {
    pub controller_pubkey: [u8; 32],
    pub channel: PairingChannel,
    pub sas_verified: bool,
}

/// Derives a deterministic 6-digit decimal SAS code from both public keys and the session nonce.
pub fn compute_sas_code(
    device_pubkey: &[u8; 32],
    controller_pubkey: &[u8; 32],
    nonce: &[u8; 32],
) -> [u8; 6] {
    let mut buf = [0u8; 14 + 32 + 32 + 32];
    buf[0..14].copy_from_slice(PAIR_SAS_DOMAIN_TAG);
    buf[14..46].copy_from_slice(device_pubkey);
    buf[46..78].copy_from_slice(controller_pubkey);
    buf[78..110].copy_from_slice(nonce);
    let digest = sha256(&buf);
    let raw = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let mut code = raw % 1_000_000;
    let mut out = [b'0'; 6];
    let mut idx = 6usize;
    while idx > 0 {
        idx -= 1;
        out[idx] = b'0' + (code % 10) as u8;
        code /= 10;
    }
    out
}

fn ct_eq_6(a: &[u8; 6], b: &[u8; 6]) -> bool {
    let mut diff = 0u8;
    for i in 0..6 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Stateful zero-TOFU pairing session with 3-strike lockout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingSession {
    channel: PairingChannel,
    controller_pubkey: [u8; 32],
    expected_sas: [u8; 6],
    failed_attempts: u8,
    paired: bool,
    locked_out: bool,
}

impl PairingSession {
    /// Starts pairing over an explicit physical or opt-in channel (zero LAN, zero TOFU).
    pub fn start(
        channel: PairingChannel,
        device_pubkey: [u8; 32],
        controller_pubkey: [u8; 32],
        nonce: [u8; 32],
        allow_tofu: bool,
    ) -> Result<Self, PairingError> {
        if matches!(
            channel,
            PairingChannel::LanMulticast | PairingChannel::Ipv6LinkLocal
        ) {
            return Err(PairingError::AmbientLanListenerForbidden);
        }
        if allow_tofu {
            return Err(PairingError::TofuForbidden);
        }
        if device_pubkey == [0u8; 32] || controller_pubkey == [0u8; 32] || nonce == [0u8; 32] {
            return Err(PairingError::InvalidPublicKey);
        }
        Ok(Self {
            channel,
            controller_pubkey,
            expected_sas: compute_sas_code(&device_pubkey, &controller_pubkey, &nonce),
            failed_attempts: 0,
            paired: false,
            locked_out: false,
        })
    }

    /// Returns the expected 6-digit SAS code for console QR/SAS display.
    pub const fn expected_sas(&self) -> [u8; 6] {
        self.expected_sas
    }

    /// Confirms the presented 6-digit SAS code in constant time with 3-strike lockout.
    pub fn confirm_sas(
        &mut self,
        presented: &[u8; 6],
    ) -> Result<PairedControllerRecord, PairingError> {
        if self.paired {
            return Err(PairingError::AlreadyPaired);
        }
        if self.locked_out {
            return Err(PairingError::PairingLockedOut);
        }
        if ct_eq_6(&self.expected_sas, presented) {
            self.paired = true;
            return Ok(PairedControllerRecord {
                controller_pubkey: self.controller_pubkey,
                channel: self.channel,
                sas_verified: true,
            });
        }
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        let remaining = MAX_SAS_ATTEMPTS.saturating_sub(self.failed_attempts);
        if remaining == 0 {
            self.locked_out = true;
            return Err(PairingError::PairingLockedOut);
        }
        Err(PairingError::SasMismatch {
            attempts_left: remaining,
        })
    }
}

/// Measured conformance report covering zero-TOFU SAS pairing invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingConformanceReport {
    pub lan_listeners_blocked: bool,
    pub tofu_blocked: bool,
    pub lockout_enforced: bool,
    pub valid_sas_paired: bool,
    pub all_passed: bool,
}

/// Executes deterministic zero-TOFU `srx pair` conformance checks.
pub fn run_pairing_conformance() -> PairingConformanceReport {
    let dev = [0x11u8; 32];
    let ctl = [0x22u8; 32];
    let nonce = [0x33u8; 32];

    let lan_listeners_blocked =
        PairingSession::start(PairingChannel::LanMulticast, dev, ctl, nonce, false)
            == Err(PairingError::AmbientLanListenerForbidden)
            && PairingSession::start(PairingChannel::Ipv6LinkLocal, dev, ctl, nonce, false)
                == Err(PairingError::AmbientLanListenerForbidden);
    let tofu_blocked = PairingSession::start(PairingChannel::ConsoleQrSas, dev, ctl, nonce, true)
        == Err(PairingError::TofuForbidden);

    let lockout_enforced =
        match PairingSession::start(PairingChannel::OptInBle, dev, ctl, nonce, false) {
            Ok(mut session) => {
                let mut wrong = session.expected_sas();
                wrong[5] = if wrong[5] == b'0' { b'1' } else { b'0' };
                session.confirm_sas(&wrong) == Err(PairingError::SasMismatch { attempts_left: 2 })
                    && session.confirm_sas(&wrong)
                        == Err(PairingError::SasMismatch { attempts_left: 1 })
                    && session.confirm_sas(&wrong) == Err(PairingError::PairingLockedOut)
                    && session.confirm_sas(&session.expected_sas())
                        == Err(PairingError::PairingLockedOut)
            }
            Err(_) => false,
        };

    let valid_sas_paired =
        match PairingSession::start(PairingChannel::ConsoleQrSas, dev, ctl, nonce, false) {
            Ok(mut session) => {
                let sas = session.expected_sas();
                session.confirm_sas(&sas)
                    == Ok(PairedControllerRecord {
                        controller_pubkey: ctl,
                        channel: PairingChannel::ConsoleQrSas,
                        sas_verified: true,
                    })
                    && session.confirm_sas(&sas) == Err(PairingError::AlreadyPaired)
            }
            Err(_) => false,
        };

    let all_passed = lan_listeners_blocked && tofu_blocked && lockout_enforced && valid_sas_paired;
    PairingConformanceReport {
        lan_listeners_blocked,
        tofu_blocked,
        lockout_enforced,
        valid_sas_paired,
        all_passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_keys_and_passes_pairing_conformance() {
        let dev = [1u8; 32];
        let ctl = [2u8; 32];
        let nonce = [3u8; 32];
        assert_eq!(
            PairingSession::start(PairingChannel::ConsoleQrSas, [0u8; 32], ctl, nonce, false),
            Err(PairingError::InvalidPublicKey)
        );
        assert_eq!(
            PairingSession::start(PairingChannel::ConsoleQrSas, dev, [0u8; 32], nonce, false),
            Err(PairingError::InvalidPublicKey)
        );
        assert_eq!(
            PairingSession::start(PairingChannel::ConsoleQrSas, dev, ctl, [0u8; 32], false),
            Err(PairingError::InvalidPublicKey)
        );
        let sas = compute_sas_code(&dev, &ctl, &nonce);
        assert!(sas.iter().all(|b| b.is_ascii_digit()));
        assert!(run_pairing_conformance().all_passed);
    }
}
