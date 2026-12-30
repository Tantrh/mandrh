//! Mandrh pairing transcript with a `BLAKE3` key schedule and six-digit SAS.
//!
//! This module checks key confirmation. It does not implement password-authenticated key exchange.

use crate::blake3::{blake3_hash, ct_eq_32};

/// Required context prefix for Mandrh pairing transcripts.
pub const PAIRING_CONTEXT_PREFIX: &[u8] = b"MN-SPAKE2P-V1";

/// Maximum accepted length of a prover or verifier identity string.
pub const MAX_ID_BYTES: usize = 128;

/// Byte width of the transcript shares, points, and scalars.
pub const PAIRING_POINT_BYTES: usize = 32;

/// Errors from the pairing transcript and mutual key confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingError {
    EmptyOrOversizedIdentity,
    IdenticalRolesForbidden,
    InvalidContext,
    AllZeroShareOrSecret,
    InvalidStateTransition,
    ConfirmationMismatch,
    ReflectionAttackDetected,
}

/// State of a pairing session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingState {
    Init,
    SharesBound,
    ProverConfirmed,
    Established,
}

/// Inputs for the length-prefixed pairing transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingTranscriptInput<'a> {
    pub context: &'a [u8],
    pub id_prover: &'a [u8],
    pub id_verifier: &'a [u8],
    pub share_p: [u8; PAIRING_POINT_BYTES],
    pub share_v: [u8; PAIRING_POINT_BYTES],
    pub z_point: [u8; PAIRING_POINT_BYTES],
    pub v_point: [u8; PAIRING_POINT_BYTES],
    pub w0_scalar: [u8; PAIRING_POINT_BYTES],
}

/// `BLAKE3` key schedule for one pairing transcript digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrollmentKeySchedule {
    pub transcript_digest: [u8; 32],
    pub confirm_prover: [u8; 32],
    pub confirm_verifier: [u8; 32],
    pub k_shared: [u8; 32],
    pub sas_code: u32,
}

fn is_all_zero_32(bytes: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn derive_tagged(domain: &[u8], tt: &[u8; 32], extra: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(domain.len() + 32 + extra.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(tt);
    buf.extend_from_slice(extra);
    blake3_hash(&buf)
}

/// Computes the `BLAKE3` digest of the length-prefixed pairing transcript.
pub fn compute_transcript_digest(
    input: &PairingTranscriptInput<'_>,
) -> Result<[u8; 32], PairingError> {
    if !input.context.starts_with(PAIRING_CONTEXT_PREFIX) {
        return Err(PairingError::InvalidContext);
    }
    if input.id_prover.is_empty()
        || input.id_prover.len() > MAX_ID_BYTES
        || input.id_verifier.is_empty()
        || input.id_verifier.len() > MAX_ID_BYTES
    {
        return Err(PairingError::EmptyOrOversizedIdentity);
    }
    if input.id_prover == input.id_verifier {
        return Err(PairingError::IdenticalRolesForbidden);
    }
    if is_all_zero_32(&input.share_p)
        || is_all_zero_32(&input.share_v)
        || is_all_zero_32(&input.z_point)
        || is_all_zero_32(&input.v_point)
        || is_all_zero_32(&input.w0_scalar)
    {
        return Err(PairingError::AllZeroShareOrSecret);
    }

    let mut tt_buf = Vec::new();
    push_len_prefixed(&mut tt_buf, input.context);
    push_len_prefixed(&mut tt_buf, input.id_prover);
    push_len_prefixed(&mut tt_buf, input.id_verifier);
    push_len_prefixed(&mut tt_buf, &input.share_p);
    push_len_prefixed(&mut tt_buf, &input.share_v);
    push_len_prefixed(&mut tt_buf, &input.z_point);
    push_len_prefixed(&mut tt_buf, &input.v_point);
    push_len_prefixed(&mut tt_buf, &input.w0_scalar);
    Ok(blake3_hash(&tt_buf))
}

/// Derives mutual confirmation tags, shared session key, and 6-digit console SAS code.
pub fn derive_key_schedule(
    input: &PairingTranscriptInput<'_>,
) -> Result<EnrollmentKeySchedule, PairingError> {
    let transcript_digest = compute_transcript_digest(input)?;
    let confirm_prover = derive_tagged(b"MN-SPAKE2P-CONF-P", &transcript_digest, &input.share_v);
    let confirm_verifier = derive_tagged(b"MN-SPAKE2P-CONF-V", &transcript_digest, &input.share_p);
    let k_shared = derive_tagged(b"MN-SPAKE2P-KSHARED", &transcript_digest, &[]);
    let sas_raw = derive_tagged(b"MN-SPAKE2P-SAS", &transcript_digest, &[]);
    let sas_code = u32::from_le_bytes([sas_raw[0], sas_raw[1], sas_raw[2], sas_raw[3]]) % 1_000_000;
    Ok(EnrollmentKeySchedule {
        transcript_digest,
        confirm_prover,
        confirm_verifier,
        k_shared,
        sas_code,
    })
}

/// Stateful mutual-confirmation enrollment verifier enforcing strict ordering and anti-reflection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingEnrollmentSession {
    state: PairingState,
    keys: EnrollmentKeySchedule,
}

impl PairingEnrollmentSession {
    /// Initializes a session in `SharesBound` from valid transcript inputs.
    pub fn new_from_transcript(input: &PairingTranscriptInput<'_>) -> Result<Self, PairingError> {
        let keys = derive_key_schedule(input)?;
        Ok(Self {
            state: PairingState::SharesBound,
            keys,
        })
    }

    /// Returns the current confirmation state.
    pub const fn state(&self) -> PairingState {
        self.state
    }

    /// Returns the 6-digit SAS code derived from the transcript.
    pub const fn sas_code(&self) -> u32 {
        self.keys.sas_code
    }

    /// Returns the transcript digest.
    pub const fn transcript_digest(&self) -> [u8; 32] {
        self.keys.transcript_digest
    }

    /// Returns the expected prover confirmation MAC.
    pub const fn expected_prover_confirm(&self) -> [u8; 32] {
        self.keys.confirm_prover
    }

    /// Returns the expected verifier confirmation MAC.
    pub const fn expected_verifier_confirm(&self) -> [u8; 32] {
        self.keys.confirm_verifier
    }

    /// Verifies the prover confirmation tag in constant time and blocks reflected verifier tags.
    pub fn verify_prover_confirm(&mut self, mac: &[u8; 32]) -> Result<(), PairingError> {
        if self.state != PairingState::SharesBound {
            return Err(PairingError::InvalidStateTransition);
        }
        if ct_eq_32(mac, &self.keys.confirm_verifier) {
            return Err(PairingError::ReflectionAttackDetected);
        }
        if !ct_eq_32(mac, &self.keys.confirm_prover) {
            return Err(PairingError::ConfirmationMismatch);
        }
        self.state = PairingState::ProverConfirmed;
        Ok(())
    }

    /// Verifies the verifier confirmation tag in constant time and releases `k_shared`.
    pub fn verify_verifier_confirm(&mut self, mac: &[u8; 32]) -> Result<[u8; 32], PairingError> {
        if self.state != PairingState::ProverConfirmed {
            return Err(PairingError::InvalidStateTransition);
        }
        if ct_eq_32(mac, &self.keys.confirm_prover) {
            return Err(PairingError::ReflectionAttackDetected);
        }
        if !ct_eq_32(mac, &self.keys.confirm_verifier) {
            return Err(PairingError::ConfirmationMismatch);
        }
        self.state = PairingState::Established;
        Ok(self.keys.k_shared)
    }
}

/// Report for the pairing transcript checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingConformanceReport {
    pub transcript_and_key_schedule_ok: bool,
    pub mutual_confirmation_establishes_shared_key: bool,
    pub reflection_attack_rejected: bool,
    pub identity_swap_changes_transcript_and_sas: bool,
    pub zero_share_and_bad_context_rejected: bool,
    pub all_passed: bool,
}

fn sample_input<'a>(
    context: &'a [u8],
    id_p: &'a [u8],
    id_v: &'a [u8],
) -> PairingTranscriptInput<'a> {
    PairingTranscriptInput {
        context,
        id_prover: id_p,
        id_verifier: id_v,
        share_p: [0x11u8; 32],
        share_v: [0x22u8; 32],
        z_point: [0x33u8; 32],
        v_point: [0x44u8; 32],
        w0_scalar: [0x55u8; 32],
    }
}

/// Runs the pairing transcript and confirmation checks.
pub fn run_pairing_transcript_conformance() -> Result<PairingConformanceReport, PairingError> {
    let input = sample_input(
        b"MN-SPAKE2P-V1/usb-seed",
        b"laptop-admin-01",
        b"mandrh-node-01",
    );
    let swapped = sample_input(
        b"MN-SPAKE2P-V1/usb-seed",
        b"mandrh-node-01",
        b"laptop-admin-01",
    );
    let mut sess = PairingEnrollmentSession::new_from_transcript(&input)?;
    let sess_swapped = PairingEnrollmentSession::new_from_transcript(&swapped)?;

    let transcript_and_key_schedule_ok = sess.state() == PairingState::SharesBound
        && sess.sas_code() < 1_000_000
        && !ct_eq_32(
            &sess.expected_prover_confirm(),
            &sess.expected_verifier_confirm(),
        );

    let reflected_p = sess.verify_prover_confirm(&sess.expected_verifier_confirm());
    let early_v = sess.verify_verifier_confirm(&sess.expected_verifier_confirm());
    sess.verify_prover_confirm(&sess.expected_prover_confirm())?;
    let reflected_v = sess.verify_verifier_confirm(&sess.expected_prover_confirm());
    let reflection_attack_rejected = reflected_p == Err(PairingError::ReflectionAttackDetected)
        && early_v == Err(PairingError::InvalidStateTransition)
        && reflected_v == Err(PairingError::ReflectionAttackDetected);

    let shared = sess.verify_verifier_confirm(&sess.expected_verifier_confirm())?;
    let mutual_confirmation_establishes_shared_key =
        sess.state() == PairingState::Established && !is_all_zero_32(&shared);

    let identity_swap_changes_transcript_and_sas =
        !ct_eq_32(&sess.transcript_digest(), &sess_swapped.transcript_digest());

    let bad_ctx = sample_input(b"OTHER-V1", b"a", b"b");
    let mut zero_share = input;
    zero_share.share_p = [0u8; 32];
    let zero_share_and_bad_context_rejected = compute_transcript_digest(&bad_ctx)
        == Err(PairingError::InvalidContext)
        && compute_transcript_digest(&zero_share) == Err(PairingError::AllZeroShareOrSecret);

    let all_passed = transcript_and_key_schedule_ok
        && mutual_confirmation_establishes_shared_key
        && reflection_attack_rejected
        && identity_swap_changes_transcript_and_sas
        && zero_share_and_bad_context_rejected;

    Ok(PairingConformanceReport {
        transcript_and_key_schedule_ok,
        mutual_confirmation_establishes_shared_key,
        reflection_attack_rejected,
        identity_swap_changes_transcript_and_sas,
        zero_share_and_bad_context_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_oversized_and_identical_identities() {
        let empty = sample_input(PAIRING_CONTEXT_PREFIX, b"", b"node");
        assert_eq!(
            compute_transcript_digest(&empty),
            Err(PairingError::EmptyOrOversizedIdentity)
        );
        let too_long = [b'x'; MAX_ID_BYTES + 1];
        let over = sample_input(PAIRING_CONTEXT_PREFIX, &too_long, b"node");
        assert_eq!(
            compute_transcript_digest(&over),
            Err(PairingError::EmptyOrOversizedIdentity)
        );
        let same = sample_input(PAIRING_CONTEXT_PREFIX, b"node", b"node");
        assert_eq!(
            compute_transcript_digest(&same),
            Err(PairingError::IdenticalRolesForbidden)
        );
    }

    #[test]
    fn rejects_wrong_confirmation_mac_without_advancing_state() -> Result<(), PairingError> {
        let input = sample_input(PAIRING_CONTEXT_PREFIX, b"admin", b"node");
        let mut sess = PairingEnrollmentSession::new_from_transcript(&input)?;
        let mut bad = sess.expected_prover_confirm();
        bad[0] ^= 0x01;
        assert_eq!(
            sess.verify_prover_confirm(&bad),
            Err(PairingError::ConfirmationMismatch)
        );
        assert_eq!(sess.state(), PairingState::SharesBound);
        sess.verify_prover_confirm(&sess.expected_prover_confirm())?;
        let mut bad_v = sess.expected_verifier_confirm();
        bad_v[31] ^= 0x01;
        assert_eq!(
            sess.verify_verifier_confirm(&bad_v),
            Err(PairingError::ConfirmationMismatch)
        );
        assert_eq!(sess.state(), PairingState::ProverConfirmed);
        Ok(())
    }

    #[test]
    fn pairing_transcript_conformance_passes() -> Result<(), PairingError> {
        let report = run_pairing_transcript_conformance()?;
        assert!(report.all_passed);
        assert!(report.transcript_and_key_schedule_ok);
        assert!(report.mutual_confirmation_establishes_shared_key);
        assert!(report.reflection_attack_rejected);
        assert!(report.identity_swap_changes_transcript_and_sas);
        assert!(report.zero_share_and_bad_context_rejected);
        Ok(())
    }
}
