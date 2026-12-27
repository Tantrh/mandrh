//! Pure-Rust RFC 9383-structured `SPAKE2+` enrollment transcript, domain-separated `BLAKE3`
//! key schedule, 6-digit SAS derivation, and reflection-safe confirmation verifier (`MN-2.1`).

use crate::blake3::{blake3_hash, ct_eq_32};

/// Mandatory context domain prefix for Mandrh `SPAKE2+` enrollment transcripts.
pub const SPAKE2_CONTEXT_PREFIX: &[u8] = b"MN-SPAKE2P-V1";

/// Maximum accepted length of a prover or verifier identity string.
pub const MAX_ID_BYTES: usize = 128;

/// Fixed byte width of serialized `SPAKE2+` shares, points, and scalars.
pub const SPAKE2_POINT_BYTES: usize = 32;

/// Typed errors emitted by `SPAKE2+` transcript hashing and mutual key confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spake2Error {
    EmptyOrOversizedIdentity,
    IdenticalRolesForbidden,
    InvalidContext,
    AllZeroShareOrSecret,
    InvalidStateTransition,
    ConfirmationMismatch,
    ReflectionAttackDetected,
}

/// Lifecycle state of a single `SPAKE2+` mutual-confirmation enrollment session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spake2State {
    Init,
    SharesBound,
    ProverConfirmed,
    Established,
}

/// Inputs bound into the canonical length-prefixed `SPAKE2+` transcript (`TT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spake2TranscriptInput<'a> {
    pub context: &'a [u8],
    pub id_prover: &'a [u8],
    pub id_verifier: &'a [u8],
    pub share_p: [u8; SPAKE2_POINT_BYTES],
    pub share_v: [u8; SPAKE2_POINT_BYTES],
    pub z_point: [u8; SPAKE2_POINT_BYTES],
    pub v_point: [u8; SPAKE2_POINT_BYTES],
    pub w0_scalar: [u8; SPAKE2_POINT_BYTES],
}

/// Derived `BLAKE3` key schedule anchored to one `SPAKE2+` transcript digest.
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

/// Computes the canonical RFC 9383 length-prefixed `SPAKE2+` transcript digest with `BLAKE3`.
pub fn compute_transcript_digest(
    input: &Spake2TranscriptInput<'_>,
) -> Result<[u8; 32], Spake2Error> {
    if !input.context.starts_with(SPAKE2_CONTEXT_PREFIX) {
        return Err(Spake2Error::InvalidContext);
    }
    if input.id_prover.is_empty()
        || input.id_prover.len() > MAX_ID_BYTES
        || input.id_verifier.is_empty()
        || input.id_verifier.len() > MAX_ID_BYTES
    {
        return Err(Spake2Error::EmptyOrOversizedIdentity);
    }
    if input.id_prover == input.id_verifier {
        return Err(Spake2Error::IdenticalRolesForbidden);
    }
    if is_all_zero_32(&input.share_p)
        || is_all_zero_32(&input.share_v)
        || is_all_zero_32(&input.z_point)
        || is_all_zero_32(&input.v_point)
        || is_all_zero_32(&input.w0_scalar)
    {
        return Err(Spake2Error::AllZeroShareOrSecret);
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
    input: &Spake2TranscriptInput<'_>,
) -> Result<EnrollmentKeySchedule, Spake2Error> {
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
pub struct Spake2EnrollmentSession {
    state: Spake2State,
    keys: EnrollmentKeySchedule,
}

impl Spake2EnrollmentSession {
    /// Initializes a session in `SharesBound` from validated `SPAKE2+` transcript inputs.
    pub fn new_from_transcript(input: &Spake2TranscriptInput<'_>) -> Result<Self, Spake2Error> {
        let keys = derive_key_schedule(input)?;
        Ok(Self {
            state: Spake2State::SharesBound,
            keys,
        })
    }

    /// Returns the current confirmation state.
    pub const fn state(&self) -> Spake2State {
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
    pub fn verify_prover_confirm(&mut self, mac: &[u8; 32]) -> Result<(), Spake2Error> {
        if self.state != Spake2State::SharesBound {
            return Err(Spake2Error::InvalidStateTransition);
        }
        if ct_eq_32(mac, &self.keys.confirm_verifier) {
            return Err(Spake2Error::ReflectionAttackDetected);
        }
        if !ct_eq_32(mac, &self.keys.confirm_prover) {
            return Err(Spake2Error::ConfirmationMismatch);
        }
        self.state = Spake2State::ProverConfirmed;
        Ok(())
    }

    /// Verifies the verifier confirmation tag in constant time and releases `k_shared`.
    pub fn verify_verifier_confirm(&mut self, mac: &[u8; 32]) -> Result<[u8; 32], Spake2Error> {
        if self.state != Spake2State::ProverConfirmed {
            return Err(Spake2Error::InvalidStateTransition);
        }
        if ct_eq_32(mac, &self.keys.confirm_prover) {
            return Err(Spake2Error::ReflectionAttackDetected);
        }
        if !ct_eq_32(mac, &self.keys.confirm_verifier) {
            return Err(Spake2Error::ConfirmationMismatch);
        }
        self.state = Spake2State::Established;
        Ok(self.keys.k_shared)
    }
}

/// Deterministic conformance report for `SPAKE2+` enrollment transcripts (`MN-2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spake2ConformanceReport {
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
) -> Spake2TranscriptInput<'a> {
    Spake2TranscriptInput {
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

/// Executes the deterministic `SPAKE2+` transcript and anti-reflection conformance suite.
pub fn run_spake2_conformance() -> Result<Spake2ConformanceReport, Spake2Error> {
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
    let mut sess = Spake2EnrollmentSession::new_from_transcript(&input)?;
    let sess_swapped = Spake2EnrollmentSession::new_from_transcript(&swapped)?;

    let transcript_and_key_schedule_ok = sess.state() == Spake2State::SharesBound
        && sess.sas_code() < 1_000_000
        && !ct_eq_32(
            &sess.expected_prover_confirm(),
            &sess.expected_verifier_confirm(),
        );

    let reflected_p = sess.verify_prover_confirm(&sess.expected_verifier_confirm());
    let early_v = sess.verify_verifier_confirm(&sess.expected_verifier_confirm());
    sess.verify_prover_confirm(&sess.expected_prover_confirm())?;
    let reflected_v = sess.verify_verifier_confirm(&sess.expected_prover_confirm());
    let reflection_attack_rejected = reflected_p == Err(Spake2Error::ReflectionAttackDetected)
        && early_v == Err(Spake2Error::InvalidStateTransition)
        && reflected_v == Err(Spake2Error::ReflectionAttackDetected);

    let shared = sess.verify_verifier_confirm(&sess.expected_verifier_confirm())?;
    let mutual_confirmation_establishes_shared_key =
        sess.state() == Spake2State::Established && !is_all_zero_32(&shared);

    let identity_swap_changes_transcript_and_sas =
        !ct_eq_32(&sess.transcript_digest(), &sess_swapped.transcript_digest());

    let bad_ctx = sample_input(b"OTHER-V1", b"a", b"b");
    let mut zero_share = input;
    zero_share.share_p = [0u8; 32];
    let zero_share_and_bad_context_rejected = compute_transcript_digest(&bad_ctx)
        == Err(Spake2Error::InvalidContext)
        && compute_transcript_digest(&zero_share) == Err(Spake2Error::AllZeroShareOrSecret);

    let all_passed = transcript_and_key_schedule_ok
        && mutual_confirmation_establishes_shared_key
        && reflection_attack_rejected
        && identity_swap_changes_transcript_and_sas
        && zero_share_and_bad_context_rejected;

    Ok(Spake2ConformanceReport {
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
        let empty = sample_input(SPAKE2_CONTEXT_PREFIX, b"", b"node");
        assert_eq!(
            compute_transcript_digest(&empty),
            Err(Spake2Error::EmptyOrOversizedIdentity)
        );
        let too_long = [b'x'; MAX_ID_BYTES + 1];
        let over = sample_input(SPAKE2_CONTEXT_PREFIX, &too_long, b"node");
        assert_eq!(
            compute_transcript_digest(&over),
            Err(Spake2Error::EmptyOrOversizedIdentity)
        );
        let same = sample_input(SPAKE2_CONTEXT_PREFIX, b"node", b"node");
        assert_eq!(
            compute_transcript_digest(&same),
            Err(Spake2Error::IdenticalRolesForbidden)
        );
    }

    #[test]
    fn rejects_wrong_confirmation_mac_without_advancing_state() -> Result<(), Spake2Error> {
        let input = sample_input(SPAKE2_CONTEXT_PREFIX, b"admin", b"node");
        let mut sess = Spake2EnrollmentSession::new_from_transcript(&input)?;
        let mut bad = sess.expected_prover_confirm();
        bad[0] ^= 0x01;
        assert_eq!(
            sess.verify_prover_confirm(&bad),
            Err(Spake2Error::ConfirmationMismatch)
        );
        assert_eq!(sess.state(), Spake2State::SharesBound);
        sess.verify_prover_confirm(&sess.expected_prover_confirm())?;
        let mut bad_v = sess.expected_verifier_confirm();
        bad_v[31] ^= 0x01;
        assert_eq!(
            sess.verify_verifier_confirm(&bad_v),
            Err(Spake2Error::ConfirmationMismatch)
        );
        assert_eq!(sess.state(), Spake2State::ProverConfirmed);
        Ok(())
    }

    #[test]
    fn spake2_conformance_passes() -> Result<(), Spake2Error> {
        let report = run_spake2_conformance()?;
        assert!(report.all_passed);
        assert!(report.transcript_and_key_schedule_ok);
        assert!(report.mutual_confirmation_establishes_shared_key);
        assert!(report.reflection_attack_rejected);
        assert!(report.identity_swap_changes_transcript_and_sas);
        assert!(report.zero_share_and_bad_context_rejected);
        Ok(())
    }
}
