//! Short-lived, channel-bound `BLAKE3` attestation capability tokens (`MNAT`, `MN-2`).

use crate::blake3::{blake3_hash, ct_eq_32};
use mn_abi::{AttestTier, HardwareTrustAttrs, MemSafety};
use std::collections::BTreeSet;

/// Wire magic bytes identifying a serialized [`AttestToken`].
pub const ATTEST_TOKEN_MAGIC: [u8; 4] = *b"MNAT";

/// Wire format version for [`AttestToken`].
pub const ATTEST_TOKEN_VERSION: u16 = 1;

/// Fixed byte width of the authenticated token body (excluding trailing `32 B` MAC).
pub const ATTEST_TOKEN_BODY_BYTES: usize = 132;

/// Fixed byte width of a complete encoded [`AttestToken`] (`132 + 32`).
pub const ATTEST_TOKEN_BYTES: usize = 164;

/// Maximum lifetime allowed for an attestation capability token (`15` minutes).
pub const MAX_TOKEN_TTL_SECS: u64 = 900;

/// Maximum number of revoked token IDs stored in memory.
pub const MAX_REVOKED_TOKENS: usize = 128;

/// Capability scope bit: Host RPC invocation.
pub const SCOPE_RPC: u16 = 1 << 0;

/// Capability scope bit: Lineage+IFC `PagedKvPool` access.
pub const SCOPE_KV_POOL: u16 = 1 << 1;

/// Capability scope bit: Cross-node compartment migration.
pub const SCOPE_MIGRATE: u16 = 1 << 2;

/// Capability scope bit: Pinned `VFIO` GPU lane access.
pub const SCOPE_VFIO: u16 = 1 << 3;

/// Union of all defined attestation token capability scope bits.
pub const SCOPE_ALL_VALID: u16 = SCOPE_RPC | SCOPE_KV_POOL | SCOPE_MIGRATE | SCOPE_VFIO;

/// Input bundle used to mint a new [`AttestToken`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenMintRequest {
    pub token_id: [u8; 16],
    pub subject_node_id: [u8; 32],
    pub tls_exporter_key: [u8; 32],
    pub audience: [u8; 16],
    pub trust_attrs: HardwareTrustAttrs,
    pub scope_mask: u16,
    pub crl_epoch: u64,
    pub now_secs: u64,
    pub ttl_secs: u64,
}

/// Caller context required when verifying an encoded [`AttestToken`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenVerifyContext {
    pub expected_subject: [u8; 32],
    pub tls_exporter_key: [u8; 32],
    pub audience: [u8; 16],
    pub required_scope: u16,
    pub required_tier: AttestTier,
    pub require_hw_cap: bool,
    pub now_secs: u64,
}

/// Channel-bound, scope-attenuatable attestation capability token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestToken {
    pub token_id: [u8; 16],
    pub issuer_node_id: [u8; 32],
    pub subject_node_id: [u8; 32],
    pub channel_binding: [u8; 16],
    pub trust_attrs: HardwareTrustAttrs,
    pub scope_mask: u16,
    pub crl_epoch: u64,
    pub issued_at_secs: u64,
    pub expires_at_secs: u64,
    pub mac: [u8; 32],
}

/// Typed errors emitted by [`TokenAuthority`] and the `MNAT` wire codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestTokenError {
    InvalidAuthorityConfig,
    InvalidScopeMask,
    TtlOutOfRange,
    ClockRollback { now: u64, last: u64 },
    StaleCrlEpoch { token: u64, min: u64 },
    InvalidWireFrame,
    MacMismatch,
    IssuerMismatch,
    SubjectMismatch,
    ChannelBindingMismatch,
    TokenExpired,
    TokenNotYetValid,
    TokenRevoked,
    InsufficientScope,
    InsufficientTrustTier,
    MissingHardwareCap,
    AttenuationEscalation,
    RevocationListFull,
}

/// Conformance report emitted by `mn token-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestTokenReport {
    pub mint_encode_decode_and_verify_ok: bool,
    pub tamper_channel_swap_and_audience_mismatch_rejected: bool,
    pub attenuation_narrows_and_blocks_escalation_ok: bool,
    pub expiry_crl_epoch_and_revocation_enforced: bool,
    pub key_rotation_and_mte_hw_cap_orthogonality_ok: bool,
    pub all_passed: bool,
}

/// Derives the `16 B` channel and audience binding tag via domain-separated `BLAKE3`.
pub fn compute_channel_binding(tls_exporter_key: &[u8; 32], audience: &[u8; 16]) -> [u8; 16] {
    let mut buf = [0u8; 16 + 32 + 16];
    buf[0..16].copy_from_slice(b"MN-TOKEN-BIND-V1");
    buf[16..48].copy_from_slice(tls_exporter_key);
    buf[48..64].copy_from_slice(audience);
    let digest = blake3_hash(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn encode_body(token: &AttestToken) -> [u8; ATTEST_TOKEN_BODY_BYTES] {
    let mut out = [0u8; ATTEST_TOKEN_BODY_BYTES];
    out[0..4].copy_from_slice(&ATTEST_TOKEN_MAGIC);
    out[4..6].copy_from_slice(&ATTEST_TOKEN_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&0u16.to_le_bytes());
    out[8..24].copy_from_slice(&token.token_id);
    out[24..56].copy_from_slice(&token.issuer_node_id);
    out[56..88].copy_from_slice(&token.subject_node_id);
    out[88..104].copy_from_slice(&token.channel_binding);
    out[104] = token.trust_attrs.attest as u8;
    out[105] = token.trust_attrs.mem_safety as u8;
    out[106..108].copy_from_slice(&token.scope_mask.to_le_bytes());
    out[108..116].copy_from_slice(&token.crl_epoch.to_le_bytes());
    out[116..124].copy_from_slice(&token.issued_at_secs.to_le_bytes());
    out[124..132].copy_from_slice(&token.expires_at_secs.to_le_bytes());
    out
}

/// Computes the `32 B` `BLAKE3` authentication tag over an encoded token body.
pub fn compute_token_mac(signing_key: &[u8; 32], body: &[u8; ATTEST_TOKEN_BODY_BYTES]) -> [u8; 32] {
    let mut buf = [0u8; 18 + 32 + ATTEST_TOKEN_BODY_BYTES];
    buf[0..18].copy_from_slice(b"MN-ATTEST-TOKEN-V1");
    buf[18..50].copy_from_slice(signing_key);
    buf[50..].copy_from_slice(body);
    blake3_hash(&buf)
}

/// Encodes an [`AttestToken`] into its fixed `164 B` wire frame.
pub fn encode_token(token: &AttestToken) -> [u8; ATTEST_TOKEN_BYTES] {
    let mut out = [0u8; ATTEST_TOKEN_BYTES];
    out[..ATTEST_TOKEN_BODY_BYTES].copy_from_slice(&encode_body(token));
    out[ATTEST_TOKEN_BODY_BYTES..].copy_from_slice(&token.mac);
    out
}

fn parse_attest_tier(byte: u8) -> Result<AttestTier, AttestTokenError> {
    match byte {
        0 => Ok(AttestTier::None),
        1 => Ok(AttestTier::MeasuredBoot),
        2 => Ok(AttestTier::ConfidentialRam),
        _ => Err(AttestTokenError::InvalidWireFrame),
    }
}

fn parse_mem_safety(byte: u8) -> Result<MemSafety, AttestTokenError> {
    match byte {
        0 => Ok(MemSafety::None),
        1 => Ok(MemSafety::ProbabilisticTag),
        2 => Ok(MemSafety::HardwareCap),
        _ => Err(AttestTokenError::InvalidWireFrame),
    }
}

/// Decodes and structurally validates a `164 B` `MNAT` wire frame.
pub fn decode_token(bytes: &[u8]) -> Result<AttestToken, AttestTokenError> {
    if bytes.len() != ATTEST_TOKEN_BYTES || bytes[0..4] != ATTEST_TOKEN_MAGIC {
        return Err(AttestTokenError::InvalidWireFrame);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    if version != ATTEST_TOKEN_VERSION || flags != 0 {
        return Err(AttestTokenError::InvalidWireFrame);
    }
    let attest = parse_attest_tier(bytes[104])?;
    let mem_safety = parse_mem_safety(bytes[105])?;
    let scope_mask = u16::from_le_bytes([bytes[106], bytes[107]]);
    if scope_mask == 0 || (scope_mask & !SCOPE_ALL_VALID) != 0 {
        return Err(AttestTokenError::InvalidWireFrame);
    }
    let crl_epoch = u64::from_le_bytes([
        bytes[108], bytes[109], bytes[110], bytes[111], bytes[112], bytes[113], bytes[114],
        bytes[115],
    ]);
    let issued_at_secs = u64::from_le_bytes([
        bytes[116], bytes[117], bytes[118], bytes[119], bytes[120], bytes[121], bytes[122],
        bytes[123],
    ]);
    let expires_at_secs = u64::from_le_bytes([
        bytes[124], bytes[125], bytes[126], bytes[127], bytes[128], bytes[129], bytes[130],
        bytes[131],
    ]);
    if expires_at_secs <= issued_at_secs
        || expires_at_secs.saturating_sub(issued_at_secs) > MAX_TOKEN_TTL_SECS
    {
        return Err(AttestTokenError::InvalidWireFrame);
    }

    let mut token_id = [0u8; 16];
    let mut issuer_node_id = [0u8; 32];
    let mut subject_node_id = [0u8; 32];
    let mut channel_binding = [0u8; 16];
    let mut mac = [0u8; 32];
    token_id.copy_from_slice(&bytes[8..24]);
    issuer_node_id.copy_from_slice(&bytes[24..56]);
    subject_node_id.copy_from_slice(&bytes[56..88]);
    channel_binding.copy_from_slice(&bytes[88..104]);
    mac.copy_from_slice(&bytes[ATTEST_TOKEN_BODY_BYTES..]);

    Ok(AttestToken {
        token_id,
        issuer_node_id,
        subject_node_id,
        channel_binding,
        trust_attrs: HardwareTrustAttrs { attest, mem_safety },
        scope_mask,
        crl_epoch,
        issued_at_secs,
        expires_at_secs,
        mac,
    })
}

/// Authority that mints, attenuates, revokes, and verifies short-lived `MNAT` tokens.
#[derive(Debug, Clone)]
pub struct TokenAuthority {
    issuer_node_id: [u8; 32],
    signing_key: [u8; 32],
    min_crl_epoch: u64,
    last_now_secs: u64,
    revoked_ids: BTreeSet<[u8; 16]>,
}

impl TokenAuthority {
    /// Creates a new authority after rejecting zero issuer identity or signing key.
    pub fn new(issuer_node_id: [u8; 32], signing_key: [u8; 32]) -> Result<Self, AttestTokenError> {
        if issuer_node_id == [0u8; 32] || signing_key == [0u8; 32] {
            return Err(AttestTokenError::InvalidAuthorityConfig);
        }
        Ok(Self {
            issuer_node_id,
            signing_key,
            min_crl_epoch: 0,
            last_now_secs: 0,
            revoked_ids: BTreeSet::new(),
        })
    }

    /// Mints a channel-bound attestation token within the `<= 900 s` TTL cap.
    pub fn mint(&mut self, req: TokenMintRequest) -> Result<AttestToken, AttestTokenError> {
        self.advance_clock(req.now_secs)?;
        if req.token_id == [0u8; 16] {
            return Err(AttestTokenError::InvalidAuthorityConfig);
        }
        if req.ttl_secs == 0 || req.ttl_secs > MAX_TOKEN_TTL_SECS {
            return Err(AttestTokenError::TtlOutOfRange);
        }
        if req.scope_mask == 0 || (req.scope_mask & !SCOPE_ALL_VALID) != 0 {
            return Err(AttestTokenError::InvalidScopeMask);
        }
        if req.crl_epoch < self.min_crl_epoch {
            return Err(AttestTokenError::StaleCrlEpoch {
                token: req.crl_epoch,
                min: self.min_crl_epoch,
            });
        }
        let mut token = AttestToken {
            token_id: req.token_id,
            issuer_node_id: self.issuer_node_id,
            subject_node_id: req.subject_node_id,
            channel_binding: compute_channel_binding(&req.tls_exporter_key, &req.audience),
            trust_attrs: req.trust_attrs,
            scope_mask: req.scope_mask,
            crl_epoch: req.crl_epoch,
            issued_at_secs: req.now_secs,
            expires_at_secs: req.now_secs.saturating_add(req.ttl_secs),
            mac: [0u8; 32],
        };
        let body = encode_body(&token);
        token.mac = compute_token_mac(&self.signing_key, &body);
        Ok(token)
    }

    /// Derives a strictly narrowed child token without extending lifetime or widening scope.
    pub fn attenuate(
        &self,
        parent: &AttestToken,
        new_token_id: [u8; 16],
        narrowed_scope: u16,
        new_expires_at: u64,
    ) -> Result<AttestToken, AttestTokenError> {
        let parent_body = encode_body(parent);
        let expected_mac = compute_token_mac(&self.signing_key, &parent_body);
        if !ct_eq_32(&expected_mac, &parent.mac) {
            return Err(AttestTokenError::MacMismatch);
        }
        if new_token_id == [0u8; 16] {
            return Err(AttestTokenError::InvalidAuthorityConfig);
        }
        if narrowed_scope == 0
            || (narrowed_scope & !parent.scope_mask) != 0
            || new_expires_at > parent.expires_at_secs
            || new_expires_at <= parent.issued_at_secs
        {
            return Err(AttestTokenError::AttenuationEscalation);
        }
        let mut child = *parent;
        child.token_id = new_token_id;
        child.scope_mask = narrowed_scope;
        child.expires_at_secs = new_expires_at;
        let child_body = encode_body(&child);
        child.mac = compute_token_mac(&self.signing_key, &child_body);
        Ok(child)
    }

    /// Verifies wire frame, MAC, binding, revocation, CRL epoch, window, scope, and hardware trust.
    pub fn verify(
        &mut self,
        raw: &[u8],
        ctx: &TokenVerifyContext,
    ) -> Result<AttestToken, AttestTokenError> {
        let token = decode_token(raw)?;
        self.advance_clock(ctx.now_secs)?;

        let body = encode_body(&token);
        let expected_mac = compute_token_mac(&self.signing_key, &body);
        if !ct_eq_32(&expected_mac, &token.mac) {
            return Err(AttestTokenError::MacMismatch);
        }
        if !ct_eq_32(&token.issuer_node_id, &self.issuer_node_id) {
            return Err(AttestTokenError::IssuerMismatch);
        }
        if !ct_eq_32(&token.subject_node_id, &ctx.expected_subject) {
            return Err(AttestTokenError::SubjectMismatch);
        }
        let expected_binding = compute_channel_binding(&ctx.tls_exporter_key, &ctx.audience);
        if token.channel_binding != expected_binding {
            return Err(AttestTokenError::ChannelBindingMismatch);
        }
        if self.revoked_ids.contains(&token.token_id) {
            return Err(AttestTokenError::TokenRevoked);
        }
        if token.crl_epoch < self.min_crl_epoch {
            return Err(AttestTokenError::StaleCrlEpoch {
                token: token.crl_epoch,
                min: self.min_crl_epoch,
            });
        }
        if ctx.now_secs < token.issued_at_secs {
            return Err(AttestTokenError::TokenNotYetValid);
        }
        if ctx.now_secs >= token.expires_at_secs {
            return Err(AttestTokenError::TokenExpired);
        }
        if (token.scope_mask & ctx.required_scope) != ctx.required_scope {
            return Err(AttestTokenError::InsufficientScope);
        }
        if (token.trust_attrs.attest as u8) < (ctx.required_tier as u8) {
            return Err(AttestTokenError::InsufficientTrustTier);
        }
        if !token
            .trust_attrs
            .satisfies(ctx.required_tier, ctx.require_hw_cap)
        {
            return Err(AttestTokenError::MissingHardwareCap);
        }
        Ok(token)
    }

    /// Revokes a token ID within the bounded revocation set.
    pub fn revoke_token(&mut self, token_id: [u8; 16]) -> Result<(), AttestTokenError> {
        if !self.revoked_ids.contains(&token_id) && self.revoked_ids.len() >= MAX_REVOKED_TOKENS {
            return Err(AttestTokenError::RevocationListFull);
        }
        self.revoked_ids.insert(token_id);
        Ok(())
    }

    /// Ratchets the minimum accepted CRL epoch monotonically.
    pub fn advance_crl_epoch(&mut self, epoch: u64) -> Result<(), AttestTokenError> {
        if epoch < self.min_crl_epoch {
            return Err(AttestTokenError::StaleCrlEpoch {
                token: epoch,
                min: self.min_crl_epoch,
            });
        }
        self.min_crl_epoch = epoch;
        Ok(())
    }

    /// Rotates the authority signing key, invalidating all previously minted tokens.
    pub fn rotate_signing_key(&mut self, new_key: [u8; 32]) -> Result<(), AttestTokenError> {
        if new_key == [0u8; 32] {
            return Err(AttestTokenError::InvalidAuthorityConfig);
        }
        self.signing_key = new_key;
        Ok(())
    }

    fn advance_clock(&mut self, now_secs: u64) -> Result<(), AttestTokenError> {
        if now_secs < self.last_now_secs {
            return Err(AttestTokenError::ClockRollback {
                now: now_secs,
                last: self.last_now_secs,
            });
        }
        self.last_now_secs = now_secs;
        Ok(())
    }
}

/// Runs the deterministic `MN-2` attestation token conformance suite.
pub fn run_attest_token_conformance() -> Result<AttestTokenReport, AttestTokenError> {
    let issuer = [0x10u8; 32];
    let subject = [0x20u8; 32];
    let key = [0x33u8; 32];
    let tls_key = [0x44u8; 32];
    let aud = *b"mandrh-rpc-v1\0\0\0";

    let mut auth = TokenAuthority::new(issuer, key)?;
    let parent = auth.mint(TokenMintRequest {
        token_id: [1u8; 16],
        subject_node_id: subject,
        tls_exporter_key: tls_key,
        audience: aud,
        trust_attrs: HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::ProbabilisticTag,
        },
        scope_mask: SCOPE_RPC | SCOPE_KV_POOL,
        crl_epoch: 5,
        now_secs: 100,
        ttl_secs: 300,
    })?;
    let wire = encode_token(&parent);
    let ctx = TokenVerifyContext {
        expected_subject: subject,
        tls_exporter_key: tls_key,
        audience: aud,
        required_scope: SCOPE_RPC,
        required_tier: AttestTier::MeasuredBoot,
        require_hw_cap: false,
        now_secs: 150,
    };
    let verified = auth.verify(&wire, &ctx)?;
    let mint_encode_decode_and_verify_ok = verified == parent;

    let mut tampered = wire;
    tampered[20] ^= 0x01;
    let mac_err = auth.verify(&tampered, &ctx) == Err(AttestTokenError::MacMismatch);
    let mut wrong_tls = ctx;
    wrong_tls.tls_exporter_key = [0x99u8; 32];
    let ch_err = auth.verify(&wire, &wrong_tls) == Err(AttestTokenError::ChannelBindingMismatch);
    let mut wrong_aud = ctx;
    wrong_aud.audience = *b"other-service\0\0\0";
    let aud_err = auth.verify(&wire, &wrong_aud) == Err(AttestTokenError::ChannelBindingMismatch);
    let tamper_channel_swap_and_audience_mismatch_rejected = mac_err && ch_err && aud_err;

    let child = auth.attenuate(&parent, [2u8; 16], SCOPE_RPC, 250)?;
    let child_wire = encode_token(&child);
    let child_ok = auth.verify(&child_wire, &ctx)?.scope_mask == SCOPE_RPC;
    let widen_err = auth.attenuate(&parent, [3u8; 16], SCOPE_RPC | SCOPE_VFIO, 250)
        == Err(AttestTokenError::AttenuationEscalation);
    let extend_err = auth.attenuate(&parent, [4u8; 16], SCOPE_RPC, 401)
        == Err(AttestTokenError::AttenuationEscalation);
    let attenuation_narrows_and_blocks_escalation_ok = child_ok && widen_err && extend_err;

    let mut exp_ctx = ctx;
    exp_ctx.now_secs = 250;
    let exp_err = auth.verify(&child_wire, &exp_ctx) == Err(AttestTokenError::TokenExpired);
    auth.revoke_token([1u8; 16])?;
    let rev_err = auth.verify(&wire, &exp_ctx) == Err(AttestTokenError::TokenRevoked);
    auth.advance_crl_epoch(6)?;
    let stale_child_wire = encode_token(&{
        let mut t = child;
        t.crl_epoch = 5;
        let b = encode_body(&t);
        t.mac = compute_token_mac(&key, &b);
        t
    });
    let crl_err = matches!(
        auth.verify(&stale_child_wire, &exp_ctx),
        Err(AttestTokenError::StaleCrlEpoch { token: 5, min: 6 })
    );
    let expiry_crl_epoch_and_revocation_enforced = exp_err && rev_err && crl_err;

    let hw_wire = encode_token(&auth.mint(TokenMintRequest {
        token_id: [6u8; 16],
        subject_node_id: subject,
        tls_exporter_key: tls_key,
        audience: aud,
        trust_attrs: HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::ProbabilisticTag,
        },
        scope_mask: SCOPE_RPC,
        crl_epoch: 6,
        now_secs: 260,
        ttl_secs: 60,
    })?);
    let mut hw_ctx = ctx;
    hw_ctx.now_secs = 260;
    hw_ctx.require_hw_cap = true;
    let mte_rejected = auth.verify(&hw_wire, &hw_ctx) == Err(AttestTokenError::MissingHardwareCap);
    auth.rotate_signing_key([0x77u8; 32])?;
    let mut rot_ctx = ctx;
    rot_ctx.now_secs = 260;
    let rot_rejected = auth.verify(&hw_wire, &rot_ctx) == Err(AttestTokenError::MacMismatch);
    let key_rotation_and_mte_hw_cap_orthogonality_ok = mte_rejected && rot_rejected;

    let all_passed = mint_encode_decode_and_verify_ok
        && tamper_channel_swap_and_audience_mismatch_rejected
        && attenuation_narrows_and_blocks_escalation_ok
        && expiry_crl_epoch_and_revocation_enforced
        && key_rotation_and_mte_hw_cap_orthogonality_ok;

    Ok(AttestTokenReport {
        mint_encode_decode_and_verify_ok,
        tamper_channel_swap_and_audience_mismatch_rejected,
        attenuation_narrows_and_blocks_escalation_ok,
        expiry_crl_epoch_and_revocation_enforced,
        key_rotation_and_mte_hw_cap_orthogonality_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_config_ttl_scope_and_wire_frames() {
        assert_eq!(
            TokenAuthority::new([0u8; 32], [1u8; 32]).err(),
            Some(AttestTokenError::InvalidAuthorityConfig)
        );
        assert_eq!(
            decode_token(&[0u8; 10]),
            Err(AttestTokenError::InvalidWireFrame)
        );

        let Ok(mut auth) = TokenAuthority::new([1u8; 32], [2u8; 32]) else {
            panic!("authority creation failed");
        };
        let bad_ttl = auth.mint(TokenMintRequest {
            token_id: [1u8; 16],
            subject_node_id: [3u8; 32],
            tls_exporter_key: [4u8; 32],
            audience: [5u8; 16],
            trust_attrs: HardwareTrustAttrs {
                attest: AttestTier::MeasuredBoot,
                mem_safety: MemSafety::None,
            },
            scope_mask: SCOPE_RPC,
            crl_epoch: 0,
            now_secs: 10,
            ttl_secs: MAX_TOKEN_TTL_SECS + 1,
        });
        assert_eq!(bad_ttl, Err(AttestTokenError::TtlOutOfRange));

        let bad_scope = auth.mint(TokenMintRequest {
            token_id: [1u8; 16],
            subject_node_id: [3u8; 32],
            tls_exporter_key: [4u8; 32],
            audience: [5u8; 16],
            trust_attrs: HardwareTrustAttrs {
                attest: AttestTier::MeasuredBoot,
                mem_safety: MemSafety::None,
            },
            scope_mask: 0x0100,
            crl_epoch: 0,
            now_secs: 10,
            ttl_secs: 60,
        });
        assert_eq!(bad_scope, Err(AttestTokenError::InvalidScopeMask));
    }

    #[test]
    fn conformance_suite_passes() -> Result<(), AttestTokenError> {
        let report = run_attest_token_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
