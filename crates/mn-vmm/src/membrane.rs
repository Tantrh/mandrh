//! Four-lane `AirgapLocal` membrane and replay-once `AgentPolicyGate`.

use crate::{A11yNodeFlags, MembraneMode, VmmError, validate_intent_commit};
use mn_abi::IntentPatch;
use std::collections::BTreeSet;

/// Effect category evaluated by [`FourLaneMembrane`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectLane {
    FilesystemWrite,
    NetworkDnsOrGet,
    CredentialEgress,
    HostRpcSideEffect,
}

/// Decision returned for one effect-lane evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembraneDecision {
    AllowLocalCow,
    QueueIntentPatch,
    AllowSingleReplay,
}

/// Typed errors emitted by [`FourLaneMembrane`] enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembraneError {
    AirgapEgressDenied(EffectLane),
    DuplicateIntentReplay,
    UntrustedAriaInjection,
    NotPromotedForReplay,
    PreconditionMismatch,
}

/// Enforces `AirgapLocal` sealing and single-replay `IntentPatch` commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FourLaneMembrane {
    pub mode: MembraneMode,
    replayed_intents: BTreeSet<([u8; 16], [u8; 32])>,
}

impl Default for FourLaneMembrane {
    fn default() -> Self {
        Self::new()
    }
}

impl FourLaneMembrane {
    /// Creates a new membrane sealed in [`MembraneMode::AirgapLocalSealed`].
    pub const fn new() -> Self {
        Self {
            mode: MembraneMode::AirgapLocalSealed,
            replayed_intents: BTreeSet::new(),
        }
    }

    /// Promotes the winning branch into [`MembraneMode::WinningCommitReplay`].
    pub fn promote_winner(&mut self) {
        self.mode = MembraneMode::WinningCommitReplay;
    }

    /// Returns the membrane to [`MembraneMode::AirgapLocalSealed`].
    pub fn reseal(&mut self) {
        self.mode = MembraneMode::AirgapLocalSealed;
    }

    /// Evaluates one effect lane under the active membrane mode.
    pub const fn evaluate_lane(&self, lane: EffectLane) -> Result<MembraneDecision, MembraneError> {
        match self.mode {
            MembraneMode::AirgapLocalSealed => match lane {
                EffectLane::FilesystemWrite => Ok(MembraneDecision::AllowLocalCow),
                EffectLane::HostRpcSideEffect => Ok(MembraneDecision::QueueIntentPatch),
                EffectLane::NetworkDnsOrGet | EffectLane::CredentialEgress => {
                    Err(MembraneError::AirgapEgressDenied(lane))
                }
            },
            MembraneMode::WinningCommitReplay => match lane {
                EffectLane::FilesystemWrite => Ok(MembraneDecision::AllowLocalCow),
                EffectLane::HostRpcSideEffect
                | EffectLane::NetworkDnsOrGet
                | EffectLane::CredentialEgress => Ok(MembraneDecision::AllowSingleReplay),
            },
        }
    }

    /// Replays a winning `IntentPatch` exactly once after ARIA and precondition checks.
    pub fn replay_intent_once(
        &mut self,
        patch: &IntentPatch,
        a11y: A11yNodeFlags,
        current_tree_oid: Option<[u8; 32]>,
        current_etag: Option<[u8; 32]>,
    ) -> Result<(), MembraneError> {
        if a11y.is_prompt_injection_risk() {
            return Err(MembraneError::UntrustedAriaInjection);
        }
        self.replay_patch_once(patch, current_tree_oid, current_etag)
    }

    /// Shared replay gate for host proposals and checked accessibility events.
    pub(crate) fn replay_patch_once(
        &mut self,
        patch: &IntentPatch,
        current_tree_oid: Option<[u8; 32]>,
        current_etag: Option<[u8; 32]>,
    ) -> Result<(), MembraneError> {
        if !matches!(self.mode, MembraneMode::WinningCommitReplay) {
            return Err(MembraneError::NotPromotedForReplay);
        }
        validate_intent_commit(self.mode, patch, current_tree_oid, current_etag).map_err(
            |err| match err {
                VmmError::PreconditionMismatch => MembraneError::PreconditionMismatch,
                _ => MembraneError::NotPromotedForReplay,
            },
        )?;
        let key = (patch.branch_id, patch.payload_cas);
        if !self.replayed_intents.insert(key) {
            return Err(MembraneError::DuplicateIntentReplay);
        }
        Ok(())
    }
}

/// Measured conformance report covering four-lane membrane and replay-once invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MembraneConformanceReport {
    pub sealed_egress_blocked: bool,
    pub aria_injection_blocked: bool,
    pub precondition_enforced: bool,
    pub duplicate_replay_blocked: bool,
    pub promoted_lanes_allowed: bool,
    pub all_passed: bool,
}

/// Executes deterministic four-lane `AirgapLocal` membrane conformance checks.
pub fn run_membrane_conformance() -> MembraneConformanceReport {
    let mut membrane = FourLaneMembrane::new();
    let sealed_egress_blocked = membrane.evaluate_lane(EffectLane::FilesystemWrite)
        == Ok(MembraneDecision::AllowLocalCow)
        && membrane.evaluate_lane(EffectLane::HostRpcSideEffect)
            == Ok(MembraneDecision::QueueIntentPatch)
        && membrane.evaluate_lane(EffectLane::NetworkDnsOrGet)
            == Err(MembraneError::AirgapEgressDenied(
                EffectLane::NetworkDnsOrGet,
            ))
        && membrane.evaluate_lane(EffectLane::CredentialEgress)
            == Err(MembraneError::AirgapEgressDenied(
                EffectLane::CredentialEgress,
            ));

    let patch = IntentPatch {
        branch_id: [1u8; 16],
        action_kind: 0x0027,
        expected_tree_oid: Some([2u8; 32]),
        etag_digest: Some([3u8; 32]),
        payload_cas: [4u8; 32],
        trace_ctx: [0u8; 24],
    };
    let clean_a11y = A11yNodeFlags {
        untrusted_external: false,
        aria_only_hidden: false,
    };
    let evil_a11y = A11yNodeFlags {
        untrusted_external: true,
        aria_only_hidden: true,
    };

    let blocked_unpromoted =
        membrane.replay_intent_once(&patch, clean_a11y, Some([2; 32]), Some([3; 32]))
            == Err(MembraneError::NotPromotedForReplay);
    membrane.promote_winner();
    let promoted_lanes_allowed = blocked_unpromoted
        && membrane.evaluate_lane(EffectLane::NetworkDnsOrGet)
            == Ok(MembraneDecision::AllowSingleReplay)
        && membrane.evaluate_lane(EffectLane::CredentialEgress)
            == Ok(MembraneDecision::AllowSingleReplay);
    let aria_injection_blocked =
        membrane.replay_intent_once(&patch, evil_a11y, Some([2; 32]), Some([3; 32]))
            == Err(MembraneError::UntrustedAriaInjection);
    let precondition_enforced =
        membrane.replay_intent_once(&patch, clean_a11y, Some([9; 32]), Some([3; 32]))
            == Err(MembraneError::PreconditionMismatch);
    let first_ok = membrane
        .replay_intent_once(&patch, clean_a11y, Some([2; 32]), Some([3; 32]))
        .is_ok();
    let duplicate_replay_blocked = first_ok
        && membrane.replay_intent_once(&patch, clean_a11y, Some([2; 32]), Some([3; 32]))
            == Err(MembraneError::DuplicateIntentReplay);

    let all_passed = sealed_egress_blocked
        && aria_injection_blocked
        && precondition_enforced
        && duplicate_replay_blocked
        && promoted_lanes_allowed;

    MembraneConformanceReport {
        sealed_egress_blocked,
        aria_injection_blocked,
        precondition_enforced,
        duplicate_replay_blocked,
        promoted_lanes_allowed,
        all_passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membrane_enforces_reseal_and_all_conformance_guards() {
        let mut m = FourLaneMembrane::default();
        assert_eq!(m.mode, MembraneMode::AirgapLocalSealed);
        m.promote_winner();
        assert_eq!(m.mode, MembraneMode::WinningCommitReplay);
        assert_eq!(
            m.evaluate_lane(EffectLane::HostRpcSideEffect),
            Ok(MembraneDecision::AllowSingleReplay)
        );
        m.reseal();
        assert_eq!(
            m.evaluate_lane(EffectLane::CredentialEgress),
            Err(MembraneError::AirgapEgressDenied(
                EffectLane::CredentialEgress
            ))
        );
        assert!(run_membrane_conformance().all_passed);
    }
}
