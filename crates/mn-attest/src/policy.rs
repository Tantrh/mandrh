//! Fail-closed Cedar-style orthogonal hardware-trust policy engine (`forbid` overrides `permit`).

use mn_abi::{AttestTier, HardwareTrustAttrs, MemSafety};

/// Maximum rules loaded inside one [`TrustPolicyEngine`].
pub const MAX_POLICY_RULES: usize = 64;

/// Typed errors emitted when registering policy rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    InvalidRuleId,
    DuplicateRuleId,
    RuleLimitExceeded,
}

/// Effect of a single policy rule (`Forbid` always overrides `Permit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyEffect {
    Permit,
    Forbid,
}

/// Structured reason explaining why a request was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    DefaultDenyNoPermit,
    ExplicitForbid(&'static str),
    HardwareCapRequiredMteInsufficient,
    PeerNotAtMonotonicFloor,
}

/// Authorization outcome returned by [`TrustPolicyEngine::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny(DenyReason),
}

/// Compartment workload class evaluated by policy rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadClass {
    UntrustedCodeExec,
    SecretProxyEgress,
    ConfidentialModelInference,
    HostUkiAdmin,
    ReadOnlyLocalInspect,
}

/// Protected action gated by hardware trust, `PCR 11`, and `AirgapLocal` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    RunTool,
    EmitIntent,
    CommitEgress,
    AccessKvSlab,
    BlessUki,
    AttachVfioGpu,
}

/// Runtime evaluation context passed into [`TrustPolicyEngine::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyContext {
    pub workload: WorkloadClass,
    pub action: PolicyAction,
    pub hw_attrs: HardwareTrustAttrs,
    pub peer_min_hw_tier: AttestTier,
    pub airgap_sealed: bool,
    pub pcr11_locked: bool,
    pub mte_claimed_as_hw_cap: bool,
}

/// Single Cedar-style rule scoped by optional `(workload, action)` and trust requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyRule {
    pub id: &'static str,
    pub effect: PolicyEffect,
    pub workload: Option<WorkloadClass>,
    pub action: Option<PolicyAction>,
    pub min_attest: AttestTier,
    pub require_hw_cap: bool,
    pub require_pcr11_locked: bool,
    pub deny_when_airgap_sealed: bool,
}

impl PolicyRule {
    const fn matches_target(&self, workload: WorkloadClass, action: PolicyAction) -> bool {
        let wl_ok = match self.workload {
            Some(expected) => (expected as u8) == (workload as u8),
            None => true,
        };
        let act_ok = match self.action {
            Some(expected) => (expected as u8) == (action as u8),
            None => true,
        };
        wl_ok && act_ok
    }
}

/// Default-deny, forbid-overrides-permit trust-policy evaluator.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustPolicyEngine {
    rules: Vec<PolicyRule>,
}

/// Measured conformance report covering orthogonal hardware-trust policy invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyConformanceReport {
    pub default_deny_enforced: bool,
    pub forbid_overrides_permit: bool,
    pub mte_orthogonal_to_cheri: bool,
    pub pcr11_and_airgap_forbids_enforced: bool,
    pub monotonic_floor_enforced: bool,
    pub all_passed: bool,
}

impl TrustPolicyEngine {
    /// Creates an empty default-deny policy engine.
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Registers one rule, rejecting empty IDs, duplicates, and overflow above `MAX_POLICY_RULES`.
    pub fn add_rule(&mut self, rule: PolicyRule) -> Result<(), PolicyError> {
        if rule.id.trim().is_empty() {
            return Err(PolicyError::InvalidRuleId);
        }
        if self.rules.iter().any(|existing| existing.id == rule.id) {
            return Err(PolicyError::DuplicateRuleId);
        }
        if self.rules.len() >= MAX_POLICY_RULES {
            return Err(PolicyError::RuleLimitExceeded);
        }
        self.rules.push(rule);
        Ok(())
    }

    /// Returns the normative Mandrh baseline policy engine.
    pub fn mandrh_default() -> Self {
        let mut engine = Self::new();
        let baseline = [
            PolicyRule {
                id: "forbid-airgap-egress",
                effect: PolicyEffect::Forbid,
                workload: None,
                action: Some(PolicyAction::CommitEgress),
                min_attest: AttestTier::None,
                require_hw_cap: false,
                require_pcr11_locked: false,
                deny_when_airgap_sealed: true,
            },
            PolicyRule {
                id: "forbid-unlocked-pcr11-exec",
                effect: PolicyEffect::Forbid,
                workload: Some(WorkloadClass::UntrustedCodeExec),
                action: None,
                min_attest: AttestTier::None,
                require_hw_cap: false,
                require_pcr11_locked: true,
                deny_when_airgap_sealed: false,
            },
            PolicyRule {
                id: "forbid-unlocked-pcr11-uki",
                effect: PolicyEffect::Forbid,
                workload: Some(WorkloadClass::HostUkiAdmin),
                action: Some(PolicyAction::BlessUki),
                min_attest: AttestTier::MeasuredBoot,
                require_hw_cap: false,
                require_pcr11_locked: true,
                deny_when_airgap_sealed: false,
            },
            PolicyRule {
                id: "forbid-unattested-confidential-kv",
                effect: PolicyEffect::Forbid,
                workload: Some(WorkloadClass::ConfidentialModelInference),
                action: Some(PolicyAction::AccessKvSlab),
                min_attest: AttestTier::ConfidentialRam,
                require_hw_cap: false,
                require_pcr11_locked: true,
                deny_when_airgap_sealed: false,
            },
            PolicyRule {
                id: "permit-exec-tool",
                effect: PolicyEffect::Permit,
                workload: Some(WorkloadClass::UntrustedCodeExec),
                action: Some(PolicyAction::RunTool),
                min_attest: AttestTier::None,
                require_hw_cap: false,
                require_pcr11_locked: true,
                deny_when_airgap_sealed: false,
            },
            PolicyRule {
                id: "permit-exec-intent",
                effect: PolicyEffect::Permit,
                workload: Some(WorkloadClass::UntrustedCodeExec),
                action: Some(PolicyAction::EmitIntent),
                min_attest: AttestTier::None,
                require_hw_cap: false,
                require_pcr11_locked: true,
                deny_when_airgap_sealed: false,
            },
            PolicyRule {
                id: "permit-proxy-egress",
                effect: PolicyEffect::Permit,
                workload: Some(WorkloadClass::SecretProxyEgress),
                action: Some(PolicyAction::CommitEgress),
                min_attest: AttestTier::MeasuredBoot,
                require_hw_cap: false,
                require_pcr11_locked: true,
                deny_when_airgap_sealed: true,
            },
            PolicyRule {
                id: "permit-confidential-kv",
                effect: PolicyEffect::Permit,
                workload: Some(WorkloadClass::ConfidentialModelInference),
                action: Some(PolicyAction::AccessKvSlab),
                min_attest: AttestTier::ConfidentialRam,
                require_hw_cap: false,
                require_pcr11_locked: true,
                deny_when_airgap_sealed: false,
            },
            PolicyRule {
                id: "permit-uki-bless",
                effect: PolicyEffect::Permit,
                workload: Some(WorkloadClass::HostUkiAdmin),
                action: Some(PolicyAction::BlessUki),
                min_attest: AttestTier::MeasuredBoot,
                require_hw_cap: false,
                require_pcr11_locked: true,
                deny_when_airgap_sealed: false,
            },
            PolicyRule {
                id: "permit-vfio-gpu",
                effect: PolicyEffect::Permit,
                workload: Some(WorkloadClass::UntrustedCodeExec),
                action: Some(PolicyAction::AttachVfioGpu),
                min_attest: AttestTier::MeasuredBoot,
                require_hw_cap: false,
                require_pcr11_locked: true,
                deny_when_airgap_sealed: false,
            },
            PolicyRule {
                id: "permit-readonly-inspect",
                effect: PolicyEffect::Permit,
                workload: Some(WorkloadClass::ReadOnlyLocalInspect),
                action: Some(PolicyAction::RunTool),
                min_attest: AttestTier::None,
                require_hw_cap: false,
                require_pcr11_locked: false,
                deny_when_airgap_sealed: false,
            },
        ];
        engine.rules.extend_from_slice(&baseline);
        engine
    }

    /// Evaluates `ctx` under default-deny and `forbid`-overrides-`permit` semantics.
    pub fn evaluate(&self, ctx: &PolicyContext) -> PolicyDecision {
        if ctx.mte_claimed_as_hw_cap {
            return PolicyDecision::Deny(DenyReason::HardwareCapRequiredMteInsufficient);
        }
        if (ctx.hw_attrs.attest as u8) < (ctx.peer_min_hw_tier as u8) {
            return PolicyDecision::Deny(DenyReason::PeerNotAtMonotonicFloor);
        }

        for rule in &self.rules {
            if !matches!(rule.effect, PolicyEffect::Forbid)
                || !rule.matches_target(ctx.workload, ctx.action)
            {
                continue;
            }
            let airgap_hit = rule.deny_when_airgap_sealed && ctx.airgap_sealed;
            let pcr11_hit = rule.require_pcr11_locked && !ctx.pcr11_locked;
            let hw_hit = !ctx.hw_attrs.satisfies(rule.min_attest, rule.require_hw_cap);
            if airgap_hit || pcr11_hit || hw_hit {
                return PolicyDecision::Deny(DenyReason::ExplicitForbid(rule.id));
            }
        }

        for rule in &self.rules {
            if !matches!(rule.effect, PolicyEffect::Permit)
                || !rule.matches_target(ctx.workload, ctx.action)
            {
                continue;
            }
            let pcr11_ok = !rule.require_pcr11_locked || ctx.pcr11_locked;
            let airgap_ok = !(rule.deny_when_airgap_sealed && ctx.airgap_sealed);
            let hw_ok = ctx.hw_attrs.satisfies(rule.min_attest, rule.require_hw_cap);
            if pcr11_ok && airgap_ok && hw_ok {
                return PolicyDecision::Allow;
            }
        }

        PolicyDecision::Deny(DenyReason::DefaultDenyNoPermit)
    }
}

/// Runs deterministic policy engine conformance checks.
pub fn run_policy_conformance() -> PolicyConformanceReport {
    let empty = TrustPolicyEngine::new();
    let base_ctx = PolicyContext {
        workload: WorkloadClass::UntrustedCodeExec,
        action: PolicyAction::RunTool,
        hw_attrs: HardwareTrustAttrs {
            attest: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::None,
        },
        peer_min_hw_tier: AttestTier::None,
        airgap_sealed: false,
        pcr11_locked: true,
        mte_claimed_as_hw_cap: false,
    };
    let default_deny_enforced =
        empty.evaluate(&base_ctx) == PolicyDecision::Deny(DenyReason::DefaultDenyNoPermit);

    let mut override_engine = TrustPolicyEngine::new();
    let added = override_engine
        .add_rule(PolicyRule {
            id: "permit-all-tool",
            effect: PolicyEffect::Permit,
            workload: Some(WorkloadClass::UntrustedCodeExec),
            action: Some(PolicyAction::RunTool),
            min_attest: AttestTier::None,
            require_hw_cap: false,
            require_pcr11_locked: false,
            deny_when_airgap_sealed: false,
        })
        .is_ok()
        && override_engine
            .add_rule(PolicyRule {
                id: "forbid-without-cheri",
                effect: PolicyEffect::Forbid,
                workload: Some(WorkloadClass::UntrustedCodeExec),
                action: Some(PolicyAction::RunTool),
                min_attest: AttestTier::None,
                require_hw_cap: true,
                require_pcr11_locked: false,
                deny_when_airgap_sealed: false,
            })
            .is_ok();
    let mte_ctx = PolicyContext {
        hw_attrs: HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::ProbabilisticTag,
        },
        ..base_ctx
    };
    let cheri_ctx = PolicyContext {
        hw_attrs: HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::HardwareCap,
        },
        ..base_ctx
    };
    let forbid_overrides_permit = added
        && override_engine.evaluate(&mte_ctx)
            == PolicyDecision::Deny(DenyReason::ExplicitForbid("forbid-without-cheri"))
        && override_engine.evaluate(&cheri_ctx) == PolicyDecision::Allow;

    let mut cheri_permit = TrustPolicyEngine::new();
    let cheri_added = cheri_permit
        .add_rule(PolicyRule {
            id: "permit-cheri-only",
            effect: PolicyEffect::Permit,
            workload: Some(WorkloadClass::UntrustedCodeExec),
            action: Some(PolicyAction::RunTool),
            min_attest: AttestTier::MeasuredBoot,
            require_hw_cap: true,
            require_pcr11_locked: true,
            deny_when_airgap_sealed: false,
        })
        .is_ok();
    let mte_orthogonal_to_cheri = cheri_added
        && cheri_permit.evaluate(&PolicyContext {
            mte_claimed_as_hw_cap: true,
            ..cheri_ctx
        }) == PolicyDecision::Deny(DenyReason::HardwareCapRequiredMteInsufficient)
        && cheri_permit.evaluate(&mte_ctx) == PolicyDecision::Deny(DenyReason::DefaultDenyNoPermit)
        && cheri_permit.evaluate(&cheri_ctx) == PolicyDecision::Allow;

    let engine = TrustPolicyEngine::mandrh_default();
    let pcr11_and_airgap_forbids_enforced = engine.evaluate(&PolicyContext {
        workload: WorkloadClass::SecretProxyEgress,
        action: PolicyAction::CommitEgress,
        airgap_sealed: true,
        ..base_ctx
    }) == PolicyDecision::Deny(DenyReason::ExplicitForbid(
        "forbid-airgap-egress",
    )) && engine.evaluate(&PolicyContext {
        pcr11_locked: false,
        ..base_ctx
    }) == PolicyDecision::Deny(
        DenyReason::ExplicitForbid("forbid-unlocked-pcr11-exec"),
    ) && engine.evaluate(&PolicyContext {
        workload: WorkloadClass::ConfidentialModelInference,
        action: PolicyAction::AccessKvSlab,
        ..base_ctx
    }) == PolicyDecision::Deny(
        DenyReason::ExplicitForbid("forbid-unattested-confidential-kv"),
    ) && engine.evaluate(&PolicyContext {
        workload: WorkloadClass::SecretProxyEgress,
        action: PolicyAction::CommitEgress,
        airgap_sealed: false,
        ..base_ctx
    }) == PolicyDecision::Allow
        && engine.evaluate(&PolicyContext {
            workload: WorkloadClass::ConfidentialModelInference,
            action: PolicyAction::AccessKvSlab,
            hw_attrs: HardwareTrustAttrs {
                attest: AttestTier::ConfidentialRam,
                mem_safety: MemSafety::None,
            },
            ..base_ctx
        }) == PolicyDecision::Allow
        && engine.evaluate(&PolicyContext {
            workload: WorkloadClass::HostUkiAdmin,
            action: PolicyAction::BlessUki,
            ..base_ctx
        }) == PolicyDecision::Allow
        && engine.evaluate(&PolicyContext {
            workload: WorkloadClass::UntrustedCodeExec,
            action: PolicyAction::AttachVfioGpu,
            ..base_ctx
        }) == PolicyDecision::Allow;

    let monotonic_floor_enforced = engine.evaluate(&PolicyContext {
        peer_min_hw_tier: AttestTier::ConfidentialRam,
        ..base_ctx
    }) == PolicyDecision::Deny(DenyReason::PeerNotAtMonotonicFloor);

    let all_passed = default_deny_enforced
        && forbid_overrides_permit
        && mte_orthogonal_to_cheri
        && pcr11_and_airgap_forbids_enforced
        && monotonic_floor_enforced;

    PolicyConformanceReport {
        default_deny_enforced,
        forbid_overrides_permit,
        mte_orthogonal_to_cheri,
        pcr11_and_airgap_forbids_enforced,
        monotonic_floor_enforced,
        all_passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rule(id: &'static str) -> PolicyRule {
        PolicyRule {
            id,
            effect: PolicyEffect::Permit,
            workload: Some(WorkloadClass::ReadOnlyLocalInspect),
            action: Some(PolicyAction::RunTool),
            min_attest: AttestTier::None,
            require_hw_cap: false,
            require_pcr11_locked: false,
            deny_when_airgap_sealed: false,
        }
    }

    #[test]
    fn rejects_invalid_duplicate_and_overflow_rules_and_passes_conformance()
    -> Result<(), PolicyError> {
        let mut engine = TrustPolicyEngine::new();
        assert_eq!(
            engine.add_rule(sample_rule("   ")),
            Err(PolicyError::InvalidRuleId)
        );
        engine.add_rule(sample_rule("r1"))?;
        assert_eq!(
            engine.add_rule(sample_rule("r1")),
            Err(PolicyError::DuplicateRuleId)
        );

        let ids: [&'static str; MAX_POLICY_RULES] = [
            "k00", "k01", "k02", "k03", "k04", "k05", "k06", "k07", "k08", "k09", "k10", "k11",
            "k12", "k13", "k14", "k15", "k16", "k17", "k18", "k19", "k20", "k21", "k22", "k23",
            "k24", "k25", "k26", "k27", "k28", "k29", "k30", "k31", "k32", "k33", "k34", "k35",
            "k36", "k37", "k38", "k39", "k40", "k41", "k42", "k43", "k44", "k45", "k46", "k47",
            "k48", "k49", "k50", "k51", "k52", "k53", "k54", "k55", "k56", "k57", "k58", "k59",
            "k60", "k61", "k62", "k63",
        ];
        let mut full = TrustPolicyEngine::new();
        for id in ids {
            full.add_rule(sample_rule(id))?;
        }
        assert_eq!(
            full.add_rule(sample_rule("overflow")),
            Err(PolicyError::RuleLimitExceeded)
        );

        let report = run_policy_conformance();
        assert!(report.all_passed);
        Ok(())
    }
}
