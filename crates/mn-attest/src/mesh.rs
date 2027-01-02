//! `Substrate-M` SSI Mesh peer directory, mutual attestation handshake, and placement router (`MN-2.1`).

use crate::audit_chain::{
    AUDIT_SCHEMA_USER_VERSION, AuditChainError, AuditEventKind, AuditHashChain,
};
use crate::policy::{
    DenyReason, PolicyAction, PolicyContext, PolicyDecision, TrustPolicyEngine, WorkloadClass,
};
use crate::{
    AttestError, AttestationAuditRecord, HostIsa, MigrationClass, PairedPeerLedger, QuoteBinding,
    select_migration_class,
};
use mn_abi::{AttestTier, HardwareTrustAttrs, MemSafety};
use std::collections::BTreeMap;

/// Maximum peer nodes registered inside one [`SsiMeshDirectory`].
pub const MAX_MESH_NODES: usize = 32;

/// Typed errors emitted by SSI Mesh registration, handshakes, placement, and migration planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshError {
    NodeTableFull,
    DuplicateNode,
    UnknownNode,
    NodeQuarantined,
    AttestationFailed(AttestError),
    PolicyDenied(DenyReason),
    AuditFailed(AuditChainError),
    VfioWorkloadNotForkableOrMigratable,
    NoEligibleNode,
    SameNodeMigration,
}

impl From<AttestError> for MeshError {
    fn from(err: AttestError) -> Self {
        Self::AttestationFailed(err)
    }
}

impl From<AuditChainError> for MeshError {
    fn from(err: AuditChainError) -> Self {
        Self::AuditFailed(err)
    }
}

/// Static node hardware and boot posture supplied at peer registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshNodeDescriptor {
    pub node_id: [u8; 32],
    pub isa: HostIsa,
    pub cpu_template_pinned: bool,
    pub initial_min_tier: AttestTier,
    pub free_ram_mib: u32,
    pub vfio_gpu_available: bool,
    pub pcr11_locked: bool,
}

/// Persisted SSI Mesh peer record combining attestation state and placement capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshNodeRecord {
    pub node_id: [u8; 32],
    pub isa: HostIsa,
    pub cpu_template_pinned: bool,
    pub free_ram_mib: u32,
    pub vfio_gpu_available: bool,
    pub pcr11_locked: bool,
    pub verified: bool,
    pub quarantined: bool,
    pub current_attrs: HardwareTrustAttrs,
    pub min_hw_tier: AttestTier,
    pub last_handshake_secs: u64,
}

/// Workload placement request evaluated against node trust, policy rules, and `VFIO` constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacementRequest {
    pub workload: WorkloadClass,
    pub action: PolicyAction,
    pub min_attest: AttestTier,
    pub require_hw_cap: bool,
    pub required_ram_mib: u32,
    pub needs_vfio_gpu: bool,
    pub needs_fork: bool,
    pub needs_live_migration: bool,
    pub airgap_sealed: bool,
}

/// Deterministic placement decision emitted by [`SsiMeshDirectory::place_workload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacementDecision {
    pub node_id: [u8; 32],
    pub isa: HostIsa,
    pub attest_tier: AttestTier,
    pub vfio_pinned: bool,
}

/// SSI Mesh directory composing `PairedPeerLedger`, `TrustPolicyEngine`, and `AuditHashChain`.
#[derive(Debug, Clone)]
pub struct SsiMeshDirectory {
    nodes: BTreeMap<[u8; 32], MeshNodeRecord>,
    ledger: PairedPeerLedger,
    policy: TrustPolicyEngine,
    audit: AuditHashChain,
}

impl SsiMeshDirectory {
    /// Creates an empty SSI Mesh directory with the default Mandrh trust policy and `user_version = 1` audit chain.
    pub fn new() -> Result<Self, MeshError> {
        Ok(Self {
            nodes: BTreeMap::new(),
            ledger: PairedPeerLedger::new(),
            policy: TrustPolicyEngine::mandrh_default(),
            audit: AuditHashChain::new(AUDIT_SCHEMA_USER_VERSION)?,
        })
    }

    /// Registers a peer node and initializes its monotonic `min_hw_tier` ledger entry.
    pub fn register_node(&mut self, desc: MeshNodeDescriptor) -> Result<(), MeshError> {
        if self.nodes.contains_key(&desc.node_id) {
            return Err(MeshError::DuplicateNode);
        }
        if self.nodes.len() >= MAX_MESH_NODES {
            return Err(MeshError::NodeTableFull);
        }
        self.ledger
            .register_peer(desc.node_id, desc.initial_min_tier);
        self.nodes.insert(
            desc.node_id,
            MeshNodeRecord {
                node_id: desc.node_id,
                isa: desc.isa,
                cpu_template_pinned: desc.cpu_template_pinned,
                free_ram_mib: desc.free_ram_mib,
                vfio_gpu_available: desc.vfio_gpu_available,
                pcr11_locked: desc.pcr11_locked,
                verified: false,
                quarantined: false,
                current_attrs: HardwareTrustAttrs {
                    attest: AttestTier::None,
                    mem_safety: MemSafety::None,
                },
                min_hw_tier: desc.initial_min_tier,
                last_handshake_secs: 0,
            },
        );
        Ok(())
    }

    /// Quarantines a peer node, blocking subsequent handshakes, placement, and migrations.
    pub fn quarantine_node(&mut self, node_id: &[u8; 32]) -> Result<(), MeshError> {
        let Some(node) = self.nodes.get_mut(node_id) else {
            return Err(MeshError::UnknownNode);
        };
        node.quarantined = true;
        Ok(())
    }

    /// Verifies a channel-bound peer quote, ratchets `min_hw_tier`, and appends a `JCS` audit record.
    pub fn verify_peer_handshake(
        &mut self,
        binding: &QuoteBinding,
        reported_digest: &[u8; 32],
        attrs: HardwareTrustAttrs,
        require_hw_cap: bool,
        now_secs: u64,
    ) -> Result<AttestTier, MeshError> {
        let Some(node) = self.nodes.get_mut(&binding.peer_iroh_node_id) else {
            return Err(MeshError::UnknownNode);
        };
        if node.quarantined {
            return Err(MeshError::NodeQuarantined);
        }
        let (record, next) =
            self.ledger
                .stage_ratchet(binding, reported_digest, attrs, require_hw_cap)?;
        let next_tier = next.min_hw_tier;

        let audit_record = AttestationAuditRecord {
            schema_version: 1,
            peer_iroh_node_id: binding.peer_iroh_node_id,
            report_data_blake3: *reported_digest,
            attest_tier: next_tier,
            mem_safety: attrs.mem_safety,
            recorded_at_epoch_secs: now_secs,
        };
        let _ = self.audit.append(
            AuditEventKind::AttestationVerified,
            now_secs,
            audit_record.to_jcs_json(),
        )?;

        // Publish both updates only after the audit chain accepts the receipt.
        *record = next;
        node.verified = true;
        node.current_attrs = attrs;
        node.min_hw_tier = next_tier;
        node.last_handshake_secs = now_secs;
        Ok(next_tier)
    }

    /// Selects the highest-trust, highest-RAM, lowest-ID node eligible under trust policy and `VFIO` guards.
    pub fn place_workload(&self, req: &PlacementRequest) -> Result<PlacementDecision, MeshError> {
        if req.needs_vfio_gpu && (req.needs_fork || req.needs_live_migration) {
            return Err(MeshError::VfioWorkloadNotForkableOrMigratable);
        }

        let mut best: Option<&MeshNodeRecord> = None;
        let mut last_deny: Option<DenyReason> = None;

        for node in self.nodes.values() {
            if !node.verified || node.quarantined {
                continue;
            }
            if node.free_ram_mib < req.required_ram_mib {
                continue;
            }
            if req.needs_vfio_gpu && !node.vfio_gpu_available {
                continue;
            }
            if !node
                .current_attrs
                .satisfies(req.min_attest, req.require_hw_cap)
            {
                continue;
            }
            let ctx = PolicyContext {
                workload: req.workload,
                action: req.action,
                hw_attrs: node.current_attrs,
                peer_min_hw_tier: node.min_hw_tier,
                airgap_sealed: req.airgap_sealed,
                pcr11_locked: node.pcr11_locked,
                mte_claimed_as_hw_cap: req.require_hw_cap
                    && matches!(node.current_attrs.mem_safety, MemSafety::ProbabilisticTag),
            };
            match self.policy.evaluate(&ctx) {
                PolicyDecision::Allow => {
                    let replace = match best {
                        None => true,
                        Some(current) => {
                            let cand_rank = (node.current_attrs.attest as u8, node.free_ram_mib);
                            let curr_rank =
                                (current.current_attrs.attest as u8, current.free_ram_mib);
                            cand_rank > curr_rank
                        }
                    };
                    if replace {
                        best = Some(node);
                    }
                }
                PolicyDecision::Deny(reason) => {
                    last_deny = Some(reason);
                }
            }
        }

        if let Some(selected) = best {
            return Ok(PlacementDecision {
                node_id: selected.node_id,
                isa: selected.isa,
                attest_tier: selected.current_attrs.attest,
                vfio_pinned: req.needs_vfio_gpu,
            });
        }
        if let Some(reason) = last_deny {
            return Err(MeshError::PolicyDenied(reason));
        }
        Err(MeshError::NoEligibleNode)
    }

    /// Selects warm microVM migration only when both nodes match ISA and pin CPU templates.
    pub fn plan_migration(
        &self,
        src_id: &[u8; 32],
        dst_id: &[u8; 32],
    ) -> Result<MigrationClass, MeshError> {
        if src_id == dst_id {
            return Err(MeshError::SameNodeMigration);
        }
        let Some(src) = self.nodes.get(src_id) else {
            return Err(MeshError::UnknownNode);
        };
        let Some(dst) = self.nodes.get(dst_id) else {
            return Err(MeshError::UnknownNode);
        };
        if src.quarantined || dst.quarantined {
            return Err(MeshError::NodeQuarantined);
        }
        if !src.verified || !dst.verified {
            return Err(MeshError::NoEligibleNode);
        }
        Ok(select_migration_class(
            src.isa,
            dst.isa,
            src.cpu_template_pinned && dst.cpu_template_pinned,
        ))
    }

    /// Returns a shared reference to the immutable `user_version = 1` audit hash chain.
    pub const fn audit_chain(&self) -> &AuditHashChain {
        &self.audit
    }
}

/// Modelled conformance report covering `Substrate-M` SSI Mesh invariants (`MN-2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshConformanceReport {
    pub mutual_handshake_ratchets_and_audits_ok: bool,
    pub policy_forbid_and_mte_guard_ok: bool,
    pub vfio_non_forkable_placement_enforced: bool,
    pub migration_class_routing_ok: bool,
    pub deterministic_node_selection_ok: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `MN-2.1` SSI Mesh directory and placement conformance suite.
pub fn run_mesh_conformance() -> Result<MeshConformanceReport, MeshError> {
    let mut mesh = SsiMeshDirectory::new()?;
    let node_a = [0x10u8; 32];
    let node_b = [0x20u8; 32];
    let node_c = [0x30u8; 32];

    mesh.register_node(MeshNodeDescriptor {
        node_id: node_a,
        isa: HostIsa::X86_64,
        cpu_template_pinned: true,
        initial_min_tier: AttestTier::MeasuredBoot,
        free_ram_mib: 4096,
        vfio_gpu_available: false,
        pcr11_locked: true,
    })?;
    mesh.register_node(MeshNodeDescriptor {
        node_id: node_b,
        isa: HostIsa::X86_64,
        cpu_template_pinned: true,
        initial_min_tier: AttestTier::MeasuredBoot,
        free_ram_mib: 8192,
        vfio_gpu_available: true,
        pcr11_locked: true,
    })?;
    mesh.register_node(MeshNodeDescriptor {
        node_id: node_c,
        isa: HostIsa::Arm64,
        cpu_template_pinned: false,
        initial_min_tier: AttestTier::MeasuredBoot,
        free_ram_mib: 8192,
        vfio_gpu_available: false,
        pcr11_locked: true,
    })?;

    let bind_a = QuoteBinding {
        verifier_nonce: [1u8; 32],
        peer_iroh_node_id: node_a,
        tls_exporter_key: [2u8; 32],
    };
    let dig_a = crate::compute_binding_digest(&bind_a);
    let tier_a = mesh.verify_peer_handshake(
        &bind_a,
        &dig_a,
        HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::HardwareCap,
        },
        true,
        1_700_000_001,
    )?;

    let bind_b = QuoteBinding {
        verifier_nonce: [3u8; 32],
        peer_iroh_node_id: node_b,
        tls_exporter_key: [4u8; 32],
    };
    let dig_b = crate::compute_binding_digest(&bind_b);
    let tier_b = mesh.verify_peer_handshake(
        &bind_b,
        &dig_b,
        HardwareTrustAttrs {
            attest: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::ProbabilisticTag,
        },
        false,
        1_700_000_002,
    )?;

    let bind_c = QuoteBinding {
        verifier_nonce: [5u8; 32],
        peer_iroh_node_id: node_c,
        tls_exporter_key: [6u8; 32],
    };
    let dig_c = crate::compute_binding_digest(&bind_c);
    let mte_blocked = mesh.verify_peer_handshake(
        &bind_c,
        &dig_c,
        HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::ProbabilisticTag,
        },
        true,
        1_700_000_003,
    ) == Err(MeshError::AttestationFailed(
        AttestError::MissingHwCapability,
    ));
    let _ = mesh.verify_peer_handshake(
        &bind_c,
        &dig_c,
        HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::ProbabilisticTag,
        },
        false,
        1_700_000_004,
    )?;

    let downgrade_rejected = mesh.verify_peer_handshake(
        &bind_a,
        &dig_a,
        HardwareTrustAttrs {
            attest: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::HardwareCap,
        },
        false,
        1_700_000_005,
    ) == Err(MeshError::AttestationFailed(
        AttestError::TierDowngradeRejected,
    ));
    let chain_len = mesh.audit_chain().verify_chain()?;
    let mutual_handshake_ratchets_and_audits_ok = tier_a == AttestTier::ConfidentialRam
        && tier_b == AttestTier::MeasuredBoot
        && downgrade_rejected
        && chain_len == 3;

    let airgap_denied = matches!(
        mesh.place_workload(&PlacementRequest {
            workload: WorkloadClass::SecretProxyEgress,
            action: PolicyAction::CommitEgress,
            min_attest: AttestTier::MeasuredBoot,
            require_hw_cap: false,
            required_ram_mib: 512,
            needs_vfio_gpu: false,
            needs_fork: false,
            needs_live_migration: false,
            airgap_sealed: true,
        }),
        Err(MeshError::PolicyDenied(DenyReason::ExplicitForbid(
            "forbid-airgap-egress"
        )))
    );
    let policy_forbid_and_mte_guard_ok = airgap_denied && mte_blocked;

    let vfio_fork_blocked = mesh.place_workload(&PlacementRequest {
        workload: WorkloadClass::UntrustedCodeExec,
        action: PolicyAction::AttachVfioGpu,
        min_attest: AttestTier::MeasuredBoot,
        require_hw_cap: false,
        required_ram_mib: 1024,
        needs_vfio_gpu: true,
        needs_fork: true,
        needs_live_migration: false,
        airgap_sealed: false,
    }) == Err(MeshError::VfioWorkloadNotForkableOrMigratable);
    let vfio_placed = mesh.place_workload(&PlacementRequest {
        workload: WorkloadClass::UntrustedCodeExec,
        action: PolicyAction::AttachVfioGpu,
        min_attest: AttestTier::MeasuredBoot,
        require_hw_cap: false,
        required_ram_mib: 1024,
        needs_vfio_gpu: true,
        needs_fork: false,
        needs_live_migration: false,
        airgap_sealed: false,
    })?;
    let vfio_non_forkable_placement_enforced =
        vfio_fork_blocked && vfio_placed.node_id == node_b && vfio_placed.vfio_pinned;

    let warm = mesh.plan_migration(&node_a, &node_b)?;
    let semantic = mesh.plan_migration(&node_a, &node_c)?;
    let migration_class_routing_ok = warm == MigrationClass::HomogeneousWarmMicroVm
        && semantic == MigrationClass::HeterogeneousSemanticCheckpoint;

    let kv_choice = mesh.place_workload(&PlacementRequest {
        workload: WorkloadClass::ConfidentialModelInference,
        action: PolicyAction::AccessKvSlab,
        min_attest: AttestTier::ConfidentialRam,
        require_hw_cap: false,
        required_ram_mib: 2048,
        needs_vfio_gpu: false,
        needs_fork: false,
        needs_live_migration: false,
        airgap_sealed: false,
    })?;
    let deterministic_node_selection_ok = kv_choice.node_id == node_c;

    let all_passed = mutual_handshake_ratchets_and_audits_ok
        && policy_forbid_and_mte_guard_ok
        && vfio_non_forkable_placement_enforced
        && migration_class_routing_ok
        && deterministic_node_selection_ok;

    Ok(MeshConformanceReport {
        mutual_handshake_ratchets_and_audits_ok,
        policy_forbid_and_mte_guard_ok,
        vfio_non_forkable_placement_enforced,
        migration_class_routing_ok,
        deterministic_node_selection_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(seed: u8, ram: u32, vfio: bool, pcr11_locked: bool) -> MeshNodeDescriptor {
        MeshNodeDescriptor {
            node_id: [seed; 32],
            isa: HostIsa::X86_64,
            cpu_template_pinned: true,
            initial_min_tier: AttestTier::MeasuredBoot,
            free_ram_mib: ram,
            vfio_gpu_available: vfio,
            pcr11_locked,
        }
    }

    #[test]
    fn failed_audit_preserves_peer_history_and_allows_retry() -> Result<(), MeshError> {
        let mut mesh = SsiMeshDirectory::new()?;
        let first = desc(1, 2048, false, true);
        let second = desc(2, 2048, false, true);
        mesh.register_node(first)?;
        mesh.register_node(second)?;
        let verify =
            |mesh: &mut SsiMeshDirectory, node: MeshNodeDescriptor, nonce, attest, time| {
                let binding = QuoteBinding {
                    verifier_nonce: [nonce; 32],
                    peer_iroh_node_id: node.node_id,
                    tls_exporter_key: [3; 32],
                };
                mesh.verify_peer_handshake(
                    &binding,
                    &crate::compute_binding_digest(&binding),
                    HardwareTrustAttrs {
                        attest,
                        mem_safety: MemSafety::None,
                    },
                    false,
                    time,
                )
            };
        verify(&mut mesh, first, 1, AttestTier::MeasuredBoot, 10)?;
        verify(&mut mesh, second, 2, AttestTier::ConfidentialRam, 12)?;
        let before = mesh.clone();

        // The new time advances this peer's clock but precedes the other peer's receipt.
        assert_eq!(
            verify(&mut mesh, first, 3, AttestTier::ConfidentialRam, 11),
            Err(MeshError::AuditFailed(
                AuditChainError::TimestampRegression { prev: 12, next: 11 }
            ))
        );
        assert_eq!(mesh.audit, before.audit);
        assert_eq!(mesh.nodes, before.nodes);
        assert_eq!(mesh.ledger.peers, before.ledger.peers);

        verify(&mut mesh, first, 4, AttestTier::MeasuredBoot, 13)?;
        verify(&mut mesh, first, 5, AttestTier::ConfidentialRam, 14)?;
        assert_eq!(
            verify(&mut mesh, first, 6, AttestTier::MeasuredBoot, 15),
            Err(MeshError::AttestationFailed(
                AttestError::TierDowngradeRejected
            ))
        );
        assert_eq!(mesh.ledger.peers[&first.node_id].verified_count, 3);
        assert_eq!(mesh.nodes[&first.node_id].last_handshake_secs, 14);
        assert_eq!(
            mesh.ledger.record_for(&second.node_id),
            before.ledger.record_for(&second.node_id)
        );
        assert_eq!(mesh.audit.verify_chain()?, 4);
        Ok(())
    }

    #[test]
    fn enforces_registration_limits_duplicates_and_quarantine() -> Result<(), MeshError> {
        let mut mesh = SsiMeshDirectory::new()?;
        let n1 = desc(1, 2048, false, true);
        mesh.register_node(n1)?;
        assert_eq!(mesh.register_node(n1), Err(MeshError::DuplicateNode));
        for i in 2..=(MAX_MESH_NODES as u8) {
            mesh.register_node(desc(i, 2048, false, true))?;
        }
        assert_eq!(
            mesh.register_node(desc(99, 2048, false, true)),
            Err(MeshError::NodeTableFull)
        );
        mesh.quarantine_node(&n1.node_id)?;
        let binding = QuoteBinding {
            verifier_nonce: [1u8; 32],
            peer_iroh_node_id: n1.node_id,
            tls_exporter_key: [2u8; 32],
        };
        let dig = crate::compute_binding_digest(&binding);
        assert_eq!(
            mesh.verify_peer_handshake(
                &binding,
                &dig,
                HardwareTrustAttrs {
                    attest: AttestTier::MeasuredBoot,
                    mem_safety: MemSafety::None,
                },
                false,
                100
            ),
            Err(MeshError::NodeQuarantined)
        );
        assert_eq!(
            mesh.plan_migration(&n1.node_id, &n1.node_id),
            Err(MeshError::SameNodeMigration)
        );
        Ok(())
    }

    #[test]
    fn deterministic_tie_break_selects_lowest_node_id() -> Result<(), MeshError> {
        let mut mesh = SsiMeshDirectory::new()?;
        let high = [0x90u8; 32];
        let low = [0x10u8; 32];
        mesh.register_node(desc(0x90, 4096, false, true))?;
        mesh.register_node(desc(0x10, 4096, false, true))?;
        for id in [high, low] {
            let b = QuoteBinding {
                verifier_nonce: id,
                peer_iroh_node_id: id,
                tls_exporter_key: [0x55u8; 32],
            };
            let dig = crate::compute_binding_digest(&b);
            let _ = mesh.verify_peer_handshake(
                &b,
                &dig,
                HardwareTrustAttrs {
                    attest: AttestTier::ConfidentialRam,
                    mem_safety: MemSafety::HardwareCap,
                },
                true,
                500,
            )?;
        }
        let decision = mesh.place_workload(&PlacementRequest {
            workload: WorkloadClass::ConfidentialModelInference,
            action: PolicyAction::AccessKvSlab,
            min_attest: AttestTier::ConfidentialRam,
            require_hw_cap: true,
            required_ram_mib: 1024,
            needs_vfio_gpu: false,
            needs_fork: false,
            needs_live_migration: false,
            airgap_sealed: false,
        })?;
        assert_eq!(decision.node_id, low);
        Ok(())
    }

    #[test]
    fn mesh_conformance_passes() -> Result<(), MeshError> {
        let report = run_mesh_conformance()?;
        assert!(report.all_passed);
        assert!(report.mutual_handshake_ratchets_and_audits_ok);
        assert!(report.policy_forbid_and_mte_guard_ok);
        assert!(report.vfio_non_forkable_placement_enforced);
        assert!(report.migration_class_routing_ok);
        assert!(report.deterministic_node_selection_ok);
        Ok(())
    }
}
