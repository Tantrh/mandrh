//! Unified `ADR-0033` Mandrh Host RPC router (`0x0D90..=0x0D96`).

use mn_abi::rpc::{CAP_FLAG_MANDRH_HOST_V1, HostRpcOp, RpcWireError, negotiate_host_capability};
use mn_abi::{AbiOp, AttestTier, BranchBudget, HardwareTrustAttrs, IntentPatch, MemSafety};
use mn_attest::{
    ATTEST_TLV_FRAME_BYTES, AttestError, AttestWirePayload, PairedPeerLedger, QuoteBinding,
    compute_binding_digest,
};
use mn_init::{AbBootManager, InitError, Pcr11Ratchet, RollbackOutcome, UkSlot};
use mn_vmm::{ForkTier, ForkWorldSession, PixmanWaylandCaps, VmmError};

/// Typed errors emitted while dispatching `ADR-0033` Host RPC calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRpcError {
    Wire(RpcWireError),
    Vmm(VmmError),
    Attest(AttestError),
    Init(InitError),
    Pcr11UnlockedForBless,
    InvalidRequest,
}

impl From<RpcWireError> for HostRpcError {
    fn from(err: RpcWireError) -> Self {
        Self::Wire(err)
    }
}

impl From<VmmError> for HostRpcError {
    fn from(err: VmmError) -> Self {
        Self::Vmm(err)
    }
}

impl From<AttestError> for HostRpcError {
    fn from(err: AttestError) -> Self {
        Self::Attest(err)
    }
}

impl From<InitError> for HostRpcError {
    fn from(err: InitError) -> Self {
        Self::Init(err)
    }
}

/// Request variants mapped 1:1 to `ADR-0033` opcodes `0x0D90..=0x0D96`.
#[derive(Debug, Clone)]
pub enum HostRpcRequest {
    HostStatus,
    WorldFork {
        depth: u8,
        dirty_ram_mib: u32,
        dirty_disk_mib: u32,
    },
    WorldCommit {
        promote_winner: bool,
        patch: IntentPatch,
        current_tree_oid: Option<[u8; 32]>,
        current_etag: Option<[u8; 32]>,
    },
    WorldAbort {
        dirty_ram_mib: u32,
        dirty_disk_mib: u32,
    },
    AttestQuote {
        binding: QuoteBinding,
        reported_digest: [u8; 32],
        attrs: HardwareTrustAttrs,
        require_hw_cap: bool,
    },
    UkiStatus,
    UkiBless {
        srxd_healthy: bool,
        db_schema_ok: bool,
        slot_a_backup: Vec<u8>,
    },
}

impl HostRpcRequest {
    /// Returns the reserved `ADR-0033` opcode matching this request variant.
    pub const fn op(&self) -> HostRpcOp {
        match self {
            Self::HostStatus => HostRpcOp::HostStatus,
            Self::WorldFork { .. } => HostRpcOp::WorldFork,
            Self::WorldCommit { .. } => HostRpcOp::WorldCommit,
            Self::WorldAbort { .. } => HostRpcOp::WorldAbort,
            Self::AttestQuote { .. } => HostRpcOp::AttestQuote,
            Self::UkiStatus => HostRpcOp::UkiStatus,
            Self::UkiBless { .. } => HostRpcOp::UkiBless,
        }
    }
}

/// Structured reply variants returned by [`HostRpcRouter::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRpcReply {
    HostStatus {
        abi_ops: u8,
        pcr11_locked: bool,
        gui_max_ram_mib: u16,
        active_branches: u8,
    },
    WorldForked {
        active_branches: u8,
    },
    WorldCommitted,
    WorldAborted {
        active_branches: u8,
    },
    AttestQuoted {
        next_tier: AttestTier,
        ext_tlv_frame: [u8; ATTEST_TLV_FRAME_BYTES],
    },
    UkiStatus {
        active_slot: UkSlot,
        pending_slot: Option<UkSlot>,
        tries_left: u8,
        pcr11_locked: bool,
    },
    UkiBlessed {
        outcome: RollbackOutcome,
    },
}

/// Stateful host RPC dispatcher enforcing capability gating and fail-closed invariants.
pub struct HostRpcRouter {
    pub peer_cap_flags: u64,
    pub session: ForkWorldSession,
    pub ledger: PairedPeerLedger,
    pub pcr11: Pcr11Ratchet,
    pub ab_boot: AbBootManager,
}

impl HostRpcRouter {
    /// Creates a new router bound to `peer_cap_flags`, `tier`, and `budget`.
    pub fn new(peer_cap_flags: u64, tier: ForkTier, budget: BranchBudget) -> Self {
        Self {
            peer_cap_flags,
            session: ForkWorldSession::new(tier, budget),
            ledger: PairedPeerLedger::new(),
            pcr11: Pcr11Ratchet::new(),
            ab_boot: AbBootManager::new(UkSlot::SlotA),
        }
    }

    /// Dispatches one `ADR-0033` Host RPC call after verifying `CAP_FLAG_MANDRH_HOST_V1`.
    pub fn dispatch(&mut self, req: HostRpcRequest) -> Result<HostRpcReply, HostRpcError> {
        negotiate_host_capability(self.peer_cap_flags)?;
        match req {
            HostRpcRequest::HostStatus => Ok(HostRpcReply::HostStatus {
                abi_ops: AbiOp::ALL.len() as u8,
                pcr11_locked: self.pcr11.is_locked(),
                gui_max_ram_mib: PixmanWaylandCaps::quarantined_default().max_compositor_ram_mib,
                active_branches: self.session.tracker.active_branches,
            }),
            HostRpcRequest::WorldFork {
                depth,
                dirty_ram_mib,
                dirty_disk_mib,
            } => {
                self.session
                    .fork_branch(depth, dirty_ram_mib, dirty_disk_mib)?;
                self.session.emit_sealed_intent();
                Ok(HostRpcReply::WorldForked {
                    active_branches: self.session.tracker.active_branches,
                })
            }
            HostRpcRequest::WorldCommit {
                promote_winner,
                patch,
                current_tree_oid,
                current_etag,
            } => {
                if promote_winner {
                    self.session.promote_winner();
                }
                self.session
                    .commit_intent(&patch, current_tree_oid, current_etag)?;
                Ok(HostRpcReply::WorldCommitted)
            }
            HostRpcRequest::WorldAbort {
                dirty_ram_mib,
                dirty_disk_mib,
            } => {
                self.session.abort_branch(dirty_ram_mib, dirty_disk_mib);
                Ok(HostRpcReply::WorldAborted {
                    active_branches: self.session.tracker.active_branches,
                })
            }
            HostRpcRequest::AttestQuote {
                binding,
                reported_digest,
                attrs,
                require_hw_cap,
            } => {
                let next_tier = self.ledger.verify_and_ratchet(
                    &binding,
                    &reported_digest,
                    attrs,
                    require_hw_cap,
                )?;
                let wire = AttestWirePayload {
                    report_data_blake3: reported_digest,
                    attest_tier: next_tier,
                    mem_safety: attrs.mem_safety,
                    schema_version: 1,
                };
                Ok(HostRpcReply::AttestQuoted {
                    next_tier,
                    ext_tlv_frame: wire.encode_ext_tlv(),
                })
            }
            HostRpcRequest::UkiStatus => Ok(HostRpcReply::UkiStatus {
                active_slot: self.ab_boot.active_slot,
                pending_slot: self.ab_boot.pending_slot,
                tries_left: self.ab_boot.tries_left,
                pcr11_locked: self.pcr11.is_locked(),
            }),
            HostRpcRequest::UkiBless {
                srxd_healthy,
                db_schema_ok,
                slot_a_backup,
            } => {
                if !self.pcr11.is_locked() {
                    return Err(HostRpcError::Pcr11UnlockedForBless);
                }
                let outcome =
                    self.ab_boot
                        .evaluate_slot_boot(srxd_healthy, db_schema_ok, &slot_a_backup)?;
                Ok(HostRpcReply::UkiBlessed { outcome })
            }
        }
    }
}

/// Measured conformance report covering all 7 `ADR-0033` Host RPC opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcConformanceReport {
    pub cap_negotiation_enforced: bool,
    pub ops_dispatched: u8,
    pub fork_commit_abort_ok: bool,
    pub attest_tlv_roundtrip_ok: bool,
    pub uki_bless_guard_ok: bool,
    pub all_passed: bool,
}

/// Executes the end-to-end `ADR-0033` Host RPC conformance suite (`0x0D90..=0x0D96`).
pub fn run_rpc_conformance() -> Result<RpcConformanceReport, HostRpcError> {
    let mut unnegotiated = HostRpcRouter::new(
        0,
        ForkTier::TierAQuiescedUffd,
        BranchBudget::laptop_16gib_default(),
    );
    let cap_negotiation_enforced = unnegotiated.dispatch(HostRpcRequest::HostStatus)
        == Err(HostRpcError::Wire(RpcWireError::CapabilityNotNegotiated));

    let mut router = HostRpcRouter::new(
        CAP_FLAG_MANDRH_HOST_V1,
        ForkTier::TierAQuiescedUffd,
        BranchBudget::laptop_16gib_default(),
    );

    let mut ops_dispatched = 0u8;
    if !matches!(
        router.dispatch(HostRpcRequest::HostStatus)?,
        HostRpcReply::HostStatus { abi_ops: 12, .. }
    ) {
        return Err(HostRpcError::InvalidRequest);
    }
    ops_dispatched = ops_dispatched.saturating_add(1);

    let fork_ok = matches!(
        router.dispatch(HostRpcRequest::WorldFork {
            depth: 1,
            dirty_ram_mib: 512,
            dirty_disk_mib: 256,
        })?,
        HostRpcReply::WorldForked { active_branches: 1 }
    );
    ops_dispatched = ops_dispatched.saturating_add(1);

    let patch = IntentPatch {
        branch_id: [1u8; 16],
        action_kind: 0x0027,
        expected_tree_oid: Some([7u8; 32]),
        etag_digest: Some([8u8; 32]),
        payload_cas: [9u8; 32],
        trace_ctx: [0u8; 24],
    };
    let sealed_blocked = router.dispatch(HostRpcRequest::WorldCommit {
        promote_winner: false,
        patch,
        current_tree_oid: Some([7u8; 32]),
        current_etag: Some([8u8; 32]),
    }) == Err(HostRpcError::Vmm(VmmError::LiveEgressBlocked));
    let commit_ok = matches!(
        router.dispatch(HostRpcRequest::WorldCommit {
            promote_winner: true,
            patch,
            current_tree_oid: Some([7u8; 32]),
            current_etag: Some([8u8; 32]),
        })?,
        HostRpcReply::WorldCommitted
    );
    ops_dispatched = ops_dispatched.saturating_add(1);

    let abort_ok = matches!(
        router.dispatch(HostRpcRequest::WorldAbort {
            dirty_ram_mib: 512,
            dirty_disk_mib: 256,
        })?,
        HostRpcReply::WorldAborted { active_branches: 0 }
    );
    ops_dispatched = ops_dispatched.saturating_add(1);
    let fork_commit_abort_ok = fork_ok && sealed_blocked && commit_ok && abort_ok;

    let peer_id = [0xAAu8; 32];
    let binding = QuoteBinding {
        verifier_nonce: [0xBBu8; 32],
        peer_iroh_node_id: peer_id,
        tls_exporter_key: [0xCCu8; 32],
    };
    let digest = compute_binding_digest(&binding);
    router
        .ledger
        .register_peer(peer_id, AttestTier::MeasuredBoot);
    let attest_tlv_roundtrip_ok = match router.dispatch(HostRpcRequest::AttestQuote {
        binding,
        reported_digest: digest,
        attrs: HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::HardwareCap,
        },
        require_hw_cap: true,
    })? {
        HostRpcReply::AttestQuoted {
            next_tier,
            ext_tlv_frame,
        } => {
            next_tier == AttestTier::ConfidentialRam
                && AttestWirePayload::decode_ext_tlv(&ext_tlv_frame)
                    .is_ok_and(|p| p.report_data_blake3 == digest)
        }
        _ => false,
    };
    ops_dispatched = ops_dispatched.saturating_add(1);

    let slot_a_db = b"slot-a-vacuum-db";
    router.ab_boot.stage_slot_b(slot_a_db);
    let uki_status_ok = matches!(
        router.dispatch(HostRpcRequest::UkiStatus)?,
        HostRpcReply::UkiStatus {
            pending_slot: Some(UkSlot::SlotB),
            tries_left: 3,
            pcr11_locked: false,
            ..
        }
    );
    ops_dispatched = ops_dispatched.saturating_add(1);

    let unlocked_blocked = router.dispatch(HostRpcRequest::UkiBless {
        srxd_healthy: true,
        db_schema_ok: true,
        slot_a_backup: slot_a_db.to_vec(),
    }) == Err(HostRpcError::Pcr11UnlockedForBless);
    let _ = router.pcr11.finish_mount_attempt(true);
    let bless_ok = matches!(
        router.dispatch(HostRpcRequest::UkiBless {
            srxd_healthy: true,
            db_schema_ok: true,
            slot_a_backup: slot_a_db.to_vec(),
        })?,
        HostRpcReply::UkiBlessed {
            outcome: RollbackOutcome::BlessedActiveSlot
        }
    );
    ops_dispatched = ops_dispatched.saturating_add(1);
    let uki_bless_guard_ok = uki_status_ok && unlocked_blocked && bless_ok;

    let all_passed = cap_negotiation_enforced
        && ops_dispatched == HostRpcOp::ALL.len() as u8
        && fork_commit_abort_ok
        && attest_tlv_roundtrip_ok
        && uki_bless_guard_ok;

    Ok(RpcConformanceReport {
        cap_negotiation_enforced,
        ops_dispatched,
        fork_commit_abort_ok,
        attest_tlv_roundtrip_ok,
        uki_bless_guard_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_conformance_exercises_all_seven_adr0033_ops() -> Result<(), HostRpcError> {
        let report = run_rpc_conformance()?;
        assert!(report.all_passed);
        assert!(report.cap_negotiation_enforced);
        assert_eq!(report.ops_dispatched, 7);
        assert!(report.fork_commit_abort_ok);
        assert!(report.attest_tlv_roundtrip_ok);
        assert!(report.uki_bless_guard_ok);
        Ok(())
    }

    #[test]
    fn request_op_mappings_match_adr0033_opcodes() {
        assert_eq!(HostRpcRequest::HostStatus.op(), HostRpcOp::HostStatus);
        assert_eq!(
            HostRpcRequest::WorldFork {
                depth: 1,
                dirty_ram_mib: 1,
                dirty_disk_mib: 1
            }
            .op(),
            HostRpcOp::WorldFork
        );
        assert_eq!(
            HostRpcRequest::WorldAbort {
                dirty_ram_mib: 1,
                dirty_disk_mib: 1
            }
            .op(),
            HostRpcOp::WorldAbort
        );
        assert_eq!(HostRpcRequest::UkiStatus.op(), HostRpcOp::UkiStatus);
    }
}
