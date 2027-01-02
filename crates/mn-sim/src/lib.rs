//! Pure `#![no_std]` mock capability microkernel validating `mn-abi-v1` (`MN-0`).

#![no_std]

pub mod acpi_dmar;
pub mod apic_timer;
pub mod cpuid_filter;
pub mod iommu_pt;
pub mod ipc;
pub mod irq_router;
pub mod mem_arena;
pub mod mmio;
pub mod msr_filter;
pub mod pci_ecam;
pub mod ring0;
pub mod sched;
pub mod timer;
pub mod uart_console;
pub mod vcpu;

use mn_abi::codec::RIGHT_ALL_MASK;
use mn_abi::trace::{TRACE_TLV_FRAME_BYTES, TraceContext};
use mn_abi::{
    AbiOp, CapHandle, ExtTlvHeader, RIGHT_DELEGATE, RIGHT_INTENT, RIGHT_READ, TlvError,
    walk_tlv_stream,
};

const MAX_SLOTS: usize = 32;

/// Typed errors returned by the mock capability kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimError {
    TableFull,
    InvalidHandle,
    MissingRight,
    ReseedRequired,
    IntentSealed,
    ConformanceFailed,
}

#[derive(Debug, Clone, Copy)]
struct CapSlot {
    occupied: bool,
    generation: u32,
    rights: u32,
    parent: Option<u32>,
}

impl CapSlot {
    const EMPTY: Self = Self {
        occupied: false,
        generation: 0,
        rights: 0,
        parent: None,
    };
}

/// Deterministic `#![no_std]` simulation kernel covering all 12 `mn-abi-v1` operations.
pub struct SimKernel {
    slots: [CapSlot; MAX_SLOTS],
    clock_ns: u64,
    rng_epoch: u64,
    reseed_required: bool,
    quiesced: bool,
    sealed_blobs: u32,
    emitted_intents: u32,
    trace_ctx: [u8; 24],
    yield_count: u32,
}

impl Default for SimKernel {
    fn default() -> Self {
        Self::new()
    }
}

impl SimKernel {
    /// Creates an empty simulation kernel.
    pub const fn new() -> Self {
        Self {
            slots: [CapSlot::EMPTY; MAX_SLOTS],
            clock_ns: 0,
            rng_epoch: 1,
            reseed_required: false,
            quiesced: false,
            sealed_blobs: 0,
            emitted_intents: 0,
            trace_ctx: [0u8; 24],
            yield_count: 0,
        }
    }

    /// Mints a root capability handle in an unoccupied slot.
    pub fn mint_root(&mut self, rights: u32) -> Result<CapHandle, SimError> {
        if rights == 0 || rights & !RIGHT_ALL_MASK != 0 {
            return Err(SimError::InvalidHandle);
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.occupied {
                slot.occupied = true;
                slot.generation = slot.generation.wrapping_add(1).max(1);
                slot.rights = rights;
                slot.parent = None;
                return Ok(CapHandle {
                    slot: idx as u32,
                    generation: slot.generation,
                    rights,
                });
            }
        }
        Err(SimError::TableFull)
    }

    /// Validates that `handle` is live and carries every bit in `required_rights`.
    pub fn check(&self, handle: CapHandle, required_rights: u32) -> Result<(), SimError> {
        let Some(slot) = self.slots.get(handle.slot as usize) else {
            return Err(SimError::InvalidHandle);
        };
        if !slot.occupied || slot.generation != handle.generation {
            return Err(SimError::InvalidHandle);
        }
        // A handle can narrow its slot's rights but cannot add new ones.
        if handle.rights == 0 || handle.rights & !slot.rights != 0 {
            return Err(SimError::InvalidHandle);
        }
        if handle.rights & required_rights != required_rights {
            return Err(SimError::MissingRight);
        }
        Ok(())
    }

    /// Grants an attenuated child capability handle (`AbiOp::CapGrant`).
    pub fn grant(&mut self, parent: CapHandle, mask: u32) -> Result<CapHandle, SimError> {
        self.check(parent, RIGHT_DELEGATE | mask)?;
        if mask == 0 {
            return Err(SimError::MissingRight);
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.occupied {
                slot.occupied = true;
                slot.generation = slot.generation.wrapping_add(1).max(1);
                slot.rights = mask;
                slot.parent = Some(parent.slot);
                return Ok(CapHandle {
                    slot: idx as u32,
                    generation: slot.generation,
                    rights: mask,
                });
            }
        }
        Err(SimError::TableFull)
    }

    /// Revokes `handle` and transitively revokes derived children (`AbiOp::CapRevoke`).
    pub fn revoke(&mut self, handle: CapHandle) -> Result<(), SimError> {
        self.check(handle, 0)?;
        self.revoke_slot_recursive(handle.slot);
        Ok(())
    }

    fn revoke_slot_recursive(&mut self, target: u32) {
        if let Some(slot) = self.slots.get_mut(target as usize) {
            slot.occupied = false;
            slot.rights = 0;
            slot.parent = None;
        }
        for idx in 0..MAX_SLOTS {
            if self.slots[idx].occupied && self.slots[idx].parent == Some(target) {
                self.revoke_slot_recursive(idx as u32);
            }
        }
    }

    /// Binds a validated `24 B` [`TraceContext`] and returns its `EXT_TAG_TRACE_CTX` TLV frame.
    pub fn bind_trace_ctx(
        &mut self,
        ctx: TraceContext,
    ) -> Result<[u8; TRACE_TLV_FRAME_BYTES], SimError> {
        if !ctx.is_valid() {
            return Err(SimError::ConformanceFailed);
        }
        self.trace_ctx = ctx.to_bytes();
        Ok(ctx.encode_ext_tlv())
    }

    /// Dispatches one zero-arg or control opcode against the mock kernel.
    pub fn dispatch_control(
        &mut self,
        op: AbiOp,
        handle: Option<CapHandle>,
    ) -> Result<u64, SimError> {
        match op {
            AbiOp::CapInvoke => {
                let cap = handle.ok_or(SimError::InvalidHandle)?;
                self.check(cap, 0)?;
                Ok(1)
            }
            AbiOp::CapGrant => {
                let cap = handle.ok_or(SimError::InvalidHandle)?;
                let child = self.grant(cap, cap.rights)?;
                Ok(child.slot as u64)
            }
            AbiOp::CapRevoke => {
                let cap = handle.ok_or(SimError::InvalidHandle)?;
                self.revoke(cap)?;
                Ok(0)
            }
            AbiOp::BlobSeal => {
                self.sealed_blobs = self.sealed_blobs.saturating_add(1);
                Ok(self.sealed_blobs as u64)
            }
            AbiOp::BlobMap => Ok(self.sealed_blobs as u64),
            AbiOp::EventPoll => {
                self.clock_ns = self.clock_ns.saturating_add(1_000);
                Ok(self.clock_ns)
            }
            AbiOp::ClockRead => Ok(self.clock_ns),
            AbiOp::RngReseed => {
                self.rng_epoch = self.rng_epoch.saturating_add(1);
                self.reseed_required = false;
                Ok(self.rng_epoch)
            }
            AbiOp::ForkQuiesce => {
                self.quiesced = true;
                self.reseed_required = true;
                Ok(self.rng_epoch)
            }
            AbiOp::IntentEmit => {
                if self.reseed_required {
                    return Err(SimError::ReseedRequired);
                }
                let cap = handle.ok_or(SimError::InvalidHandle)?;
                self.check(cap, RIGHT_INTENT)?;
                self.emitted_intents = self.emitted_intents.saturating_add(1);
                Ok(self.emitted_intents as u64)
            }
            AbiOp::TraceBind => {
                self.trace_ctx[0] = 0xAA;
                Ok(self.trace_ctx.len() as u64)
            }
            AbiOp::Yield => {
                self.yield_count = self.yield_count.saturating_add(1);
                Ok(self.yield_count as u64)
            }
        }
    }
}

/// Deterministic `MN-0` conformance execution summary (`#![no_std]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mn0SimReport {
    pub ops_verified: u8,
    pub slots_tested: u8,
    pub generation_reuse_ok: bool,
    pub cascade_revocations: u8,
    pub reseed_barrier_enforced: bool,
    pub tlv_entries_walked: usize,
    pub all_passed: bool,
}

/// Executes the complete `#![no_std]` `MN-0` conformance matrix over `mn-abi-v1`.
pub fn run_mn0_conformance() -> Result<Mn0SimReport, SimError> {
    // 1. Exercise all 12 frozen Ring-0 opcodes cleanly.
    let mut ops_sim = SimKernel::new();
    let ops_root = ops_sim.mint_root(RIGHT_READ | RIGHT_DELEGATE | RIGHT_INTENT)?;
    let mut ops_verified = 0u8;
    for op in AbiOp::ALL {
        let needs_cap = matches!(
            op,
            AbiOp::CapInvoke | AbiOp::CapGrant | AbiOp::CapRevoke | AbiOp::IntentEmit
        );
        if matches!(op, AbiOp::CapRevoke) {
            let child = ops_sim.grant(ops_root, RIGHT_READ)?;
            let _ = ops_sim.dispatch_control(op, Some(child))?;
        } else {
            let target = if needs_cap { Some(ops_root) } else { None };
            let _ = ops_sim.dispatch_control(op, target)?;
            if matches!(op, AbiOp::ForkQuiesce) {
                let _ = ops_sim.dispatch_control(AbiOp::RngReseed, None)?;
            }
        }
        ops_verified = ops_verified.saturating_add(1);
    }

    // 2. Verify TraceBind + BlobSeal/BlobMap consistency + reseed barrier.
    let sealed = ops_sim.dispatch_control(AbiOp::BlobSeal, None)?;
    if ops_sim.dispatch_control(AbiOp::BlobMap, None)? != sealed {
        return Err(SimError::ConformanceFailed);
    }
    if ops_sim.trace_ctx[0] != 0xAA {
        return Err(SimError::ConformanceFailed);
    }
    let _ = ops_sim.dispatch_control(AbiOp::ForkQuiesce, None)?;
    let reseed_blocked = ops_sim.dispatch_control(AbiOp::IntentEmit, Some(ops_root))
        == Err(SimError::ReseedRequired);
    let _ = ops_sim.dispatch_control(AbiOp::RngReseed, None)?;
    let reseed_cleared = ops_sim
        .dispatch_control(AbiOp::IntentEmit, Some(ops_root))
        .is_ok();
    let reseed_barrier_enforced = reseed_blocked && reseed_cleared;

    // 3. Verify 4-level monotonic attenuation & cascading revocation (root -> c1 -> c2 -> c3).
    let mut cap_sim = SimKernel::new();
    let root = cap_sim.mint_root(RIGHT_READ | RIGHT_DELEGATE | RIGHT_INTENT)?;
    let c1 = cap_sim.grant(root, RIGHT_READ | RIGHT_DELEGATE)?;
    let c2 = cap_sim.grant(c1, RIGHT_READ | RIGHT_DELEGATE)?;
    let c3 = cap_sim.grant(c2, RIGHT_READ)?;
    cap_sim.revoke(c1)?;
    let mut cascade_revocations = 0u8;
    for revoked in [c1, c2, c3] {
        if cap_sim.check(revoked, RIGHT_READ) == Err(SimError::InvalidHandle) {
            cascade_revocations = cascade_revocations.saturating_add(1);
        }
    }
    cap_sim.check(root, RIGHT_READ)?;

    // 4. Verify MAX_SLOTS table exhaustion and stale-generation rejection after slot reuse.
    let mut slot_sim = SimKernel::new();
    let mut first_handle = None;
    for i in 0..MAX_SLOTS {
        let h = slot_sim.mint_root(RIGHT_READ)?;
        if i == 0 {
            first_handle = Some(h);
        }
    }
    if slot_sim.mint_root(RIGHT_READ) != Err(SimError::TableFull) {
        return Err(SimError::ConformanceFailed);
    }
    let old = first_handle.ok_or(SimError::ConformanceFailed)?;
    slot_sim.revoke(old)?;
    let reused = slot_sim.mint_root(RIGHT_READ)?;
    let generation_reuse_ok = reused.slot == old.slot
        && reused.generation > old.generation
        && slot_sim.check(old, RIGHT_READ) == Err(SimError::InvalidHandle)
        && slot_sim.check(reused, RIGHT_READ).is_ok();

    // 5. Verify Ring-1 TLV stream compatibility (skip non-critical, fail unknown critical).
    let mut tlv_buf = [0u8; 20];
    let h1 = ExtTlvHeader {
        tag: 0x0007,
        critical: false,
        len: 2,
    }
    .encode();
    let h2 = ExtTlvHeader {
        tag: 0x0009,
        critical: true,
        len: 4,
    }
    .encode();
    tlv_buf[0..7].copy_from_slice(&h1);
    tlv_buf[7..9].copy_from_slice(&[0x11, 0x22]);
    tlv_buf[9..16].copy_from_slice(&h2);
    tlv_buf[16..20].copy_from_slice(&[1, 2, 3, 4]);
    let tlv_entries_walked =
        walk_tlv_stream(&tlv_buf, &[0x0009]).map_err(|_| SimError::ConformanceFailed)?;
    let tlv_reject_ok =
        walk_tlv_stream(&tlv_buf, &[]) == Err(TlvError::UnsupportedCriticalTag(0x0009));

    let trace = TraceContext {
        trace_id: [0xA1; 16],
        span_id: [0xB2; 8],
    };
    let trace_frame = ops_sim.bind_trace_ctx(trace)?;
    let trace_roundtrip_ok = TraceContext::decode_ext_tlv(&trace_frame) == Ok(trace);

    let all_passed = ops_verified == 12
        && cascade_revocations == 3
        && generation_reuse_ok
        && reseed_barrier_enforced
        && tlv_entries_walked == 2
        && tlv_reject_ok
        && trace_roundtrip_ok;

    Ok(Mn0SimReport {
        ops_verified,
        slots_tested: MAX_SLOTS as u8,
        generation_reuse_ok,
        cascade_revocations,
        reseed_barrier_enforced,
        tlv_entries_walked,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mn_abi::RIGHT_WRITE;

    #[test]
    fn checks_and_grants_respect_the_handle_view() -> Result<(), SimError> {
        let mut sim = SimKernel::new();
        let root = sim.mint_root(RIGHT_READ | RIGHT_WRITE | RIGHT_DELEGATE)?;
        let read_only = root.attenuate(RIGHT_READ);
        sim.check(read_only, RIGHT_READ)?;
        assert_eq!(
            sim.check(read_only, RIGHT_WRITE),
            Err(SimError::MissingRight)
        );
        assert_eq!(
            sim.grant(read_only, RIGHT_READ),
            Err(SimError::MissingRight)
        );

        let restricted = root.attenuate(RIGHT_READ | RIGHT_DELEGATE);
        assert_eq!(
            sim.grant(restricted, RIGHT_WRITE),
            Err(SimError::MissingRight)
        );
        let child = sim.grant(restricted, RIGHT_READ)?;
        assert_eq!(child.slot, 1);
        sim.check(child, RIGHT_READ)?;
        sim.check(root, RIGHT_WRITE)?;
        Ok(())
    }

    #[test]
    fn checks_and_grants_reject_rights_outside_the_slot() -> Result<(), SimError> {
        let mut sim = SimKernel::new();
        let root = sim.mint_root(RIGHT_READ | RIGHT_DELEGATE)?;
        let invalid = CapHandle {
            rights: root.rights | RIGHT_WRITE,
            ..root
        };
        assert_eq!(sim.check(invalid, 0), Err(SimError::InvalidHandle));
        assert_eq!(
            sim.grant(invalid, RIGHT_WRITE),
            Err(SimError::InvalidHandle)
        );
        assert_eq!(sim.grant(root, 0), Err(SimError::MissingRight));
        assert_eq!(sim.mint_root(0), Err(SimError::InvalidHandle));
        assert_eq!(sim.mint_root(u32::MAX), Err(SimError::InvalidHandle));
        assert_eq!(sim.grant(root, RIGHT_READ)?.slot, 1);
        Ok(())
    }

    #[test]
    fn revoke_cascades_to_derived_children() {
        let mut sim = SimKernel::new();
        let root = sim.mint_root(RIGHT_READ | RIGHT_DELEGATE).ok();
        let Some(root) = root else {
            panic!("mint_root failed")
        };
        let child = sim.grant(root, RIGHT_READ).ok();
        let Some(child) = child else {
            panic!("grant failed")
        };
        assert_eq!(sim.check(child, RIGHT_READ), Ok(()));
        assert_eq!(sim.check(child, RIGHT_WRITE), Err(SimError::MissingRight));
        assert_eq!(sim.revoke(root), Ok(()));
        assert_eq!(sim.check(child, RIGHT_READ), Err(SimError::InvalidHandle));
    }

    #[test]
    fn fork_quiesce_requires_rng_reseed_before_intent_emit() {
        let mut sim = SimKernel::new();
        let root = sim.mint_root(RIGHT_INTENT).ok();
        let Some(root) = root else {
            panic!("mint_root failed")
        };
        assert_eq!(sim.dispatch_control(AbiOp::ForkQuiesce, None), Ok(1));
        assert_eq!(
            sim.dispatch_control(AbiOp::IntentEmit, Some(root)),
            Err(SimError::ReseedRequired)
        );
        assert_eq!(sim.dispatch_control(AbiOp::RngReseed, None), Ok(2));
        assert_eq!(sim.dispatch_control(AbiOp::IntentEmit, Some(root)), Ok(1));
    }

    #[test]
    fn all_twelve_ops_execute_cleanly() {
        let mut sim = SimKernel::new();
        let root = sim
            .mint_root(RIGHT_READ | RIGHT_DELEGATE | RIGHT_INTENT)
            .ok();
        let Some(root) = root else {
            panic!("mint_root failed")
        };
        for op in AbiOp::ALL {
            let needs_cap = matches!(
                op,
                AbiOp::CapInvoke | AbiOp::CapGrant | AbiOp::CapRevoke | AbiOp::IntentEmit
            );
            let target = if needs_cap { Some(root) } else { None };
            if matches!(op, AbiOp::CapRevoke) {
                let child = sim.grant(root, RIGHT_READ).ok();
                assert!(sim.dispatch_control(op, child).is_ok());
            } else {
                assert!(sim.dispatch_control(op, target).is_ok());
                if matches!(op, AbiOp::ForkQuiesce) {
                    assert!(sim.dispatch_control(AbiOp::RngReseed, None).is_ok());
                }
            }
        }
    }

    #[test]
    fn four_level_cascade_revocation_preserves_root() {
        let mut sim = SimKernel::new();
        let Ok(root) = sim.mint_root(RIGHT_READ | RIGHT_DELEGATE | RIGHT_INTENT) else {
            panic!("mint_root failed")
        };
        let Ok(c1) = sim.grant(root, RIGHT_READ | RIGHT_DELEGATE) else {
            panic!("grant c1 failed")
        };
        let Ok(c2) = sim.grant(c1, RIGHT_READ | RIGHT_DELEGATE) else {
            panic!("grant c2 failed")
        };
        let Ok(c3) = sim.grant(c2, RIGHT_READ) else {
            panic!("grant c3 failed")
        };
        assert_eq!(sim.check(c3, RIGHT_WRITE), Err(SimError::MissingRight));
        assert_eq!(sim.revoke(c1), Ok(()));
        assert_eq!(sim.check(c1, RIGHT_READ), Err(SimError::InvalidHandle));
        assert_eq!(sim.check(c2, RIGHT_READ), Err(SimError::InvalidHandle));
        assert_eq!(sim.check(c3, RIGHT_READ), Err(SimError::InvalidHandle));
        assert_eq!(sim.check(root, RIGHT_READ), Ok(()));
    }

    #[test]
    fn table_full_and_generation_reuse_rejects_stale_handle() {
        let mut sim = SimKernel::new();
        let Ok(first) = sim.mint_root(RIGHT_READ) else {
            panic!("mint first failed")
        };
        for _ in 1..MAX_SLOTS {
            assert!(sim.mint_root(RIGHT_READ).is_ok());
        }
        assert_eq!(sim.mint_root(RIGHT_READ), Err(SimError::TableFull));
        assert_eq!(sim.revoke(first), Ok(()));
        let Ok(reused) = sim.mint_root(RIGHT_READ) else {
            panic!("reuse slot failed")
        };
        assert_eq!(reused.slot, first.slot);
        assert!(reused.generation > first.generation);
        assert_eq!(sim.check(first, RIGHT_READ), Err(SimError::InvalidHandle));
        assert_eq!(sim.check(reused, RIGHT_READ), Ok(()));
    }

    #[test]
    fn mn0_conformance_passes_end_to_end() {
        let Ok(report) = run_mn0_conformance() else {
            panic!("mn0 conformance failed")
        };
        assert!(report.all_passed);
        assert_eq!(report.ops_verified, 12);
        assert_eq!(report.slots_tested, MAX_SLOTS as u8);
        assert_eq!(report.cascade_revocations, 3);
        assert_eq!(report.tlv_entries_walked, 2);
        assert!(report.generation_reuse_ok);
        assert!(report.reseed_barrier_enforced);
    }

    #[test]
    fn mn_assure_05_microcore_op_count_tlv_and_fail_closed_rights() {
        assert_eq!(mn_abi::MAX_RING0_OPS, 12);
        assert_eq!(AbiOp::ALL.len(), 12);
        assert_eq!(AbiOp::from_u8(12), Some(AbiOp::Yield));
        assert_eq!(AbiOp::from_u8(13), None);
        assert_eq!(AbiOp::from_u8(255), None);

        let critical = ExtTlvHeader {
            tag: 0xBEEF,
            critical: true,
            len: 0,
        };
        assert!(!critical.can_skip_if_unknown());
        assert_eq!(
            walk_tlv_stream(&critical.encode(), &[]),
            Err(TlvError::UnsupportedCriticalTag(0xBEEF))
        );

        let mut sim = SimKernel::new();
        let Ok(ro) = sim.mint_root(RIGHT_READ) else {
            panic!("mint_root failed")
        };
        assert_eq!(sim.grant(ro, RIGHT_READ), Err(SimError::MissingRight));
        assert_eq!(sim.check(ro, RIGHT_INTENT), Err(SimError::MissingRight));
        assert!(sim.dispatch_control(AbiOp::ForkQuiesce, None).is_ok());
        assert_eq!(
            sim.dispatch_control(AbiOp::IntentEmit, Some(ro)),
            Err(SimError::ReseedRequired)
        );
    }
}
