//! Pure `#![no_std]` mock capability microkernel validating `mn-abi-v1` (`MN-0`).

#![no_std]

use mn_abi::{AbiOp, CapHandle, RIGHT_DELEGATE, RIGHT_INTENT};

const MAX_SLOTS: usize = 32;

/// Typed errors returned by the mock capability kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimError {
    TableFull,
    InvalidHandle,
    MissingRight,
    ReseedRequired,
    IntentSealed,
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
        if (slot.rights & required_rights) != required_rights {
            return Err(SimError::MissingRight);
        }
        Ok(())
    }

    /// Grants an attenuated child capability handle (`AbiOp::CapGrant`).
    pub fn grant(&mut self, parent: CapHandle, mask: u32) -> Result<CapHandle, SimError> {
        self.check(parent, RIGHT_DELEGATE)?;
        let attenuated = parent.attenuate(mask);
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.occupied {
                slot.occupied = true;
                slot.generation = slot.generation.wrapping_add(1).max(1);
                slot.rights = attenuated.rights;
                slot.parent = Some(parent.slot);
                return Ok(CapHandle {
                    slot: idx as u32,
                    generation: slot.generation,
                    rights: attenuated.rights,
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

#[cfg(test)]
mod tests {
    use super::*;
    use mn_abi::{RIGHT_READ, RIGHT_WRITE};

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
}
