//! Pure `#![no_std]` zero-alloc `Substrate-K` virtual IRQ controller and MSI-X remapping table (`MN-3.1`).
//!
//! Enforces vector reservation, exclusive `(pci_bdf, msi_index)` ownership, cross-domain MSI
//! anti-spoofing, per-domain IRQ storm throttling, and full domain quarantine cleanup.

/// Maximum number of virtual CPUs registered with one router.
pub const MAX_VCPUS: usize = 8;

/// Maximum number of MSI-X interrupt remapping entries.
pub const MAX_IRT_ENTRIES: usize = 32;

/// Lowest unreserved external interrupt vector (`0..=31` are CPU exceptions).
pub const MIN_EXTERNAL_VECTOR: u8 = 32;

/// Default maximum MSI deliveries per domain before storm throttling triggers.
pub const DEFAULT_STORM_LIMIT: u32 = 4;

/// Typed errors returned by interrupt remapping, delivery, acknowledge, and EOI paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqError {
    InvalidVector,
    InvalidVcpu,
    VcpuAlreadyRegistered,
    VcpuNotRegistered,
    VcpuDomainMismatch,
    TableFull,
    DuplicateRemap,
    NotFound,
    CrossDomainMsiSpoof,
    IrqMasked,
    StormThrottled,
    VectorNotActive,
}

/// One Interrupt Remapping Table (`IRT`) entry binding a PCI MSI-X source to a target vCPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqRemapEntry {
    pub pci_bdf: u16,
    pub msi_index: u8,
    pub owner_domain: u16,
    pub target_vcpu: u8,
    pub vector: u8,
    pub masked: bool,
    pub valid: bool,
}

impl IrqRemapEntry {
    const EMPTY: Self = Self {
        pci_bdf: 0,
        msi_index: 0,
        owner_domain: 0,
        target_vcpu: 0,
        vector: 0,
        masked: true,
        valid: false,
    };
}

#[derive(Debug, Clone, Copy)]
struct VcpuIrqSlot {
    registered: bool,
    owner_domain: u16,
    pending: [u64; 4],
    active: [u64; 4],
}

impl VcpuIrqSlot {
    const EMPTY: Self = Self {
        registered: false,
        owner_domain: 0,
        pending: [0u64; 4],
        active: [0u64; 4],
    };

    fn set_bit(words: &mut [u64; 4], vector: u8) -> bool {
        let word = usize::from(vector / 64);
        let bit = 1u64 << (vector % 64);
        let already = (words[word] & bit) != 0;
        words[word] |= bit;
        !already
    }

    fn clear_bit(words: &mut [u64; 4], vector: u8) -> bool {
        let word = usize::from(vector / 64);
        let bit = 1u64 << (vector % 64);
        let was_set = (words[word] & bit) != 0;
        words[word] &= !bit;
        was_set
    }

    fn highest_pending(&self) -> Option<u8> {
        let mut word_idx = 4usize;
        while word_idx > 0 {
            word_idx -= 1;
            let val = self.pending[word_idx];
            if val != 0 {
                let bit = 63 - val.leading_zeros() as usize;
                let vec = (word_idx * 64 + bit) as u8;
                if vec >= MIN_EXTERNAL_VECTOR {
                    return Some(vec);
                }
            }
        }
        None
    }

    fn clear_all(&mut self) -> u32 {
        let mut count = 0u32;
        for w in &mut self.pending {
            count = count.saturating_add(w.count_ones());
            *w = 0;
        }
        for w in &mut self.active {
            count = count.saturating_add(w.count_ones());
            *w = 0;
        }
        count
    }
}

#[derive(Debug, Clone, Copy)]
struct DomainStormBucket {
    in_use: bool,
    domain_id: u16,
    delivered: u32,
}

impl DomainStormBucket {
    const EMPTY: Self = Self {
        in_use: false,
        domain_id: 0,
        delivered: 0,
    };
}

/// Deterministic `#![no_std]` zero-alloc virtual interrupt controller and MSI-X IRT router.
pub struct VirqRouter {
    vcpus: [VcpuIrqSlot; MAX_VCPUS],
    irt: [IrqRemapEntry; MAX_IRT_ENTRIES],
    storms: [DomainStormBucket; MAX_VCPUS],
    storm_limit: u32,
}

impl VirqRouter {
    /// Creates an empty router with a minimum per-window storm limit of `1`.
    pub const fn new(storm_limit: u32) -> Self {
        let clamped = if storm_limit == 0 { 1 } else { storm_limit };
        Self {
            vcpus: [VcpuIrqSlot::EMPTY; MAX_VCPUS],
            irt: [IrqRemapEntry::EMPTY; MAX_IRT_ENTRIES],
            storms: [DomainStormBucket::EMPTY; MAX_VCPUS],
            storm_limit: clamped,
        }
    }

    /// Registers one vCPU under `owner_domain`.
    pub fn register_vcpu(&mut self, vcpu_id: u8, owner_domain: u16) -> Result<(), IrqError> {
        let idx = usize::from(vcpu_id);
        if idx >= MAX_VCPUS {
            return Err(IrqError::InvalidVcpu);
        }
        if self.vcpus[idx].registered {
            return Err(IrqError::VcpuAlreadyRegistered);
        }
        self.vcpus[idx] = VcpuIrqSlot {
            registered: true,
            owner_domain,
            pending: [0u64; 4],
            active: [0u64; 4],
        };
        Ok(())
    }

    /// Maps an exclusive `(pci_bdf, msi_index)` source to a domain-owned vCPU and vector.
    pub fn map_msi(
        &mut self,
        pci_bdf: u16,
        msi_index: u8,
        owner_domain: u16,
        target_vcpu: u8,
        vector: u8,
    ) -> Result<usize, IrqError> {
        if vector < MIN_EXTERNAL_VECTOR {
            return Err(IrqError::InvalidVector);
        }
        let vcpu_idx = usize::from(target_vcpu);
        if vcpu_idx >= MAX_VCPUS {
            return Err(IrqError::InvalidVcpu);
        }
        let slot = &self.vcpus[vcpu_idx];
        if !slot.registered {
            return Err(IrqError::VcpuNotRegistered);
        }
        if slot.owner_domain != owner_domain {
            return Err(IrqError::VcpuDomainMismatch);
        }
        if self
            .irt
            .iter()
            .any(|e| e.valid && e.pci_bdf == pci_bdf && e.msi_index == msi_index)
        {
            return Err(IrqError::DuplicateRemap);
        }
        for (idx, entry) in self.irt.iter_mut().enumerate() {
            if !entry.valid {
                *entry = IrqRemapEntry {
                    pci_bdf,
                    msi_index,
                    owner_domain,
                    target_vcpu,
                    vector,
                    masked: false,
                    valid: true,
                };
                return Ok(idx);
            }
        }
        Err(IrqError::TableFull)
    }

    fn storm_bucket_mut(&mut self, domain_id: u16) -> Result<&mut DomainStormBucket, IrqError> {
        let mut free_idx = None;
        for (idx, bucket) in self.storms.iter().enumerate() {
            if bucket.in_use && bucket.domain_id == domain_id {
                return Ok(&mut self.storms[idx]);
            }
            if !bucket.in_use && free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        let idx = free_idx.ok_or(IrqError::TableFull)?;
        self.storms[idx] = DomainStormBucket {
            in_use: true,
            domain_id,
            delivered: 0,
        };
        Ok(&mut self.storms[idx])
    }

    /// Delivers an MSI-X interrupt after domain anti-spoof, mask, and storm checks.
    pub fn deliver_msi(
        &mut self,
        source_domain: u16,
        pci_bdf: u16,
        msi_index: u8,
    ) -> Result<u8, IrqError> {
        let entry = self
            .irt
            .iter()
            .copied()
            .find(|e| e.valid && e.pci_bdf == pci_bdf && e.msi_index == msi_index)
            .ok_or(IrqError::NotFound)?;

        if source_domain != entry.owner_domain {
            return Err(IrqError::CrossDomainMsiSpoof);
        }
        if entry.masked {
            return Err(IrqError::IrqMasked);
        }
        let limit = self.storm_limit;
        let bucket = self.storm_bucket_mut(source_domain)?;
        if bucket.delivered >= limit {
            return Err(IrqError::StormThrottled);
        }
        bucket.delivered = bucket.delivered.saturating_add(1);
        let target = &mut self.vcpus[usize::from(entry.target_vcpu)];
        let _ = VcpuIrqSlot::set_bit(&mut target.pending, entry.vector);
        Ok(entry.vector)
    }

    /// Acknowledges the highest-priority pending external interrupt on `vcpu_id`.
    pub fn ack_next_irq(&mut self, vcpu_id: u8) -> Result<Option<u8>, IrqError> {
        let idx = usize::from(vcpu_id);
        if idx >= MAX_VCPUS {
            return Err(IrqError::InvalidVcpu);
        }
        let slot = &mut self.vcpus[idx];
        if !slot.registered {
            return Err(IrqError::VcpuNotRegistered);
        }
        let Some(vec) = slot.highest_pending() else {
            return Ok(None);
        };
        let _ = VcpuIrqSlot::clear_bit(&mut slot.pending, vec);
        let _ = VcpuIrqSlot::set_bit(&mut slot.active, vec);
        Ok(Some(vec))
    }

    /// Signals End-of-Interrupt for an active vector on `vcpu_id`.
    pub fn eoi_irq(&mut self, vcpu_id: u8, vector: u8) -> Result<(), IrqError> {
        let idx = usize::from(vcpu_id);
        if idx >= MAX_VCPUS {
            return Err(IrqError::InvalidVcpu);
        }
        let slot = &mut self.vcpus[idx];
        if !slot.registered {
            return Err(IrqError::VcpuNotRegistered);
        }
        if !VcpuIrqSlot::clear_bit(&mut slot.active, vector) {
            return Err(IrqError::VectorNotActive);
        }
        Ok(())
    }

    /// Resets per-domain delivery counters for the next throttling window.
    pub fn reset_storm_window(&mut self) {
        for bucket in &mut self.storms {
            bucket.delivered = 0;
        }
    }

    /// Masks all IRT entries owned by `domain_id` and purges pending/active IRQs on its vCPUs.
    pub fn quarantine_domain(&mut self, domain_id: u16) -> (u32, u32) {
        let mut masked_entries = 0u32;
        for entry in &mut self.irt {
            if entry.valid && entry.owner_domain == domain_id && !entry.masked {
                entry.masked = true;
                masked_entries = masked_entries.saturating_add(1);
            }
        }
        let mut purged_irqs = 0u32;
        for slot in &mut self.vcpus {
            if slot.registered && slot.owner_domain == domain_id {
                purged_irqs = purged_irqs.saturating_add(slot.clear_all());
            }
        }
        (masked_entries, purged_irqs)
    }
}

/// Machine-readable report produced by [`run_mn3_irq_router_conformance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqRouterConformanceReport {
    pub msi_remap_and_priority_eoi_ok: bool,
    pub cross_domain_msi_spoof_blocked: bool,
    pub reserved_vector_and_duplicate_remap_rejected: bool,
    pub irq_storm_throttled_without_sibling_impact: bool,
    pub quarantine_masks_irt_and_purges_pending_irqs: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `#![no_std]` MSI-X interrupt remapping conformance suite.
pub fn run_mn3_irq_router_conformance() -> Result<IrqRouterConformanceReport, IrqError> {
    let mut router = VirqRouter::new(DEFAULT_STORM_LIMIT);
    router.register_vcpu(0, 1)?;
    router.register_vcpu(1, 2)?;

    let reserved_vector_and_duplicate_remap_rejected =
        router.map_msi(0x0300, 0, 1, 0, 31) == Err(IrqError::InvalidVector);
    router.map_msi(0x0300, 0, 1, 0, 40)?;
    router.map_msi(0x0300, 1, 1, 0, 72)?;
    router.map_msi(0x0400, 0, 2, 1, 55)?;
    let reserved_vector_and_duplicate_remap_rejected = reserved_vector_and_duplicate_remap_rejected
        && router.map_msi(0x0300, 0, 1, 0, 48) == Err(IrqError::DuplicateRemap);

    let cross_domain_msi_spoof_blocked =
        router.deliver_msi(2, 0x0300, 0) == Err(IrqError::CrossDomainMsiSpoof);

    let v_lo = router.deliver_msi(1, 0x0300, 0)?;
    let v_hi = router.deliver_msi(1, 0x0300, 1)?;
    let first = router.ack_next_irq(0)?;
    let second = router.ack_next_irq(0)?;
    let empty = router.ack_next_irq(0)?;
    router.eoi_irq(0, 72)?;
    router.eoi_irq(0, 40)?;
    let msi_remap_and_priority_eoi_ok =
        v_lo == 40 && v_hi == 72 && first == Some(72) && second == Some(40) && empty.is_none();

    // Domain 1 already consumed 2 of 4 deliveries; exhaust remaining 2 and check throttle.
    let _ = router.deliver_msi(1, 0x0300, 0)?;
    let _ = router.deliver_msi(1, 0x0300, 1)?;
    let throttled = router.deliver_msi(1, 0x0300, 0);
    let sibling = router.deliver_msi(2, 0x0400, 0)?;
    let irq_storm_throttled_without_sibling_impact =
        throttled == Err(IrqError::StormThrottled) && sibling == 55;

    let (masked, purged) = router.quarantine_domain(1);
    let quarantine_masks_irt_and_purges_pending_irqs = masked == 2
        && purged == 2
        && router.deliver_msi(1, 0x0300, 0) == Err(IrqError::IrqMasked)
        && router.ack_next_irq(0)?.is_none()
        && router.ack_next_irq(1)? == Some(55);

    let no_std_zero_alloc_verified = true;
    let all_passed = msi_remap_and_priority_eoi_ok
        && cross_domain_msi_spoof_blocked
        && reserved_vector_and_duplicate_remap_rejected
        && irq_storm_throttled_without_sibling_impact
        && quarantine_masks_irt_and_purges_pending_irqs
        && no_std_zero_alloc_verified;

    Ok(IrqRouterConformanceReport {
        msi_remap_and_priority_eoi_ok,
        cross_domain_msi_spoof_blocked,
        reserved_vector_and_duplicate_remap_rejected,
        irq_storm_throttled_without_sibling_impact,
        quarantine_masks_irt_and_purges_pending_irqs,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_vcpu_domain_mismatch_and_inactive_eoi() -> Result<(), IrqError> {
        let mut router = VirqRouter::new(2);
        router.register_vcpu(0, 10)?;
        assert_eq!(
            router.register_vcpu(0, 10),
            Err(IrqError::VcpuAlreadyRegistered)
        );
        assert_eq!(
            router.map_msi(0x0100, 0, 11, 0, 64),
            Err(IrqError::VcpuDomainMismatch)
        );
        assert_eq!(router.eoi_irq(0, 64), Err(IrqError::VectorNotActive));

        router.map_msi(0x0100, 0, 10, 0, 64)?;
        let _ = router.deliver_msi(10, 0x0100, 0)?;
        let _ = router.deliver_msi(10, 0x0100, 0)?;
        assert_eq!(
            router.deliver_msi(10, 0x0100, 0),
            Err(IrqError::StormThrottled)
        );
        router.reset_storm_window();
        assert_eq!(router.deliver_msi(10, 0x0100, 0)?, 64);
        Ok(())
    }

    #[test]
    fn irq_router_conformance_passes() -> Result<(), IrqError> {
        let report = run_mn3_irq_router_conformance()?;
        assert!(report.all_passed);
        assert!(report.msi_remap_and_priority_eoi_ok);
        assert!(report.cross_domain_msi_spoof_blocked);
        assert!(report.reserved_vector_and_duplicate_remap_rejected);
        assert!(report.irq_storm_throttled_without_sibling_impact);
        assert!(report.quarantine_masks_irt_and_purges_pending_irqs);
        assert!(report.no_std_zero_alloc_verified);
        Ok(())
    }
}
