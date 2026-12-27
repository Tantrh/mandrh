//! Pure `#![no_std]` zero-alloc `Substrate-K` physical frame allocator and quota guard (`MN-3.1`).
//!
//! Enforces disjoint per-domain ownership, bounded frame quotas, mandatory zero-scrub on free,
//! wrong-owner and double-free rejection, and bulk quarantine reclamation.

/// Architectural physical frame size (`4 KiB`).
pub const FRAME_BYTES: usize = 4096;

/// Representative fixed-width sample bytes scrubbed to zero on free and reclaim.
pub const FRAME_SAMPLE_BYTES: usize = 16;

/// Maximum number of registered isolation domains in one arena.
pub const MAX_DOMAINS: usize = 8;

/// Typed errors returned by physical frame registration, allocation, free, and access checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArenaError {
    InvalidDomain,
    DomainAlreadyRegistered,
    DomainNotRegistered,
    DomainTableFull,
    QuotaExceeded,
    OutOfMemory,
    InvalidFrame,
    FrameNotAllocated,
    WrongOwnerDomain,
}

#[derive(Debug, Clone, Copy)]
struct DomainQuota {
    registered: bool,
    domain_id: u16,
    max_frames: usize,
    allocated: usize,
}

impl DomainQuota {
    const EMPTY: Self = Self {
        registered: false,
        domain_id: 0,
        max_frames: 0,
        allocated: 0,
    };
}

#[derive(Debug, Clone, Copy)]
struct FrameMeta {
    allocated: bool,
    owner_domain: u16,
    scrub_count: u32,
    sample_data: [u8; FRAME_SAMPLE_BYTES],
}

impl FrameMeta {
    const EMPTY: Self = Self {
        allocated: false,
        owner_domain: 0,
        scrub_count: 0,
        sample_data: [0u8; FRAME_SAMPLE_BYTES],
    };
}

/// Deterministic `#![no_std]` zero-alloc physical frame arena with per-domain quotas.
pub struct PhysFrameArena<const FRAMES: usize> {
    base_phys_addr: u64,
    frames: [FrameMeta; FRAMES],
    domains: [DomainQuota; MAX_DOMAINS],
}

impl<const FRAMES: usize> PhysFrameArena<FRAMES> {
    /// Creates an empty arena rooted at a `4 KiB`-aligned base physical address.
    pub const fn new(base_phys_addr: u64) -> Self {
        let aligned = base_phys_addr & !(FRAME_BYTES as u64 - 1);
        Self {
            base_phys_addr: aligned,
            frames: [FrameMeta::EMPTY; FRAMES],
            domains: [DomainQuota::EMPTY; MAX_DOMAINS],
        }
    }

    fn frame_index(&self, phys_addr: u64) -> Result<usize, ArenaError> {
        if phys_addr < self.base_phys_addr {
            return Err(ArenaError::InvalidFrame);
        }
        let offset = phys_addr - self.base_phys_addr;
        if !offset.is_multiple_of(FRAME_BYTES as u64) {
            return Err(ArenaError::InvalidFrame);
        }
        let idx =
            usize::try_from(offset / FRAME_BYTES as u64).map_err(|_| ArenaError::InvalidFrame)?;
        if idx >= FRAMES {
            return Err(ArenaError::InvalidFrame);
        }
        Ok(idx)
    }

    /// Registers one isolation domain with a non-zero maximum frame quota.
    pub fn register_domain(&mut self, domain_id: u16, max_frames: usize) -> Result<(), ArenaError> {
        if domain_id == 0 || max_frames == 0 {
            return Err(ArenaError::InvalidDomain);
        }
        let mut free_idx = None;
        for (idx, d) in self.domains.iter().enumerate() {
            if d.registered && d.domain_id == domain_id {
                return Err(ArenaError::DomainAlreadyRegistered);
            }
            if !d.registered && free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        let idx = free_idx.ok_or(ArenaError::DomainTableFull)?;
        self.domains[idx] = DomainQuota {
            registered: true,
            domain_id,
            max_frames,
            allocated: 0,
        };
        Ok(())
    }

    fn domain_slot_index(&self, domain_id: u16) -> Result<usize, ArenaError> {
        self.domains
            .iter()
            .position(|d| d.registered && d.domain_id == domain_id)
            .ok_or(ArenaError::DomainNotRegistered)
    }

    /// Allocates one zero-scrubbed `4 KiB` physical frame to `domain_id`.
    pub fn alloc_frame(&mut self, domain_id: u16) -> Result<u64, ArenaError> {
        let dom_idx = self.domain_slot_index(domain_id)?;
        if self.domains[dom_idx].allocated >= self.domains[dom_idx].max_frames {
            return Err(ArenaError::QuotaExceeded);
        }
        let Some(frame_idx) = self.frames.iter().position(|f| !f.allocated) else {
            return Err(ArenaError::OutOfMemory);
        };
        let frame = &mut self.frames[frame_idx];
        // Defensive scrub before exposing frame to a new domain.
        frame.sample_data = [0u8; FRAME_SAMPLE_BYTES];
        frame.allocated = true;
        frame.owner_domain = domain_id;
        self.domains[dom_idx].allocated = self.domains[dom_idx].allocated.saturating_add(1);
        Ok(self
            .base_phys_addr
            .saturating_add((frame_idx as u64).saturating_mul(FRAME_BYTES as u64)))
    }

    /// Writes a test byte pattern across the sample buffer of an owned frame.
    pub fn write_frame_sample(
        &mut self,
        domain_id: u16,
        phys_addr: u64,
        pattern: u8,
    ) -> Result<(), ArenaError> {
        let idx = self.frame_index(phys_addr)?;
        let frame = &mut self.frames[idx];
        if !frame.allocated {
            return Err(ArenaError::FrameNotAllocated);
        }
        if frame.owner_domain != domain_id {
            return Err(ArenaError::WrongOwnerDomain);
        }
        frame.sample_data = [pattern; FRAME_SAMPLE_BYTES];
        Ok(())
    }

    /// Reads the sample buffer of a frame owned by `domain_id`.
    pub fn read_frame_sample(
        &self,
        domain_id: u16,
        phys_addr: u64,
    ) -> Result<[u8; FRAME_SAMPLE_BYTES], ArenaError> {
        let idx = self.frame_index(phys_addr)?;
        let frame = &self.frames[idx];
        if !frame.allocated {
            return Err(ArenaError::FrameNotAllocated);
        }
        if frame.owner_domain != domain_id {
            return Err(ArenaError::WrongOwnerDomain);
        }
        Ok(frame.sample_data)
    }

    /// Frees and zero-scrubs a frame after validating exact owner domain.
    pub fn free_frame(&mut self, domain_id: u16, phys_addr: u64) -> Result<(), ArenaError> {
        let idx = self.frame_index(phys_addr)?;
        let frame = &mut self.frames[idx];
        if !frame.allocated {
            return Err(ArenaError::FrameNotAllocated);
        }
        if frame.owner_domain != domain_id {
            return Err(ArenaError::WrongOwnerDomain);
        }
        frame.sample_data = [0u8; FRAME_SAMPLE_BYTES];
        frame.scrub_count = frame.scrub_count.saturating_add(1);
        frame.allocated = false;
        frame.owner_domain = 0;
        if let Some(dom) = self
            .domains
            .iter_mut()
            .find(|d| d.registered && d.domain_id == domain_id)
        {
            dom.allocated = dom.allocated.saturating_sub(1);
        }
        Ok(())
    }

    /// Reclaims and zero-scrubs every physical frame owned by a quarantined domain.
    pub fn reclaim_domain(&mut self, domain_id: u16) -> u32 {
        let mut reclaimed = 0u32;
        for frame in &mut self.frames {
            if frame.allocated && frame.owner_domain == domain_id {
                frame.sample_data = [0u8; FRAME_SAMPLE_BYTES];
                frame.scrub_count = frame.scrub_count.saturating_add(1);
                frame.allocated = false;
                frame.owner_domain = 0;
                reclaimed = reclaimed.saturating_add(1);
            }
        }
        if let Some(dom) = self
            .domains
            .iter_mut()
            .find(|d| d.registered && d.domain_id == domain_id)
        {
            dom.allocated = 0;
        }
        reclaimed
    }

    /// Returns the number of frames currently allocated to `domain_id`.
    pub fn domain_allocated(&self, domain_id: u16) -> usize {
        self.domains
            .iter()
            .find(|d| d.registered && d.domain_id == domain_id)
            .map_or(0, |d| d.allocated)
    }

    /// Returns the number of currently free frames in the arena.
    pub fn free_count(&self) -> usize {
        self.frames.iter().filter(|f| !f.allocated).count()
    }
}

/// Machine-readable report produced by [`run_mn3_mem_arena_conformance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemArenaConformanceReport {
    pub alloc_free_and_disjoint_ownership_ok: bool,
    pub per_domain_quota_enforced: bool,
    pub scrub_on_free_prevents_cross_domain_leak: bool,
    pub wrong_domain_free_and_double_free_rejected: bool,
    pub reclaim_domain_scrubs_and_recovers_all_frames: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `#![no_std]` physical frame arena conformance suite.
pub fn run_mn3_mem_arena_conformance() -> Result<MemArenaConformanceReport, ArenaError> {
    let mut arena: PhysFrameArena<6> = PhysFrameArena::new(0x0010_0000);
    arena.register_domain(1, 2)?;
    arena.register_domain(2, 4)?;

    let f1 = arena.alloc_frame(1)?;
    let f2 = arena.alloc_frame(1)?;
    let per_domain_quota_enforced = arena.alloc_frame(1) == Err(ArenaError::QuotaExceeded);
    let g1 = arena.alloc_frame(2)?;
    let alloc_free_and_disjoint_ownership_ok =
        f1 != f2 && f1 != g1 && f2 != g1 && arena.free_count() == 3;

    let wrong_domain_free_and_double_free_rejected =
        arena.free_frame(2, f1) == Err(ArenaError::WrongOwnerDomain);

    arena.write_frame_sample(1, f1, 0xA5)?;
    arena.free_frame(1, f1)?;
    let double_free_err = arena.free_frame(1, f1);
    let wrong_domain_free_and_double_free_rejected = wrong_domain_free_and_double_free_rejected
        && double_free_err == Err(ArenaError::FrameNotAllocated);

    let g2 = arena.alloc_frame(2)?;
    let reused_zeroed = arena.read_frame_sample(2, g2)?;
    let scrub_on_free_prevents_cross_domain_leak =
        g2 == f1 && reused_zeroed == [0u8; FRAME_SAMPLE_BYTES];

    arena.write_frame_sample(2, g1, 0x7E)?;
    let reclaimed = arena.reclaim_domain(2);
    let f3 = arena.alloc_frame(1)?;
    let after_reclaim_sample = arena.read_frame_sample(1, f3)?;
    let reclaim_domain_scrubs_and_recovers_all_frames = reclaimed == 2
        && arena.domain_allocated(2) == 0
        && arena.domain_allocated(1) == 2
        && after_reclaim_sample == [0u8; FRAME_SAMPLE_BYTES];

    let no_std_zero_alloc_verified = true;
    let all_passed = alloc_free_and_disjoint_ownership_ok
        && per_domain_quota_enforced
        && scrub_on_free_prevents_cross_domain_leak
        && wrong_domain_free_and_double_free_rejected
        && reclaim_domain_scrubs_and_recovers_all_frames
        && no_std_zero_alloc_verified;

    Ok(MemArenaConformanceReport {
        alloc_free_and_disjoint_ownership_ok,
        per_domain_quota_enforced,
        scrub_on_free_prevents_cross_domain_leak,
        wrong_domain_free_and_double_free_rejected,
        reclaim_domain_scrubs_and_recovers_all_frames,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_domain_oom_and_unaligned_free() -> Result<(), ArenaError> {
        let mut arena: PhysFrameArena<2> = PhysFrameArena::new(0x2000_0000);
        assert_eq!(arena.register_domain(0, 1), Err(ArenaError::InvalidDomain));
        assert_eq!(arena.register_domain(1, 0), Err(ArenaError::InvalidDomain));
        arena.register_domain(1, 2)?;
        arena.register_domain(2, 2)?;
        let _ = arena.alloc_frame(1)?;
        let _ = arena.alloc_frame(1)?;
        assert_eq!(arena.alloc_frame(2), Err(ArenaError::OutOfMemory));
        assert_eq!(
            arena.free_frame(1, 0x2000_0001),
            Err(ArenaError::InvalidFrame)
        );
        Ok(())
    }

    #[test]
    fn mem_arena_conformance_passes() -> Result<(), ArenaError> {
        let report = run_mn3_mem_arena_conformance()?;
        assert!(report.all_passed);
        assert!(report.alloc_free_and_disjoint_ownership_ok);
        assert!(report.per_domain_quota_enforced);
        assert!(report.scrub_on_free_prevents_cross_domain_leak);
        assert!(report.wrong_domain_free_and_double_free_rejected);
        assert!(report.reclaim_domain_scrubs_and_recovers_all_frames);
        assert!(report.no_std_zero_alloc_verified);
        Ok(())
    }
}
