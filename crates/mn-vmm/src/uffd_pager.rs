//! Deterministic `userfaultfd` lazy Copy-on-Write (`CoW`) snapshot pager (`MN-0.2` / `MN-1`).
//!
//! Enforces immutable base snapshot digests, read-only demand paging, bounded private dirty-RAM
//! budgets, `VMGenID` reseed barriers, stall deadlines, and branch sealing.

use crate::snapshot::sha256;
use std::collections::{BTreeMap, BTreeSet};

/// Architectural guest page width (`4 KiB`).
pub const UFFD_PAGE_BYTES: usize = 4096;

/// Default maximum `userfaultfd` stall duration before reaping.
pub const DEFAULT_MAX_STALL_MS: u64 = 500;

/// Maximum number of `4 KiB` pages allowed in one base snapshot.
pub const MAX_BASE_PAGES: usize = 64;

/// Typed errors returned by the `userfaultfd` CoW snapshot pager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UffdError {
    InvalidConfig,
    UnalignedFaultAddress,
    OutOfRangeFault,
    ReseedBarrierRequired,
    StallDeadlineExceeded,
    DirtyRamBudgetExceeded,
    BranchSealed,
    PageNotMapped,
}

/// Fault event raised for one guest physical page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    ReadMissing,
    WriteProtect,
}

/// Resolution returned after serving one guest page fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultResolution {
    MappedReadOnlyBase {
        page_index: usize,
    },
    CopiedPrivatePage {
        page_index: usize,
        dirty_pages: usize,
    },
}

/// Immutable base snapshot backing lazy `userfaultfd` branch forks.
#[derive(Debug, Clone)]
pub struct UffdBaseSnapshot {
    pages: Vec<[u8; UFFD_PAGE_BYTES]>,
    digest: [u8; 32],
}

impl UffdBaseSnapshot {
    /// Creates an immutable base snapshot and computes its `SHA-256` digest.
    pub fn new(pages: Vec<[u8; UFFD_PAGE_BYTES]>) -> Result<Self, UffdError> {
        if pages.is_empty() || pages.len() > MAX_BASE_PAGES {
            return Err(UffdError::InvalidConfig);
        }
        let mut flat = Vec::with_capacity(pages.len() * UFFD_PAGE_BYTES);
        for page in &pages {
            flat.extend_from_slice(page);
        }
        let digest = sha256(&flat);
        Ok(Self { pages, digest })
    }

    /// Returns the number of `4 KiB` pages inside the base snapshot.
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// Returns the immutable `SHA-256` digest computed at snapshot creation.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Recomputes the current `SHA-256` digest over all base pages.
    pub fn recompute_digest(&self) -> [u8; 32] {
        let mut flat = Vec::with_capacity(self.pages.len() * UFFD_PAGE_BYTES);
        for page in &self.pages {
            flat.extend_from_slice(page);
        }
        sha256(&flat)
    }
}

/// Lazy CoW pager serving faults for one speculative microVM branch.
pub struct UffdBranchPager {
    base: UffdBaseSnapshot,
    max_dirty_pages: usize,
    max_stall_ms: u64,
    reseed_complete: bool,
    sealed: bool,
    ro_mapped: BTreeSet<usize>,
    private_pages: BTreeMap<usize, [u8; UFFD_PAGE_BYTES]>,
    faults_served: u64,
}

impl UffdBranchPager {
    /// Creates a new branch pager gated by `VMGenID` reseed and dirty-RAM limits.
    pub fn new(
        base: UffdBaseSnapshot,
        max_dirty_pages: usize,
        max_stall_ms: u64,
    ) -> Result<Self, UffdError> {
        if max_dirty_pages == 0 || max_stall_ms == 0 {
            return Err(UffdError::InvalidConfig);
        }
        Ok(Self {
            base,
            max_dirty_pages,
            max_stall_ms,
            reseed_complete: false,
            sealed: false,
            ro_mapped: BTreeSet::new(),
            private_pages: BTreeMap::new(),
            faults_served: 0,
        })
    }

    /// Marks the post-fork `VMGenID` and guest `PRNG` reseed barrier complete.
    pub fn complete_reseed_barrier(&mut self) {
        self.reseed_complete = true;
    }

    /// Seals the branch so future faults fail closed.
    pub fn seal_branch(&mut self) {
        self.sealed = true;
    }

    /// Returns the immutable base snapshot digest.
    pub fn base_digest(&self) -> [u8; 32] {
        self.base.digest()
    }

    /// Returns the number of materialized private dirty pages.
    pub fn dirty_page_count(&self) -> usize {
        self.private_pages.len()
    }

    /// Returns total served page faults for this branch.
    pub fn faults_served(&self) -> u64 {
        self.faults_served
    }

    /// Resolves one page-aligned `userfaultfd` read or write-protect fault.
    pub fn handle_fault(
        &mut self,
        guest_addr: u64,
        kind: FaultKind,
        elapsed_stall_ms: u64,
    ) -> Result<FaultResolution, UffdError> {
        if self.sealed {
            return Err(UffdError::BranchSealed);
        }
        if !self.reseed_complete {
            return Err(UffdError::ReseedBarrierRequired);
        }
        if elapsed_stall_ms > self.max_stall_ms {
            return Err(UffdError::StallDeadlineExceeded);
        }
        if !guest_addr.is_multiple_of(UFFD_PAGE_BYTES as u64) {
            return Err(UffdError::UnalignedFaultAddress);
        }
        let page_index = usize::try_from(guest_addr / UFFD_PAGE_BYTES as u64)
            .map_err(|_| UffdError::OutOfRangeFault)?;
        if page_index >= self.base.page_count() {
            return Err(UffdError::OutOfRangeFault);
        }

        match kind {
            FaultKind::ReadMissing => {
                if self.private_pages.contains_key(&page_index) {
                    self.faults_served = self.faults_served.saturating_add(1);
                    return Ok(FaultResolution::CopiedPrivatePage {
                        page_index,
                        dirty_pages: self.private_pages.len(),
                    });
                }
                self.ro_mapped.insert(page_index);
                self.faults_served = self.faults_served.saturating_add(1);
                Ok(FaultResolution::MappedReadOnlyBase { page_index })
            }
            FaultKind::WriteProtect => {
                if self.private_pages.contains_key(&page_index) {
                    self.faults_served = self.faults_served.saturating_add(1);
                    return Ok(FaultResolution::CopiedPrivatePage {
                        page_index,
                        dirty_pages: self.private_pages.len(),
                    });
                }
                if self.private_pages.len() >= self.max_dirty_pages {
                    return Err(UffdError::DirtyRamBudgetExceeded);
                }
                let copy = self.base.pages[page_index];
                self.ro_mapped.remove(&page_index);
                self.private_pages.insert(page_index, copy);
                self.faults_served = self.faults_served.saturating_add(1);
                Ok(FaultResolution::CopiedPrivatePage {
                    page_index,
                    dirty_pages: self.private_pages.len(),
                })
            }
        }
    }

    /// Writes one byte into a materialized private CoW page without changing the base snapshot.
    pub fn write_private_byte(&mut self, guest_addr: u64, value: u8) -> Result<(), UffdError> {
        if self.sealed {
            return Err(UffdError::BranchSealed);
        }
        let page_index = usize::try_from(guest_addr / UFFD_PAGE_BYTES as u64)
            .map_err(|_| UffdError::OutOfRangeFault)?;
        let offset = (guest_addr % UFFD_PAGE_BYTES as u64) as usize;
        let page = self
            .private_pages
            .get_mut(&page_index)
            .ok_or(UffdError::PageNotMapped)?;
        page[offset] = value;
        Ok(())
    }

    /// Reads the effective page visible to the branch (private copy if dirty, else base page).
    pub fn read_page(&self, page_index: usize) -> Result<&[u8; UFFD_PAGE_BYTES], UffdError> {
        if page_index >= self.base.page_count() {
            return Err(UffdError::OutOfRangeFault);
        }
        if let Some(priv_page) = self.private_pages.get(&page_index) {
            return Ok(priv_page);
        }
        Ok(&self.base.pages[page_index])
    }

    /// Returns true if the base snapshot digest still matches its initial creation digest.
    pub fn verify_base_intact(&self) -> bool {
        self.base.recompute_digest() == self.base.digest()
    }
}

/// Machine-readable report produced by [`run_uffd_pager_conformance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UffdPagerConformanceReport {
    pub lazy_ro_and_cow_materialization_ok: bool,
    pub base_snapshot_immutability_verified: bool,
    pub dirty_ram_budget_and_oob_rejected: bool,
    pub reseed_barrier_and_stall_deadline_enforced: bool,
    pub sealed_branch_blocks_new_faults_ok: bool,
    pub all_passed: bool,
}

fn build_sample_base() -> Result<UffdBaseSnapshot, UffdError> {
    let p0 = [0x11u8; UFFD_PAGE_BYTES];
    let p1 = [0x22u8; UFFD_PAGE_BYTES];
    let p2 = [0x33u8; UFFD_PAGE_BYTES];
    let p3 = [0x44u8; UFFD_PAGE_BYTES];
    UffdBaseSnapshot::new(vec![p0, p1, p2, p3])
}

/// Executes the deterministic `userfaultfd` CoW pager conformance suite.
pub fn run_uffd_pager_conformance() -> Result<UffdPagerConformanceReport, UffdError> {
    let base = build_sample_base()?;
    let mut pager = UffdBranchPager::new(base, 2, DEFAULT_MAX_STALL_MS)?;

    let blocked_before_reseed =
        pager.handle_fault(0, FaultKind::ReadMissing, 10) == Err(UffdError::ReseedBarrierRequired);
    pager.complete_reseed_barrier();
    let stall_rejected = pager.handle_fault(0, FaultKind::ReadMissing, DEFAULT_MAX_STALL_MS + 1)
        == Err(UffdError::StallDeadlineExceeded);
    let reseed_barrier_and_stall_deadline_enforced = blocked_before_reseed && stall_rejected;

    let r0 = pager.handle_fault(0, FaultKind::ReadMissing, 5)?;
    let w0 = pager.handle_fault(0, FaultKind::WriteProtect, 5)?;
    let w1 = pager.handle_fault(UFFD_PAGE_BYTES as u64, FaultKind::WriteProtect, 5)?;
    let lazy_ro_and_cow_materialization_ok = r0
        == FaultResolution::MappedReadOnlyBase { page_index: 0 }
        && w0
            == FaultResolution::CopiedPrivatePage {
                page_index: 0,
                dirty_pages: 1,
            }
        && w1
            == FaultResolution::CopiedPrivatePage {
                page_index: 1,
                dirty_pages: 2,
            }
        && pager.dirty_page_count() == 2;

    pager.write_private_byte(12, 0xAB)?;
    let branch_saw_write = pager.read_page(0)?[12] == 0xAB;
    let base_snapshot_immutability_verified = branch_saw_write && pager.verify_base_intact();

    let budget_err = pager.handle_fault(2 * UFFD_PAGE_BYTES as u64, FaultKind::WriteProtect, 5);
    let oob_err = pager.handle_fault(8 * UFFD_PAGE_BYTES as u64, FaultKind::ReadMissing, 5);
    let dirty_ram_budget_and_oob_rejected = budget_err == Err(UffdError::DirtyRamBudgetExceeded)
        && oob_err == Err(UffdError::OutOfRangeFault);

    pager.seal_branch();
    let sealed_branch_blocks_new_faults_ok = pager.handle_fault(0, FaultKind::ReadMissing, 1)
        == Err(UffdError::BranchSealed)
        && pager.write_private_byte(0, 0xCD) == Err(UffdError::BranchSealed);

    let all_passed = lazy_ro_and_cow_materialization_ok
        && base_snapshot_immutability_verified
        && dirty_ram_budget_and_oob_rejected
        && reseed_barrier_and_stall_deadline_enforced
        && sealed_branch_blocks_new_faults_ok;

    Ok(UffdPagerConformanceReport {
        lazy_ro_and_cow_materialization_ok,
        base_snapshot_immutability_verified,
        dirty_ram_budget_and_oob_rejected,
        reseed_barrier_and_stall_deadline_enforced,
        sealed_branch_blocks_new_faults_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_config_unaligned_addr_and_unmapped_write() -> Result<(), UffdError> {
        assert!(UffdBaseSnapshot::new(Vec::new()).is_err());
        let base = build_sample_base()?;
        assert!(UffdBranchPager::new(base.clone(), 0, 100).is_err());
        assert!(UffdBranchPager::new(base.clone(), 1, 0).is_err());

        let mut pager = UffdBranchPager::new(base, 2, 100)?;
        pager.complete_reseed_barrier();
        assert_eq!(
            pager.handle_fault(123, FaultKind::ReadMissing, 1),
            Err(UffdError::UnalignedFaultAddress)
        );
        assert_eq!(
            pager.write_private_byte(0, 0x99),
            Err(UffdError::PageNotMapped)
        );
        Ok(())
    }

    #[test]
    fn uffd_pager_conformance_passes() -> Result<(), UffdError> {
        let report = run_uffd_pager_conformance()?;
        assert!(report.all_passed);
        assert!(report.lazy_ro_and_cow_materialization_ok);
        assert!(report.base_snapshot_immutability_verified);
        assert!(report.dirty_ram_budget_and_oob_rejected);
        assert!(report.reseed_barrier_and_stall_deadline_enforced);
        assert!(report.sealed_branch_blocks_new_faults_ok);
        Ok(())
    }
}
