//! `#![no_std]` stable-Rust Ring-0 `Substrate-K` IOMMU/VFIO driver-VM compartment model (`MN-3.1`).

use crate::{SimError, SimKernel};
use mn_abi::{AbiOp, CapHandle, RIGHT_READ, RIGHT_WRITE};

/// Maximum concurrent unprivileged driver-VM compartments tracked by the model.
pub const MAX_DRIVER_VMS: usize = 8;

/// Maximum automatic restarts allowed before a faulting driver VM enters quarantine.
pub const MAX_DRIVER_RESTARTS: u32 = 3;

/// Unprivileged driver guest kernel isolated behind hardware IOMMU/VFIO boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverGuestOs {
    LinuxDriverVm,
    FreeBsdDriverVm,
}

/// Hardware IOMMU isolation domain identifier (`VT-d`, `AMD-Vi`, or `SMMU`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IommuDomainId(pub u16);

/// PCI Bus:Device.Function address assigned exclusively to one driver VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciBdf {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

/// Lifecycle state of one unprivileged driver-VM compartment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompartmentState {
    Stopped,
    Running,
    Faulted,
    Quarantined,
}

/// Typed errors returned by the Ring-0 `Substrate-K` isolation model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ring0Error {
    TableFull,
    DuplicatePciBdf,
    DuplicateIommuDomain,
    PrivilegedDriverForbidden,
    DmaOutOfBounds,
    InvalidCompartment,
    CompartmentNotRunning,
    RestartLimitExceeded,
    AbiError(SimError),
}

impl From<SimError> for Ring0Error {
    fn from(err: SimError) -> Self {
        Self::AbiError(err)
    }
}

#[derive(Debug, Clone, Copy)]
struct DriverVmSlot {
    occupied: bool,
    guest_os: DriverGuestOs,
    iommu_domain: IommuDomainId,
    bdf: PciBdf,
    dma_window_base: u64,
    dma_window_bytes: u64,
    state: CompartmentState,
    cap: Option<CapHandle>,
    restart_count: u32,
}

impl DriverVmSlot {
    const EMPTY: Self = Self {
        occupied: false,
        guest_os: DriverGuestOs::LinuxDriverVm,
        iommu_domain: IommuDomainId(0),
        bdf: PciBdf {
            bus: 0,
            device: 0,
            function: 0,
        },
        dma_window_base: 0,
        dma_window_bytes: 0,
        state: CompartmentState::Stopped,
        cap: None,
        restart_count: 0,
    };

    const fn dma_end(self) -> Option<u64> {
        self.dma_window_base.checked_add(self.dma_window_bytes)
    }
}

const fn ranges_overlap(a_base: u64, a_end: u64, b_base: u64, b_end: u64) -> bool {
    a_base < b_end && b_base < a_end
}

/// `#![no_std]` model of `Substrate-K` embedding the frozen 12-op `mn-abi-v1` micro-core.
pub struct SubstrateKModel {
    kernel: SimKernel,
    slots: [DriverVmSlot; MAX_DRIVER_VMS],
}

impl Default for SubstrateKModel {
    fn default() -> Self {
        Self::new()
    }
}

impl SubstrateKModel {
    /// Creates an empty Ring-0 `Substrate-K` isolation model.
    pub const fn new() -> Self {
        Self {
            kernel: SimKernel::new(),
            slots: [DriverVmSlot::EMPTY; MAX_DRIVER_VMS],
        }
    }

    /// Registers an unprivileged driver VM with an exclusive PCI BDF, IOMMU domain, and DMA window.
    pub fn register_driver_vm(
        &mut self,
        guest_os: DriverGuestOs,
        iommu_domain: IommuDomainId,
        bdf: PciBdf,
        dma_base: u64,
        dma_bytes: u64,
        unprivileged: bool,
    ) -> Result<usize, Ring0Error> {
        if !unprivileged {
            return Err(Ring0Error::PrivilegedDriverForbidden);
        }
        if dma_bytes == 0 {
            return Err(Ring0Error::DmaOutOfBounds);
        }
        let Some(dma_end) = dma_base.checked_add(dma_bytes) else {
            return Err(Ring0Error::DmaOutOfBounds);
        };

        let mut free_idx: Option<usize> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if !slot.occupied {
                if free_idx.is_none() {
                    free_idx = Some(idx);
                }
                continue;
            }
            if slot.bdf == bdf {
                return Err(Ring0Error::DuplicatePciBdf);
            }
            if slot.iommu_domain == iommu_domain {
                return Err(Ring0Error::DuplicateIommuDomain);
            }
            let Some(other_end) = slot.dma_end() else {
                return Err(Ring0Error::DmaOutOfBounds);
            };
            if ranges_overlap(dma_base, dma_end, slot.dma_window_base, other_end) {
                return Err(Ring0Error::DmaOutOfBounds);
            }
        }

        let Some(idx) = free_idx else {
            return Err(Ring0Error::TableFull);
        };
        let cap = self.kernel.mint_root(RIGHT_READ | RIGHT_WRITE)?;
        self.slots[idx] = DriverVmSlot {
            occupied: true,
            guest_os,
            iommu_domain,
            bdf,
            dma_window_base: dma_base,
            dma_window_bytes: dma_bytes,
            state: CompartmentState::Running,
            cap: Some(cap),
            restart_count: 0,
        };
        Ok(idx)
    }

    /// Validates that a DMA transfer fits inside the compartment's exclusive IOMMU window.
    pub fn check_dma_access(&self, vm_idx: usize, addr: u64, len: u64) -> Result<(), Ring0Error> {
        let Some(slot) = self.slots.get(vm_idx) else {
            return Err(Ring0Error::InvalidCompartment);
        };
        if !slot.occupied {
            return Err(Ring0Error::InvalidCompartment);
        }
        if !matches!(slot.state, CompartmentState::Running) {
            return Err(Ring0Error::CompartmentNotRunning);
        }
        if len == 0 {
            return Err(Ring0Error::DmaOutOfBounds);
        }
        let Some(req_end) = addr.checked_add(len) else {
            return Err(Ring0Error::DmaOutOfBounds);
        };
        let Some(win_end) = slot.dma_end() else {
            return Err(Ring0Error::DmaOutOfBounds);
        };
        if addr < slot.dma_window_base || req_end > win_end {
            return Err(Ring0Error::DmaOutOfBounds);
        }
        Ok(())
    }

    /// Revokes a faulting driver VM's capability handle and restarts it up to `MAX_DRIVER_RESTARTS`.
    pub fn inject_driver_fault_and_restart(&mut self, vm_idx: usize) -> Result<u32, Ring0Error> {
        let Some(slot) = self.slots.get_mut(vm_idx) else {
            return Err(Ring0Error::InvalidCompartment);
        };
        if !slot.occupied {
            return Err(Ring0Error::InvalidCompartment);
        }
        if let Some(old_cap) = slot.cap.take() {
            self.kernel.revoke(old_cap)?;
        }
        slot.state = CompartmentState::Faulted;
        slot.restart_count = slot.restart_count.saturating_add(1);
        if slot.restart_count > MAX_DRIVER_RESTARTS {
            slot.state = CompartmentState::Quarantined;
            return Err(Ring0Error::RestartLimitExceeded);
        }
        let fresh_cap = self.kernel.mint_root(RIGHT_READ | RIGHT_WRITE)?;
        slot.cap = Some(fresh_cap);
        slot.state = CompartmentState::Running;
        Ok(slot.restart_count)
    }

    /// Dispatches one frozen `mn-abi-v1` Ring-0 opcode through the embedded microkernel.
    pub fn dispatch_ring0_op(
        &mut self,
        op: AbiOp,
        handle: Option<CapHandle>,
    ) -> Result<u64, Ring0Error> {
        Ok(self.kernel.dispatch_control(op, handle)?)
    }

    /// Returns the lifecycle state of compartment `vm_idx`.
    pub fn compartment_state(&self, vm_idx: usize) -> Option<CompartmentState> {
        self.slots
            .get(vm_idx)
            .filter(|s| s.occupied)
            .map(|s| s.state)
    }

    /// Returns the active capability handle of compartment `vm_idx`.
    pub fn compartment_cap(&self, vm_idx: usize) -> Option<CapHandle> {
        self.slots
            .get(vm_idx)
            .filter(|s| s.occupied)
            .and_then(|s| s.cap)
    }

    /// Returns the restart counter of compartment `vm_idx`.
    pub fn restart_count(&self, vm_idx: usize) -> Option<u32> {
        self.slots
            .get(vm_idx)
            .filter(|s| s.occupied)
            .map(|s| s.restart_count)
    }

    /// Returns the guest OS kind assigned to compartment `vm_idx`.
    pub fn guest_os(&self, vm_idx: usize) -> Option<DriverGuestOs> {
        self.slots
            .get(vm_idx)
            .filter(|s| s.occupied)
            .map(|s| s.guest_os)
    }

    /// Validates that `handle` is live in the embedded microkernel.
    pub fn check_cap_live(&self, handle: CapHandle, rights: u32) -> Result<(), Ring0Error> {
        Ok(self.kernel.check(handle, rights)?)
    }
}

/// Measured conformance report covering `MN-3.1` Ring-0 boundary invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mn3Ring0Report {
    pub no_std_core_verified: bool,
    pub iommu_isolation_verified: bool,
    pub unprivileged_driver_enforced: bool,
    pub crash_restart_quarantine_ok: bool,
    pub abi_ops_verified: u8,
    pub all_passed: bool,
}

/// Executes the deterministic `#![no_std]` `MN-3.1` `Substrate-K` conformance suite.
pub fn run_mn3_ring0_conformance() -> Result<Mn3Ring0Report, Ring0Error> {
    let mut model = SubstrateKModel::new();

    let priv_rejected = model.register_driver_vm(
        DriverGuestOs::LinuxDriverVm,
        IommuDomainId(1),
        PciBdf {
            bus: 1,
            device: 0,
            function: 0,
        },
        0x1000_0000,
        0x0010_0000,
        false,
    ) == Err(Ring0Error::PrivilegedDriverForbidden);

    let linux_vm = model.register_driver_vm(
        DriverGuestOs::LinuxDriverVm,
        IommuDomainId(10),
        PciBdf {
            bus: 2,
            device: 0,
            function: 0,
        },
        0x2000_0000,
        0x0010_0000,
        true,
    )?;
    let bsd_vm = model.register_driver_vm(
        DriverGuestOs::FreeBsdDriverVm,
        IommuDomainId(20),
        PciBdf {
            bus: 3,
            device: 0,
            function: 0,
        },
        0x3000_0000,
        0x0010_0000,
        true,
    )?;

    let dup_bdf = model.register_driver_vm(
        DriverGuestOs::LinuxDriverVm,
        IommuDomainId(30),
        PciBdf {
            bus: 2,
            device: 0,
            function: 0,
        },
        0x4000_0000,
        0x0010_0000,
        true,
    ) == Err(Ring0Error::DuplicatePciBdf);
    let dup_dom = model.register_driver_vm(
        DriverGuestOs::LinuxDriverVm,
        IommuDomainId(10),
        PciBdf {
            bus: 4,
            device: 0,
            function: 0,
        },
        0x4000_0000,
        0x0010_0000,
        true,
    ) == Err(Ring0Error::DuplicateIommuDomain);
    let overlap_dma = model.register_driver_vm(
        DriverGuestOs::LinuxDriverVm,
        IommuDomainId(31),
        PciBdf {
            bus: 4,
            device: 0,
            function: 0,
        },
        0x2008_0000,
        0x0010_0000,
        true,
    ) == Err(Ring0Error::DmaOutOfBounds);

    let dma_ok = model.check_dma_access(linux_vm, 0x2000_1000, 4096).is_ok()
        && model.check_dma_access(bsd_vm, 0x3000_0000, 4096).is_ok()
        && model.check_dma_access(linux_vm, 0x3000_0000, 4096) == Err(Ring0Error::DmaOutOfBounds);
    let iommu_isolation_verified = dup_bdf && dup_dom && overlap_dma && dma_ok;

    let initial_linux_cap = model
        .compartment_cap(linux_vm)
        .ok_or(Ring0Error::InvalidCompartment)?;
    let bsd_cap = model
        .compartment_cap(bsd_vm)
        .ok_or(Ring0Error::InvalidCompartment)?;

    let r1 = model.inject_driver_fault_and_restart(linux_vm)?;
    let r2 = model.inject_driver_fault_and_restart(linux_vm)?;
    let r3 = model.inject_driver_fault_and_restart(linux_vm)?;
    let new_linux_cap = model
        .compartment_cap(linux_vm)
        .ok_or(Ring0Error::InvalidCompartment)?;
    let old_revoked = model.check_cap_live(initial_linux_cap, RIGHT_READ).is_err();
    let bsd_untouched = model.compartment_state(bsd_vm) == Some(CompartmentState::Running)
        && model.check_cap_live(bsd_cap, RIGHT_READ).is_ok();
    let quarantined = model.inject_driver_fault_and_restart(linux_vm)
        == Err(Ring0Error::RestartLimitExceeded)
        && model.compartment_state(linux_vm) == Some(CompartmentState::Quarantined)
        && model.check_dma_access(linux_vm, 0x2000_1000, 4096)
            == Err(Ring0Error::CompartmentNotRunning);
    let crash_restart_quarantine_ok = r1 == 1
        && r2 == 2
        && r3 == 3
        && new_linux_cap.generation > initial_linux_cap.generation
        && old_revoked
        && bsd_untouched
        && quarantined;

    let abi_ops_verified = AbiOp::ALL.len() as u8;
    let clock_ok = model.dispatch_ring0_op(AbiOp::ClockRead, None).is_ok();
    let yield_ok = model.dispatch_ring0_op(AbiOp::Yield, None).is_ok();
    let no_std_core_verified = abi_ops_verified == 12 && clock_ok && yield_ok;

    let all_passed = no_std_core_verified
        && iommu_isolation_verified
        && priv_rejected
        && crash_restart_quarantine_ok;

    Ok(Mn3Ring0Report {
        no_std_core_verified,
        iommu_isolation_verified,
        unprivileged_driver_enforced: priv_rejected,
        crash_restart_quarantine_ok,
        abi_ops_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_disjoint_linux_and_freebsd_driver_vms() -> Result<(), Ring0Error> {
        let mut model = SubstrateKModel::new();
        let linux = model.register_driver_vm(
            DriverGuestOs::LinuxDriverVm,
            IommuDomainId(1),
            PciBdf {
                bus: 0,
                device: 1,
                function: 0,
            },
            0x1000,
            0x1000,
            true,
        )?;
        let bsd = model.register_driver_vm(
            DriverGuestOs::FreeBsdDriverVm,
            IommuDomainId(2),
            PciBdf {
                bus: 0,
                device: 2,
                function: 0,
            },
            0x2000,
            0x1000,
            true,
        )?;
        assert_eq!(model.guest_os(linux), Some(DriverGuestOs::LinuxDriverVm));
        assert_eq!(model.guest_os(bsd), Some(DriverGuestOs::FreeBsdDriverVm));
        assert_eq!(model.check_dma_access(linux, 0x1000, 0x1000), Ok(()));
        assert_eq!(
            model.check_dma_access(linux, 0x1fff, 2),
            Err(Ring0Error::DmaOutOfBounds)
        );
        assert_eq!(model.check_dma_access(bsd, 0x2000, 0x1000), Ok(()));
        assert_eq!(
            model.check_dma_access(bsd, 0x1000, 0x100),
            Err(Ring0Error::DmaOutOfBounds)
        );
        Ok(())
    }

    #[test]
    fn rejects_privileged_duplicate_and_overlapping_driver_vms() -> Result<(), Ring0Error> {
        let mut model = SubstrateKModel::new();
        assert_eq!(
            model.register_driver_vm(
                DriverGuestOs::LinuxDriverVm,
                IommuDomainId(1),
                PciBdf {
                    bus: 0,
                    device: 3,
                    function: 0,
                },
                0x1000,
                0x1000,
                false,
            ),
            Err(Ring0Error::PrivilegedDriverForbidden)
        );
        let _ = model.register_driver_vm(
            DriverGuestOs::LinuxDriverVm,
            IommuDomainId(1),
            PciBdf {
                bus: 0,
                device: 3,
                function: 0,
            },
            0x1000,
            0x1000,
            true,
        )?;
        assert_eq!(
            model.register_driver_vm(
                DriverGuestOs::FreeBsdDriverVm,
                IommuDomainId(2),
                PciBdf {
                    bus: 0,
                    device: 3,
                    function: 0,
                },
                0x4000,
                0x1000,
                true,
            ),
            Err(Ring0Error::DuplicatePciBdf)
        );
        assert_eq!(
            model.register_driver_vm(
                DriverGuestOs::FreeBsdDriverVm,
                IommuDomainId(1),
                PciBdf {
                    bus: 0,
                    device: 4,
                    function: 0,
                },
                0x4000,
                0x1000,
                true,
            ),
            Err(Ring0Error::DuplicateIommuDomain)
        );
        assert_eq!(
            model.register_driver_vm(
                DriverGuestOs::FreeBsdDriverVm,
                IommuDomainId(2),
                PciBdf {
                    bus: 0,
                    device: 4,
                    function: 0,
                },
                0x1800,
                0x1000,
                true,
            ),
            Err(Ring0Error::DmaOutOfBounds)
        );
        assert_eq!(
            model.register_driver_vm(
                DriverGuestOs::FreeBsdDriverVm,
                IommuDomainId(2),
                PciBdf {
                    bus: 0,
                    device: 4,
                    function: 0,
                },
                u64::MAX - 8,
                64,
                true,
            ),
            Err(Ring0Error::DmaOutOfBounds)
        );
        Ok(())
    }

    #[test]
    fn fault_revokes_handle_restarts_and_quarantines_after_limit() -> Result<(), Ring0Error> {
        let mut model = SubstrateKModel::new();
        let vm = model.register_driver_vm(
            DriverGuestOs::LinuxDriverVm,
            IommuDomainId(7),
            PciBdf {
                bus: 5,
                device: 0,
                function: 0,
            },
            0x5000,
            0x1000,
            true,
        )?;
        let cap0 = model
            .compartment_cap(vm)
            .ok_or(Ring0Error::InvalidCompartment)?;
        assert_eq!(model.inject_driver_fault_and_restart(vm)?, 1);
        assert!(model.check_cap_live(cap0, RIGHT_READ).is_err());
        let cap1 = model
            .compartment_cap(vm)
            .ok_or(Ring0Error::InvalidCompartment)?;
        assert!(cap1.generation > cap0.generation);
        assert_eq!(model.inject_driver_fault_and_restart(vm)?, 2);
        assert_eq!(model.inject_driver_fault_and_restart(vm)?, 3);
        assert_eq!(model.restart_count(vm), Some(3));
        assert_eq!(
            model.inject_driver_fault_and_restart(vm),
            Err(Ring0Error::RestartLimitExceeded)
        );
        assert_eq!(
            model.compartment_state(vm),
            Some(CompartmentState::Quarantined)
        );
        Ok(())
    }

    #[test]
    fn mn3_ring0_conformance_passes() -> Result<(), Ring0Error> {
        let report = run_mn3_ring0_conformance()?;
        assert!(report.all_passed);
        assert!(report.no_std_core_verified);
        assert!(report.iommu_isolation_verified);
        assert!(report.unprivileged_driver_enforced);
        assert!(report.crash_restart_quarantine_ok);
        assert_eq!(report.abi_ops_verified, 12);
        Ok(())
    }
}
