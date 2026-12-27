//! Pinned `VFIO` GPU lane and 1-app-per-`XWayland` `pixman` policy engine.

use crate::PixmanWaylandCaps;

/// Typed errors emitted by `XWayland` isolation and `VFIO` GPU ownership checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuiVfioError {
    InvalidCaps,
    SharedXWaylandForbidden,
    DuplicateAppCompartment,
    CompositorRamExceeded,
    IdleFrameDenied,
    ActiveFpsExceeded,
    HostDriverStillBound,
    GpuAlreadyAssigned,
    FlrResetRequired,
    NotGpuOwner,
}

/// One isolated legacy GUI app bound to an exclusive `XWayland` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XWaylandSlot {
    pub app_id: u32,
    pub server_id: u32,
    pub ram_mib: u16,
    pub active: bool,
}

/// Enforces 1-app-per-`XWayland`, aggregate `pixman` RAM cap, and active/idle FPS bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XWaylandTable {
    caps: PixmanWaylandCaps,
    slots: Vec<XWaylandSlot>,
}

impl XWaylandTable {
    /// Creates a table enforcing validated `pixman` compositor bounds (no `llvmpipe`).
    pub fn new(caps: PixmanWaylandCaps) -> Result<Self, GuiVfioError> {
        if !caps.validate() {
            return Err(GuiVfioError::InvalidCaps);
        }
        Ok(Self {
            caps,
            slots: Vec::new(),
        })
    }

    /// Registers one app on an exclusive `XWayland` server inside the aggregate RAM budget.
    pub fn spawn_app(
        &mut self,
        app_id: u32,
        server_id: u32,
        ram_mib: u16,
    ) -> Result<(), GuiVfioError> {
        if self.slots.iter().any(|s| s.app_id == app_id) {
            return Err(GuiVfioError::DuplicateAppCompartment);
        }
        if self.slots.iter().any(|s| s.server_id == server_id) {
            return Err(GuiVfioError::SharedXWaylandForbidden);
        }
        let current_ram = self
            .slots
            .iter()
            .fold(0u32, |acc, s| acc.saturating_add(u32::from(s.ram_mib)));
        if current_ram.saturating_add(u32::from(ram_mib))
            > u32::from(self.caps.max_compositor_ram_mib)
        {
            return Err(GuiVfioError::CompositorRamExceeded);
        }
        self.slots.push(XWaylandSlot {
            app_id,
            server_id,
            ram_mib,
            active: false,
        });
        Ok(())
    }

    /// Updates active/idle visibility state for `app_id`.
    pub fn set_active(&mut self, app_id: u32, active: bool) -> bool {
        let Some(slot) = self.slots.iter_mut().find(|s| s.app_id == app_id) else {
            return false;
        };
        slot.active = active;
        true
    }

    /// Validates a frame render request against active (`<= 15 FPS`) or idle (`0 FPS`) caps.
    pub fn request_frame(&self, app_id: u32, requested_fps: u8) -> Result<(), GuiVfioError> {
        let Some(slot) = self.slots.iter().find(|s| s.app_id == app_id) else {
            return Err(GuiVfioError::DuplicateAppCompartment);
        };
        if !slot.active {
            if requested_fps > self.caps.idle_fps {
                return Err(GuiVfioError::IdleFrameDenied);
            }
            return Ok(());
        }
        if requested_fps > self.caps.max_active_fps {
            return Err(GuiVfioError::ActiveFpsExceeded);
        }
        Ok(())
    }
}

/// Exclusive `VFIO` GPU passthrough lane requiring host unbind and FLR reset between tenants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VfioGpuLane {
    pub iommu_group: u16,
    pub pci_bdf: (u8, u8, u8),
    host_driver_unbound: bool,
    flr_reset_done: bool,
    owner_compartment: Option<u32>,
}

impl VfioGpuLane {
    /// Creates a `VFIO` GPU lane record.
    pub const fn new(iommu_group: u16, pci_bdf: (u8, u8, u8), host_driver_unbound: bool) -> Self {
        Self {
            iommu_group,
            pci_bdf,
            host_driver_unbound,
            flr_reset_done: host_driver_unbound,
            owner_compartment: None,
        }
    }

    /// Assigns the GPU exclusively to `compartment_id` after host unbind and FLR reset.
    pub fn assign(&mut self, compartment_id: u32) -> Result<(), GuiVfioError> {
        if !self.host_driver_unbound {
            return Err(GuiVfioError::HostDriverStillBound);
        }
        if self.owner_compartment.is_some() {
            return Err(GuiVfioError::GpuAlreadyAssigned);
        }
        if !self.flr_reset_done {
            return Err(GuiVfioError::FlrResetRequired);
        }
        self.owner_compartment = Some(compartment_id);
        Ok(())
    }

    /// Releases GPU ownership and marks FLR reset mandatory before next tenant assignment.
    pub fn release(&mut self, compartment_id: u32) -> Result<(), GuiVfioError> {
        if self.owner_compartment != Some(compartment_id) {
            return Err(GuiVfioError::NotGpuOwner);
        }
        self.owner_compartment = None;
        self.flr_reset_done = false;
        Ok(())
    }

    /// Performs a PCIe Function-Level Reset while the GPU is unassigned and unbound.
    pub fn perform_flr_reset(&mut self) -> Result<(), GuiVfioError> {
        if !self.host_driver_unbound {
            return Err(GuiVfioError::HostDriverStillBound);
        }
        if self.owner_compartment.is_some() {
            return Err(GuiVfioError::GpuAlreadyAssigned);
        }
        self.flr_reset_done = true;
        Ok(())
    }

    /// Returns the compartment currently owning this `VFIO` GPU lane.
    pub const fn owner(&self) -> Option<u32> {
        self.owner_compartment
    }
}

/// Measured conformance report covering `XWayland` `pixman` caps and `VFIO` GPU FLR isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuiVfioConformanceReport {
    pub xwayland_isolated: bool,
    pub ram_and_fps_capped: bool,
    pub host_unbind_enforced: bool,
    pub flr_reset_enforced: bool,
    pub all_passed: bool,
}

/// Executes deterministic `XWayland` and `VFIO` GPU lane conformance checks.
pub fn run_gui_vfio_conformance() -> GuiVfioConformanceReport {
    let Ok(mut table) = XWaylandTable::new(PixmanWaylandCaps::quarantined_default()) else {
        return GuiVfioConformanceReport {
            xwayland_isolated: false,
            ram_and_fps_capped: false,
            host_unbind_enforced: false,
            flr_reset_enforced: false,
            all_passed: false,
        };
    };
    let xwayland_isolated = table.spawn_app(1, 100, 128).is_ok()
        && table.spawn_app(2, 100, 64) == Err(GuiVfioError::SharedXWaylandForbidden)
        && table.spawn_app(2, 101, 128).is_ok();
    let ram_overflow = table.spawn_app(3, 102, 1) == Err(GuiVfioError::CompositorRamExceeded);
    let idle_blocked = table.request_frame(1, 1) == Err(GuiVfioError::IdleFrameDenied)
        && table.request_frame(1, 0).is_ok();
    let active_capped = table.set_active(1, true)
        && table.request_frame(1, 15).is_ok()
        && table.request_frame(1, 16) == Err(GuiVfioError::ActiveFpsExceeded);
    let ram_and_fps_capped = ram_overflow && idle_blocked && active_capped;

    let mut bound = VfioGpuLane::new(12, (3, 0, 0), false);
    let host_unbind_enforced = bound.assign(10) == Err(GuiVfioError::HostDriverStillBound);

    let mut gpu = VfioGpuLane::new(12, (3, 0, 0), true);
    let assigned = gpu.assign(10).is_ok()
        && gpu.owner() == Some(10)
        && gpu.assign(20) == Err(GuiVfioError::GpuAlreadyAssigned);
    let wrong_release = gpu.release(20) == Err(GuiVfioError::NotGpuOwner);
    let released = gpu.release(10).is_ok();
    let blocked_no_flr = gpu.assign(20) == Err(GuiVfioError::FlrResetRequired);
    let flr_reassigned =
        gpu.perform_flr_reset().is_ok() && gpu.assign(20).is_ok() && gpu.owner() == Some(20);
    let flr_reset_enforced =
        assigned && wrong_release && released && blocked_no_flr && flr_reassigned;

    let all_passed =
        xwayland_isolated && ram_and_fps_capped && host_unbind_enforced && flr_reset_enforced;

    GuiVfioConformanceReport {
        xwayland_isolated,
        ram_and_fps_capped,
        host_unbind_enforced,
        flr_reset_enforced,
        all_passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_llvmpipe_and_duplicate_app_and_passes_conformance() -> Result<(), GuiVfioError> {
        let bad = PixmanWaylandCaps {
            use_llvmpipe: true,
            ..PixmanWaylandCaps::quarantined_default()
        };
        assert_eq!(XWaylandTable::new(bad), Err(GuiVfioError::InvalidCaps));

        let mut table = XWaylandTable::new(PixmanWaylandCaps::quarantined_default())?;
        table.spawn_app(1, 10, 64)?;
        assert_eq!(
            table.spawn_app(1, 11, 64),
            Err(GuiVfioError::DuplicateAppCompartment)
        );
        assert!(!table.set_active(99, true));

        let mut bound = VfioGpuLane::new(1, (0, 2, 0), false);
        assert_eq!(
            bound.perform_flr_reset(),
            Err(GuiVfioError::HostDriverStillBound)
        );
        let mut gpu = VfioGpuLane::new(1, (0, 2, 0), true);
        gpu.assign(5)?;
        assert_eq!(
            gpu.perform_flr_reset(),
            Err(GuiVfioError::GpuAlreadyAssigned)
        );

        let report = run_gui_vfio_conformance();
        assert!(report.all_passed);
        Ok(())
    }
}
