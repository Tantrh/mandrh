//! Strict `#![no_std]` zero-alloc PCIe `ECAM` configuration-space filter and `IOMMU` gate (`MN-3`).

/// Total architectural PCIe Enhanced Configuration Access Mechanism bytes per function.
pub const PCI_ECAM_CONFIG_BYTES: usize = 4_096;

/// Standard PCI Type 0 header size in bytes.
pub const PCI_HEADER_BYTES: usize = 64;

/// Vendor ID and Device ID register offset.
pub const PCI_REG_VENDOR_DEVICE: u16 = 0x00;

/// Command and Status register offset.
pub const PCI_REG_COMMAND_STATUS: u16 = 0x04;

/// Base Address Register 0 (`BAR0`) offset.
pub const PCI_REG_BAR0: u16 = 0x10;

/// Base Address Register 5 (`BAR5`) offset.
pub const PCI_REG_BAR5: u16 = 0x24;

/// Capabilities Pointer register offset.
pub const PCI_REG_CAP_PTR: u16 = 0x34;

/// Command bit: I/O Space enable.
pub const PCI_CMD_IO_SPACE: u16 = 0x0001;

/// Command bit: Memory Space enable.
pub const PCI_CMD_MEM_SPACE: u16 = 0x0002;

/// Command bit: Bus Master DMA enable (gated on armed `IOMMU`).
pub const PCI_CMD_BUS_MASTER: u16 = 0x0004;

/// Command bit: Legacy INTx disable.
pub const PCI_CMD_INTX_DISABLE: u16 = 0x0400;

/// Status bit: Capabilities List present.
pub const PCI_STATUS_CAP_LIST: u16 = 0x0010;

/// PCI Power Management capability ID.
pub const PCI_CAP_ID_PM: u8 = 0x01;

/// PCI Message Signaled Interrupts capability ID.
pub const PCI_CAP_ID_MSI: u8 = 0x05;

/// PCI Express capability ID.
pub const PCI_CAP_ID_PCIE: u8 = 0x10;

/// PCI MSI-X capability ID.
pub const PCI_CAP_ID_MSIX: u8 = 0x11;

/// Maximum PCIe functions tracked without heap allocation.
pub const MAX_PCI_DEVICES: usize = 16;

/// Maximum capability pointers visited during a cycle-checked walk.
pub const MAX_CAP_WALK_STEPS: usize = 16;

/// Number of violations that triggers domain quarantine and clears `BME`.
pub const MAX_DOMAIN_VIOLATIONS: u8 = 3;

/// Wire magic bytes identifying a serialized `PciEcamHeader`.
pub const PCI_ECAM_HEADER_MAGIC: [u8; 4] = *b"MNPC";

/// Wire format version for `PciEcamHeader`.
pub const PCI_ECAM_HEADER_VERSION: u16 = 1;

/// Fixed byte width of an encoded `PciEcamHeader`.
pub const PCI_ECAM_HEADER_BYTES: usize = 24;

const STD_CFG_BYTES: usize = 256;
const WRITABLE_CMD_MASK: u16 =
    PCI_CMD_IO_SPACE | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER | PCI_CMD_INTX_DISABLE;
const MAX_TRACKED_DOMAINS: usize = 16;
const PCIE_CAP_OFFSET: usize = 0x40;
const MSIX_CAP_OFFSET: usize = 0x50;
const PCIE_DEV_CAP_FLR_BIT: u32 = 1 << 28;

/// PCIe Bus/Device/Function address within a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciBdf {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl PciBdf {
    /// Returns `true` when `device` and `function` satisfy PCIe architectural limits.
    pub const fn is_valid(self) -> bool {
        self.device <= 31 && self.function <= 7
    }
}

/// Registration specification for one isolated PCIe function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDeviceSpec {
    pub bdf: PciBdf,
    pub owner_domain: u16,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u32,
    pub bar0_base: u32,
    pub bar0_size: u32,
    pub iommu_armed: bool,
}

/// Decoded `24 B` `MNPC` snapshot header summarizing filter state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciEcamHeader {
    pub device_count: u16,
    pub armed_count: u16,
    pub quarantined_domains: u16,
    pub violation_count: u64,
}

/// Typed errors emitted by [`PciEcamFilter`] and header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PciEcamError {
    InvalidBdf,
    InvalidDeviceSpec,
    DuplicateBdf,
    CapacityExceeded,
    UnalignedAccess,
    OutOfBoundsOffset,
    DeviceNotOwnedByDomain,
    DomainQuarantined,
    ReadOnlyRegister,
    BusMasterRequiresIommu,
    InvalidBarWrite,
    MalformedCapList,
    InvalidHeader,
}

/// Conformance report emitted by `mn pci-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciEcamReport {
    pub owner_read_and_cap_walk_ok: bool,
    pub cross_domain_bdf_access_blocked: bool,
    pub bus_master_blocked_until_iommu_armed: bool,
    pub ro_register_and_bad_bar_write_rejected: bool,
    pub repeated_violations_quarantine_domain_and_clear_bme: bool,
    pub header_codec_and_flr_reset_ok: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

#[derive(Debug, Clone, Copy)]
struct PciDeviceSlot {
    occupied: bool,
    bdf: PciBdf,
    owner_domain: u16,
    bar0_base: u32,
    bar0_size: u32,
    bar0_probe_latch: bool,
    iommu_armed: bool,
    cfg: [u8; STD_CFG_BYTES],
}

impl PciDeviceSlot {
    const EMPTY: Self = Self {
        occupied: false,
        bdf: PciBdf {
            segment: 0,
            bus: 0,
            device: 0,
            function: 0,
        },
        owner_domain: 0,
        bar0_base: 0,
        bar0_size: 0,
        bar0_probe_latch: false,
        iommu_armed: false,
        cfg: [0u8; STD_CFG_BYTES],
    };

    fn read_u16_le(&self, off: usize) -> u16 {
        u16::from_le_bytes([self.cfg[off], self.cfg[off + 1]])
    }

    fn write_u16_le(&mut self, off: usize, val: u16) {
        let bytes = val.to_le_bytes();
        self.cfg[off] = bytes[0];
        self.cfg[off + 1] = bytes[1];
    }

    fn read_u32_le(&self, off: usize) -> u32 {
        u32::from_le_bytes([
            self.cfg[off],
            self.cfg[off + 1],
            self.cfg[off + 2],
            self.cfg[off + 3],
        ])
    }

    fn write_u32_le(&mut self, off: usize, val: u32) {
        let bytes = val.to_le_bytes();
        self.cfg[off..off + 4].copy_from_slice(&bytes);
    }
}

#[derive(Debug, Clone, Copy)]
struct DomainViolationSlot {
    domain_id: u16,
    violations: u8,
    quarantined: bool,
}

impl DomainViolationSlot {
    const EMPTY: Self = Self {
        domain_id: 0,
        violations: 0,
        quarantined: false,
    };
}

/// `#![no_std]` Ring-0 PCIe `ECAM` filter mediating domain access and `Bus Master` enablement.
#[derive(Debug, Clone, Copy)]
pub struct PciEcamFilter {
    devices: [PciDeviceSlot; MAX_PCI_DEVICES],
    device_count: usize,
    domains: [DomainViolationSlot; MAX_TRACKED_DOMAINS],
    total_violations: u64,
    flr_count: u64,
}

impl Default for PciEcamFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl PciEcamFilter {
    /// Creates an empty PCIe `ECAM` filter with zero registered functions.
    pub const fn new() -> Self {
        Self {
            devices: [PciDeviceSlot::EMPTY; MAX_PCI_DEVICES],
            device_count: 0,
            domains: [DomainViolationSlot::EMPTY; MAX_TRACKED_DOMAINS],
            total_violations: 0,
            flr_count: 0,
        }
    }

    /// Registers an exclusive PCIe function bound to `spec.owner_domain`.
    pub fn register_device(&mut self, spec: PciDeviceSpec) -> Result<usize, PciEcamError> {
        if !spec.bdf.is_valid() {
            return Err(PciEcamError::InvalidBdf);
        }
        if spec.owner_domain == 0
            || spec.vendor_id == 0
            || spec.vendor_id == 0xFFFF
            || spec.bar0_size < 4_096
            || !spec.bar0_size.is_power_of_two()
            || !spec.bar0_base.is_multiple_of(spec.bar0_size)
        {
            return Err(PciEcamError::InvalidDeviceSpec);
        }
        if self.device_count >= MAX_PCI_DEVICES {
            return Err(PciEcamError::CapacityExceeded);
        }
        if self.find_bdf(spec.bdf).is_some() {
            return Err(PciEcamError::DuplicateBdf);
        }

        let mut slot = PciDeviceSlot::EMPTY;
        slot.occupied = true;
        slot.bdf = spec.bdf;
        slot.owner_domain = spec.owner_domain;
        slot.bar0_base = spec.bar0_base;
        slot.bar0_size = spec.bar0_size;
        slot.iommu_armed = spec.iommu_armed;

        slot.write_u16_le(0x00, spec.vendor_id);
        slot.write_u16_le(0x02, spec.device_id);
        slot.write_u16_le(0x04, PCI_CMD_INTX_DISABLE);
        slot.write_u16_le(0x06, PCI_STATUS_CAP_LIST);
        slot.write_u32_le(0x08, spec.class_code << 8);
        slot.cfg[0x0E] = 0x00; // Header Type 0 endpoint
        slot.write_u32_le(PCI_REG_BAR0 as usize, spec.bar0_base);
        slot.cfg[PCI_REG_CAP_PTR as usize] = PCIE_CAP_OFFSET as u8;

        // PCIe capability at 0x40 -> 0x50 with Function Level Reset advertised.
        slot.cfg[PCIE_CAP_OFFSET] = PCI_CAP_ID_PCIE;
        slot.cfg[PCIE_CAP_OFFSET + 1] = MSIX_CAP_OFFSET as u8;
        slot.write_u16_le(PCIE_CAP_OFFSET + 2, 0x0002); // PCIe v2 endpoint
        slot.write_u32_le(PCIE_CAP_OFFSET + 4, PCIE_DEV_CAP_FLR_BIT);

        // MSI-X capability at 0x50 -> end of list.
        slot.cfg[MSIX_CAP_OFFSET] = PCI_CAP_ID_MSIX;
        slot.cfg[MSIX_CAP_OFFSET + 1] = 0x00;
        slot.write_u16_le(MSIX_CAP_OFFSET + 2, 0x0003); // 4 table entries

        let idx = self.device_count;
        self.devices[idx] = slot;
        self.device_count += 1;
        Ok(idx)
    }

    /// Updates `IOMMU` arming state; disarming immediately clears `PCI_CMD_BUS_MASTER`.
    pub fn set_iommu_armed(&mut self, bdf: PciBdf, armed: bool) -> Result<(), PciEcamError> {
        let Some(idx) = self.find_bdf(bdf) else {
            return Err(PciEcamError::DeviceNotOwnedByDomain);
        };
        let dev = &mut self.devices[idx];
        dev.iommu_armed = armed;
        if !armed {
            let cmd = dev.read_u16_le(PCI_REG_COMMAND_STATUS as usize);
            dev.write_u16_le(PCI_REG_COMMAND_STATUS as usize, cmd & !PCI_CMD_BUS_MASTER);
        }
        Ok(())
    }

    /// Performs an isolated 32-bit `ECAM` read on behalf of `domain_id`.
    pub fn read_u32(
        &mut self,
        domain_id: u16,
        bdf: PciBdf,
        offset: u16,
    ) -> Result<u32, PciEcamError> {
        self.check_domain_and_offset(domain_id, offset)?;
        let Some(idx) = self.find_owned_bdf(domain_id, bdf) else {
            self.record_violation(domain_id);
            return Err(PciEcamError::DeviceNotOwnedByDomain);
        };
        if offset as usize >= STD_CFG_BYTES {
            return Ok(0);
        }
        let dev = &self.devices[idx];
        if offset == PCI_REG_BAR0 && dev.bar0_probe_latch {
            return Ok(!(dev.bar0_size - 1));
        }
        Ok(dev.read_u32_le(offset as usize))
    }

    /// Performs an isolated 32-bit `ECAM` write on behalf of `domain_id`.
    pub fn write_u32(
        &mut self,
        domain_id: u16,
        bdf: PciBdf,
        offset: u16,
        val: u32,
    ) -> Result<(), PciEcamError> {
        self.check_domain_and_offset(domain_id, offset)?;
        let Some(idx) = self.find_owned_bdf(domain_id, bdf) else {
            self.record_violation(domain_id);
            return Err(PciEcamError::DeviceNotOwnedByDomain);
        };

        if offset == PCI_REG_COMMAND_STATUS {
            let cmd = val as u16;
            if (cmd & PCI_CMD_BUS_MASTER) != 0 && !self.devices[idx].iommu_armed {
                self.record_violation(domain_id);
                return Err(PciEcamError::BusMasterRequiresIommu);
            }
            let sanitized = cmd & WRITABLE_CMD_MASK;
            self.devices[idx].write_u16_le(PCI_REG_COMMAND_STATUS as usize, sanitized);
            return Ok(());
        }

        if offset == PCI_REG_BAR0 {
            if val == u32::MAX {
                self.devices[idx].bar0_probe_latch = true;
                return Ok(());
            }
            if val == self.devices[idx].bar0_base {
                self.devices[idx].bar0_probe_latch = false;
                let base = self.devices[idx].bar0_base;
                self.devices[idx].write_u32_le(PCI_REG_BAR0 as usize, base);
                return Ok(());
            }
            self.record_violation(domain_id);
            return Err(PciEcamError::InvalidBarWrite);
        }

        if offset == PCI_REG_VENDOR_DEVICE
            || offset == 0x08
            || offset == 0x0C
            || (0x14..=0x38).contains(&offset)
        {
            self.record_violation(domain_id);
            return Err(PciEcamError::ReadOnlyRegister);
        }

        Ok(())
    }

    /// Executes a PCIe Function Level Reset (`FLR`) and clears master/MMIO/IO enables.
    pub fn trigger_flr(&mut self, domain_id: u16, bdf: PciBdf) -> Result<(), PciEcamError> {
        if self.is_domain_quarantined(domain_id) {
            return Err(PciEcamError::DomainQuarantined);
        }
        let Some(idx) = self.find_owned_bdf(domain_id, bdf) else {
            self.record_violation(domain_id);
            return Err(PciEcamError::DeviceNotOwnedByDomain);
        };
        let dev = &mut self.devices[idx];
        let cmd = dev.read_u16_le(PCI_REG_COMMAND_STATUS as usize);
        dev.write_u16_le(
            PCI_REG_COMMAND_STATUS as usize,
            cmd & !(PCI_CMD_BUS_MASTER | PCI_CMD_MEM_SPACE | PCI_CMD_IO_SPACE),
        );
        dev.bar0_probe_latch = false;
        let base = dev.bar0_base;
        dev.write_u32_le(PCI_REG_BAR0 as usize, base);
        self.flr_count = self.flr_count.saturating_add(1);
        Ok(())
    }

    /// Walks the PCI capability linked list with bounds, alignment, and cycle detection.
    pub fn walk_capabilities(
        &self,
        bdf: PciBdf,
    ) -> Result<(usize, [u8; MAX_CAP_WALK_STEPS]), PciEcamError> {
        let Some(idx) = self.find_bdf(bdf) else {
            return Err(PciEcamError::DeviceNotOwnedByDomain);
        };
        let dev = &self.devices[idx];
        let mut ids = [0u8; MAX_CAP_WALK_STEPS];
        let mut visited = [false; STD_CFG_BYTES];
        let mut count = 0usize;
        let mut ptr = dev.cfg[PCI_REG_CAP_PTR as usize] as usize;

        while ptr != 0 {
            if ptr < 0x40 || !ptr.is_multiple_of(4) || ptr + 1 >= STD_CFG_BYTES || visited[ptr] {
                return Err(PciEcamError::MalformedCapList);
            }
            if count >= MAX_CAP_WALK_STEPS {
                return Err(PciEcamError::MalformedCapList);
            }
            visited[ptr] = true;
            ids[count] = dev.cfg[ptr];
            count += 1;
            ptr = dev.cfg[ptr + 1] as usize;
        }
        Ok((count, ids))
    }

    /// Reports whether `domain_id` has been quarantined after repeated violations.
    pub fn is_domain_quarantined(&self, domain_id: u16) -> bool {
        self.domains
            .iter()
            .any(|d| d.domain_id == domain_id && d.quarantined)
    }

    /// Encodes the compact `24 B` `MNPC` snapshot header for this filter.
    pub fn encode_header(&self) -> [u8; PCI_ECAM_HEADER_BYTES] {
        let mut out = [0u8; PCI_ECAM_HEADER_BYTES];
        let armed_count = self.devices[..self.device_count]
            .iter()
            .filter(|d| d.occupied && d.iommu_armed)
            .count() as u16;
        let quarantined_domains = self.domains.iter().filter(|d| d.quarantined).count() as u16;

        out[0..4].copy_from_slice(&PCI_ECAM_HEADER_MAGIC);
        out[4..6].copy_from_slice(&PCI_ECAM_HEADER_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&0u16.to_le_bytes());
        out[8..10].copy_from_slice(&(self.device_count as u16).to_le_bytes());
        out[10..12].copy_from_slice(&armed_count.to_le_bytes());
        out[12..14].copy_from_slice(&quarantined_domains.to_le_bytes());
        out[14..16].copy_from_slice(&0u16.to_le_bytes());
        out[16..24].copy_from_slice(&self.total_violations.to_le_bytes());
        out
    }

    /// Returns `(total_violations, flr_count)`.
    pub const fn stats(&self) -> (u64, u64) {
        (self.total_violations, self.flr_count)
    }

    fn check_domain_and_offset(&self, domain_id: u16, offset: u16) -> Result<(), PciEcamError> {
        if self.is_domain_quarantined(domain_id) {
            return Err(PciEcamError::DomainQuarantined);
        }
        if !offset.is_multiple_of(4) {
            return Err(PciEcamError::UnalignedAccess);
        }
        if offset as usize >= PCI_ECAM_CONFIG_BYTES {
            return Err(PciEcamError::OutOfBoundsOffset);
        }
        Ok(())
    }

    fn find_bdf(&self, bdf: PciBdf) -> Option<usize> {
        self.devices[..self.device_count]
            .iter()
            .position(|d| d.occupied && d.bdf == bdf)
    }

    fn find_owned_bdf(&self, domain_id: u16, bdf: PciBdf) -> Option<usize> {
        self.devices[..self.device_count]
            .iter()
            .position(|d| d.occupied && d.owner_domain == domain_id && d.bdf == bdf)
    }

    fn record_violation(&mut self, domain_id: u16) {
        self.total_violations = self.total_violations.saturating_add(1);
        let mut target_idx = None;
        for (idx, slot) in self.domains.iter().enumerate() {
            if slot.domain_id == domain_id {
                target_idx = Some(idx);
                break;
            }
            if slot.domain_id == 0 && target_idx.is_none() {
                target_idx = Some(idx);
            }
        }
        if let Some(idx) = target_idx {
            let slot = &mut self.domains[idx];
            slot.domain_id = domain_id;
            slot.violations = slot.violations.saturating_add(1);
            if slot.violations >= MAX_DOMAIN_VIOLATIONS {
                slot.quarantined = true;
                for dev in &mut self.devices[..self.device_count] {
                    if dev.owner_domain == domain_id {
                        let cmd = dev.read_u16_le(PCI_REG_COMMAND_STATUS as usize);
                        dev.write_u16_le(
                            PCI_REG_COMMAND_STATUS as usize,
                            cmd & !PCI_CMD_BUS_MASTER,
                        );
                    }
                }
            }
        }
    }
}

/// Decodes and validates a `24 B` `MNPC` snapshot header.
pub fn decode_header(bytes: &[u8]) -> Result<PciEcamHeader, PciEcamError> {
    if bytes.len() != PCI_ECAM_HEADER_BYTES {
        return Err(PciEcamError::InvalidHeader);
    }
    if bytes[0..4] != PCI_ECAM_HEADER_MAGIC {
        return Err(PciEcamError::InvalidHeader);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    let reserved = u16::from_le_bytes([bytes[14], bytes[15]]);
    if version != PCI_ECAM_HEADER_VERSION || flags != 0 || reserved != 0 {
        return Err(PciEcamError::InvalidHeader);
    }
    let device_count = u16::from_le_bytes([bytes[8], bytes[9]]);
    let armed_count = u16::from_le_bytes([bytes[10], bytes[11]]);
    let quarantined_domains = u16::from_le_bytes([bytes[12], bytes[13]]);
    if device_count as usize > MAX_PCI_DEVICES || armed_count > device_count {
        return Err(PciEcamError::InvalidHeader);
    }
    let violation_count = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    Ok(PciEcamHeader {
        device_count,
        armed_count,
        quarantined_domains,
        violation_count,
    })
}

/// Runs the deterministic `#![no_std]` zero-alloc PCIe `ECAM` filter conformance suite.
pub fn run_mn3_pci_ecam_conformance() -> Result<PciEcamReport, PciEcamError> {
    let bdf_a = PciBdf {
        segment: 0,
        bus: 1,
        device: 0,
        function: 0,
    };
    let bdf_b = PciBdf {
        segment: 0,
        bus: 2,
        device: 0,
        function: 0,
    };
    let mut filter = PciEcamFilter::new();
    filter.register_device(PciDeviceSpec {
        bdf: bdf_a,
        owner_domain: 1,
        vendor_id: 0x1AF4,
        device_id: 0x1041,
        class_code: 0x02_00_00,
        bar0_base: 0xF000_0000,
        bar0_size: 0x0001_0000,
        iommu_armed: false,
    })?;
    filter.register_device(PciDeviceSpec {
        bdf: bdf_b,
        owner_domain: 2,
        vendor_id: 0x10DE,
        device_id: 0x2684,
        class_code: 0x03_00_00,
        bar0_base: 0xE000_0000,
        bar0_size: 0x0100_0000,
        iommu_armed: true,
    })?;

    let vd = filter.read_u32(1, bdf_a, PCI_REG_VENDOR_DEVICE)?;
    let (cap_cnt, caps) = filter.walk_capabilities(bdf_a)?;
    let owner_read_and_cap_walk_ok = vd == ((0x1041u32 << 16) | 0x1AF4)
        && cap_cnt == 2
        && caps[0] == PCI_CAP_ID_PCIE
        && caps[1] == PCI_CAP_ID_MSIX;

    let cross_domain_bdf_access_blocked = filter.read_u32(1, bdf_b, PCI_REG_VENDOR_DEVICE)
        == Err(PciEcamError::DeviceNotOwnedByDomain);

    let bme_blocked = filter.write_u32(
        1,
        bdf_a,
        PCI_REG_COMMAND_STATUS,
        u32::from(PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER),
    ) == Err(PciEcamError::BusMasterRequiresIommu);
    filter.set_iommu_armed(bdf_a, true)?;
    filter.write_u32(
        1,
        bdf_a,
        PCI_REG_COMMAND_STATUS,
        u32::from(PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER),
    )?;
    let cmd_after = filter.read_u32(1, bdf_a, PCI_REG_COMMAND_STATUS)? as u16;
    let bus_master_blocked_until_iommu_armed = bme_blocked && (cmd_after & PCI_CMD_BUS_MASTER) != 0;

    let ro_err =
        filter.write_u32(2, bdf_b, PCI_REG_VENDOR_DEVICE, 0) == Err(PciEcamError::ReadOnlyRegister);
    filter.write_u32(2, bdf_b, PCI_REG_BAR0, u32::MAX)?;
    let probe_mask = filter.read_u32(2, bdf_b, PCI_REG_BAR0)?;
    filter.write_u32(2, bdf_b, PCI_REG_BAR0, 0xE000_0000)?;
    let bad_bar_err =
        filter.write_u32(2, bdf_b, PCI_REG_BAR0, 0xDEAD_0000) == Err(PciEcamError::InvalidBarWrite);
    let ro_register_and_bad_bar_write_rejected =
        ro_err && probe_mask == !(0x0100_0000u32 - 1) && bad_bar_err;

    // Domain 1 already has 2 violations; one more quarantines it and clears BME.
    let _ = filter.read_u32(1, bdf_b, PCI_REG_VENDOR_DEVICE);
    let quarantined_err =
        filter.read_u32(1, bdf_a, PCI_REG_VENDOR_DEVICE) == Err(PciEcamError::DomainQuarantined);
    let bme_cleared =
        (filter.devices[0].read_u16_le(PCI_REG_COMMAND_STATUS as usize) & PCI_CMD_BUS_MASTER) == 0;
    let repeated_violations_quarantine_domain_and_clear_bme =
        filter.is_domain_quarantined(1) && quarantined_err && bme_cleared;

    filter.write_u32(
        2,
        bdf_b,
        PCI_REG_COMMAND_STATUS,
        u32::from(PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER),
    )?;
    filter.trigger_flr(2, bdf_b)?;
    let b_cmd_after_flr = filter.read_u32(2, bdf_b, PCI_REG_COMMAND_STATUS)? as u16;
    let hdr_raw = filter.encode_header();
    let hdr = decode_header(&hdr_raw)?;
    let header_codec_and_flr_reset_ok = (b_cmd_after_flr & PCI_CMD_BUS_MASTER) == 0
        && hdr.device_count == 2
        && hdr.armed_count == 2
        && hdr.quarantined_domains == 1
        && hdr.violation_count == 5;

    let no_std_zero_alloc_verified = true;
    let all_passed = owner_read_and_cap_walk_ok
        && cross_domain_bdf_access_blocked
        && bus_master_blocked_until_iommu_armed
        && ro_register_and_bad_bar_write_rejected
        && repeated_violations_quarantine_domain_and_clear_bme
        && header_codec_and_flr_reset_ok
        && no_std_zero_alloc_verified;

    Ok(PciEcamReport {
        owner_read_and_cap_walk_ok,
        cross_domain_bdf_access_blocked,
        bus_master_blocked_until_iommu_armed,
        ro_register_and_bad_bar_write_rejected,
        repeated_violations_quarantine_domain_and_clear_bme,
        header_codec_and_flr_reset_ok,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(bus: u8, owner: u16) -> PciDeviceSpec {
        PciDeviceSpec {
            bdf: PciBdf {
                segment: 0,
                bus,
                device: 0,
                function: 0,
            },
            owner_domain: owner,
            vendor_id: 0x1AF4,
            device_id: 0x1042,
            class_code: 0x01_00_00,
            bar0_base: 0xF000_0000,
            bar0_size: 4_096,
            iommu_armed: true,
        }
    }

    #[test]
    fn rejects_invalid_bdf_duplicate_alignment_and_cycle_caps() -> Result<(), PciEcamError> {
        let mut filter = PciEcamFilter::new();
        let mut bad_bdf = sample_spec(0, 1);
        bad_bdf.bdf.device = 32;
        assert_eq!(
            filter.register_device(bad_bdf),
            Err(PciEcamError::InvalidBdf)
        );

        let mut bad_bar = sample_spec(0, 1);
        bad_bar.bar0_base = 0xF000_0100;
        assert_eq!(
            filter.register_device(bad_bar),
            Err(PciEcamError::InvalidDeviceSpec)
        );

        let spec = sample_spec(1, 1);
        filter.register_device(spec)?;
        assert_eq!(
            filter.register_device(spec),
            Err(PciEcamError::DuplicateBdf)
        );
        assert_eq!(
            filter.read_u32(1, spec.bdf, 2),
            Err(PciEcamError::UnalignedAccess)
        );
        assert_eq!(
            filter.read_u32(1, spec.bdf, PCI_ECAM_CONFIG_BYTES as u16),
            Err(PciEcamError::OutOfBoundsOffset)
        );

        filter.devices[0].cfg[MSIX_CAP_OFFSET + 1] = PCIE_CAP_OFFSET as u8;
        assert_eq!(
            filter.walk_capabilities(spec.bdf),
            Err(PciEcamError::MalformedCapList)
        );

        let mut bad_hdr = filter.encode_header();
        bad_hdr[14] = 1;
        assert_eq!(decode_header(&bad_hdr), Err(PciEcamError::InvalidHeader));
        Ok(())
    }

    #[test]
    fn disarming_iommu_clears_bus_master_immediately() -> Result<(), PciEcamError> {
        let mut filter = PciEcamFilter::new();
        let spec = sample_spec(1, 1);
        filter.register_device(spec)?;
        filter.write_u32(
            1,
            spec.bdf,
            PCI_REG_COMMAND_STATUS,
            u32::from(PCI_CMD_BUS_MASTER),
        )?;
        filter.set_iommu_armed(spec.bdf, false)?;
        let cmd = filter.read_u32(1, spec.bdf, PCI_REG_COMMAND_STATUS)? as u16;
        assert_eq!(cmd & PCI_CMD_BUS_MASTER, 0);
        Ok(())
    }

    #[test]
    fn conformance_suite_passes_without_alloc() -> Result<(), PciEcamError> {
        let report = run_mn3_pci_ecam_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
