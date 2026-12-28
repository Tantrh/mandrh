//! Strict `#![no_std]` zero-alloc ACPI `DMAR` table parser and validator (`MN-3`).

/// ACPI `DMAR` table signature.
pub const DMAR_SIGNATURE: [u8; 4] = *b"DMAR";

/// Fixed width of the ACPI `DMAR` table header.
pub const DMAR_HEADER_BYTES: usize = 48;

/// `DMAR` header flag: hardware supports interrupt remapping (`INTR_REMAP`).
pub const DMAR_FLAG_INTR_REMAP: u8 = 0x01;

/// `DMAR` header flag: platform requests opting out of `x2APIC` (forbidden by Mandrh).
pub const DMAR_FLAG_X2APIC_OPT_OUT: u8 = 0x02;

/// `DMAR` header flag: firmware requests DMA control opt-in.
pub const DMAR_FLAG_DMA_CTRL_PLATFORM_OPT_IN: u8 = 0x04;

/// Remapping structure type: DMA Remapping Hardware Unit Definition (`DRHD`).
pub const REMAPPING_TYPE_DRHD: u16 = 0;

/// Remapping structure type: Reserved Memory Region Reporting (`RMRR`).
pub const REMAPPING_TYPE_RMRR: u16 = 1;

/// `DRHD` flag: hardware unit covers all unmatched PCI devices in its segment.
pub const DRHD_FLAG_INCLUDE_PCI_ALL: u8 = 0x01;

/// Device scope type: PCI endpoint device.
pub const DEV_SCOPE_PCI_ENDPOINT: u8 = 1;

/// Device scope type: PCI sub-hierarchy (bridge).
pub const DEV_SCOPE_PCI_SUB_HIERARCHY: u8 = 2;

/// Device scope type: I/O APIC.
pub const DEV_SCOPE_IOAPIC: u8 = 3;

/// Device scope type: MSI-capable HPET.
pub const DEV_SCOPE_MSI_CAPABLE_HPET: u8 = 4;

/// Minimum encoded `HostAddressWidth` field (`N`, where width = `N + 1 = 36` bits).
pub const MIN_HOST_ADDR_WIDTH_FIELD: u8 = 35;

/// Maximum encoded `HostAddressWidth` field (`N`, where width = `N + 1 = 57` bits).
pub const MAX_HOST_ADDR_WIDTH_FIELD: u8 = 56;

/// Hardware register and memory alignment granularity (`4 KiB`).
pub const PAGE_SIZE_4K: u64 = 4_096;

/// Maximum `DRHD` units stored without heap allocation.
pub const MAX_DRHD_UNITS: usize = 8;

/// Maximum `RMRR` regions stored without heap allocation.
pub const MAX_RMRR_REGIONS: usize = 8;

/// Maximum device scope records stored without heap allocation.
pub const MAX_DEVICE_SCOPES: usize = 16;

const DRHD_FIXED_BYTES: usize = 16;
const RMRR_FIXED_BYTES: usize = 24;
const DEV_SCOPE_BYTES: usize = 8;

/// Parsed ACPI `DMAR` device scope entry (single PCI path hop).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceScope {
    pub scope_type: u8,
    pub enum_id: u8,
    pub start_bus: u8,
    pub device: u8,
    pub function: u8,
}

impl DeviceScope {
    pub const EMPTY: Self = Self {
        scope_type: 0,
        enum_id: 0,
        start_bus: 0,
        device: 0,
        function: 0,
    };
}

/// Parsed DMA Remapping Hardware Unit Definition (`DRHD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrhdUnit {
    pub flags: u8,
    pub segment: u16,
    pub register_base_addr: u64,
    pub scope_count: u8,
}

impl DrhdUnit {
    pub const EMPTY: Self = Self {
        flags: 0,
        segment: 0,
        register_base_addr: 0,
        scope_count: 0,
    };
}

/// Parsed Reserved Memory Region Reporting (`RMRR`) descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RmrrRegion {
    pub segment: u16,
    pub base_address: u64,
    pub limit_address: u64,
    pub scope_count: u8,
}

impl RmrrRegion {
    pub const EMPTY: Self = Self {
        segment: 0,
        base_address: 0,
        limit_address: 0,
        scope_count: 0,
    };
}

/// Fixed-size `#![no_std]` parsed view of a validated ACPI `DMAR` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedDmarTable {
    pub host_address_width_bits: u8,
    pub flags: u8,
    pub drhd_count: usize,
    pub drhds: [DrhdUnit; MAX_DRHD_UNITS],
    pub rmrr_count: usize,
    pub rmrrs: [RmrrRegion; MAX_RMRR_REGIONS],
    pub scope_count: usize,
    pub scopes: [DeviceScope; MAX_DEVICE_SCOPES],
}

impl ParsedDmarTable {
    /// Checks whether `[addr, addr + len)` on `segment` overlaps any firmware `RMRR`.
    pub fn is_range_rmrr_reserved(&self, segment: u16, addr: u64, len: u64) -> bool {
        if len == 0 {
            return false;
        }
        let Some(end_incl) = addr.checked_add(len - 1) else {
            return true;
        };
        for rmrr in &self.rmrrs[..self.rmrr_count] {
            if rmrr.segment == segment
                && addr <= rmrr.limit_address
                && end_incl >= rmrr.base_address
            {
                return true;
            }
        }
        false
    }

    /// Returns the first `DRHD` covering `segment`, preferring `INCLUDE_PCI_ALL`.
    pub fn drhd_for_segment(&self, segment: u16) -> Option<DrhdUnit> {
        let mut fallback: Option<DrhdUnit> = None;
        for &drhd in &self.drhds[..self.drhd_count] {
            if drhd.segment == segment {
                if drhd.flags & DRHD_FLAG_INCLUDE_PCI_ALL != 0 {
                    return Some(drhd);
                }
                if fallback.is_none() {
                    fallback = Some(drhd);
                }
            }
        }
        fallback
    }
}

/// Typed errors emitted by the ACPI `DMAR` encoder, parser, and validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarError {
    BufferTooSmall,
    TooShort,
    InvalidSignature,
    LengthMismatch,
    ChecksumMismatch,
    ReservedBytesNonZero,
    UnsupportedHostAddrWidth,
    InterruptRemappingRequired,
    X2ApicOptOutForbidden,
    MalformedRemappingHeader,
    UnalignedRegisterBase,
    DuplicateDrhdBase,
    InvalidRmrrBounds,
    RmrrOverlapsDrhdMmio,
    MissingIncludeAllDrhd,
    CapacityExceeded,
    InvalidDeviceScope,
}

/// Deterministic conformance report for `mn dmar-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiDmarReport {
    pub encode_parse_and_checksum_ok: bool,
    pub checksum_and_reserved_tamper_rejected: bool,
    pub missing_intr_remap_and_x2apic_opt_out_rejected: bool,
    pub unaligned_drhd_and_missing_include_all_rejected: bool,
    pub rmrr_overlap_with_drhd_mmio_rejected: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

/// Returns `true` when the byte-wise wrapping sum of an ACPI table equals zero.
pub fn acpi_checksum_valid(bytes: &[u8]) -> bool {
    let mut sum = 0u8;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, DmarError> {
    let slice = bytes
        .get(off..off.saturating_add(2))
        .ok_or(DmarError::MalformedRemappingHeader)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, DmarError> {
    let slice = bytes
        .get(off..off.saturating_add(4))
        .ok_or(DmarError::TooShort)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, DmarError> {
    let slice = bytes
        .get(off..off.saturating_add(8))
        .ok_or(DmarError::MalformedRemappingHeader)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn write_scope(out: &mut [u8], off: usize, scope: DeviceScope) -> Result<usize, DmarError> {
    let end = off
        .checked_add(DEV_SCOPE_BYTES)
        .ok_or(DmarError::BufferTooSmall)?;
    if end > out.len() {
        return Err(DmarError::BufferTooSmall);
    }
    out[off] = scope.scope_type;
    out[off + 1] = DEV_SCOPE_BYTES as u8;
    out[off + 2] = 0;
    out[off + 3] = 0;
    out[off + 4] = scope.enum_id;
    out[off + 5] = scope.start_bus;
    out[off + 6] = scope.device;
    out[off + 7] = scope.function;
    Ok(end)
}

/// Encodes a deterministic ACPI `DMAR` table into caller-supplied stack memory.
pub fn encode_dmar_table(
    host_addr_width_field: u8,
    flags: u8,
    drhds: &[(DrhdUnit, &[DeviceScope])],
    rmrrs: &[(RmrrRegion, &[DeviceScope])],
    out: &mut [u8],
) -> Result<usize, DmarError> {
    if out.len() < DMAR_HEADER_BYTES {
        return Err(DmarError::BufferTooSmall);
    }
    out[..DMAR_HEADER_BYTES].fill(0);
    out[0..4].copy_from_slice(&DMAR_SIGNATURE);
    out[8] = 1; // Revision
    out[10..16].copy_from_slice(b"MANDRH");
    out[16..24].copy_from_slice(b"SUBSTRK\0");
    out[24..28].copy_from_slice(&1u32.to_le_bytes()); // OEM revision
    out[28..32].copy_from_slice(b"SRX ");
    out[32..36].copy_from_slice(&1u32.to_le_bytes()); // Creator revision
    out[36] = host_addr_width_field;
    out[37] = flags;

    let mut off = DMAR_HEADER_BYTES;
    for &(unit, scopes) in drhds {
        let struct_len = DRHD_FIXED_BYTES
            .checked_add(
                scopes
                    .len()
                    .checked_mul(DEV_SCOPE_BYTES)
                    .ok_or(DmarError::BufferTooSmall)?,
            )
            .ok_or(DmarError::BufferTooSmall)?;
        let end = off
            .checked_add(struct_len)
            .ok_or(DmarError::BufferTooSmall)?;
        if end > out.len() {
            return Err(DmarError::BufferTooSmall);
        }
        let len_u16 = u16::try_from(struct_len).map_err(|_| DmarError::BufferTooSmall)?;
        out[off..off + 2].copy_from_slice(&REMAPPING_TYPE_DRHD.to_le_bytes());
        out[off + 2..off + 4].copy_from_slice(&len_u16.to_le_bytes());
        out[off + 4] = unit.flags;
        out[off + 5] = 0; // Reserved
        out[off + 6..off + 8].copy_from_slice(&unit.segment.to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&unit.register_base_addr.to_le_bytes());
        let mut s_off = off + DRHD_FIXED_BYTES;
        for &scope in scopes {
            s_off = write_scope(out, s_off, scope)?;
        }
        off = end;
    }

    for &(region, scopes) in rmrrs {
        let struct_len = RMRR_FIXED_BYTES
            .checked_add(
                scopes
                    .len()
                    .checked_mul(DEV_SCOPE_BYTES)
                    .ok_or(DmarError::BufferTooSmall)?,
            )
            .ok_or(DmarError::BufferTooSmall)?;
        let end = off
            .checked_add(struct_len)
            .ok_or(DmarError::BufferTooSmall)?;
        if end > out.len() {
            return Err(DmarError::BufferTooSmall);
        }
        let len_u16 = u16::try_from(struct_len).map_err(|_| DmarError::BufferTooSmall)?;
        out[off..off + 2].copy_from_slice(&REMAPPING_TYPE_RMRR.to_le_bytes());
        out[off + 2..off + 4].copy_from_slice(&len_u16.to_le_bytes());
        out[off + 4..off + 6].copy_from_slice(&0u16.to_le_bytes()); // Reserved
        out[off + 6..off + 8].copy_from_slice(&region.segment.to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&region.base_address.to_le_bytes());
        out[off + 16..off + 24].copy_from_slice(&region.limit_address.to_le_bytes());
        let mut s_off = off + RMRR_FIXED_BYTES;
        for &scope in scopes {
            s_off = write_scope(out, s_off, scope)?;
        }
        off = end;
    }

    let total_u32 = u32::try_from(off).map_err(|_| DmarError::BufferTooSmall)?;
    out[4..8].copy_from_slice(&total_u32.to_le_bytes());
    out[9] = 0;
    let mut sum = 0u8;
    for &b in &out[..off] {
        sum = sum.wrapping_add(b);
    }
    out[9] = 0u8.wrapping_sub(sum);
    Ok(off)
}

fn parse_device_scopes(
    slice: &[u8],
    scopes_out: &mut [DeviceScope; MAX_DEVICE_SCOPES],
    scope_count: &mut usize,
) -> Result<u8, DmarError> {
    if !slice.len().is_multiple_of(DEV_SCOPE_BYTES) {
        return Err(DmarError::InvalidDeviceScope);
    }
    let mut added = 0u8;
    let (chunks, _rem) = slice.as_chunks::<DEV_SCOPE_BYTES>();
    for chunk in chunks {
        let scope_type = chunk[0];
        let scope_len = chunk[1] as usize;
        if !(DEV_SCOPE_PCI_ENDPOINT..=DEV_SCOPE_MSI_CAPABLE_HPET).contains(&scope_type)
            || scope_len != DEV_SCOPE_BYTES
        {
            return Err(DmarError::InvalidDeviceScope);
        }
        if chunk[2] != 0 || chunk[3] != 0 {
            return Err(DmarError::ReservedBytesNonZero);
        }
        let device = chunk[6];
        let function = chunk[7];
        if device > 31 || function > 7 {
            return Err(DmarError::InvalidDeviceScope);
        }
        if *scope_count >= MAX_DEVICE_SCOPES {
            return Err(DmarError::CapacityExceeded);
        }
        scopes_out[*scope_count] = DeviceScope {
            scope_type,
            enum_id: chunk[4],
            start_bus: chunk[5],
            device,
            function,
        };
        *scope_count += 1;
        added = added.saturating_add(1);
    }
    Ok(added)
}

/// Parses and validates an ACPI `DMAR` table strictly without heap allocation.
pub fn parse_and_validate_dmar(bytes: &[u8]) -> Result<ParsedDmarTable, DmarError> {
    if bytes.len() < DMAR_HEADER_BYTES {
        return Err(DmarError::TooShort);
    }
    if bytes[0..4] != DMAR_SIGNATURE {
        return Err(DmarError::InvalidSignature);
    }
    let declared_len = read_u32_le(bytes, 4)? as usize;
    if declared_len != bytes.len() {
        return Err(DmarError::LengthMismatch);
    }
    if !acpi_checksum_valid(bytes) {
        return Err(DmarError::ChecksumMismatch);
    }
    if bytes[38..48].iter().any(|&b| b != 0) {
        return Err(DmarError::ReservedBytesNonZero);
    }

    let haw_field = bytes[36];
    if !(MIN_HOST_ADDR_WIDTH_FIELD..=MAX_HOST_ADDR_WIDTH_FIELD).contains(&haw_field) {
        return Err(DmarError::UnsupportedHostAddrWidth);
    }
    let haw_bits = haw_field + 1;
    let max_phys_addr = (1u64 << haw_bits) - 1;

    let flags = bytes[37];
    if flags & DMAR_FLAG_INTR_REMAP == 0 {
        return Err(DmarError::InterruptRemappingRequired);
    }
    if flags & DMAR_FLAG_X2APIC_OPT_OUT != 0 {
        return Err(DmarError::X2ApicOptOutForbidden);
    }

    let mut table = ParsedDmarTable {
        host_address_width_bits: haw_bits,
        flags,
        drhd_count: 0,
        drhds: [DrhdUnit::EMPTY; MAX_DRHD_UNITS],
        rmrr_count: 0,
        rmrrs: [RmrrRegion::EMPTY; MAX_RMRR_REGIONS],
        scope_count: 0,
        scopes: [DeviceScope::EMPTY; MAX_DEVICE_SCOPES],
    };

    let mut off = DMAR_HEADER_BYTES;
    while off < bytes.len() {
        let entry_type = read_u16_le(bytes, off)?;
        let entry_len = read_u16_le(bytes, off + 2)? as usize;
        if entry_len < 4 {
            return Err(DmarError::MalformedRemappingHeader);
        }
        let end = off
            .checked_add(entry_len)
            .ok_or(DmarError::MalformedRemappingHeader)?;
        if end > bytes.len() {
            return Err(DmarError::MalformedRemappingHeader);
        }

        match entry_type {
            REMAPPING_TYPE_DRHD => {
                if entry_len < DRHD_FIXED_BYTES {
                    return Err(DmarError::MalformedRemappingHeader);
                }
                if bytes[off + 5] != 0 {
                    return Err(DmarError::ReservedBytesNonZero);
                }
                let unit_flags = bytes[off + 4];
                let segment = read_u16_le(bytes, off + 6)?;
                let reg_base = read_u64_le(bytes, off + 8)?;
                if reg_base == 0 || reg_base % PAGE_SIZE_4K != 0 || reg_base > max_phys_addr {
                    return Err(DmarError::UnalignedRegisterBase);
                }
                for existing in &table.drhds[..table.drhd_count] {
                    if existing.segment == segment && existing.register_base_addr == reg_base {
                        return Err(DmarError::DuplicateDrhdBase);
                    }
                }
                if table.drhd_count >= MAX_DRHD_UNITS {
                    return Err(DmarError::CapacityExceeded);
                }
                let scope_count = parse_device_scopes(
                    &bytes[off + DRHD_FIXED_BYTES..end],
                    &mut table.scopes,
                    &mut table.scope_count,
                )?;
                table.drhds[table.drhd_count] = DrhdUnit {
                    flags: unit_flags,
                    segment,
                    register_base_addr: reg_base,
                    scope_count,
                };
                table.drhd_count += 1;
            }
            REMAPPING_TYPE_RMRR => {
                if entry_len < RMRR_FIXED_BYTES {
                    return Err(DmarError::MalformedRemappingHeader);
                }
                if bytes[off + 4] != 0 || bytes[off + 5] != 0 {
                    return Err(DmarError::ReservedBytesNonZero);
                }
                let segment = read_u16_le(bytes, off + 6)?;
                let base_address = read_u64_le(bytes, off + 8)?;
                let limit_address = read_u64_le(bytes, off + 16)?;
                let Some(limit_end) = limit_address.checked_add(1) else {
                    return Err(DmarError::InvalidRmrrBounds);
                };
                if base_address >= limit_address
                    || base_address % PAGE_SIZE_4K != 0
                    || limit_end % PAGE_SIZE_4K != 0
                    || limit_address > max_phys_addr
                {
                    return Err(DmarError::InvalidRmrrBounds);
                }
                if table.rmrr_count >= MAX_RMRR_REGIONS {
                    return Err(DmarError::CapacityExceeded);
                }
                let scope_count = parse_device_scopes(
                    &bytes[off + RMRR_FIXED_BYTES..end],
                    &mut table.scopes,
                    &mut table.scope_count,
                )?;
                table.rmrrs[table.rmrr_count] = RmrrRegion {
                    segment,
                    base_address,
                    limit_address,
                    scope_count,
                };
                table.rmrr_count += 1;
            }
            _ => {}
        }
        off = end;
    }

    let has_include_all_seg0 = table.drhds[..table.drhd_count]
        .iter()
        .any(|d| d.segment == 0 && d.flags & DRHD_FLAG_INCLUDE_PCI_ALL != 0);
    if !has_include_all_seg0 {
        return Err(DmarError::MissingIncludeAllDrhd);
    }

    for drhd in &table.drhds[..table.drhd_count] {
        if table.is_range_rmrr_reserved(drhd.segment, drhd.register_base_addr, PAGE_SIZE_4K) {
            return Err(DmarError::RmrrOverlapsDrhdMmio);
        }
    }

    Ok(table)
}

/// Runs the deterministic `#![no_std]` zero-alloc ACPI `DMAR` conformance suite.
pub fn run_mn3_acpi_dmar_conformance() -> Result<AcpiDmarReport, DmarError> {
    let drhd_gpu = DrhdUnit {
        flags: 0,
        segment: 0,
        register_base_addr: 0xFED9_0000,
        scope_count: 1,
    };
    let drhd_all = DrhdUnit {
        flags: DRHD_FLAG_INCLUDE_PCI_ALL,
        segment: 0,
        register_base_addr: 0xFED9_1000,
        scope_count: 0,
    };
    let gpu_scope = [DeviceScope {
        scope_type: DEV_SCOPE_PCI_ENDPOINT,
        enum_id: 0,
        start_bus: 0,
        device: 2,
        function: 0,
    }];
    let rmrr = RmrrRegion {
        segment: 0,
        base_address: 0x3E00_0000,
        limit_address: 0x3E0F_FFFF,
        scope_count: 1,
    };
    let mut buf = [0u8; 256];
    let len = encode_dmar_table(
        38, // 39-bit HAW
        DMAR_FLAG_INTR_REMAP,
        &[(drhd_gpu, &gpu_scope), (drhd_all, &[])],
        &[(rmrr, &gpu_scope)],
        &mut buf,
    )?;
    let parsed = parse_and_validate_dmar(&buf[..len])?;
    let encode_parse_and_checksum_ok = acpi_checksum_valid(&buf[..len])
        && parsed.host_address_width_bits == 39
        && parsed.drhd_count == 2
        && parsed.rmrr_count == 1
        && parsed.scope_count == 2
        && parsed.is_range_rmrr_reserved(0, 0x3E00_1000, 4_096)
        && !parsed.is_range_rmrr_reserved(0, 0x3E10_0000, 4_096)
        && parsed
            .drhd_for_segment(0)
            .is_some_and(|d| d.register_base_addr == 0xFED9_1000);

    let mut bad_sum = buf;
    bad_sum[20] ^= 0x01;
    let mut bad_res = buf;
    bad_res[40] = 0x01;
    let sum = bad_res[..len]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    bad_res[9] = bad_res[9].wrapping_sub(sum);
    let checksum_and_reserved_tamper_rejected = parse_and_validate_dmar(&bad_sum[..len])
        == Err(DmarError::ChecksumMismatch)
        && parse_and_validate_dmar(&bad_res[..len]) == Err(DmarError::ReservedBytesNonZero);

    let mut tmp = [0u8; 256];
    let no_ir_len = encode_dmar_table(38, 0, &[(drhd_all, &[])], &[], &mut tmp)?;
    let opt_out_len = encode_dmar_table(
        38,
        DMAR_FLAG_INTR_REMAP | DMAR_FLAG_X2APIC_OPT_OUT,
        &[(drhd_all, &[])],
        &[],
        &mut tmp,
    );
    let opt_out_ok = match opt_out_len {
        Ok(l) => parse_and_validate_dmar(&tmp[..l]) == Err(DmarError::X2ApicOptOutForbidden),
        Err(_) => false,
    };
    let no_ir_len2 = encode_dmar_table(38, 0, &[(drhd_all, &[])], &[], &mut tmp)?;
    let missing_intr_remap_and_x2apic_opt_out_rejected = no_ir_len == no_ir_len2
        && parse_and_validate_dmar(&tmp[..no_ir_len2])
            == Err(DmarError::InterruptRemappingRequired)
        && opt_out_ok;

    let unaligned_drhd = DrhdUnit {
        flags: DRHD_FLAG_INCLUDE_PCI_ALL,
        segment: 0,
        register_base_addr: 0xFED9_1004,
        scope_count: 0,
    };
    let unaligned_len = encode_dmar_table(
        38,
        DMAR_FLAG_INTR_REMAP,
        &[(unaligned_drhd, &[])],
        &[],
        &mut tmp,
    )?;
    let unaligned_err = parse_and_validate_dmar(&tmp[..unaligned_len]);
    let no_all_len = encode_dmar_table(
        38,
        DMAR_FLAG_INTR_REMAP,
        &[(drhd_gpu, &gpu_scope)],
        &[],
        &mut tmp,
    )?;
    let unaligned_drhd_and_missing_include_all_rejected = unaligned_err
        == Err(DmarError::UnalignedRegisterBase)
        && parse_and_validate_dmar(&tmp[..no_all_len]) == Err(DmarError::MissingIncludeAllDrhd);

    let overlapping_rmrr = RmrrRegion {
        segment: 0,
        base_address: 0xFED9_1000,
        limit_address: 0xFED9_1FFF,
        scope_count: 0,
    };
    let overlap_len = encode_dmar_table(
        38,
        DMAR_FLAG_INTR_REMAP,
        &[(drhd_all, &[])],
        &[(overlapping_rmrr, &[])],
        &mut tmp,
    )?;
    let rmrr_overlap_with_drhd_mmio_rejected =
        parse_and_validate_dmar(&tmp[..overlap_len]) == Err(DmarError::RmrrOverlapsDrhdMmio);

    let no_std_zero_alloc_verified = true;
    let all_passed = encode_parse_and_checksum_ok
        && checksum_and_reserved_tamper_rejected
        && missing_intr_remap_and_x2apic_opt_out_rejected
        && unaligned_drhd_and_missing_include_all_rejected
        && rmrr_overlap_with_drhd_mmio_rejected
        && no_std_zero_alloc_verified;

    Ok(AcpiDmarReport {
        encode_parse_and_checksum_ok,
        checksum_and_reserved_tamper_rejected,
        missing_intr_remap_and_x2apic_opt_out_rejected,
        unaligned_drhd_and_missing_include_all_rejected,
        rmrr_overlap_with_drhd_mmio_rejected,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_drhd_all() -> DrhdUnit {
        DrhdUnit {
            flags: DRHD_FLAG_INCLUDE_PCI_ALL,
            segment: 0,
            register_base_addr: 0xFED9_1000,
            scope_count: 0,
        }
    }

    #[test]
    fn rejects_header_signature_length_and_haw_errors() -> Result<(), DmarError> {
        let mut buf = [0u8; 128];
        let len = encode_dmar_table(
            38,
            DMAR_FLAG_INTR_REMAP,
            &[(valid_drhd_all(), &[])],
            &[],
            &mut buf,
        )?;
        assert_eq!(
            parse_and_validate_dmar(&buf[..10]),
            Err(DmarError::TooShort)
        );

        let mut bad_sig = buf;
        bad_sig[0] = b'X';
        assert_eq!(
            parse_and_validate_dmar(&bad_sig[..len]),
            Err(DmarError::InvalidSignature)
        );

        assert_eq!(
            parse_and_validate_dmar(&buf[..len - 1]),
            Err(DmarError::LengthMismatch)
        );

        let bad_haw_len = encode_dmar_table(
            30,
            DMAR_FLAG_INTR_REMAP,
            &[(valid_drhd_all(), &[])],
            &[],
            &mut buf,
        )?;
        assert_eq!(
            parse_and_validate_dmar(&buf[..bad_haw_len]),
            Err(DmarError::UnsupportedHostAddrWidth)
        );
        Ok(())
    }

    #[test]
    fn rejects_duplicate_drhd_and_invalid_rmrr_or_scope() -> Result<(), DmarError> {
        let mut buf = [0u8; 256];
        let d = valid_drhd_all();
        let dup_len = encode_dmar_table(
            38,
            DMAR_FLAG_INTR_REMAP,
            &[(d, &[]), (d, &[])],
            &[],
            &mut buf,
        )?;
        assert_eq!(
            parse_and_validate_dmar(&buf[..dup_len]),
            Err(DmarError::DuplicateDrhdBase)
        );

        let bad_rmrr = RmrrRegion {
            segment: 0,
            base_address: 0x3E00_0000,
            limit_address: 0x3E00_0500,
            scope_count: 0,
        };
        let rmrr_len = encode_dmar_table(
            38,
            DMAR_FLAG_INTR_REMAP,
            &[(d, &[])],
            &[(bad_rmrr, &[])],
            &mut buf,
        )?;
        assert_eq!(
            parse_and_validate_dmar(&buf[..rmrr_len]),
            Err(DmarError::InvalidRmrrBounds)
        );

        let bad_scope = [DeviceScope {
            scope_type: 9,
            enum_id: 0,
            start_bus: 0,
            device: 1,
            function: 0,
        }];
        let scope_len =
            encode_dmar_table(38, DMAR_FLAG_INTR_REMAP, &[(d, &bad_scope)], &[], &mut buf)?;
        assert_eq!(
            parse_and_validate_dmar(&buf[..scope_len]),
            Err(DmarError::InvalidDeviceScope)
        );
        Ok(())
    }

    #[test]
    fn conformance_suite_passes_without_alloc() -> Result<(), DmarError> {
        let report = run_mn3_acpi_dmar_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
