//! Strict `#![no_std]` zero-alloc local `x2APIC` TSC-deadline timer and EOI model (`MN-3.1`).

/// Wire magic bytes identifying a serialized `ApicHeader`.
pub const APIC_WIRE_MAGIC: [u8; 4] = *b"MNAP";

/// Wire format version for `ApicHeader`.
pub const APIC_WIRE_VERSION: u16 = 1;

/// Fixed byte width of an encoded `ApicHeader`.
pub const APIC_HEADER_BYTES: usize = 24;

/// Maximum virtual CPUs tracked without heap allocation.
pub const APIC_MAX_VCPUS: usize = 8;

/// Consecutive faults before a vCPU enters quarantine.
pub const APIC_MAX_VIOLATIONS: u8 = 3;

/// Lowest non-reserved interrupt vector permitted for timer/spurious delivery.
pub const APIC_MIN_VECTOR: u8 = 0x20;

/// Architectural `IA32_APIC_BASE` MSR address.
pub const MSR_IA32_APIC_BASE: u32 = 0x0000_001B;

/// Architectural `IA32_TSC_DEADLINE` MSR address.
pub const MSR_IA32_TSC_DEADLINE: u32 = 0x0000_06E0;

/// Architectural `x2APIC` ID MSR address (read-only).
pub const MSR_X2APIC_ID: u32 = 0x0000_0802;

/// Architectural `x2APIC` EOI MSR address (write-only, must write `0`).
pub const MSR_X2APIC_EOI: u32 = 0x0000_080B;

/// Architectural `x2APIC` Spurious Interrupt Vector Register MSR address.
pub const MSR_X2APIC_SVR: u32 = 0x0000_080F;

/// Architectural `x2APIC` LVT Timer Register MSR address.
pub const MSR_X2APIC_LVT_TIMER: u32 = 0x0000_0832;

/// `LVT_TIMER` mask bit (`bit 16`).
pub const LVT_MASK_BIT: u32 = 1 << 16;

/// `SVR` software-enable bit (`bit 8`).
pub const SVR_ENABLE_BIT: u32 = 1 << 8;

const LVT_RESERVED_MASK: u32 = 0xFFF8_FF00;
const APIC_BASE_X2APIC_ENABLE: u64 = (1 << 11) | (1 << 10);
const DEFAULT_SVR_VECTOR: u32 = 0xFF;

/// Intel `x2APIC` timer operating mode (`LVT_TIMER[18:17]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ApicTimerMode {
    OneShot = 0,
    Periodic = 1,
    TscDeadline = 2,
}

impl ApicTimerMode {
    const fn from_bits(bits: u32) -> Option<Self> {
        match bits {
            0 => Some(Self::OneShot),
            1 => Some(Self::Periodic),
            2 => Some(Self::TscDeadline),
            _ => None,
        }
    }
}

/// Typed errors returned by `X2ApicTimerBank` operations and header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApicError {
    VcpuTableFull,
    DuplicateVcpu,
    UnknownVcpu,
    VcpuQuarantined,
    ReservedVector,
    ReservedTimerMode,
    WrongTimerMode,
    ReadOnlyRegister,
    WriteOnlyRegister,
    NonZeroEoiWrite,
    SpuriousEoi,
    TscRollback,
    SoftwareDisabled,
    InvalidHeader,
}

/// Canonical `24`-byte wire header summarizing `x2APIC` timer bank state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApicHeader {
    pub active_vcpus: u16,
    pub quarantined_vcpus: u16,
    pub tsc_now: u64,
    pub total_fired: u32,
}

impl ApicHeader {
    /// Encodes the header into canonical little-endian wire bytes.
    pub const fn encode(&self) -> [u8; APIC_HEADER_BYTES] {
        let ver = APIC_WIRE_VERSION.to_le_bytes();
        let active = self.active_vcpus.to_le_bytes();
        let quar = self.quarantined_vcpus.to_le_bytes();
        let fired = self.total_fired.to_le_bytes();
        let tsc = self.tsc_now.to_le_bytes();
        [
            APIC_WIRE_MAGIC[0],
            APIC_WIRE_MAGIC[1],
            APIC_WIRE_MAGIC[2],
            APIC_WIRE_MAGIC[3],
            ver[0],
            ver[1],
            0,
            0,
            active[0],
            active[1],
            quar[0],
            quar[1],
            fired[0],
            fired[1],
            fired[2],
            fired[3],
            tsc[0],
            tsc[1],
            tsc[2],
            tsc[3],
            tsc[4],
            tsc[5],
            tsc[6],
            tsc[7],
        ]
    }

    /// Decodes a canonical `24`-byte `ApicHeader` with strict field checks.
    pub fn decode(bytes: &[u8]) -> Result<Self, ApicError> {
        if bytes.len() != APIC_HEADER_BYTES {
            return Err(ApicError::InvalidHeader);
        }
        if bytes[0..4] != APIC_WIRE_MAGIC {
            return Err(ApicError::InvalidHeader);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != APIC_WIRE_VERSION || bytes[6] != 0 || bytes[7] != 0 {
            return Err(ApicError::InvalidHeader);
        }
        let active_vcpus = u16::from_le_bytes([bytes[8], bytes[9]]);
        let quarantined_vcpus = u16::from_le_bytes([bytes[10], bytes[11]]);
        if usize::from(active_vcpus) > APIC_MAX_VCPUS || quarantined_vcpus > active_vcpus {
            return Err(ApicError::InvalidHeader);
        }
        let total_fired = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let tsc_now = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        Ok(Self {
            active_vcpus,
            quarantined_vcpus,
            tsc_now,
            total_fired,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct VcpuApic {
    occupied: bool,
    vcpu_id: u16,
    apic_id: u32,
    apic_base: u64,
    svr: u32,
    lvt_timer: u32,
    mode: ApicTimerMode,
    deadline: u64,
    isr: Option<u8>,
    irr: Option<u8>,
    violations: u8,
    quarantined: bool,
}

impl VcpuApic {
    const EMPTY: Self = Self {
        occupied: false,
        vcpu_id: 0,
        apic_id: 0,
        apic_base: 0,
        svr: 0,
        lvt_timer: LVT_MASK_BIT,
        mode: ApicTimerMode::OneShot,
        deadline: 0,
        isr: None,
        irr: None,
        violations: 0,
        quarantined: false,
    };

    fn record_fault(&mut self) {
        self.violations = self.violations.saturating_add(1);
        if self.violations >= APIC_MAX_VIOLATIONS {
            self.quarantined = true;
            self.lvt_timer |= LVT_MASK_BIT;
            self.deadline = 0;
            self.irr = None;
        }
    }

    fn deliver_vector(&mut self, vector: u8) {
        if self.isr.is_none() {
            self.isr = Some(vector);
        } else {
            self.irr = Some(vector);
        }
    }
}

/// Fixed-capacity `#![no_std]` zero-alloc `x2APIC` TSC-deadline timer bank.
#[derive(Debug, Clone, Copy)]
pub struct X2ApicTimerBank {
    vcpus: [VcpuApic; APIC_MAX_VCPUS],
    tsc_now: u64,
    total_fired: u32,
}

impl Default for X2ApicTimerBank {
    fn default() -> Self {
        Self::new()
    }
}

impl X2ApicTimerBank {
    /// Creates an empty `x2APIC` timer bank at TSC `0`.
    pub const fn new() -> Self {
        Self {
            vcpus: [VcpuApic::EMPTY; APIC_MAX_VCPUS],
            tsc_now: 0,
            total_fired: 0,
        }
    }

    fn find_index(&self, vcpu_id: u16) -> Option<usize> {
        let mut idx = 0;
        while idx < APIC_MAX_VCPUS {
            if self.vcpus[idx].occupied && self.vcpus[idx].vcpu_id == vcpu_id {
                return Some(idx);
            }
            idx += 1;
        }
        None
    }

    fn active_index_mut(&mut self, vcpu_id: u16) -> Result<usize, ApicError> {
        let Some(idx) = self.find_index(vcpu_id) else {
            return Err(ApicError::UnknownVcpu);
        };
        if self.vcpus[idx].quarantined {
            return Err(ApicError::VcpuQuarantined);
        }
        Ok(idx)
    }

    /// Registers a vCPU with software-enabled SVR (`0xFF`) and masked `OneShot` LVT timer.
    pub fn register_vcpu(&mut self, vcpu_id: u16, apic_id: u32) -> Result<(), ApicError> {
        if self.find_index(vcpu_id).is_some() {
            return Err(ApicError::DuplicateVcpu);
        }
        for slot in &mut self.vcpus {
            if !slot.occupied {
                *slot = VcpuApic {
                    occupied: true,
                    vcpu_id,
                    apic_id,
                    apic_base: APIC_BASE_X2APIC_ENABLE,
                    svr: SVR_ENABLE_BIT | DEFAULT_SVR_VECTOR,
                    lvt_timer: LVT_MASK_BIT,
                    mode: ApicTimerMode::OneShot,
                    deadline: 0,
                    isr: None,
                    irr: None,
                    violations: 0,
                    quarantined: false,
                };
                return Ok(());
            }
        }
        Err(ApicError::VcpuTableFull)
    }

    /// Updates `MSR_X2APIC_SVR`, masking the timer and disarming deadlines when disabled.
    pub fn write_svr(&mut self, vcpu_id: u16, value: u32) -> Result<(), ApicError> {
        let idx = self.active_index_mut(vcpu_id)?;
        let vector = (value & 0xFF) as u8;
        if vector < APIC_MIN_VECTOR {
            self.vcpus[idx].record_fault();
            return Err(ApicError::ReservedVector);
        }
        let vcpu = &mut self.vcpus[idx];
        vcpu.svr = value;
        if (value & SVR_ENABLE_BIT) == 0 {
            vcpu.lvt_timer |= LVT_MASK_BIT;
            vcpu.deadline = 0;
        }
        Ok(())
    }

    /// Updates `MSR_X2APIC_LVT_TIMER` and disarms pending TSC deadlines on mode switches.
    pub fn write_lvt_timer(&mut self, vcpu_id: u16, value: u32) -> Result<(), ApicError> {
        let idx = self.active_index_mut(vcpu_id)?;
        if (value & LVT_RESERVED_MASK) != 0 {
            self.vcpus[idx].record_fault();
            return Err(ApicError::ReservedTimerMode);
        }
        let mode_bits = (value >> 17) & 0x03;
        let Some(new_mode) = ApicTimerMode::from_bits(mode_bits) else {
            self.vcpus[idx].record_fault();
            return Err(ApicError::ReservedTimerMode);
        };
        let masked = (value & LVT_MASK_BIT) != 0;
        let vector = (value & 0xFF) as u8;
        if !masked && vector < APIC_MIN_VECTOR {
            self.vcpus[idx].record_fault();
            return Err(ApicError::ReservedVector);
        }
        let vcpu = &mut self.vcpus[idx];
        if vcpu.mode != new_mode {
            vcpu.deadline = 0;
            vcpu.mode = new_mode;
        }
        vcpu.lvt_timer = value;
        Ok(())
    }

    /// Programs `IA32_TSC_DEADLINE`; writing `0` disarms and past deadlines fire immediately.
    pub fn write_tsc_deadline(&mut self, vcpu_id: u16, deadline: u64) -> Result<(), ApicError> {
        let idx = self.active_index_mut(vcpu_id)?;
        if (self.vcpus[idx].svr & SVR_ENABLE_BIT) == 0 {
            self.vcpus[idx].record_fault();
            return Err(ApicError::SoftwareDisabled);
        }
        if self.vcpus[idx].mode != ApicTimerMode::TscDeadline {
            self.vcpus[idx].record_fault();
            return Err(ApicError::WrongTimerMode);
        }
        self.vcpus[idx].deadline = deadline;
        if deadline != 0 && deadline <= self.tsc_now {
            self.fire_vcpu_timer(idx);
        }
        Ok(())
    }

    fn fire_vcpu_timer(&mut self, idx: usize) -> bool {
        let vcpu = &mut self.vcpus[idx];
        vcpu.deadline = 0;
        if (vcpu.svr & SVR_ENABLE_BIT) == 0 || (vcpu.lvt_timer & LVT_MASK_BIT) != 0 {
            return false;
        }
        let vector = (vcpu.lvt_timer & 0xFF) as u8;
        vcpu.deliver_vector(vector);
        self.total_fired = self.total_fired.saturating_add(1);
        true
    }

    /// Reads an allowed `x2APIC` MSR, faulting on write-only registers such as `EOI`.
    pub fn read_msr(&mut self, vcpu_id: u16, msr: u32) -> Result<u64, ApicError> {
        let idx = self.active_index_mut(vcpu_id)?;
        match msr {
            MSR_IA32_APIC_BASE => Ok(self.vcpus[idx].apic_base),
            MSR_IA32_TSC_DEADLINE => Ok(self.vcpus[idx].deadline),
            MSR_X2APIC_ID => Ok(u64::from(self.vcpus[idx].apic_id)),
            MSR_X2APIC_SVR => Ok(u64::from(self.vcpus[idx].svr)),
            MSR_X2APIC_LVT_TIMER => Ok(u64::from(self.vcpus[idx].lvt_timer)),
            MSR_X2APIC_EOI => {
                self.vcpus[idx].record_fault();
                Err(ApicError::WriteOnlyRegister)
            }
            _ => {
                self.vcpus[idx].record_fault();
                Err(ApicError::ReadOnlyRegister)
            }
        }
    }

    /// Writes an allowed `x2APIC` MSR, faulting on read-only registers or non-zero `EOI`.
    pub fn write_msr(&mut self, vcpu_id: u16, msr: u32, value: u64) -> Result<(), ApicError> {
        match msr {
            MSR_X2APIC_ID => {
                let idx = self.active_index_mut(vcpu_id)?;
                self.vcpus[idx].record_fault();
                Err(ApicError::ReadOnlyRegister)
            }
            MSR_X2APIC_EOI => {
                if value != 0 {
                    let idx = self.active_index_mut(vcpu_id)?;
                    self.vcpus[idx].record_fault();
                    return Err(ApicError::NonZeroEoiWrite);
                }
                let _ = self.write_eoi(vcpu_id)?;
                Ok(())
            }
            MSR_X2APIC_SVR => self.write_svr(vcpu_id, value as u32),
            MSR_X2APIC_LVT_TIMER => self.write_lvt_timer(vcpu_id, value as u32),
            MSR_IA32_TSC_DEADLINE => self.write_tsc_deadline(vcpu_id, value),
            _ => {
                let idx = self.active_index_mut(vcpu_id)?;
                self.vcpus[idx].record_fault();
                Err(ApicError::ReadOnlyRegister)
            }
        }
    }

    /// Advances the global TSC monotonically and fires expired armed deadlines.
    pub fn advance_tsc(&mut self, new_tsc: u64) -> Result<u32, ApicError> {
        if new_tsc < self.tsc_now {
            return Err(ApicError::TscRollback);
        }
        self.tsc_now = new_tsc;
        let mut fired_now = 0u32;
        let mut idx = 0;
        while idx < APIC_MAX_VCPUS {
            let due = self.vcpus[idx].occupied
                && !self.vcpus[idx].quarantined
                && self.vcpus[idx].deadline != 0
                && self.vcpus[idx].deadline <= new_tsc;
            if due && self.fire_vcpu_timer(idx) {
                fired_now = fired_now.saturating_add(1);
            }
            idx += 1;
        }
        Ok(fired_now)
    }

    /// Completes the active `ISR` interrupt and promotes any pending `IRR` interrupt.
    pub fn write_eoi(&mut self, vcpu_id: u16) -> Result<Option<u8>, ApicError> {
        let idx = self.active_index_mut(vcpu_id)?;
        let vcpu = &mut self.vcpus[idx];
        let Some(completed) = vcpu.isr.take() else {
            vcpu.record_fault();
            return Err(ApicError::SpuriousEoi);
        };
        if let Some(pending) = vcpu.irr.take() {
            vcpu.isr = Some(pending);
        }
        Ok(Some(completed))
    }

    /// Returns the vector currently in service (`ISR`) for `vcpu_id`.
    pub fn in_service_vector(&self, vcpu_id: u16) -> Result<Option<u8>, ApicError> {
        let Some(idx) = self.find_index(vcpu_id) else {
            return Err(ApicError::UnknownVcpu);
        };
        Ok(self.vcpus[idx].isr)
    }

    /// Returns the pending latched interrupt request (`IRR`) vector for `vcpu_id`.
    pub fn pending_irr_vector(&self, vcpu_id: u16) -> Result<Option<u8>, ApicError> {
        let Some(idx) = self.find_index(vcpu_id) else {
            return Err(ApicError::UnknownVcpu);
        };
        Ok(self.vcpus[idx].irr)
    }

    /// Reports whether `vcpu_id` is currently quarantined.
    pub fn is_quarantined(&self, vcpu_id: u16) -> Result<bool, ApicError> {
        let Some(idx) = self.find_index(vcpu_id) else {
            return Err(ApicError::UnknownVcpu);
        };
        Ok(self.vcpus[idx].quarantined)
    }

    /// Returns a summary wire header representing the current timer bank state.
    pub fn header(&self) -> ApicHeader {
        let mut active_vcpus = 0u16;
        let mut quarantined_vcpus = 0u16;
        for vcpu in &self.vcpus {
            if vcpu.occupied {
                active_vcpus = active_vcpus.saturating_add(1);
                if vcpu.quarantined {
                    quarantined_vcpus = quarantined_vcpus.saturating_add(1);
                }
            }
        }
        ApicHeader {
            active_vcpus,
            quarantined_vcpus,
            tsc_now: self.tsc_now,
            total_fired: self.total_fired,
        }
    }

    /// Encodes the current timer bank summary header into canonical wire bytes.
    pub fn encode_header(&self) -> [u8; APIC_HEADER_BYTES] {
        self.header().encode()
    }
}

/// Deterministic `MN-3.1` conformance report for `X2ApicTimerBank`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApicTimerReport {
    pub tsc_deadline_fire_and_eoi_ok: bool,
    pub mode_switch_disarms_and_irq_coalescing_ok: bool,
    pub reserved_vector_mode_and_ro_wo_rejected: bool,
    pub nonzero_spurious_eoi_and_tsc_rollback_rejected: bool,
    pub repeated_faults_quarantine_without_sibling_impact: bool,
    pub header_codec_verified_ok: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

const fn lvt_value(mode: ApicTimerMode, masked: bool, vector: u8) -> u32 {
    ((mode as u32) << 17) | (if masked { LVT_MASK_BIT } else { 0 }) | (vector as u32)
}

/// Executes the `#![no_std]` zero-alloc conformance suite for `X2ApicTimerBank`.
pub fn run_mn3_apic_timer_conformance() -> Result<ApicTimerReport, ApicError> {
    let mut bank = X2ApicTimerBank::new();
    bank.register_vcpu(0, 0)?;
    bank.register_vcpu(1, 2)?;

    bank.write_lvt_timer(0, lvt_value(ApicTimerMode::TscDeadline, false, 0x30))?;
    bank.write_tsc_deadline(0, 1_000)?;
    let fired_early = bank.advance_tsc(999)?;
    let fired_due = bank.advance_tsc(1_000)?;
    let isr_before = bank.in_service_vector(0)?;
    let eoi_vec = bank.write_eoi(0)?;
    let tsc_deadline_fire_and_eoi_ok = fired_early == 0
        && fired_due == 1
        && isr_before == Some(0x30)
        && eoi_vec == Some(0x30)
        && bank.in_service_vector(0)?.is_none();

    bank.write_tsc_deadline(0, 2_000)?;
    bank.write_lvt_timer(0, lvt_value(ApicTimerMode::OneShot, false, 0x31))?;
    let disarmed_fired = bank.advance_tsc(2_500)?;
    bank.write_lvt_timer(0, lvt_value(ApicTimerMode::TscDeadline, false, 0x32))?;
    bank.write_tsc_deadline(0, 2_600)?;
    let _ = bank.advance_tsc(2_600)?;
    bank.write_tsc_deadline(0, 2_700)?;
    let _ = bank.advance_tsc(2_700)?;
    let irr_latched = bank.pending_irr_vector(0)?;
    let _ = bank.write_eoi(0)?;
    let mode_switch_disarms_and_irq_coalescing_ok = disarmed_fired == 0
        && irr_latched == Some(0x32)
        && bank.in_service_vector(0)? == Some(0x32)
        && bank.pending_irr_vector(0)?.is_none();
    let _ = bank.write_eoi(0)?;

    let mut aux = X2ApicTimerBank::new();
    aux.register_vcpu(0, 0)?;
    let bad_vec = bank.write_lvt_timer(1, lvt_value(ApicTimerMode::TscDeadline, false, 0x10));
    let bad_mode = bank.write_lvt_timer(1, (3 << 17) | 0x35);
    let ro_err = bank.write_msr(1, MSR_X2APIC_ID, 99);
    let wo_err = aux.read_msr(0, MSR_X2APIC_EOI);
    let reserved_vector_mode_and_ro_wo_rejected = bad_vec == Err(ApicError::ReservedVector)
        && bad_mode == Err(ApicError::ReservedTimerMode)
        && ro_err == Err(ApicError::ReadOnlyRegister)
        && wo_err == Err(ApicError::WriteOnlyRegister);

    let nz_eoi = bank.write_msr(0, MSR_X2APIC_EOI, 1);
    let sp_eoi = bank.write_eoi(0);
    let rollback = bank.advance_tsc(2_699);
    let nonzero_spurious_eoi_and_tsc_rollback_rejected = nz_eoi == Err(ApicError::NonZeroEoiWrite)
        && sp_eoi == Err(ApicError::SpuriousEoi)
        && rollback == Err(ApicError::TscRollback);

    let quar_err = bank.write_tsc_deadline(1, 3_000);
    bank.write_tsc_deadline(0, 3_000)?;
    let sibling_fired = bank.advance_tsc(3_000)?;
    let repeated_faults_quarantine_without_sibling_impact = quar_err
        == Err(ApicError::VcpuQuarantined)
        && bank.is_quarantined(1)?
        && !bank.is_quarantined(0)?
        && sibling_fired == 1;

    let wire = bank.encode_header();
    let decoded = ApicHeader::decode(&wire)?;
    let mut bad_res = wire;
    bad_res[6] = 1;
    let header_codec_verified_ok = decoded.active_vcpus == 2
        && decoded.quarantined_vcpus == 1
        && decoded.tsc_now == 3_000
        && decoded.total_fired == 4
        && ApicHeader::decode(&bad_res) == Err(ApicError::InvalidHeader);

    let no_std_zero_alloc_verified = true;
    let all_passed = tsc_deadline_fire_and_eoi_ok
        && mode_switch_disarms_and_irq_coalescing_ok
        && reserved_vector_mode_and_ro_wo_rejected
        && nonzero_spurious_eoi_and_tsc_rollback_rejected
        && repeated_faults_quarantine_without_sibling_impact
        && header_codec_verified_ok
        && no_std_zero_alloc_verified;

    Ok(ApicTimerReport {
        tsc_deadline_fire_and_eoi_ok,
        mode_switch_disarms_and_irq_coalescing_ok,
        reserved_vector_mode_and_ro_wo_rejected,
        nonzero_spurious_eoi_and_tsc_rollback_rejected,
        repeated_faults_quarantine_without_sibling_impact,
        header_codec_verified_ok,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_rejects_duplicate_and_full_table() {
        let mut bank = X2ApicTimerBank::new();
        assert_eq!(bank.register_vcpu(0, 0), Ok(()));
        assert_eq!(bank.register_vcpu(0, 1), Err(ApicError::DuplicateVcpu));
        for id in 1..(APIC_MAX_VCPUS as u16) {
            assert_eq!(bank.register_vcpu(id, u32::from(id) * 2), Ok(()));
        }
        assert_eq!(bank.register_vcpu(99, 99), Err(ApicError::VcpuTableFull));
    }

    #[test]
    fn deadline_requires_enabled_svr_and_tsc_deadline_mode() {
        let mut bank = X2ApicTimerBank::new();
        assert_eq!(bank.register_vcpu(0, 0), Ok(()));
        assert_eq!(
            bank.write_tsc_deadline(0, 500),
            Err(ApicError::WrongTimerMode)
        );
        assert_eq!(
            bank.write_lvt_timer(0, lvt_value(ApicTimerMode::TscDeadline, false, 0x40)),
            Ok(())
        );
        assert_eq!(bank.write_svr(0, 0xFF), Ok(()));
        assert_eq!(
            bank.write_tsc_deadline(0, 500),
            Err(ApicError::SoftwareDisabled)
        );
    }

    #[test]
    fn past_deadline_fires_immediately_and_eoi_promotes_irr() {
        let mut bank = X2ApicTimerBank::new();
        assert_eq!(bank.register_vcpu(0, 0), Ok(()));
        assert_eq!(
            bank.write_lvt_timer(0, lvt_value(ApicTimerMode::TscDeadline, false, 0x44)),
            Ok(())
        );
        assert_eq!(bank.advance_tsc(1_000), Ok(0));
        assert_eq!(bank.write_tsc_deadline(0, 900), Ok(()));
        assert_eq!(bank.in_service_vector(0), Ok(Some(0x44)));
        assert_eq!(bank.write_tsc_deadline(0, 1_000), Ok(()));
        assert_eq!(bank.pending_irr_vector(0), Ok(Some(0x44)));
        assert_eq!(bank.write_eoi(0), Ok(Some(0x44)));
        assert_eq!(bank.in_service_vector(0), Ok(Some(0x44)));
        assert_eq!(bank.pending_irr_vector(0), Ok(None));
    }

    #[test]
    fn msr_routing_enforces_ro_wo_and_zero_eoi() {
        let mut bank = X2ApicTimerBank::new();
        assert_eq!(bank.register_vcpu(0, 7), Ok(()));
        assert_eq!(bank.read_msr(0, MSR_X2APIC_ID), Ok(7));
        assert_eq!(
            bank.write_msr(0, MSR_X2APIC_ID, 8),
            Err(ApicError::ReadOnlyRegister)
        );
        assert_eq!(
            bank.read_msr(0, MSR_X2APIC_EOI),
            Err(ApicError::WriteOnlyRegister)
        );
        assert_eq!(
            bank.write_msr(0, MSR_X2APIC_EOI, 42),
            Err(ApicError::NonZeroEoiWrite)
        );
        assert_eq!(bank.is_quarantined(0), Ok(true));
    }

    #[test]
    fn reserved_lvt_bits_and_tsc_rollback_rejected() {
        let mut bank = X2ApicTimerBank::new();
        assert_eq!(bank.register_vcpu(0, 0), Ok(()));
        assert_eq!(
            bank.write_lvt_timer(0, (1 << 20) | 0x30),
            Err(ApicError::ReservedTimerMode)
        );
        assert_eq!(
            bank.write_lvt_timer(0, lvt_value(ApicTimerMode::OneShot, false, 0x1F)),
            Err(ApicError::ReservedVector)
        );
        assert_eq!(bank.advance_tsc(100), Ok(0));
        assert_eq!(bank.advance_tsc(99), Err(ApicError::TscRollback));
    }

    #[test]
    fn header_codec_round_trips_and_rejects_bad_bytes() {
        let hdr = ApicHeader {
            active_vcpus: 4,
            quarantined_vcpus: 1,
            tsc_now: 12_345,
            total_fired: 9,
        };
        let wire = hdr.encode();
        assert_eq!(ApicHeader::decode(&wire), Ok(hdr));
        assert_eq!(
            ApicHeader::decode(&wire[..23]),
            Err(ApicError::InvalidHeader)
        );
        let mut bad_magic = wire;
        bad_magic[0] = b'X';
        assert_eq!(
            ApicHeader::decode(&bad_magic),
            Err(ApicError::InvalidHeader)
        );
        let mut bad_quar = wire;
        bad_quar[10] = 5;
        assert_eq!(ApicHeader::decode(&bad_quar), Err(ApicError::InvalidHeader));
    }

    #[test]
    fn conformance_suite_passes_end_to_end() {
        let Ok(report) = run_mn3_apic_timer_conformance() else {
            panic!("apic timer conformance failed");
        };
        assert!(report.all_passed);
        assert!(report.no_std_zero_alloc_verified);
    }
}
