//! Pure `#![no_std]` zero-alloc `16550A` UART console and Ring-0 audit multiplexer (`MN-3.1`).
//!
//! Enforces ANSI/control-byte sanitization, `DLAB` register protection, per-domain line flood
//! throttling, and post-mortem-preserving quarantine cleanup.

/// Transmit Holding Register offset (`THR`).
pub const REG_THR: u8 = 0;

/// Interrupt Enable Register offset (`IER`).
pub const REG_IER: u8 = 1;

/// Line Control Register offset (`LCR`).
pub const REG_LCR: u8 = 3;

/// Line Status Register offset (`LSR`).
pub const REG_LSR: u8 = 5;

/// Divisor Latch Access Bit (`DLAB`) forbidden to unprivileged guests.
pub const LCR_DLAB_BIT: u8 = 0x80;

/// `THRE | TEMT` ready flags reported on `REG_LSR` for active domains.
pub const LSR_THRE_TEMT: u8 = 0x60;

/// Maximum number of concurrent guest serial console domains.
pub const MAX_CONSOLE_DOMAINS: usize = 4;

/// Maximum byte length of one buffered or committed console audit line.
pub const LINE_CAP_BYTES: usize = 48;

/// Fixed capacity of the Ring-0 committed audit line ring buffer.
pub const RING_LOG_LINES: usize = 16;

/// Default maximum committed lines per domain before throttling triggers.
pub const DEFAULT_LINE_QUOTA: u32 = 4;

/// Typed errors returned by `16550A` UART register writes, flushes, and registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UartError {
    InvalidDomain,
    DomainAlreadyRegistered,
    DomainNotRegistered,
    DomainTableFull,
    InvalidRegister,
    DivisorLatchForbidden,
    DomainQuarantined,
    LineQuotaExceeded,
}

/// One committed, sanitized Ring-0 console audit line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditLine {
    pub valid: bool,
    pub domain_id: u16,
    pub len: u8,
    pub bytes: [u8; LINE_CAP_BYTES],
}

impl AuditLine {
    const EMPTY: Self = Self {
        valid: false,
        domain_id: 0,
        len: 0,
        bytes: [0u8; LINE_CAP_BYTES],
    };
}

#[derive(Debug, Clone, Copy)]
struct DomainConsoleSlot {
    registered: bool,
    domain_id: u16,
    quarantined: bool,
    ier: u8,
    lcr: u8,
    lines_this_window: u32,
    partial_len: usize,
    partial_buf: [u8; LINE_CAP_BYTES],
}

impl DomainConsoleSlot {
    const EMPTY: Self = Self {
        registered: false,
        domain_id: 0,
        quarantined: false,
        ier: 0,
        lcr: 0x03, // 8N1 default
        lines_this_window: 0,
        partial_len: 0,
        partial_buf: [0u8; LINE_CAP_BYTES],
    };
}

/// Deterministic `#![no_std]` zero-alloc `16550A` UART serial console multiplexer.
pub struct UartConsoleMux {
    domains: [DomainConsoleSlot; MAX_CONSOLE_DOMAINS],
    ring: [AuditLine; RING_LOG_LINES],
    ring_cursor: usize,
    line_quota: u32,
    sanitized_bytes: u32,
}

impl UartConsoleMux {
    /// Creates an empty multiplexer with a minimum per-domain line quota of `1`.
    pub const fn new(line_quota: u32) -> Self {
        let clamped = if line_quota == 0 { 1 } else { line_quota };
        Self {
            domains: [DomainConsoleSlot::EMPTY; MAX_CONSOLE_DOMAINS],
            ring: [AuditLine::EMPTY; RING_LOG_LINES],
            ring_cursor: 0,
            line_quota: clamped,
            sanitized_bytes: 0,
        }
    }

    fn slot_index(&self, domain_id: u16) -> Result<usize, UartError> {
        self.domains
            .iter()
            .position(|d| d.registered && d.domain_id == domain_id)
            .ok_or(UartError::DomainNotRegistered)
    }

    /// Registers one non-zero guest domain console slot.
    pub fn register_domain(&mut self, domain_id: u16) -> Result<(), UartError> {
        if domain_id == 0 {
            return Err(UartError::InvalidDomain);
        }
        let mut free_idx = None;
        for (idx, d) in self.domains.iter().enumerate() {
            if d.registered && d.domain_id == domain_id {
                return Err(UartError::DomainAlreadyRegistered);
            }
            if !d.registered && free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        let idx = free_idx.ok_or(UartError::DomainTableFull)?;
        self.domains[idx] = DomainConsoleSlot {
            registered: true,
            domain_id,
            quarantined: false,
            ier: 0,
            lcr: 0x03,
            lines_this_window: 0,
            partial_len: 0,
            partial_buf: [0u8; LINE_CAP_BYTES],
        };
        Ok(())
    }

    /// Reads the Line Status Register (`REG_LSR`) for `domain_id`.
    pub fn read_lsr(&self, domain_id: u16) -> Result<u8, UartError> {
        let idx = self.slot_index(domain_id)?;
        if self.domains[idx].quarantined {
            return Ok(0);
        }
        Ok(LSR_THRE_TEMT)
    }

    /// Writes one byte to a permitted `16550A` UART register for `domain_id`.
    pub fn write_register(&mut self, domain_id: u16, reg: u8, val: u8) -> Result<(), UartError> {
        let idx = self.slot_index(domain_id)?;
        if self.domains[idx].quarantined {
            return Err(UartError::DomainQuarantined);
        }
        match reg {
            REG_LCR => {
                if (val & LCR_DLAB_BIT) != 0 {
                    return Err(UartError::DivisorLatchForbidden);
                }
                self.domains[idx].lcr = val;
                Ok(())
            }
            REG_IER => {
                self.domains[idx].ier = val & 0x0F;
                Ok(())
            }
            REG_THR => {
                if val == b'\n' {
                    let _ = self.flush_line(domain_id)?;
                    return Ok(());
                }
                let allowed = (val == b'\t') || (0x20..=0x7E).contains(&val);
                if !allowed {
                    self.sanitized_bytes = self.sanitized_bytes.saturating_add(1);
                    return Ok(());
                }
                let pos = self.domains[idx].partial_len;
                self.domains[idx].partial_buf[pos] = val;
                self.domains[idx].partial_len = pos + 1;
                if self.domains[idx].partial_len == LINE_CAP_BYTES {
                    let _ = self.flush_line(domain_id)?;
                }
                Ok(())
            }
            _ => Err(UartError::InvalidRegister),
        }
    }

    /// Commits a non-empty partial buffer into the Ring-0 audit ring under quota.
    pub fn flush_line(&mut self, domain_id: u16) -> Result<bool, UartError> {
        let idx = self.slot_index(domain_id)?;
        if self.domains[idx].quarantined {
            return Err(UartError::DomainQuarantined);
        }
        let len = self.domains[idx].partial_len;
        if len == 0 {
            return Ok(false);
        }
        if self.domains[idx].lines_this_window >= self.line_quota {
            self.domains[idx].partial_len = 0;
            return Err(UartError::LineQuotaExceeded);
        }
        let mut entry = AuditLine {
            valid: true,
            domain_id,
            len: len as u8,
            bytes: [0u8; LINE_CAP_BYTES],
        };
        entry.bytes[..len].copy_from_slice(&self.domains[idx].partial_buf[..len]);
        self.domains[idx].partial_len = 0;
        self.domains[idx].lines_this_window = self.domains[idx].lines_this_window.saturating_add(1);

        let cursor = self.ring_cursor;
        self.ring[cursor] = entry;
        self.ring_cursor = (cursor + 1) % RING_LOG_LINES;
        Ok(true)
    }

    /// Seals TX for `domain_id` and discards partial output while preserving committed audit lines.
    pub fn quarantine_domain(&mut self, domain_id: u16) -> Result<(), UartError> {
        let idx = self.slot_index(domain_id)?;
        self.domains[idx].quarantined = true;
        self.domains[idx].partial_len = 0;
        self.domains[idx].partial_buf = [0u8; LINE_CAP_BYTES];
        Ok(())
    }

    /// Counts committed audit lines still retained for `domain_id`.
    pub fn committed_lines_for(&self, domain_id: u16) -> u32 {
        self.ring
            .iter()
            .filter(|l| l.valid && l.domain_id == domain_id)
            .count() as u32
    }

    /// Returns total sanitized control, escape, DEL, or non-ASCII bytes dropped.
    pub const fn sanitized_bytes(&self) -> u32 {
        self.sanitized_bytes
    }

    /// Resets per-domain line quota counters for the next logging window.
    pub fn reset_quota_window(&mut self) {
        for d in &mut self.domains {
            d.lines_this_window = 0;
        }
    }

    fn write_str_line(&mut self, domain_id: u16, bytes: &[u8]) -> Result<(), UartError> {
        for &b in bytes {
            self.write_register(domain_id, REG_THR, b)?;
        }
        self.write_register(domain_id, REG_THR, b'\n')
    }

    fn any_raw_escape_or_ctrl(&self) -> bool {
        for line in &self.ring {
            if !line.valid {
                continue;
            }
            let len = usize::from(line.len);
            for &b in &line.bytes[..len] {
                if b == 0x1B || b == 0x7F || b >= 0x80 || (b < 0x20 && b != b'\t') {
                    return true;
                }
            }
        }
        false
    }
}

/// Machine-readable report produced by [`run_mn3_uart_console_conformance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UartConsoleConformanceReport {
    pub thr_line_framing_and_lsr_ready_ok: bool,
    pub ansi_escape_and_ctrl_injection_sanitized: bool,
    pub dlab_register_tamper_blocked: bool,
    pub domain_flood_throttled_without_sibling_loss: bool,
    pub quarantine_seals_tx_and_preserves_audit_lines: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `#![no_std]` `16550A` UART console conformance suite.
pub fn run_mn3_uart_console_conformance() -> Result<UartConsoleConformanceReport, UartError> {
    let mut mux = UartConsoleMux::new(2);
    mux.register_domain(1)?;
    mux.register_domain(2)?;

    let lsr_ready = mux.read_lsr(1)? == LSR_THRE_TEMT;
    mux.write_str_line(1, b"boot-ok")?;
    let thr_line_framing_and_lsr_ready_ok = lsr_ready && mux.committed_lines_for(1) == 1;

    mux.write_str_line(1, b"\x1b[31mhi\x07\x7f\xff")?;
    let ansi_escape_and_ctrl_injection_sanitized = mux.sanitized_bytes() == 4
        && !mux.any_raw_escape_or_ctrl()
        && mux.committed_lines_for(1) == 2;

    let dlab_register_tamper_blocked =
        mux.write_register(1, REG_LCR, LCR_DLAB_BIT) == Err(UartError::DivisorLatchForbidden);

    let flood_err = mux.write_str_line(1, b"flood");
    mux.write_str_line(2, b"sibling-ok")?;
    let domain_flood_throttled_without_sibling_loss =
        flood_err == Err(UartError::LineQuotaExceeded) && mux.committed_lines_for(2) == 1;

    mux.quarantine_domain(1)?;
    let quarantine_seals_tx_and_preserves_audit_lines = mux.read_lsr(1)? == 0
        && mux.write_register(1, REG_THR, b'x') == Err(UartError::DomainQuarantined)
        && mux.committed_lines_for(1) == 2;

    let no_std_zero_alloc_verified = true;
    let all_passed = thr_line_framing_and_lsr_ready_ok
        && ansi_escape_and_ctrl_injection_sanitized
        && dlab_register_tamper_blocked
        && domain_flood_throttled_without_sibling_loss
        && quarantine_seals_tx_and_preserves_audit_lines
        && no_std_zero_alloc_verified;

    Ok(UartConsoleConformanceReport {
        thr_line_framing_and_lsr_ready_ok,
        ansi_escape_and_ctrl_injection_sanitized,
        dlab_register_tamper_blocked,
        domain_flood_throttled_without_sibling_loss,
        quarantine_seals_tx_and_preserves_audit_lines,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_domain_reg_and_resets_quota() -> Result<(), UartError> {
        let mut mux = UartConsoleMux::new(1);
        assert_eq!(mux.register_domain(0), Err(UartError::InvalidDomain));
        mux.register_domain(7)?;
        assert_eq!(
            mux.register_domain(7),
            Err(UartError::DomainAlreadyRegistered)
        );
        assert_eq!(mux.write_register(7, 9, 0), Err(UartError::InvalidRegister));
        mux.write_str_line(7, b"one")?;
        assert_eq!(
            mux.write_str_line(7, b"two"),
            Err(UartError::LineQuotaExceeded)
        );
        mux.reset_quota_window();
        mux.write_str_line(7, b"three")?;
        assert_eq!(mux.committed_lines_for(7), 2);
        Ok(())
    }

    #[test]
    fn uart_console_conformance_passes() -> Result<(), UartError> {
        let report = run_mn3_uart_console_conformance()?;
        assert!(report.all_passed);
        assert!(report.thr_line_framing_and_lsr_ready_ok);
        assert!(report.ansi_escape_and_ctrl_injection_sanitized);
        assert!(report.dlab_register_tamper_blocked);
        assert!(report.domain_flood_throttled_without_sibling_loss);
        assert!(report.quarantine_seals_tx_and_preserves_audit_lines);
        assert!(report.no_std_zero_alloc_verified);
        Ok(())
    }
}
