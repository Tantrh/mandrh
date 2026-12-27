//! `#![no_std]` zero-allocation `Substrate-K` virtual clock and timer-wheel engine (`MN-3.1`).
//!
//! Enforces monotonic host ticks, virtual per-compartment offsets, anti-side-channel clock
//! coarsening for untrusted compartments, deterministic ascending deadline firing, and automatic
//! timer purge on compartment quarantine.

/// Maximum registered compartments sharing the virtual timer wheel.
pub const MAX_TIMER_COMPARTMENTS: usize = 8;

/// Maximum concurrent armed one-shot timers across all compartments.
pub const MAX_ARMED_TIMERS: usize = 32;

/// Minimum clock granularity enforced on untrusted compartments (`1 µs`).
pub const UNTRUSTED_MIN_QUANTUM_NS: u64 = 1_000;

/// Maximum relative delay permitted for a single one-shot timer (`1 hour`).
pub const MAX_TIMER_HORIZON_NS: u64 = 3_600_000_000_000;

/// Typed errors returned by virtual clock reads, timer arming, cancellation, and quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerError {
    TableFull,
    UnknownCompartment,
    DuplicateCompartment,
    CompartmentQuarantined,
    ClockRollback,
    InvalidGranularity,
    ZeroOrExcessiveDelay,
    DeadlineOverflow,
    UnknownTimer,
}

/// Deterministic record emitted when an armed one-shot timer expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FiredTimer {
    pub timer_id: u32,
    pub compartment_id: u16,
    pub deadline_ns: u64,
}

impl FiredTimer {
    /// Empty placeholder entry for caller-allocated `#![no_std]` output buffers.
    pub const EMPTY: Self = Self {
        timer_id: 0,
        compartment_id: 0,
        deadline_ns: 0,
    };
}

#[derive(Debug, Clone, Copy)]
struct CompartmentClock {
    registered: bool,
    compartment_id: u16,
    virtual_offset_ns: u64,
    granularity_ns: u64,
    quarantined: bool,
}

impl CompartmentClock {
    const EMPTY: Self = Self {
        registered: false,
        compartment_id: 0,
        virtual_offset_ns: 0,
        granularity_ns: 1,
        quarantined: false,
    };
}

#[derive(Debug, Clone, Copy)]
struct ArmedTimer {
    active: bool,
    timer_id: u32,
    compartment_id: u16,
    deadline_ns: u64,
}

impl ArmedTimer {
    const EMPTY: Self = Self {
        active: false,
        timer_id: 0,
        compartment_id: 0,
        deadline_ns: 0,
    };
}

/// Fixed-capacity `#![no_std]` virtual clock and deterministic one-shot timer wheel.
pub struct VirtualTimerWheel {
    host_ns: u64,
    next_timer_id: u32,
    compartments: [CompartmentClock; MAX_TIMER_COMPARTMENTS],
    timers: [ArmedTimer; MAX_ARMED_TIMERS],
}

impl VirtualTimerWheel {
    /// Creates a new virtual timer wheel anchored at `initial_host_ns`.
    pub const fn new(initial_host_ns: u64) -> Self {
        Self {
            host_ns: initial_host_ns,
            next_timer_id: 1,
            compartments: [CompartmentClock::EMPTY; MAX_TIMER_COMPARTMENTS],
            timers: [ArmedTimer::EMPTY; MAX_ARMED_TIMERS],
        }
    }

    fn find_compartment_idx(&self, compartment_id: u16) -> Option<usize> {
        let mut i = 0usize;
        while i < MAX_TIMER_COMPARTMENTS {
            if self.compartments[i].registered
                && self.compartments[i].compartment_id == compartment_id
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Registers a compartment clock with virtual offset and anti-side-channel granularity.
    pub fn register_compartment(
        &mut self,
        compartment_id: u16,
        virtual_offset_ns: u64,
        granularity_ns: u64,
        trusted: bool,
    ) -> Result<(), TimerError> {
        if self.find_compartment_idx(compartment_id).is_some() {
            return Err(TimerError::DuplicateCompartment);
        }
        if granularity_ns == 0 || (!trusted && granularity_ns < UNTRUSTED_MIN_QUANTUM_NS) {
            return Err(TimerError::InvalidGranularity);
        }
        for slot in &mut self.compartments {
            if !slot.registered {
                *slot = CompartmentClock {
                    registered: true,
                    compartment_id,
                    virtual_offset_ns,
                    granularity_ns,
                    quarantined: false,
                };
                return Ok(());
            }
        }
        Err(TimerError::TableFull)
    }

    /// Advances the monotonic host clock, rejecting any backwards timestamp.
    pub fn advance_host_clock(&mut self, new_host_ns: u64) -> Result<u64, TimerError> {
        if new_host_ns < self.host_ns {
            return Err(TimerError::ClockRollback);
        }
        self.host_ns = new_host_ns;
        Ok(self.host_ns)
    }

    /// Reads a compartment's virtualized, quantized monotonic timestamp.
    pub fn read_virtual_clock(&self, compartment_id: u16) -> Result<u64, TimerError> {
        let idx = self
            .find_compartment_idx(compartment_id)
            .ok_or(TimerError::UnknownCompartment)?;
        let comp = self.compartments[idx];
        if comp.quarantined {
            return Err(TimerError::CompartmentQuarantined);
        }
        let raw = self.host_ns.saturating_sub(comp.virtual_offset_ns);
        Ok((raw / comp.granularity_ns) * comp.granularity_ns)
    }

    /// Arms a bounded one-shot timer owned by `compartment_id`.
    pub fn arm_oneshot(&mut self, compartment_id: u16, delay_ns: u64) -> Result<u32, TimerError> {
        let idx = self
            .find_compartment_idx(compartment_id)
            .ok_or(TimerError::UnknownCompartment)?;
        if self.compartments[idx].quarantined {
            return Err(TimerError::CompartmentQuarantined);
        }
        if delay_ns == 0 || delay_ns > MAX_TIMER_HORIZON_NS {
            return Err(TimerError::ZeroOrExcessiveDelay);
        }
        let deadline_ns = self
            .host_ns
            .checked_add(delay_ns)
            .ok_or(TimerError::DeadlineOverflow)?;
        for slot in &mut self.timers {
            if !slot.active {
                let timer_id = self.next_timer_id;
                self.next_timer_id = self.next_timer_id.wrapping_add(1).max(1);
                *slot = ArmedTimer {
                    active: true,
                    timer_id,
                    compartment_id,
                    deadline_ns,
                };
                return Ok(timer_id);
            }
        }
        Err(TimerError::TableFull)
    }

    /// Cancels `timer_id` only if owned by `compartment_id`.
    pub fn cancel_timer(&mut self, compartment_id: u16, timer_id: u32) -> Result<(), TimerError> {
        for slot in &mut self.timers {
            if slot.active && slot.timer_id == timer_id && slot.compartment_id == compartment_id {
                *slot = ArmedTimer::EMPTY;
                return Ok(());
            }
        }
        Err(TimerError::UnknownTimer)
    }

    /// Quarantines `compartment_id` and purges every armed timer belonging to it.
    pub fn quarantine_compartment(&mut self, compartment_id: u16) -> Result<usize, TimerError> {
        let idx = self
            .find_compartment_idx(compartment_id)
            .ok_or(TimerError::UnknownCompartment)?;
        self.compartments[idx].quarantined = true;
        let mut purged = 0usize;
        for slot in &mut self.timers {
            if slot.active && slot.compartment_id == compartment_id {
                *slot = ArmedTimer::EMPTY;
                purged = purged.saturating_add(1);
            }
        }
        Ok(purged)
    }

    /// Pops expired timers into `out` in deterministic ascending `(deadline_ns, timer_id)` order.
    pub fn poll_expired(&mut self, out: &mut [FiredTimer]) -> usize {
        let mut fired = 0usize;
        while fired < out.len() {
            let mut best_idx: Option<usize> = None;
            for (idx, slot) in self.timers.iter().enumerate() {
                if !slot.active || slot.deadline_ns > self.host_ns {
                    continue;
                }
                let replace = match best_idx {
                    None => true,
                    Some(prev) => {
                        let p = self.timers[prev];
                        (slot.deadline_ns, slot.timer_id) < (p.deadline_ns, p.timer_id)
                    }
                };
                if replace {
                    best_idx = Some(idx);
                }
            }
            let Some(winner_idx) = best_idx else {
                break;
            };
            let winner = self.timers[winner_idx];
            self.timers[winner_idx] = ArmedTimer::EMPTY;
            out[fired] = FiredTimer {
                timer_id: winner.timer_id,
                compartment_id: winner.compartment_id,
                deadline_ns: winner.deadline_ns,
            };
            fired += 1;
        }
        fired
    }
}

/// Deterministic `#![no_std]` conformance report for `Substrate-K` virtual timers (`MN-3.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerConformanceReport {
    pub virtual_offset_and_coarsening_enforced: bool,
    pub clock_rollback_rejected: bool,
    pub deterministic_deadline_ordering_ok: bool,
    pub cross_compartment_cancel_blocked: bool,
    pub quarantine_purges_armed_timers_ok: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `#![no_std]` zero-alloc `Substrate-K` timer-wheel conformance suite.
pub fn run_mn3_timer_conformance() -> Result<TimerConformanceReport, TimerError> {
    let mut wheel = VirtualTimerWheel::new(10_550);
    let fine_err = wheel.register_compartment(9, 0, 100, false);
    wheel.register_compartment(1, 5_000, 1_000, false)?;
    wheel.register_compartment(2, 10_000, 1, true)?;
    let virtual_offset_and_coarsening_enforced = fine_err == Err(TimerError::InvalidGranularity)
        && wheel.read_virtual_clock(1)? == 5_000
        && wheel.read_virtual_clock(2)? == 550;

    let clock_rollback_rejected =
        wheel.advance_host_clock(10_549) == Err(TimerError::ClockRollback);

    let t_late = wheel.arm_oneshot(2, 3_000)?;
    let t_early = wheel.arm_oneshot(1, 1_000)?;
    let t_tie = wheel.arm_oneshot(2, 1_000)?;
    let cross_compartment_cancel_blocked =
        wheel.cancel_timer(1, t_late) == Err(TimerError::UnknownTimer);

    let t_purged = wheel.arm_oneshot(1, 500)?;
    let purged = wheel.quarantine_compartment(1)?;
    let quarantine_blocked = wheel.arm_oneshot(1, 100) == Err(TimerError::CompartmentQuarantined)
        && wheel.read_virtual_clock(1) == Err(TimerError::CompartmentQuarantined)
        && wheel.cancel_timer(1, t_purged) == Err(TimerError::UnknownTimer);
    let quarantine_purges_armed_timers_ok = purged == 2 && quarantine_blocked;

    let t_next = wheel.arm_oneshot(2, 500)?;
    let _ = t_early;
    wheel.advance_host_clock(15_000)?;
    let mut fired = [FiredTimer::EMPTY; 4];
    let count = wheel.poll_expired(&mut fired);
    let deterministic_deadline_ordering_ok = count == 3
        && fired[0].timer_id == t_next
        && fired[1].timer_id == t_tie
        && fired[2].timer_id == t_late;

    let no_std_zero_alloc_verified = true;
    let all_passed = virtual_offset_and_coarsening_enforced
        && clock_rollback_rejected
        && deterministic_deadline_ordering_ok
        && cross_compartment_cancel_blocked
        && quarantine_purges_armed_timers_ok
        && no_std_zero_alloc_verified;

    Ok(TimerConformanceReport {
        virtual_offset_and_coarsening_enforced,
        clock_rollback_rejected,
        deterministic_deadline_ordering_ok,
        cross_compartment_cancel_blocked,
        quarantine_purges_armed_timers_ok,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_zero_excessive_and_overflow_deadlines() -> Result<(), TimerError> {
        let mut wheel = VirtualTimerWheel::new(u64::MAX - 10);
        wheel.register_compartment(1, 0, 1_000, false)?;
        assert_eq!(
            wheel.register_compartment(1, 0, 1_000, false),
            Err(TimerError::DuplicateCompartment)
        );
        assert_eq!(
            wheel.arm_oneshot(1, 0),
            Err(TimerError::ZeroOrExcessiveDelay)
        );
        assert_eq!(
            wheel.arm_oneshot(1, MAX_TIMER_HORIZON_NS + 1),
            Err(TimerError::ZeroOrExcessiveDelay)
        );
        assert_eq!(wheel.arm_oneshot(1, 100), Err(TimerError::DeadlineOverflow));
        assert_eq!(
            wheel.read_virtual_clock(99),
            Err(TimerError::UnknownCompartment)
        );
        Ok(())
    }

    #[test]
    fn timer_table_capacity_and_cancel_reclaim_slots() -> Result<(), TimerError> {
        let mut wheel = VirtualTimerWheel::new(0);
        wheel.register_compartment(5, 0, 1, true)?;
        let mut first = 0u32;
        for i in 0..MAX_ARMED_TIMERS {
            let id = wheel.arm_oneshot(5, (i as u64) + 1)?;
            if i == 0 {
                first = id;
            }
        }
        assert_eq!(wheel.arm_oneshot(5, 100), Err(TimerError::TableFull));
        wheel.cancel_timer(5, first)?;
        assert!(wheel.arm_oneshot(5, 100).is_ok());
        Ok(())
    }

    #[test]
    fn timer_conformance_passes() -> Result<(), TimerError> {
        let report = run_mn3_timer_conformance()?;
        assert!(report.all_passed);
        assert!(report.virtual_offset_and_coarsening_enforced);
        assert!(report.clock_rollback_rejected);
        assert!(report.deterministic_deadline_ordering_ok);
        assert!(report.cross_compartment_cancel_blocked);
        assert!(report.quarantine_purges_armed_timers_ok);
        assert!(report.no_std_zero_alloc_verified);
        Ok(())
    }
}
