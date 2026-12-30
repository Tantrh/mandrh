/// Advance a guard trapped in a brick pit by `dt_ms`.
/// Returns `(next_trapped_ms, respawn_top)`.
/// If `pit_closed` is true while `trapped_ms > 0`, the guard clears and respawns at the top.
pub fn guard_trap_step(trapped_ms: u32, dt_ms: u32, pit_closed: bool) -> (u32, bool) {
    if pit_closed && trapped_ms > 0 {
        (0, true)
    } else {
        (trapped_ms.saturating_sub(dt_ms), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_trapped_guard_and_pit_refill_respawn() {
        assert_eq!(guard_trap_step(2000, 500, false), (1500, false));
        assert_eq!(guard_trap_step(400, 500, false), (0, false));
        assert_eq!(guard_trap_step(1200, 100, true), (0, true));
        assert_eq!(guard_trap_step(0, 100, true), (0, false));
        assert_eq!(guard_trap_step(0, 250, false), (0, false));
    }
}
