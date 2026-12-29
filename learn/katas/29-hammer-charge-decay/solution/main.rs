//! Kata 29: Step Hammer Charge Decay (solution).

/// Advance hammer charge timer by `dt_ticks` without underflow.
/// Return `(0, true)` when charge expires, else `(rem_ticks - dt_ticks, false)`.
pub fn step_hammer_charge(rem_ticks: u32, dt_ticks: u32) -> (u32, bool) {
    if rem_ticks == 0 || dt_ticks >= rem_ticks {
        (0, true)
    } else {
        (rem_ticks - dt_ticks, false)
    }
}

#[test]
fn steps_hammer_charge_ticks() {
    assert_eq!(step_hammer_charge(100, 35), (65, false));
    assert_eq!(step_hammer_charge(35, 35), (0, true));
    assert_eq!(step_hammer_charge(10, 50), (0, true));
    assert_eq!(step_hammer_charge(0, 5), (0, true));
}
