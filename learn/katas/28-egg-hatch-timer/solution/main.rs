pub fn step_egg_hatch(remaining_ms: u32, dt_ms: u32) -> (u32, bool) {
    if remaining_ms == 0 || dt_ms >= remaining_ms {
        (0, true)
    } else {
        (remaining_ms - dt_ms, false)
    }
}

#[test]
fn steps_egg_hatch_timer_safely() {
    assert_eq!(step_egg_hatch(0, 100), (0, true));
    assert_eq!(step_egg_hatch(1_500, 400), (1_100, false));
    assert_eq!(step_egg_hatch(500, 500), (0, true));
    assert_eq!(step_egg_hatch(200, 999), (0, true));
}
