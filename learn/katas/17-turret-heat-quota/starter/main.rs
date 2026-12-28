pub fn allows_turret_burst(shots: u32, cost: u32, used: u32, cap: u32) -> bool {
    let _ = (shots, cost, used, cap);
    true
}

#[test]
fn enforces_turret_heat_quota() {
    assert!(allows_turret_burst(2, 15, 60, 100));
    assert!(!allows_turret_burst(3, 15, 60, 100));
    assert!(!allows_turret_burst(0, 15, 0, 100));
    assert!(!allows_turret_burst(u32::MAX, 2, 1, u32::MAX));
}
