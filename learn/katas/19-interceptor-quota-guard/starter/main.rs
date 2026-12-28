pub fn allow_fire(active: usize, cap: usize, cooldown_ms: u32) -> bool {
    let _ = (active, cap, cooldown_ms);
    true
}

#[test]
fn enforces_interceptor_cap_and_cooldown() {
    assert!(allow_fire(0, 6, 0));
    assert!(allow_fire(5, 6, 0));
    assert!(!allow_fire(6, 6, 0));
    assert!(!allow_fire(2, 6, 120));
}
