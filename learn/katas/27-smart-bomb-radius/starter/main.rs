pub fn in_smart_bomb(dx_m: i32, half_view_m: i32) -> bool {
    let _ = (dx_m, half_view_m);
    false
}

#[test]
fn checks_smart_bomb_radius_without_overflow() {
    assert!(!in_smart_bomb(0, 0));
    assert!(!in_smart_bomb(0, -10));
    assert!(in_smart_bomb(0, 12));
    assert!(in_smart_bomb(12, 12));
    assert!(in_smart_bomb(-12, 12));
    assert!(!in_smart_bomb(13, 12));
    assert!(!in_smart_bomb(-13, 12));
    assert!(!in_smart_bomb(i32::MIN, 12));
}
