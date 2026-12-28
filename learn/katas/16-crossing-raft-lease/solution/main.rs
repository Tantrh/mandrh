pub fn on_raft_span(px: i32, raft_x: i32, half_w: i32) -> bool {
    half_w > 0 && px.checked_sub(raft_x).is_some_and(|d| d.abs() <= half_w)
}

#[test]
fn validates_river_raft_lease_bounds() {
    assert!(on_raft_span(10, 12, 3));
    assert!(!on_raft_span(10, 16, 3));
    assert!(!on_raft_span(10, 10, 0));
    assert!(!on_raft_span(i32::MAX, i32::MIN, 5));
}
