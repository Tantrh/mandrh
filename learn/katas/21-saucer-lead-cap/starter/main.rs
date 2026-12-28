pub fn cap_saucer_lead(delta: i32, vel: i32, max_lead: i32) -> i32 {
    let _ = (vel, max_lead);
    delta
}

#[test]
fn caps_saucer_lead_offset_fail_closed() {
    assert_eq!(cap_saucer_lead(10, 6, 4), 14);
    assert_eq!(cap_saucer_lead(10, -8, 4), 6);
    assert_eq!(cap_saucer_lead(10, 2, -1), 10);
}
