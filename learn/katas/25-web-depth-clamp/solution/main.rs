pub fn advance_web_depth(depth: f32, speed: f32, dt: f32) -> Option<(f32, bool)> {
    if !depth.is_finite() || !speed.is_finite() || !dt.is_finite() || speed < 0.0 || dt < 0.0 {
        return None;
    }
    let next = (depth - speed * dt).clamp(0.0, 1.0);
    Some((next, next == 0.0))
}

#[test]
fn clamps_web_depth_and_flags_rim_arrival() {
    assert_eq!(advance_web_depth(0.5, 0.2, 1.0), Some((0.3, false)));
    assert_eq!(advance_web_depth(0.1, 0.5, 1.0), Some((0.0, true)));
    assert_eq!(advance_web_depth(1.4, 0.1, 0.0), Some((1.0, false)));
    assert_eq!(advance_web_depth(f32::NAN, 0.2, 1.0), None);
    assert_eq!(advance_web_depth(0.5, -0.1, 1.0), None);
    assert_eq!(advance_web_depth(0.5, 0.2, -1.0), None);
}
