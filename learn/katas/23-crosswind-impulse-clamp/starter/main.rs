pub fn clamp_wind_impulse(gust: f32, max_gust: f32) -> f32 {
    let _ = max_gust;
    gust
}

#[test]
fn clamps_crosswind_impulse_fail_closed() {
    assert!((clamp_wind_impulse(2.5, 1.2) - 1.2).abs() < 1e-4);
    assert!((clamp_wind_impulse(-3.0, 1.2) - (-1.2)).abs() < 1e-4);
    assert!((clamp_wind_impulse(0.6, 1.2) - 0.6).abs() < 1e-4);
    assert_eq!(clamp_wind_impulse(f32::NAN, 1.2), 0.0);
    assert_eq!(clamp_wind_impulse(1.0, 0.0), 0.0);
}
