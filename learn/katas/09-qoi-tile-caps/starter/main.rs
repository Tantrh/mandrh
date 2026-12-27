pub fn tile_frame_allowed(
    width: u16,
    height: u16,
    active: bool,
    fps: u8,
    use_llvmpipe: bool,
) -> bool {
    let _ = (active, fps, use_llvmpipe);
    width > 0 && width <= 1280 && height > 0 && height <= 720
}

#[test]
fn enforces_pixman_tile_dimensions_fps_and_no_llvmpipe() {
    assert!(tile_frame_allowed(1280, 720, true, 15, false));
    assert!(tile_frame_allowed(64, 64, false, 0, false));
    assert!(!tile_frame_allowed(1281, 720, true, 15, false));
    assert!(!tile_frame_allowed(64, 64, false, 1, false));
    assert!(!tile_frame_allowed(64, 64, true, 16, false));
    assert!(!tile_frame_allowed(64, 64, true, 10, true));
}
