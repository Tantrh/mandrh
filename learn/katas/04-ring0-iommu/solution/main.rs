pub fn dma_window_allowed(
    existing_base: u64,
    existing_len: u64,
    new_base: u64,
    new_len: u64,
    unprivileged: bool,
) -> bool {
    if !unprivileged || existing_len == 0 || new_len == 0 {
        return false;
    }
    let Some(existing_end) = existing_base.checked_add(existing_len) else {
        return false;
    };
    let Some(new_end) = new_base.checked_add(new_len) else {
        return false;
    };
    !(new_base < existing_end && existing_base < new_end)
}

#[test]
fn enforces_disjoint_unprivileged_dma_windows() {
    assert!(dma_window_allowed(0x1000, 0x1000, 0x2000, 0x1000, true));
    assert!(!dma_window_allowed(0x1000, 0x1000, 0x2000, 0x1000, false));
    assert!(!dma_window_allowed(0x1000, 0x1000, 0x2000, 0, true));
    assert!(!dma_window_allowed(0x1000, 0x1000, 0x1800, 0x1000, true));
    assert!(!dma_window_allowed(0x1000, 0x1000, u64::MAX - 8, 64, true));
}
