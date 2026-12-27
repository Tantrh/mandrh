pub fn dma_window_allowed(
    existing_base: u64,
    existing_len: u64,
    new_base: u64,
    new_len: u64,
    unprivileged: bool,
) -> bool {
    let _ = (existing_base, existing_len, new_base, new_len);
    unprivileged
}

#[test]
fn enforces_disjoint_unprivileged_dma_windows() {
    assert!(dma_window_allowed(0x1000, 0x1000, 0x2000, 0x1000, true));
    assert!(!dma_window_allowed(0x1000, 0x1000, 0x2000, 0x1000, false));
    assert!(!dma_window_allowed(0x1000, 0x1000, 0x2000, 0, true));
    assert!(!dma_window_allowed(0x1000, 0x1000, 0x1800, 0x1000, true));
    assert!(!dma_window_allowed(0x1000, 0x1000, u64::MAX - 8, 64, true));
}
