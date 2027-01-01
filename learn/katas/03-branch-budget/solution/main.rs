pub fn budget_valid(max_branches: u8, pixman_ram_mib: u16) -> bool {
    max_branches > 0 && max_branches <= 4 && pixman_ram_mib > 0 && pixman_ram_mib <= 256
}

#[test]
fn enforces_16gib_branch_and_pixman_caps() {
    assert!(budget_valid(1, 256));
    assert!(budget_valid(4, 256));
    assert!(!budget_valid(0, 256));
    assert!(!budget_valid(5, 256));
    assert!(!budget_valid(4, 257));
}
