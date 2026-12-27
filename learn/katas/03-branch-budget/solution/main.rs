pub fn budget_valid(max_branches: u8, pixman_ram_mib: u16) -> bool {
    max_branches > 0 && max_branches <= 4 && pixman_ram_mib > 0 && pixman_ram_mib <= 64
}

#[test]
fn enforces_16gib_branch_and_pixman_caps() {
    assert!(budget_valid(4, 64));
    assert!(!budget_valid(0, 64));
    assert!(!budget_valid(5, 64));
    assert!(!budget_valid(4, 128));
}
