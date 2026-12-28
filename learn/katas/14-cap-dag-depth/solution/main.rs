pub fn can_delegate_cap(parent_id: u32, child_id: u32, depth: u8, max_depth: u8) -> bool {
    parent_id != child_id && depth < max_depth
}

#[test]
fn rejects_cyclic_or_excessive_delegation_depth() {
    assert!(can_delegate_cap(1, 2, 0, 3));
    assert!(!can_delegate_cap(2, 2, 0, 3));
    assert!(!can_delegate_cap(1, 2, 3, 3));
    assert!(!can_delegate_cap(1, 2, 0, 0));
}
