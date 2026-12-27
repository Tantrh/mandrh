pub fn can_reuse_kv_prefix(
    prefix_label: u8,
    branch_label: u8,
    prefix_lineage: u64,
    branch_lineage: u64,
    prefix_epoch: u64,
    current_epoch: u64,
) -> bool {
    prefix_label <= branch_label
        && prefix_lineage == branch_lineage
        && prefix_epoch == current_epoch
}

#[test]
fn enforces_kv_ifc_lattice_and_lineage_isolation() {
    assert!(can_reuse_kv_prefix(0, 3, 10, 10, 1, 1));
    assert!(can_reuse_kv_prefix(2, 2, 10, 10, 1, 1));
    assert!(!can_reuse_kv_prefix(3, 0, 10, 10, 1, 1));
    assert!(!can_reuse_kv_prefix(0, 3, 10, 11, 1, 1));
    assert!(!can_reuse_kv_prefix(0, 3, 10, 10, 1, 2));
}
