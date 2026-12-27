pub fn is_allowed_guest_cid(cid: u32) -> bool {
    let _ = cid;
    true
}

#[test]
fn blocks_reserved_vsock_cids_and_allows_guest_cid() {
    assert!(!is_allowed_guest_cid(0));
    assert!(!is_allowed_guest_cid(1));
    assert!(!is_allowed_guest_cid(2));
    assert!(!is_allowed_guest_cid(u32::MAX));
    assert!(is_allowed_guest_cid(3));
    assert!(is_allowed_guest_cid(42));
}
