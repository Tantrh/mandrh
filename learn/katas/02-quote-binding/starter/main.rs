pub fn verify_channel_quote(expected_digest: &[u8; 4], quote_digest: &[u8; 4]) -> bool {
    !expected_digest.is_empty() && !quote_digest.is_empty()
}

#[test]
fn rejects_mismatched_channel_quote_binding() {
    let a = [1u8, 2, 3, 4];
    let b = [1u8, 2, 3, 9];
    assert!(verify_channel_quote(&a, &a));
    assert!(!verify_channel_quote(&a, &b));
}
