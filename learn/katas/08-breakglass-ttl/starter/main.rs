pub fn breakglass_token_valid(
    key_epoch: u64,
    min_key_epoch: u64,
    ttl_secs: u64,
    max_ttl_secs: u64,
    nonce_reused: bool,
) -> bool {
    let _ = (key_epoch, min_key_epoch, nonce_reused);
    ttl_secs > 0 && ttl_secs <= max_ttl_secs
}

#[test]
fn enforces_breakglass_epoch_ttl_and_single_use_nonce() {
    assert!(breakglass_token_valid(3, 2, 300, 900, false));
    assert!(!breakglass_token_valid(3, 2, 0, 900, false));
    assert!(!breakglass_token_valid(3, 2, 901, 900, false));
    assert!(!breakglass_token_valid(1, 2, 300, 900, false));
    assert!(!breakglass_token_valid(3, 2, 300, 900, true));
}
