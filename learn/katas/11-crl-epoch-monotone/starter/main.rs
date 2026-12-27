pub fn accept_crl_epoch(current_epoch: u64, new_epoch: u64) -> bool {
    new_epoch >= current_epoch
}

#[test]
fn rejects_replayed_or_regressed_crl_epochs() {
    assert!(accept_crl_epoch(4, 5));
    assert!(!accept_crl_epoch(4, 4));
    assert!(!accept_crl_epoch(4, 3));
}
