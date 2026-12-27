pub fn verify_tpm_replay(events: &[u64], expected_pcr: u64) -> bool {
    if events.is_empty() {
        return false;
    }
    let got = events
        .iter()
        .fold(0u64, |acc, &e| acc.wrapping_mul(31) ^ e);
    got == expected_pcr
}

#[test]
fn verifies_tpm_event_log_digest_chain_order() {
    let chain = [11u64, 23, 37];
    let pcr = chain
        .iter()
        .fold(0u64, |acc, &e| acc.wrapping_mul(31) ^ e);
    assert!(verify_tpm_replay(&chain, pcr));
    assert!(!verify_tpm_replay(&[23, 11, 37], pcr));
    assert!(!verify_tpm_replay(&[], 0));
}
