pub fn weakest_live_city(hp: &[u8]) -> Option<usize> {
    let _ = hp;
    None
}

#[test]
fn picks_weakest_nonzero_city_with_low_index_tiebreak() {
    assert_eq!(weakest_live_city(&[0, 50, 20, 20]), Some(2));
    assert_eq!(weakest_live_city(&[10, 40, 0]), Some(0));
    assert_eq!(weakest_live_city(&[0, 0, 0]), None);
    assert_eq!(weakest_live_city(&[]), None);
}
