pub fn weakest_live_city(hp: &[u8]) -> Option<usize> {
    let mut best: Option<(usize, u8)> = None;
    for (i, &val) in hp.iter().enumerate() {
        if val == 0 {
            continue;
        }
        if best.is_none_or(|(_, bv)| val < bv) {
            best = Some((i, val));
        }
    }
    best.map(|(i, _)| i)
}

#[test]
fn picks_weakest_nonzero_city_with_low_index_tiebreak() {
    assert_eq!(weakest_live_city(&[0, 50, 20, 20]), Some(2));
    assert_eq!(weakest_live_city(&[10, 40, 0]), Some(0));
    assert_eq!(weakest_live_city(&[0, 0, 0]), None);
    assert_eq!(weakest_live_city(&[]), None);
}
