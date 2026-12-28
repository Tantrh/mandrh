pub fn safe_tile_count(blocked: &[bool], danger: &[bool]) -> usize {
    blocked
        .iter()
        .zip(danger.iter())
        .filter(|(b, d)| !**b && !**d)
        .count()
}

#[test]
fn counts_unblocked_tiles_outside_blast_danger() {
    let blocked = [false, true, false, false, false, true];
    let danger = [false, false, true, false, false, false];
    assert_eq!(safe_tile_count(&blocked, &danger), 3);
    assert_eq!(safe_tile_count(&[true, false], &[false, true]), 0);
}
