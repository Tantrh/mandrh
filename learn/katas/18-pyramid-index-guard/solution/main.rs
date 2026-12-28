pub fn pyramid_index(row: usize, col: usize, rows: usize) -> Option<usize> {
    if row >= rows || col > row {
        return None;
    }
    row.checked_mul(row.checked_add(1)?)
        .map(|n| n / 2)?
        .checked_add(col)
}

#[test]
fn computes_pyramid_tile_index() {
    assert_eq!(pyramid_index(0, 0, 7), Some(0));
    assert_eq!(pyramid_index(6, 6, 7), Some(27));
    assert_eq!(pyramid_index(3, 4, 7), None);
    assert_eq!(pyramid_index(7, 0, 7), None);
    assert_eq!(pyramid_index(usize::MAX, 0, usize::MAX), None);
}
