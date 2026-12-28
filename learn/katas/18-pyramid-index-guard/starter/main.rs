pub fn pyramid_index(row: usize, col: usize, rows: usize) -> Option<usize> {
    let _ = rows;
    Some(row * (row + 1) / 2 + col)
}

#[test]
fn computes_pyramid_tile_index() {
    assert_eq!(pyramid_index(0, 0, 7), Some(0));
    assert_eq!(pyramid_index(6, 6, 7), Some(27));
    assert_eq!(pyramid_index(3, 4, 7), None);
    assert_eq!(pyramid_index(7, 0, 7), None);
    assert_eq!(pyramid_index(usize::MAX, 0, usize::MAX), None);
}
