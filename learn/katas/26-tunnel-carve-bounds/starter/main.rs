pub fn carve_cell(col: i32, row: i32, cols: usize, rows: usize) -> Option<usize> {
    let _ = (col, row, cols, rows);
    None
}

#[test]
fn indexes_carved_tunnel_cell_fail_closed() {
    assert_eq!(carve_cell(0, 0, 13, 14), Some(0));
    assert_eq!(carve_cell(3, 2, 13, 14), Some(29));
    assert_eq!(carve_cell(-1, 2, 13, 14), None);
    assert_eq!(carve_cell(3, -1, 13, 14), None);
    assert_eq!(carve_cell(13, 0, 13, 14), None);
    assert_eq!(carve_cell(0, 14, 13, 14), None);
}
