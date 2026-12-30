/// Drop all free pills (`val == 2`) downward through empty cells (`0`) while pinned
/// viruses (`1`) stay fixed. Return total cells fallen across all columns, or `0`
/// if `cols == 0` or `cols * rows != grid.len()`.
pub fn settle_column_drops(grid: &mut [u8], cols: usize, rows: usize) -> usize {
    if cols == 0 || cols.checked_mul(rows) != Some(grid.len()) {
        return 0;
    }
    let mut drops = 0usize;
    for x in 0..cols {
        for y in (0..rows.saturating_sub(1)).rev() {
            if grid[y * cols + x] == 2 {
                let mut ny = y;
                while ny + 1 < rows && grid[(ny + 1) * cols + x] == 0 {
                    ny += 1;
                }
                if ny > y {
                    grid[ny * cols + x] = 2;
                    grid[y * cols + x] = 0;
                    drops += ny - y;
                }
            }
        }
    }
    drops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_pill_gravity_drop_distance() {
        let mut g = [
            2, 2,
            0, 1,
            0, 0,
            0, 0,
        ];
        assert_eq!(settle_column_drops(&mut g, 2, 4), 3);
        assert_eq!(g, [0, 2, 0, 1, 0, 0, 2, 0]);
        assert_eq!(settle_column_drops(&mut g, 0, 4), 0);
        assert_eq!(settle_column_drops(&mut g, 2, 3), 0);
    }
}
