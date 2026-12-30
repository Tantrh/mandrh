pub fn is_crush_hazard(
    cols: usize,
    rows: usize,
    falling: &[bool],
    mx: usize,
    my: usize,
) -> bool {
    if cols == 0
        || rows == 0
        || cols.checked_mul(rows) != Some(falling.len())
        || mx >= cols
        || my == 0
        || my >= rows
    {
        return false;
    }
    falling[(my - 1) * cols + mx]
}

#[cfg(test)]
mod tests {
    use super::is_crush_hazard;

    #[test]
    fn detects_falling_boulder_above_miner() {
        let falling = [
            false, false, true,  false,
            false, false, false, false,
            false, false, false, false,
        ];
        assert!(is_crush_hazard(4, 3, &falling, 2, 1));
        assert!(!is_crush_hazard(4, 3, &falling, 2, 0));
        assert!(!is_crush_hazard(4, 3, &falling, 1, 1));
        assert!(!is_crush_hazard(4, 3, &falling, 2, 2));
        assert!(!is_crush_hazard(0, 3, &falling, 2, 1));
    }
}
