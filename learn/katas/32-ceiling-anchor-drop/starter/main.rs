pub fn count_unanchored_orbs(cols: usize, rows: usize, occupied: &[bool]) -> usize {
    let _ = (cols, rows, occupied);
    0
}

#[cfg(test)]
mod tests {
    use super::count_unanchored_orbs;

    #[test]
    fn counts_detached_floating_orbs() {
        let grid = [
            true,  false, true,  false,
            true,  false, false, false,
            false, true,  false, true,
        ];
        assert_eq!(count_unanchored_orbs(4, 3, &grid), 2);
        assert_eq!(count_unanchored_orbs(0, 3, &grid), 0);
        assert_eq!(count_unanchored_orbs(3, 3, &grid), 0);
    }
}
