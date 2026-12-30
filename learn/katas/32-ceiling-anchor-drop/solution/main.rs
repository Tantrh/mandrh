pub fn count_unanchored_orbs(cols: usize, rows: usize, occupied: &[bool]) -> usize {
    if cols == 0 || rows == 0 || cols.checked_mul(rows) != Some(occupied.len()) {
        return 0;
    }
    let mut anchored = vec![false; occupied.len()];
    let mut stack = Vec::new();
    for c in 0..cols {
        if occupied[c] {
            anchored[c] = true;
            stack.push((0usize, c));
        }
    }
    while let Some((r, c)) = stack.pop() {
        for (nr, nc) in [
            (r.wrapping_sub(1), c),
            (r + 1, c),
            (r, c.wrapping_sub(1)),
            (r, c + 1),
        ] {
            if nr < rows && nc < cols {
                let idx = nr * cols + nc;
                if occupied[idx] && !anchored[idx] {
                    anchored[idx] = true;
                    stack.push((nr, nc));
                }
            }
        }
    }
    occupied
        .iter()
        .zip(anchored.iter())
        .filter(|(occ, anc)| **occ && !**anc)
        .count()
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
