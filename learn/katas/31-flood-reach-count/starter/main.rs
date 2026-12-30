pub fn count_reachable_open(w: usize, h: usize, blocked: &[bool], start: (usize, usize)) -> usize {
    let _ = (w, h, blocked, start);
    todo!("return count of open cells reachable from start via 4-way flood fill")
}

#[cfg(test)]
mod tests {
    use super::count_reachable_open;

    #[test]
    fn counts_connected_open_cells() {
        let blocked = [
            false, false, true, false,
            false, true,  true, false,
            false, false, true, false,
        ];
        assert_eq!(count_reachable_open(4, 3, &blocked, (0, 0)), 5);
        assert_eq!(count_reachable_open(4, 3, &blocked, (3, 0)), 3);
        assert_eq!(count_reachable_open(4, 3, &blocked, (2, 0)), 0);
        assert_eq!(count_reachable_open(4, 3, &blocked, (4, 0)), 0);
        assert_eq!(count_reachable_open(3, 3, &blocked, (0, 0)), 0);
    }
}
