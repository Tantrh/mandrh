pub fn count_reachable_open(w: usize, h: usize, blocked: &[bool], start: (usize, usize)) -> usize {
    if w == 0 || h == 0 || w.checked_mul(h) != Some(blocked.len()) {
        return 0;
    }
    let (sx, sy) = start;
    if sx >= w || sy >= h || blocked[sy * w + sx] {
        return 0;
    }
    let mut seen = vec![false; blocked.len()];
    let mut stack = vec![(sx, sy)];
    seen[sy * w + sx] = true;
    let mut count = 0usize;
    while let Some((x, y)) = stack.pop() {
        count += 1;
        for (nx, ny) in [
            (x.wrapping_sub(1), y),
            (x + 1, y),
            (x, y.wrapping_sub(1)),
            (x, y + 1),
        ] {
            if nx < w && ny < h {
                let idx = ny * w + nx;
                if !seen[idx] && !blocked[idx] {
                    seen[idx] = true;
                    stack.push((nx, ny));
                }
            }
        }
    }
    count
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
