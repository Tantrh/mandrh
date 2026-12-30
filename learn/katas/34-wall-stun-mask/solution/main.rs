pub fn stunned_wall_drones(
    cols: usize,
    rows: usize,
    drones: &[(usize, usize)],
    edge: u8,
) -> usize {
    if cols == 0 || rows == 0 || edge > 3 {
        return 0;
    }
    drones
        .iter()
        .filter(|&&(x, y)| {
            x < cols
                && y < rows
                && match edge {
                    0 => y == 0,
                    1 => x == cols - 1,
                    2 => y == rows - 1,
                    _ => x == 0,
                }
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::stunned_wall_drones;

    #[test]
    fn counts_drones_on_shaken_arena_edge() {
        let drones = [(0, 2), (4, 0), (1, 0), (4, 3), (2, 2)];
        assert_eq!(stunned_wall_drones(5, 4, &drones, 0), 2);
        assert_eq!(stunned_wall_drones(5, 4, &drones, 1), 2);
        assert_eq!(stunned_wall_drones(5, 4, &drones, 2), 1);
        assert_eq!(stunned_wall_drones(5, 4, &drones, 3), 1);
        assert_eq!(stunned_wall_drones(0, 4, &drones, 0), 0);
        assert_eq!(stunned_wall_drones(5, 4, &drones, 4), 0);
    }
}
