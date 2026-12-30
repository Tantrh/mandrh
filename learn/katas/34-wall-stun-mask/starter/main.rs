pub fn stunned_wall_drones(
    cols: usize,
    rows: usize,
    drones: &[(usize, usize)],
    edge: u8,
) -> usize {
    let _ = (cols, rows, drones, edge);
    0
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
