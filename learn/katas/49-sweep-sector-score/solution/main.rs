/// Scores a sweep sector from safe cells revealed, flagged mines, and false flags.
pub fn sweep_sector_score(safe_revealed: u32, flagged_mines: u32, false_flags: u32) -> u32 {
    safe_revealed
        .saturating_mul(50)
        .saturating_add(flagged_mines.saturating_mul(150))
        .saturating_sub(false_flags.saturating_mul(100))
}

#[cfg(test)]
mod tests {
    use super::sweep_sector_score;

    #[test]
    fn scores_sweep_sector_safe_cells_and_flags() {
        assert_eq!(sweep_sector_score(0, 0, 0), 0);
        assert_eq!(sweep_sector_score(10, 3, 1), 850);
        assert_eq!(sweep_sector_score(1, 0, 4), 0);
        assert_eq!(sweep_sector_score(u32::MAX, 5, 0), u32::MAX);
    }
}

fn main() {}
