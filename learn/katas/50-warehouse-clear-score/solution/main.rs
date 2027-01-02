/// Scores a completed warehouse floor using saturating arithmetic.
pub fn warehouse_clear_score(crates_docked: u32, undos_used: u32, stage: u32) -> u32 {
    if crates_docked == 0 {
        return 0;
    }
    crates_docked
        .saturating_mul(250)
        .saturating_add(stage.saturating_mul(150))
        .saturating_sub(undos_used.saturating_mul(100))
}

#[cfg(test)]
mod tests {
    use super::warehouse_clear_score;

    #[test]
    fn scores_warehouse_clear_with_stage_and_undo_penalty() {
        assert_eq!(warehouse_clear_score(0, 0, 1), 0);
        assert_eq!(warehouse_clear_score(3, 1, 2), 950);
        assert_eq!(warehouse_clear_score(1, 5, 1), 0);
        assert_eq!(warehouse_clear_score(u32::MAX, 0, 1), u32::MAX);
    }
}

fn main() {}
