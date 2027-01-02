/// Scores a completed Summit Sort Tower of Hanoi run with par bonus and undo penalty.
/// Returns `0` when `!solved`, else `400 + 40 * par.saturating_sub(moves) - (100 if undo_used)`.
pub fn score_tower_sort(solved: bool, moves: u32, par: u32, undo_used: bool) -> u32 {
    if !solved {
        return 0;
    }
    let bonus = par.saturating_sub(moves).saturating_mul(40);
    let penalty = if undo_used { 100 } else { 0 };
    400u32.saturating_add(bonus).saturating_sub(penalty)
}

#[cfg(test)]
mod tests {
    use super::score_tower_sort;

    #[test]
    fn scores_tower_sort_with_par_and_undo_penalty() {
        assert_eq!(score_tower_sort(false, 7, 7, false), 0);
        assert_eq!(score_tower_sort(true, 7, 7, false), 400);
        assert_eq!(score_tower_sort(true, 5, 7, false), 480);
        assert_eq!(score_tower_sort(true, 7, 7, true), 300);
        assert_eq!(score_tower_sort(true, 20, 7, true), 300);
    }
}

fn main() {}
