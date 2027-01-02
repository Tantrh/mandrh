/// Scores a cleared Summit Pair matrix with par bonus and undo penalty.
/// Returns `0` when `matched < total`, else `400 + 50 * par.saturating_sub(moves) - (100 if undo_used)`.
pub fn score_pair_matrix(matched: u32, total: u32, moves: u32, par: u32, undo_used: bool) -> u32 {
    if matched < total {
        return 0;
    }
    let bonus = par.saturating_sub(moves).saturating_mul(50);
    let penalty = if undo_used { 100 } else { 0 };
    400u32.saturating_add(bonus).saturating_sub(penalty)
}

#[cfg(test)]
mod tests {
    use super::score_pair_matrix;

    #[test]
    fn scores_pair_matrix_with_par_and_undo_penalty() {
        assert_eq!(score_pair_matrix(5, 6, 9, 9, false), 0);
        assert_eq!(score_pair_matrix(6, 6, 9, 9, false), 400);
        assert_eq!(score_pair_matrix(6, 6, 7, 9, false), 500);
        assert_eq!(score_pair_matrix(6, 6, 9, 9, true), 300);
        assert_eq!(score_pair_matrix(6, 6, 20, 9, true), 300);
    }
}

fn main() {}
