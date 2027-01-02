/// Scores a cleared Summit Peg board with par bonus and undo penalty.
/// Returns `0` when `pegs_left != 1`, else `400 + 50 * par.saturating_sub(moves) - (100 if undo_used)`.
pub fn score_peg_clear(pegs_left: u32, moves: u32, par: u32, undo_used: bool) -> u32 {
    if pegs_left != 1 {
        return 0;
    }
    let bonus = par.saturating_sub(moves).saturating_mul(50);
    let penalty = if undo_used { 100 } else { 0 };
    400u32.saturating_add(bonus).saturating_sub(penalty)
}

#[cfg(test)]
mod tests {
    use super::score_peg_clear;

    #[test]
    fn scores_peg_board_clear_with_par_and_undo_penalty() {
        assert_eq!(score_peg_clear(2, 3, 3, false), 0);
        assert_eq!(score_peg_clear(0, 3, 3, false), 0);
        assert_eq!(score_peg_clear(1, 3, 3, false), 400);
        assert_eq!(score_peg_clear(1, 1, 3, false), 500);
        assert_eq!(score_peg_clear(1, 3, 3, true), 300);
        assert_eq!(score_peg_clear(1, 10, 3, true), 300);
    }
}

fn main() {}
