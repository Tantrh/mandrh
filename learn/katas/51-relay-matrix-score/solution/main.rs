/// Scores a cleared 5x5 relay matrix sector using saturating arithmetic.
/// Returns `0` if `lit_remaining > 0`, else `400` + `50` under `par` - `100` if `undo_used`.
pub fn relay_matrix_score(lit_remaining: u32, moves: u32, par: u32, undo_used: bool) -> u32 {
    if lit_remaining > 0 {
        return 0;
    }
    let penalty = if undo_used { 100 } else { 0 };
    400u32
        .saturating_add(par.saturating_sub(moves).saturating_mul(50))
        .saturating_sub(penalty)
}

#[cfg(test)]
mod tests {
    use super::relay_matrix_score;

    #[test]
    fn scores_cleared_relay_matrix_with_par_and_undo_penalty() {
        assert_eq!(relay_matrix_score(1, 3, 5, false), 0);
        assert_eq!(relay_matrix_score(0, 3, 5, false), 500);
        assert_eq!(relay_matrix_score(0, 3, 5, true), 400);
        assert_eq!(relay_matrix_score(0, 9, 5, false), 400);
        assert_eq!(relay_matrix_score(0, 0, u32::MAX, false), u32::MAX);
    }
}

fn main() {}
