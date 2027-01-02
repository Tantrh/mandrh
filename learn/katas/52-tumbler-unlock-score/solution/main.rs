/// Scores an unlocked 4-ring tumbler vault using saturating arithmetic.
/// Returns `0` if `aligned < 4`, else `400` + `50` under `par` - `100` if `undo_used`.
pub fn tumbler_unlock_score(aligned: u32, moves: u32, par: u32, undo_used: bool) -> u32 {
    if aligned < 4 {
        return 0;
    }
    let penalty = if undo_used { 100 } else { 0 };
    400u32
        .saturating_add(par.saturating_sub(moves).saturating_mul(50))
        .saturating_sub(penalty)
}

#[cfg(test)]
mod tests {
    use super::tumbler_unlock_score;

    #[test]
    fn scores_unlocked_tumbler_with_par_and_undo_penalty() {
        assert_eq!(tumbler_unlock_score(3, 2, 5, false), 0);
        assert_eq!(tumbler_unlock_score(4, 3, 5, false), 500);
        assert_eq!(tumbler_unlock_score(4, 3, 5, true), 400);
        assert_eq!(tumbler_unlock_score(4, 9, 5, false), 400);
        assert_eq!(tumbler_unlock_score(4, 0, u32::MAX, false), u32::MAX);
    }
}

fn main() {}
