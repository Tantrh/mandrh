/// Scores a locked 6x6 optical beam receptor using saturating arithmetic.
/// Returns `0` if `!target_hit`, else `400` + `50` under `par` - `100` if `undo_used`.
pub fn beam_receptor_score(target_hit: bool, moves: u32, par: u32, undo_used: bool) -> u32 {
    if !target_hit {
        return 0;
    }
    let penalty = if undo_used { 100 } else { 0 };
    400u32
        .saturating_add(par.saturating_sub(moves).saturating_mul(50))
        .saturating_sub(penalty)
}

#[cfg(test)]
mod tests {
    use super::beam_receptor_score;

    #[test]
    fn scores_beam_receptor_with_par_and_undo_penalty() {
        assert_eq!(beam_receptor_score(false, 2, 5, false), 0);
        assert_eq!(beam_receptor_score(true, 3, 5, false), 500);
        assert_eq!(beam_receptor_score(true, 3, 5, true), 400);
        assert_eq!(beam_receptor_score(true, 9, 5, false), 400);
        assert_eq!(beam_receptor_score(true, 0, u32::MAX, false), u32::MAX);
    }
}

fn main() {}
