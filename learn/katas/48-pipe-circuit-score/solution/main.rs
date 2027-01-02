/// Computes saturating pipe-circuit score from filled segments, cross bonuses, and leaks.
pub fn pipe_circuit_score(segments: u32, crosses: u32, leaks: u32) -> u32 {
    segments
        .saturating_mul(100)
        .saturating_add(crosses.saturating_mul(200))
        .saturating_sub(leaks.saturating_mul(150))
}

#[cfg(test)]
mod tests {
    use super::pipe_circuit_score;

    #[test]
    fn scores_pipe_circuit_segments_crosses_and_leaks() {
        assert_eq!(pipe_circuit_score(0, 0, 0), 0);
        assert_eq!(pipe_circuit_score(8, 2, 1), 1050);
        assert_eq!(pipe_circuit_score(1, 0, 5), 0);
        assert_eq!(pipe_circuit_score(u32::MAX, 10, 0), u32::MAX);
    }
}

fn main() {}
