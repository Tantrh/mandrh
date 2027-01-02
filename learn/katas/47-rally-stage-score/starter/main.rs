/// Computes saturating rally-stage score from flags, capped fuel left, and stuns.
pub fn rally_stage_score(flags: u32, fuel_left: u32, stuns: u32) -> u32 {
    let _ = (flags, fuel_left, stuns);
    0
}

#[cfg(test)]
mod tests {
    use super::rally_stage_score;

    #[test]
    fn scores_rally_stage_flags_fuel_and_stuns() {
        assert_eq!(rally_stage_score(0, 0, 0), 0);
        assert_eq!(rally_stage_score(5, 80, 2), 1700);
        assert_eq!(rally_stage_score(1, 250, 0), 1100);
        assert_eq!(rally_stage_score(u32::MAX, 100, 10), u32::MAX);
    }
}

fn main() {}
