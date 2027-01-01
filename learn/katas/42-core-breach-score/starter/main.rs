/// Scores breaching the orbital reactor core.
/// Returns `0` when `stage == 0`.
/// Otherwise returns `stage * base_pts + intact_segments * 25` using saturating math.
pub fn core_breach_score(stage: u32, intact_segments: u32, base_pts: u32) -> u32 {
    let _ = (stage, intact_segments, base_pts);
    // TODO: Return 0 when stage == 0, else stage.saturating_mul(base_pts).saturating_add(intact_segments.saturating_mul(25)).
    0
}

fn main() {}

#[cfg(test)]
mod tests {
    use super::core_breach_score;

    #[test]
    fn scores_core_breach_with_stage_and_stealth_ring_bonus() {
        assert_eq!(core_breach_score(0, 12, 800), 0);
        assert_eq!(core_breach_score(1, 0, 800), 800);
        assert_eq!(core_breach_score(2, 10, 800), 1850);
        assert_eq!(core_breach_score(u32::MAX, 10, 2), u32::MAX);
    }
}
