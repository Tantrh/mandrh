/// Compute the checkpoint pace bonus for clearing a lunar sector under par time.
/// Returns `0` when `elapsed_ms >= par_ms`, otherwise `((par_ms - elapsed_ms) / 1000) * per_sec`
/// using saturating multiplication.
pub fn sector_pace_bonus(par_ms: u32, elapsed_ms: u32, per_sec: u32) -> u32 {
    if elapsed_ms >= par_ms {
        0
    } else {
        ((par_ms - elapsed_ms) / 1000).saturating_mul(per_sec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_under_par_sector_checkpoint_bonus() {
        assert_eq!(sector_pace_bonus(20_000, 14_500, 100), 500);
        assert_eq!(sector_pace_bonus(20_000, 20_000, 100), 0);
        assert_eq!(sector_pace_bonus(20_000, 25_000, 100), 0);
        assert_eq!(sector_pace_bonus(10_000, 9_500, 100), 0);
        assert_eq!(sector_pace_bonus(u32::MAX, 0, u32::MAX), u32::MAX);
    }
}
