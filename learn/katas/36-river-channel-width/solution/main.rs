/// Compute the clamped canyon half-width for stage `stage` (1-indexed) and pinch `pinch`.
/// Base width starts at `50` and narrows by `5` per stage above `1`, floored at `30`,
/// then adds `pinch` and clamps the final result to `25..=58`.
pub fn channel_half_width(stage: u32, pinch: i32) -> u32 {
    let shrink = stage.saturating_sub(1).saturating_mul(5);
    let base = 50u32.saturating_sub(shrink).max(30) as i32;
    base.saturating_add(pinch).clamp(25, 58) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_clamped_canyon_half_width() {
        assert_eq!(channel_half_width(1, 0), 50);
        assert_eq!(channel_half_width(2, -5), 40);
        assert_eq!(channel_half_width(10, -20), 25);
        assert_eq!(channel_half_width(1, 20), 58);
        assert_eq!(channel_half_width(0, 0), 50);
    }
}
