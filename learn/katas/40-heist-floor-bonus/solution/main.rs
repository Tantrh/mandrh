/// Score a skyscraper spy heist extraction.
/// Returns `0` when `docs == 0`. Otherwise returns
/// `docs.saturating_mul(base_pts).saturating_add(bonus)` where `bonus` is `750`
/// when `stealth_clear` is `true`, else `0`.
pub fn heist_extraction_score(docs: u32, base_pts: u32, stealth_clear: bool) -> u32 {
    if docs == 0 {
        return 0;
    }
    let bonus = if stealth_clear { 750 } else { 0 };
    docs.saturating_mul(base_pts).saturating_add(bonus)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_tower_heist_extraction_bonus() {
        assert_eq!(heist_extraction_score(0, 350, true), 0);
        assert_eq!(heist_extraction_score(4, 350, false), 1_400);
        assert_eq!(heist_extraction_score(4, 350, true), 2_150);
        assert_eq!(heist_extraction_score(2, 500, true), 1_750);
    }
}
