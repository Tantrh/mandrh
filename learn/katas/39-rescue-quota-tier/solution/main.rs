/// Score a helicopter rescue delivery batch.
/// Returns `0` when `delivered == 0`. Otherwise returns
/// `delivered * base_pts + bonus` (saturating), where `bonus` is `500`
/// when `full_cabin > 0 && delivered >= full_cabin`.
pub fn airlift_batch_score(delivered: u32, base_pts: u32, full_cabin: u32) -> u32 {
    if delivered == 0 {
        return 0;
    }
    let bonus = if full_cabin > 0 && delivered >= full_cabin {
        500
    } else {
        0
    };
    delivered.saturating_mul(base_pts).saturating_add(bonus)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_airlift_rescue_batch_bonus() {
        assert_eq!(airlift_batch_score(0, 400, 8), 0);
        assert_eq!(airlift_batch_score(3, 400, 8), 1_200);
        assert_eq!(airlift_batch_score(8, 400, 8), 3_700);
        assert_eq!(airlift_batch_score(9, 400, 8), 4_100);
        assert_eq!(airlift_batch_score(4, 400, 0), 1_600);
    }
}
