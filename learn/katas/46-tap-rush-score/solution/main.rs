/// Computes saturating tap-service score from served patrons, caught empties, and tips.
pub fn tap_service_score(served: u32, caught: u32, tips: u32) -> u32 {
    served
        .saturating_mul(150)
        .saturating_add(caught.saturating_mul(75))
        .saturating_add(tips.saturating_mul(250))
}

#[cfg(test)]
mod tests {
    use super::tap_service_score;

    #[test]
    fn scores_tap_service_patrons_mugs_and_tips() {
        assert_eq!(tap_service_score(0, 0, 0), 0);
        assert_eq!(tap_service_score(2, 3, 1), 775);
        assert_eq!(tap_service_score(u32::MAX, 10, 10), u32::MAX);
    }
}

fn main() {}
