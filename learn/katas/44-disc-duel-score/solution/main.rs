/// Computes Summit Disc duel score from hits, bank bounces, and perfect parries.
pub fn disc_duel_score(hits: u32, bank_bounces: u32, perfect_parries: u32) -> u32 {
    hits.saturating_mul(250)
        .saturating_add(bank_bounces.saturating_mul(75))
        .saturating_add(perfect_parries.saturating_mul(150))
}

#[cfg(test)]
mod tests {
    use super::disc_duel_score;

    #[test]
    fn scores_disc_duel_hits_bank_bounces_and_parries() {
        assert_eq!(disc_duel_score(0, 0, 0), 0);
        assert_eq!(disc_duel_score(2, 4, 1), 950);
        assert_eq!(disc_duel_score(u32::MAX, u32::MAX, u32::MAX), u32::MAX);
    }
}

fn main() {}
