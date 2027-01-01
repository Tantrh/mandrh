/// Computes Summit Fort clear score from silos hit, turrets hit, and fuel percentage.
pub fn fortress_clear_score(silos_hit: u32, turrets_hit: u32, fuel_pct: u32) -> u32 {
    let _ = (silos_hit, turrets_hit, fuel_pct);
    0
}

#[cfg(test)]
mod tests {
    use super::fortress_clear_score;

    #[test]
    fn scores_fortress_assault_silos_turrets_and_fuel_bonus() {
        assert_eq!(fortress_clear_score(0, 0, 0), 0);
        assert_eq!(fortress_clear_score(2, 3, 50), 1400);
        assert_eq!(fortress_clear_score(1, 0, 150), 1150);
        assert_eq!(
            fortress_clear_score(u32::MAX, u32::MAX, 100),
            u32::MAX
        );
    }
}

fn main() {}
