/// Computes the surface delivery score for rescued divers.
/// Returns `0` when `divers == 0`.
/// Otherwise returns `divers * base_pts`, plus `base_pts * 2` when `full_hull > 0 && divers >= full_hull`,
/// using saturating arithmetic.
pub fn surface_rescue_score(divers: u32, base_pts: u32, full_hull: u32) -> u32 {
    let _ = (divers, base_pts, full_hull);
    // TODO: Return 0 when divers == 0, else saturating multiply and conditional full-hull bonus.
    0
}

fn main() {}

#[cfg(test)]
mod tests {
    use super::surface_rescue_score;

    #[test]
    fn scores_surface_diver_delivery_with_full_hull_bonus() {
        assert_eq!(surface_rescue_score(0, 150, 6), 0);
        assert_eq!(surface_rescue_score(3, 150, 6), 450);
        assert_eq!(surface_rescue_score(6, 150, 6), 1200);
        assert_eq!(surface_rescue_score(6, 150, 0), 900);
        assert_eq!(surface_rescue_score(u32::MAX, 10, 0), u32::MAX);
    }
}
