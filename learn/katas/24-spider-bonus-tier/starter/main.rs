pub fn spider_bonus(dist_dm: i32) -> Option<u32> {
    let _ = dist_dm;
    None
}

#[test]
fn tiers_spider_bonus_by_distance_fail_closed() {
    assert_eq!(spider_bonus(-1), None);
    assert_eq!(spider_bonus(0), Some(900));
    assert_eq!(spider_bonus(20), Some(900));
    assert_eq!(spider_bonus(21), Some(600));
    assert_eq!(spider_bonus(50), Some(600));
    assert_eq!(spider_bonus(51), Some(300));
}
