//! Kata 30: Validate Safe Electrode Spawn Distance (starter).

/// Return `true` only when `min_dist_mm > 0` and the Euclidean distance between
/// `(x_mm, y_mm)` and `(px_mm, py_mm)` is at least `min_dist_mm` using `i128` squared distance.
pub fn is_safe_electrode_spawn(
    x_mm: i32,
    y_mm: i32,
    px_mm: i32,
    py_mm: i32,
    min_dist_mm: i32,
) -> bool {
    let _ = (x_mm, y_mm, px_mm, py_mm, min_dist_mm);
    todo!("validate min_dist_mm > 0 and compare dx^2 + dy^2 >= min_dist_mm^2 in i128")
}

#[test]
fn checks_electrode_safe_spawn_dist() {
    assert!(is_safe_electrode_spawn(3000, 4000, 0, 0, 5000));
    assert!(!is_safe_electrode_spawn(3000, 3999, 0, 0, 5000));
    assert!(!is_safe_electrode_spawn(1000, 1000, 0, 0, 0));
    assert!(is_safe_electrode_spawn(i32::MAX, 0, i32::MIN, 0, 5000));
}
