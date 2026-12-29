//! Kata 30: Validate Safe Electrode Spawn Distance (solution).

/// Return `true` only when `min_dist_mm > 0` and the Euclidean distance between
/// `(x_mm, y_mm)` and `(px_mm, py_mm)` is at least `min_dist_mm` using `i128` squared distance.
pub fn is_safe_electrode_spawn(
    x_mm: i32,
    y_mm: i32,
    px_mm: i32,
    py_mm: i32,
    min_dist_mm: i32,
) -> bool {
    if min_dist_mm <= 0 {
        return false;
    }
    let dx = i128::from(x_mm) - i128::from(px_mm);
    let dy = i128::from(y_mm) - i128::from(py_mm);
    let r = i128::from(min_dist_mm);
    dx * dx + dy * dy >= r * r
}

#[test]
fn checks_electrode_safe_spawn_dist() {
    assert!(is_safe_electrode_spawn(3000, 4000, 0, 0, 5000));
    assert!(!is_safe_electrode_spawn(3000, 3999, 0, 0, 5000));
    assert!(!is_safe_electrode_spawn(1000, 1000, 0, 0, 0));
    assert!(is_safe_electrode_spawn(i32::MAX, 0, i32::MIN, 0, 5000));
}
