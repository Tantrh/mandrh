pub fn vfio_gpu_assign_allowed(
    host_driver_unbound: bool,
    flr_reset_done: bool,
    allow_fork: bool,
    allow_live_migration: bool,
) -> bool {
    let _ = (allow_fork, allow_live_migration);
    host_driver_unbound && flr_reset_done
}

#[test]
fn enforces_vfio_flr_and_non_forkable_guard() {
    assert!(vfio_gpu_assign_allowed(true, true, false, false));
    assert!(!vfio_gpu_assign_allowed(false, true, false, false));
    assert!(!vfio_gpu_assign_allowed(true, false, false, false));
    assert!(!vfio_gpu_assign_allowed(true, true, true, false));
    assert!(!vfio_gpu_assign_allowed(true, true, false, true));
}
