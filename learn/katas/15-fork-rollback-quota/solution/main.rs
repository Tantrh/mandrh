pub fn consume_fork_undo(remaining: u8, snapshot_epoch: u64, stage_epoch: u64) -> Option<u8> {
    if snapshot_epoch != stage_epoch {
        return None;
    }
    remaining.checked_sub(1)
}

#[test]
fn enforces_single_fork_undo_and_monotonic_epoch() {
    assert_eq!(consume_fork_undo(1, 7, 7), Some(0));
    assert_eq!(consume_fork_undo(0, 7, 7), None);
    assert_eq!(consume_fork_undo(1, 6, 7), None);
}
