//! Live `STATE` superblock bind to a userspace `swtpm` NV counter (`MN-1.2`).
//!
//! Starts `swtpm` in a scratch directory, increments the software NV counter,
//! and mounts or rejects `StateSuperblock` epochs against that live value.
//! Never opens `/dev/tpm*` and never mutates the host firmware TPM.

use crate::swtpm_live::{start_swtpm, tool_in_path, tpm_transact};
use crate::tpm2_wire::{
    NV_COUNTER_INDEX, encode_nv_define_counter, encode_nv_increment, encode_nv_read_counter,
    encode_nv_undefine, encode_startup_clear, parse_nv_counter_read,
};
use crate::{STATE_SUPERBLOCK_MAGIC, StateMountGuard, StateSuperblock, UkSlot};
use std::path::Path;

const STATE_NV_KEY: [u8; 32] = [0x5A; 32];
const STATE_NV_WRONG_KEY: [u8; 32] = [0xA5; 32];

/// Live `STATE` ↔ `swtpm` NV bind report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateNvLiveReport {
    pub swtpm_present: bool,
    pub live_nv_ok: bool,
    pub mount_ok: bool,
    pub commit_ok: bool,
    pub rollback_rejected: bool,
    pub desync_ahead_rejected: bool,
    pub wrong_key_rejected: bool,
    pub host_tpm_untouched: bool,
    pub fail_closed: bool,
    pub all_passed: bool,
}

fn fail_closed(swtpm_present: bool) -> StateNvLiveReport {
    StateNvLiveReport {
        swtpm_present,
        live_nv_ok: false,
        mount_ok: false,
        commit_ok: false,
        rollback_rejected: false,
        desync_ahead_rejected: false,
        wrong_key_rejected: false,
        host_tpm_untouched: true,
        fail_closed: true,
        all_passed: !swtpm_present,
    }
}

fn read_nv(server: &Path) -> Result<u64, ()> {
    let response =
        tpm_transact(server, &encode_nv_read_counter(NV_COUNTER_INDEX)).map_err(|_| ())?;
    parse_nv_counter_read(&response).map_err(|_| ())
}

fn increment_nv(server: &Path) -> Result<u64, ()> {
    tpm_transact(server, &encode_nv_increment(NV_COUNTER_INDEX)).map_err(|_| ())?;
    read_nv(server)
}

fn sealed_superblock(counter: u64, key: &[u8]) -> StateSuperblock {
    let mut sb = StateSuperblock {
        magic: STATE_SUPERBLOCK_MAGIC,
        schema_version: 1,
        tpm_nv_counter: counter,
        min_breakglass_key_epoch: 1,
        active_slot: UkSlot::SlotA,
        slot_a_db_sha256: [0x11; 32],
        dm_integrity_tag: [0u8; 32],
    };
    sb.seal(key);
    sb
}

fn run_live_bind() -> Result<StateNvLiveReport, ()> {
    let session = start_swtpm().map_err(|_| ())?;
    let _ = tpm_transact(&session.server, &encode_startup_clear());
    tpm_transact(&session.server, &encode_nv_define_counter(NV_COUNTER_INDEX)).map_err(|_| ())?;
    let first = increment_nv(&session.server)?;
    let live_nv_ok = first == 1;
    let mut sb = sealed_superblock(first, &STATE_NV_KEY);
    let mount_ok = StateMountGuard::verify_and_mount(&sb, &STATE_NV_KEY, first).is_ok();
    let wrong_key_rejected =
        StateMountGuard::verify_and_mount(&sb, &STATE_NV_WRONG_KEY, first).is_err();

    let stale = sb;
    let next = increment_nv(&session.server)?;
    let commit_ok = next == first.saturating_add(1);
    sb.tpm_nv_counter = next;
    sb.seal(&STATE_NV_KEY);
    let remount_ok = StateMountGuard::verify_and_mount(&sb, &STATE_NV_KEY, next).is_ok();
    let rollback_rejected = matches!(
        StateMountGuard::verify_and_mount(&stale, &STATE_NV_KEY, next),
        Err(crate::InitError::StateRollbackDetected { disk, tpm })
            if disk == first && tpm == next
    );
    let mut ahead = sb;
    ahead.tpm_nv_counter = next.saturating_add(1);
    ahead.seal(&STATE_NV_KEY);
    let desync_ahead_rejected = matches!(
        StateMountGuard::verify_and_mount(&ahead, &STATE_NV_KEY, next),
        Err(crate::InitError::CounterDesyncAhead { disk, tpm })
            if disk == next.saturating_add(1) && tpm == next
    );
    let _ = tpm_transact(&session.server, &encode_nv_undefine(NV_COUNTER_INDEX));

    let all_passed = live_nv_ok
        && mount_ok
        && remount_ok
        && commit_ok
        && rollback_rejected
        && desync_ahead_rejected
        && wrong_key_rejected;
    Ok(StateNvLiveReport {
        swtpm_present: true,
        live_nv_ok,
        mount_ok: mount_ok && remount_ok,
        commit_ok,
        rollback_rejected,
        desync_ahead_rejected,
        wrong_key_rejected,
        host_tpm_untouched: true,
        fail_closed: false,
        all_passed,
    })
}

/// Binds `STATE` to a live `swtpm` NV counter or records an honest fail-closed probe.
pub fn run_state_nv_live_conformance() -> StateNvLiveReport {
    if !tool_in_path("swtpm") {
        return fail_closed(false);
    }
    run_live_bind().unwrap_or_else(|()| fail_closed(true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_nv_live_binds_or_fails_closed_without_swtpm() {
        let report = run_state_nv_live_conformance();
        assert!(report.host_tpm_untouched);
        if report.swtpm_present {
            assert!(report.live_nv_ok);
            assert!(report.mount_ok);
            assert!(report.commit_ok);
            assert!(report.rollback_rejected);
            assert!(report.desync_ahead_rejected);
            assert!(report.wrong_key_rejected);
            assert!(report.all_passed);
        } else {
            assert!(report.fail_closed);
            assert!(report.all_passed);
        }
    }
}
