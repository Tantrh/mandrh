#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootPhase {
    Mounted,
    RecoveryLocked,
}

pub struct Pcr11Ratchet {
    pub locked: bool,
    pub phase: BootPhase,
}

impl Pcr11Ratchet {
    pub fn finish_mount(&mut self, ok: bool) -> BootPhase {
        if ok {
            self.phase = BootPhase::Mounted;
        } else {
            self.locked = true;
            self.phase = BootPhase::RecoveryLocked;
        }
        self.phase
    }

    pub fn can_start_srxd(&self) -> bool {
        !self.locked && self.phase == BootPhase::Mounted
    }
}

#[test]
fn pcr11_locks_unconditionally_on_mount_failure() {
    let mut r = Pcr11Ratchet {
        locked: false,
        phase: BootPhase::Mounted,
    };
    assert_eq!(r.finish_mount(false), BootPhase::RecoveryLocked);
    assert!(r.locked);
    assert!(!r.can_start_srxd());
}
