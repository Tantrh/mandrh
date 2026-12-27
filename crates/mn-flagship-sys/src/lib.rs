//! Minimal `cdylib` C-ABI leaf exporting the 6 `mn-flagship` WASM functions.

use mn_flagship::FlagshipEngine;
use mn_flagship::protocol::{RC_OK, RC_UNINIT};
use std::ptr;
use std::sync::Mutex;

static ENGINE: Mutex<Option<FlagshipEngine>> = Mutex::new(None);

fn with_engine<T>(fallback: T, f: impl FnOnce(&mut FlagshipEngine) -> T) -> T {
    match ENGINE.lock() {
        Ok(mut guard) => guard.as_mut().map_or(fallback, f),
        Err(poisoned) => {
            *poisoned.into_inner() = None;
            fallback
        }
    }
}

/// Initialize the singleton `Summit Bastion` engine (`game_id = 1`).
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_init(
    game_id: u32,
    utc_day: u32,
    width: u32,
    height: u32,
    flags: u32,
) -> u32 {
    let engine = match FlagshipEngine::new(game_id, utc_day, width, height, flags) {
        Ok(e) => e,
        Err(rc) => return rc,
    };
    match ENGINE.lock() {
        Ok(mut guard) => *guard = Some(engine),
        Err(poisoned) => {
            *poisoned.into_inner() = Some(engine);
            ENGINE.clear_poison();
        }
    }
    RC_OK
}

// SAFETY: Exports a flat scalar-only C ABI symbol.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_resize(width: u32, height: u32) -> u32 {
    with_engine(RC_UNINIT, |e| e.resize(width, height))
}

// SAFETY: Exports a flat scalar-only C ABI symbol.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_tick(dt_us: u32) -> u32 {
    with_engine(RC_UNINIT, |e| e.tick(dt_us))
}

// SAFETY: Exports a flat scalar-only C ABI symbol.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_render() -> u32 {
    with_engine(RC_UNINIT, |e| e.render())
}

// SAFETY: Pointer stays valid for `INPUT_BUF_LEN` bytes until next `flagship_init`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_input_ptr() -> *mut u8 {
    with_engine(ptr::null_mut(), |e| e.input_ptr())
}

// SAFETY: Pointer stays valid for `CMD_BUF_CAP` bytes until next `flagship_init`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_cmd_ptr() -> *const u8 {
    with_engine(ptr::null(), |e| e.cmd_ptr())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mn_flagship::protocol::{FLAGSHIP_MAGIC, HEADER_SIZE};

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn reset() {
        let mut guard = match ENGINE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *guard = None;
        ENGINE.clear_poison();
    }

    #[test]
    fn abi_init_tick_render_round_trip() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        for game_id in 1..=13 {
            assert_eq!(flagship_init(game_id, 20261227, 960, 540, 0), RC_OK);
            assert!(!flagship_input_ptr().is_null());
            assert!(!flagship_cmd_ptr().is_null());
            assert_eq!(flagship_resize(1280, 720), RC_OK);
            assert_eq!(flagship_tick(16_667), RC_OK);
            assert_eq!(flagship_render(), RC_OK);
            let mut magic = [0u8; 4];
            let cmd = flagship_cmd_ptr();
            // SAFETY: `cmd` points to `CMD_BUF_CAP >= HEADER_SIZE` bytes after `flagship_render`.
            #[allow(unsafe_code)]
            unsafe {
                ptr::copy_nonoverlapping(cmd, magic.as_mut_ptr(), 4);
            }
            const { assert!(HEADER_SIZE == 64) };
            assert_eq!(u32::from_le_bytes(magic), FLAGSHIP_MAGIC);
        }
        reset();
    }

    #[test]
    fn poisoned_engine_fails_closed_until_reinit() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        let _ = std::panic::catch_unwind(|| {
            if let Ok(_guard) = ENGINE.lock() {
                panic!("simulate poisoned mutex");
            }
        });
        assert!(ENGINE.is_poisoned());
        assert_eq!(flagship_tick(16_667), RC_UNINIT);
        assert_eq!(flagship_init(1, 20261227, 800, 450, 0), RC_OK);
        assert!(!ENGINE.is_poisoned());
        assert_eq!(flagship_tick(16_667), RC_OK);
        reset();
    }
}
