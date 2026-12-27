//! Minimal `cdylib` C-ABI leaf exporting the 6 `mn-arcade` WASM functions.

use mn_arcade::ArcadeEngine;
use mn_arcade::protocol::{RC_OK, RC_UNINIT};
use std::ptr;
use std::sync::Mutex;

static ENGINE: Mutex<Option<ArcadeEngine>> = Mutex::new(None);

fn with_engine<T>(fallback: T, f: impl FnOnce(&mut ArcadeEngine) -> T) -> T {
    match ENGINE.lock() {
        Ok(mut guard) => guard.as_mut().map_or(fallback, f),
        Err(poisoned) => {
            *poisoned.into_inner() = None;
            fallback
        }
    }
}

/// Initialize the singleton arcade engine for `game_id`.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn arcade_init(
    game_id: u32,
    utc_day: u32,
    width: u32,
    height: u32,
    flags: u32,
) -> u32 {
    let engine = match ArcadeEngine::new(game_id, utc_day, width, height, flags) {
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

/// Resize the active viewport.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn arcade_resize(width: u32, height: u32) -> u32 {
    with_engine(RC_UNINIT, |engine| engine.resize(width, height))
}

/// Advance simulation by `dt_us` microseconds.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn arcade_tick(dt_us: u32) -> u32 {
    with_engine(RC_UNINIT, |engine| engine.tick(dt_us))
}

/// Render the current frame into the command buffer.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn arcade_render() -> u32 {
    with_engine(RC_UNINIT, |engine| engine.render())
}

/// Return a mutable pointer to the fixed input buffer in WASM linear memory.
// SAFETY: Pointer stays valid for `INPUT_BUF_LEN` bytes until next `arcade_init`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn arcade_input_ptr() -> *mut u8 {
    with_engine(ptr::null_mut(), |engine| engine.input_ptr())
}

/// Return a const pointer to the fixed command buffer in WASM linear memory.
// SAFETY: Pointer stays valid for `CMD_BUF_CAP` bytes until next `arcade_init`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn arcade_cmd_ptr() -> *const u8 {
    with_engine(ptr::null(), |engine| engine.cmd_ptr())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mn_arcade::protocol::{ARCADE_MAGIC, HEADER_SIZE};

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
        assert_eq!(arcade_init(1, 20261227, 960, 540, 0), RC_OK);
        assert!(!arcade_input_ptr().is_null());
        assert!(!arcade_cmd_ptr().is_null());
        assert_eq!(arcade_resize(1280, 720), RC_OK);
        assert_eq!(arcade_tick(16_667), RC_OK);
        assert_eq!(arcade_render(), RC_OK);
        let cmd = arcade_cmd_ptr();
        let mut magic = [0u8; 4];
        // SAFETY: `cmd` points to `CMD_BUF_CAP >= HEADER_SIZE` initialized bytes after `arcade_render`.
        #[allow(unsafe_code)]
        unsafe {
            ptr::copy_nonoverlapping(cmd, magic.as_mut_ptr(), 4);
        }
        const { assert!(HEADER_SIZE == 64) };
        assert_eq!(u32::from_le_bytes(magic), ARCADE_MAGIC);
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
        assert_eq!(arcade_tick(16_667), RC_UNINIT);
        assert_eq!(arcade_render(), RC_UNINIT);
        assert_eq!(arcade_init(2, 20261227, 800, 450, 0), RC_OK);
        assert!(!ENGINE.is_poisoned());
        assert_eq!(arcade_tick(16_667), RC_OK);
        reset();
    }
}
