//! `Substrate-K` K0 boot stub. On `aarch64-unknown-none` this is the QEMU entry.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod bare {
    use core::arch::global_asm;
    use core::panic::PanicInfo;
    use core::ptr::{read_volatile, write_volatile};
    use mn_k::{K0_BANNER, PL011_BASE, PL011_DR, PL011_FR, PL011_FR_TXFF, write_banner};

    global_asm!(
        r#"
        .section .text.boot, "ax"
        .global _start
        _start:
            adrp x0, __stack_top
            add x0, x0, :lo12:__stack_top
            mov sp, x0
            bl kmain
        1:
            wfe
            b 1b
        "#
    );

    fn pl011_tx_full() -> bool {
        // SAFETY: K0 maps the QEMU `virt` PL011 flag register at a fixed address.
        let fr = unsafe { read_volatile((PL011_BASE + PL011_FR) as *const u32) };
        (fr & PL011_FR_TXFF) != 0
    }

    fn pl011_write(byte: u8) {
        // SAFETY: K0 maps the QEMU `virt` PL011 data register at a fixed address.
        unsafe {
            write_volatile((PL011_BASE + PL011_DR) as *mut u32, u32::from(byte));
        }
    }

    /// Rust entry after the assembly stub sets the stack pointer.
    #[unsafe(no_mangle)]
    pub extern "C" fn kmain() -> ! {
        write_banner(K0_BANNER, pl011_tx_full, pl011_write);
        loop {
            // SAFETY: `wfe` is a wait-for-event hint with no memory operands.
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo<'_>) -> ! {
        loop {
            // SAFETY: `wfe` is a wait-for-event hint with no memory operands.
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }
}

#[cfg(not(target_os = "none"))]
fn main() {}
