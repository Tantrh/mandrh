//! `Substrate-K` K0/K1 boot kernel. On `aarch64-unknown-none` this is the QEMU entry.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod bare {
    use core::arch::global_asm;
    use core::panic::PanicInfo;
    use core::ptr::{read_volatile, write_volatile};
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use mn_k::{
        K0_BANNER, K1BootSummary, PL011_BASE, PL011_DR, PL011_FR, PL011_FR_TXFF,
        PSCI_0_2_FN_SYSTEM_OFF, decode_current_el, format_k1_line, is_expected_k1_svc,
        run_k1_abi_selftest, write_banner,
    };

    static SVC_SEEN: AtomicBool = AtomicBool::new(false);
    static SVC_ESR: AtomicU64 = AtomicU64::new(0);

    unsafe extern "C" {
        static __k1_vectors: u8;
    }

    global_asm!(
        r#"
        .section .text.boot, "ax"
        .global _start
        _start:
            adrp x0, __stack_top
            add x0, x0, :lo12:__stack_top
            mov sp, x0

            // Enable EL1 FP/SIMD access (CPACR_EL1.FPEN = 0b11).
            mov x0, #(3 << 20)
            msr cpacr_el1, x0
            isb

            adrp x1, __bss_start
            add x1, x1, :lo12:__bss_start
            adrp x2, __bss_end
            add x2, x2, :lo12:__bss_end
        1:
            cmp x1, x2
            b.hs 2f
            str xzr, [x1], #8
            b 1b
        2:
            bl kmain
        3:
            wfe
            b 3b

        .section .text.vectors, "ax"
        .balign 2048
        .global __k1_vectors
        __k1_vectors:
            // Current EL with SP0
            b __k1_sync_spx
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            // Current EL with SPx
            .balign 128
            b __k1_sync_spx
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            // Lower EL using AArch64
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            // Lower EL using AArch32
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .
            .balign 128
            wfe
            b .

        .text
        __k1_sync_spx:
            sub sp, sp, #176
            stp x0, x1, [sp, #0]
            stp x2, x3, [sp, #16]
            stp x4, x5, [sp, #32]
            stp x6, x7, [sp, #48]
            stp x8, x9, [sp, #64]
            stp x10, x11, [sp, #80]
            stp x12, x13, [sp, #96]
            stp x14, x15, [sp, #112]
            stp x16, x17, [sp, #128]
            stp x18, x19, [sp, #144]
            stp x29, x30, [sp, #160]
            mrs x0, esr_el1
            bl k1_sync_exception_handler
            ldp x29, x30, [sp, #160]
            ldp x18, x19, [sp, #144]
            ldp x16, x17, [sp, #128]
            ldp x14, x15, [sp, #112]
            ldp x12, x13, [sp, #96]
            ldp x10, x11, [sp, #80]
            ldp x8, x9, [sp, #64]
            ldp x6, x7, [sp, #48]
            ldp x4, x5, [sp, #32]
            ldp x2, x3, [sp, #16]
            ldp x0, x1, [sp, #0]
            add sp, sp, #176
            eret
        "#
    );

    /// Handles synchronous EL1 exceptions captured by `__k1_vectors`.
    #[unsafe(no_mangle)]
    pub extern "C" fn k1_sync_exception_handler(esr: u64) {
        if !is_expected_k1_svc(esr) {
            loop {
                // SAFETY: `wfe` parks the core on an unexpected synchronous exception.
                unsafe {
                    core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
                }
            }
        }
        SVC_ESR.store(esr, Ordering::SeqCst);
        SVC_SEEN.store(true, Ordering::SeqCst);
    }

    fn pl011_tx_full() -> bool {
        // SAFETY: K0/K1 map the QEMU `virt` PL011 flag register at a fixed address.
        let fr = unsafe { read_volatile((PL011_BASE + PL011_FR) as *const u32) };
        (fr & PL011_FR_TXFF) != 0
    }

    fn pl011_write(byte: u8) {
        // SAFETY: K0/K1 map the QEMU `virt` PL011 data register at a fixed address.
        unsafe {
            write_volatile((PL011_BASE + PL011_DR) as *mut u32, u32::from(byte));
        }
    }

    fn read_current_el() -> u8 {
        let raw: u64;
        // SAFETY: Reading `CurrentEL` is non-faulting at EL1 and has no memory side effects.
        unsafe {
            core::arch::asm!("mrs {el}, CurrentEL", el = out(reg) raw, options(nomem, nostack));
        }
        decode_current_el(raw)
    }

    fn install_vectors_and_verify() -> bool {
        let base = (&raw const __k1_vectors) as u64;
        let readback: u64;
        // SAFETY: `__k1_vectors` is 2048-byte aligned and lives permanently in `.text.vectors`.
        unsafe {
            core::arch::asm!(
                "msr vbar_el1, {base}",
                "isb",
                "mrs {out}, vbar_el1",
                base = in(reg) base,
                out = out(reg) readback,
                options(nomem, nostack),
            );
        }
        readback == base
    }

    fn trigger_k1_svc() -> bool {
        SVC_SEEN.store(false, Ordering::SeqCst);
        SVC_ESR.store(0, Ordering::SeqCst);
        // SAFETY: `vbar_el1` points to `__k1_vectors`, which saves registers, records `esr_el1`, and returns via `eret`.
        unsafe {
            core::arch::asm!("svc #1", options(nomem, nostack));
        }
        SVC_SEEN.load(Ordering::SeqCst) && is_expected_k1_svc(SVC_ESR.load(Ordering::SeqCst))
    }

    fn psci_system_off() {
        // SAFETY: QEMU `virt` implements PSCI 0.2 `SYSTEM_OFF` via `hvc #0`.
        unsafe {
            core::arch::asm!(
                "hvc #0",
                in("x0") PSCI_0_2_FN_SYSTEM_OFF,
                options(nomem, nostack),
            );
        }
    }

    /// Rust entry after the assembly stub initializes the stack and zeroes `.bss`.
    #[unsafe(no_mangle)]
    pub extern "C" fn kmain() -> ! {
        write_banner(K0_BANNER, pl011_tx_full, pl011_write);
        let el = read_current_el();
        let (vbar_ok, svc_ok) = if el == 1 {
            let vbar = install_vectors_and_verify();
            let svc = if vbar { trigger_k1_svc() } else { false };
            (vbar, svc)
        } else {
            (false, false)
        };
        let abi = run_k1_abi_selftest();
        let mut line = [0u8; 96];
        let len = format_k1_line(
            K1BootSummary {
                el,
                vbar_ok,
                svc_ok,
                abi_ops: abi.abi_ops,
                tlv_ok: abi.all_passed,
            },
            &mut line,
        );
        write_banner(&line[..len], pl011_tx_full, pl011_write);
        psci_system_off();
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
