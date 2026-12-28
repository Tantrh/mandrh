//! `Substrate-K` K0/K1/K2 boot kernel. On `aarch64-unknown-none` this is the QEMU entry.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod bare {
    use core::arch::global_asm;
    use core::cell::UnsafeCell;
    use core::panic::PanicInfo;
    use core::ptr::{read_volatile, write_volatile};
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use mn_k::{
        GICC_BASE, GICC_CTLR, GICC_EOIR, GICC_IAR, GICC_PMR, GICD_BASE, GICD_CTLR,
        GICD_IPRIORITYR7, GICD_ISENABLER0, K0_BANNER, K1BootSummary, K2BootSummary, KernelLayout,
        MAIR_EL1_VALUE, PL011_BASE, PL011_DR, PL011_FR, PL011_FR_TXFF, PSCI_0_2_FN_SYSTEM_OFF,
        PageTable, SCTLR_C, SCTLR_I, SCTLR_M, SCTLR_WXN, TCR_EL1_VALUE, TIMER_PPI_INTID,
        build_stage1_tables, decode_current_el, format_k1_line, format_k2_line, is_expected_k1_svc,
        run_k1_abi_selftest, timer_countdown_ticks, write_banner,
    };

    #[repr(transparent)]
    struct PageTableCell(UnsafeCell<PageTable>);

    // SAFETY: Stage-1 page tables are mutated exclusively on CPU 0 before enabling `SCTLR_EL1.M`.
    unsafe impl Sync for PageTableCell {}

    static L1_TABLE: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L2_TABLE: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));
    static L3_TABLE: PageTableCell = PageTableCell(UnsafeCell::new(PageTable::EMPTY));

    static SVC_SEEN: AtomicBool = AtomicBool::new(false);
    static SVC_ESR: AtomicU64 = AtomicU64::new(0);
    static TIMER_IRQ_SEEN: AtomicBool = AtomicBool::new(false);
    static TIMER_IRQ_ID: AtomicU32 = AtomicU32::new(0);

    unsafe extern "C" {
        static __k1_vectors: u8;
        static __text_start: u8;
        static __text_end: u8;
        static __rodata_end: u8;
        static __ram_end: u8;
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
            b __k2_irq_spx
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
            b __k2_irq_spx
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

        __k2_irq_spx:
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
            bl k2_irq_handler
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

    /// Handles EL1 IRQ exceptions captured from `GICv2` (`GICC_IAR` / `GICC_EOIR`).
    #[unsafe(no_mangle)]
    pub extern "C" fn k2_irq_handler() {
        // SAFETY: `GICC_IAR` is identity-mapped Device-nGnRnE MMIO on QEMU `virt`.
        let iar = unsafe { read_volatile((GICC_BASE + GICC_IAR) as *const u32) };
        let intid = iar & 0x03FF;
        if intid == TIMER_PPI_INTID {
            // SAFETY: Disabling `CNTP_CTL_EL0` clears the timer interrupt line before EOI.
            unsafe {
                core::arch::asm!(
                    "msr cntp_ctl_el0, {zero}",
                    "isb",
                    zero = in(reg) 0u64,
                    options(nomem, nostack),
                );
            }
            TIMER_IRQ_ID.store(intid, Ordering::SeqCst);
            TIMER_IRQ_SEEN.store(true, Ordering::SeqCst);
        }
        if intid < mn_k::GIC_SPURIOUS_MIN {
            // SAFETY: Writing the acknowledged `iar` token completes interrupt handling on `GICv2`.
            unsafe {
                write_volatile((GICC_BASE + GICC_EOIR) as *mut u32, iar);
            }
        }
    }

    fn pl011_tx_full() -> bool {
        // SAFETY: K0/K1/K2 map the QEMU `virt` PL011 flag register at a fixed address.
        let fr = unsafe { read_volatile((PL011_BASE + PL011_FR) as *const u32) };
        (fr & PL011_FR_TXFF) != 0
    }

    fn pl011_write(byte: u8) {
        // SAFETY: K0/K1/K2 map the QEMU `virt` PL011 data register at a fixed address.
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

    fn enable_stage1_mmu() -> (bool, bool) {
        let layout = KernelLayout {
            text_start: (&raw const __text_start) as usize,
            text_end: (&raw const __text_end) as usize,
            rodata_end: (&raw const __rodata_end) as usize,
            ram_end: (&raw const __ram_end) as usize,
        };
        let l1_pa = L1_TABLE.0.get() as u64;
        let l2_pa = L2_TABLE.0.get() as u64;
        let l3_pa = L3_TABLE.0.get() as u64;
        // SAFETY: Single-core EL1 initialization before MMU activation; references do not alias.
        let built = unsafe {
            let l1 = &mut *L1_TABLE.0.get();
            let l2 = &mut *L2_TABLE.0.get();
            let l3 = &mut *L3_TABLE.0.get();
            build_stage1_tables(layout, l1, l2, l3, l2_pa, l3_pa)
        };
        if !built {
            return (false, false);
        }

        let sctlr: u64;
        // SAFETY: Identity tables map MMIO as Device-nGnRnE and kernel sections as W^X Normal RAM.
        unsafe {
            core::arch::asm!(
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "msr ttbr0_el1, {ttbr}",
                "dsb ish",
                "isb",
                "tlbi vmalle1",
                "dsb ish",
                "isb",
                "mrs {sctlr}, sctlr_el1",
                "orr {sctlr}, {sctlr}, {flags}",
                "msr sctlr_el1, {sctlr}",
                "isb",
                "mrs {sctlr}, sctlr_el1",
                mair = in(reg) MAIR_EL1_VALUE,
                tcr = in(reg) TCR_EL1_VALUE,
                ttbr = in(reg) l1_pa,
                flags = in(reg) (SCTLR_M | SCTLR_C | SCTLR_I | SCTLR_WXN),
                sctlr = out(reg) sctlr,
            );
        }
        ((sctlr & SCTLR_M) != 0, (sctlr & SCTLR_WXN) != 0)
    }

    fn run_gicv2_timer_irq_test() -> (bool, u32) {
        TIMER_IRQ_SEEN.store(false, Ordering::SeqCst);
        TIMER_IRQ_ID.store(0, Ordering::SeqCst);
        // SAFETY: QEMU `virt` exposes `GICv2` Distributor and CPU Interface at fixed Device MMIO addresses.
        unsafe {
            write_volatile((GICD_BASE + GICD_IPRIORITYR7) as *mut u32, 0x8080_8080);
            write_volatile(
                (GICD_BASE + GICD_ISENABLER0) as *mut u32,
                1u32 << TIMER_PPI_INTID,
            );
            write_volatile((GICD_BASE + GICD_CTLR) as *mut u32, 1);
            write_volatile((GICC_BASE + GICC_PMR) as *mut u32, 0xFF);
            write_volatile((GICC_BASE + GICC_CTLR) as *mut u32, 1);
        }
        let freq: u64;
        // SAFETY: Reading `CNTFRQ_EL0` and arming `CNTP` physical timer are valid at EL1 on ARMv8.
        unsafe {
            core::arch::asm!("mrs {f}, cntfrq_el0", f = out(reg) freq, options(nomem, nostack));
            let ticks = u64::from(timer_countdown_ticks(freq));
            core::arch::asm!(
                "msr cntp_tval_el0, {ticks}",
                "msr cntp_ctl_el0, {enable}",
                "isb",
                "msr daifclr, #2",
                ticks = in(reg) ticks,
                enable = in(reg) 1u64,
                options(nomem, nostack),
            );
        }
        for _ in 0..16 {
            if TIMER_IRQ_SEEN.load(Ordering::SeqCst) {
                break;
            }
            // SAFETY: `wfi` waits for the armed `GICv2` generic timer PPI interrupt.
            unsafe {
                core::arch::asm!("wfi", options(nomem, nostack));
            }
        }
        // SAFETY: Re-mask IRQ delivery after completing the timer verification loop.
        unsafe {
            core::arch::asm!("msr daifset, #2", "isb", options(nomem, nostack));
        }
        (
            TIMER_IRQ_SEEN.load(Ordering::SeqCst),
            TIMER_IRQ_ID.load(Ordering::SeqCst),
        )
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

        let (mmu_on, wxn_on) = if el == 1 && vbar_ok {
            enable_stage1_mmu()
        } else {
            (false, false)
        };
        let (gic_v2, timer_irq) = if mmu_on {
            run_gicv2_timer_irq_test()
        } else {
            (false, 0)
        };
        let k2_len = format_k2_line(
            K2BootSummary {
                mmu_on,
                wxn_on,
                gic_v2,
                timer_irq,
            },
            &mut line,
        );
        write_banner(&line[..k2_len], pl011_tx_full, pl011_write);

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
