//! Host-testable `Substrate-K` K0/K1 contracts: PL011 UART, EL1/ESR decoders, and `mn-abi` check.
//!
//! The bare-metal binary lives in `src/main.rs`. This library stays `#![no_std]`
//! and free of `unsafe` code so the same checks run on host and on `aarch64-unknown-none`.

#![no_std]

use mn_abi::{
    AbiOp, AttestTier, CapHandle, ExtTlvHeader, HardwareTrustAttrs, MemSafety, RIGHT_DELEGATE,
    RIGHT_READ, RIGHT_WRITE, TlvError, codec::run_abi_codec_conformance, walk_tlv_stream,
};

/// Exact UART banner emitted by the K0 boot stub.
pub const K0_BANNER: &[u8] = b"Mandrh Substrate-K K0\n";

/// Exact K1 verification line expected on QEMU `virt` PL011 serial output.
pub const K1_EXPECTED_LINE: &[u8] =
    b"Mandrh Substrate-K K1 el=1 vbar=ok svc=ok abi_ops=12 tlv=ok\n";

/// QEMU `virt` PL011 UART base address.
pub const PL011_BASE: usize = 0x0900_0000;

/// PL011 data register offset.
pub const PL011_DR: usize = 0x00;

/// PL011 flag register offset.
pub const PL011_FR: usize = 0x18;

/// PL011 transmit FIFO full bit.
pub const PL011_FR_TXFF: u32 = 1 << 5;

/// AArch64 `ESR_EL1.EC` value for `SVC` instruction execution in `AArch64` state.
pub const ESR_EC_SVC64: u32 = 0x15;

/// Immediate operand used by the K1 synchronous exception self-test (`svc #1`).
pub const K1_SVC_IMM: u16 = 0x0001;

/// PSCI 0.2 `SYSTEM_OFF` function identifier (32-bit calling convention over `HVC #0`).
pub const PSCI_0_2_FN_SYSTEM_OFF: u64 = 0x8400_0008;

/// Extracts exception level (`0..=3`) from a raw `CurrentEL` system register value.
pub const fn decode_current_el(raw: u64) -> u8 {
    ((raw >> 2) & 0x03) as u8
}

/// Extracts the 6-bit exception class (`EC`) field from `ESR_EL1`.
pub const fn decode_esr_ec(esr: u64) -> u32 {
    ((esr >> 26) & 0x3F) as u32
}

/// Extracts the 25-bit instruction-specific syndrome (`ISS`) field from `ESR_EL1`.
pub const fn decode_esr_iss(esr: u64) -> u32 {
    (esr & 0x01FF_FFFF) as u32
}

/// Returns `true` when `esr` matches the expected K1 `SVC #1` trap.
pub const fn is_expected_k1_svc(esr: u64) -> bool {
    decode_esr_ec(esr) == ESR_EC_SVC64 && decode_esr_iss(esr) == (K1_SVC_IMM as u32)
}

/// Summary of the `#![no_std]` `mn-abi` self-test executed inside K1 bare-metal boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K1AbiSelfTest {
    pub abi_ops: usize,
    pub cap_attenuate_ok: bool,
    pub tlv_walk_ok: bool,
    pub hw_trust_ok: bool,
    pub codec_ok: bool,
    pub all_passed: bool,
}

/// Runs the `#![no_std]` zero-alloc `mn-abi-v1` checks directly on bare metal or host.
pub fn run_k1_abi_selftest() -> K1AbiSelfTest {
    let mut ops_ok = AbiOp::ALL.len() == 12;
    for op in AbiOp::ALL {
        if AbiOp::from_u8(op as u8) != Some(op) {
            ops_ok = false;
        }
    }

    let parent = CapHandle {
        slot: 1,
        generation: 7,
        rights: RIGHT_READ | RIGHT_DELEGATE,
    };
    let child = parent.attenuate(RIGHT_READ | RIGHT_WRITE);
    let cap_attenuate_ok = child.rights == RIGHT_READ;

    let mut tlv_buf = [0u8; 16];
    let h1 = ExtTlvHeader {
        tag: 0x0007,
        critical: false,
        len: 2,
    }
    .encode();
    let h2 = ExtTlvHeader {
        tag: 0x0009,
        critical: true,
        len: 4,
    }
    .encode();
    tlv_buf[0..5].copy_from_slice(&h1);
    tlv_buf[5..7].copy_from_slice(&[0xAA, 0xBB]);
    tlv_buf[7..12].copy_from_slice(&h2);
    tlv_buf[12..16].copy_from_slice(&[1, 2, 3, 4]);
    let tlv_walk_ok = walk_tlv_stream(&tlv_buf, &[0x0009]) == Ok(2)
        && walk_tlv_stream(&tlv_buf, &[]) == Err(TlvError::UnsupportedCriticalTag(0x0009));

    let mte_host = HardwareTrustAttrs {
        attest: AttestTier::MeasuredBoot,
        mem_safety: MemSafety::ProbabilisticTag,
    };
    let hw_trust_ok = mte_host.satisfies(AttestTier::MeasuredBoot, false)
        && !mte_host.satisfies(AttestTier::MeasuredBoot, true);

    let codec_ok = run_abi_codec_conformance().is_ok_and(|r| r.all_passed);
    let all_passed = ops_ok && cap_attenuate_ok && tlv_walk_ok && hw_trust_ok && codec_ok;

    K1AbiSelfTest {
        abi_ops: AbiOp::ALL.len(),
        cap_attenuate_ok,
        tlv_walk_ok,
        hw_trust_ok,
        codec_ok,
        all_passed,
    }
}

/// Measured facts printed on the K1 serial verification line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K1BootSummary {
    pub el: u8,
    pub vbar_ok: bool,
    pub svc_ok: bool,
    pub abi_ops: usize,
    pub tlv_ok: bool,
}

fn push_bytes(buf: &mut [u8; 96], pos: &mut usize, src: &[u8]) {
    for &b in src {
        if *pos < buf.len() {
            buf[*pos] = b;
            *pos += 1;
        }
    }
}

fn push_decimal(buf: &mut [u8; 96], pos: &mut usize, mut val: usize) {
    let mut digits = [0u8; 20];
    let mut len = 0usize;
    if val == 0 {
        digits[0] = b'0';
        len = 1;
    } else {
        while val > 0 && len < digits.len() {
            digits[len] = b'0' + (val % 10) as u8;
            val /= 10;
            len += 1;
        }
    }
    while len > 0 {
        len -= 1;
        if *pos < buf.len() {
            buf[*pos] = digits[len];
            *pos += 1;
        }
    }
}

/// Formats `summary` into `buf` without heap allocation and returns the byte length written.
pub fn format_k1_line(summary: K1BootSummary, buf: &mut [u8; 96]) -> usize {
    let mut pos = 0usize;
    push_bytes(buf, &mut pos, b"Mandrh Substrate-K K1 el=");
    push_decimal(buf, &mut pos, usize::from(summary.el));
    push_bytes(buf, &mut pos, b" vbar=");
    push_bytes(buf, &mut pos, if summary.vbar_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" svc=");
    push_bytes(buf, &mut pos, if summary.svc_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b" abi_ops=");
    push_decimal(buf, &mut pos, summary.abi_ops);
    push_bytes(buf, &mut pos, b" tlv=");
    push_bytes(buf, &mut pos, if summary.tlv_ok { b"ok" } else { b"err" });
    push_bytes(buf, &mut pos, b"\n");
    pos
}

/// Writes `bytes` through a PL011-style data register.
///
/// `write_dr` stores one byte. `tx_full` reports whether the transmit FIFO is full.
pub fn write_banner<F, W>(bytes: &[u8], mut tx_full: F, mut write_dr: W)
where
    F: FnMut() -> bool,
    W: FnMut(u8),
{
    for &byte in bytes {
        while tx_full() {}
        write_dr(byte);
    }
}

/// Returns `true` when `haystack` contains the K0 banner.
pub fn contains_k0_banner(haystack: &[u8]) -> bool {
    haystack
        .windows(K0_BANNER.len())
        .any(|window| window == K0_BANNER)
}

/// Returns `true` when `haystack` contains the expected K1 verification line.
pub fn contains_k1_line(haystack: &[u8]) -> bool {
    haystack
        .windows(K1_EXPECTED_LINE.len())
        .any(|window| window == K1_EXPECTED_LINE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_is_exact_ascii_line() {
        assert_eq!(K0_BANNER, b"Mandrh Substrate-K K0\n");
        assert!(contains_k0_banner(b"noise\nMandrh Substrate-K K0\nmore"));
        assert!(!contains_k0_banner(b"Mandrh Substrate-K"));
    }

    #[test]
    fn write_banner_emits_every_byte_after_tx_ready() {
        let mut seen = [0u8; 32];
        let mut len = 0usize;
        let mut spins = 0u8;
        write_banner(
            K0_BANNER,
            || {
                spins = spins.saturating_add(1);
                spins < 2
            },
            |byte| {
                seen[len] = byte;
                len += 1;
            },
        );
        assert_eq!(&seen[..len], K0_BANNER);
        assert!(spins >= 2);
    }

    #[test]
    fn decodes_current_el_and_esr_fields() {
        assert_eq!(decode_current_el(0b0100), 1);
        assert_eq!(decode_current_el(0b1000), 2);
        assert_eq!(decode_current_el(0b1100), 3);
        let svc_esr = ((ESR_EC_SVC64 as u64) << 26) | (K1_SVC_IMM as u64);
        assert_eq!(decode_esr_ec(svc_esr), ESR_EC_SVC64);
        assert_eq!(decode_esr_iss(svc_esr), 1);
        assert!(is_expected_k1_svc(svc_esr));
        assert!(!is_expected_k1_svc(svc_esr + 1));
    }

    #[test]
    fn k1_abi_selftest_passes_without_alloc() {
        let report = run_k1_abi_selftest();
        assert_eq!(report.abi_ops, 12);
        assert!(report.cap_attenuate_ok);
        assert!(report.tlv_walk_ok);
        assert!(report.hw_trust_ok);
        assert!(report.codec_ok);
        assert!(report.all_passed);
    }

    #[test]
    fn format_k1_line_matches_expected_contract() {
        let mut buf = [0u8; 96];
        let len = format_k1_line(
            K1BootSummary {
                el: 1,
                vbar_ok: true,
                svc_ok: true,
                abi_ops: 12,
                tlv_ok: true,
            },
            &mut buf,
        );
        assert_eq!(&buf[..len], K1_EXPECTED_LINE);
        assert!(contains_k1_line(&buf[..len]));
        let err_len = format_k1_line(
            K1BootSummary {
                el: 2,
                vbar_ok: false,
                svc_ok: false,
                abi_ops: 0,
                tlv_ok: false,
            },
            &mut buf,
        );
        assert_eq!(
            &buf[..err_len],
            b"Mandrh Substrate-K K1 el=2 vbar=err svc=err abi_ops=0 tlv=err\n"
        );
    }
}
