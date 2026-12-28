//! Host-testable `Substrate-K` K0 contracts: banner bytes and PL011 transmit.
//!
//! The bare-metal binary lives in `src/main.rs`. This library stays `#![no_std]`
//! so the same banner and UART policy compile on the host and on the stub.

#![no_std]

/// Exact UART banner emitted by the K0 boot stub.
pub const K0_BANNER: &[u8] = b"Mandrh Substrate-K K0\n";

/// QEMU `virt` PL011 UART base address.
pub const PL011_BASE: usize = 0x0900_0000;

/// PL011 data register offset.
pub const PL011_DR: usize = 0x00;

/// PL011 flag register offset.
pub const PL011_FR: usize = 0x18;

/// PL011 transmit FIFO full bit.
pub const PL011_FR_TXFF: u32 = 1 << 5;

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
}
