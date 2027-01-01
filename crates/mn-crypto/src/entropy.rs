//! Seeds from the operating system random number generator.

/// A source of 32-byte seeds.
pub trait Entropy32 {
    /// Fills `buf`. Returns `false` if the source cannot supply random bytes.
    fn fill(buf: &mut [u8; 32]) -> bool;

    /// A fresh seed. `None` if the source fails or supplies only zeros.
    fn seed() -> Option<[u8; 32]> {
        let mut buf = [0u8; 32];
        (Self::fill(&mut buf) && buf != [0u8; 32]).then_some(buf)
    }
}

/// The operating system generator. `wasm32` has none, so it always fails there.
pub struct OsEntropy;

impl Entropy32 for OsEntropy {
    #[cfg(not(target_arch = "wasm32"))]
    fn fill(buf: &mut [u8; 32]) -> bool {
        getrandom::fill(buf).is_ok()
    }

    #[cfg(target_arch = "wasm32")]
    fn fill(_: &mut [u8; 32]) -> bool {
        false
    }
}
