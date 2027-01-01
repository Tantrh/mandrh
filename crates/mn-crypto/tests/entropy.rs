//! The operating system entropy source and its failure paths.

use mn_crypto::{Entropy32, OsEntropy};

struct Fails;

impl Entropy32 for Fails {
    fn fill(buf: &mut [u8; 32]) -> bool {
        buf.fill(0x5A);
        false
    }
}

struct Zeros;

impl Entropy32 for Zeros {
    fn fill(_: &mut [u8; 32]) -> bool {
        true
    }
}

#[test]
fn the_operating_system_gives_fresh_seeds() {
    let (first, second) = (OsEntropy::seed(), OsEntropy::seed());
    assert!(first.is_some());
    assert_ne!(first, second);
}

#[test]
fn a_failed_or_zero_source_gives_no_seed() {
    assert_eq!(Fails::seed(), None);
    assert_eq!(Zeros::seed(), None);
}
