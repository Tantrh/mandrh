//! Mandrh wrapper around shared pure-`std` `learn_core`.

use std::path::Path;

use crate::learn_core;

/// Locked SHA-256 of `learn_core.rs` (kept byte-identical across all four Vyuha repos).
#[cfg(test)]
pub const EXPECTED_LEARN_CORE_SHA256: &str =
    "d26521a09ca92ff3bce95ab47763eb96cb3d9a6948c0510a1dcec9252380300c";

/// Run `cargo xtask learn` subcommands against `repo_root`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let code = learn_core::run_learn_cli(repo_root, args)?;
    if code == 0 {
        Ok(())
    } else {
        Err(format!("learn command failed with exit code {code}."))
    }
}

#[cfg(test)]
mod tests {
    use super::EXPECTED_LEARN_CORE_SHA256;
    use crate::sha256::sha256_hex;

    #[test]
    fn learn_core_sha256_matches_expected_parity() {
        let actual = sha256_hex(include_bytes!("learn_core.rs"));
        assert_eq!(
            actual, EXPECTED_LEARN_CORE_SHA256,
            "learn_core.rs SHA-256 {actual} != expected {EXPECTED_LEARN_CORE_SHA256}"
        );
    }
}
