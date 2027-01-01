---
name: check
description: "Run Mandrh workspace, xtask, gate, site, and boot-stub checks."
disable-model-invocation: true
---

Arguments: `<argument>` (optional `--full`).

1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
2. Run `cargo fmt -- --check`, Clippy, and tests with `--manifest-path` for `crates/mn-xtask/Cargo.toml` and `crates/mn-site/Cargo.toml`.
3. Run the repository checks:
   ```sh
   cargo xtask docs check
   cargo xtask gates check
   cargo xtask plan check
   cargo xtask agents check
   cargo xtask changelog check
   cargo xtask site check
   cargo xtask uki-check
   ```
4. If you changed `crates/mn-k/`, run `cargo xtask k0`. This check needs QEMU.
5. With `--full`, also run `cargo xtask k0`, `cargo xtask mn0`, `mn1`, `mn2`, `mn3`, `cargo xtask learn check --all`, and `cargo xtask deny`.
6. Report each command and its exit status. Report a skipped check as skipped.

<!-- srx:door:generated -->
