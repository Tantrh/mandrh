# Mandrh Developer Guide

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this guide when you modify Mandrh runtime crates, CLI commands, automation, or `mn-site`.

## Crate Lints and Standards

* Root `Cargo.toml` enforces `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, and `rust_2018_idioms = "deny"`.
* `crates/mn-xtask` and `crates/mn-site` remain excluded from the root workspace so automation stays fast and standalone.
* Zero Python, Bash, or PowerShell scripts belong under build automation. Use `cargo xtask`.

## Operator CLI

Use `mn help` for daily verbs. Use `mn check <name>` for one compatibility suite.
Keep old verbs such as `mn membrane-check` for scripts and receipts.

## Common Verification Commands

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p mn-cli --test reference_facts
cargo clippy --manifest-path crates/mn-xtask/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path crates/mn-xtask/Cargo.toml
cargo clippy --manifest-path crates/mn-site/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path crates/mn-site/Cargo.toml
```

Practice quote binding with `cargo xtask learn start 02-quote-binding`.
