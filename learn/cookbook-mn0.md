---
diataxis: howto
scope: shipped_001
paths:
  - "Cargo.toml"
  - "crates/mn-cli/src/main.rs"
  - ".srx/gates.yaml"
symbols:
  - "mn"
  - "cargo xtask mn0"
  - "cargo xtask docs check"
diagnostics:
  - "MN-0"
  - "MN_PCR11_LOCKED"
---
# Cookbook: Run MN-0 Status, Doctor, and Conformance

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this cookbook to check `mn-abi-v1` status, inspect doctor invariants, run `mn-sim`, and verify docs.
All steps run locally with stable Rust `1.92.0+`.

## Prerequisites

* Clone `mandrh` and install stable Rust `1.92.0+`.
* Verify your Rust toolchain first.

```sh verify=external
rustup --version
```

```sh verify=output
rustup 1.28.0
```

## Step 1: Check Mandrh Status

Run `mn status --json` to inspect version, substrate, and ABI operation count:

```sh verify=cmd
cargo run --bin mn -- status --json
```

```sh verify=output
"abi_ops":12
```

## Step 2: Run Doctor Checks

Run `mn doctor --json` to confirm `PCR 11`, `pixman` caps, `cuckoo_rejected`, and `mn-sim`:

```sh verify=cmd
cargo run --bin mn -- doctor --json
```

```sh verify=output
"ok":true
```

## Step 3: Run the `MN-0` Simulator

Execute `mn sim --json` to verify all `12` capability operations and TLV codecs:

```sh verify=cmd
cargo run --bin mn -- sim --json
```

```sh verify=output
"all_passed":true
```

## Step 4: Run `cargo xtask mn0` and Docs Checks

Verify workspace tests, `MN-0` conformance, headers, and `refcheck` offline:

```sh verify=cmd
cargo xtask docs check
```

```sh verify=output
OK: docs check passed
```
