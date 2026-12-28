---
diataxis: howto
scope: shipped_001
paths:
  - "crates/mn-k/src/main.rs"
  - "crates/mn-k/src/lib.rs"
  - "specs/hypervisor.md"
symbols:
  - "cargo xtask k0"
diagnostics:
  - "MN-3"
---
# Cookbook: Boot the Substrate-K K0 UART Stub

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this cookbook to build the `Substrate-K` `K0` stub and read the QEMU UART banner.
Install stable Rust `1.92.0+` and `qemu-system-aarch64` first.

## Step 1: Run the K0 Gate

```sh verify=cmd
cargo xtask k0
```

```sh verify=output
OK: k0 passed
```

The command builds `crates/mn-k` for `aarch64-unknown-none`.
It then boots the ELF on QEMU `virt`.

## Step 2: Confirm the Banner

QEMU serial output must contain this line:

```text
Mandrh Substrate-K K0
```

Primary gate `MN-3` stays `planned` after `K0` passes.
