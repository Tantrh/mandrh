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
# Cookbook: Boot the Substrate-K K0–K31 QEMU Paths

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this cookbook to build `Substrate-K` and read the QEMU UART lines.
Install stable Rust `1.92.0+` and `qemu-system-aarch64` first.

## Step 1: Run the K0 Gate

```sh verify=cmd
cargo xtask k0
```

```sh verify=output
OK: k0 passed
```

The command builds `crates/mn-k` for `aarch64-unknown-none`.
It boots the ELF on QEMU `virt`, then boots it again on `virt,virtualization=on`.

## Step 2: Confirm the UART Lines

QEMU serial output must contain these lines:

```text
Mandrh Substrate-K K0
Mandrh Substrate-K K7 el=2 stage2=on hvc=ok s2_fault=ok
Mandrh Substrate-K K8 vmid=2 iso_fault=ok hvc=ok
Mandrh Substrate-K K30 s1_dma=32 s1_fault=16 gerr_irq=109 cmdq_rec=ok
Mandrh Substrate-K K31 strtab=2lvl tlbi_va=16 asid_sw=9 s1_dma2=32
```

Primary gate `MN-3` stays `planned` after `K31` passes.
