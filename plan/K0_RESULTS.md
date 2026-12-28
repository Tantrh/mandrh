# Mandrh Substrate-K K0 Verification Receipt

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-28`

This receipt records the `K0` boot-stub result. Primary gate `MN-3` stays `planned`.

## Gate Results

| Step | Scope | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `K0` | `#![no_std]` `mn-k` ELF prints a UART banner on QEMU `virt` | **Booted** | `cargo xtask k0` |
| `K1` | EL1 `VBAR_EL1` vector table, `SVC #1` trap, and `#![no_std]` `mn-abi` self-test on QEMU `virt` | **Booted** | `cargo xtask k0` |
| `MN-3` | Bare-metal Type-1 hypervisor with driver VMs and hardware `IOMMU` | **Planned** | `plan/MN3_SUBGATE_RESULTS.md` |

## Measured Output

* Host tests in `crates/mn-k` pass.
* `cargo build --release --target aarch64-unknown-none` produces `mn-k`.
* QEMU serial contains `Mandrh Substrate-K K0`.
* QEMU serial contains `Mandrh Substrate-K K1 el=1 vbar=ok svc=ok abi_ops=12 tlv=ok`.

## Reproduce Locally

```sh
cargo xtask k0
```
