# Mandrh `Substrate-K` Bare-Metal Hypervisor Specification

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Planned (`MN-3` Track B Horizon)
* **Standard:** ASD-STE100 Issue 9

* **Implementation language:** Strictly `#![no_std]` stable Rust (zero `Shulni` Ring-0 host kernel, preserving Sharbh `ADR-0009` Decision #1).
* **ABI reuse:** Implements the exact `12`-operation `mn-abi-v1` micro-core verified on `crates/mn-sim`.
* **Driver isolation:** Runs Linux or FreeBSD kernels strictly as unprivileged IOMMU-isolated `VFIO` driver VMs beneath the microkernel, turning driver crashes into restartable compartments while keeping core crates `Apache-2.0`.
* **Track A boundary:** Zero build or runtime dependency flows from `SharbhDev/sharbh` into `Substrate-K`.
