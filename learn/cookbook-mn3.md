---
diataxis: howto
scope: shipped_001
paths:
  - "Cargo.toml"
  - "crates/mn-sim/src/ring0.rs"
  - ".srx/gates.yaml"
symbols:
  - "mn"
  - "cargo xtask mn3"
  - "cargo xtask learn"
diagnostics:
  - "MN-3"
  - "MN-3.1"
---
# Cookbook: Run MN-3 Ring-0 IOMMU and Track-B Boundary Checks

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this cookbook to verify the `Substrate-K` `#![no_std]` simulator, `IOMMU` DMA window rules, and Track-B boundary checks.
All commands run offline with stable Rust `1.92.0+` and zero root privileges.

## Step 1: Run the `Substrate-K` Ring-0 Simulator

Verify `#![no_std]` isolation, unprivileged driver enforcement, `IOMMU` disjoint windows, and fault quarantine:

```sh verify=cmd
cargo run --bin mn -- ring0-sim --json
```

```sh verify=output
"iommu_isolation_verified":true
```

## Step 2: Run the Full `MN-3` Gate

Run workspace tests, `mn ring0-sim`, `mn doctor`, and the zero-Track-A boundary check:

```sh verify=cmd
cargo xtask mn3
```

```sh verify=output
OK: MN-3.1 measured sub-gate passed.
```

## Step 3: Practice the Ring-0 `IOMMU` Kata

Start Kata `04-ring0-iommu` inside the local gitignored `.srx/learn-scratch/` directory:

```sh verify=cmd
cargo xtask learn start 04-ring0-iommu
```

```sh verify=output
04-ring0-iommu
```

Follow the printed test failure to enforce disjoint unprivileged DMA ranges.
Run `cargo xtask learn check 04-ring0-iommu` until the test passes.
