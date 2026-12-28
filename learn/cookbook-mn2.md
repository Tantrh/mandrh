---
diataxis: howto
scope: shipped_001
paths:
  - "Cargo.toml"
  - "crates/mn-attest/src/lib.rs"
  - "crates/mn-attest/src/mesh_live.rs"
  - "crates/mn-vmm/src/gui_vfio.rs"
  - ".srx/gates.yaml"
symbols:
  - "mn"
  - "cargo xtask mn2"
  - "cargo xtask gates check"
diagnostics:
  - "MN-2"
  - "MN-2.1"
  - "MN_ATTEST_BINDING"
---
# Cookbook: Run MN-2 Attestation, KV Pool, Migration, and Audit Checks

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this cookbook to verify channel-bound attestation, two-class migration, `PagedKvPool` isolation, audit hash chains, and `VFIO` GPU policies locally.
All steps run offline with stable Rust `1.92.0+`.

## Step 1: Verify Channel-Bound Attestation

Check `BLAKE3` `MN-ATTEST-V1` quote binding, monotonic `min_hw_tier`, and `.srx-depot/` collateral:

```sh verify=cmd
cargo run --bin mn -- attest-sim --json
```

```sh verify=output
"blake3_binding_verified":true
```

## Step 2: Check Two-Class Migration Rules

Confirm key re-wrap waits for destination attestation and cross-ISA checkpoints stay under `10 KiB`:

```sh verify=cmd
cargo run --bin mn -- migration-check --json
```

```sh verify=output
"all_passed":true
```

## Step 3: Verify `PagedKvPool` and Audit Hash Chain

Test Lineage+IFC slab isolation and frozen `user_version = 1` audit chain integrity:

```sh verify=cmd
cargo run --bin mn -- kv-check --json
```

```sh verify=output
"ifc_lattice_enforced":true
```

```sh verify=cmd
cargo run --bin mn -- audit-check --json
```

```sh verify=output
"tamper_detected":true
```

## Step 4: Verify `XWayland` and `VFIO` GPU Policy

Confirm 1-app-per-`XWayland` caps, host unbind, and mandatory FLR reset:

```sh verify=cmd
cargo run --bin mn -- gui-check --json
```

```sh verify=output
"flr_reset_enforced":true
```

## Step 5: Probe Live Mesh Readiness

Record `iroh`, `VFIO`, and `swtpm` readiness. Keep the hardware quote unverified:

```sh verify=cmd
cargo run --bin mn -- mesh-live-check --json
```

```sh verify=output
"mn2_hw_ready":false
```

## Step 6: Run the Full `MN-2` Gate

Execute workspace tests and all `MN-2` CLI checks:

```sh verify=cmd
cargo xtask mn2
```

```sh verify=output
OK: MN-2.1 measured sub-gate passed.
```
