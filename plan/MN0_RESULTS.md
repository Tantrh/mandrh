# Mandrh Gate MN-0 Verification Receipt

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Measured
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-27`

This receipt records the `MN-0` measured gate results for `SharbhDev/mandrh` with zero external runtime dependencies.

## Gate Results

| Gate | Scope | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `MN-0` | Capability micro-core (`mn-abi-v1`) and `#![no_std]` simulator (`mn-sim`) | **Measured** | `cargo xtask mn0` (`12/12` opcodes, `32`-slot reuse, `4`-level cascade revoke) |
| `MN-0.1` | `mn-abi-v1` `<= 12`-op transport-free TLV contract | **Measured** | `crates/mn-abi/src/lib.rs` (`TLV_HEADER_BYTES = 5`, `walk_tlv_stream`) |
| `MN-0.2` | Tier A/B `fork_world()`, `BranchBudget`, and `AirgapLocal` membrane | **Measured** | `crates/mn-vmm/src/lib.rs` (`ForkWorldSession`, `7`-dimension budget) |
| `MN-0.3` | Pure-CPU `pixman` Wayland caps and `1`-app-per-`XWayland` isolation | **Measured** | `crates/mn-vmm/src/lib.rs` (`PixmanWaylandCaps::validate`) |

## Measured CLI Output

* `mn sim --json`: `ops_verified=12`, `slots_tested=32`, `generation_reuse_ok=true`, `cascade_revocations=3`, `reseed_barrier_enforced=true`, `tlv_entries_walked=2`, `all_passed=true`.
* `mn doctor --json`: `ok=true`, `pcr11_unconditional=true`, `pixman_cap_ok=true`, `cuckoo_rejected=true`, `sim_ok=true`, `max_branches_16gib=1`.

## Reproduce Locally

```sh
cargo xtask mn0
cargo xtask docs check
cargo xtask gates check
```
