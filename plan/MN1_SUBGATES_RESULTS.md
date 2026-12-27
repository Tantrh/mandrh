# Mandrh Gate MN-1 Sub-Gate Verification Receipt

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Measured (Sub-Gates `MN-1.1`..`MN-1.3`)
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-27`

This receipt records the measured verification results for Mandrh sub-gates `MN-1.1`, `MN-1.2`, and `MN-1.3` with zero external runtime dependencies.

## Gate Results

| Gate | Scope | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `MN-1` | Immutable A/B Linux `UKI`, `PCR 11` lock, `dm-integrity`, and `VACUUM INTO` rollback | **Scaffold** | Pending live Linux KVM `Firecracker >= 1.19.0` boot measurement |
| `MN-1.1` | Unconditional `TPM PCR 11` extend and lock on success, error, and fault paths | **Measured** | `crates/mn-init/src/lib.rs` (`TpmPcrBackend`, `SoftwareTpmPcr11`, `PCR11_LOCK_SEPARATOR`) |
| `MN-1.2` | `dm-crypt` + `dm-integrity` `STATE`, `TPM` NV monotonic counter, and `VACUUM INTO` rollback | **Measured** | `crates/mn-init/src/lib.rs` (`StateSuperblock`, `StateMountGuard`, `AbBootManager`) |
| `MN-1.3` | Zero-Python pure-Rust `UKI` assembly recipe check and dry-run planner | **Measured** | `crates/mn-xtask/src/uki.rs` (`parse_uki_recipe`, `validate_uki_recipe`, `build_plan`) |

## Measured Checks

* `crates/mn-init/src/sha256.rs` passes NIST FIPS 180-4 `SHA-256` vectors and RFC 4231 `HMAC-SHA256` Test Cases `1` and `2`.
* `mn init-sim --json` passes `pcr11_locked_on_error=true`, `pcr11_locked_on_tpm_fault=true`, `rollback_detected=true`, `ab_rollback_verified=true`, `seed_rejects_secrets=true`, `breakglass_ttl_enforced=true`, and `all_passed=true`.
* `mn uki-plan --json` emits `zero_python=true`, `slot=SlotB`, `tries_left=3`, and steps `mkfs.erofs`, `veritysetup`, and `sbsign`.
* `cargo xtask uki-check` confirms zero `.py`, `.uki`, `.erofs`, `.iso`, `.img`, `.qcow2`, or `.vmlinuz` files and zero `ukify` or `mkosi` workflow commands.

## Primary Gate Status

Primary gate `MN-1` stays `scaffold`. It moves to `measured` only after a live Linux KVM host boots `Firecracker >= 1.19.0` with `userfaultfd`, `VMGenID` reseed, hardware `TPM PCR 11` lock, and real Slot-B `VACUUM INTO` rollback.

## Reproduce Locally

```sh
cargo xtask mn1
cargo xtask docs check
cargo xtask gates check
cargo xtask uki-check
```
