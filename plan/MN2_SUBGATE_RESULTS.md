# Mandrh Gate MN-2 Sub-Gate Verification Receipt

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Measured (Sub-Gate `MN-2.1`)
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-27`

This receipt records the measured verification results for Mandrh sub-gate `MN-2.1` with zero external runtime dependencies.

## Gate Results

| Gate | Scope | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `MN-2` | Channel-bound attestation, `SSI` mesh, and pinned `VFIO` GPU lane | **Scaffold** | Pending live `iroh` mesh, hardware quotes, and pinned `VFIO` GPU lane |
| `MN-2.1` | Channel-bound `MN-ATTEST-V1` quotes and monotonic `min_hw_tier` | **Measured** | `crates/mn-attest/src/lib.rs` (`BLAKE3`, `PairedPeerLedger`, `AttestWirePayload`) |

## Measured Checks

* `crates/mn-attest/src/blake3.rs` matches official `BLAKE3` test vectors (`""`, `"abc"`, and the `2048`-byte multi-chunk vector).
* `compute_binding_digest` binds `BLAKE3("MN-ATTEST-V1" || verifier_nonce || peer_iroh_node_id || tls_exporter_key)` and compares digests in constant time.
* `PairedPeerLedger` rejects unregistered peers and enforces monotonic `min_hw_tier` ratchets with zero silent downgrade.
* `AttestWirePayload` encodes and decodes the `45`-byte non-critical `EXT_TAG_MANDRH_ATTEST` (`0x0007`) TLV frame with zero reserved bytes.
* `AttestationAuditRecord` formats canonical RFC 8785 `JCS` JSON with sorted keys and computes its `BLAKE3` digest.
* `CollateralBundle` rejects expired offline collateral, and `select_migration_class` separates Homogeneous Warm from Heterogeneous Semantic (`< 10 KiB`) migration.
* `mn attest-sim --json` and `mn doctor --json` both report `all_passed=true` and `attest_sim_ok=true`.

## Primary Gate Status

Primary gate `MN-2` stays `scaffold`. It moves to `measured` only after live `iroh` peer transport verifies hardware `SEV-SNP`, `TDX`, or `CCA` quotes and pinned `VFIO` GPU lanes pass isolation checks.

## Reproduce Locally

```sh
cargo xtask mn2
cargo xtask docs check
cargo xtask gates check
```
