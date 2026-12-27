# ADR-0004: Channel-Bound Attestation and Two-Class Migration

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9

## Context

Unbound quotes allow relay attacks, `ARM MTE` is probabilistic (`1/16` bypass), and cross-ISA live RAM migration is impossible.

## Decision

Bind quotes to `BLAKE3("MN-ATTEST-V1" || verifier_nonce || peer_iroh_node_id || tls_exporter_key)`, persist monotonic `min_hw_tier`, append records into frozen `srx-audit.db` `attestations` (`JCS`), model `Attest::*` and `MemSafety::*` as orthogonal Cedar attributes, and separate Homogeneous Warm MicroVM Migration from Heterogeneous Semantic Checkpoint Migration.
