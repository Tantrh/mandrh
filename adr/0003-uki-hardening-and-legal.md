# ADR-0003: Hardened Zero-SSH Linux `UKI` and Two-Stage Legal Posture

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9

## Context

Zero-SSH Linux appliances face Talos December 2026 TPM/STATE/maintenance advisories, A/B database downgrade bricking, and `GPL-2.0` CCS obligations on prebuilt images.

## Decision

Mandate public-key/`SPAKE2+` USB seeds, unconditional `TPM PCR 11` locking on success and error, `dm-crypt` + `dm-integrity` chained to a `TPM` NV monotonic counter, interactive `id-MLDSA65-Ed25519-SHA512` break-glass, and `VACUUM INTO` Slot-A `srx-kernel.db` rollback. Ship pure-Rust `Apache-2.0` `mn-xtask` builder recipes from Day 1; gate any segregated prebuilt image lane behind `MN-1`.

[ADR-0006](./0006-crypto-policy.md) defers `SPAKE2+` and `ML-DSA-65` break-glass to `MN-2`.
