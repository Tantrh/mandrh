# ADR-0006: Cryptographic Primitive Policy

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9
* **Related:** [ADR-0003](./0003-uki-hardening-and-legal.md), [ADR-0004](./0004-attestation-and-migration.md)

## Context

The core crates had no third-party dependencies. They contained hand-written hash functions and test doubles for signatures. No record said which code is safe to trust.

## Decision

1. Use established `RustCrypto` and `dalek` crates for standard primitives. Prefer pure Rust builds.
2. Put each primitive behind a first-party trait in `mn-crypto`. Call sites do not name a third-party crate.
3. Test each primitive with published known-answer vectors.
4. Keep `mn-abi` free of dependencies. Its capability audit chain keeps a first-party `SHA-256` with `FIPS 180-4` vectors.
5. Keep `mn-xtask` and `mn-site` on the Rust standard library only.
6. Do not give a custom construction the name of a standard algorithm.
7. State the audit status of each crate. Do not call a crate audited without a published report.

The project does not require an audit of the exact version in use. On 2026-12-30, no candidate crate had a published audit of its current version.

## Primitives in `0.1.0`

| Primitive | Source | Published audit | Vectors | Work |
| :--- | :--- | :--- | :--- | :--- |
| `SHA-256` | `sha2` | None found | `FIPS 180-4` | Issue 8 |
| `HMAC-SHA-256` | `hmac` | None found | `RFC 4231` | Issue 8 |
| `HKDF-SHA-256` | `hkdf` | None found | `RFC 5869` | Issue 8 |
| `BLAKE3` | `blake3` with `pure` | None found | Official vectors | Issue 8 |
| `Ed25519` | `ed25519-dalek` | `Quarkslab`, older version | `RFC 8032` | Issue 22 |
| `XChaCha20-Poly1305` | `chacha20poly1305` | `NCC Group`, older version | Draft `XChaCha` vectors | Issue 24 |
| `ECDSA P-256` and `P-384` | `p256`, `p384` | None found | `Wycheproof` | Issue 27 |
| `RSA` verification | `rsa` `0.10` or later | None found | `Wycheproof` | Issue 27 |
| `DER` and `X.509` parsing | `der`, `x509-cert` | None found | Vendor `TPM` chain | Issue 27 |
| Operating system entropy | `getrandom` | Not checked | None. Failure-path tests | Issue 52 |

`rsa` versions before `0.10.0` have the `RUSTSEC-2023-0071` advisory. Do not use them.

## Deferred to `MN-2`

* **`ML-DSA-65`:** No mature crate has a published audit. Break-glass stays off in `0.1.0`.
* **`SPAKE2+`:** No mature crate implements `RFC 9383`. Public-key seeds cover pairing in `0.1.0`.

## STATE Records

`XChaCha20-Poly1305` replaces the custom `HKDF` keystream construction. The record format gets a version field. No real `STATE` data exists, so `0.1.0` has no migration from the old format.

Each nonce comes from the random number generator. A fork must reseed that generator before it seals a record.

## Custom Constructions

These constructions are first-party code without an external review:

* The `BLAKE3` symmetric ratchet channel.
* The `BLAKE3` Encrypt-then-MAC key envelope.
* The `HMAC` over `BLAKE3` cache lineage key.
* The `BLAKE3` authentication tags in the attestation token, the MAC envelope and the certificate chain model.

The certificate chain model does not verify vendor signatures. `mn-attest` module `ek_chain` verifies `TPM` `EK` chains to pinned Intel and Google virtual `TPM` roots. It does not check revocation. The MAC envelope is not `COSE_Sign1`.

## Consequences

* The core crates now have third-party dependencies. `cargo deny` checks them.
* `deny.toml` allows `Unicode-3.0` for `unicode-ident` only. `ed25519-dalek` and `der` need that crate at build time.
* Hand-written `SHA-256` and `BLAKE3` code leaves `mn-init` and `mn-attest`.
* A reader must not treat a passed vector test as an audit.
