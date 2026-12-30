# Preventive OS, Attestation, and Watchdog Assurance for Mandrh

* **Author:** `sarvex` (`sarvex@tantrh.com`)
* **Version:** `0.0.1`
* **Status:** Implemented
* **Date:** `2026-12-29`
* **Standard:** ASD-STE100 Issue 9
* **References:** [design/README.md](./README.md) | [design/mandrh.md](./mandrh.md) | [design/architecture.md](./architecture.md) | [design/roadmap.md](./roadmap.md) | [adr/0004-attestation-and-migration.md](../adr/0004-attestation-and-migration.md) | [AGENTS.md](../AGENTS.md) | [Sharbh Assurance](https://github.com/Tantrh/sharbh/blob/main/design/assurance.md)

## Overview

This document defines six preventive assurance controls (`MN-ASSURE-01..06`) for **Mandrh (`mn`)**.
These controls extend Sharbh `Track A` assurance (`SRX-ASSURE-01..03`, `05..08`) into hardware attestation, micro-VM isolation, and boot custody.
All controls preserve the one-way dependency boundary (`mandrh -> sharbh`) via SSH-signature-verified `sharbh-binaries.lock`.
They keep `VERSION = 0.0.1` inside Sharbh `ADR-0020` stop-loss gates (`MN-0` to `MN-3`).
They keep `crates/mn-xtask` and `crates/mn-site` pure Rust `std`-only with zero external dependencies.

### Clean-Room Boundary

All first-party controls, schemas, and tests are clean-room `Apache-2.0` work with DCO 1.1 trailers.
No `GPL-2.0` Linux kernel sources, proprietary firmware blobs, `.uki`, `.erofs`, `.img`, or `.iso` artifacts enter the repository.

### Mapping to Sharbh `Track A`

| Mandrh Control | Sharbh Control | Primary Crates | Enforcement Point |
| :--- | :--- | :--- | :--- |
| `MN-ASSURE-01` | `SRX-ASSURE-03`, `06` | `mn-attest`, `mn-abi` | Quote and `SPDM 1.3` verify |
| `MN-ASSURE-02` | `SRX-ASSURE-02`, `08` | `mn-vmm` | `fork_world()` and watchdog |
| `MN-ASSURE-03` | `SRX-ASSURE-01`, `02` | `mn-attest` | `PagedKvPool` and frontier |
| `MN-ASSURE-04` | `SRX-ASSURE-06`, `08` | `mn-init` | `UKI`, `TPM PCR 11`, lock |
| `MN-ASSURE-05` | `SRX-ASSURE-07` | `mn-k`, `mn-sim`, `mn-abi` | Ring-0 and micro-core ABI |
| `MN-ASSURE-06` | `SRX-ASSURE-08` | `mn-attest`, `mn-xtask` | Audit chain and liveness |

## The Problem

Six gaps weaken preventive OS and substrate assurance across Mandrh:

1. `EXT_TAG_MANDRH_ATTEST = 0x0007` needs `SPDM 1.3` device measurement chains and `5 B` vs `7 B` TLV header alignment with Sharbh (`MN-ASSURE-01`).
2. Speculative `fork_world()` branches require continuous enforcement of `VMGenID`, multi-libc `PRNG` reseeds, and `userfaultfd` watchdog reaping (`MN-ASSURE-02`).
3. Untrusted guests sharing host `PagedKvPool` slabs need strict timing suppression and `10 KiB` frontier caps (`MN-ASSURE-03`).
4. `sharbh-binaries.lock` must exclude library-only `srx-onnx` and enforce `8` SSH-signed executable binaries under zero-SSH `UKI` boot (`MN-ASSURE-04`).
5. Bare-metal `#![no_std]` `mn-k` (`vTimer PPI 27`, Stage-2 RO fault traps, PSCI reset) must stay aligned with `<= 12`-op `mn-abi-v1` (`MN-ASSURE-05`).
6. `mn-attest::audit_chain` needs schema parity with Sharbh `"srx_assure_v1"` and clean-twin/planted-positive liveness fixtures (`MN-ASSURE-06`).

## Goals

* **G-1 (`MN-ASSURE-01`):** Bind `SPDM 1.3` measurements and `MN-ATTEST-V1` quotes to channel keys with anti-rollback CRL enforcement.
* **G-2 (`MN-ASSURE-02`):** Seal speculative `fork_world()` branches at `AirgapLocal` and reap stalled faults within `5 s`.
* **G-3 (`MN-ASSURE-03`):** Isolate `PagedKvPool` slabs with keyed `BLAKE3` + `HMAC` tags and cap semantic frontiers at `10 KiB`.
* **G-4 (`MN-ASSURE-04`):** Extend and lock `TPM PCR 11` unconditionally and pin `8` executable Sharbh binaries via `sshsig`.
* **G-5 (`MN-ASSURE-05`):** Verify `#![no_std]` `mn-k` traps and the `<= 12`-op `mn-abi-v1` micro-core on `mn-sim`.
* **G-6 (`MN-ASSURE-06`):** Align `audit_chain.rs` with `"srx_assure_v1"` and fail closed with exit `1` on inert detectors (`V-INV-04`).

## Non-Goals

* Adding reverse Cargo dependencies from `sharbh` into `mandrh`.
* Adding Python image scripts (`ukify`, `mkosi`), `.sh`, `.bash`, or `.ps1` build scripts.
* Committing `GPL-2.0` kernel sources, firmware blobs, or built disk images.
* Enabling LAN or IPv6 maintenance SSH listeners inside appliance images.

## Technical Plan

```mermaid
flowchart LR
  Boot["MN-ASSURE-04 UKI and PCR 11"] --> Att["MN-ASSURE-01 SPDM 1.3 Quote"]
  Att --> Abi["MN-ASSURE-05 mn-k and mn-abi"]
  Abi --> Fork["MN-ASSURE-02 fork_world Guard"]
  Fork --> Kv["MN-ASSURE-03 PagedKvPool"]
  Kv --> Aud["MN-ASSURE-06 Audit and Liveness"]
```

### `MN-ASSURE-01` — Channel-Bound `SPDM 1.3` and Quote Attestation

Extend `crates/mn-attest` (`mac_envelope.rs`, `eat_claims.rs`, `cert_chain_model.rs`, `tcb_policy.rs`, `revocation.rs`, `spdm.rs`).
The MAC envelope uses a Mandrh format. The certificate chain model does not verify vendor signatures.

* Compute `BLAKE3("MN-ATTEST-V1" || verifier_nonce || peer_iroh_node_id || tls_exporter_key)` to stop Cuckoo relay attacks.
* Verify `SPDM 1.3` peripheral measurement digests before accepting GPU or accelerator memory into a trusted guest.
* Enforce monotonic `min_hw_tier` and `CrlEpochRollback` checks in constant time (`ct_eq_32`).
* Align `EXT_TAG_MANDRH_ATTEST = 0x0007` TLV header width (`5 B` vs `7 B`) across `mn-attest` and Sharbh `srx-proto`.

### `MN-ASSURE-02` — Speculative `fork_world()` Containment and Watchdog

Harden `crates/mn-vmm` (`watchdog.rs`, `membrane.rs`, `prng_reseed.rs`, `uffd_pager.rs`, `proxy_airlock.rs`).

* Seal every unmerged `fork_world()` branch at `AirgapLocal` and emit declarative `IntentPatch` proposals only.
* Require strictly advancing `VMGenID` and `RESEED_ALL_REQUIRED` across `glibc`, `musl`, `ThreadRng`, and `OpenSSL DRBG`.
* Reap unacknowledged `userfaultfd` stalls after `DEFAULT_UFFD_STALL_TIMEOUT_MS = 5_000`.
* Enforce seccomp and cgroup limits (`seccomp.rs`, `cgroup_limits.rs`) on every micro-VM worker.

### `MN-ASSURE-03` — `PagedKvPool` Isolation and Frontier Bounds

Harden `crates/mn-attest/src/kv_pool.rs` and `crates/mn-attest/src/migration.rs`.

* Key slabs by `BLAKE3(model_sha256 || kv_quant || backend_abi || label_root || HMAC(lineage_or_tenant_key, token_ids))`.
* Suppress `cache_hit` and `prefill_ms` fields for untrusted guests to block timing side channels.
* Reject cross-ISA semantic token frontiers above `MAX_SEMANTIC_FRONTIER_BYTES = 10 * 1024`.

### `MN-ASSURE-04` — Zero-SSH `UKI` Boot, `TPM PCR 11`, and Lock Custody

Harden `crates/mn-init` (`tpm2_wire.rs`, `nv_counter.rs`, `dm_live.rs`, `state_aead.rs`, `sshsig.rs`, `cmdline_policy.rs`, `sysctl_policy.rs`).

* Extend and lock `TPM PCR 11` unconditionally on both mount success and mount error.
* Protect `STATE` with `dm-crypt` and `dm-integrity` bound to a `TPM` NV monotonic counter.
* Pin `8` SSH-signed executable Sharbh binaries in `sharbh-binaries.lock` and exclude library-only `srx-onnx`.
* Ban LAN and IPv6 maintenance listeners across boot cmdline and sysctl policies.

### `MN-ASSURE-05` — `mn-k` Ring-0 Invariants and `mn-abi-v1` Micro-Core

Keep `#![no_std]` `crates/mn-k` and `crates/mn-abi` aligned on `crates/mn-sim`.

* Keep `mn-abi-v1` transport-free at `<= 12` operations; evolve higher services through `ext_bytes` TLV (`N-1` compatible).
* Verify `vTimer PPI 27`, Stage-2 read-only fault traps, and PSCI reset paths fail closed.
* Preserve zero `unsafe` exposure outside explicit `#![no_std]` hardware leaf modules.

### `MN-ASSURE-06` — Audit Chain Parity, Liveness, and `mn-xtask` Gate

Align `crates/mn-attest/src/audit_chain.rs` with Sharbh `"srx_assure_v1"` and `AuditProofBundleV1` (`SRX-ASSURE-08`).

* Record control ID, outcome (`pass`, `hold`, `deny`, `exhausted`, `inert`), and liveness digest inside chained entries.
* Add clean-twin and planted-positive liveness fixtures returning `DetectorInert` (exit `1`, `V-INV-04` parity).
* Drive pinned C `Interop` tools (`mkfs.erofs`, `veritysetup`, `sbsign`) strictly from pure-Rust `crates/mn-xtask`.

## Alternatives Considered

| Alternative | Benefit | Drawback | Decision |
| :--- | :--- | :--- | :--- |
| Accept unchannel-bound attestation quotes. | Simpler wire format. | Vulnerable to Cuckoo relay attacks. | Reject; bind nonce, node ID, and TLS exporter key. |
| Share `PagedKvPool` slabs across untrusted guests. | Higher cache hit rate. | Leaks prompt timing across tenants. | Reject; isolate slabs and suppress timing fields. |
| Use Python `ukify`/`mkosi` scripts. | Familiar Linux packaging. | Violates pure-Rust `mn-xtask` rule. | Reject; drive pinned tools from `crates/mn-xtask`. |
| Include `srx-onnx` in `sharbh-binaries.lock`. | Lists every crate name. | `srx-onnx` is library-only, not executable. | Reject; pin `8` executable binaries only. |

## Implementation Roadmap

| Phase | Scope | Status | Commit | Exit Criterion |
| :--- | :--- | :--- | :--- | :--- |
| `M1` | `MN-ASSURE-04`, `MN-ASSURE-05` | Implemented | `6a6807a7` | `FORBIDDEN_LIBRARY_CRATES` lockfile guard, `mn-k` traps, and `mn-sim` `mn-abi-v1` barrier tests pass. |
| `M2` | `MN-ASSURE-02`, `MN-ASSURE-03` | Implemented | `eb43f167` | `SpeculativeForkGuard`, `PagedKvPool` isolation, and `10 KiB` frontier cap tests pass. |
| `M3` | `MN-ASSURE-01`, `MN-ASSURE-06` | Implemented | `c7922a5b` | Quote-TLV handshake guard, `SPDM 1.3` peripheral verifier (`spdm.rs`), `"srx_assure_v1"` audit chain, and 5-pair liveness suite pass. |

Note: `sharbh-binaries.lock` pins all `8` executable Sharbh binaries (`srx-onnx` and `srx-oracle` excluded).
`EXT_TAG_MANDRH_ATTEST` (`0x0007`) uses Sharbh's `7 B` TLV header (`47 B` frame).
`cargo xtask gates check` verifies `MN-ASSURE-06` liveness wiring on every run.

## Verification Plan

* Confirm `MN-ATTEST-V1` rejects mismatched bindings, downgraded `min_hw_tier`, and rolled-back CRL epochs.
* Confirm `SPDM 1.3` rejects tampered measurement digests, firmware SVN rollbacks, revoked leaf keys, and channel-binding swaps.
* Confirm `fork_world()` branches reject stale `VMGenID`, missing `PRNG` reseeds, and stalled `userfaultfd` faults past `5 s`.
* Confirm `PagedKvPool` suppresses `cache_hit` and `prefill_ms` for untrusted guests and rejects frontiers above `10 KiB`.
* Confirm `TPM PCR 11` locks on both mount success and failure and `sharbh-binaries.lock` verifies `8` binaries.
* Confirm `mn-attest` liveness fixtures exit `1` on `DetectorInert` (`V-INV-04`).
* Run `cargo xtask docs check`, `cargo xtask gates check`, `cargo xtask plan check`, `cargo xtask agents check`, `cargo xtask site check`, and `cargo xtask uki-check`.

## SWOT Analysis

* **Strengths:** Hardware-rooted attestation, zero-SSH boot posture, pure-Rust `mn-xtask`, and clean one-way `mandrh -> sharbh` boundary.
* **Weaknesses:** Full `SPDM 1.3` peripheral verification depends on target host firmware support.
* **Opportunities:** Supplies appliance and confidential-compute teams with offline verifiable boot and runtime receipts.
* **Threats:** Future wire changes can break cross-repo negotiation if `0x0007` golden vectors drift from Sharbh.

## STRIDE Threat Model

| Threat | Control | Scenario | Mitigation |
| :--- | :--- | :--- | :--- |
| Spoofing | `MN-ASSURE-01`, `04` | Relay forwards stale quote or swapped binary. | Bind `MN-ATTEST-V1` to TLS exporter; verify `sshsig` lock. |
| Tampering | `MN-ASSURE-01`, `04` | Attacker alters `STATE` disk or rolls back CRL. | Enforce `dm-integrity`, NV counter, and CRL epoch check. |
| Repudiation | `MN-ASSURE-06` | Boot or fork failure leaves no trail. | Append `"srx_assure_v1"` records to `audit_chain.rs`. |
| Information Disclosure | `MN-ASSURE-03` | Guest infers prompt tokens from KV cache timing. | Key slabs with `HMAC` and suppress timing fields. |
| Denial of Service | `MN-ASSURE-02`, `03` | Stalled guest page fault or huge frontier blocks host. | Reap after `5 s` watchdog; cap frontier at `10 KiB`. |
| Elevation of Privilege | `MN-ASSURE-02`, `05` | Speculative branch escapes to network or Ring-0. | Seal at `AirgapLocal` and trap Stage-2 RO faults in `mn-k`. |

## Competitive Positioning and TCO

Zero-SSH `UKI` appliances cut patch and bastion overhead compared with general-purpose agent VMs.
Pure-Rust `mn-xtask` and `mn-site` eliminate Python build-environment drift across developer machines and CI.
Host-side `PagedKvPool` isolation enables multi-tenant model sharing without per-guest model weight duplication.

## Jobs-to-be-Done, Personas, and Switching Costs

* **Appliance Operator:** Needs unattended, tamper-evident boot with zero SSH exposure.
* **Hypervisor Engineer:** Needs deterministic `fork_world()` containment, `VMGenID` reseeds, and `5 s` fault reaping.
* **Security Auditor:** Needs offline `SPDM 1.3`, `PCR 11`, and `"srx_assure_v1"` audit chain verification.
* **Switching Cost:** Teams keep running Sharbh unchanged; Mandrh layers underneath via one-way `sharbh-binaries.lock`.

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Effect | Severity | Detection | Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| `0x0007` TLV header mismatch | Quote frame rejected by Sharbh. | High | Cross-repo golden test | Use Sharbh's `7 B` TLV header (`47 B` frame). |
| Missing `PRNG` reseed on fork | Duplicate nonce generation in guest. | Critical | `VmGenIdGuard` barrier | Require `RESEED_ALL_REQUIRED` before resume. |
| `PCR 11` unlocked on error | Late boot tampering unmeasured. | Critical | `mn-init` unit test | Extend and lock `PCR 11` on both success and error. |
| Inert attestation detector | Forged quote accepted. | Critical | Clean-twin + planted fixture | Return `DetectorInert` and exit `1`. |

## Go-to-Market (GTM) Strategy

Ship `MN-ASSURE-01..06` inside Sharbh `ADR-0020` stop-loss gates (`MN-0` to `MN-3`) as default appliance posture.
Target headless confidential-agent deployments that need verifiable boot and hardware attestation without Python tooling.
Publish offline verification recipes and sample `mn-sim` receipts on `https://mandrh.dev/`.

## Research Evidence Base

| Paper | Relation | Grounding in This Design |
| :--- | :--- | :--- |
| [`2510.19207v2`](https://arxiv.org/abs/2510.19207v2) | `adopt` | *DataFilter* motivates isolating speculative `fork_world()` branches from host state (`MN-ASSURE-02`). |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | *Cedar* governs `IntentPatch` replay through `AgentPolicyGate` after fork merge (`MN-ASSURE-02`). |
| [`W2967772953`](https://openalex.org/W2967772953) | `adopt` | *in-toto* grounds `sharbh-binaries.lock` custody and `"srx_assure_v1"` audit parity (`MN-ASSURE-04`, `06`). |
