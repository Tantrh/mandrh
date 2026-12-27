# Mandrh Architect Guide

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this guide to review architectural boundaries across Mandrh and the Sharbh Vyuha.

## Core Design Invariants

* **Two-ring ABI ([specs/abi.md](../specs/abi.md)):** Keep `mn-abi-v1` at `<= 12` transport-free operations. Place higher services behind `mandrh:abi@0.1.0-preview`.
* **Two-tier `fork_world()` membrane ([adr/0002-fork-world-membrane.md](../adr/0002-fork-world-membrane.md)):** Unmerged branches stay sealed at `AirgapLocal` and emit declarative `IntentPatch` proposals.
* **Hardened zero-SSH boot ([specs/uki.md](../specs/uki.md)):** Require unconditional `PCR 11` locking on success and error paths, `dm-crypt` plus `dm-integrity`, and atomic A/B rollback.
* **Channel-bound attestation ([specs/mesh.md](../specs/mesh.md)):** Bind every hardware quote to verifier nonce, peer node ID, and TLS exporter key.
* **One-way Vyuha boundary ([adr/0005-vyuha-governance.md](../adr/0005-vyuha-governance.md)):** Keep `mandrh -> sharbh` consumption pinned in `sharbh-binaries.lock`.

Practice 16 GiB branch budget checks with `cargo xtask learn start 03-branch-budget`.
