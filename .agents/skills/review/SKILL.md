---
name: review
description: "Perform a read-only cold-context review against Mandrh invariants."
disable-model-invocation: true
---

Arguments: `<argument>` (commit SHA, branch range, `HEAD`, or `--pr <n>`).

This door is strictly read-only. Do not write to GitHub or Git.

1. Inspect only the target diff and affected contracts.
   For `--pr <n>`, call read-only `cargo xtask flow pr inspect <n> --diff`. Never check out or run `cargo` on untrusted fork branches.
2. Audit against `principles/`, `DEFERRED.md`, and `specs/`:
   - Intact `mn-abi-v1` micro-core, one-way `mandrh -> sharbh` edge, and `#![no_std]` core crates.
   - `unsafe` only where a crate already permits it, each block with a `SAFETY` comment.
   - Fail-closed `AirgapLocal`, attestation, and boot-ratchet behavior.
   - Zero Python or shell image scripts, and zero `GPL-2.0` or firmware blobs.
   - Honest `measured`, `modelled`, `scaffold`, and `planned` gate labels.
   - ASD-STE100 Issue 9 prose and clean license headers.
3. Assign one verdict (`SAFE`, `SAFE-WITH-NOTES`, `CONCERN`, or `DAMAGING`).
   Deterministic checks govern advisory review notes.
4. Report a table of file, invariant, finding, severity, and verdict. Route `CONCERN` and `DAMAGING` items forward through `/fix`.

<!-- srx:door:generated -->
