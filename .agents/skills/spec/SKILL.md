---
name: spec
description: "Draft or update a Mandrh specification, ADR, or ABI contract with checks."
disable-model-invocation: true
---

Arguments: `<argument>` (specification or ADR path, or a short topic).

1. Read `principles/README.md`, `adr/README.md`, and `specs/README.md` before you edit.
2. Update `specs/` and `adr/` together when `mn-abi-v1`, the `UKI` recipe, mesh, or hypervisor contracts change.
   Number a new ADR with the next free `adr/NNNN-<slug>.md` value.
3. Keep the micro-core at `<= 12` operations. Put higher services behind `mandrh:abi@0.1.0-preview`.
4. Keep `measured`, `modelled`, `scaffold`, and `planned` labels distinct.
5. Update the matching constants in `crates/mn-abi` and `crates/mn-vmm`. `docs check` rejects limit drift.
6. Run `cargo xtask docs check`, `cargo xtask gates check`, and `cargo xtask site check`.
7. Run a cold-context review for contradictions with the principles and existing ADRs.

<!-- srx:door:generated -->
