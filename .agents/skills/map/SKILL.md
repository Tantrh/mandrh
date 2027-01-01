---
name: map
description: "Build a read-only map of Mandrh crates, modules, gates, and dependencies."
disable-model-invocation: true
---

Arguments: `<argument>` (optional crate, directory, or symbol scope).

1. Do not edit tracked files during `/map`. Do not create `AGENTS.md` files.
2. Read `Cargo.toml`, `crates/`, `plan/README.md`, and `.srx/gates.yaml` for the requested scope.
   Trace boundaries across `mn-abi`, `mn-sim`, `mn-vmm`, `mn-attest`, `mn-crypto`, `mn-init`, `mn-cli`, and `mn-k`.
   Report how each crate maps to `specs/`, `Substrate-U/A/M/K`, and the `MN-*` gates.
3. Flag version drift in excluded crates and missing dependency edges.
4. Write `.srx/runs/<run_id>/map.yaml` with `git_head`, `completeness` (`partial` or `full`), crate boundaries, and entry points. Redact secrets.
5. Return a summary of at most `1,500` tokens for `/hyperplan`.

<!-- srx:door:generated -->
