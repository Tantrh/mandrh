# Mandrh Canonical Agent Rules

* Keep `VERSION` at `0.0.1` and core crates under sole `Apache-2.0`.
* Follow `AGENTS.md` for Two-Ring ABI, `AirgapLocal` speculative forks, lineage+IFC `KV-Cache`, zero-SSH `PCR 11` lock, and pure-Rust tooling.
* Never commit `GPL-2.0` kernel sources, proprietary firmware, `.uki`/`.erofs`/`.img`/`.iso`, or Python image scripts.
* Run `cargo xtask docs check`, `cargo xtask gates check`, `cargo xtask plan check`, `cargo xtask agents check`, `cargo xtask site check`, `cargo xtask uki-check`, and `cargo xtask k0`.
