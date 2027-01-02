# Mandrh Manager Guide

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this guide to track Mandrh delivery gates, legal boundaries, and static portal metrics.

## Act-2 Stop-Loss Gates (`.srx/gates.yaml`)

* **`MN-0` (`measured`):** Frozen `12`-op `mn-abi-v1` contract and `#![no_std]` `mn-sim` conformance suite.
* **`MN-1` (`scaffold`):** Immutable A/B Linux `UKI`, unconditional `PCR 11` lock, `dm-integrity`, and `VACUUM INTO` rollback.
* **`MN-2` (`scaffold`):** Channel-bound `MN-ATTEST-V1` quotes, SSI mesh, and pinned `VFIO` GPU lane.
* **`MN-3` (`planned`):** Bare-metal `#![no_std]` stable-Rust Type-1 hypervisor (`Substrate-K`).

## Governance Guardrails

* License: sole `Apache-2.0` (`LICENSE`) with DCO 1.1 (`Signed-off-by:`), zero relicensing CLA.
* Static site: `mandrh.dev` and `gh-pages` keep `0 B` JS and `0 B` WASM under `script-src 'none'`. The permitted script routes on `mandrh.dev` are the only exception.
* No silent disk wipe: `mn flash` requires `--dry-run` or explicit confirmation plus `mandrh-seed.yaml`.
* Reference facts stay golden-tested in `.srx/reference-facts.yaml` and verified offline by `cargo xtask docs check`.
