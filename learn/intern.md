# Mandrh Intern Guide

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this guide to make your first safe Mandrh pull request from a GitHub fork or portable worktree.

## Repository Layout

* `crates/mn-abi/`: Frozen `12`-operation capability micro-core (`mn-abi-v1`).
* `crates/mn-sim/`: Deterministic `#![no_std]` simulator and conformance suite.
* `crates/mn-vmm/`: `BranchBudget` and `PixmanWaylandCaps` policy checks.
* `crates/mn-attest/`: Channel-bound quote binding verifier (`MN-ATTEST-V1`).
* `crates/mn-init/`: Unconditional `PCR 11` ratchet and A/B rollback checks.
* `crates/mn-cli/`: Host-OS lifecycle binary (`mn`).
* `crates/mn-xtask/`: Zero-dependency docs, gates, refcheck, and kata runner.
* `crates/mn-site/`: Static generator for `mandrh.dev` and `gh-pages`, with `0 B` JS outside the permitted script routes.

## First Pull Request Loop

1. Run `git worktree add --detach "${SRX_WORKTREE_ROOT:-$HOME/Knowledge/worktrees}/mandrh-<slug>" origin/main`. Do not create a feature branch.
2. Run `cargo xtask install-hooks`.
3. Complete `cargo xtask learn start 01-pcr11-ratchet` inside `.srx/learn-scratch/` to see how `PCR 11` locks on error.
4. Make one scoped change and run `cargo test --workspace` plus `cargo xtask docs check`.
5. Commit as `sarvex <sarvex@tantrh.com>` with `git commit -s -m "<type>(<scope>): <summary>"`.
