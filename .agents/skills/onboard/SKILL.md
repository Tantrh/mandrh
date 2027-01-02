---
name: onboard
description: "Read-only onboarding tour for Mandrh layout, quickstart, and local katas."
disable-model-invocation: true
---

This command is read-only. Do NOT edit files, create worktrees, or run `git commit`.

1. Summarize the Mandrh layout:
   - `crates/mn-abi/`, `crates/mn-sim/`, `crates/mn-vmm/`, `crates/mn-attest/`, `crates/mn-init/`: core `#![no_std]`-ready ABI, simulator, hypervisor policy, attestation, and boot ratchet crates.
   - `crates/mn-cli/`: host-OS lifecycle CLI (`mn help`, `mn doctor`, `mn run`, `mn fork`, `mn attest`, `mn uki plan`, `mn check list`).
   - `crates/mn-xtask/`: zero-dependency docs, refcheck, gates, and kata runner.
   - `crates/mn-site/`: Static portal generator for `mandrh.dev` and `gh-pages`, with `0 B` JS outside the permitted script routes.
   - `learn/`: quickstart, role handbooks, troubleshooting cards, cookbooks, and katas.
2. Run read-only checks to orient the contributor:
   ```sh
   cargo xtask learn list
   cargo xtask learn next
   ```
3. Point the contributor to `learn/quickstart.md` for the five-minute smoke check.
4. Explain that `.srx/learn-scratch/` is a gitignored local scratch workspace that keeps `git status` clean. It is NOT an OS security sandbox.
5. List the exact next commands:
   - `cargo xtask learn start <id>` to copy starter files into `.srx/learn-scratch/<id>/`.
   - `cargo xtask learn check <id>` to verify edits with `rustc --test`.
   - `/start <slug>` when ready to create a detached worktree and edit repository files.
   - `/land` to rebase onto `origin/main` and fast-forward `origin/main`. Do not create a branch.

<!-- srx:door:generated -->
