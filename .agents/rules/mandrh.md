# Mandrh Workspace Rules

* **Author:** `sarvex` (`sarvex@tantrh.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

## 1. Product Posture and One-Way Boundary

* Build **Mandrh (`mn`)** in pure stable Rust (`Edition 2024`, Cargo resolver `3`, MSRV `1.92.0+`) as the capability-isolated Agentic Operating System substrate beneath `Sharbh`, `Shulni`, and `Prangri`.
* Keep `Tantrh/mandrh` inside Sharbh `ADR-0020` Act-2 stop-loss gates (`MN-0` to `MN-3`) with `VERSION = 0.0.1` until Sharbh checkpoint `0C` passes its exit gate (see `design/roadmap.md`).
* Enforce a strict one-way dependency: `mandrh -> sharbh` via SSH-signature-verified `sharbh-binaries.lock`. Never add reverse Cargo edges from `sharbh` into `mandrh`.
* Keep all first-party crates under sole `Apache-2.0` (`LICENSE`) with DCO 1.1 `Signed-off-by:` trailers and zero relicensing CLA.
* Allow only permissive Cargo dependencies (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unlicense`, `CC0-1.0`, `Apache-2.0 WITH LLVM-exception`).
* Allow `Unicode-3.0` only for `unicode-ident`, with a crate-scoped exception and `NOTICE` attribution.
* Do not commit `GPL-2.0` Linux kernel sources, proprietary `linux-firmware` blobs, `.uki`, `.erofs`, `.img`, or `.iso` artifacts into `Apache-2.0` source archives.
* Keep any future bare-metal Ring-0 kernel (`Substrate-K`) strictly in `#![no_std]` stable Rust (preserving Sharbh `ADR-0009` Decision #1).

## 2. Permanent Technical Invariants

* **Two-Ring ABI:** Freeze only the `<= 12`-op transport-free `mn-abi-v1` micro-core verified on `#![no_std]` `mn-sim`. Keep higher services behind `mandrh:abi@0.1.0-preview` (`N-1` `ext_bytes` TLV).
* **Speculative containment:** Seal unmerged `fork_world()` branches at `AirgapLocal`. Emit declarative `IntentPatch` proposals replayed once through `AgentPolicyGate`. Require `VMGenID` plus guest `PRNG` reseed barriers on Tier A forks.
* **Host-side `KV-Cache` isolation:** Key `PagedKvPool` slabs by `BLAKE3(model_sha256 || kv_quant || backend_abi || label_root || HMAC(lineage_or_tenant_key, token_ids))`. Suppress `cache_hit` and `prefill_ms` for untrusted guests.
* **Hardened zero-SSH boot:** Extend and lock `TPM PCR 11` unconditionally on both mount success and mount error. Protect `STATE` with `dm-crypt` plus `dm-integrity` bound to a `TPM` NV monotonic counter. Ban LAN and IPv6 maintenance listeners.
* **No Python image scripts:** Drive pinned C `Interop` tools (`mkfs.erofs`, `veritysetup`, PE/COFF packer, `sbsign`) strictly from pure-Rust `crates/mn-xtask`. Never add `ukify`, `mkosi`, `.sh`, `.bash`, or `.ps1` build scripts.
* **Site parity:** Keep `crates/mn-site/src/nx/` as a mirror of the `pn-web` kit in `Tantrh/prangri`. Ship `0 B` JS and `0 B` WASM on `https://mandrh.dev/`, except on the permitted script routes in `design/portal.md`.

## 3. Writing Standard (ASD-STE100 Issue 9)

* Add `Author`, `Version` (aligned to `VERSION`), `Status`, and `Standard: ASD-STE100 Issue 9` headers to authored Markdown docs.
* Use active voice and simple tenses. Keep procedural sentences to 20 words and descriptive sentences to 25 words.
* Remove contractions, filler verbs (`utilize`, `leverage`, `ensure`), and hype terms (`next-gen`, `next-generation`, `seamless`, `robust`).
* Keep plain English (`"Alpenglow Rose"`, `"Sharbh ecosystem"`) in Zone-1 front doors; keep `Sharbh Vyuha`, `Padmaraga`, `Sphatika`, and `Manikya` in Zone-2 docs.
* Use GitHub-compatible Mermaid diagrams (`flowchart TD` or `flowchart LR`) with quoted labels containing punctuation and no HTML tags.

## 4. Tooling and Checks

* Keep `crates/mn-xtask` and `crates/mn-site` pure Rust `std`-only with zero external dependencies.
* Edit agent rules and front-doors only under `.agents/`.
* Run `cargo xtask agents render` after each `.agents/` edit.
* Use the front-doors in `.agents/README.md`. `agents render` projects them to all seven agent runtimes.
* Trust the repository folder before a Grok session loads project rules, skills, and commands.
* Add one `CHANGELOG.d/<YYYYMMDD>-<slug>.md` fragment for each change. Do not edit `CHANGELOG.md` directly.
* Run `cargo xtask docs check`, `cargo xtask gates check`, `cargo xtask plan check`, `cargo xtask agents check`, `cargo xtask changelog check`, `cargo xtask site check`, and `cargo xtask uki-check`. If you changed `crates/mn-k/`, also run `cargo xtask k0`.
* Install hooks with `cargo xtask install-hooks` (sets `git config core.hooksPath .githooks`).

## 5. Git and Worktree Rules

* Keep `VERSION` at `0.0.1` during pre-GA work.
* Follow trunk-based development on `main`.
* Work only in a dedicated detached worktree under `~/Knowledge/worktrees/mandrh-<slug>`.
* Create each worktree from `origin/main`.
* Keep `HEAD` detached for the whole task.
* Do not create, check out, or push a branch.
* Land every finished change on `origin/main`.
* Rebase the detached worktree onto `origin/main` before you land.
* Push `HEAD` to `origin/main` with a fast-forward.
* Do not force-push.
* Do not land through a branch or a pull request.
* Verify `git config user.name` equals `Sarvex ☠ Jatasra` (preferred) or `sarvex`.
* Verify `git config user.email` equals `sarvex@tantrh.com`.
* Keep SSH commit and tag signing enabled (`gpg.format=ssh`, `commit.gpgsign=true`).
* Use `git commit -s` for the required DCO 1.1 trailer `Signed-off-by: Sarvex ☠ Jatasra <sarvex@tantrh.com>`.
* Do not add agent trailers to commit messages.
* Do not pass `--no-gpg-sign` or `--no-verify`.
* Make atomic signed commits after checks pass.

* Use `srx-flow start --repo mandrh <slug>` to create plain detached worktrees with zero local `target/` directories.
* Run Cargo with `srx-flow cargo -- <args>`, task checks with `srx-flow xtask <args>`, and ghost recovery with `srx-flow restore --repo mandrh <slug>`.
