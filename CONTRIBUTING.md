# Contributing to Mandrh

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

## Entry Paths

1. **Tool adopters:** Run `cargo run -p mn-cli -- doctor --json` and read [learn/quickstart.md](./learn/quickstart.md).
2. **Fork contributors:** Create a feature branch in your GitHub fork and commit with `git commit -s`.
3. **Maintainers:** Use a portable worktree (`${SRX_WORKTREE_ROOT:-../worktrees}/mandrh-<slug>`) and SSH commit signing on `main`.

## Front-Doors

* `/onboard` ([.agents/doors/onboard.md](./.agents/doors/onboard.md)) — Read-only tour of crates, quickstart, and local katas.
* `/start` ([.agents/doors/start.md](./.agents/doors/start.md)) — Open a fork branch or portable worktree and run baseline checks.
* `/land` ([.agents/doors/land.md](./.agents/doors/land.md)) — Verify checks, add a DCO 1.1 trailer, rebase, and push.

## Contribution Rules

1. Keep all contributions under `Apache-2.0` (`LICENSE`) with DCO 1.1 (`Signed-off-by: Name <email>`). Zero relicensing CLA applies.
2. External fork contributors may leave SSH commit signing optional. Maintainers keep `gpg.format=ssh` and `commit.gpgsign=true`.
3. Do not submit `GPL-2.0` kernel sources, proprietary firmware blobs, or Python build scripts.
4. Install local hooks with `cargo xtask install-hooks`.
5. Run `cargo test --workspace`, `cargo xtask docs check`, `cargo xtask gates check`, `cargo xtask plan check`, `cargo xtask agents check`, `cargo xtask site check`, and `cargo xtask uki-check`.
6. Follow ASD-STE100 Issue 9 in all documentation and CLI help strings.
