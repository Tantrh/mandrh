# Contributing to Mandrh

* **Author:** `sarvex` (`sarvex@tantrh.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

## Entry Paths

1. **Tool adopters:** Run `cargo run -p mn-cli -- doctor --json` and read [learn/quickstart.md](./learn/quickstart.md).
2. **Maintainers:** Create a detached worktree from `origin/main` and commit on trunk.

## Front-Doors

* `/onboard` ([.agents/doors/onboard.md](./.agents/doors/onboard.md)) — Read-only tour of crates, quickstart, and local katas.
* `/start` ([.agents/doors/start.md](./.agents/doors/start.md)) — Open a detached worktree from `origin/main` and run baseline checks.
* `/land` ([.agents/doors/land.md](./.agents/doors/land.md)) — Verify checks, add a DCO 1.1 trailer, fast-forward `main`, and push.

See [.agents/README.md](./.agents/README.md) for all sixteen front-doors. Seven agent runtimes load them from projected skills and commands.
Edit `.agents/` and run `cargo xtask agents render` after each agent-instruction change.

## Contribution Rules

1. Keep all contributions under `Apache-2.0` (`LICENSE`) with DCO 1.1 (`Signed-off-by: sarvex <sarvex@tantrh.com>`). Zero relicensing CLA applies.
2. Follow trunk-based development on `main`. Do not create feature branches.
3. Commit with GitHub username `sarvex` and email `sarvex@tantrh.com`.
4. Do not add agent trailers to commit messages.
5. Keep `gpg.format=ssh` and `commit.gpgsign=true`.
6. Do not submit `GPL-2.0` kernel sources, proprietary firmware blobs, or Python build scripts.
7. Install local hooks with `cargo xtask install-hooks`.
8. Run `cargo test --workspace`, `cargo xtask docs check`, `cargo xtask gates check`, `cargo xtask plan check`, `cargo xtask agents check`, `cargo xtask site check`, and `cargo xtask uki-check`.
9. Follow ASD-STE100 Issue 9 in all documentation and CLI help strings.
