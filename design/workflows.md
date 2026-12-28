# Mandrh Engineering Workflows

* **Author:** `sarvex` (`sarvex@tantrh.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

1. Create a detached Git worktree under `~/Knowledge/worktrees/mandrh-<slug>` from `origin/main`.
2. Do not create a feature branch.
3. Keep `VERSION = 0.0.1`.
4. Commit as `sarvex <sarvex@tantrh.com>` with DCO 1.1 and SSH signing (`git commit -s`).
5. Do not add agent trailers to commit messages.
6. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
7. Run `cargo xtask agents render` after `.agents/` edits.
8. Run `cargo xtask docs check`, `cargo xtask gates check`, `cargo xtask plan check`, `cargo xtask agents check`, `cargo xtask site check`, and `cargo xtask uki-check`.
9. Fast-forward `origin/main` and push without force-push.
