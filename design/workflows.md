# Mandrh Engineering Workflows

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

1. Create a dedicated Git worktree under `~/Knowledge/worktrees/mandrh-<slug>`.
2. Keep `VERSION = 0.0.1` and DCO 1.1 `Signed-off-by:` trailers with SSH signing (`git commit -s`).
3. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
4. Run `cargo xtask docs check`, `cargo xtask gates check`, `cargo xtask plan check`, `cargo xtask agents check`, `cargo xtask site check`, and `cargo xtask uki-check`.
5. Rebase onto `origin/main` and push without force-push.
