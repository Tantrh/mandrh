---
name: land
description: "Verify changes, commit on a detached worktree, and land on origin/main."
disable-model-invocation: true
---

1. Keep this worktree detached. Do not create a branch.
2. Run verification checks:
   ```sh
   cargo test --workspace
   cargo test --manifest-path crates/mn-xtask/Cargo.toml
   cargo test --manifest-path crates/mn-site/Cargo.toml
   cargo xtask docs check
   cargo xtask gates check
   cargo xtask plan check
   cargo xtask agents check
   cargo xtask site check
   cargo xtask uki-check
   cargo xtask k0
   ```
3. Stage only owned files. Never run `git add -A`.
4. Commit as `Sarvex ☠ Jatasra <sarvex@tantrh.com>` with `git commit -s -m "<type>(<scope>): <summary>"`.
5. Do not add agent trailers to the commit message.
6. Fetch `origin/main` and rebase the detached worktree onto `origin/main`.
7. Push `HEAD` to `origin/main` without force-push.
8. Do not push any other ref. Do not open a pull request to land.
9. Remove the finished worktree.

<!-- mn:door:generated -->
