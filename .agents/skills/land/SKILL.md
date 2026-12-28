---
name: land
description: "Verify changes, commit on trunk with DCO 1.1, and push Mandrh work."
disable-model-invocation: true
---

1. Run verification checks:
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
2. Stage only owned files. Never run `git add -A`.
3. Commit as `sarvex <sarvex@tantrh.com>` with `git commit -s -m "<type>(<scope>): <summary>"`.
4. Do not add agent trailers to the commit message.
5. Fetch `origin/main` and rebase the worktree commits onto `origin/main`.
6. Push `HEAD` to `origin/main` without force-push.
7. Remove the finished worktree.

<!-- mn:door:generated -->
