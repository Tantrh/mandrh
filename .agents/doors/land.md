---
description: Verify changes, add a DCO 1.1 trailer, rebase, and push Mandrh work.
manual: true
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
   ```
2. Stage only owned files. Never run `git add -A`.
3. Commit with a DCO 1.1 trailer: `git commit -s -m "<type>(<scope>): <summary>"`.
4. Rebase onto `origin/main`, push without force-push, and remove any finished worktree.
