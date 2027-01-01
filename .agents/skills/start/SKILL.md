---
name: start
description: "Start a detached Mandrh worktree from origin/main and run baseline checks."
disable-model-invocation: true
---

1. Create a detached worktree from `origin/main`. Do not create a branch.
   ```sh
   git worktree add --detach "${SRX_WORKTREE_ROOT:-$HOME/Knowledge/worktrees}/mandrh-<slug>" origin/main
   ```
   Keep `HEAD` detached for the whole task. Land later on `origin/main`.
2. Install local Git hooks with `cargo xtask install-hooks`.
3. Verify `git config user.name` equals `Sarvex ☠ Jatasra` (preferred) or `sarvex`.
4. Verify `git config user.email` equals `sarvex@tantrh.com`.
5. Keep `gpg.format=ssh` and `commit.gpgsign=true`.
6. Run `cargo xtask docs check` and `cargo xtask gates check` before edits.
7. Read [learn/quickstart.md](./learn/quickstart.md) for offline smoke checks.

<!-- srx:door:generated -->
