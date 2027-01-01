---
name: worktree-commit
description: Create a detached Mandrh worktree, verify SSH-signed identity, run checks, commit atomic changes, land on origin/main, and clean up.
---

# Mandrh Worktree Commit Workflow

* **Author:** `sarvex` (`sarvex@tantrh.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this skill for every parallel or multi-commit change inside `Tantrh/mandrh`.

## Procedure

1. Fetch the latest `origin/main`.
2. Create a detached worktree at `~/Knowledge/worktrees/mandrh-<slug>` from `origin/main`.
3. Do not create a branch. Do not use `/tmp` or share the submodule checkout.
4. Run `cargo xtask install-hooks`.
5. Verify `user.name` equals `Sarvex ☠ Jatasra` (preferred) or `sarvex` and `user.email` equals `sarvex@tantrh.com`.
6. Verify `gpg.format` equals `ssh` and `commit.gpgsign` equals `true`.
7. Run `/check` for the crates that you changed.
8. Stage only the files for one logical change.
9. Commit with `git commit -s`. Do not add agent trailers.
10. Do not pass `--no-verify` or `--no-gpg-sign`.
11. Fetch and rebase onto `origin/main`. Push with `git push origin HEAD:main`.
12. Do not force-push. Do not push any other ref.
13. Remove the worktree after the push succeeds.
