---
name: land
description: "Verify changes, commit on a detached worktree, and land on origin/main."
disable-model-invocation: true
---

Arguments: `<argument>` (optional `<slug>`, optional `--reviewed-head <40-hex>`).

1. Confirm that this worktree is detached. Do not create a branch.
2. Run `/check`. If you changed `crates/mn-site/` or site-rendered docs, also run `cargo xtask site sync --check`.
3. Stage only owned files. Never run `git add -A`.
4. Commit as `Sarvex ☠ Jatasra <sarvex@tantrh.com>` with `git commit -s -m "<type>(<scope>): <summary>"`.
   Do not add agent trailers. Never pass `--no-verify` or `--no-gpg-sign`.
5. Run a cold-context review on `git diff origin/main..HEAD`.
   Fix each blocker in a new commit, then review again.
   Skip this step only when `--reviewed-head` matches live `git rev-parse HEAD`.
6. Fetch `origin/main` and rebase the detached worktree onto `origin/main`.
7. Push with `git push origin HEAD:main`. Do not force-push.
   Do not push any other ref. Do not open a pull request to land.
   Verify the signature with `git log -n 1 --format=fuller --show-signature`.
8. Remove the finished worktree with `git worktree remove <path>`.

<!-- srx:door:generated -->
