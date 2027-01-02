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
8. Run `/check`, or run each command in [.agents/doors/check.md](../.agents/doors/check.md).
9. Add one `CHANGELOG.d/<YYYYMMDD>-<slug>.md` fragment.
10. Fast-forward `origin/main` and push without force-push.

## Front-Door Flow

See [.agents/README.md](../.agents/README.md) for every front-door and its purpose.

```mermaid
flowchart LR
  Plan["/brainstorm, /map, /hyperplan, /recast, /spec"] --> Build["/start, /ship"]
  Issue["/report, /triage, /fix"] --> Build
  Build --> Verify["/check, /review"]
  Verify --> Land["/land"]
  Land --> Pin["/promote"]
```
