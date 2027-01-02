# Mandrh Agent Instructions

* **Author:** `sarvex` (`sarvex@tantrh.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

This directory is the single source for Mandrh agent rules, front-doors, skills, and hook configs.
Seven coding-agent runtimes share the projections: `Claude Code`, `Codex`, `Cursor`, `Gemini CLI`, `OpenCode`, `Antigravity`, and `Grok`.

Work only in a dedicated detached worktree from `origin/main`.
Do not create or push a branch.
Land every finished change on `origin/main`.

## Front-Doors

* `.agents/doors/onboard.md` (`/onboard`) — Read-only onboarding tour and kata list.
* `.agents/doors/start.md` (`/start`) — Detached worktree setup and baseline checks.
* `.agents/doors/brainstorm.md` (`/brainstorm`) — Read-only ideation and scope alignment.
* `.agents/doors/map.md` (`/map`) — Read-only crate, gate, and dependency map.
* `.agents/doors/hyperplan.md` (`/hyperplan`) — Parallel research and a cold-context plan audit.
* `.agents/doors/spec.md` (`/spec`) — Specification, ADR, and ABI contract updates.
* `.agents/doors/scout.md` (`/scout`) — Upstream project audit and dossier refresh.
* `.agents/doors/recast.md` (`/recast`) — Room A study and Room B verification of a clean-room bundle.
* `.agents/doors/ship.md` (`/ship`) — One plan item from design review to `origin/main`.
* `.agents/doors/triage.md` (`/triage`) — Failure, plan, and GitHub issue triage.
* `.agents/doors/fix.md` (`/fix`) — Issue intake, PR review, and Red-First fixes.
* `.agents/doors/report.md` (`/report`) — Readiness status, or a redacted bug or feature issue.
* `.agents/doors/check.md` (`/check`) — Workspace, xtask, gate, site, and boot-stub checks.
* `.agents/doors/review.md` (`/review`) — Read-only cold-context review.
* `.agents/doors/land.md` (`/land`) — Verification, DCO commit as `Sarvex ☠ Jatasra`, and fast-forward of `origin/main`.
* `.agents/doors/promote.md` (`/promote`) — Wave audit and Sharbh submodule pin update.

## Skills

`cargo xtask agents render` projects each front-door to `.agents/skills/`.
The hand-authored skills are `worktree-commit`, `research`, and `dossier-refresh`.

## Projections

`AGENTS.md`, `GEMINI.md`, `.claude/`, `.codex/`, `.cursor/`, `.gemini/`, `.grok/`, and `.opencode/` hold generated files.
Trust the repository folder before a Grok session loads its project files.

```sh
cargo xtask agents render
cargo xtask agents check
```

Do not edit generated projection files by hand.
