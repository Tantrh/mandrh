# Mandrh Agent Instructions

* **Author:** `sarvex` (`sarvex@tantrh.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Canonical agent instructions reside in `.agents/rules/mandrh.md` and `.agents/doors/`.

Work only in a dedicated detached worktree from `origin/main`.
Do not create or push a branch.
Land every finished change on `origin/main`.

## Front-Doors

* `.agents/doors/onboard.md` (`/onboard`) — Read-only onboarding tour and kata list.
* `.agents/doors/start.md` (`/start`) — Detached worktree setup from `origin/main` and baseline checks.
* `.agents/doors/land.md` (`/land`) — Verification, DCO commit as `Sarvex ☠ Jatasra`, and fast-forward of `origin/main`.

## Grok Surfaces

Grok CLI loads `AGENTS.md`, `.grok/rules/`, `.grok/commands/`, and `.agents/skills/`.
Grok Build loads `AGENTS.md`, `.cursor/rules/`, `.cursor/commands/`, and `.agents/skills/`.
`.grok/rules/mandrh.md` and `.cursor/rules/mandrh.mdc` point at `AGENTS.md` and the front-doors.
Trust the repository folder before a Grok session loads those project files.

## Sync Commands

```sh
cargo xtask agents render
cargo xtask agents check
```

Do not edit generated projection files by hand.
Edit `.agents/` and run `cargo xtask agents render`.
