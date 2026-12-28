# Mandrh Grok Rules

* **Author:** `sarvex` (`sarvex@tantrh.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

* Follow `AGENTS.md` for Mandrh workspace rules.
* Use `/onboard`, `/start`, and `/land` for the canonical front-doors.
* Work only in a dedicated detached worktree from `origin/main`.
* Do not create or push a branch.
* Land finished work on `origin/main`.
* Edit `.agents/` and run `cargo xtask agents render` after agent-instruction changes.
* Run `cargo xtask agents check` before you land work.
