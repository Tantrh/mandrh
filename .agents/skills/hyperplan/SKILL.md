---
name: hyperplan
description: "Run read-only parallel research and a cold-context plan audit for Mandrh."
disable-model-invocation: true
---

Arguments: `<argument>` (goal statement or plan item; optional `--full`).

1. Do not edit tracked files during `/hyperplan`.
   Write all output to gitignored `.srx/runs/<run_id>/`. Redact secrets.
2. Run `/map`, or reuse a `map.yaml` that matches the current `HEAD`.
3. Read `principles/README.md`, `adr/README.md`, `specs/README.md`, and `.srx/gates.yaml`.
   Check each proposal against these boundaries:
   - The `<= 12`-op `mn-abi-v1` micro-core and `#![no_std]` core crates.
   - The one-way `mandrh -> sharbh` edge and the `MN-0` to `MN-3` stop-loss gates.
   - `AirgapLocal` branch containment, zero-SSH boot, and no Python or shell image scripts.
4. Start parallel read-only scouts for code, specifications, and plan items.
   Give external scouts no private repository files.
5. Compare at least two designs across the hardened Linux `UKI`, the attested mesh, and bare-metal `Substrate-K`.
   Write `decision-brief.md` with failure modes, rejected options, file ownership, and acyclic task dependencies.
6. Start fresh cold-context reviewers on the brief only. Do not give them scout logs.
   Cover design, code facts, implementation readiness, and style.
   With `--full`, add scope, comprehension, and alternative-design reviewers.
   If subagents are unavailable, review in one session and record `single_session_degraded`.
7. Present the brief, findings table, and proposed `plan/` or `adr/` changes.
   Wait for explicit human confirmation before any tracked file write.

<!-- srx:door:generated -->
