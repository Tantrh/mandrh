---
name: brainstorm
description: "Run read-only ideation to align scope before Mandrh planning or drafting."
disable-model-invocation: true
---

Arguments: `<argument>` (concept, problem statement, or target path).

1. Do not edit tracked files during `/brainstorm`.
   Write notes only to gitignored `.srx/runs/<run_id>/brainstorm.md`. Redact secrets.
2. Read the affected principles, specifications, ADRs, and crates.
   Ground each option in live code and in these boundaries:
   - The `<= 12`-op `mn-abi-v1` micro-core and `#![no_std]` core crates.
   - The one-way `mandrh -> sharbh` edge and the `MN-0` to `MN-3` stop-loss gates.
   - `AirgapLocal` branch containment, zero-SSH boot, and no Python or shell image scripts.
3. Ask short alignment questions through native multiple-choice prompts.
   Prefix Option 0 with `(Recommended)`.
4. Record decisions, non-goals, key risks, and rejected options in the notes file.
5. Hand off to `/hyperplan` or `/spec`.
   Wait for explicit human confirmation before any tracked file write.

<!-- srx:door:generated -->
