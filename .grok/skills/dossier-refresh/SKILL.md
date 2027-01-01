---
name: dossier-refresh
description: Audit or add agent OS, hypervisor, and immutable Linux projects in the Mandrh dossier index with one canonical verdict.
---

# Mandrh Dossier Refresh Workflow

* **Author:** `sarvex` (`sarvex@tantrh.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this skill to add or refresh a row in `dossiers/README.md`.

## Rules

* Assign exactly one verdict: `Foundation`, `Supersede`, `Interop`, or `Disqualified`.
* Do not copy source code, prompts, or schemas from projects with incompatible licenses.
* Keep `GPL-2.0`, `MPL-2.0`, and proprietary projects out of `Foundation`.

## Procedure

1. Verify the repository, SPDX license, release tag, and open advisories from live primary sources.
2. Update the row with the license, verdict, and key lesson for Mandrh.
3. For a deep audit, add `dossiers/<slug>/README.md` with these sections:
   - `SWOT Analysis`
   - `STRIDE Threat Model`
   - `Competitive Positioning and TCO`
   - `Jobs-to-be-Done, Personas, and Switching Costs`
   - `Failure-Mode and Effects Analysis (FMEA)`
   - `Go-to-Market (GTM) Strategy`
   - `How Mandrh Surpasses or Uses This`
4. Link a new dossier from `dossiers/README.md`.
5. Run `srx-dossier check --repo .` and `cargo xtask docs check`.
