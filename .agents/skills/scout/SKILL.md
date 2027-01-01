---
name: scout
description: "Audit agent OS, hypervisor, and immutable Linux projects for Mandrh dossiers."
disable-model-invocation: true
---

Arguments: `<argument>` (optional `--target <owner/repo>`, `--discover`, `--limit <n>`, `--plan-only`).

1. Read `dossiers/README.md`. Select the given target or the entries with the oldest evidence.
2. Under `--discover`, search for projects that the index does not list. Show candidates before you add one.
3. Verify upstream URLs, SPDX licenses, release tags, and security advisories from live primary sources.
   Never rely on model memory. Label unverified values `Unmeasured`.
4. Stop before file edits under `--plan-only`.
5. Follow the `dossier-refresh` skill to update the index.
   Follow the `research` skill when a claim needs a literature record.
6. Run a cold-context review for citation accuracy, license facts, and ASD-STE100 clarity.
7. Run `srx-dossier check --repo .` and `cargo xtask docs check`.

<!-- srx:door:generated -->
