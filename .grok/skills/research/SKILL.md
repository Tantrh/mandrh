---
name: research
description: Verify academic papers, standards, and primary sources, and maintain the Mandrh research index.
---

# Mandrh Literature Research Workflow

* **Author:** `sarvex` (`sarvex@tantrh.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this skill to add or audit a citation in `research/README.md`.

## Rules

* Accept only a DOI, arXiv record, formal standard, or primary repository.
* Reject citations from model memory.
* Write each arXiv reference as a link to `https://arxiv.org/abs/<id>`.
* Write each DOI reference as a link to `https://doi.org/<doi>`.
* Never commit third-party PDF files. Keep local copies in gitignored `.srx/research-cache/`.

## Procedure

1. Verify the identifier, title, venue, and year from a primary index.
2. Confirm that the source supports the exact design claim.
3. Add one line to `research/README.md` that names the claim and links the source.
4. Link the source from the specification or ADR that uses the claim.
5. Run `cargo xtask docs check`.
