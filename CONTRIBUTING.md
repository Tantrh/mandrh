# Contributing to Mandrh

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

1. Create a dedicated Git worktree under `~/Knowledge/worktrees/mandrh-<slug>`.
2. Keep all contributions under `Apache-2.0` (`LICENSE`) with DCO 1.1 (`git commit -s`). Zero relicensing CLA applies.
3. Do not submit `GPL-2.0` kernel sources, proprietary firmware blobs, or Python build scripts.
4. Install local hooks with `cargo xtask install-hooks`.
5. Run `cargo test --workspace`, `cargo xtask docs check`, `cargo xtask gates check`, `cargo xtask plan check`, `cargo xtask agents check`, and `cargo xtask site check`.
6. Follow ASD-STE100 Issue 9 in all documentation and CLI help strings.
