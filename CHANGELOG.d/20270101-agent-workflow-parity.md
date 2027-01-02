### Added

* Add the `/recast` door for clean-room upstream studies and bundle verification.
* Add the full Sharbh agent workflow: sixteen front-doors, three hand-authored skills, and projections for seven agent runtimes.
* Add `cargo xtask changelog check`, `cargo xtask changelog fold`, `cargo xtask hook pre-push`, and `cargo xtask hook pre-tool`.

### Changed

* Extend `cargo xtask hook pre-commit` with plan, agents, changelog, and `cargo fmt` checks.

### Fixed

* Keep the `srx-flow` exit code in `cargo xtask flow` so that `/fix` can detect a private security report.
