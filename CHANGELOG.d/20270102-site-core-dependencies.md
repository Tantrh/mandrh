### Fixed

* Keep the `mn-site` renderer and verifier free of dependencies. The `mn-site-host` package supplies compression, deployment, and game adapters.
* Reject dependency declarations in the site core manifest during `cargo xtask site check` (#59).
