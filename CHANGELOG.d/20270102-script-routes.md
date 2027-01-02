### Changed

* Permit JavaScript and WASM on `https://mandrh.dev/` only on the studio, arcade, and flagship game routes.

### Security

* Reject a `_headers` file that does not match the generated policy for the permitted script routes.
