# Mandrh Web Platform (`mandrh.dev`, `mandrh.com`, GitHub Pages)

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

The `mn-site` library uses only the Rust standard library to render and check pages.
The `mn-site-host` package supplies compression, game data, image generation, and TLS deployment.
Run the `mn-site` command through `crates/mn-site/Cargo.toml` for both output targets.

## Three Origins

1. **Primary Site (`https://mandrh.dev/`):** Cloudflare Pages (`mandrh-web`), built by `mn-site` (`--target website`), `0 B` JS and `0 B` WASM, strict HTTP `_headers` (`script-src 'none'; img-src 'self'; media-src 'none'; connect-src 'none'; form-action 'none'; worker-src 'none'; COOP: same-origin; HSTS: max-age=31536000` without `includeSubDomains`; eight-feature `Permissions-Policy`). Disable Email Obfuscation, Rocket Loader, Zaraz, and Web Analytics beacon injection. The permitted script routes are the only exception to the `0 B` rule.
2. **Canonical Redirects (`mandrh.com`, `www.mandrh.com`, `www.mandrh.dev`):** Orange-cloud proxied DNS (`AAAA 100::` on `www.mandrh.dev` for `.dev` HSTS preload), Full (Strict) TLS, Cloudflare Single Redirect Rules (`301` with `^/+` path normalization), and a Response Header Transform Rule applying HSTS on `301` responses.
3. **Engineering Mirror (`https://tantrh.github.io/mandrh/`):** GitHub Pages via `.github/workflows/pages.yml` (`--target gh-pages --base-path /mandrh`), `.nojekyll`, `<meta>` CSP, `robots.txt` `Allow: /`, `<meta name="robots" content="noindex,follow">` on duplicate routes, and `<link rel="canonical" href="https://mandrh.dev/...">`.

## Permitted Script Routes

Only these `https://mandrh.dev/` routes can load JavaScript and WASM:

* `/play/studio/` loads the `mn-island` bundle.
* Each route in `ARCADE_GAMES` loads the `mn-arcade` bundle.
* Each route in `mn_flagship::FLAGSHIP_GAMES` loads the `mn-flagship` bundle.

When the build ships the bundle, each permitted route replaces the site-wide policy with `script-src 'self' 'wasm-unsafe-eval'`.
Each route pins its bundle with SRI.
The GitHub Pages mirror has no permitted script routes.
The `mn-site` output check rejects an executable `<script>` tag on all other routes.
It requires `_headers` to match the generated policy exactly.
It also rejects each `.js` or `.wasm` file that is not part of these three bundles.

## Parity Contract

`crates/mn-site/assets/nx.css` and `crates/mn-site/src/nx.rs` stay byte-identical to `Tantrh/sharbh` (`crates/srx-site/`).
