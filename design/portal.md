# Mandrh Web Platform (`mandrh.dev`, `mandrh.com`, GitHub Pages)

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

## Three Origins

1. **Primary Site (`https://mandrh.dev/`):** Cloudflare Pages (`mandrh-web`), built by zero-dependency `crates/mn-site` (`--target website`), `0 B` JS and `0 B` WASM, strict HTTP `_headers` (`script-src 'none'; img-src 'self'; media-src 'none'; connect-src 'none'; form-action 'none'; worker-src 'none'; COOP: same-origin; HSTS: max-age=31536000` without `includeSubDomains`; eight-feature `Permissions-Policy`). Disable Email Obfuscation, Rocket Loader, Zaraz, and Web Analytics beacon injection.
2. **Canonical Redirects (`mandrh.com`, `www.mandrh.com`, `www.mandrh.dev`):** Orange-cloud proxied DNS (`AAAA 100::` on `www.mandrh.dev` for `.dev` HSTS preload), Full (Strict) TLS, Cloudflare Single Redirect Rules (`301` with `^/+` path normalization), and a Response Header Transform Rule applying HSTS on `301` responses.
3. **Engineering Mirror (`https://tantrh.github.io/mandrh/`):** GitHub Pages via `.github/workflows/pages.yml` (`--target gh-pages --base-path /mandrh`), `.nojekyll`, `<meta>` CSP, `robots.txt` `Allow: /`, `<meta name="robots" content="noindex,follow">` on duplicate routes, and `<link rel="canonical" href="https://mandrh.dev/...">`.

## Parity Contract

`crates/mn-site/assets/nx.css` and `crates/mn-site/src/nx.rs` stay byte-identical to `Tantrh/sharbh` (`crates/srx-site/`).
