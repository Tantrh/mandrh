//! Pure-Rust zero-JS static site generator for `mandrh.dev` and `sharbhdev.github.io/mandrh`.

pub mod error;
pub mod nx;
pub mod pages_deploy;

use error::SiteError;
use std::fs;
use std::path::{Path, PathBuf};

/// Strict Tier-1 Cloudflare Pages `_headers` (`0 B` JS/WASM, zero `/cdn-cgi/`).
pub const CF_HEADERS: &str = "\
/*
  Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; media-src 'none'; connect-src 'none'; form-action 'none'; worker-src 'none'; base-uri 'none'; frame-ancestors 'none'
  Cross-Origin-Opener-Policy: same-origin
  Strict-Transport-Security: max-age=31536000
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=(), usb=(), bluetooth=(), serial=(), hid=(), payment=()
";

/// Normalized `_redirects` backup rules (edge Single Redirect Rules remain primary).
pub const CF_REDIRECTS: &str = "\
https://www.mandrh.dev/* https://mandrh.dev/:splat 301
https://mandrh.com/* https://mandrh.dev/:splat 301
https://www.mandrh.com/* https://mandrh.dev/:splat 301
";

/// Build target distinguishing Cloudflare Pages from GitHub Pages mirror.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteTarget {
    Website,
    GhPages,
}

/// CLI options for `mn-site build`.
#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub target: SiteTarget,
    pub repo: PathBuf,
    pub out: PathBuf,
    pub origin: String,
    pub base_path: String,
    pub git_sha: String,
}

fn norm_base(base: &str) -> String {
    let trimmed = base.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("/{trimmed}/")
    }
}

fn render_css() -> &'static str {
    "\
:root{color-scheme:dark light;--bg:#12141E;--card:#1A1D2B;--fg:#F8FAFC;--muted:#A7A2B6;--accent:#F472B6;--glow:#FDA4AF;--border:#6E6880}
@media(prefers-color-scheme:light){:root{--bg:#FDF7FA;--card:#EEDCE6;--fg:#1E1320;--muted:#634C66;--accent:#AE195B;--glow:#F9A8D4;--border:#7D6680}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.6 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:920px;margin:0 auto;padding:2.5rem 1.25rem}
header{display:flex;align-items:center;justify-content:space-between;gap:1rem;padding-bottom:1.25rem;border-bottom:1px solid var(--border)}
nav a{color:var(--fg);margin-left:1rem;text-decoration:none;font-size:.92rem}
nav a:hover{color:var(--accent)}
h1{font-size:2rem;line-height:1.2;margin:1.5rem 0 .5rem}
.badge{display:inline-block;padding:.2rem .6rem;border:1px solid var(--accent);border-radius:999px;color:var(--accent);font-size:.82rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1rem;margin:1.5rem 0}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:1rem}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9rem}
footer{margin-top:2.5rem;padding-top:1rem;border-top:1px solid var(--border);color:var(--muted);font-size:.88rem}
a{color:var(--accent)}
"
}

fn render_page(opts: &BuildOptions, route: &str, title: &str, body_html: &str) -> String {
    let base = norm_base(&opts.base_path);
    let canonical = format!("https://mandrh.dev{route}");
    let mirror_meta = if matches!(opts.target, SiteTarget::GhPages) {
        format!(
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'\">\n<meta name=\"robots\" content=\"noindex\">\n<link rel=\"canonical\" href=\"{canonical}\">"
        )
    } else {
        format!("<link rel=\"canonical\" href=\"{canonical}\">")
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>{title}</title>\n<meta name=\"description\" content=\"Mandrh runs autonomous agents inside capability-isolated microVMs with sealed speculative forks, zero-SSH hardened boot, and hardware attestation. Apache-2.0.\">\n{mirror_meta}\n<link rel=\"stylesheet\" href=\"{base}assets/site.css\">\n</head>\n<body>\n<main>\n<header>\n<div><a href=\"{base}\"><strong>Mandrh</strong></a> <span class=\"badge\">v0.0.1 Pre-GA</span></div>\n<nav><a href=\"{base}docs/\">Docs</a><a href=\"{base}specs/\">Specs</a><a href=\"{base}gates/\">Gates</a><a href=\"{base}brand/\">Brand</a></nav>\n</header>\n{body_html}\n<footer>Mandrh (MAHN-dr) &middot; Apache-2.0 &middot; 0 B JS / 0 B WASM &middot; Alpenglow Rose</footer>\n</main>\n</body>\n</html>\n"
    )
}

/// Builds the deterministic `0 B` JS / `0 B` WASM static output tree.
pub fn build(opts: &BuildOptions) -> Result<(), SiteError> {
    if opts.out.exists() {
        fs::remove_dir_all(&opts.out)?;
    }
    fs::create_dir_all(opts.out.join("assets"))?;
    fs::create_dir_all(opts.out.join("docs"))?;
    fs::create_dir_all(opts.out.join("specs"))?;
    fs::create_dir_all(opts.out.join("gates"))?;
    fs::create_dir_all(opts.out.join("brand"))?;

    fs::write(opts.out.join("assets/site.css"), render_css())?;
    let mark = fs::read_to_string(opts.repo.join("brand/assets/mark.svg")).unwrap_or_else(|_| {
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 256 256\"></svg>".to_owned()
    });
    fs::write(opts.out.join("assets/mark.svg"), mark)?;

    let base = norm_base(&opts.base_path);
    let home_body = format!(
        "<img src=\"{base}assets/mark.svg\" alt=\"Mandrh mark\" width=\"72\" height=\"72\">\n<h1>Isolate autonomous agents in hardware-verified compartments.</h1>\n<p>Mandrh (<code>MAHN-dr</code>) is a capability-isolated Agentic Operating System substrate beneath Sharbh, Shulni, and Prangri. Apache-2.0. Version 0.0.1 Pre-GA.</p>\n<div class=\"grid\">\n<section class=\"card\"><h2>Two-Ring ABI</h2><p>Freezes only a 12-operation transport-free capability micro-core (<code>mn-abi-v1</code>) verified on <code>#![no_std]</code> <code>mn-sim</code>.</p></section>\n<section class=\"card\"><h2>Sealed Forks</h2><p>Tier A/B <code>fork_world()</code> seals unmerged branches at <code>AirgapLocal</code> and replays only the winning <code>IntentPatch</code>.</p></section>\n<section class=\"card\"><h2>Zero-SSH Boot</h2><p>Unconditional <code>TPM PCR 11</code> lock, <code>dm-crypt</code> + <code>dm-integrity</code>, and atomic Slot-A <code>VACUUM INTO</code> rollback.</p></section>\n</div>"
    );
    fs::write(
        opts.out.join("index.html"),
        render_page(
            opts,
            "/",
            "Mandrh — Capability-Isolated Agentic OS",
            &home_body,
        ),
    )?;
    fs::write(
        opts.out.join("docs/index.html"),
        render_page(
            opts,
            "/docs/",
            "Mandrh Docs",
            "<h1>Documentation</h1><p>Read the master design, orthogonal 4-axis taxonomy, and governance rules in <code>SharbhDev/mandrh</code>.</p>",
        ),
    )?;
    fs::write(
        opts.out.join("specs/index.html"),
        render_page(
            opts,
            "/specs/",
            "Mandrh Specs",
            "<h1>Specifications</h1><ul><li><code>specs/abi.md</code> — 12-op <code>mn-abi-v1</code></li><li><code>specs/uki.md</code> — Hardened zero-SSH Linux UKI</li><li><code>specs/mesh.md</code> — Channel-bound <code>MN-ATTEST-V1</code></li><li><code>specs/hypervisor.md</code> — <code>#![no_std]</code> stable-Rust hypervisor</li></ul>",
        ),
    )?;
    fs::write(
        opts.out.join("gates/index.html"),
        render_page(
            opts,
            "/gates/",
            "Mandrh Gates",
            "<h1>Stop-Loss Gates</h1><p><code>MN-0</code> (ABI + <code>mn-sim</code>), <code>MN-1</code> (Linux UKI + rollback), <code>MN-2</code> (Attestation + mesh), <code>MN-3</code> (Bare-metal hypervisor).</p>",
        ),
    )?;
    fs::write(
        opts.out.join("brand/index.html"),
        render_page(
            opts,
            "/brand/",
            "Mandrh Brand",
            "<h1>Alpenglow Rose (345&deg;)</h1><p>Dark: <code>#12141E</code> / <code>#F472B6</code>. Light: <code>#FDF7FA</code> / <code>#AE195B</code>. Apache-2.0 geometric marks.</p>",
        ),
    )?;

    fs::write(
        opts.out.join("robots.txt"),
        "User-agent: *\nAllow: /\nSitemap: https://mandrh.dev/sitemap.xml\n",
    )?;
    fs::write(
        opts.out.join("sitemap.xml"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n<url><loc>https://mandrh.dev/</loc></url>\n<url><loc>https://mandrh.dev/docs/</loc></url>\n<url><loc>https://mandrh.dev/specs/</loc></url>\n<url><loc>https://mandrh.dev/gates/</loc></url>\n<url><loc>https://mandrh.dev/brand/</loc></url>\n</urlset>\n",
    )?;
    fs::write(
        opts.out.join("llms.txt"),
        "# Mandrh\n\n> Capability-isolated Agentic Operating System substrate beneath Sharbh, Shulni, and Prangri. Apache-2.0. v0.0.1 Pre-GA.\n\n- https://mandrh.dev/\n- https://mandrh.dev/docs/\n- https://mandrh.dev/specs/\n- https://mandrh.dev/gates/\n- https://mandrh.dev/brand/\n",
    )?;
    fs::write(
        opts.out.join("build-manifest.json"),
        format!(
            "{{\"name\":\"mandrh\",\"version\":\"0.0.1\",\"git_sha\":\"{}\",\"js_bytes\":0,\"wasm_bytes\":0}}\n",
            opts.git_sha
        ),
    )?;

    match opts.target {
        SiteTarget::Website => {
            fs::write(opts.out.join("_headers"), CF_HEADERS)?;
            fs::write(opts.out.join("_redirects"), CF_REDIRECTS)?;
        }
        SiteTarget::GhPages => {
            fs::write(opts.out.join(".nojekyll"), "")?;
        }
    }
    Ok(())
}

/// Checks if an output tree is `0 B` JS / `0 B` WASM and under page size cap.
pub fn verify_output(out: &Path) -> Result<(), SiteError> {
    for entry in fs::read_dir(out)? {
        let path = entry?.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext == "js" || ext == "wasm" {
            return Err(SiteError::SecurityViolation(format!(
                "Unexpected script/wasm artifact: {}",
                path.display()
            )));
        }
        if ext == "html" && fs::metadata(&path)?.len() > 60 * 1024 {
            return Err(SiteError::BudgetExceeded(format!(
                "Page exceeds 60 KB cap: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("mn-site-test-{tag}-{ns}"))
    }

    #[test]
    fn website_build_is_deterministic_zero_js_and_strict_csp() -> Result<(), SiteError> {
        let out_a = tmp_dir("a");
        let out_b = tmp_dir("b");
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let opts_a = BuildOptions {
            target: SiteTarget::Website,
            repo: repo.clone(),
            out: out_a.clone(),
            origin: "https://mandrh.dev".to_owned(),
            base_path: "/".to_owned(),
            git_sha: "abc123".to_owned(),
        };
        let opts_b = BuildOptions {
            out: out_b.clone(),
            ..opts_a.clone()
        };
        build(&opts_a)?;
        build(&opts_b)?;
        verify_output(&out_a)?;
        assert_eq!(
            fs::read(out_a.join("index.html"))?,
            fs::read(out_b.join("index.html"))?
        );
        let headers = fs::read_to_string(out_a.join("_headers"))?;
        assert!(headers.contains("script-src 'none'"));
        assert!(headers.contains("Strict-Transport-Security: max-age=31536000"));
        assert!(!headers.contains("includeSubDomains"));
        let _ = fs::remove_dir_all(&out_a);
        let _ = fs::remove_dir_all(&out_b);
        Ok(())
    }

    #[test]
    fn gh_pages_mirror_sets_nojekyll_noindex_and_canonical() -> Result<(), SiteError> {
        let out = tmp_dir("gh");
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
            target: SiteTarget::GhPages,
            repo,
            out: out.clone(),
            origin: "https://sharbhdev.github.io".to_owned(),
            base_path: "/mandrh".to_owned(),
            git_sha: "def456".to_owned(),
        })?;
        verify_output(&out)?;
        assert!(out.join(".nojekyll").is_file());
        let html = fs::read_to_string(out.join("index.html"))?;
        assert!(html.contains("name=\"robots\" content=\"noindex\""));
        assert!(html.contains("rel=\"canonical\" href=\"https://mandrh.dev/\""));
        assert!(html.contains("href=\"/mandrh/assets/site.css\""));
        let _ = fs::remove_dir_all(&out);
        Ok(())
    }
}
