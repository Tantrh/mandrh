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
main{max-width:960px;margin:0 auto;padding:2.5rem 1.25rem}
header{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:1rem;padding-bottom:1.25rem;border-bottom:1px solid var(--border)}
nav a{color:var(--fg);margin-left:1rem;text-decoration:none;font-size:.92rem}
nav a:hover{color:var(--accent)}
h1{font-size:2rem;line-height:1.2;margin:1.5rem 0 .5rem}
h2{font-size:1.35rem;line-height:1.25;margin:1.75rem 0 .5rem}
.badge{display:inline-block;padding:.2rem .6rem;border:1px solid var(--accent);border-radius:999px;color:var(--accent);font-size:.82rem}
.muted{color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1rem;margin:1.5rem 0}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:1rem}
.table-scroll{overflow-x:auto;margin:1rem 0;border:1px solid var(--border);border-radius:10px;background:var(--card)}
table{width:100%;border-collapse:collapse;font-size:.92rem;text-align:left}
th,td{padding:.7rem .85rem;border-bottom:1px solid var(--border);vertical-align:top}
tr:last-child td{border-bottom:none}
th{color:var(--muted);font-weight:600;white-space:nowrap}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.88rem}
ul{padding-left:1.25rem}
li{margin:.35rem 0}
footer{margin-top:2.5rem;padding-top:1rem;border-top:1px solid var(--border);color:var(--muted);font-size:.88rem}
.vyuha{display:flex;flex-wrap:wrap;gap:.5rem 1rem;margin-top:.65rem}
.vyuha a{color:var(--fg);text-decoration:none;font-weight:500}
.vyuha a:hover{color:var(--accent);text-decoration:underline}
a{color:var(--accent)}
"
}

struct CrateProofAnchor {
    crate_name: &'static str,
    anchor_rel: &'static str,
    gate: &'static str,
    scope: &'static str,
    local_cmd: &'static str,
}

const CRATE_PROOF_ANCHORS: &[CrateProofAnchor] = &[
    CrateProofAnchor {
        crate_name: "mn-abi",
        anchor_rel: "crates/mn-abi/src/lib.rs",
        gate: "MN-0",
        scope: "12-op transport-free capability ABI",
        local_cmd: "cargo test -p mn-abi",
    },
    CrateProofAnchor {
        crate_name: "mn-sim",
        anchor_rel: "crates/mn-sim/src/lib.rs",
        gate: "MN-0",
        scope: "#![no_std] deterministic capability simulator",
        local_cmd: "cargo test -p mn-sim",
    },
    CrateProofAnchor {
        crate_name: "mn-vmm",
        anchor_rel: "crates/mn-vmm/src/lib.rs",
        gate: "MN-1",
        scope: "Tier A/B fork_world() and AirgapLocal sealing",
        local_cmd: "cargo test -p mn-vmm",
    },
    CrateProofAnchor {
        crate_name: "mn-attest",
        anchor_rel: "crates/mn-attest/src/lib.rs",
        gate: "MN-2",
        scope: "Channel-bound MN-ATTEST-V1 quote verifier",
        local_cmd: "cargo test -p mn-attest",
    },
    CrateProofAnchor {
        crate_name: "mn-init",
        anchor_rel: "crates/mn-init/src/lib.rs",
        gate: "MN-1",
        scope: "Zero-SSH PID-1 boot, TPM PCR 11, A/B rollback",
        local_cmd: "cargo test -p mn-init",
    },
    CrateProofAnchor {
        crate_name: "mn-cli",
        anchor_rel: "crates/mn-cli/src/main.rs",
        gate: "MN-0..MN-2",
        scope: "Pure-Rust operator CLI and local gate runner",
        local_cmd: "cargo test -p mn-cli",
    },
];

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders the build-verified workspace crate table and fails closed if any anchor is missing.
pub fn render_crate_proofs_section(repo_root: &Path) -> Result<String, SiteError> {
    let mut rows = String::new();
    for entry in CRATE_PROOF_ANCHORS {
        let abs = repo_root.join(entry.anchor_rel);
        if !abs.is_file() {
            return Err(SiteError::SecurityViolation(format!(
                "Crate proof anchor '{}' ({}) is missing from repository.",
                entry.anchor_rel, entry.crate_name
            )));
        }
        rows.push_str(&format!(
            "<tr><td><strong><code>{}</code></strong></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
            html_escape(entry.crate_name),
            html_escape(entry.anchor_rel),
            html_escape(entry.gate),
            html_escape(entry.scope),
            html_escape(entry.local_cmd),
        ));
    }
    Ok(format!(
        "<section aria-label=\"Workspace Crate Proofs\">\n\
<h2>Build-Verified Workspace Crates</h2>\n\
<p class=\"muted\">The site generator verifies each source anchor path in <code>SharbhDev/mandrh</code> at build time. Run each command locally to execute crate tests.</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Crate</th><th>Source Anchor</th><th>Gate</th><th>Scope</th><th>Local Command</th></tr></thead><tbody>{rows}</tbody></table></div>\n\
</section>\n"
    ))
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
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>{title}</title>\n<meta name=\"description\" content=\"Mandrh runs autonomous agents inside capability-isolated microVMs with sealed speculative forks, zero-SSH hardened boot, and hardware attestation. Apache-2.0.\">\n{mirror_meta}\n<link rel=\"stylesheet\" href=\"{base}assets/site.css\">\n</head>\n<body>\n<main>\n<header>\n<div><a href=\"{base}\"><strong>Mandrh</strong></a> <span class=\"badge\">v0.0.1 Pre-GA</span></div>\n<nav><a href=\"{base}docs/\">Docs</a><a href=\"{base}specs/\">Specs</a><a href=\"{base}gates/\">Gates</a><a href=\"{base}brand/\">Brand</a></nav>\n</header>\n{body_html}\n<footer>\n<div>Mandrh (MAHN-dr) &middot; Apache-2.0 &middot; 0 B JS / 0 B WASM &middot; Alpenglow Rose</div>\n<nav class=\"vyuha\" aria-label=\"Sharbh Vyuha\">\n<span>Sharbh Vyuha:</span>\n<a href=\"https://sharbh.dev/\" rel=\"noopener noreferrer\">Sharbh (ADE)</a>\n<a href=\"https://sharbh.dev/docs/adr/0033-mandrh/\" rel=\"noopener noreferrer\">ADR-0033</a>\n<a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">Shulni (Language)</a>\n<a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">Prangri (GUI Toolkit)</a>\n<a href=\"https://github.com/SharbhDev/mandrh\" rel=\"noopener noreferrer\">GitHub</a>\n</nav>\n</footer>\n</main>\n</body>\n</html>\n"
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
    let crate_proofs = render_crate_proofs_section(&opts.repo)?;
    let home_body = format!(
        "<img src=\"{base}assets/mark.svg\" alt=\"Mandrh mark\" width=\"72\" height=\"72\">\n\
<h1>Isolate autonomous agents in hardware-verified compartments.</h1>\n\
<p>Mandrh (<code>MAHN-dr</code>) is a capability-isolated Agentic Operating System substrate beneath Sharbh, Shulni, and Prangri. Apache-2.0. Version 0.0.1 Pre-GA.</p>\n\
<div class=\"grid\">\n\
<section class=\"card\"><h2>Two-Ring ABI</h2><p>Freezes only a 12-operation transport-free capability micro-core (<code>mn-abi-v1</code>) verified on <code>#![no_std]</code> <code>mn-sim</code>.</p></section>\n\
<section class=\"card\"><h2>Sealed Forks</h2><p>Tier A/B <code>fork_world()</code> seals unmerged branches at <code>AirgapLocal</code> and replays only the winning <code>IntentPatch</code>.</p></section>\n\
<section class=\"card\"><h2>Zero-SSH Boot</h2><p>Unconditional <code>TPM PCR 11</code> lock, <code>dm-crypt</code> + <code>dm-integrity</code>, and atomic Slot-A <code>VACUUM INTO</code> rollback.</p></section>\n\
</div>\n\
{crate_proofs}"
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
    let docs_body = "\
<h1>Documentation</h1>\n\
<p>Mandrh stays source-build experimental at version <code>0.0.1</code>. Read the master architecture, ADRs, and governance docs in <a href=\"https://github.com/SharbhDev/mandrh\" rel=\"noopener noreferrer\">SharbhDev/mandrh</a>.</p>\n\
<div class=\"grid\">\n\
<section class=\"card\"><h2>Master Design</h2><p>Two-ring ABI, speculative branching, and the one-way <code>mandrh -&gt; sharbh</code> dependency rule.</p><p><a href=\"https://github.com/SharbhDev/mandrh/blob/main/design/mandrh.md\" rel=\"noopener noreferrer\">design/mandrh.md</a></p></section>\n\
<section class=\"card\"><h2>Architecture ADRs</h2><p>Accepted decisions for ABI, <code>fork_world()</code>, UKI hardening, attestation, and Vyuha governance.</p><p><a href=\"https://github.com/SharbhDev/mandrh/blob/main/adr/README.md\" rel=\"noopener noreferrer\">adr/README.md</a></p></section>\n\
<section class=\"card\"><h2>Local Checks</h2><p>Run <code>cargo test --workspace</code> and <code>cargo xtask gates check</code> from the repository root.</p><p><a href=\"https://github.com/SharbhDev/mandrh/blob/main/README.md\" rel=\"noopener noreferrer\">README.md</a></p></section>\n\
</div>";
    fs::write(
        opts.out.join("docs/index.html"),
        render_page(opts, "/docs/", "Mandrh Docs", docs_body),
    )?;
    let specs_body = "\
<h1>Specifications</h1>\n\
<p class=\"muted\">Normative specifications define frozen ABI bounds, hardened Linux UKI boot, channel-bound attestation, and the future bare-metal hypervisor.</p>\n\
<ul>\n\
<li><a href=\"https://github.com/SharbhDev/mandrh/blob/main/specs/abi.md\" rel=\"noopener noreferrer\"><code>specs/abi.md</code></a> — 12-op transport-free <code>mn-abi-v1</code> micro-core and versioned service ring</li>\n\
<li><a href=\"https://github.com/SharbhDev/mandrh/blob/main/specs/uki.md\" rel=\"noopener noreferrer\"><code>specs/uki.md</code></a> — Hardened zero-SSH Linux UKI, <code>TPM PCR 11</code> lock, and Slot-A rollback</li>\n\
<li><a href=\"https://github.com/SharbhDev/mandrh/blob/main/specs/mesh.md\" rel=\"noopener noreferrer\"><code>specs/mesh.md</code></a> — Channel-bound <code>MN-ATTEST-V1</code> quotes and attestation verification</li>\n\
<li><a href=\"https://github.com/SharbhDev/mandrh/blob/main/specs/hypervisor.md\" rel=\"noopener noreferrer\"><code>specs/hypervisor.md</code></a> — <code>#![no_std]</code> stable-Rust bare-metal hypervisor specification</li>\n\
</ul>";
    fs::write(
        opts.out.join("specs/index.html"),
        render_page(opts, "/specs/", "Mandrh Specs", specs_body),
    )?;
    let gates_body = format!(
        "<h1>Stop-Loss Gates</h1>\n\
<p class=\"muted\">No packaged <code>v0.1.0</code> installer or prebuilt Linux UKI ships yet. Gates <code>MN-0</code> to <code>MN-2</code> pass locally on source scaffolds; <code>MN-3</code> targets bare-metal hardware.</p>\n\
<div class=\"grid\">\n\
<section class=\"card\"><h2>MN-0 &middot; ABI &amp; Sim</h2><p>Frozen 12-op <code>mn-abi-v1</code> verified on deterministic <code>#![no_std]</code> <code>mn-sim</code>.</p></section>\n\
<section class=\"card\"><h2>MN-1 &middot; UKI &amp; Fork</h2><p>Hardened zero-SSH Linux UKI boot, <code>TPM PCR 11</code> lock, A/B rollback, and Tier A/B <code>fork_world()</code>.</p></section>\n\
<section class=\"card\"><h2>MN-2 &middot; Attestation</h2><p>Channel-bound <code>MN-ATTEST-V1</code> quote verification and mesh policy enforcement.</p></section>\n\
<section class=\"card\"><h2>MN-3 &middot; Hypervisor</h2><p>Stable-Rust <code>#![no_std]</code> bare-metal hypervisor stop-loss gate. Source: <a href=\"https://github.com/SharbhDev/mandrh/blob/main/.srx/gates.yaml\" rel=\"noopener noreferrer\">.srx/gates.yaml</a>.</p></section>\n\
</div>\n\
{crate_proofs}"
    );
    fs::write(
        opts.out.join("gates/index.html"),
        render_page(opts, "/gates/", "Mandrh Gates", &gates_body),
    )?;
    let brand_body = "\
<h1>Alpenglow Rose (345&deg;)</h1>\n\
<p>Mandrh uses the <code>Padmaraga</code> + <code>Sphatika</code> (Alpenglow Rose, <code>345&deg;</code>) brand anchor across the Sharbh Vyuha ecosystem.</p>\n\
<div class=\"grid\">\n\
<section class=\"card\"><h2>Dark Theme</h2><p>Background: <code>#12141E</code> &middot; Surface: <code>#1A1D2B</code> &middot; Accent: <code>#F472B6</code></p></section>\n\
<section class=\"card\"><h2>Light Theme</h2><p>Background: <code>#FDF7FA</code> &middot; Surface: <code>#EEDCE6</code> &middot; Accent: <code>#AE195B</code></p></section>\n\
</div>\n\
<p class=\"muted\">Read <a href=\"https://github.com/SharbhDev/mandrh/blob/main/brand/DESIGN.md\" rel=\"noopener noreferrer\">brand/DESIGN.md</a>, <a href=\"https://github.com/SharbhDev/mandrh/blob/main/brand/VOICE.md\" rel=\"noopener noreferrer\">brand/VOICE.md</a>, and <a href=\"https://github.com/SharbhDev/mandrh/blob/main/brand/ICONOGRAPHY.md\" rel=\"noopener noreferrer\">brand/ICONOGRAPHY.md</a>. All geometric marks ship under Apache-2.0.</p>";
    fs::write(
        opts.out.join("brand/index.html"),
        render_page(opts, "/brand/", "Mandrh Brand", brand_body),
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

    #[test]
    fn crate_proof_anchors_verify_zero_js_and_fail_closed() -> Result<(), SiteError> {
        let out = tmp_dir("proofs");
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
            target: SiteTarget::Website,
            repo: repo.clone(),
            out: out.clone(),
            origin: "https://mandrh.dev".to_owned(),
            base_path: "/".to_owned(),
            git_sha: "proof123".to_owned(),
        })?;
        verify_output(&out)?;
        for rel in [
            "index.html",
            "docs/index.html",
            "specs/index.html",
            "gates/index.html",
            "brand/index.html",
        ] {
            let page = out.join(rel);
            assert!(fs::metadata(&page)?.len() <= 60 * 1024, "{rel} too large");
            let html = fs::read_to_string(&page)?;
            assert!(!html.to_ascii_lowercase().contains("<script"), "{rel} has script");
            assert!(!html.contains("style=\""), "{rel} has inline style");
            assert!(html.contains("https://sharbh.dev/docs/adr/0033-mandrh/"));
            assert!(html.contains("https://shulni.dev/"));
            assert!(html.contains("https://prangri.dev/"));
            assert!(html.contains("https://github.com/SharbhDev/mandrh"));
        }
        let home = fs::read_to_string(out.join("index.html"))?;
        let gates = fs::read_to_string(out.join("gates/index.html"))?;
        for crate_name in ["mn-abi", "mn-sim", "mn-vmm", "mn-attest", "mn-init", "mn-cli"] {
            assert!(home.contains(crate_name), "missing {crate_name} on /");
            assert!(gates.contains(crate_name), "missing {crate_name} on /gates/");
        }
        assert!(render_crate_proofs_section(Path::new("/nonexistent-mandrh-repo")).is_err());
        let _ = fs::remove_dir_all(&out);
        Ok(())
    }
}
