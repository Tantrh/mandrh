use crate::Host;
use mn_site::assets::SiteAssets;
use mn_site::error::SiteError;
use mn_site::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from("../../.."))
}

#[test]
fn all_game_narratives_resolve_against_repo() -> Result<(), SiteError> {
    narratives::validate_game_narratives(
        &repo_root(),
        mn_flagship::FLAGSHIP_GAMES.iter().map(|g| g.slug),
    )
}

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
    let repo = repo_root();
    let opts_a = BuildOptions {
        target: SiteTarget::Website,
        repo: repo.clone(),
        out: out_a.clone(),
        origin: "https://mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "abc123".to_owned(),
        island_dir: None,
        arcade_dir: None,
        flagship_dir: None,
        fonts_dir: None,
    };
    let opts_b = BuildOptions {
        out: out_b.clone(),
        ..opts_a.clone()
    };
    build::<Host>(&opts_a)?;
    build::<Host>(&opts_b)?;
    verify_output::<Host>(&out_a)?;
    assert_eq!(
        fs::read(out_a.join("index.html"))?,
        fs::read(out_b.join("index.html"))?
    );
    assert_eq!(
        fs::read(out_a.join("sitemap.xml"))?,
        fs::read(out_b.join("sitemap.xml"))?
    );
    assert_eq!(
        fs::read(out_a.join("rss.xml"))?,
        fs::read(out_b.join("rss.xml"))?
    );
    let robots = fs::read_to_string(out_a.join("robots.txt"))?;
    assert!(robots.contains("Allow: /"));
    assert!(robots.contains("Sitemap: https://mandrh.dev/sitemap.xml"));
    let sitemap = fs::read_to_string(out_a.join("sitemap.xml"))?;
    assert!(sitemap.contains("<lastmod>"));
    let rss = fs::read_to_string(out_a.join("rss.xml"))?;
    assert!(rss.contains("<rss version=\"2.0\">"));
    assert!(rss.contains("Mandrh v0.0.1"));
    let headers = fs::read_to_string(out_a.join("_headers"))?;
    assert!(headers.contains("script-src 'none'"));
    assert!(headers.contains("object-src 'none'"));
    assert!(headers.contains("Referrer-Policy: strict-origin-when-cross-origin"));
    assert!(headers.contains("Cache-Control: no-cache, must-revalidate"));
    let redirects = fs::read_to_string(out_a.join("_redirects"))?;
    assert!(redirects.contains("/investors https://tantrh.com/investors/ 301"));
    assert!(redirects.contains("/investors/* https://tantrh.com/investors/ 301"));
    assert!(!out_a.join("investors/index.html").exists());
    assert!(!out_a.join("investors.html").exists());
    assert!(!out_a.join("assets/prefs.js").exists());
    let manifest = fs::read_to_string(out_a.join("build-manifest.json"))?;
    assert!(manifest.contains("\"tier1_js_bytes\":0"));
    assert!(manifest.contains("\"js_bytes\":0"));
    let showcase = fs::read_to_string(out_a.join("showcase/index.html"))?;
    assert!(showcase.contains("showcase-stage"));
    assert!(showcase.contains("zone-0-demo"));
    assert!(showcase.contains("#FFFFFF"));
    assert!(showcase.contains("#FF00FF"));
    let home = fs::read_to_string(out_a.join("index.html"))?;
    assert!(home.contains("og:image"));
    assert!(home.contains("og:image:alt"));
    assert!(home.contains("og:locale\" content=\"en_US\""));
    assert!(home.contains("index,follow,max-image-preview:large,max-snippet:-1"));
    assert!(home.contains("application/ld+json"));
    assert!(home.contains("https://tantrh.com/#org"));
    assert!(home.contains("https://github.com/Tantrh/mandrh"));
    assert!(!home.contains("FAQPage"));
    assert!(home.contains("application/rss+xml"));
    assert!(home.contains("class=\"fork-svg\""));
    assert!(home.contains("<rect x=\"312\" y=\"126\" width=\"136\""));
    assert!(home.contains("class=\"pipe-svg\""));
    assert!(home.contains("<rect x=\"702\" y=\"24\" width=\"206\""));
    assert!(!home.contains("assets/brand/foundry-hero.jpg"));
    assert!(!home.contains("assets/brand/icon.jpg"));
    assert!(home.contains("print/mark-dark.svg"));
    assert!(home.contains("print/mark-light.svg"));
    assert!(home.contains("https://tantrh.com/investors/"));
    assert!(home.contains("class=\"icon\""));
    assert!(home.contains("twitter:card"));
    assert!(out_a.join("assets/og/home.png").is_file());
    assert!(!home.to_ascii_lowercase().contains("sharbh vyuha"));
    assert!(!home.to_ascii_lowercase().contains("trika"));
    assert!(!home.contains("3D Flagship Arcade"));
    assert!(!home.contains("cargo xtask mn0"));
    assert!(!home.contains("MN-ATTEST-V1"));
    assert!(!home.contains("PCR 11"));
    let learn_html = fs::read_to_string(out_a.join("learn/index.html"))?;
    assert!(learn_html.contains("56 local <code>rustc_test</code> katas"));
    assert!(learn_html.contains("Complete 56 rustc_test katas"));
    let llms = fs::read_to_string(out_a.join("llms.txt"))?;
    for url in [
        "https://tantrh.com/llms.txt",
        "https://sharbh.dev/",
        "https://shulni.dev/",
        "https://prangri.dev/",
        "https://mandrh.dev/",
    ] {
        assert!(llms.contains(url), "llms.txt missing {url}");
    }
    let brand = fs::read_to_string(out_a.join("brand/index.html"))?;
    assert!(brand.contains("#F472B6"));
    assert!(brand.contains("#AE195B"));
    assert!(brand.contains("id=\"print-pack\""));
    assert!(brand.contains("id=\"wallpapers\""));
    assert!(brand.contains("id=\"social-preview\""));
    assert!(brand.contains("id=\"foundry-kit\""));
    assert!(brand.contains("assets/brand/icon.jpg"));
    assert!(brand.contains("assets/brand/avatar-mark-512.png"));
    assert!(brand.contains("sticker-diecut.svg"));
    assert!(brand.contains("class=\"icon\""));
    assert!(brand.contains("desktop-mandrh-alpenglow-2560x1440.jpg"));
    let _ = fs::remove_dir_all(&out_a);
    let _ = fs::remove_dir_all(&out_b);
    Ok(())
}

#[test]
fn gh_pages_mirror_sets_nojekyll_noindex_and_canonical() -> Result<(), SiteError> {
    let out = tmp_dir("gh");
    let repo = repo_root();
    let opts = BuildOptions {
        target: SiteTarget::GhPages,
        repo,
        out: out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/mandrh".to_owned(),
        git_sha: "def456".to_owned(),
        island_dir: None,
        arcade_dir: None,
        flagship_dir: None,
        fonts_dir: None,
    };
    build::<Host>(&opts)?;
    verify_output::<Host>(&out)?;
    assert!(out.join(".nojekyll").is_file());
    let robots = fs::read_to_string(out.join("robots.txt"))?;
    assert!(robots.contains("Allow: /"));
    assert!(!robots.contains("Sitemap:"));
    let html = fs::read_to_string(out.join("index.html"))?;
    assert!(html.contains("content=\"noindex,follow\""));
    assert!(html.contains("https://mandrh.dev/"));
    let css_hash = site_css_version_hash();
    let nx_hash = nx_css_version_hash();
    assert!(html.contains(&format!("/mandrh/assets/site.{css_hash}.css")));
    assert!(html.contains(&format!("/mandrh/assets/nx.{nx_hash}.css")));
    assert!(!html.contains("/assets/themes."));
    assert!(!html.contains("assets/site.css"));
    assert!(!html.contains("assets/themes.css"));
    assert!(!html.contains("assets/nx.css"));
    let _ = fs::remove_dir_all(&out);
    Ok(())
}

#[test]
fn verify_output_rejects_nested_script_tag() -> Result<(), SiteError> {
    let out = tmp_dir("bad-script");
    fs::create_dir_all(out.join("docs"))?;
    fs::write(
        out.join("docs/index.html"),
        "<html><SCRIPT></SCRIPT></html>",
    )?;
    assert!(verify_output::<Host>(&out).is_err());
    let _ = fs::remove_dir_all(&out);
    Ok(())
}

#[test]
fn verify_output_rejects_unauthorized_js_file() -> Result<(), SiteError> {
    let out = tmp_dir("bad-js");
    let repo = repo_root();
    build::<Host>(&BuildOptions {
        target: SiteTarget::Website,
        repo,
        out: out.clone(),
        origin: "https://mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "badjs1".to_owned(),
        island_dir: None,
        arcade_dir: None,
        flagship_dir: None,
        fonts_dir: None,
    })?;
    fs::write(out.join("assets/evil.js"), "console.log(1);")?;
    assert!(verify_output::<Host>(&out).is_err());
    let _ = fs::remove_dir_all(&out);
    Ok(())
}

fn assert_headers_rejected(out: &Path, case: &str) {
    match verify_output::<Host>(out) {
        Err(SiteError::SecurityViolation(msg)) if msg.starts_with("_headers") => {}
        other => panic!("{case}: expected a _headers violation, got {other:?}"),
    }
}

#[test]
fn rendered_headers_permit_scripts_only_on_bundle_routes() {
    assert_eq!(CF_HEADERS.matches("script-src").count(), 1);
    assert!(
        CF_HEADERS
            .starts_with("/*\n  Content-Security-Policy: default-src 'none'; script-src 'none';")
    );
    for bits in 0u8..8 {
        let (island, arcade, flagship) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
        let headers = render_cf_headers::<Host>(island, arcade, flagship);
        let changed: Vec<&str> = headers
            .split("\n\n")
            .filter(|block| block.contains("! Content-Security-Policy"))
            .filter_map(|block| block.lines().next())
            .collect();
        let mut expected = Vec::new();
        if island {
            expected.push("/play/studio/*".to_owned());
        }
        if flagship {
            expected.extend(
                mn_flagship::FLAGSHIP_GAMES
                    .iter()
                    .map(|g| format!("/play/{}/*", g.slug)),
            );
        }
        if arcade {
            expected.extend(arcade_routes().map(|(slug, _)| format!("/play/{slug}/*")));
        }
        assert_eq!(changed, expected);
        // Cloudflare Pages silently drops each rule after the first 100.
        assert!(headers.split("\n\n").count() <= 100);
    }
}

#[test]
fn verify_output_rejects_csp_changes_outside_permitted_script_routes() -> Result<(), SiteError> {
    let out = tmp_dir("csp-routes");
    let repo = repo_root();
    build::<Host>(&BuildOptions {
        target: SiteTarget::Website,
        repo,
        out: out.clone(),
        origin: "https://mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "csproutes1".to_owned(),
        island_dir: None,
        arcade_dir: None,
        flagship_dir: None,
        fonts_dir: None,
    })?;
    verify_output::<Host>(&out)?;
    let headers_path = out.join("_headers");
    let clean = fs::read_to_string(&headers_path)?;
    for (case, block) in [
        (
            "script permission on a docs route",
            "/docs/*\n  ! Content-Security-Policy\n  Content-Security-Policy: script-src 'self'\n",
        ),
        (
            "policy removal without a replacement",
            "/docs/*\n  ! Content-Security-Policy\n",
        ),
        (
            "lowercase header name without indentation",
            "/docs/*\n! content-security-policy\n",
        ),
        (
            "absolute URL route",
            "https://mandrh.dev/docs/*\n  ! Content-Security-Policy\n",
        ),
        (
            "wildcard wider than the permitted game routes",
            "/play/*\n  ! Content-Security-Policy\n",
        ),
        (
            "permitted route without its bundle",
            "/play/studio/*\n  ! Content-Security-Policy\n",
        ),
        (
            "second global block",
            "/*\n  ! Content-Security-Policy\n  Content-Security-Policy: script-src 'self'\n",
        ),
    ] {
        fs::write(&headers_path, format!("{clean}\n{block}"))?;
        assert_headers_rejected(&out, case);
    }
    for (case, from, to) in [
        (
            "script element permission in the global block",
            "script-src 'none'",
            "script-src 'none'; script-src-elem 'self'",
        ),
        (
            "report-only global policy",
            "Content-Security-Policy:",
            "Content-Security-Policy-Report-Only:",
        ),
        ("missing global block", "/*\n", "/docs/*\n"),
    ] {
        let changed = clean.replacen(from, to, 1);
        assert_ne!(changed, clean, "case did not change _headers: {case}");
        fs::write(&headers_path, changed)?;
        assert_headers_rejected(&out, case);
    }
    fs::remove_file(&headers_path)?;
    assert!(
        verify_output::<Host>(&out).is_err(),
        "accepted: missing _headers"
    );
    let _ = fs::remove_dir_all(&out);
    Ok(())
}

#[test]
fn base_css_and_shell_enforce_tantrh_density_concentric_radii_and_mobile_44px()
-> Result<(), SiteError> {
    let out = tmp_dir("tantrh-parity");
    let repo = repo_root();
    build::<Host>(&BuildOptions {
        target: SiteTarget::Website,
        repo,
        out: out.clone(),
        origin: "https://mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "parity2".to_owned(),
        island_dir: None,
        arcade_dir: None,
        flagship_dir: None,
        fonts_dir: None,
    })?;
    verify_output::<Host>(&out)?;
    let css_hash = site_css_version_hash();
    let nx_hash = nx_css_version_hash();
    assert!(!out.join("assets/site.css").exists());
    assert!(!out.join("assets/themes.css").exists());
    assert!(!out.join("assets/nx.css").exists());
    let nx_css = fs::read_to_string(out.join(format!("assets/nx.{nx_hash}.css")))?;
    assert_eq!(nx_css, NX_CSS);
    assert_eq!(sha256_hex(nx_css.as_bytes()), EXPECTED_NX_CSS_SHA256);
    let css = fs::read_to_string(out.join(format!("assets/site.{css_hash}.css")))?;
    assert!(
        !css.contains("nx-step-enter"),
        "site.<sha12>.css must not inline nx.css rules"
    );
    for needle in [
        "--mn-r-xs:var(--nx-r-xs);",
        "--mn-r-ctrl:var(--nx-r-ctrl);",
        "--mn-r-md:var(--nx-r-md);",
        "--mn-r-lg:var(--nx-r-lg);",
        "--nx-p-acc-l:#86198F;",
        "--nx-p-acc-d:#D946EF;",
        "--mn-container-max:1184px;",
        ".site-header{position:sticky;top:0;z-index:100;height:58px;",
        ".nav-primary",
        ".nav-icon-btn",
        ".mobile-menu-btn",
        ".hero-band",
        ".hero-grid",
        ".hairline-grid",
        ".receipt-strip",
        ".fork-svg",
        ".pipe-svg",
        "min-height:44px",
        "@media (max-width:767px)",
        "@media (max-width:479px)",
        "clip-path:inset(50%)",
    ] {
        assert!(css.contains(needle), "missing CSS token/rule: {needle}");
    }
    assert!(!css.contains(".top-nav"));
    assert!(!css.contains(".morph-dot "));
    assert!(!css.contains(".btn--primary"));
    assert!(!css.contains(".ade-stage"));
    assert!(!css.contains(".ade-topbar"));
    assert!(!css.contains(".ade-tab"));
    assert!(!css.contains(".stage-frame"));
    assert!(!css.contains(".cli-label"));
    assert!(!css.contains(".cli-strip-lbl"));
    assert!(!css.contains(".container .nx-"));
    assert!(!css.contains(".showcase-stage"));
    assert!(!css.contains("#density-compact:checked"));
    assert!(!css.contains("#morph-f0:checked"));
    assert!(!css.contains("body.page-dense"));
    assert!(!css.contains(".forge-beam::before"));
    assert!(!css.contains("Sharbh Mono Nerd Font"));
    assert!(!css.contains("backdrop-filter"));
    assert!(!css.contains("border-radius:999px"));
    assert!(!css.contains("border-radius: 999px"));
    assert!(BASE_CSS.contains("clip-path: inset(50%);"));
    assert!(!BASE_CSS.contains("clip: rect(0, 0, 0, 0);"));
    assert!(css.contains("grid-template-columns:repeat(3,minmax(0,1fr))"));
    assert!(css.contains("grid-template-columns:repeat(4,minmax(0,1fr))"));
    let brand_html = fs::read_to_string(out.join("brand/index.html"))?;
    assert!(
        brand_html.contains("preserveAspectRatio=\"none\""),
        "swatch SVGs must stretch edge-to-edge"
    );
    assert_eq!(css_hash.len(), 12);
    assert!(
        css_hash
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    for page in ["docs/index.html", "specs/index.html"] {
        let page_html = fs::read_to_string(out.join(page))?;
        let mut rest = page_html.as_str();
        while let Some(start) = rest.find("<h3>") {
            let after = &rest[start + 4..];
            let end = after.find("</h3>").unwrap_or(after.len());
            assert!(
                !after[..end].contains('`'),
                "{page} contains raw backtick in heading: {}",
                &after[..end]
            );
            rest = &after[end..];
        }
    }
    let html = fs::read_to_string(out.join("index.html"))?;
    let expected_css_href = format!("assets/site.{css_hash}.css");
    let expected_nx_href = format!("assets/nx.{nx_hash}.css");
    assert!(
        html.contains(&expected_css_href),
        "index.html missing immutable stylesheet href {expected_css_href}"
    );
    assert!(
            html.contains(&format!(
                "<link rel=\"stylesheet\" href=\"/{expected_css_href}\">\n<link rel=\"stylesheet\" href=\"/{expected_nx_href}\">"
            )),
            "index.html must link nx.<sha12>.css immediately after site.<sha12>.css"
        );
    assert!(!html.contains("assets/site.css"));
    assert!(!html.contains("assets/themes."));
    assert!(!html.contains("assets/studio."));
    assert!(!html.contains("assets/interactive."));
    assert!(!html.contains("assets/nx.css"));
    for needle in [
        "mobile-menu-btn",
        "nav-primary",
        "nav-icon-btn",
        "mobile-nav",
        "hero-band",
        "hero-grid",
        "fork-svg",
        "pipe-svg",
        "receipt-strip",
        "0 B JS &middot; script-src 'none'",
        "favicon.ico",
        "assets/print/mark-dark.svg",
        "assets/print/mark-light.svg",
        "assets/favicon-32x32.png",
        "assets/apple-touch-icon.png",
        "id=\"content\"",
        "href=\"#content\"",
        "<meta name=\"color-scheme\" content=\"light dark\">",
    ] {
        assert!(html.contains(needle), "missing shell marker: {needle}");
    }
    assert!(!html.contains("id=\"main\""));
    assert!(html.contains("id=\"appearance-popover\""));
    assert!(html.contains("id=\"morph-auto\" checked"));
    assert!(html.contains("id=\"density-normal\" checked"));
    assert!(html.contains("id=\"theme-auto\" checked"));
    assert!(html.contains("class=\"ed-stage\""));
    assert!(!html.contains("btn--primary"));
    assert!(!html.contains("stage-card"));
    assert!(!html.contains("class=\"stage-bar\""));
    assert!(!html.contains("cli-label"));
    let br_start = html.find("<div class=\"btn-row\">").unwrap_or(0);
    let br_end = html[br_start..].find("</div>").unwrap_or(0);
    let br_slice = &html[br_start..br_start + br_end];
    assert_eq!(
        br_slice.matches("<a ").count(),
        2,
        "hero must have at most 2 CTAs"
    );
    let nav_start = html.find("<nav class=\"nav-primary\"").unwrap_or(0);
    let nav_end = html[nav_start..].find("</nav>").unwrap_or(0);
    let nav_slice = &html[nav_start..nav_start + nav_end];
    assert_eq!(
        nav_slice.matches("<a ").count(),
        5,
        "primary nav must contain exactly 5 pure-product links"
    );
    assert!(!html.contains("assets/prefs.js"));
    assert!(!html.contains("<span>CVD</span>"));
    assert!(!html.contains("alt=\"Mandrh mark\""));
    let (no_json_ld, ld_cnt, _ld_bytes) = strip_and_verify_json_ld(&html)?;
    assert_eq!(ld_cnt, 1);
    let lower = no_json_ld.to_ascii_lowercase();
    assert!(!lower.contains("<script"));
    assert!(!html.to_ascii_lowercase().contains("style=\""));
    let _ = fs::remove_dir_all(&out);
    Ok(())
}

#[test]
fn studio_island_airlock_pins_sri_and_blocks_tampering() -> Result<(), SiteError> {
    let island_dir = tmp_dir("island-src");
    let out = tmp_dir("island-site");
    fs::create_dir_all(&island_dir)?;
    fs::write(island_dir.join("mn_island.wasm"), b"\0asm\x01\x00\x00\x00")?;
    fs::write(
        island_dir.join("boot.js"),
        mn_island::boot::STUDIO_BOOT_JS.as_bytes(),
    )?;
    let repo = repo_root();
    build::<Host>(&BuildOptions {
        target: SiteTarget::Website,
        repo,
        out: out.clone(),
        origin: "https://mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "island1".to_owned(),
        island_dir: Some(island_dir.clone()),
        arcade_dir: None,
        flagship_dir: None,
        fonts_dir: None,
    })?;
    verify_output_with_island::<Host>(&out, true)?;
    assert!(verify_output::<Host>(&out).is_err());

    let headers = fs::read_to_string(out.join("_headers"))?;
    assert!(headers.contains("/play/studio/*\n  ! Content-Security-Policy\n"));
    assert!(headers.contains("'wasm-unsafe-eval'"));
    assert_play_headers_no_inherited_duplicates(&headers, "/play/studio/*");
    let play_html = fs::read_to_string(out.join("play/index.html"))?;
    assert!(play_html.contains("PCR-11: RATCHET"));
    assert!(!play_html.contains("assets/island/boot.js"));
    let studio_html = fs::read_to_string(out.join("play/studio/index.html"))?;
    assert!(studio_html.contains("data-island=\"studio\""));
    assert!(studio_html.contains("data-wasm-integrity=\"sha256-"));

    // Tampered boot.js must fail verification.
    fs::write(out.join("assets/island/boot.js"), b"console.log(1);")?;
    assert!(verify_output_with_island::<Host>(&out, true).is_err());

    let _ = fs::remove_dir_all(&island_dir);
    let _ = fs::remove_dir_all(&out);
    Ok(())
}

#[test]
fn arcade_airlock_pins_sri_and_blocks_tampering() -> Result<(), SiteError> {
    let arcade_dir = tmp_dir("arcade-src");
    let out = tmp_dir("arcade-site");
    fs::create_dir_all(&arcade_dir)?;
    fs::write(arcade_dir.join("mn_arcade.wasm"), b"\0asm\x01\x00\x00\x00")?;
    fs::write(
        arcade_dir.join("boot.js"),
        mn_arcade::boot::render_boot_js().as_bytes(),
    )?;
    let repo = repo_root();
    build::<Host>(&BuildOptions {
        target: SiteTarget::Website,
        repo,
        out: out.clone(),
        origin: "https://mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "arcade1".to_owned(),
        island_dir: None,
        arcade_dir: Some(arcade_dir.clone()),
        flagship_dir: None,
        fonts_dir: None,
    })?;
    verify_output_with_assets::<Host>(&out, false, true)?;
    assert!(verify_output::<Host>(&out).is_err());

    let headers = fs::read_to_string(out.join("_headers"))?;
    for (slug, id) in arcade_routes() {
        assert!(headers.contains(&format!("/play/{}/*\n  ! Content-Security-Policy\n", slug)));
        assert_play_headers_no_inherited_duplicates(&headers, &format!("/play/{}/*", slug));
        let html = fs::read_to_string(out.join("play").join(slug).join("index.html"))?;
        assert!(html.contains("data-arcade=\"mandrh\""));
        assert!(html.contains(&format!("data-game-id=\"{}\"", id)));
        assert!(html.contains("data-wasm-integrity=\"sha256-"));
    }
    let play_html = fs::read_to_string(out.join("play/index.html"))?;
    assert!(!play_html.contains("assets/arcade/boot.js"));

    fs::write(out.join("assets/arcade/boot.js"), b"console.log(1);")?;
    assert!(verify_output_with_assets::<Host>(&out, false, true).is_err());

    let _ = fs::remove_dir_all(&arcade_dir);
    let _ = fs::remove_dir_all(&out);
    Ok(())
}

#[test]
fn flagship_airlock_pins_sri_and_blocks_tampering() -> Result<(), SiteError> {
    let flagship_dir = tmp_dir("flagship-src");
    let out = tmp_dir("flagship-site");
    fs::create_dir_all(&flagship_dir)?;
    fs::write(
        flagship_dir.join("mn_flagship.wasm"),
        b"\0asm\x01\x00\x00\x00",
    )?;
    fs::write(
        flagship_dir.join("boot.js"),
        mn_flagship::boot::render_boot_js().as_bytes(),
    )?;
    let repo = repo_root();
    build::<Host>(&BuildOptions {
        target: SiteTarget::Website,
        repo,
        out: out.clone(),
        origin: "https://mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "summit1".to_owned(),
        island_dir: None,
        arcade_dir: None,
        flagship_dir: Some(flagship_dir.clone()),
        fonts_dir: None,
    })?;
    verify_output_with_bundles::<Host>(&out, false, false, true)?;
    assert!(verify_output::<Host>(&out).is_err());

    let headers = fs::read_to_string(out.join("_headers"))?;
    let play_html = fs::read_to_string(out.join("play/index.html"))?;
    assert!(!play_html.contains("assets/flagship/boot.js"));
    for game in &mn_flagship::FLAGSHIP_GAMES {
        assert!(headers.contains(&format!(
            "/play/{}/*\n  ! Content-Security-Policy\n",
            game.slug
        )));
        assert_play_headers_no_inherited_duplicates(&headers, &format!("/play/{}/*", game.slug));
        let html = fs::read_to_string(out.join("play").join(game.slug).join("index.html"))?;
        assert!(html.contains(game.title));
        assert!(html.contains("data-flagship=\"mandrh\""));
        assert!(html.contains(&format!("data-game-id=\"{}\"", game.id)));
        assert!(html.contains("data-wasm-integrity=\"sha256-"));
        assert!(play_html.contains(&format!("play/{}/", game.slug)));
    }

    fs::write(out.join("assets/flagship/boot.js"), b"console.log(1);")?;
    assert!(verify_output_with_bundles::<Host>(&out, false, false, true).is_err());

    let _ = fs::remove_dir_all(&flagship_dir);
    let _ = fs::remove_dir_all(&out);
    Ok(())
}

fn assert_play_headers_no_inherited_duplicates(headers: &str, route: &str) {
    let block = headers
        .split("\n\n")
        .find(|section| section.lines().next() == Some(route))
        .unwrap_or_else(|| panic!("missing _headers block for {route}"));
    assert!(
        block.contains("  ! Content-Security-Policy\n"),
        "{route} missing ! Content-Security-Policy detach"
    );
    for inherited in [
        "X-Frame-Options:",
        "Cross-Origin-Opener-Policy:",
        "Referrer-Policy:",
        "Strict-Transport-Security:",
        "X-Content-Type-Options:",
        "Permissions-Policy:",
    ] {
        assert!(
            !block.contains(inherited),
            "{route} must not duplicate inherited header {inherited}"
        );
    }
}

#[test]
fn play_headers_island_omits_inherited_non_csp_headers() {
    assert_play_headers_no_inherited_duplicates(CF_HEADERS_ISLAND, "/play/studio/*");
    for inherited in [
        "X-Frame-Options:",
        "Cross-Origin-Opener-Policy:",
        "Referrer-Policy:",
        "Strict-Transport-Security:",
        "X-Content-Type-Options:",
        "Permissions-Policy:",
    ] {
        assert!(
            !CF_HEADERS_ISLAND.contains(inherited),
            "CF_HEADERS_ISLAND must not repeat {inherited}"
        );
    }
}

#[test]
fn site_css_verifier_checks_gzip_cap_and_duplicate_keyframes() -> Result<(), String> {
    let ok_css = "@keyframes mn-a { from { opacity: 0; } to { opacity: 1; } }\n@keyframes mn-b { from { opacity: 1; } to { opacity: 0; } }";
    assert!(verify_no_duplicate_keyframes(ok_css).is_ok());
    assert!(verify_site_css_gzip_cap::<Host>(ok_css.as_bytes()).is_ok());

    let dup_css =
        "@keyframes mn-dup { from { opacity: 0; } }\n@keyframes mn-dup { to { opacity: 1; } }";
    let Err(err) = verify_no_duplicate_keyframes(dup_css) else {
        return Err("Expected duplicate @keyframes error.".to_owned());
    };
    assert!(err.to_string().contains("mn-dup"));

    // Pseudo-random incompressible bytes well above SITE_CSS_GZIP_HARD_CAP.
    let mut state = 0x1234_5678_9abc_def0u64;
    let big: Vec<u8> = (0..(SITE_CSS_GZIP_HARD_CAP * 2))
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xff) as u8
        })
        .collect();
    assert!(verify_site_css_gzip_cap::<Host>(&big).is_err());
    Ok(())
}

#[test]
fn verify_output_rejects_redirects_shadowing() -> Result<(), SiteError> {
    let out = tmp_dir("redirects-shadow");
    let repo = repo_root();
    build::<Host>(&BuildOptions {
        target: SiteTarget::Website,
        repo,
        out: out.clone(),
        origin: "https://mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "redir1".to_owned(),
        island_dir: None,
        arcade_dir: None,
        flagship_dir: None,
        fonts_dir: None,
    })?;
    verify_output::<Host>(&out)?;

    // Exact path shadowing: /investors -> investors/index.html
    let inv_dir = out.join("investors");
    fs::create_dir_all(&inv_dir)?;
    fs::write(
        inv_dir.join("index.html"),
        "<!doctype html><html><body></body></html>",
    )?;
    let Err(err) = verify_output::<Host>(&out) else {
        return Err(SiteError::SecurityViolation(
            "Expected investors/index.html shadowing error.".to_owned(),
        ));
    };
    assert!(err.to_string().contains("investors/index.html"));
    fs::remove_dir_all(&inv_dir)?;

    // Prefix path shadowing: /investors/* -> investors/deck/index.html
    let deck_dir = out.join("investors/deck");
    fs::create_dir_all(&deck_dir)?;
    fs::write(
        deck_dir.join("index.html"),
        "<!doctype html><html><body></body></html>",
    )?;
    let Err(err) = verify_output::<Host>(&out) else {
        return Err(SiteError::SecurityViolation(
            "Expected investors/deck/index.html shadowing error.".to_owned(),
        ));
    };
    assert!(err.to_string().contains("/investors/*"));
    fs::remove_dir_all(&inv_dir)?;

    // Clean sibling .html shadowing: /investors -> investors.html
    fs::write(
        out.join("investors.html"),
        "<!doctype html><html><body></body></html>",
    )?;
    assert!(verify_output::<Host>(&out).is_err());
    fs::remove_file(out.join("investors.html"))?;

    // Non-matching similar prefix is allowed.
    let other_dir = out.join("investors-faq");
    fs::create_dir_all(&other_dir)?;
    fs::write(
        other_dir.join("index.html"),
        "<!doctype html><html><body></body></html>",
    )?;
    verify_redirects_no_shadowing(&out)?;
    fs::remove_dir_all(&other_dir)?;

    // 302 rule (and omitted status defaulting to 302) rejects matching HTML.
    let custom = tmp_dir("redirects-302");
    fs::create_dir_all(custom.join("legacy/sub"))?;
    fs::write(
        custom.join("legacy/sub/index.html"),
        "<!doctype html><html><body></body></html>",
    )?;
    fs::write(
        custom.join("_redirects"),
        "# comment\nhttps://www.mandrh.dev/* https://mandrh.dev/:splat 301\n/legacy/* https://tantrh.com/legacy/ 302\n",
    )?;
    assert!(verify_redirects_no_shadowing(&custom).is_err());
    fs::write(
        custom.join("_redirects"),
        "/legacy/sub https://tantrh.com/legacy/\n",
    )?;
    assert!(verify_redirects_no_shadowing(&custom).is_err());
    fs::write(custom.join("_redirects"), "/broken-rule-only-source\n")?;
    assert!(matches!(
        verify_redirects_no_shadowing(&custom),
        Err(SiteError::InvalidManifest(_))
    ));
    fs::write(custom.join("_redirects"), "/* https://tantrh.com/ 301\n")?;
    let Err(root_err) = verify_redirects_no_shadowing(&custom) else {
        return Err(SiteError::SecurityViolation(
            "Expected /* root wildcard shadowing error.".to_owned(),
        ));
    };
    assert!(root_err.to_string().contains("'/*'"));

    let _ = fs::remove_dir_all(&custom);
    let _ = fs::remove_dir_all(&out);
    Ok(())
}

#[test]
fn verify_output_rejects_legacy_sharbhdev_refs() -> Result<(), SiteError> {
    let out = tmp_dir("legacy-org");
    let repo = repo_root();
    build::<Host>(&BuildOptions {
        target: SiteTarget::Website,
        repo,
        out: out.clone(),
        origin: "https://mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "legacy1".to_owned(),
        island_dir: None,
        arcade_dir: None,
        flagship_dir: None,
        fonts_dir: None,
    })?;
    fs::write(
        out.join("llms.txt"),
        "legacy https://github.com/sharbhdev/mandrh\n",
    )?;
    assert!(verify_output::<Host>(&out).is_err());
    fs::write(
        out.join("llms.txt"),
        "legacy https://sharbhdev.github.io/\n",
    )?;
    assert!(verify_output::<Host>(&out).is_err());
    let _ = fs::remove_dir_all(&out);
    Ok(())
}

#[test]
fn website_canonical_respects_origin() -> Result<(), SiteError> {
    let out = tmp_dir("origin");
    let repo = repo_root();
    build::<Host>(&BuildOptions {
        target: SiteTarget::Website,
        repo,
        out: out.clone(),
        origin: "https://staging.mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "orig1".to_owned(),
        island_dir: None,
        arcade_dir: None,
        flagship_dir: None,
        fonts_dir: None,
    })?;
    let html = fs::read_to_string(out.join("index.html"))?;
    assert!(html.contains("<link rel=\"canonical\" href=\"https://staging.mandrh.dev/\">"));
    let robots = fs::read_to_string(out.join("robots.txt"))?;
    assert!(robots.contains("Sitemap: https://staging.mandrh.dev/sitemap.xml"));
    let detail = fs::read_to_string(out.join("specs/abi/index.html"))?;
    assert!(detail.contains("\"@type\":\"TechArticle\""));
    assert!(detail.contains("\"@type\":\"BreadcrumbList\""));
    assert!(detail.contains("property=\"og:type\" content=\"article\""));
    let _ = fs::remove_dir_all(&out);
    Ok(())
}

#[test]
fn index_html_gzip_verifier_enforces_150_kib_cap() {
    assert!(verify_index_html_gzip_cap::<Host>(b"<!doctype html><html></html>").is_ok());
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let big: Vec<u8> = (0..(INDEX_HTML_GZIP_HARD_CAP + 4096))
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xff) as u8
        })
        .collect();
    assert!(verify_index_html_gzip_cap::<Host>(&big).is_err());
}

#[test]
fn gzip_bytes_is_deterministic_with_zero_mtime_and_os() -> Result<(), SiteError> {
    let payload = b"body{color:red;background:blue;}\n".repeat(16);
    let a = Host::gzip(&payload)?;
    let b = Host::gzip(&payload)?;
    assert_eq!(a, b);
    assert!(a.len() >= 10);
    assert_eq!(&a[0..2], &[0x1f, 0x8b]);
    assert_eq!(&a[4..8], &[0, 0, 0, 0]);
    assert_eq!(a[9], 0);
    Ok(())
}

#[test]
fn immutable_css_manifest_v2_and_verifier_rules() -> Result<(), SiteError> {
    let out = tmp_dir("css-v2");
    let repo = repo_root();
    build::<Host>(&BuildOptions {
        target: SiteTarget::Website,
        repo: repo.clone(),
        out: out.clone(),
        origin: "https://mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "m1test".to_owned(),
        island_dir: None,
        arcade_dir: None,
        flagship_dir: None,
        fonts_dir: None,
    })?;
    verify_output::<Host>(&out)?;

    let css_hash = site_css_version_hash();
    let studio_hash = studio_css_version_hash();
    let nx_hash = nx_css_version_hash();
    let interactive_hash = interactive_css_version_hash();
    let nx_rel = format!("assets/nx.{nx_hash}.css");
    let interactive_rel = format!("assets/interactive.{interactive_hash}.css");
    let site_rel = format!("assets/site.{css_hash}.css");
    let studio_rel = format!("assets/studio.{studio_hash}.css");
    let nx_bytes = fs::read(out.join(&nx_rel))?;
    let interactive_bytes = fs::read(out.join(&interactive_rel))?;
    let site_bytes = fs::read(out.join(&site_rel))?;
    let studio_bytes = fs::read(out.join(&studio_rel))?;
    assert!(!out.join("assets/nx.css").exists());
    assert!(!out.join("assets/site.css").exists());
    assert!(!out.join("assets/themes.css").exists());
    assert_eq!(nx_bytes, NX_CSS.as_bytes());
    assert_eq!(sha256_hex(&nx_bytes), EXPECTED_NX_CSS_SHA256);

    let manifest = fs::read_to_string(out.join("build-manifest.json"))?;
    assert!(manifest.contains("\"schema_version\":2"));
    assert!(manifest.contains("\"design_system_version\":\"editorial-v3\""));
    assert!(manifest.contains("\"webfont_mode\":\"editorial-system\""));
    assert!(manifest.contains("\"webfont_total_bytes\":0"));
    assert!(manifest.contains(&format!(
        "\"nx_css_sha256\":\"{}\"",
        sha256_hex(NX_CSS.as_bytes())
    )));
    assert!(manifest.contains("\"tier1_js_bytes\":0"));
    assert!(manifest.contains("\"js_bytes\":0"));
    assert!(manifest.contains("\"wasm_bytes\":0"));
    assert!(manifest.contains(&format!(
        "\"site_css_gzip_bytes\":{}",
        gzip_len::<Host>(&site_bytes)?
    )));
    let expected_css_assets = format!(
        "\"css_assets\":[{{\"path\":\"{interactive_rel}\",\"raw_bytes\":{},\"gzip_bytes\":{},\"sha256\":\"{}\"}},{{\"path\":\"{nx_rel}\",\"raw_bytes\":{},\"gzip_bytes\":{},\"sha256\":\"{}\"}},{{\"path\":\"{site_rel}\",\"raw_bytes\":{},\"gzip_bytes\":{},\"sha256\":\"{}\"}},{{\"path\":\"{studio_rel}\",\"raw_bytes\":{},\"gzip_bytes\":{},\"sha256\":\"{}\"}}]",
        interactive_bytes.len(),
        gzip_len::<Host>(&interactive_bytes)?,
        sha256_hex(&interactive_bytes),
        nx_bytes.len(),
        gzip_len::<Host>(&nx_bytes)?,
        sha256_hex(&nx_bytes),
        site_bytes.len(),
        gzip_len::<Host>(&site_bytes)?,
        sha256_hex(&site_bytes),
        studio_bytes.len(),
        gzip_len::<Host>(&studio_bytes)?,
        sha256_hex(&studio_bytes),
    );
    assert!(
        manifest.contains(&expected_css_assets),
        "manifest missing expected css_assets: {manifest}"
    );

    // Unhashed site.css or nx.css must fail verification.
    fs::write(out.join("assets/site.css"), b"body{}")?;
    assert!(verify_output::<Host>(&out).is_err());
    fs::remove_file(out.join("assets/site.css"))?;
    fs::write(out.join("assets/nx.css"), NX_CSS.as_bytes())?;
    assert!(verify_output::<Host>(&out).is_err());
    fs::remove_file(out.join("assets/nx.css"))?;

    // Wrong-digest nx.<sha12>.css must fail verification.
    let nx_backup = out.join(&nx_rel);
    fs::remove_file(&nx_backup)?;
    let bad_nx = b".nx-badge{color:red;}\n";
    let bad_nx_hash = site_css_version_hash_for(".nx-badge{color:red;}\n");
    let bad_nx_path = out.join(format!("assets/nx.{bad_nx_hash}.css"));
    fs::write(&bad_nx_path, bad_nx)?;
    assert!(verify_output::<Host>(&out).is_err());
    fs::remove_file(&bad_nx_path)?;
    fs::write(&nx_backup, &nx_bytes)?;

    // Duplicate @keyframes across a second CSS file in assets/ must fail verification.
    fs::write(
        out.join("assets/extra.css"),
        b"@keyframes nx-step-enter{from{opacity:0}to{opacity:1}}",
    )?;
    assert!(verify_output::<Host>(&out).is_err());
    fs::remove_file(out.join("assets/extra.css"))?;

    // Webfont staging removes old pre-font assets/site.<old>.css and rewrites HTML refs.
    let fonts_dir = tmp_dir("fonts-src");
    let out_fonts = tmp_dir("css-fonts");
    fs::create_dir_all(&fonts_dir)?;
    let mut head = vec![0u8; 54];
    head[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    let mut name = b"Apache-2.0 clean-room test table padding data repeated ".repeat(8);
    while !name.len().is_multiple_of(4) {
        name.push(0);
    }
    let head_off = 12 + 2 * 16;
    let name_off = head_off + 56;
    let mut sfnt = Vec::new();
    sfnt.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    sfnt.extend_from_slice(&2u16.to_be_bytes());
    sfnt.extend_from_slice(&32u16.to_be_bytes());
    sfnt.extend_from_slice(&1u16.to_be_bytes());
    sfnt.extend_from_slice(&0u16.to_be_bytes());
    sfnt.extend_from_slice(b"head");
    sfnt.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    sfnt.extend_from_slice(&(head_off as u32).to_be_bytes());
    sfnt.extend_from_slice(&(head.len() as u32).to_be_bytes());
    sfnt.extend_from_slice(b"name");
    sfnt.extend_from_slice(&0x8765_4321u32.to_be_bytes());
    sfnt.extend_from_slice(&(name_off as u32).to_be_bytes());
    sfnt.extend_from_slice(&(name.len() as u32).to_be_bytes());
    sfnt.extend_from_slice(&head);
    sfnt.extend_from_slice(&[0u8; 2]);
    sfnt.extend_from_slice(&name);
    let sfnt_sha = sha256_hex(&sfnt);
    fs::write(fonts_dir.join("mandrh-test-400.ttf"), &sfnt)?;
    fs::write(
        fonts_dir.join("web-manifest.toml"),
        format!(
            "[[subset]]\nfilename = \"mandrh-test-400.ttf\"\nfamily = \"Mandrh Test\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007F\"\nsha256 = \"{sfnt_sha}\"\n"
        ),
    )?;
    build::<Host>(&BuildOptions {
        target: SiteTarget::Website,
        repo,
        out: out_fonts.clone(),
        origin: "https://mandrh.dev".to_owned(),
        base_path: "/".to_owned(),
        git_sha: "m1font".to_owned(),
        island_dir: None,
        arcade_dir: None,
        flagship_dir: None,
        fonts_dir: Some(fonts_dir.clone()),
    })?;
    verify_output::<Host>(&out_fonts)?;
    assert!(!out_fonts.join(&studio_rel).exists());
    let font_html = fs::read_to_string(out_fonts.join("brand/index.html"))?;
    assert!(!font_html.contains(&studio_rel));
    let font_manifest = fs::read_to_string(out_fonts.join("build-manifest.json"))?;
    assert!(!font_manifest.contains(&studio_rel));
    let mut emitted_studio_css = Vec::new();
    for entry in fs::read_dir(out_fonts.join("assets"))? {
        let fname = entry?.file_name().to_string_lossy().into_owned();
        if fname.starts_with("studio.") && fname.ends_with(".css") {
            emitted_studio_css.push(fname);
        }
    }
    assert_eq!(emitted_studio_css.len(), 1);
    assert!(font_html.contains(&format!("assets/{}", emitted_studio_css[0])));
    assert!(font_manifest.contains(&format!("assets/{}", emitted_studio_css[0])));

    let _ = fs::remove_dir_all(&out);
    let _ = fs::remove_dir_all(&fonts_dir);
    let _ = fs::remove_dir_all(&out_fonts);
    Ok(())
}

#[cfg(unix)]
#[test]
fn prepare_clean_output_dir_and_verify_reject_symlinks() -> Result<(), SiteError> {
    use std::os::unix::fs::symlink;

    let base = tmp_dir("sym-out");
    let real = base.join("real");
    let link = base.join("link");
    fs::create_dir_all(&real)?;
    let keep = real.join("keep.txt");
    fs::write(&keep, b"keep")?;
    symlink(&real, &link)?;

    let build_at = |out| {
        build::<Host>(&BuildOptions {
            target: SiteTarget::Website,
            repo: repo_root(),
            out,
            origin: "https://mandrh.dev".to_owned(),
            base_path: "/".to_owned(),
            git_sha: "symv".to_owned(),
            island_dir: None,
            arcade_dir: None,
            flagship_dir: None,
            fonts_dir: None,
        })
    };
    for out in [link.clone(), link.join("nested")] {
        assert!(matches!(
            build_at(out),
            Err(SiteError::SecurityViolation(_))
        ));
    }
    assert_eq!(fs::read(&keep)?, b"keep");

    let built = base.join("built");
    build_at(built.clone())?;
    verify_output_with_bundles::<Host>(&built, false, false, false)?;
    symlink(&keep, built.join("leak.txt"))?;
    assert!(matches!(
        verify_output_with_bundles::<Host>(&built, false, false, false),
        Err(SiteError::SecurityViolation(_))
    ));

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn flagship_and_arcade_pages_render_grounded_briefs_and_pass_verification() -> Result<(), SiteError>
{
    let repo = repo_root();
    narratives::validate_game_narratives(
        &repo,
        mn_flagship::FLAGSHIP_GAMES.iter().map(|g| g.slug),
    )?;
    for (target, origin, base_path, base, label) in [
        (
            SiteTarget::Website,
            "https://mandrh.dev",
            "/",
            "/",
            "brief-web",
        ),
        (
            SiteTarget::GhPages,
            "https://tantrh.github.io",
            "/mandrh",
            "/mandrh/",
            "brief-gh",
        ),
    ] {
        let out = tmp_dir(label);
        build::<Host>(&BuildOptions {
            target,
            repo: repo.clone(),
            out: out.clone(),
            origin: origin.to_owned(),
            base_path: base_path.to_owned(),
            git_sha: "brief1".to_owned(),
            island_dir: None,
            arcade_dir: None,
            flagship_dir: None,
            fonts_dir: None,
        })?;
        verify_output_with_bundles::<Host>(&out, false, false, false)?;
        for rel in [
            "play/ridge/index.html",
            "play/dome/index.html",
            "play/fort/index.html",
            "play/ratchet/index.html",
            "play/iommu/index.html",
            "play/fork/index.html",
        ] {
            let html = fs::read_to_string(out.join(rel))?;
            assert!(
                html.contains("class=\"card game-brief\""),
                "{label} {rel} missing game-brief"
            );
            assert!(
                html.contains("Interactive Concept Trainer &middot; Not a Runtime Benchmark"),
                "{label} {rel} missing honesty pill"
            );
            assert!(
                html.contains(&format!("href=\"{base}docs/")),
                "{label} {rel} docs"
            );
            assert!(
                html.contains(&format!("href=\"{base}specs/")),
                "{label} {rel} specs"
            );
            assert!(
                html.contains(&format!("href=\"{base}adr/")),
                "{label} {rel} adr"
            );
            assert!(
                html.contains(&format!("href=\"{base}play/studio/\"")),
                "{label} {rel} studio"
            );
        }
        let _ = fs::remove_dir_all(&out);
    }
    Ok(())
}
