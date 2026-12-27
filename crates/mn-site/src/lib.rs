//! Pure-Rust zero-JS static site generator for `mandrh.dev` and `sharbhdev.github.io/mandrh`.

pub mod error;
pub mod http;
pub mod ingest;
pub mod markdown;
pub mod nx;
pub mod pages_deploy;

use error::SiteError;
use ingest::{DocEntry, GateEntry, RepoData, Swatch, load_repo_data};
use markdown::{html_escape, render_markdown};
use nx::{
    NxAccordionItem, NxBadge, NxBentoCard, NxCompare, NxCompareRow, NxFlow, NxFlowNode, NxStep,
    NxStepper, NxTone, render_accordion, render_bento, render_compare, render_flow, render_stepper,
};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const BASE_CSS: &str = include_str!("../assets/base.css");
const NX_CSS: &str = include_str!("../assets/nx.css");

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
        let _ = write!(
            rows,
            "<tr><td><strong><code>{}</code></strong></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
            html_escape(entry.crate_name),
            html_escape(entry.anchor_rel),
            html_escape(entry.gate),
            html_escape(entry.scope),
            html_escape(entry.local_cmd),
        );
    }
    Ok(format!(
        "<section class=\"section\" aria-label=\"Workspace Crate Proofs\">\n\
<div class=\"section-head\"><div class=\"eyebrow\">BUILD-VERIFIED SOURCE ANCHORS</div><h2>Workspace Crate Matrix</h2><p class=\"muted\">Each row is verified against <code>SharbhDev/mandrh</code> at site build time. Run the local command to execute tests.</p></div>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Crate</th><th>Source Anchor</th><th>Gate</th><th>Scope</th><th>Local Command</th></tr></thead><tbody>{rows}</tbody></table></div>\n\
</section>\n"
    ))
}

fn nav_attr(active_section: &str, candidate: &str) -> &'static str {
    if active_section == candidate {
        " aria-current=\"page\""
    } else {
        ""
    }
}

fn render_page(
    opts: &BuildOptions,
    data: &RepoData,
    route: &str,
    active_section: &str,
    title: &str,
    description: &str,
    body_html: &str,
) -> String {
    let base = norm_base(&opts.base_path);
    let canonical = format!("https://mandrh.dev{route}");
    let short_sha: String = opts.git_sha.chars().take(7).collect();
    let nav_docs = nav_attr(active_section, "docs");
    let nav_specs = nav_attr(active_section, "specs");
    let nav_adr = nav_attr(active_section, "adr");
    let nav_gates = nav_attr(active_section, "gates");
    let nav_brand = nav_attr(active_section, "brand");
    let mirror_meta = if matches!(opts.target, SiteTarget::GhPages) {
        format!(
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'\">\n<meta name=\"robots\" content=\"noindex\">\n<link rel=\"canonical\" href=\"{canonical}\">"
        )
    } else {
        format!("<link rel=\"canonical\" href=\"{canonical}\">")
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n\
<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
<title>{}</title>\n\
<meta name=\"description\" content=\"{}\">\n\
{mirror_meta}\n\
<link rel=\"stylesheet\" href=\"{base}assets/site.css\">\n\
</head>\n<body>\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-theme\" id=\"mn-theme-dark\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-theme\" id=\"mn-theme-auto\" checked>\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-theme\" id=\"mn-theme-light\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-density\" id=\"density-compact\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-density\" id=\"density-normal\" checked>\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-density\" id=\"density-comfortable\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-morph\" id=\"morph-auto\" checked>\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-morph\" id=\"morph-f0\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-morph\" id=\"morph-f1\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-morph\" id=\"morph-f2\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-morph\" id=\"morph-f3\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-morph\" id=\"morph-f4\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"mn-morph\" id=\"morph-f5\">\n\
<div class=\"page-backdrop\" aria-hidden=\"true\"></div>\n\
<a class=\"skip-link\" href=\"#main\">Skip to content</a>\n\
<header class=\"site-header\">\n<div class=\"header-inner\">\n\
<a class=\"brand-link\" href=\"{base}\"><img src=\"{base}assets/mark.svg\" alt=\"Mandrh mark\" width=\"28\" height=\"28\"><span>Mandrh</span> <span class=\"badge\">v{}</span></a>\n\
<nav class=\"top-nav\" aria-label=\"Primary\">\n\
<a href=\"{base}docs/\"{nav_docs}>Docs</a>\n\
<a href=\"{base}specs/\"{nav_specs}>Specs</a>\n\
<a href=\"{base}adr/\"{nav_adr}>ADRs</a>\n\
<a href=\"{base}gates/\"{nav_gates}>Gates</a>\n\
<a href=\"{base}brand/\"{nav_brand}>Brand</a>\n\
<a href=\"https://github.com/SharbhDev/mandrh\" rel=\"noopener noreferrer\">GitHub</a>\n\
</nav>\n\
<div class=\"nav-actions\">\n\
<button type=\"button\" class=\"morph-trigger\" popovertarget=\"morph-pop\" aria-label=\"Visual fidelity\"><span class=\"morph-dot\" aria-hidden=\"true\"></span>FX <span class=\"morph-trigger-val\"></span></button>\n\
<button type=\"button\" class=\"density-trigger\" popovertarget=\"density-pop\" aria-label=\"Spacing density\">Density <span class=\"density-trigger-val\"></span></button>\n\
<div class=\"theme-toggle\" role=\"group\" aria-label=\"Color theme\">\n\
<label class=\"theme-pill\" for=\"mn-theme-dark\">Dark</label>\n\
<label class=\"theme-pill\" for=\"mn-theme-auto\">Auto</label>\n\
<label class=\"theme-pill\" for=\"mn-theme-light\">Light</label>\n\
</div>\n\
<button type=\"button\" class=\"mobile-menu-btn\" popovertarget=\"mobile-nav\" aria-label=\"Open menu\">Menu</button>\n\
</div>\n\
</div></header>\n\
<div id=\"morph-pop\" popover=\"auto\">\n\
<div class=\"pop-head\"><span>Visual Fidelity</span><button type=\"button\" class=\"pop-close\" popovertarget=\"morph-pop\" popovertargetaction=\"hide\">Esc</button></div>\n\
<label class=\"morph-auto-btn\" for=\"morph-auto\">AUTO (Default)</label>\n\
<div class=\"pop-seg pop-seg--6\" role=\"group\" aria-label=\"Fidelity profile\">\n\
<label class=\"morph-opt\" for=\"morph-f0\">F0</label>\n\
<label class=\"morph-opt\" for=\"morph-f1\">F1</label>\n\
<label class=\"morph-opt\" for=\"morph-f2\">F2</label>\n\
<label class=\"morph-opt\" for=\"morph-f3\">F3</label>\n\
<label class=\"morph-opt\" for=\"morph-f4\">F4</label>\n\
<label class=\"morph-opt\" for=\"morph-f5\">F5</label>\n\
</div>\n\
<p class=\"pop-note\">Scales corner radii, elevation, and backdrop blur with zero JavaScript.</p>\n\
</div>\n\
<div id=\"density-pop\" popover=\"auto\">\n\
<div class=\"pop-head\"><span>Spacing Density</span><button type=\"button\" class=\"pop-close\" popovertarget=\"density-pop\" popovertargetaction=\"hide\">Esc</button></div>\n\
<div class=\"pop-seg\" role=\"group\" aria-label=\"Spacing density\">\n\
<label class=\"density-opt\" for=\"density-compact\">Compact</label>\n\
<label class=\"density-opt\" for=\"density-normal\">Normal</label>\n\
<label class=\"density-opt\" for=\"density-comfortable\">Comfortable</label>\n\
</div>\n\
<p class=\"pop-note\">Adjusts margins and card padding without changing font size.</p>\n\
</div>\n\
<div id=\"mobile-nav\" popover=\"auto\">\n\
<div class=\"pop-head\"><span>Navigation</span><button type=\"button\" class=\"pop-close\" popovertarget=\"mobile-nav\" popovertargetaction=\"hide\">Esc</button></div>\n\
<nav class=\"mobile-nav-list\" aria-label=\"Mobile navigation\">\n\
<a href=\"{base}docs/\"{nav_docs}>Docs</a>\n\
<a href=\"{base}specs/\"{nav_specs}>Specs</a>\n\
<a href=\"{base}adr/\"{nav_adr}>ADRs</a>\n\
<a href=\"{base}gates/\"{nav_gates}>Gates</a>\n\
<a href=\"{base}brand/\"{nav_brand}>Brand</a>\n\
<a href=\"https://github.com/SharbhDev/mandrh\" rel=\"noopener noreferrer\">GitHub</a>\n\
</nav>\n\
<div class=\"mobile-section-lbl\">Color Theme</div>\n\
<div class=\"pop-seg\">\n\
<label class=\"density-opt\" for=\"mn-theme-dark\">Dark</label>\n\
<label class=\"density-opt\" for=\"mn-theme-auto\">Auto</label>\n\
<label class=\"density-opt\" for=\"mn-theme-light\">Light</label>\n\
</div>\n\
<div class=\"mobile-section-lbl\">Spacing Density</div>\n\
<div class=\"pop-seg\">\n\
<label class=\"density-opt\" for=\"density-compact\">Compact</label>\n\
<label class=\"density-opt\" for=\"density-normal\">Normal</label>\n\
<label class=\"density-opt\" for=\"density-comfortable\">Comfortable</label>\n\
</div>\n\
</div>\n\
<main id=\"main\" class=\"container\">\n{body_html}\n</main>\n\
<footer class=\"site-footer\">\n<div class=\"footer-inner-wrap\">\n\
<div class=\"footer-cols\">\n\
<div class=\"footer-col\"><h4>Platform</h4><ul>\
<li><a href=\"{base}\">Overview</a></li>\
<li><a href=\"{base}docs/\">Design Docs</a></li>\
<li><a href=\"{base}gates/\">Stop-Loss Gates</a></li>\
<li><a href=\"{base}brand/\">Brand &amp; Swatches</a></li>\
</ul></div>\n\
<div class=\"footer-col\"><h4>Specifications</h4><ul>\
<li><a href=\"{base}specs/abi/\">Two-Ring ABI</a></li>\
<li><a href=\"{base}specs/uki/\">Zero-SSH Linux UKI</a></li>\
<li><a href=\"{base}specs/mesh/\">Attestation Mesh</a></li>\
<li><a href=\"{base}specs/hypervisor/\">Bare-Metal Hypervisor</a></li>\
</ul></div>\n\
<div class=\"footer-col\"><h4>Decisions</h4><ul>\
<li><a href=\"{base}adr/\">All ADRs</a></li>\
<li><a href=\"{base}adr/0001-two-ring-abi/\">ADR-0001 ABI</a></li>\
<li><a href=\"{base}adr/0002-fork-world-membrane/\">ADR-0002 fork_world()</a></li>\
<li><a href=\"{base}adr/0003-uki-hardening-and-legal/\">ADR-0003 UKI &amp; Legal</a></li>\
</ul></div>\n\
<div class=\"footer-col\"><h4>Sharbh Vyuha</h4><ul>\
<li><a href=\"https://sharbh.dev/\" rel=\"noopener noreferrer\">Sharbh (ADE)</a></li>\
<li><a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">Shulni (.sn Language)</a></li>\
<li><a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">Prangri (GUI Toolkit)</a></li>\
<li><a href=\"https://github.com/SharbhDev/mandrh\" rel=\"noopener noreferrer\">GitHub Source</a></li>\
<li><a href=\"{base}llms.txt\">llms.txt</a></li>\
<li><a href=\"{base}build-manifest.json\">build-manifest.json</a></li>\
</ul></div>\n\
</div>\n\
<div class=\"footer-bottom\">\n\
<span><strong>MANDRH</strong> (MAHN-dr) &middot; Apache-2.0 &middot; Alpenglow Rose (345&deg;)</span>\n\
<span>0 B JS / 0 B WASM &middot; v{} &middot; Commit <code>{}</code></span>\n\
</div>\n\
</div></footer>\n</body>\n</html>\n",
        html_escape(title),
        html_escape(description),
        html_escape(&data.version),
        html_escape(&data.version),
        html_escape(&short_sha),
    )
}

fn render_home(base: &str, data: &RepoData, crate_proofs: &str) -> String {
    let stepper = render_stepper(&NxStepper {
        id: "mn-lifecycle",
        aria_label: "Mandrh execution lifecycle",
        steps: &[
            NxStep {
                label: "Attest Host",
                eyebrow: "STEP 01 · MN-ATTEST-V1",
                title: "Verify Hardware Root and Channel Binding",
                body: "Before launching an agent compartment, Mandrh binds TPM/TEE quote bytes to the live TLS channel digest and rejects any tier downgrade below min_hw_tier.",
                code: Some("mn-cli attest --channel-digest <sha256> --min-tier tpm2"),
                badges: &[NxBadge {
                    label: "Fail-Closed",
                    tone: NxTone::Ok,
                }],
            },
            NxStep {
                label: "Mint Cap",
                eyebrow: "STEP 02 · MN-ABI-V1",
                title: "Issue Attenuated 12-Op Capabilities",
                body: "Parent handles mint strictly narrower child capabilities across the frozen transport-free micro-core. Revoking a parent cascades to every derived handle.",
                code: Some("cap_derive(parent_cap, Rights::READ | Rights::FS_SCOPED)"),
                badges: &[NxBadge {
                    label: "12 Ops Frozen",
                    tone: NxTone::Accent,
                }],
            },
            NxStep {
                label: "Fork World",
                eyebrow: "STEP 03 · TIER A/B",
                title: "Branch State Inside Sealed MicroVMs",
                body: "Speculative agent branches snapshot storage and capability tables with VMGenID and PRNG reseed barriers enforced before execution resumes.",
                code: Some("fork_quiesce() -> rng_reseed() -> execute_branch()"),
                badges: &[NxBadge {
                    label: "AirgapLocal",
                    tone: NxTone::Info,
                }],
            },
            NxStep {
                label: "Replay Patch",
                eyebrow: "STEP 04 · COMMIT",
                title: "Promote Only the Verified IntentPatch",
                body: "Unmerged branches stay sealed and discarded cleanly. Only the winning declarative IntentPatch replays against the expected base OID.",
                code: Some("mn-cli commit --branch b1 --expected-oid <blake3>"),
                badges: &[NxBadge {
                    label: "Zero Ambient SSH",
                    tone: NxTone::Ok,
                }],
            },
        ],
    });

    let bento = render_bento(&[
        NxBentoCard {
            span: 6,
            eyebrow: "TWO-RING ABI",
            title: "12-Operation Micro-Core",
            body: "Freezes only the transport-free TLV capability kernel (mn-abi-v1) verified on #![no_std] mn-sim while higher OS services evolve via mandrh:abi@0.1.0-preview.",
            foot: Some("specs/abi.md"),
            href: Some(&format!("{base}specs/abi/")),
            tone: Some(NxTone::Accent),
        },
        NxBentoCard {
            span: 6,
            eyebrow: "SPECULATIVE BRANCHING",
            title: "Sealed fork_world() Membrane",
            body: "Splits into Tier A (Linux KVM + Firecracker >= 1.19.0 userfaultfd + VMGenID reseed) and Tier B (storage + capability CoW) with unmerged branches locked at AirgapLocal.",
            foot: Some("ADR-0002"),
            href: Some(&format!("{base}adr/0002-fork-world-membrane/")),
            tone: Some(NxTone::Info),
        },
        NxBentoCard {
            span: 6,
            eyebrow: "IMMUTABLE BOOT",
            title: "Hardened Zero-SSH Linux UKI",
            body: "Locks TPM PCR 11 on both success and failure paths, binds dm-crypt + dm-integrity to a TPM NV counter, and rolls back Slot-B databases via VACUUM INTO.",
            foot: Some("specs/uki.md"),
            href: Some(&format!("{base}specs/uki/")),
            tone: Some(NxTone::Ok),
        },
        NxBentoCard {
            span: 6,
            eyebrow: "HARDWARE ATTESTATION",
            title: "Channel-Bound Fleet Mesh",
            body: "Stops cuckoo relays and silent tier downgrades with monotonic min_hw_tier ratchets and interactive id-MLDSA65-Ed25519-SHA512 break-glass recovery.",
            foot: Some("specs/mesh.md"),
            href: Some(&format!("{base}specs/mesh/")),
            tone: Some(NxTone::Warn),
        },
    ]);

    let compare = render_compare(&NxCompare {
        id: "mn-compare",
        baseline_name: "SSH / Container Host",
        native_name: "Mandrh OS Substrate",
        rows: &[
            NxCompareRow {
                metric: "Remote shell & host sudo",
                baseline_label: "Ambient SSH + NOPASSWD",
                baseline_pct: 90,
                native_label: "Zero-SSH + signed break-glass",
                native_pct: 8,
                delta: "No ambient root",
                tone: NxTone::Ok,
            },
            NxCompareRow {
                metric: "Speculative agent rollback",
                baseline_label: "Shared mutable FS",
                baseline_pct: 82,
                native_label: "Sealed fork_world() + IntentPatch",
                native_pct: 12,
                delta: "Clean OID check",
                tone: NxTone::Ok,
            },
            NxCompareRow {
                metric: "Boot & state integrity",
                baseline_label: "Mutable /etc & SSH keys",
                baseline_pct: 78,
                native_label: "PCR 11 lock + dm-integrity",
                native_pct: 10,
                delta: "A/B VACUUM INTO",
                tone: NxTone::Info,
            },
            NxCompareRow {
                metric: "Repository license posture",
                baseline_label: "Mixed GPL/Python scripts",
                baseline_pct: 70,
                native_label: "Sole Apache-2.0 pure Rust",
                native_pct: 6,
                delta: "Zero GPL in core",
                tone: NxTone::Accent,
            },
        ],
        evidence_summary: Some("Source-build status at v0.0.1"),
        evidence_body: Some(
            "Gates MN-0 through MN-2 run as deterministic pure-Rust unit scaffolds today. Measured Firecracker UKI and bare-metal Substrate-K numbers publish only after MN-1 and MN-3 execute on target hardware.",
        ),
    });

    let flow = render_flow(&NxFlow {
        id: "mn-pipeline",
        aria_label: "Mandrh capability isolation pipeline",
        nodes: &[
            NxFlowNode {
                id: "sharbh",
                eyebrow: "CONTROL PLANE",
                title: "Sharbh ADE",
                sub: "One-way lock",
                tone: NxTone::Accent,
            },
            NxFlowNode {
                id: "vmm",
                eyebrow: "HOST RING",
                title: "mn-vmm + mn-abi",
                sub: "12-op cap micro-core",
                tone: NxTone::Info,
            },
            NxFlowNode {
                id: "fork",
                eyebrow: "ISOLATED BRANCH",
                title: "KVM / Firecracker",
                sub: "AirgapLocal fork",
                tone: NxTone::Warn,
            },
            NxFlowNode {
                id: "commit",
                eyebrow: "VERIFIED STATE",
                title: "A/B UKI + Patch",
                sub: "PCR 11 + VACUUM INTO",
                tone: NxTone::Ok,
            },
        ],
    });

    let faq = render_accordion(
        "mn-faq",
        &[
            NxAccordionItem {
                question: "Why freeze only 12 operations in mn-abi-v1?",
                answer: "A compact transport-free micro-core keeps formal auditing tractable and lets higher OS services evolve through versioned mandrh:abi@0.1.0-preview contracts without breaking existing guest images.",
                open: true,
            },
            NxAccordionItem {
                question: "Why are no prebuilt Linux UKI images committed to Git?",
                answer: "Mandrh keeps core repositories sole Apache-2.0 and pure Rust with zero GPL-2.0 kernel sources, proprietary firmware, or Python ukify/mkosi scripts. Operators assemble UKIs locally via mn-xtask recipes on Day 1.",
                open: false,
            },
            NxAccordionItem {
                question: "Does Track A Sharbh depend on Mandrh?",
                answer: "No. Dependency is strictly one-way (mandrh -> sharbh via sharbh-binaries.lock). Sharbh stays frozen at 44 workspace crates with zero Cargo edges to Mandrh.",
                open: false,
            },
            NxAccordionItem {
                question: "What language powers the Track B bare-metal hypervisor?",
                answer: "Substrate-K (MN-3) stays #![no_std] stable Rust and isolates Linux or FreeBSD driver VMs behind hardware IOMMU/VFIO boundaries.",
                open: false,
            },
        ],
    );

    format!(
        "<section class=\"hero\" aria-label=\"Mandrh Overview\">\n\
<div>\n\
<span class=\"badge\">v{} Pre-GA &middot; Apache-2.0 &middot; 0 B JS / 0 B WASM</span>\n\
<h1>Isolate autonomous agents in hardware-verified compartments.</h1>\n\
<p class=\"lead\">Mandrh (<code>MAHN-dr</code>) is the capability-isolated Agentic Operating System substrate beneath Sharbh, Shulni, and Prangri. Zero ambient SSH, sealed speculative forks, and deterministic pure-Rust tooling.</p>\n\
<div class=\"btn-row\">\n\
<a class=\"btn btn--primary\" href=\"{base}docs/mandrh/\">Read Master Design</a>\n\
<a class=\"btn\" href=\"{base}specs/abi/\">Inspect 12-Op ABI</a>\n\
<a class=\"btn\" href=\"{base}gates/\">Stop-Loss Gates</a>\n\
<a class=\"btn\" href=\"https://github.com/SharbhDev/mandrh\" rel=\"noopener noreferrer\">GitHub Source</a>\n\
</div>\n</div>\n\
<div class=\"hero-art\"><img src=\"{base}assets/mark.svg\" alt=\"Mandrh Alpenglow Rose geometric peak mark\" width=\"176\" height=\"176\"></div>\n\
</section>\n\
<section class=\"section\" aria-label=\"Execution Lifecycle\">\n\
<div class=\"section-head\"><div class=\"eyebrow\">ZERO-JS INTERACTIVE TRACE</div><h2>From Attested Host to Verified IntentPatch</h2><p class=\"muted\">Click each stage to trace how Mandrh isolates autonomous coding turns.</p></div>\n\
{stepper}\n</section>\n\
<section class=\"section\" aria-label=\"Architecture Pillars\">\n\
<div class=\"section-head\"><div class=\"eyebrow\">CORE ARCHITECTURE</div><h2>Four Hardened Substrate Boundaries</h2></div>\n\
{bento}\n</section>\n\
<section class=\"section\" aria-label=\"Comparison\">\n\
<div class=\"section-head\"><div class=\"eyebrow\">SECURITY POSTURE</div><h2>Mandrh vs. Traditional Agent Hosts</h2></div>\n\
{compare}\n</section>\n\
<section class=\"section\" aria-label=\"Pipeline Diagram\">\n\
<div class=\"section-head\"><div class=\"eyebrow\">ONE-WAY FLOW</div><h2>Sharbh Vyuha Isolation Pipeline</h2></div>\n\
{flow}\n</section>\n\
{crate_proofs}\n\
<section class=\"section\" aria-label=\"Sharbh Ecosystem\">\n\
<div class=\"section-head\"><div class=\"eyebrow\">SHARBH VYUHA ECOSYSTEM</div><h2>Independent Repositories, One Boundary</h2></div>\n\
<div class=\"grid-4\">\n\
<a class=\"card-link\" href=\"https://sharbh.dev/\" rel=\"noopener noreferrer\"><div><div class=\"eyebrow\">ACT-1 &middot; sr / srx</div><h3>Sharbh</h3><p class=\"muted\">Five monotonic Rust layers with CoW worktrees, secret-injecting srx-proxy, Cedar policies, and instant /undo rollback.</p></div><span class=\"card-foot\">sharbh.dev &rarr;</span></a>\n\
<a class=\"card-link\" href=\"https://shulni.dev/\" rel=\"noopener noreferrer\"><div><div class=\"eyebrow\">ACT-2 &middot; sn / .sn</div><h3>Shulni</h3><p class=\"muted\">Explicit effects, lexical arenas, Stage 2 self-host, opaque secrets, and contracts compiling to ISO C11 and WASI 0.3.</p></div><span class=\"card-foot\">shulni.dev &rarr;</span></a>\n\
<a class=\"card-link\" href=\"https://prangri.dev/\" rel=\"noopener noreferrer\"><div><div class=\"eyebrow\">ACT-2 &middot; pn</div><h3>Prangri</h3><p class=\"muted\">F0&ndash;F5 Optical adaptive fidelity, 44-state CVD contrast audits, and Safety Capsules behind StranglerSeam.</p></div><span class=\"card-foot\">prangri.dev &rarr;</span></a>\n\
<div class=\"card\"><div><div class=\"eyebrow\">ACT-2 &middot; mn</div><h3>Mandrh</h3><p class=\"muted\">12-op capability ABI, sealed fork_world(), zero-SSH hardened Linux UKI, and channel-bound MN-ATTEST-V1 attestation.</p></div><span class=\"card-foot\">mandrh.dev (current)</span></div>\n\
</div>\n</section>\n\
<section class=\"section\" aria-label=\"FAQ\">\n\
<div class=\"section-head\"><div class=\"eyebrow\">TECHNICAL FAQ</div><h2>Boundaries and Legal Posture</h2></div>\n\
{faq}\n</section>\n",
        html_escape(&data.version),
    )
}

fn render_group_index(
    base: &str,
    section: &str,
    eyebrow: &str,
    heading: &str,
    intro: &str,
    entries: &[DocEntry],
) -> String {
    let mut cards = String::new();
    for entry in entries {
        let _ = writeln!(
            cards,
            "<a class=\"card-link\" href=\"{base}{section}/{}/\"><div><div class=\"eyebrow\">{}</div><h3>{}</h3><p class=\"muted\">{}</p></div><span class=\"card-foot\">Read &rarr;</span></a>",
            html_escape(&entry.slug),
            html_escape(&entry.slug),
            html_escape(&entry.title),
            html_escape(&entry.summary),
        );
    }
    format!(
        "<div class=\"section-head\"><div class=\"eyebrow\">{}</div><h1>{}</h1><p class=\"lead\">{}</p></div>\n<div class=\"grid-2\">\n{cards}</div>\n",
        html_escape(eyebrow),
        html_escape(heading),
        html_escape(intro),
    )
}

fn render_doc_detail(
    base: &str,
    section_label: &str,
    entries: &[DocEntry],
    active: &DocEntry,
) -> String {
    let mut nav_items = String::new();
    for item in entries {
        let cur = if item.slug == active.slug {
            " aria-current=\"page\""
        } else {
            ""
        };
        let _ = writeln!(
            nav_items,
            "<li><a href=\"{base}{}/{}/\"{cur}>{}</a></li>",
            html_escape(&item.section),
            html_escape(&item.slug),
            html_escape(&item.title),
        );
    }
    let (_title, rendered) = render_markdown(&active.raw_md, base, &active.section);
    format!(
        "<nav class=\"breadcrumb\" aria-label=\"Breadcrumb\"><a href=\"{base}\">Mandrh</a> / <a href=\"{base}{}/\">{section_label}</a> / <span>{}</span></nav>\n\
<div class=\"doc-layout\">\n\
<aside class=\"doc-nav\" aria-label=\"{section_label} Navigation\"><div class=\"eyebrow\">{section_label}</div><ul>{nav_items}</ul></aside>\n\
<article class=\"prose\">\n{rendered}\n</article>\n\
</div>\n",
        html_escape(&active.section),
        html_escape(&active.slug),
    )
}

fn status_badge(status: &str) -> String {
    let cls = match status {
        "measured" | "pass" | "verified" => "badge badge--ok",
        "scaffold" => "badge badge--info",
        _ => "badge badge--warn",
    };
    format!("<span class=\"{cls}\">{}</span>", html_escape(status))
}

fn render_gate_rows(gates: &[GateEntry], primary: bool) -> String {
    let mut out = String::new();
    for g in gates.iter().filter(|g| g.primary == primary) {
        let _ = write!(
            out,
            "<tr><td><strong><code>{}</code></strong></td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
            html_escape(&g.id),
            html_escape(&g.title),
            status_badge(&g.status),
            html_escape(&g.evidence),
        );
    }
    out
}

fn render_gates(data: &RepoData, crate_proofs: &str) -> String {
    let primary_rows = render_gate_rows(&data.gates, true);
    let sub_rows = render_gate_rows(&data.gates, false);
    format!(
        "<div class=\"section-head\"><div class=\"eyebrow\">LIVE FROM .srx/gates.yaml</div><h1>Stop-Loss Gates (MN-0..MN-3)</h1><p class=\"lead\">No paid Mandrh SKU or prebuilt UKI ships before its governing gate records a measured pass on target hardware.</p></div>\n\
<section class=\"section\"><h2>Primary Gates</h2><div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Gate</th><th>Scope</th><th>Status</th><th>Evidence Anchor</th></tr></thead><tbody>{primary_rows}</tbody></table></div></section>\n\
<section class=\"section\"><h2>Sub-Gates</h2><div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Sub-Gate</th><th>Requirement</th><th>Status</th><th>Evidence Anchor</th></tr></thead><tbody>{sub_rows}</tbody></table></div></section>\n\
{crate_proofs}\n\
<section class=\"card\"><h3>Verify Locally</h3><pre><code>cargo test --workspace\ncargo xtask docs check\ncargo xtask gates check\ncargo xtask uki-check</code></pre></section>\n"
    )
}

fn render_swatches(swatches: &[Swatch]) -> String {
    let mut out = String::new();
    for s in swatches {
        let hex_esc = html_escape(&s.hex);
        let _ = writeln!(
            out,
            "<div class=\"swatch-card\"><div class=\"swatch-chip\"><svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 180 54\" width=\"180\" height=\"54\" role=\"img\" aria-label=\"{hex_esc}\"><rect width=\"180\" height=\"54\" fill=\"{hex_esc}\"/></svg></div><div class=\"swatch-meta\"><strong>{}</strong><span>{hex_esc}</span></div></div>",
            html_escape(&s.token),
        );
    }
    out
}

fn render_brand(base: &str, data: &RepoData) -> String {
    let dark = render_swatches(&data.dark_swatches);
    let light = render_swatches(&data.light_swatches);
    format!(
        "<div class=\"section-head\"><div class=\"eyebrow\">ALPENGLOW ROSE &middot; 345&deg; OKLCH</div><h1>Mandrh Brand &amp; Tokens</h1><p class=\"lead\">Snow-clad sunrise peak palette anchored in <code>Padmaraga</code> (lotus-ruby sunrise hue, 345&deg;) and <code>Sphatika</code> (snow-crystal) under sole Apache-2.0 geometric SVG masters.</p></div>\n\
<div class=\"press-strip\" aria-label=\"Press Identity Strip\">\n\
<div class=\"press-item\"><span class=\"press-lbl\">Pronunciation</span><span class=\"press-val\">MAHN-dr &middot; /&#712;m&#593;&#720;ndr/</span></div>\n\
<div class=\"press-item\"><span class=\"press-lbl\">Palette Anchor</span><span class=\"press-val\">Alpenglow Rose (345&deg;)</span></div>\n\
<div class=\"press-item\"><span class=\"press-lbl\">Zone-2 Gem Pair</span><span class=\"press-val\">Padmaraga + Sphatika</span></div>\n\
<div class=\"press-item\"><span class=\"press-lbl\">Core License</span><span class=\"press-val\">Apache-2.0 (DCO-only)</span></div>\n\
</div>\n\
<section class=\"section\"><h2>Geometric Marks &amp; Lockups</h2>\n\
<div class=\"grid-2\">\n\
<div class=\"card\"><div class=\"lockup-stage lockup-stage--dark\"><img src=\"{base}assets/mark.svg\" alt=\"Mandrh color mark\" width=\"112\" height=\"112\"></div><div class=\"card-foot\"><span>mark.svg</span> &middot; <a href=\"{base}assets/mark.svg\" download=\"mandrh-mark.svg\">Download SVG</a></div></div>\n\
<div class=\"card\"><div class=\"lockup-stage lockup-stage--light\"><img src=\"{base}assets/mono.svg\" alt=\"Mandrh monochrome mark\" width=\"112\" height=\"112\"></div><div class=\"card-foot\"><span>mono.svg</span> &middot; <a href=\"{base}assets/mono.svg\" download=\"mandrh-mono.svg\">Download SVG</a></div></div>\n\
<div class=\"card\"><div class=\"lockup-stage lockup-stage--dark\"><img src=\"{base}assets/lockup-dark.svg\" alt=\"Mandrh dark horizontal lockup\" width=\"360\" height=\"88\"></div><div class=\"card-foot\"><span>lockup-dark.svg</span> &middot; <a href=\"{base}assets/lockup-dark.svg\" download=\"mandrh-lockup-dark.svg\">Download SVG</a></div></div>\n\
<div class=\"card\"><div class=\"lockup-stage lockup-stage--light\"><img src=\"{base}assets/lockup-light.svg\" alt=\"Mandrh light horizontal lockup\" width=\"360\" height=\"88\"></div><div class=\"card-foot\"><span>lockup-light.svg</span> &middot; <a href=\"{base}assets/lockup-light.svg\" download=\"mandrh-lockup-light.svg\">Download SVG</a></div></div>\n\
</div></section>\n\
<section class=\"section\"><h2>Dark Theme Swatches (<code>mandrh-dark</code>)</h2><div class=\"swatch-grid\">{dark}</div></section>\n\
<section class=\"section\"><h2>Light Theme Swatches (<code>mandrh-light</code>)</h2><div class=\"swatch-grid\">{light}</div></section>\n\
<section class=\"card\"><p class=\"muted\">Ecosystem brand kits: <a href=\"https://sharbh.dev/brand/\" rel=\"noopener noreferrer\">sharbh.dev/brand/</a> &middot; <a href=\"https://shulni.dev/brand/\" rel=\"noopener noreferrer\">shulni.dev/brand/</a> &middot; <a href=\"https://prangri.dev/brand/\" rel=\"noopener noreferrer\">prangri.dev/brand/</a></p></section>\n"
    )
}

struct PageSpec<'a> {
    route: &'a str,
    section: &'a str,
    title: &'a str,
    desc: &'a str,
    body_html: &'a str,
}

fn write_route(
    opts: &BuildOptions,
    data: &RepoData,
    routes: &mut Vec<String>,
    page: &PageSpec<'_>,
) -> Result<(), SiteError> {
    let dir = if page.route == "/" {
        opts.out.clone()
    } else {
        opts.out.join(page.route.trim_matches('/'))
    };
    fs::create_dir_all(&dir)?;
    let html = render_page(
        opts,
        data,
        page.route,
        page.section,
        page.title,
        page.desc,
        page.body_html,
    );
    fs::write(dir.join("index.html"), html)?;
    routes.push(page.route.to_owned());
    Ok(())
}

/// Builds the deterministic `0 B` JS / `0 B` WASM static output tree.
pub fn build(opts: &BuildOptions) -> Result<(), SiteError> {
    if opts.out.exists() {
        fs::remove_dir_all(&opts.out)?;
    }
    let assets_dir = opts.out.join("assets");
    fs::create_dir_all(&assets_dir)?;

    let mut css = String::with_capacity(BASE_CSS.len() + NX_CSS.len() + 1);
    css.push_str(BASE_CSS);
    css.push('\n');
    css.push_str(NX_CSS);
    fs::write(assets_dir.join("site.css"), css)?;

    for asset in [
        "mark.svg",
        "mono.svg",
        "lockup-dark.svg",
        "lockup-light.svg",
    ] {
        let src = opts.repo.join("brand/assets").join(asset);
        let bytes = fs::read(&src)?;
        fs::write(assets_dir.join(asset), bytes)?;
    }

    let data = load_repo_data(&opts.repo)?;
    let base = norm_base(&opts.base_path);
    let crate_proofs = render_crate_proofs_section(&opts.repo)?;
    let mut routes = Vec::new();

    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/",
            section: "home",
            title: "Mandrh — Capability-Isolated Agentic OS",
            desc: "Mandrh isolates autonomous agents in hardware-verified microVMs with sealed speculative forks, zero-SSH hardened boot, and hardware attestation. Apache-2.0.",
            body_html: &render_home(&base, &data, &crate_proofs),
        },
    )?;

    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/docs/",
            section: "docs",
            title: "Mandrh Design Docs",
            desc: "Architecture, workflows, roadmap, business boundary, GTM, and web platform documentation for Mandrh.",
            body_html: &render_group_index(
                &base,
                "docs",
                "DESIGN DOCUMENTATION",
                "Mandrh Design Hub",
                "Every design document is rendered directly from SharbhDev/mandrh with zero JavaScript.",
                &data.design_docs,
            ),
        },
    )?;
    for doc in &data.design_docs {
        let route = format!("/docs/{}/", doc.slug);
        let title = format!("{} — Mandrh Docs", doc.title);
        write_route(
            opts,
            &data,
            &mut routes,
            &PageSpec {
                route: &route,
                section: "docs",
                title: &title,
                desc: &doc.summary,
                body_html: &render_doc_detail(&base, "Docs", &data.design_docs, doc),
            },
        )?;
    }

    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/specs/",
            section: "specs",
            title: "Mandrh Specifications",
            desc: "Normative specifications for mn-abi-v1, hardened zero-SSH Linux UKI, channel-bound attestation, and Substrate-K.",
            body_html: &render_group_index(
                &base,
                "specs",
                "NORMATIVE SPECIFICATIONS",
                "Mandrh Specifications",
                "Frozen ABI contracts, boot hardening invariants, attestation bindings, and hypervisor boundaries.",
                &data.specs,
            ),
        },
    )?;
    for spec in &data.specs {
        let route = format!("/specs/{}/", spec.slug);
        let title = format!("{} — Mandrh Specs", spec.title);
        write_route(
            opts,
            &data,
            &mut routes,
            &PageSpec {
                route: &route,
                section: "specs",
                title: &title,
                desc: &spec.summary,
                body_html: &render_doc_detail(&base, "Specs", &data.specs, spec),
            },
        )?;
    }

    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/adr/",
            section: "adr",
            title: "Mandrh ADRs",
            desc: "Accepted Architecture Decision Records governing Mandrh ABI, branching, UKI, attestation, and Vyuha governance.",
            body_html: &render_group_index(
                &base,
                "adr",
                "ARCHITECTURE DECISIONS",
                "Mandrh ADR Index",
                "Immutable design records documenting trade-offs, legal posture, and exit triggers.",
                &data.adrs,
            ),
        },
    )?;
    for adr in &data.adrs {
        let route = format!("/adr/{}/", adr.slug);
        let title = format!("{} — Mandrh ADRs", adr.title);
        write_route(
            opts,
            &data,
            &mut routes,
            &PageSpec {
                route: &route,
                section: "adr",
                title: &title,
                desc: &adr.summary,
                body_html: &render_doc_detail(&base, "ADRs", &data.adrs, adr),
            },
        )?;
    }

    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/gates/",
            section: "gates",
            title: "Mandrh Stop-Loss Gates",
            desc: "Live status of Mandrh primary gates MN-0..MN-3 and sub-gates from .srx/gates.yaml.",
            body_html: &render_gates(&data, &crate_proofs),
        },
    )?;
    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/brand/",
            section: "brand",
            title: "Mandrh Brand & Tokens",
            desc: "Alpenglow Rose (345 deg) dark and light color tokens, SVG marks, and identity guardrails.",
            body_html: &render_brand(&base, &data),
        },
    )?;

    fs::write(
        opts.out.join("robots.txt"),
        "User-agent: *\nAllow: /\nSitemap: https://mandrh.dev/sitemap.xml\n",
    )?;
    let mut sitemap = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    let mut llms = format!(
        "# Mandrh\n\n> Capability-isolated Agentic Operating System substrate beneath Sharbh, Shulni, and Prangri. Apache-2.0. v{} Pre-GA.\n\n",
        data.version
    );
    for r in &routes {
        let _ = writeln!(sitemap, "<url><loc>https://mandrh.dev{r}</loc></url>");
        let _ = writeln!(llms, "- https://mandrh.dev{r}");
    }
    sitemap.push_str("</urlset>\n");
    llms.push_str(
        "\n## Sharbh Vyuha\n\
- [Sharbh (sharbh.dev)](https://sharbh.dev/) — Local-first pure-Rust ADE runtime (`sr`/`srx`)\n\
- [Shulni (shulni.dev)](https://shulni.dev/) — Explicit-effect systems language (`sn`/`.sn`)\n\
- [Prangri (prangri.dev)](https://prangri.dev/) — Security-hardened UI toolkit (`pn`)\n\
- [Mandrh (mandrh.dev)](https://mandrh.dev/) — Capability-isolated Agentic OS substrate (`mn`)\n\
- [ADR-0033 (Sharbh Vyuha Boundary)](https://sharbh.dev/docs/adr/0033-mandrh/)\n",
    );
    fs::write(opts.out.join("sitemap.xml"), sitemap)?;
    fs::write(opts.out.join("llms.txt"), llms)?;
    fs::write(
        opts.out.join("build-manifest.json"),
        format!(
            "{{\"name\":\"mandrh\",\"version\":\"{}\",\"git_sha\":\"{}\",\"route_count\":{},\"js_bytes\":0,\"wasm_bytes\":0}}\n",
            data.version,
            opts.git_sha,
            routes.len()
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

fn verify_tree(dir: &Path) -> Result<(), SiteError> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            verify_tree(&path)?;
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext == "js" || ext == "wasm" {
            return Err(SiteError::SecurityViolation(format!(
                "Unexpected script/wasm artifact: {}",
                path.display()
            )));
        }
        if ext == "html" {
            let meta = fs::metadata(&path)?;
            if meta.len() > 128 * 1024 {
                return Err(SiteError::BudgetExceeded(format!(
                    "Page exceeds 128 KiB cap: {}",
                    path.display()
                )));
            }
            let html = fs::read_to_string(&path)?;
            if html.to_ascii_lowercase().contains("<script") {
                return Err(SiteError::SecurityViolation(format!(
                    "Forbidden <script> tag found in {}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Recursively verifies zero JS/WASM, zero `<script>`, page caps, and required routes.
pub fn verify_output(out: &Path) -> Result<(), SiteError> {
    verify_tree(out)?;
    for rel in [
        "index.html",
        "docs/index.html",
        "docs/mandrh/index.html",
        "specs/index.html",
        "specs/abi/index.html",
        "adr/index.html",
        "adr/0001-two-ring-abi/index.html",
        "gates/index.html",
        "brand/index.html",
        "assets/site.css",
        "assets/mark.svg",
    ] {
        if !out.join(rel).is_file() {
            return Err(SiteError::SecurityViolation(format!(
                "Required site artifact missing: {rel}"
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
        let home = fs::read_to_string(out_a.join("index.html"))?;
        assert!(home.contains("nx-stepper"));
        assert!(home.contains("nx-bento"));
        assert!(home.contains("nx-compare"));
        assert!(home.contains("nx-flow"));
        assert!(home.contains("SHARBH VYUHA ECOSYSTEM"));
        assert!(home.contains("Build-Verified") || home.contains("Workspace Crate Matrix"));
        let llms = fs::read_to_string(out_a.join("llms.txt"))?;
        for url in [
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
        let _ = fs::remove_dir_all(&out_a);
        let _ = fs::remove_dir_all(&out_b);
        Ok(())
    }

    #[test]
    fn gh_pages_mirror_sets_nojekyll_noindex_and_canonical() -> Result<(), SiteError> {
        let out = tmp_dir("gh");
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let opts = BuildOptions {
            target: SiteTarget::GhPages,
            repo,
            out: out.clone(),
            origin: "https://sharbhdev.github.io".to_owned(),
            base_path: "/mandrh".to_owned(),
            git_sha: "def456".to_owned(),
        };
        build(&opts)?;
        verify_output(&out)?;
        assert!(out.join(".nojekyll").is_file());
        let html = fs::read_to_string(out.join("index.html"))?;
        assert!(html.contains("noindex"));
        assert!(html.contains("https://mandrh.dev/"));
        assert!(html.contains("/mandrh/assets/site.css"));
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
        assert!(verify_output(&out).is_err());
        let _ = fs::remove_dir_all(&out);
        Ok(())
    }

    #[test]
    fn base_css_and_shell_enforce_trika_density_concentric_radii_and_mobile_44px()
    -> Result<(), SiteError> {
        let out = tmp_dir("trika-parity");
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
            target: SiteTarget::Website,
            repo,
            out: out.clone(),
            origin: "https://mandrh.dev".to_owned(),
            base_path: "/".to_owned(),
            git_sha: "parity2".to_owned(),
        })?;
        verify_output(&out)?;
        let css = fs::read_to_string(out.join("assets/site.css"))?;
        for needle in [
            "--mn-r-xs: 6px;",
            "--mn-r-ctrl: 10px;",
            "--mn-r-md: 12px;",
            "--mn-r-lg: 14px;",
            "--nx-r-ctrl: var(--mn-r-ctrl);",
            "max-width: 1280px;",
            "min-height: 44px;",
            "#density-compact:checked",
            "#density-normal:checked",
            "#density-comfortable:checked",
            "#morph-f0:checked",
            "#morph-f1:checked",
            "#morph-f2:checked",
            "#morph-f3:checked",
            "#morph-f4:checked",
            "#morph-f5:checked",
        ] {
            assert!(css.contains(needle), "missing CSS token/rule: {needle}");
        }
        let html = fs::read_to_string(out.join("index.html"))?;
        for needle in [
            "mobile-menu-btn",
            "morph-pop",
            "density-pop",
            "mobile-nav",
            "density-compact",
            "density-comfortable",
            "morph-f0",
            "morph-f5",
        ] {
            assert!(html.contains(needle), "missing shell marker: {needle}");
        }
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("style=\""));
        let _ = fs::remove_dir_all(&out);
        Ok(())
    }
}
