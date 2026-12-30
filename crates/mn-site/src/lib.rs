//! Pure-Rust zero-JS static site generator for `mandrh.dev` and `tantrh.github.io/mandrh`.

pub mod error;
#[allow(dead_code)]
#[path = "icons/file_icons.rs"]
pub(crate) mod file_icons;
pub mod http;
pub mod ingest;
#[allow(dead_code)]
#[path = "icons/ir.rs"]
pub(crate) mod ir;
pub mod markdown;
pub mod nx;
pub mod og;
pub mod og_card;
pub mod pages_deploy;
#[allow(dead_code)]
#[path = "icons/trinity_vectors.rs"]
pub(crate) mod trinity_vectors;
#[allow(dead_code)]
#[path = "icons/ui_icons.rs"]
pub(crate) mod ui_icons;
pub mod wallpaper;
pub mod webfont;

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
const NX_CSS: &str = pn_web::NX_COMPONENTS_CSS;

/// Hard gzip byte cap for combined `assets/site.<sha12>.css`.
pub const SITE_CSS_GZIP_HARD_CAP: usize = 32_768;
/// Hard gzip byte cap for locked `assets/nx.<sha12>.css`.
pub const NX_CSS_GZIP_HARD_CAP: usize = 12_288;
/// Locked SHA-256 hex digest of canonical `pn_web::NX_COMPONENTS_CSS`.
pub const EXPECTED_NX_CSS_SHA256: &str =
    "1104b91ba98b2af55f69ebdbb8181480f865d9683bcb1638866111870ca37b1f";
/// Hard raw byte cap for any emitted HTML page (`128 KiB`).
pub const HTML_RAW_HARD_CAP: u64 = 128 * 1024;
/// Hard gzip byte cap for landing page `index.html` (`150 KiB`).
pub const INDEX_HTML_GZIP_HARD_CAP: usize = 150 * 1024;

/// Verified MIT-licensed community theme palette entry (dark + light paired).
struct CommunityTheme {
    slug: &'static str,
    label: &'static str,
    dark: [&'static str; 11],
    light: [&'static str; 11],
}

/// Ordered as `[bg, band, panel, elevated, ink, prose, muted, border, border_strong, accent, accent_ink]`.
const COMMUNITY_THEMES: &[CommunityTheme] = &[
    CommunityTheme {
        slug: "catppuccin",
        label: "Catppuccin",
        dark: [
            "#1E1E2E", "#181825", "#252639", "#313244", "#CDD6F4", "#BAC2DE", "#A6ADC8", "#585B70",
            "#6C7086", "#CBA6F7", "#1E1E2E",
        ],
        light: [
            "#EFF1F5", "#E6E9EF", "#FFFFFF", "#DCE0E8", "#4C4F69", "#5C5F77", "#6C6F85", "#9CA0B0",
            "#8C8FA1", "#8839EF", "#FFFFFF",
        ],
    },
    CommunityTheme {
        slug: "nord",
        label: "Nord",
        dark: [
            "#2E3440", "#242933", "#353C4A", "#3B4252", "#ECEFF4", "#E5E9F0", "#D8DEE9", "#4C566A",
            "#616E88", "#88C0D0", "#2E3440",
        ],
        light: [
            "#ECEFF4", "#E5E9F0", "#F8FAFC", "#D8DEE9", "#2E3440", "#3B4252", "#4C566A", "#C5CEDB",
            "#8C9AB0", "#5E81AC", "#FFFFFF",
        ],
    },
    CommunityTheme {
        slug: "ayu",
        label: "Ayu",
        dark: [
            "#0F1419", "#0B0E14", "#151A1F", "#1C2128", "#BFBDB6", "#ACB6BF", "#73808E", "#3D424D",
            "#565B66", "#E6B450", "#0F1419",
        ],
        light: [
            "#FCFCFC", "#F3F4F5", "#FFFFFF", "#EBEDEF", "#5C6166", "#6E7378", "#828C99", "#BCC1C7",
            "#9AA1AA", "#C96A00", "#FFFFFF",
        ],
    },
    CommunityTheme {
        slug: "rosepine",
        label: "Rosé Pine",
        dark: [
            "#191724", "#14121E", "#1F1D2E", "#26233A", "#E0DEF4", "#C4C2D8", "#908CAA", "#403D52",
            "#524F67", "#EBBCBA", "#191724",
        ],
        light: [
            "#FAF4ED", "#F2E9E1", "#FFFAF3", "#EBE1D7", "#575279", "#6E6A86", "#797593", "#CECACD",
            "#9893A5", "#B4637A", "#FFFFFF",
        ],
    },
    CommunityTheme {
        slug: "tokyonight",
        label: "Tokyo Night",
        dark: [
            "#1A1B26", "#16161E", "#1F2335", "#24283B", "#C0CAF5", "#A9B1D6", "#737AA2", "#3B4261",
            "#565F89", "#7AA2F7", "#1A1B26",
        ],
        light: [
            "#E1E2E7", "#D5D6DB", "#F0F1F5", "#EAEBED", "#3760BF", "#4C505E", "#6172B0", "#A8AECB",
            "#848CB5", "#2E7DE9", "#FFFFFF",
        ],
    },
    CommunityTheme {
        slug: "gruvbox",
        label: "Gruvbox",
        dark: [
            "#282828", "#1D2021", "#32302F", "#3C3836", "#EBDBB2", "#D5C4A1", "#A89984", "#504945",
            "#665C54", "#FE8019", "#1D2021",
        ],
        light: [
            "#FBF1C7", "#F2E5BC", "#FFF9DE", "#EBDBB2", "#3C3836", "#504945", "#665C54", "#BDAE93",
            "#928374", "#AF3A03", "#FBF1C7",
        ],
    },
    CommunityTheme {
        slug: "everforest",
        label: "Everforest",
        dark: [
            "#2D353B", "#232A2E", "#343F44", "#3D484D", "#D3C6AA", "#B8B09A", "#9DA9A0", "#4F585E",
            "#56635F", "#A7C080", "#232A2E",
        ],
        light: [
            "#FDF6E3", "#EFEBD4", "#FFFBEF", "#F4F0D9", "#5C6A72", "#6F7C82", "#829181", "#BDC3AF",
            "#939F91", "#5C7A00", "#FDF6E3",
        ],
    },
    CommunityTheme {
        slug: "kanagawa",
        label: "Kanagawa",
        dark: [
            "#1F1F28", "#16161D", "#252531", "#2A2A37", "#DCD7BA", "#C8C093", "#9CABCA", "#363646",
            "#54546D", "#7E9CD8", "#16161D",
        ],
        light: [
            "#F2ECBC", "#E5DDB0", "#F9F5D7", "#E7DBA0", "#545464", "#43436C", "#716E61", "#C9CBD1",
            "#8A8980", "#4D699B", "#F2ECBC",
        ],
    },
    CommunityTheme {
        slug: "dracula",
        label: "Dracula",
        dark: [
            "#282A36", "#21222C", "#2F3241", "#343746", "#F8F8F2", "#E2E2DC", "#ABB2C9", "#44475A",
            "#6272A4", "#BD93F9", "#282A36",
        ],
        light: [
            "#F8F8F2", "#EEEEF2", "#FFFFFF", "#E4E4EE", "#282A36", "#44475A", "#6272A4", "#CBCBE0",
            "#9898B8", "#6D28D9", "#FFFFFF",
        ],
    },
    CommunityTheme {
        slug: "solarized",
        label: "Solarized",
        dark: [
            "#002B36", "#001E26", "#04313C", "#073642", "#93A1A1", "#839496", "#657B83", "#0F4655",
            "#586E75", "#268BD2", "#002B36",
        ],
        light: [
            "#FDF6E3", "#EEE8D5", "#FFFDF5", "#E4DEC8", "#586E75", "#657B83", "#839496", "#C9C3AE",
            "#93A1A1", "#1D6FA5", "#FDF6E3",
        ],
    },
    CommunityTheme {
        slug: "github",
        label: "GitHub",
        dark: [
            "#0D1117", "#010409", "#151B23", "#1F2630", "#F0F6FC", "#C9D1D9", "#9198A1", "#30363D",
            "#484F58", "#4493F8", "#0D1117",
        ],
        light: [
            "#FFFFFF", "#F6F8FA", "#FFFFFF", "#EAECEF", "#1F2328", "#424A53", "#59636E", "#D0D7DE",
            "#8C959F", "#0969DA", "#FFFFFF",
        ],
    },
    CommunityTheme {
        slug: "onedark",
        label: "One Dark",
        dark: [
            "#282C34", "#21252B", "#2C313A", "#353B45", "#ABB2BF", "#9DA5B4", "#7F848E", "#3E4451",
            "#5C6370", "#61AFEF", "#21252B",
        ],
        light: [
            "#FAFAFA", "#F0F0F2", "#FFFFFF", "#EAEAEB", "#383A42", "#4F525E", "#696C77", "#C8C8CC",
            "#A0A1A7", "#4078F2", "#FFFFFF",
        ],
    },
];

fn community_theme_radios() -> String {
    let mut out = String::from(
        "<input class=\"sr-only\" type=\"radio\" name=\"mn-pal\" id=\"pal-default\" checked>",
    );
    for t in COMMUNITY_THEMES {
        out.push_str(&format!(
            "<input class=\"sr-only\" type=\"radio\" name=\"mn-pal\" id=\"pal-{}\">",
            t.slug
        ));
    }
    out.push('\n');
    out
}

fn community_theme_options_html() -> String {
    let mut out = String::new();
    for t in COMMUNITY_THEMES {
        out.push_str(&format!(
            "<label class=\"pal-opt\" for=\"pal-{0}\"><span class=\"pal-dot pal-dot--{0}\" aria-hidden=\"true\"></span><span>{1}</span></label>",
            t.slug, t.label
        ));
    }
    out
}

fn community_theme_picker_block() -> String {
    let opts = community_theme_options_html();
    format!(
        "<div class=\"pop-section-lbl\">Color Theme</div>\n\
<div class=\"pal-default-row\"><label class=\"pal-default-pill\" for=\"pal-default\">Default</label><span class=\"pal-meta\">Active: <strong class=\"pal-val\"></strong></span></div>\n\
<div class=\"pal-grid\" role=\"group\" aria-label=\"Community themes\">{opts}</div>\n"
    )
}

fn community_theme_mobile_block() -> String {
    let opts = community_theme_options_html();
    format!(
        "<div class=\"mobile-section-lbl\">Themes</div>\n\
<div class=\"pal-default-row\"><label class=\"pal-default-pill\" for=\"pal-default\">Default</label><span class=\"pal-meta\">Active: <strong class=\"pal-val\"></strong></span></div>\n\
<div class=\"pal-grid\" role=\"group\" aria-label=\"Community themes\">{opts}</div>\n"
    )
}

pub fn emit_community_themes_css() -> String {
    let mut out = String::from(
        ".mobile-nav,.appearance-popover{max-height:calc(100dvh - 88px);overflow-y:auto;}\n\
.mobile-nav :is(.pal-opt,.pal-default-pill),.appearance-popover :is(.pal-opt,.pal-default-pill){min-height:44px;}\n\
@media (pointer:coarse){.pal-opt,.pal-default-pill{min-height:44px;}}\n\
.pal-default-row{display:flex;align-items:center;justify-content:space-between;gap:0.5rem;margin-bottom:0.55rem;}\n\
.pal-default-pill{display:inline-flex;align-items:center;justify-content:center;min-height:30px;padding:0 0.75rem;border-radius:var(--mn-r-pill);border:1px solid var(--mn-border);background:var(--mn-band);font-family:var(--mn-font-mono);font-size:0.72rem;font-weight:700;color:var(--mn-muted);cursor:pointer;}\n\
.pal-default-pill:hover{color:var(--mn-ink);border-color:var(--mn-border-strong);}\n\
.pal-meta{font-family:var(--mn-font-mono);font-size:0.72rem;color:var(--mn-muted);}\n\
.pal-val{color:var(--mn-ink);}\n\
:root:has(#pal-default:checked) .pal-default-pill{background:var(--mn-accent);color:var(--mn-accent-ink);border-color:transparent;}\n\
:root:has(#pal-default:checked) .pal-val::after{content:\"Default\";}\n\
.pal-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0.38rem;}\n\
.pal-opt{display:flex;align-items:center;gap:0.45rem;min-height:34px;padding:0.25rem 0.65rem;border-radius:var(--mn-r-pill);border:1px solid var(--mn-border);background:var(--mn-band);color:var(--mn-prose);font-size:0.78rem;font-weight:500;cursor:pointer;}\n\
.pal-opt:hover{color:var(--mn-ink);border-color:var(--mn-border-strong);}\n\
.pal-dot{width:10px;height:10px;flex-shrink:0;border-radius:50%;border:1px solid var(--mn-border-strong);}\n",
    );
    let mut sys_light = String::new();
    for t in COMMUNITY_THEMES {
        let [
            bg,
            band,
            panel,
            elev,
            ink,
            prose,
            muted,
            border,
            border_s,
            accent,
            accent_ink,
        ] = t.dark;
        out.push_str(&format!(
            ":root:has(#pal-{0}:checked) .pal-val::after{{content:\"{1}\";}}\n\
:root:has(#pal-{0}:checked) .pal-opt[for=\"pal-{0}\"]{{background:var(--mn-accent);color:var(--mn-accent-ink);border-color:transparent;}}\n\
.pal-dot--{0}{{background:linear-gradient(135deg,{bg} 50%,{accent} 50%);}}\n\
:root:has(#pal-{0}:checked){{color-scheme:dark;--mn-bg:{bg};--mn-band:{band};--mn-panel:{panel};--mn-elevated:{elev};--mn-overlay:{elev};--mn-ink:{ink};--mn-prose:{prose};--mn-muted:{muted};--mn-border:{border};--mn-border-strong:{border_s};--mn-accent:{accent};--mn-accent-hi:{accent};--mn-accent-ink:{accent_ink};--mn-focus:{accent};}}\n",
            t.slug, t.label
        ));
        let [
            lbg,
            lband,
            lpanel,
            lelev,
            link,
            lprose,
            lmuted,
            lborder,
            lborder_s,
            laccent,
            laccent_ink,
        ] = t.light;
        out.push_str(&format!(
            ":root:has(#pal-{0}:checked):has(#mn-theme-light:checked){{color-scheme:light;--mn-bg:{lbg};--mn-band:{lband};--mn-panel:{lpanel};--mn-elevated:{lelev};--mn-overlay:{lelev};--mn-ink:{link};--mn-prose:{lprose};--mn-muted:{lmuted};--mn-border:{lborder};--mn-border-strong:{lborder_s};--mn-accent:{laccent};--mn-accent-hi:{laccent};--mn-accent-ink:{laccent_ink};--mn-focus:{laccent};}}\n",
            t.slug
        ));
        sys_light.push_str(&format!(
            ":root:has(#pal-{0}:checked):has(#mn-theme-auto:checked),:root:has(#pal-{0}:checked):not(:has(#mn-theme-dark:checked)):not(:has(#mn-theme-light:checked)){{color-scheme:light;--mn-bg:{lbg};--mn-band:{lband};--mn-panel:{lpanel};--mn-elevated:{lelev};--mn-overlay:{lelev};--mn-ink:{link};--mn-prose:{lprose};--mn-muted:{lmuted};--mn-border:{lborder};--mn-border-strong:{lborder_s};--mn-accent:{laccent};--mn-accent-hi:{laccent};--mn-accent-ink:{laccent_ink};--mn-focus:{laccent};}}\n",
            t.slug
        ));
    }
    out.push_str("@media (prefers-color-scheme:light){\n");
    out.push_str(&sys_light);
    out.push_str("}\n");
    out.push_str(
        ":root:has([name=\"mn-pal\"]:checked:not(#pal-default)){--mn-accent-soft:color-mix(in srgb,var(--mn-accent) 15%,transparent);--mn-accent-glow:color-mix(in srgb,var(--mn-accent) 36%,transparent);--mn-header-bg:color-mix(in srgb,var(--mn-bg) 82%,transparent);--mn-cta-bg:var(--mn-accent);--mn-cta-ink:var(--mn-accent-ink);--mn-cta-hover:var(--mn-accent-hi);--mn-link:var(--mn-accent-hi);--mn-link-hover:var(--mn-ink);}\n\
:root:has([name=\"mn-pal\"]:checked:not(#pal-default)):has(#mn-cvd:checked){--mn-ok:#009E73;--mn-ok-soft:color-mix(in srgb,#009E73 14%,transparent);--mn-warn:#E69F00;--mn-warn-soft:color-mix(in srgb,#E69F00 14%,transparent);--mn-danger:#D55E00;--mn-danger-soft:color-mix(in srgb,#D55E00 14%,transparent);--mn-info:#56B4E9;--mn-info-soft:color-mix(in srgb,#56B4E9 14%,transparent);--mn-accent:#E69F00;--mn-accent-hi:#F0C44A;--mn-accent-ink:#0B0D12;}\n\
:root:has([name=\"mn-pal\"]:checked:not(#pal-default)):has(#mn-theme-light:checked):has(#mn-cvd:checked){--mn-ok:#007253;--mn-ok-soft:color-mix(in srgb,#007253 14%,transparent);--mn-warn:#946200;--mn-warn-soft:color-mix(in srgb,#946200 14%,transparent);--mn-danger:#B34400;--mn-danger-soft:color-mix(in srgb,#B34400 14%,transparent);--mn-info:#00669E;--mn-info-soft:color-mix(in srgb,#00669E 14%,transparent);--mn-accent:#946200;--mn-accent-hi:#734C00;--mn-accent-ink:#FFFFFF;}\n\
@media (prefers-color-scheme:light){:root:has([name=\"mn-pal\"]:checked:not(#pal-default)):has(#mn-theme-auto:checked):has(#mn-cvd:checked),:root:has([name=\"mn-pal\"]:checked:not(#pal-default)):not(:has(#mn-theme-dark:checked)):not(:has(#mn-theme-light:checked)):has(#mn-cvd:checked){--mn-ok:#007253;--mn-ok-soft:color-mix(in srgb,#007253 14%,transparent);--mn-warn:#946200;--mn-warn-soft:color-mix(in srgb,#946200 14%,transparent);--mn-danger:#B34400;--mn-danger-soft:color-mix(in srgb,#B34400 14%,transparent);--mn-info:#00669E;--mn-info-soft:color-mix(in srgb,#00669E 14%,transparent);--mn-accent:#946200;--mn-accent-hi:#734C00;--mn-accent-ink:#FFFFFF;}}\n",
    );
    out
}

/// Returns a deterministic 12-char lowercase hex SHA-256 prefix for `themes.css` cache-busting.
pub fn themes_css_version_hash() -> String {
    site_css_version_hash_for(&emit_community_themes_css())
}

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.as_chunks::<64>().0 {
        for (slot, word_bytes) in w.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256_digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn strip_css_comments_and_blank_lines(input: &str) -> String {
    let mut stripped = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut in_comment = false;

    while let Some(ch) = chars.next() {
        if in_comment {
            if ch == '*' && chars.peek() == Some(&'/') {
                let _ = chars.next();
                in_comment = false;
            }
            continue;
        }
        if let Some(q) = quote {
            stripped.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            stripped.push(ch);
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'*') {
            let _ = chars.next();
            in_comment = true;
            continue;
        }
        stripped.push(ch);
    }

    let mut out = String::with_capacity(stripped.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut pending_space = false;
    let chars: Vec<char> = stripped.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' {
            if pending_space {
                let prev = out.chars().last();
                if !matches!(prev, Some('{' | '}' | ';' | ',' | ':' | '(')) {
                    out.push(' ');
                }
                pending_space = false;
            }
            quote = Some(ch);
            out.push(ch);
            i += 1;
            continue;
        }
        if ch.is_ascii_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            i += 1;
            continue;
        }
        if matches!(ch, '{' | '}' | ';' | ',') {
            // Drop trailing space before punctuation and collapse redundant ';' before '}'.
            pending_space = false;
            if ch == '}' && out.ends_with(';') {
                out.pop();
            }
            out.push(ch);
            if ch == '}' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if pending_space {
            let prev = out.chars().last();
            let drop = matches!(prev, Some('{' | '}' | ';' | ',' | ':' | '\n'));
            if !drop {
                out.push(' ');
            }
            pending_space = false;
        }
        out.push(ch);
        i += 1;
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn combined_base_site_css() -> String {
    strip_css_comments_and_blank_lines(BASE_CSS)
}

/// Returns a deterministic 12-char lowercase hex SHA-256 prefix for `nx.<sha12>.css`.
pub fn nx_css_version_hash() -> String {
    site_css_version_hash_for(NX_CSS)
}

/// Returns a deterministic 12-char lowercase hex SHA-256 prefix for `site.<sha12>.css`.
pub fn site_css_version_hash() -> String {
    site_css_version_hash_for(&combined_base_site_css())
}

/// Returns a deterministic 12-char lowercase hex SHA-256 prefix for arbitrary CSS content.
pub fn site_css_version_hash_for(css: &str) -> String {
    let digest = sha256_digest(css.as_bytes());
    let mut hex = String::with_capacity(12);
    for byte in &digest[..6] {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Strict Tier-1 Cloudflare Pages `_headers` (`0 B` JS, `0 B` WASM, zero `/cdn-cgi/`).
pub const MAX_ISLAND_WASM_BYTES: usize = 512 * 1024;
pub const MAX_ISLAND_BOOT_JS_BYTES: usize = 4_096;
pub const MAX_ARCADE_WASM_BYTES: usize = 512 * 1024;
pub const MAX_ARCADE_BOOT_JS_BYTES: usize = 8_192;
pub const MAX_FLAGSHIP_WASM_BYTES: usize = 512 * 1024;
pub const MAX_FLAGSHIP_BOOT_JS_BYTES: usize = 8_192;

pub const CF_HEADERS: &str = "\
/*
  Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; media-src 'none'; connect-src 'none'; form-action 'none'; worker-src 'none'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'
  Cache-Control: no-cache, must-revalidate
  Cross-Origin-Opener-Policy: same-origin
  Strict-Transport-Security: max-age=31536000
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), usb=(), bluetooth=(), serial=(), hid=(), payment=()

/assets/fonts/*
  ! Cache-Control
  Cache-Control: public, max-age=31536000, immutable

/assets/site.*
  ! Cache-Control
  Cache-Control: public, max-age=31536000, immutable

/assets/themes.*
  ! Cache-Control
  Cache-Control: public, max-age=31536000, immutable

/assets/nx.*
  ! Cache-Control
  Cache-Control: public, max-age=31536000, immutable

/build-manifest.json
  Cache-Control: no-cache, must-revalidate
";

pub const CF_HEADERS_ISLAND: &str = "\
/play/studio/*
  ! Content-Security-Policy
  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; media-src 'none'; connect-src 'self'; form-action 'none'; worker-src 'none'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'
";

/// Normalized `_redirects` backup rules (edge Single Redirect Rules remain primary).
pub const CF_REDIRECTS: &str = "\
https://www.mandrh.dev/* https://mandrh.dev/:splat 301
https://mandrh.com/* https://mandrh.dev/:splat 301
https://www.mandrh.com/* https://mandrh.dev/:splat 301
/investors https://tantrh.com/investors/ 301
/investors/* https://tantrh.com/investors/ 301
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
    pub island_dir: Option<PathBuf>,
    pub arcade_dir: Option<PathBuf>,
    pub flagship_dir: Option<PathBuf>,
    pub fonts_dir: Option<PathBuf>,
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
        scope: "12-op capability ABI, #![no_std] ABI wire codecs (c5992a787), #![no_std] SPSC cap_ring (947c1a176), #![no_std] cap_table (eaa967491), #![no_std] cap_audit ring (70e225b40), #![no_std] quota_ledger (98a971461), and ADR-0033 framed Host RPC 0x0D90..=0x0D96",
        local_cmd: "cargo test -p mn-abi",
    },
    CrateProofAnchor {
        crate_name: "mn-sim",
        anchor_rel: "crates/mn-sim/src/lib.rs",
        gate: "MN-0, MN-3.1",
        scope: "#![no_std] capability simulator, Ring-0 IOMMU model, #![no_std] IOMMU page table (0a299918f), #![no_std] virtual timer wheel (fec989e38), #![no_std] MSI-X irq_router (0c678e3c9), #![no_std] mem_arena (c4b856441), #![no_std] uart_console (77b083484), #![no_std] acpi_dmar parser (6165ba8), #![no_std] pci_ecam filter (bfe456610), #![no_std] msr_filter (af4c3e840), scheduler/IRQ remap (1d63d8f), capability IPC blob store (e64de97), Stage-2 MMIO guard (3fece0e), vCPU trap dispatcher (01e33b955), and #![no_std] cpuid_filter (4febe0991)",
        local_cmd: "cargo test -p mn-sim",
    },
    CrateProofAnchor {
        crate_name: "mn-vmm",
        anchor_rel: "crates/mn-vmm/src/lib.rs",
        gate: "MN-0.2..MN-0.3",
        scope: "Tier A/B fork_world(), BranchBudget, Firecracker 1.19 + Cloud Hypervisor VFIO plan, XWayland/VFIO policy, four-lane membrane, virtio-vsock credential-proxy airlock and flow control (93f0255f7), VirtIO 1.2 vring guard (7a7d136e8), cgroup v2 limits (c29ddd88f), Ethernet/IPv4 net_tap filter (c4b856441), virtio_blk guard (77b083484), virtio_rng reseed guard (2e11922), virtio_balloon controller (8ff810277), native QOI 2D tile codec, zero-pixel intent scene graph with ARIA guard, quiesced CoW snapshot codec (67d61645e), seccomp-bpf compiler (01e33b955), uffd CoW pager (41185f3a1), uffd watchdog, VirtIO 1.2 virtio_fs jail (4febe0991), Tier B virtio-vsock dirty-rect viewport server ADR-0037 (7610d73aa) with real QOI dirty-rect tiles over AF_UNIX FramePull (dec4c6ff4), AirgapLocal",
        local_cmd: "cargo test -p mn-vmm",
    },
    CrateProofAnchor {
        crate_name: "mn-attest",
        anchor_rel: "crates/mn-attest/src/lib.rs",
        gate: "MN-2.1",
        scope: "Native BLAKE3 MN-ATTEST-V1 quotes, quote_cache (2e11922), attest_token verifier (bfe456610), RFC 9052 cose_sign1 verifier (af4c3e840), SEV-SNP/TDX/CCA quote parser (0a299918f), DER X.509 chain verifier (947c1a176), SPAKE2+ enrollment transcript (fec989e38), BLAKE3 ratchet_session (41185f3a1), PagedKvPool, audit hash chain, SAS pairing, peer ratchet, EXT_TAG_MANDRH_ATTEST, SSI mesh placement router (3fece0e), K_comp keywrap (5729e8796), monotonic CRL registry (c5992a787), and RFC 9711 eat_claims verifier (cf8129d27)",
        local_cmd: "cargo test -p mn-attest",
    },
    CrateProofAnchor {
        crate_name: "mn-init",
        anchor_rel: "crates/mn-init/src/lib.rs",
        gate: "MN-1.1..MN-1.2",
        scope: "Zero-SSH PID-1 boot, native UKI planner, initrd_cpio verifier (6165ba8), cmdline_policy guard (70e225b40), sysctl_policy guard (8ff810277), UEFI secureboot_db verifier (98a971461), systemd-boot A/B assessment (c29ddd88f), UEFI GPT A/B verifier (0c678e3c9), OpenSSH SSHSIG verifier (eaa967491), PE32+ UKI Authenticode verifier (7a7d136e8), PCR 11 lock, TPM 2.0 event-log replay (93f0255f7), dm-integrity, dm-verity verifier (1d63d8f), STATE AEAD vault (e64de97), EROFS validator (5729e8796), lockfile, allowed_signers, flash seed, LUKS2 header verifier (cf8129d27), MN-1 live vacuum, TPM probe, swtpm PCR 11, host PRNG reseed, and Lima dm-integrity, and Substrate-K K0-K28 QEMU boot (W^X MMU, GICv2 IRQ, frame pool, EL0 sandbox, ASID domains, EL2 Stage-2, VMID isolation, trapped vMMIO/vIRQ, Stage-2 XN/WFI traps, virtual counter, EL2 cap check, EL2 W^X MMU, CNTHP preemption, cross-VM CapRing IPC, dual-core SMP EL2, nested S1+S2 MMU, HPFAR_EL2 trap, hardware GICv2 GICH/GICV vIRQ, three-level EL2->EL1->EL0 SVC #0x15 + VirtIO-MMIO v2 virtio-rng, VirtIO 1.2 split-virtqueue DMA + rogue-GPA guard, chained virtio-blk DMA, FDT v17 DTB handoff, PSCI 0.2, trapped PL011 vUART ANSI sanitization, VPIDR/TID3/vGICD SGI #5 (5df0662b8), hardware CNTV PPI 27 vTimer + Stage-2 RO fault + PSCI reset (12c437425), live ARM SMMUv3 IOMMU bring-up + 64-entry STE + CMDQ (0de25ac36), Lima dm-crypt + live swtpm NV counter (2f856c06c), MN-ASSURE-01..06 (f6d327369), PCIe ECAM Bus-0 scan (StreamID 8, BME=0) + SMMUv3 Stage-2 STE binding (VMID 1) + 4-command CMDQ sync (df3f70cfd), OS RandomState prng_reseed (fa1d47ee5), PCIe virtio-rng DMA + SMMUv3 F_TRANSLATION fault (3cb32a634), HOST_RPC_FLAG_EXT_TLV / HostStatusV2 / WorldForkV2 (8d39bc7d0), MN-ASSURE-04/05 M1 lockfile hardening + micro-core checks (6a6807a76), EL1 driver-VM PCIe passthrough + SMMUv3 DMA isolation + INTx vIRQ (d66455a17), driver-VM crash quarantine + SMMUv3 VMID rebind + hot restart DMA + CapRing entropy relay (107bbb40d), stacked Lima dm-crypt on dm-integrity STATE (ab28598f0), MN-ASSURE-02/03 M2 fork isolation + PagedKvPool bounds (eb43f167e), flake.nix + multi-arch OCI (616ee23af), Summit Vortex 3D tube shooter + Kata 25 (100 games, 100 katas, 6b45cfb19), cargo-binstall metadata (fafe35f83), 3D Foundry favicons + icon.jpg marks + foundry-hero backdrop (7908ccb45), K26 4 KiB L3 SMMUv3 DMA isolation + F_PERMISSION RO fault + kernel-text guard (6c4bda05b), K27 SMMUv3 EVENTQ SPI 106 preemption of rogue EL1 driver VM + live quarantine (88774b333), Summit Dig 3D subterranean tunneler + Kata 26 (104 games, 104 katas, fb351badf), K28 PCIe MSI-X via SMMUv3-remapped GICv2M doorbell + CMD_SYNC SPI 108 (7855dd1b4), MN-ASSURE-01/06 M3 quote-TLV guard + srx_assure_v1 chain + liveness (c7922a5b5), M1 check/minifier/deterministic gzip/immutable CSS/manifest v2 (869dcd742), and srx-brand check + 14-asset docs (54b2713be); Wave AU adds Summit Defend Kata 27 (108 games, 108 katas, d8ce29be4), K30 SMMUv3 Stage-1 CD IOVA translation + GERROR SPI 109 recovery (cc84dc063, 920fc6042), MN1 live STATE NV + unsigned UKI + audit liveness (03543fec3), pn-web zero-JS components (4043cbd9e), MN-ASSURE-06 liveness gate (dfb5ecb58), and legacy SVG cleanup (a38122472); Wave AV adds K31 SMMUv3 2-level STRTAB, TLBI_NH_VA revocation, and Stage-1 ASID switch (f831011b6), 0x0007 7 B TLV header and 8 pinned Sharbh binaries (d0b545f30), M2 locked nx.<sha12>.css (e5cde8f09), and M3 0 B JS Tier-1 script-src 'none' (2abfbb33c); Wave AW adds Summit Joust Kata 28 (112 games, 112 katas, c2f914886), M4 hero fold, light solid bg, header consolidation, and selector normalization (1876872d7), and measured Substrate-K K0-K31 receipts (c67689181, da94a14eb); Wave AX adds Summit Climb Kata 29 (116 games, 116 katas, 42acfecf9) and canonical 400/500/700 CSS font weights and inline code chips (8365b275f); Wave AY adds Summit Blitz Kata 30 (120 games, 120 katas, 65e74a909) and hides the light-mode forge-beam sliver while aligning public UI headings to Tantrh (b01e9fc37); Wave AZ adds Summit Slice Kata 31 (124 games, 124 katas, 62c04ceef) and mandrh flow manifest with srx-flow delegator (d630ae3e3); Wave BA adds Summit Burst Kata 32 (128 games, 128 katas, d9afa858c) and prebuilt tools-target hook routing (307ab9330); Wave BB adds Summit Dash Kata 33 (132 games, 132 katas, 2acf9a071); 977b10ecf..2acf9a071)",
        local_cmd: "cargo test -p mn-init",
    },
    CrateProofAnchor {
        crate_name: "mn-cli",
        anchor_rel: "crates/mn-cli/src/main.rs",
        gate: "MN-0..MN-3.1",
        scope: "Native operator CLI, mn --version and native release pipeline (d8eac2a), gate runner, UKI planner, mn rpc-sim, 7-op AF_UNIX rpc-call (67d61645e), stateful RPC fork/abort, mn proxy-check, mn tile-check, mn hw-probe, 26 practice katas, first-PR cookbook (79c15a8db), Summit Maze (75bb23b7f), Summit Cycle 56-game suite (c8d145522), Summit Roll 60-game suite (89f23b289), Summit Cross 64-game suite (e3546c36d), Summit Tank 68-game suite (81599c352), Summit Hop (55da3d645), Summit Invade (afdf05b96), Summit Bomber (9c21ca24a), Summit Meteor (844fa7ec8), Summit Missile (3036e7196), Summit Lander (6a179eebe), Summit Viper (8734e2af4), Summit Vortex (6b45cfb19), Summit Defend 108-game, 108-kata quartet parity (d8ce29be4), Summit Joust 112-game, 112-kata quartet parity (c2f914886), Summit Climb 116-game, 116-kata quartet parity (42acfecf9), Summit Blitz 120-game, 120-kata quartet parity (65e74a909), Summit Slice 124-game, 124-kata quartet parity (62c04ceef), Summit Burst 128-game, 128-kata quartet parity (d9afa858c), prebuilt tools-target hook routing (307ab9330), mandrh flow manifest and srx-flow delegator (d630ae3e3), canonical 400/500/700 CSS font weights and inline code chips (8365b275f), light-mode forge-beam polish and Tantrh UI heading sync (b01e9fc37), K30-K31 SMMUv3 Stage-1/2-level STRTAB (cc84dc063, f831011b6, da94a14eb), trunk worktree workflow (455a50f7b), and mn viewport-serve/viewport-call QOI FramePull (4145c36fa, dec4c6ff4)",
        local_cmd: "cargo test -p mn-cli",
    },
];

fn render_crate_proofs_table(repo_root: &Path) -> Result<String, SiteError> {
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
        "<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Crate</th><th>Source Anchor</th><th>Gate</th><th>Scope</th><th>Local Command</th></tr></thead><tbody>{rows}</tbody></table></div>"
    ))
}

/// Renders the build-verified workspace crate table and fails closed if any anchor is missing.
pub fn render_crate_proofs_section(repo_root: &Path) -> Result<String, SiteError> {
    let table = render_crate_proofs_table(repo_root)?;
    Ok(format!(
        "<section class=\"section\" aria-label=\"Workspace Crate Proofs\">\n\
<div class=\"section-head\"><div class=\"eyebrow\">BUILD-VERIFIED SOURCE ANCHORS</div><h2>Workspace Crate Matrix</h2><p class=\"muted\">Each row is verified against <code>Tantrh/mandrh</code> at site build time. Run the local command to execute tests.</p></div>\n\
{table}\n\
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

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn render_json_ld(
    canonical_origin: &str,
    route: &str,
    active_section: &str,
    version: &str,
    title: &str,
    description: &str,
    is_detail: bool,
) -> String {
    let url = format!("{canonical_origin}{route}");
    let app_id = format!("{canonical_origin}/#app");
    let ver_esc = json_escape(version);
    let desc_esc = json_escape(description);
    let title_esc = json_escape(title);
    let url_esc = json_escape(&url);
    let app_id_esc = json_escape(&app_id);
    let origin_esc = json_escape(&format!("{canonical_origin}/"));

    let mut graph = format!(
        "{{\"@type\":\"Organization\",\"@id\":\"https://tantrh.com/#org\",\"name\":\"Tantrh\",\"url\":\"https://tantrh.com/\",\"sameAs\":[\"https://github.com/Tantrh\",\"https://sharbh.dev/\",\"https://shulni.dev/\",\"https://prangri.dev/\",\"https://mandrh.dev/\"]}},\
{{\"@type\":\"SoftwareApplication\",\"@id\":\"{app_id_esc}\",\"name\":\"Mandrh\",\"applicationCategory\":\"DeveloperApplication\",\"operatingSystem\":\"Linux\",\"softwareVersion\":\"{ver_esc}\",\"license\":\"https://www.apache.org/licenses/LICENSE-2.0\",\"url\":\"{origin_esc}\",\"codeRepository\":\"https://github.com/Tantrh/mandrh\",\"publisher\":{{\"@id\":\"https://tantrh.com/#org\"}},\"description\":\"{desc_esc}\"}}"
    );

    if is_detail {
        let section_name = match active_section {
            "docs" => "Docs",
            "specs" => "Specs",
            "adr" => "ADRs",
            "learn" => "Learn",
            other => other,
        };
        let section_url = json_escape(&format!("{canonical_origin}/{active_section}/"));
        let _ = write!(
            &mut graph,
            ",{{\"@type\":\"TechArticle\",\"headline\":\"{title_esc}\",\"description\":\"{desc_esc}\",\"url\":\"{url_esc}\",\"mainEntityOfPage\":\"{url_esc}\",\"isPartOf\":{{\"@id\":\"{app_id_esc}\"}},\"publisher\":{{\"@id\":\"https://tantrh.com/#org\"}}}},\
{{\"@type\":\"BreadcrumbList\",\"itemListElement\":[{{\"@type\":\"ListItem\",\"position\":1,\"name\":\"Mandrh\",\"item\":\"{origin_esc}\"}},{{\"@type\":\"ListItem\",\"position\":2,\"name\":\"{}\",\"item\":\"{section_url}\"}},{{\"@type\":\"ListItem\",\"position\":3,\"name\":\"{title_esc}\",\"item\":\"{url_esc}\"}}]}}",
            json_escape(section_name),
        );
    }

    format!(
        "<script type=\"application/ld+json\">{{\"@context\":\"https://schema.org\",\"@graph\":[{graph}]}}</script>"
    )
}

fn is_detail_route(route: &str, active_section: &str) -> bool {
    let trimmed = route.trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
    parts.len() == 2
        && matches!(active_section, "docs" | "specs" | "adr" | "learn")
        && trimmed != "docs/search"
        && trimmed != "learn/katas"
}

fn is_dense_route(route: &str, active_section: &str) -> bool {
    matches!(
        active_section,
        "docs" | "tools" | "crates" | "waves" | "gates" | "reference" | "matrix"
    ) || [
        "/docs/",
        "/tools/",
        "/crates/",
        "/waves/",
        "/gates/",
        "/reference/",
        "/matrix/",
    ]
    .iter()
    .any(|prefix| route.starts_with(prefix))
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
    let canonical_origin = if matches!(opts.target, SiteTarget::GhPages) {
        "https://mandrh.dev"
    } else {
        opts.origin.trim_end_matches('/')
    };
    let canonical = format!("{canonical_origin}{route}");
    let og_slug = og::og_slug_for_section(active_section);
    let og_image = format!("{canonical_origin}/assets/og/{og_slug}.png");
    let is_detail = is_detail_route(route, active_section);
    let is_dense = is_dense_route(route, active_section);
    let body_tag = if is_dense {
        "<body class=\"page-dense\">"
    } else {
        "<body>"
    };
    let backdrop_html = if is_dense {
        ""
    } else {
        "<div class=\"page-backdrop\" aria-hidden=\"true\"></div>\n"
    };
    let og_type = if is_detail { "article" } else { "website" };
    let title_esc = html_escape(title);
    let desc_esc = html_escape(description);
    let og_alt_esc = html_escape(&format!("{title} — Mandrh Open Graph preview card"));
    let short_sha: String = opts.git_sha.chars().take(7).collect();
    let arrow_icon = icon("arrow-right");
    let sliders_icon = icon("sliders");
    let sun_icon = icon("sun");
    let sun_moon_icon = icon("sun-moon");
    let moon_icon = icon("moon");
    let eye_icon = icon("eye");
    let github_icon = icon("github");
    let css_hash = site_css_version_hash();
    let themes_hash = themes_css_version_hash();
    let nx_hash = nx_css_version_hash();
    let pal_radios = community_theme_radios();
    let pal_picker = community_theme_picker_block();
    let pal_mobile = community_theme_mobile_block();
    let nav_docs = nav_attr(active_section, "docs");
    let nav_specs = nav_attr(active_section, "specs");
    let nav_adr = nav_attr(active_section, "adr");
    let nav_gates = nav_attr(active_section, "gates");
    let nav_learn = nav_attr(active_section, "learn");
    let nav_play = nav_attr(active_section, "play");
    let nav_ref = nav_attr(active_section, "reference");
    let nav_brand = nav_attr(active_section, "brand");
    let json_ld = render_json_ld(
        canonical_origin,
        route,
        active_section,
        &data.version,
        title,
        description,
        is_detail,
    );
    let hero_preload = if route == "/" {
        format!(
            "\n<link rel=\"preload\" as=\"image\" href=\"{base}assets/brand/foundry-hero.jpg\" media=\"(prefers-color-scheme: dark)\">"
        )
    } else {
        String::new()
    };
    let mirror_meta = if matches!(opts.target, SiteTarget::GhPages) {
        format!(
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'\">\n<meta name=\"robots\" content=\"noindex,follow\">\n<link rel=\"canonical\" href=\"{canonical}\">"
        )
    } else {
        format!(
            "<meta name=\"robots\" content=\"index,follow,max-image-preview:large,max-snippet:-1\">\n<link rel=\"canonical\" href=\"{canonical}\">"
        )
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n\
<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
<title>{title_esc}</title>\n\
<meta name=\"description\" content=\"{desc_esc}\">\n\
<meta property=\"og:type\" content=\"{og_type}\">\n\
<meta property=\"og:locale\" content=\"en_US\">\n\
<meta property=\"og:site_name\" content=\"Mandrh\">\n\
<meta property=\"og:title\" content=\"{title_esc}\">\n\
<meta property=\"og:description\" content=\"{desc_esc}\">\n\
<meta property=\"og:url\" content=\"{canonical}\">\n\
<meta property=\"og:image\" content=\"{og_image}\">\n\
<meta property=\"og:image:alt\" content=\"{og_alt_esc}\">\n\
<meta property=\"og:image:width\" content=\"1200\">\n\
<meta property=\"og:image:height\" content=\"630\">\n\
<meta name=\"twitter:card\" content=\"summary_large_image\">\n\
<meta name=\"twitter:title\" content=\"{title_esc}\">\n\
<meta name=\"twitter:description\" content=\"{desc_esc}\">\n\
<meta name=\"twitter:image\" content=\"{og_image}\">\n\
{mirror_meta}\n\
<link rel=\"alternate\" type=\"application/rss+xml\" title=\"Mandrh Releases\" href=\"{base}rss.xml\">{hero_preload}\n\
<meta name=\"color-scheme\" content=\"light dark\">\n\
<meta name=\"theme-color\" media=\"(prefers-color-scheme: dark)\" content=\"#181021\">\n\
<meta name=\"theme-color\" media=\"(prefers-color-scheme: light)\" content=\"#FAF7F9\">\n\
<link rel=\"icon\" href=\"{base}favicon.ico\" sizes=\"32x32\">\n\
<link rel=\"icon\" type=\"image/png\" sizes=\"32x32\" href=\"{base}assets/favicon-32x32.png\">\n\
<link rel=\"apple-touch-icon\" sizes=\"180x180\" href=\"{base}assets/apple-touch-icon.png\">\n\
<link rel=\"stylesheet\" href=\"{base}assets/site.{css_hash}.css\">\n\
<link rel=\"stylesheet\" href=\"{base}assets/themes.{themes_hash}.css\">\n\
<link rel=\"stylesheet\" href=\"{base}assets/nx.{nx_hash}.css\">\n\
{json_ld}\n\
</head>\n{body_tag}\n\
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
<input class=\"sr-only\" type=\"checkbox\" id=\"mn-cvd\">\n\
{pal_radios}\
{backdrop_html}\
<a class=\"skip-link\" href=\"#content\">Skip to content</a>\n\
<header class=\"site-header\">\n<div class=\"header-inner\">\n\
<a class=\"brand-link\" href=\"{base}\"><img class=\"brand-mark\" src=\"{base}assets/brand/icon.jpg\" alt=\"\" width=\"30\" height=\"30\"><span>MANDRH</span><span class=\"status-pill status-pill--accent nav-pill-hide\">v{}</span></a>\n\
<nav class=\"nav-primary\" aria-label=\"Primary\">\n\
<a href=\"{base}docs/\"{nav_docs}>Docs</a>\n\
<a href=\"{base}specs/\"{nav_specs}>Specs</a>\n\
<a href=\"{base}gates/\"{nav_gates}>Gates</a>\n\
<a href=\"{base}learn/\"{nav_learn}>Learn</a>\n\
<a href=\"{base}play/\"{nav_play}>Play</a>\n\
</nav>\n\
<div class=\"nav-actions\">\n\
<div class=\"mode-switch\" role=\"group\" aria-label=\"Color mode\">\n\
<label class=\"mode-opt\" for=\"mn-theme-light\" title=\"Light mode\">{sun_icon}<span class=\"sr-only\">Light</span></label>\n\
<label class=\"mode-opt\" for=\"mn-theme-auto\" title=\"Follow system theme\">{sun_moon_icon}<span class=\"sr-only\">System</span></label>\n\
<label class=\"mode-opt\" for=\"mn-theme-dark\" title=\"Dark mode\">{moon_icon}<span class=\"sr-only\">Dark</span></label>\n\
</div>\n\
<button type=\"button\" class=\"appearance-trigger\" popovertarget=\"appearance-popover\" title=\"Appearance\" aria-label=\"Appearance\">{sliders_icon}<span class=\"appearance-trigger-dot\" aria-hidden=\"true\"></span><span class=\"sr-only\">Appearance</span></button>\n\
<a class=\"nav-icon-btn\" href=\"https://github.com/Tantrh/mandrh\" rel=\"noopener noreferrer\" aria-label=\"GitHub Repository\">{github_icon}</a>\n\
<button type=\"button\" class=\"mobile-menu-btn\" popovertarget=\"mobile-nav\" title=\"Menu\" aria-label=\"Open menu\"><svg class=\"icon\" width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.75\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M4 7h16M4 12h16M4 17h16\"/></svg><span class=\"sr-only\">Menu</span></button>\n\
</div>\n\
</div><div class=\"read-progress\" aria-hidden=\"true\"></div></header>\n\
<div id=\"appearance-popover\" class=\"appearance-popover\" popover=\"auto\" aria-label=\"Appearance\">\n\
<div class=\"pop-head\"><strong>Appearance</strong><button type=\"button\" class=\"pop-close\" popovertarget=\"appearance-popover\" popovertargetaction=\"hide\">Esc</button></div>\n\
<div class=\"pop-section-lbl\">Visual Style</div>\n\
<div class=\"morph-auto-row\">\n\
<label class=\"morph-auto-pill\" for=\"morph-auto\" title=\"Automatic visual style\">Auto</label>\n\
<span class=\"morph-auto-meta\">Active: <strong class=\"morph-trigger-val\"></strong></span>\n\
</div>\n\
<div class=\"morph-slider\" role=\"group\" aria-label=\"Visual style\">\n\
<span class=\"morph-thumb\" aria-hidden=\"true\"></span>\n\
<label class=\"morph-opt\" for=\"morph-f0\" title=\"Plain wireframe\">Wire</label>\n\
<label class=\"morph-opt\" for=\"morph-f1\" title=\"Solid panels\">Solid</label>\n\
<label class=\"morph-opt\" for=\"morph-f2\" title=\"Flat surfaces\">Flat</label>\n\
<label class=\"morph-opt\" for=\"morph-f3\" title=\"Balanced depth\">Bal</label>\n\
<label class=\"morph-opt\" for=\"morph-f4\" title=\"Layered glass\">Layer</label>\n\
<label class=\"morph-opt\" for=\"morph-f5\" title=\"Optical finish\">Opt</label>\n\
</div>\n\
<p class=\"morph-caption\">\n\
<span class=\"morph-cap morph-cap--auto\">Auto adapts to system motion, contrast, and display capabilities.</span>\n\
<span class=\"morph-cap morph-cap--f0\">Wireframe uses monospace text, sharp corners, dashed borders, and zero motion.</span>\n\
<span class=\"morph-cap morph-cap--f1\">Solid uses static recessed panels with zero backdrop blur.</span>\n\
<span class=\"morph-cap morph-cap--f2\">Flat uses calm solid surfaces, hairline borders, zero blur, and zero shadows.</span>\n\
<span class=\"morph-cap morph-cap--f3\">Balanced adds subtle depth and light header frosting with static borders.</span>\n\
<span class=\"morph-cap morph-cap--f4\">Layered adds border tint, frosted glass cards, and layered elevation.</span>\n\
<span class=\"morph-cap morph-cap--f5\">Optical enables deep frosted glass, specular rim highlights, and soft glow.</span>\n\
</p>\n\
<div class=\"pop-section-lbl\">Spacing Density</div>\n\
<div class=\"density-slider\" role=\"group\" aria-label=\"Spacing density\">\n\
<label class=\"density-opt\" for=\"density-compact\">Compact</label>\n\
<label class=\"density-opt\" for=\"density-normal\">Normal</label>\n\
<label class=\"density-opt\" for=\"density-comfortable\">Comfortable</label>\n\
</div>\n\
<div class=\"pop-section-lbl\">Color Vision</div>\n\
<label class=\"mobile-cvd-opt\" for=\"mn-cvd\" title=\"Color vision palette\" aria-label=\"Color vision palette\">{eye_icon}<span>Color Vision Palette</span><span class=\"sr-only\">Vision</span></label>\n\
{pal_picker}\
<p class=\"pop-note\">Pure CSS <code>:has()</code> controls. 0 B JS. Zero WASM. This page only.</p>\n\
<a class=\"morph-pop-link\" href=\"{base}showcase/\">Open Interactive Showcase {arrow_icon}</a>\n\
</div>\n\
<nav id=\"mobile-nav\" class=\"mobile-nav\" popover=\"auto\" aria-label=\"Mobile navigation\">\n\
<div class=\"pop-head\"><span>Navigation</span><button type=\"button\" class=\"pop-close\" popovertarget=\"mobile-nav\" popovertargetaction=\"hide\">Esc</button></div>\n\
<div class=\"mobile-nav-list\">\n\
<a href=\"{base}docs/\"{nav_docs}>Docs</a>\n\
<a href=\"{base}specs/\"{nav_specs}>Specs</a>\n\
<a href=\"{base}adr/\"{nav_adr}>ADRs</a>\n\
<a href=\"{base}gates/\"{nav_gates}>Gates</a>\n\
<a href=\"{base}learn/\"{nav_learn}>Learn</a>\n\
<a href=\"{base}play/\"{nav_play}>Play</a>\n\
<a href=\"{base}reference/\"{nav_ref}>Ref</a>\n\
<a href=\"{base}brand/\"{nav_brand}>Brand</a>\n\
<a href=\"https://github.com/Tantrh/mandrh\" rel=\"noopener noreferrer\">GitHub Source</a>\n\
</div>\n\
<div class=\"mobile-section-lbl\">Color Theme</div>\n\
<div class=\"mobile-mode-row\" role=\"group\" aria-label=\"Color mode\">\n\
<label class=\"mode-opt\" for=\"mn-theme-light\">{sun_icon}<span>Light</span></label>\n\
<label class=\"mode-opt\" for=\"mn-theme-auto\">{sun_moon_icon}<span>System</span></label>\n\
<label class=\"mode-opt\" for=\"mn-theme-dark\">{moon_icon}<span>Dark</span></label>\n\
</div>\n\
<label class=\"mobile-cvd-opt\" for=\"mn-cvd\">{eye_icon}<span>Color Vision Palette</span></label>\n\
<div class=\"mobile-section-lbl\">Visual Style</div>\n\
<div class=\"morph-auto-row\">\n\
<label class=\"morph-auto-pill\" for=\"morph-auto\" title=\"Automatic visual style\">Auto</label>\n\
<span class=\"morph-auto-meta\">Active: <strong class=\"morph-trigger-val\"></strong></span>\n\
</div>\n\
<div class=\"morph-slider\" role=\"group\" aria-label=\"Mobile visual style\">\n\
<span class=\"morph-thumb\" aria-hidden=\"true\"></span>\n\
<label class=\"morph-opt\" for=\"morph-f0\" title=\"Plain wireframe\">Wire</label>\n\
<label class=\"morph-opt\" for=\"morph-f1\" title=\"Solid panels\">Solid</label>\n\
<label class=\"morph-opt\" for=\"morph-f2\" title=\"Flat surfaces\">Flat</label>\n\
<label class=\"morph-opt\" for=\"morph-f3\" title=\"Balanced depth\">Bal</label>\n\
<label class=\"morph-opt\" for=\"morph-f4\" title=\"Layered glass\">Layer</label>\n\
<label class=\"morph-opt\" for=\"morph-f5\" title=\"Optical finish\">Opt</label>\n\
</div>\n\
<div class=\"mobile-section-lbl\">Spacing Density</div>\n\
<div class=\"density-slider\" role=\"group\" aria-label=\"Spacing density\">\n\
<label class=\"density-opt\" for=\"density-compact\">Compact</label>\n\
<label class=\"density-opt\" for=\"density-normal\">Normal</label>\n\
<label class=\"density-opt\" for=\"density-comfortable\">Comfortable</label>\n\
</div>\n\
{pal_mobile}\
</nav>\n\
<main id=\"content\" class=\"container\">\n{body_html}\n</main>\n\
<footer class=\"site-footer\">\n<div class=\"footer-inner-wrap\">\n\
<div class=\"footer-cols\">\n\
<div class=\"footer-col\"><h4>Platform</h4><ul>\
<li><a href=\"{base}\">Overview</a></li>\
<li><a href=\"{base}docs/\">Design Docs</a></li>\
<li><a href=\"{base}gates/\">Stop-Loss Gates</a></li>\
<li><a href=\"{base}reference/\">Ref &amp; Symbols</a></li>\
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
<div class=\"footer-col\"><h4>Tantrh</h4><ul>\
<li><a href=\"https://tantrh.com/\" rel=\"noopener noreferrer\">Built by Tantrh</a></li>\
<li><a href=\"https://tantrh.com/investors/\" rel=\"noopener noreferrer\">Investors</a></li>\
<li><a href=\"https://sharbh.dev/\" rel=\"noopener noreferrer\">Sharbh (ADE)</a></li>\
<li><a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">Shulni (Language)</a></li>\
<li><a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">Prangri (GUI Toolkit)</a></li>\
<li><a href=\"https://github.com/Tantrh/mandrh\" rel=\"noopener noreferrer\">GitHub Source</a></li>\
<li><a href=\"{base}rss.xml\">rss.xml</a></li>\
<li><a href=\"{base}llms.txt\">llms.txt</a></li>\
<li><a href=\"{base}build-manifest.json\">build-manifest.json</a></li>\
</ul></div>\n\
</div>\n\
<div class=\"footer-bottom\">\n\
<span><strong>MANDRH</strong> (MAHN-dr) &middot; Apache-2.0 &middot; Built by <a href=\"https://tantrh.com/\" rel=\"noopener noreferrer\">Tantrh</a></span>\n\
<span>0 B JS &middot; 0 B telemetry &middot; 0 B third-party JS &middot; v{} &middot; Commit <code>{}</code></span>\n\
</div>\n\
</div></footer>\n</body>\n</html>\n",
        html_escape(&data.version),
        html_escape(&data.version),
        html_escape(&short_sha),
    )
}

fn render_home(base: &str, data: &RepoData, crate_proofs_table: &str) -> String {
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
                native_label: "Sole Apache-2.0 native core",
                native_pct: 6,
                delta: "Zero GPL in core",
                tone: NxTone::Accent,
            },
        ],
        evidence_summary: Some("Source-build status at v0.0.1"),
        evidence_body: Some(
            "MN-0, MN-0.1, and MN-3.1 are measured native gates. MN-0.2, MN-0.3, MN-1.1..MN-1.3, and MN-2.1 are modelled: they pass on software stand-ins only. Hardware Firecracker UKI (MN-1), VFIO/SSI mesh (MN-2), and bare-metal Substrate-K (MN-3) publish target-hardware numbers only after running on hardware.",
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
                answer: "Mandrh keeps core repositories sole Apache-2.0 with zero GPL-2.0 kernel sources, proprietary firmware, or Python ukify/mkosi scripts. Operators assemble UKIs locally via mn-xtask recipes on Day 1.",
                open: false,
            },
            NxAccordionItem {
                question: "Does Track A Sharbh depend on Mandrh?",
                answer: "No. Dependency is strictly one-way (mandrh -> sharbh via sharbh-binaries.lock). Sharbh stays frozen at 44 workspace crates with zero Cargo edges to Mandrh.",
                open: false,
            },
            NxAccordionItem {
                question: "How is the Track B bare-metal hypervisor structured?",
                answer: "Substrate-K (MN-3) stays a zero-allocation native micro-core targeting Shulni and isolates Linux or FreeBSD driver VMs behind hardware IOMMU/VFIO boundaries.",
                open: false,
            },
        ],
    );

    let arrow_icon = icon("arrow-right");
    let book_icon = icon("book-open");
    let terminal_icon = icon("terminal");
    let ver = html_escape(&data.version);
    format!(
        "<section id=\"overview\" class=\"home-band hero-band\" data-band=\"1\" aria-label=\"Mandrh Overview\">\n\
<div class=\"hero-bg\" aria-hidden=\"true\"></div>\n\
<div class=\"hero-center\">\n\
<img class=\"hero-mark\" src=\"{base}assets/brand/icon.jpg\" alt=\"Mandrh 3D Foundry emblem\" width=\"56\" height=\"56\">\n\
<div class=\"hero-badge\"><span>MANDRH</span><span class=\"hero-sep\">&middot;</span><span>AGENTIC OS SUBSTRATE</span><span class=\"hero-sep\">&middot;</span><span>v{ver}</span></div>\n\
<h1 class=\"gradient-text\">Isolate agents in hardware-verified compartments.</h1>\n\
<p class=\"lead\">Mandrh (<code>MAHN-dr</code>) isolates agents in capability-verified compartments with zero ambient SSH, sealed speculative forks, and deterministic tooling.</p>\n\
<div class=\"btn-row\">\n\
<a class=\"btn btn-primary\" href=\"{base}docs/mandrh/\">{book_icon} Read Master Design {arrow_icon}</a>\n\
<a class=\"btn\" href=\"{base}learn/\">{terminal_icon} 5-Min Quickstart</a>\n\
</div>\n\
<div class=\"forge-beam\"><div class=\"stage-shell\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"hs\" id=\"hs-1\" checked>\n\
<input class=\"sr-only\" type=\"radio\" name=\"hs\" id=\"hs-2\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"hs\" id=\"hs-3\">\n\
<input class=\"sr-only\" type=\"radio\" name=\"hs\" id=\"hs-4\">\n\
<div class=\"stage-topbar\">\n\
<div class=\"stage-cli\" aria-label=\"Source build verification command\"><span class=\"cli-strip-label\">Verify</span><pre class=\"cli-cmd\"><code>cargo xtask mn0</code></pre></div>\n\
<div class=\"stage-tabs\" role=\"group\" aria-label=\"Mandrh substrate preview\">\n\
<label class=\"stage-tab\" for=\"hs-1\">12-Op ABI</label>\n\
<label class=\"stage-tab\" for=\"hs-2\">fork_world()</label>\n\
<label class=\"stage-tab\" for=\"hs-3\">Zero-SSH UKI</label>\n\
<label class=\"stage-tab\" for=\"hs-4\">Attestation</label>\n\
</div></div>\n\
<div class=\"stage-panes\">\n\
<div class=\"stage-pane stage-pane-1\"><pre><code>// mandrh:abi@0.1.0-preview — Two-ring transport-free micro-core\n\
op 0x01  attest_host(challenge_nonce)   -&gt; AttestQuote\n\
op 0x04  fork_world(base_oid, cap_mask) -&gt; BranchHandle\n\
op 0x07  seal_cap(handle, scope_digest) -&gt; SealedCap\n\
op 0x0C  apply_intent_patch(winner_oid) -&gt; CommitReceipt</code></pre></div>\n\
<div class=\"stage-pane stage-pane-2\"><pre><code>// Speculative execution membrane (ADR-0002)\n\
let branch = fork_world(base_oid, CAPS_READONLY | CAPS_SCRATCH);\n\
// Hardware VMGenID + PRNG reseed barrier runs before guest resumes.\n\
// Losing branches stay sealed and drop cleanly with zero side effects.\n\
replay_intent_patch(winner.patch, expected_base_oid)?;</code></pre></div>\n\
<div class=\"stage-pane stage-pane-3\"><pre><code>// Hardened Linux UKI boot &amp; fail-closed rollback (ADR-0003)\n\
uki.lock_tpm_pcr11(BootOutcome::Any);   // locks on pass and fail\n\
storage.bind_dm_crypt_integrity(nv_ctr); // anti-rollback NV counter\n\
slot_b.rollback_sqlite_vacuum_into()?;   // zero ambient SSH surface</code></pre></div>\n\
<div class=\"stage-pane stage-pane-4\"><pre><code>// MN-ATTEST-V1 channel-bound attestation token\n\
suite:   ML-DSA-65 + Ed25519 hybrid signature\n\
binding: TLS exporter nonce + guest measurement digest\n\
verify:  cargo xtask gates check &amp;&amp; cargo xtask uki-check</code></pre></div>\n\
</div>\n\
<p class=\"stage-note\">Spec + Build-Verified &middot; v{ver} Pre-GA &middot; Zero-JS snapshot from repository root.</p>\n\
</div></div>\n\
</div>\n\
<p class=\"hero-lanes\"><strong>Inspect:</strong> <a href=\"{base}specs/abi/\">12-Op ABI</a> &middot; <a href=\"{base}gates/\">Stop-Loss Gates</a> &middot; <a href=\"{base}play/studio/\">Live Studio</a> &middot; <a href=\"{base}play/\">3D Flagship Arcade</a> &middot; <a href=\"https://github.com/Tantrh/mandrh\" rel=\"noopener noreferrer\">GitHub Source</a></p>\n\
<div class=\"telemetry-rail\"><div class=\"rail-grid\">\n\
<div class=\"rail-cell\"><span class=\"rail-num\">12 Ops</span><span class=\"rail-lbl\">Two-Ring ABI</span></div>\n\
<div class=\"rail-cell\"><span class=\"rail-num\">0 SSH</span><span class=\"rail-lbl\">Ambient Surface</span></div>\n\
<div class=\"rail-cell\"><span class=\"rail-num\">4 Games</span><span class=\"rail-lbl\">3D WebGL2 Flagships</span></div>\n\
<div class=\"rail-cell\"><span class=\"rail-num\">Zero-GC</span><span class=\"rail-lbl\">Native Systems Core</span></div>\n\
<div class=\"rail-cell\"><span class=\"rail-num\">0 B WASM</span><span class=\"rail-lbl\">Default Portal</span></div>\n\
<div class=\"rail-cell\"><span class=\"rail-num\">Apache-2.0</span><span class=\"rail-lbl\">Zero Royalties</span></div>\n\
</div></div>\n\
</section>\n\
<section id=\"story-lifecycle\" class=\"home-band section chapter-reveal\" data-band=\"2\" aria-label=\"Execution Lifecycle\">\n\
<div class=\"chapter-stack\">\n\
<div class=\"story-grid\">\n\
<div class=\"story-visual\">{stepper}</div>\n\
<div class=\"story-narrative\">\n\
<div class=\"eyebrow\">CHAPTER 02 &middot; ZERO-JS TRACE</div>\n\
<h2>From Attested Host to Verified IntentPatch</h2>\n\
<p class=\"muted\">Trace each turn across four strict capability steps. Mandrh binds hardware identity before it opens a guest branch and discards losing forks with zero side effects.</p>\n\
<details class=\"proof-receipt\">\n\
<summary>Receipt: Two-Ring ABI &amp; Branch Membrane</summary>\n\
<div class=\"proof-receipt-body\">\n\
<p>Offline verifier crates check the 12-op ABI and Tier A/B fork policies via <code>cargo xtask mn0</code>.</p>\n\
<div class=\"proof-receipt-links\">\n\
<a href=\"{base}specs/abi/\">/specs/abi/ &rarr;</a>\n\
<a href=\"{base}adr/0001-two-ring-abi/\">/adr/0001/ &rarr;</a>\n\
<a href=\"{base}adr/0002-fork-world-membrane/\">/adr/0002/ &rarr;</a>\n\
</div></div></details>\n\
</div></div>\n\
<div><div class=\"section-head\"><div class=\"eyebrow\">ONE-WAY FLOW</div><h3>Tantrh Isolation Pipeline</h3></div>{flow}</div>\n\
</div></section>\n\
<section id=\"story-boundaries\" class=\"home-band section chapter-reveal\" data-band=\"3\" aria-label=\"Architecture Pillars\">\n\
<div class=\"story-grid story-grid--rev\">\n\
<div class=\"story-visual\">{bento}</div>\n\
<div class=\"story-narrative\">\n\
<div class=\"eyebrow\">CHAPTER 03 &middot; HARDENED BOUNDARIES</div>\n\
<h2>Four Substrate Invariants</h2>\n\
<p class=\"muted\">Each boundary isolates failure before untrusted agent actions reach host storage, network interfaces, or fleet credentials.</p>\n\
<details class=\"proof-receipt\">\n\
<summary>Receipt: UKI Hardening &amp; Attestation Specs</summary>\n\
<div class=\"proof-receipt-body\">\n\
<p>PCR 11 locks on both success and failure boot paths. Channel-bound attestation rejects tier downgrades.</p>\n\
<div class=\"proof-receipt-links\">\n\
<a href=\"{base}docs/mandrh/\">/docs/mandrh/ &rarr;</a>\n\
<a href=\"{base}specs/uki/\">/specs/uki/ &rarr;</a>\n\
<a href=\"{base}specs/mesh/\">/specs/mesh/ &rarr;</a>\n\
<a href=\"{base}adr/0003-uki-hardening-and-legal/\">/adr/0003/ &rarr;</a>\n\
</div></div></details>\n\
</div></div></section>\n\
<section id=\"evidence\" class=\"home-band section chapter-reveal\" data-band=\"4\" aria-label=\"Evidence Summary\">\n\
<div class=\"section-head\"><div class=\"eyebrow\">CHAPTER 04 &middot; SECURITY POSTURE</div><h2>Mandrh vs. Traditional Agent Hosts</h2></div>\n\
{compare}\n\
<details class=\"proof-receipt\">\n\
<summary>Build-Verified: Workspace Crate Matrix (6 Source Anchors)</summary>\n\
<div class=\"proof-receipt-body\">\n\
<p>Each row is checked against <code>Tantrh/mandrh</code> at site build time. Run the local command in your checkout to reproduce tests.</p>\n\
{crate_proofs_table}\n\
<div class=\"proof-receipt-links\">\n\
<a href=\"{base}gates/\">/gates/ Stop-Loss Gates &rarr;</a>\n\
<a href=\"{base}specs/\">/specs/ All Specs &rarr;</a>\n\
<a href=\"{base}adr/\">/adr/ All ADRs &rarr;</a>\n\
<a href=\"{base}docs/\">/docs/ Design Docs &rarr;</a>\n\
</div></div></details>\n\
</section>\n\
<section id=\"quickstart\" class=\"home-band section chapter-reveal\" data-band=\"5\" aria-label=\"Quickstart, Ecosystem, and FAQ\">\n\
<div class=\"quickstart-band\">\n\
<div class=\"quickstart-copy\">\n\
<div class=\"eyebrow\">CHAPTER 05 &middot; QUICKSTART</div>\n\
<h3>Verify MN-0 Locally</h3>\n\
<p class=\"muted\">Run offline checks inside the repository root with zero Docker or SSH setup.</p>\n\
</div>\n\
<div class=\"cli-strip\" aria-label=\"Quickstart verification command\">\n\
<span class=\"cli-strip-label\">Select command</span>\n\
<pre class=\"cli-cmd\"><code>cargo xtask mn0</code></pre>\n\
<span class=\"cli-note\">Run inside repository root.</span>\n\
</div>\n\
</div>\n\
<div class=\"section-head\"><div class=\"eyebrow\">TANTRH ECOSYSTEM</div><h2>Independent Repositories, One Boundary</h2></div>\n\
<div class=\"grid-4\">\n\
<a class=\"card-link\" href=\"https://sharbh.dev/\" rel=\"noopener noreferrer\"><div><div class=\"eyebrow\">ACT-1 &middot; sr / srx</div><h3>Sharbh</h3><p class=\"muted\">Five monotonic native layers with CoW worktrees, secret-injecting srx-proxy, Cedar policies, and instant /undo rollback.</p></div><span class=\"card-foot\">sharbh.dev &rarr;</span></a>\n\
<a class=\"card-link\" href=\"https://shulni.dev/\" rel=\"noopener noreferrer\"><div><div class=\"eyebrow\">ACT-2 &middot; sn / .sn</div><h3>Shulni</h3><p class=\"muted\">Explicit effects, lexical arenas, Stage 2 self-host, opaque secrets, and contracts compiling to ISO C11 and WASI 0.3.</p></div><span class=\"card-foot\">shulni.dev &rarr;</span></a>\n\
<a class=\"card-link\" href=\"https://prangri.dev/\" rel=\"noopener noreferrer\"><div><div class=\"eyebrow\">ACT-2 &middot; pn</div><h3>Prangri</h3><p class=\"muted\">F0&ndash;F5 Optical adaptive fidelity, 48-state CVD contrast audits, and Safety Capsules behind StranglerSeam.</p></div><span class=\"card-foot\">prangri.dev &rarr;</span></a>\n\
<div class=\"card\"><div><div class=\"eyebrow\">ACT-2 &middot; mn</div><h3>Mandrh</h3><p class=\"muted\">12-op capability ABI, sealed fork_world(), zero-SSH hardened Linux UKI, and channel-bound MN-ATTEST-V1 attestation.</p></div><span class=\"card-foot\">mandrh.dev (current)</span></div>\n\
</div>\n\
<div class=\"section-head\"><div class=\"eyebrow\">TECHNICAL FAQ</div><h2>Boundaries and Legal Posture</h2></div>\n\
{faq}\n</section>\n",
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
            "<div class=\"swatch-card\"><div class=\"swatch-chip\"><svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 180 54\" preserveAspectRatio=\"none\" role=\"img\" aria-label=\"{hex_esc}\"><rect width=\"180\" height=\"54\" fill=\"{hex_esc}\"/></svg></div><div class=\"swatch-meta\"><strong>{}</strong><span>{hex_esc}</span></div></div>",
            html_escape(&s.token),
        );
    }
    out
}

fn render_showcase(base: &str) -> String {
    let arrow_icon = icon("arrow-right");
    format!(
        "<div class=\"section-head\"><div class=\"eyebrow\">ADAPTIVE FIDELITY &middot; F0&ndash;F5 OPTICAL</div><h1>Morph Fidelity Showcase</h1><p class=\"lead\">Test all six pure-visual fidelity tiers across the Three-Zone Optical Graph. Zone-0 safety surfaces stay opaque at every tier.</p></div>\n\
<div class=\"showcase-bar\" role=\"group\" aria-label=\"Showcase fidelity rail\">\n\
<label class=\"morph-auto-btn\" for=\"morph-auto\">AUTO</label>\n\
<div class=\"pop-seg pop-seg--6\" role=\"group\" aria-label=\"Fidelity profile\">\n\
<label class=\"morph-opt\" for=\"morph-f0\">F0</label>\n\
<label class=\"morph-opt\" for=\"morph-f1\">F1</label>\n\
<label class=\"morph-opt\" for=\"morph-f2\">F2</label>\n\
<label class=\"morph-opt\" for=\"morph-f3\">F3</label>\n\
<label class=\"morph-opt\" for=\"morph-f4\">F4</label>\n\
<label class=\"morph-opt\" for=\"morph-f5\">F5</label>\n\
</div>\n</div>\n\
<section class=\"section\" aria-label=\"Three-Zone Optical Graph\">\n\
<div class=\"showcase-stage\">\n\
<div class=\"showcase-zones\">\n\
<article class=\"zone-card zone-2-demo\">\n\
<div class=\"eyebrow\">ZONE 2 &middot; AMBIENT CHROME</div>\n\
<h3>Backdrop &amp; Shell Glass</h3>\n\
<p class=\"muted\">Navigation, popovers, and ambient framing accept full Alpenglow Rose glass tint, blur, and specular glow in F4 and F5.</p>\n\
<div class=\"card-foot\">Blur + saturate enabled</div>\n\
</article>\n\
<article class=\"zone-card zone-1-demo\">\n\
<div class=\"eyebrow\">ZONE 1 &middot; WORKING PANELS</div>\n\
<h3>Cards &amp; Inspection Surfaces</h3>\n\
<p class=\"muted\">Readable surfaces shift corner radius from 0 px (F0) to 14 px (F4/F5) while keeping high text contrast over dark or light rose ground.</p>\n\
<div class=\"card-foot\">Contrast-guarded translucency</div>\n\
</article>\n\
<article class=\"zone-card zone-0-demo\">\n\
<div class=\"eyebrow\">ZONE 0 &middot; SEALED SAFETY</div>\n\
<h3>Opaque Critical Floor</h3>\n\
<p class=\"muted\">Attestation failures, capability denials, and break-glass prompts stay 100% opaque with zero blur across every profile from F0 through F5.</p>\n\
<div class=\"zone-swatches\">\n\
<span class=\"zone-swatch zone-swatch--white\">#FFFFFF</span>\n\
<span class=\"zone-swatch zone-swatch--magenta\">#FF00FF</span>\n\
</div>\n\
</article>\n\
</div>\n</div>\n</section>\n\
<section class=\"section\" aria-label=\"Variable Refresh Rate Cadence\">\n\
<div class=\"section-head\"><div class=\"eyebrow\">VRR PACING TARGETS</div><h2>Display Refresh Tiers (60 Hz&ndash;540 Hz)</h2></div>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Refresh Rate</th><th>Frame Budget</th><th>Typical Hardware</th><th>Default Profile</th></tr></thead><tbody>\
<tr><td><strong>60 Hz</strong></td><td><code>16.67 ms</code></td><td>Standard laptop / remote stream</td><td>F2&ndash;F3</td></tr>\
<tr><td><strong>120 Hz</strong></td><td><code>8.33 ms</code></td><td>ProMotion / OLED workstation</td><td>F4</td></tr>\
<tr><td><strong>144 Hz</strong></td><td><code>6.94 ms</code></td><td>Desktop IPS gaming display</td><td>F4</td></tr>\
<tr><td><strong>240 Hz</strong></td><td><code>4.17 ms</code></td><td>High-refresh OLED / mini-LED</td><td>F5 Optical</td></tr>\
<tr><td><strong>360 Hz</strong></td><td><code>2.78 ms</code></td><td>Esports fast-IPS / QD-OLED</td><td>F5 Optical</td></tr>\
<tr><td><strong>540 Hz</strong></td><td><code>1.85 ms</code></td><td>Ultra-high-refresh TN / OLED</td><td>F5 Optical</td></tr>\
</tbody></table></div>\n\
<div class=\"btn-row\">\n\
<a class=\"btn btn-primary\" href=\"{base}docs/\">Read Design Docs {arrow_icon}</a>\n\
<a class=\"btn\" href=\"{base}gates/\">Inspect Stop-Loss Gates</a>\n\
</div>\n</section>\n"
    )
}

fn render_brand(base: &str, data: &RepoData) -> String {
    let dl_icon = icon("download");
    let dark = render_swatches(&data.dark_swatches);
    let light = render_swatches(&data.light_swatches);
    let mut wp_cards = String::new();
    let mut wp_rows = String::new();
    for wp in &data.wallpapers {
        let file_esc = html_escape(&wp.filename);
        let label_esc = html_escape(&wp.label);
        let dev_esc = html_escape(&wp.device);
        let res_esc = html_escape(&wp.resolution);
        let media_cls = if wp.device == "Mobile" {
            "mn-wp-media mn-wp-media--mobile"
        } else if wp.device == "Ultrawide" {
            "mn-wp-media mn-wp-media--ultrawide"
        } else {
            "mn-wp-media"
        };
        let _ = writeln!(
            wp_cards,
            "<figure class=\"gallery-card mn-wp-card\"><div class=\"{media_cls}\"><span class=\"wp-badge\">{dev_esc} &middot; {res_esc}</span><img src=\"{base}assets/wallpapers/{file_esc}\" alt=\"Mandrh {label_esc} wallpaper ({res_esc})\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>{label_esc}</span><a class=\"btn-link\" href=\"{base}assets/wallpapers/{file_esc}\" download=\"{file_esc}\">{dl_icon} Download</a></figcaption></figure>"
        );
        let _ = writeln!(
            wp_rows,
            "<tr><td>{dev_esc}</td><td><code>{res_esc}</code></td><td>{label_esc}</td><td><a href=\"{base}assets/wallpapers/{file_esc}\" download=\"{file_esc}\">Download JPG</a></td></tr>"
        );
    }
    format!(
        "<div class=\"section-head\"><div class=\"eyebrow\">ALPENGLOW ROSE &middot; 345&deg; OKLCH</div><h1>Mandrh Brand &amp; Tokens</h1><p class=\"lead\">Snow-clad sunrise peak palette anchored in <code>Padmaraga</code> (lotus-ruby sunrise hue, 345&deg;) and <code>Sphatika</code> (snow-crystal) under sole Apache-2.0 geometric SVG masters.</p></div>\n\
<div class=\"press-strip\" aria-label=\"Press Identity Strip\">\n\
<div class=\"press-item\"><span class=\"press-lbl\">Pronunciation</span><span class=\"press-val\">MAHN-dr &middot; /&#712;m&#593;&#720;ndr/</span></div>\n\
<div class=\"press-item\"><span class=\"press-lbl\">Palette Anchor</span><span class=\"press-val\">Alpenglow Rose (345&deg;)</span></div>\n\
<div class=\"press-item\"><span class=\"press-lbl\">Zone-2 Gem Pair</span><span class=\"press-val\">Padmaraga + Sphatika</span></div>\n\
<div class=\"press-item\"><span class=\"press-lbl\">Core License</span><span class=\"press-val\">Apache-2.0 (DCO-only)</span></div>\n\
</div>\n\
<section class=\"section\" id=\"social-preview\"><h2>Social Preview Card (Register A)</h2>\n\
<p class=\"muted\">Locked 3D Foundry 1280&times;640 GitHub and Open Graph social preview registered in <code>brand/manifest.yaml</code> with zero text baked into wallpapers.</p>\n\
<figure class=\"gallery-card\"><div class=\"social-preview-stage\"><img src=\"{base}assets/social-preview.png\" alt=\"Mandrh 3D Foundry 1280x640 social preview card\" width=\"1280\" height=\"640\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>social-preview.png (1280&times;640)</span><a class=\"btn-link\" href=\"{base}assets/social-preview.png\" download=\"mandrh-social-preview.png\">{dl_icon} Download PNG</a></figcaption></figure>\n\
</section>\n\
<section class=\"section\" id=\"foundry-kit\"><h2>3D Foundry Masters &amp; App Icons</h2>\n\
<p class=\"muted\">Mount Mandara obsidian and frosted snow-crystal sculpture with rose crystal core, upright crescent moon, and coiled serpent on <code>#181021</code>. Icons derive directly from <code>brand/assets/foundry-hero.jpg</code> via <code>srx-brand</code>.</p>\n\
<div class=\"grid-3\">\n\
<figure class=\"gallery-card\"><div class=\"social-preview-stage\"><img src=\"{base}assets/brand/foundry-hero.jpg\" alt=\"Mandrh 3D Foundry hero sculpture\" width=\"1344\" height=\"756\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Foundry Hero (1344&times;756)</span><a class=\"btn-link\" href=\"{base}assets/brand/foundry-hero.jpg\" download=\"mandrh-foundry-hero.jpg\">{dl_icon} Download JPG</a></figcaption></figure>\n\
<figure class=\"gallery-card\"><div class=\"lockup-stage lockup-stage--dark\"><img src=\"{base}assets/brand/icon.jpg\" alt=\"Mandrh 3D Foundry square app icon\" width=\"256\" height=\"256\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>App Icon (512&times;512)</span><a class=\"btn-link\" href=\"{base}assets/brand/icon.jpg\" download=\"mandrh-icon.jpg\">{dl_icon} Download JPG</a></figcaption></figure>\n\
<figure class=\"gallery-card\"><div class=\"lockup-stage lockup-stage--dark\"><img src=\"{base}assets/brand/avatar-mark-512.png\" alt=\"Mandrh 3D Foundry squircle social avatar\" width=\"256\" height=\"256\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Social Avatar (512&times;512)</span><a class=\"btn-link\" href=\"{base}assets/brand/avatar-mark-512.png\" download=\"mandrh-avatar-512.png\">{dl_icon} Download PNG</a></figcaption></figure>\n\
</div></section>\n\
<section class=\"section\"><h2>Geometric Marks &amp; Lockups</h2>\n\
<div class=\"grid-2\">\n\
<div class=\"card\"><div class=\"lockup-stage lockup-stage--dark\"><img src=\"{base}assets/mark.svg\" alt=\"Mandrh color mark\" width=\"112\" height=\"112\"></div><div class=\"card-foot\"><span>mark.svg</span> &middot; <a href=\"{base}assets/mark.svg\" download=\"mandrh-mark.svg\">Download SVG</a></div></div>\n\
<div class=\"card\"><div class=\"lockup-stage lockup-stage--light\"><img src=\"{base}assets/mono.svg\" alt=\"Mandrh monochrome mark\" width=\"112\" height=\"112\"></div><div class=\"card-foot\"><span>mono.svg</span> &middot; <a href=\"{base}assets/mono.svg\" download=\"mandrh-mono.svg\">Download SVG</a></div></div>\n\
<div class=\"card\"><div class=\"lockup-stage lockup-stage--dark\"><img src=\"{base}assets/lockup-dark.svg\" alt=\"Mandrh dark horizontal lockup\" width=\"360\" height=\"88\"></div><div class=\"card-foot\"><span>lockup-dark.svg</span> &middot; <a href=\"{base}assets/lockup-dark.svg\" download=\"mandrh-lockup-dark.svg\">Download SVG</a></div></div>\n\
<div class=\"card\"><div class=\"lockup-stage lockup-stage--light\"><img src=\"{base}assets/lockup-light.svg\" alt=\"Mandrh light horizontal lockup\" width=\"360\" height=\"88\"></div><div class=\"card-foot\"><span>lockup-light.svg</span> &middot; <a href=\"{base}assets/lockup-light.svg\" download=\"mandrh-lockup-light.svg\">Download SVG</a></div></div>\n\
</div></section>\n\
<section class=\"section\" id=\"print-pack\"><h2>Print &amp; Sticker Vector Pack</h2>\n\
<p class=\"muted\">Print-flattened Register A vector masters with solid opaque fills (zero gradients) for personal laptop stickers and free non-profit meetups under <a href=\"https://github.com/Tantrh/mandrh/blob/main/TRADEMARKS.md\" rel=\"noopener noreferrer\">TRADEMARKS.md</a>.</p>\n\
<div class=\"grid-3 print-pack-grid\">\n\
<figure class=\"gallery-card\"><div class=\"print-media print-media--dark\"><img src=\"{base}assets/print/mark-dark.svg\" alt=\"Mandrh dark-substrate print mark\" width=\"256\" height=\"256\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Dark Substrate Mark</span><a class=\"btn-link\" href=\"{base}assets/print/mark-dark.svg\" download=\"mandrh-mark-dark.svg\">{dl_icon} Download SVG</a></figcaption></figure>\n\
<figure class=\"gallery-card\"><div class=\"print-media print-media--light\"><img src=\"{base}assets/print/mark-light.svg\" alt=\"Mandrh light-substrate print mark\" width=\"256\" height=\"256\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Light Substrate Mark</span><a class=\"btn-link\" href=\"{base}assets/print/mark-light.svg\" download=\"mandrh-mark-light.svg\">{dl_icon} Download SVG</a></figcaption></figure>\n\
<figure class=\"gallery-card\"><div class=\"print-media print-media--dark\"><img src=\"{base}assets/print/sticker-diecut.svg\" alt=\"Mandrh die-cut sticker artwork with bleed and cut contour\" width=\"300\" height=\"300\" loading=\"lazy\"></div><figcaption class=\"gallery-label\"><span>Die-Cut Sticker</span><a class=\"btn-link\" href=\"{base}assets/print/sticker-diecut.svg\" download=\"mandrh-sticker-diecut.svg\">{dl_icon} Download SVG</a></figcaption></figure>\n\
</div></section>\n\
<section class=\"section\" id=\"wallpapers\"><h2>Wallpapers (Desktop, Ultrawide &amp; Mobile)</h2>\n\
<p class=\"muted\">Alpenglow Rose alpine wallpapers rendered deterministically with ordered Bayer dithering, zero text, and zero watermarks. Scroll horizontally to browse.</p>\n\
<div class=\"mn-wp-carousel\" role=\"region\" aria-label=\"Mandrh wallpaper carousel\" tabindex=\"0\">\n{wp_cards}</div>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Device</th><th>Resolution</th><th>Artwork</th><th>Download</th></tr></thead><tbody>\n{wp_rows}</tbody></table></div>\n\
</section>\n\
<section class=\"section\"><h2>Typography &amp; Sharbh Nerd Font Suite</h2>\n\
<p class=\"muted\"><code>mandrh.dev</code> serves self-hosted, subsetted <code>Apache-2.0</code> WOFF 1.0 webfonts built automatically from <code>Tantrh/sharbh</code> (<code>0 B</code> font binaries in Git, <code>font-src 'self'</code>). Body prose promotes <code>&quot;Sharbh Nerd Font&quot;</code> via <code>--mn-font-sans</code>, while code blocks and diagnostics promote <code>&quot;Sharbh Mono Nerd Font&quot;</code> and <code>&quot;Sharbh Symbols Nerd Font&quot;</code> via <code>--mn-font-mono</code>.</p>\n\
<p><a class=\"btn btn-primary\" href=\"https://sharbh.dev/fonts/\" rel=\"noopener noreferrer\">Open Sharbh Live Font Specimen</a></p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>CSS Token</th><th>Family Stack</th><th>License</th><th>Role</th></tr></thead><tbody>\n\
<tr><td><code>--mn-font-mono</code></td><td><code>&quot;Sharbh Mono Nerd Font&quot;, &quot;Sharbh Symbols Nerd Font&quot;, ui-monospace</code></td><td><code>Apache-2.0</code></td><td>Code blocks, ABI listings, telemetry, and PUA icons</td></tr>\n\
<tr><td><code>--mn-font-sans</code></td><td><code>&quot;Sharbh Nerd Font&quot;, &quot;SF Pro Display&quot;, system-ui</code></td><td><code>Apache-2.0</code></td><td>Documentation prose and editorial UI</td></tr>\n\
</tbody></table></div></section>\n\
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

fn render_tantrh_cross_links() -> &'static str {
    "<section id=\"tantrh-portals\" class=\"section\">\n\
<h2>Tantrh Reference and Search Portals</h2>\n\
<ul>\n\
<li><a href=\"https://sharbh.dev/reference/\" rel=\"noopener noreferrer\">Sharbh Reference</a> &middot; <a href=\"https://sharbh.dev/docs/search/\" rel=\"noopener noreferrer\">Sharbh Search</a></li>\n\
<li><a href=\"https://shulni.dev/reference/\" rel=\"noopener noreferrer\">Shulni Reference</a> &middot; <a href=\"https://shulni.dev/docs/search/\" rel=\"noopener noreferrer\">Shulni Search</a></li>\n\
<li><a href=\"https://prangri.dev/reference/\" rel=\"noopener noreferrer\">Prangri Reference</a> &middot; <a href=\"https://prangri.dev/docs/search/\" rel=\"noopener noreferrer\">Prangri Search</a></li>\n\
</ul>\n\
</section>\n"
}

fn render_learn_hub(base: &str, data: &RepoData) -> String {
    let kata_count = data.katas.len();
    let mut role_cards = String::new();
    for doc in &data.learn_docs {
        role_cards.push_str(&format!(
            "<a class=\"card\" href=\"{base}learn/{}/\"><div class=\"eyebrow\">GUIDE</div><h3>{}</h3><p class=\"muted\">{}</p></a>\n",
            html_escape(&doc.slug),
            html_escape(&doc.title),
            html_escape(&doc.summary),
        ));
    }
    format!(
        "<div class=\"section-head\"><div class=\"eyebrow\">FIVE-MINUTE ONBOARDING &middot; TANTRH</div><h1>Learn Mandrh</h1><p class=\"lead\">Run <code>mn doctor --json</code> and <code>mn sim --json</code> offline, practice {kata_count} local <code>rustc_test</code> katas, or open a DCO pull request.</p></div>\n\
<section class=\"section\"><h2>Three Entry Doors</h2>\n\
<div class=\"grid-2\">\n\
<a class=\"card\" href=\"{base}learn/quickstart/\"><div class=\"eyebrow\">DOOR 1 &middot; FIRST RUN</div><h3>Five-Minute Quickstart</h3><p class=\"muted\">Run offline MN-0 smoke checks locally with zero Docker or SSH setup.</p></a>\n\
<a class=\"card\" href=\"{base}learn/katas/\"><div class=\"eyebrow\">DOOR 2 &middot; PRACTICE</div><h3>Onboarding Katas</h3><p class=\"muted\">Complete {kata_count} rustc_test katas in gitignored .srx/learn-scratch/ (not an OS sandbox).</p></a>\n\
<a class=\"card\" href=\"{base}play/\"><div class=\"eyebrow\">INTERACTIVE LABS</div><h3>Drills &amp; Compartment Studio</h3><p class=\"muted\">Nine 3D flagship games, six 3D OS arcade games, six zero-JS invariant drills, and the live #![no_std] WASM Compartment Studio.</p></a>\n\
<a class=\"card\" href=\"https://github.com/Tantrh/mandrh/blob/main/CONTRIBUTING.md\" rel=\"noopener noreferrer\"><div class=\"eyebrow\">DOOR 3 &middot; CONTRIBUTE</div><h3>Fork &amp; DCO Policy</h3><p class=\"muted\">Open a standard fork PR with git commit -s and optional fork SSH signing.</p></a>\n\
<a class=\"card\" href=\"https://github.com/Tantrh/mandrh/blob/main/.agents/doors/onboard.md\" rel=\"noopener noreferrer\"><div class=\"eyebrow\">AI DOOR</div><h3>/onboard Front-Door</h3><p class=\"muted\">Read-only tour of Mandrh crates, quickstart, and local katas.</p></a>\n\
</div></section>\n\
<section class=\"section\"><h2>Handbooks, Cookbooks &amp; Recovery</h2>\n\
<div class=\"grid-2\">\n{role_cards}</div></section>\n\
<section class=\"section\"><h2>Tantrh Learning Portals</h2>\n\
<p class=\"muted\"><a href=\"https://sharbh.dev/learn/\" rel=\"noopener noreferrer\">Sharbh Learn</a> &middot; <a href=\"https://shulni.dev/learn/\" rel=\"noopener noreferrer\">Shulni Learn</a> &middot; <a href=\"https://prangri.dev/learn/\" rel=\"noopener noreferrer\">Prangri Learn</a></p></section>\n"
    )
}

fn render_learn_katas(base: &str, data: &RepoData) -> String {
    let mut s = String::from(
        "<!--email_off-->\n<div class=\"section-head\"><div class=\"eyebrow\">OFFLINE PRACTICE &middot; RUSTC_TEST</div><h1>Mandrh Onboarding Katas</h1><p class=\"lead\">Practice Mandrh invariants with <code>cargo xtask learn</code>. Edits stay inside gitignored <code>.srx/learn-scratch/&lt;id&gt;/</code> to keep <code>git status</code> clean (not an OS security sandbox).</p></div>\n\
<pre><code>cargo xtask learn list\ncargo xtask learn next\ncargo xtask learn check --all</code></pre>\n\
<div class=\"table-scroll\"><table><thead><tr><th>Kata</th><th>Track</th><th>Verifier</th><th>Expected Fail</th><th>Summary &amp; Hint</th><th>Commands</th></tr></thead><tbody>\n",
    );
    for k in &data.katas {
        let _ = writeln!(
            s,
            "<tr id=\"kata-{}\"><td><code>{}</code><br>{}</td><td>{}<br><span class=\"muted\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td>{}<br><span class=\"muted\">Hint: {}</span></td><td><code>cargo xtask learn start {}</code><br><code>cargo xtask learn check {}</code></td></tr>",
            html_escape(&k.id),
            html_escape(&k.id),
            html_escape(&k.title),
            html_escape(&k.track),
            html_escape(&k.difficulty),
            html_escape(&k.verifier),
            html_escape(&k.expected_fail_signature),
            html_escape(&k.summary),
            html_escape(&k.hint),
            html_escape(&k.id),
            html_escape(&k.id),
        );
    }
    s.push_str(&format!(
        "</tbody></table></div>\n<p class=\"muted\">Return to <a href=\"{base}learn/\">Learn Mandrh</a> or explore sibling 3D Labs: <a href=\"https://sharbh.dev/learn/play/\" rel=\"noopener noreferrer\">Sharbh</a> &middot; <a href=\"https://shulni.dev/learn/\" rel=\"noopener noreferrer\">Shulni</a> &middot; <a href=\"https://prangri.dev/play/\" rel=\"noopener noreferrer\">Prangri</a>.</p>\n<!--/email_off-->\n"
    ));
    s
}

struct DrillSpec {
    id: &'static str,
    eyebrow: &'static str,
    title: &'static str,
    prompt: &'static str,
    options: [(&'static str, bool); 3],
    explain: &'static str,
    kata_href: &'static str,
    kata_label: &'static str,
}

const OS_DRILLS: &[DrillSpec] = &[
    DrillSpec {
        id: "pcr11",
        eyebrow: "DRILL 1 &middot; MN-1.1",
        title: "PCR-11: RATCHET",
        prompt: "STATE mount fails inside initramfs. What must happen to TPM PCR 11 and srxd startup?",
        options: [
            (
                "Skip PCR 11 extend so recovery can re-measure later.",
                false,
            ),
            (
                "Extend PCR11_LOCK_SEPARATOR, lock PCR 11, enter RecoveryLocked, and block srxd.",
                true,
            ),
            ("Start srxd in read-only mode with PCR 11 unlocked.", false),
        ],
        explain: "Unconditional locking prevents an unverified root from starting srxd or extending PCR 11 after a mount fault.",
        kata_href: "learn/katas/#kata-01-pcr11-ratchet",
        kata_label: "Kata 01: pcr11-ratchet",
    },
    DrillSpec {
        id: "quote",
        eyebrow: "DRILL 2 &middot; MN-2.1",
        title: "QUOTE: CUCKOO",
        prompt: "A peer forwards a valid hardware quote minted for another TLS session nonce. How does mn-attest react?",
        options: [
            (
                "Reject with AttestError::BindingMismatch in constant time.",
                true,
            ),
            ("Accept if the peer certificate chain is valid.", false),
            ("Downgrade min_hw_tier to MeasuredBoot and warn.", false),
        ],
        explain: "BLAKE3(\"MN-ATTEST-V1\" || nonce || node_id || tls_exporter_key) stops Cuckoo relay attacks across sessions.",
        kata_href: "learn/katas/#kata-02-quote-binding",
        kata_label: "Kata 02: quote-binding",
    },
    DrillSpec {
        id: "budget",
        eyebrow: "DRILL 3 &middot; MN-0.2 / MN-0.3",
        title: "BUDGET: 16GIB",
        prompt: "A speculative guest requests 9 concurrent branches and 512 MiB pixman compositor RAM. What happens?",
        options: [
            ("Throttle FPS to 5 and allow 9 branches.", false),
            (
                "Reject both: laptop cap allows <= 4 branches and pixman caps RAM at 256 MiB.",
                true,
            ),
            ("Fall back silently to llvmpipe software rendering.", false),
        ],
        explain: "Hard BranchBudget and PixmanWaylandCaps fail closed with use_llvmpipe = false and idle_fps = 0.",
        kata_href: "learn/katas/#kata-03-branch-budget",
        kata_label: "Kata 03: branch-budget",
    },
    DrillSpec {
        id: "iommu",
        eyebrow: "DRILL 4 &middot; MN-3.1",
        title: "IOMMU: RING0",
        prompt: "Two unprivileged drivers request overlapping DMA windows in Substrate-K. What enforces isolation?",
        options: [
            (
                "Ring-0 rejects overlapping [base, end) ranges and privileged driver requests.",
                true,
            ),
            ("Drivers share one identity-mapped DMA pool.", false),
            (
                "The second driver overwrites the first driver mapping.",
                false,
            ),
        ],
        explain: "Disjoint non-empty IOMMU windows keep crashing or malicious drivers quarantined from peer memory.",
        kata_href: "learn/katas/#kata-04-ring0-iommu",
        kata_label: "Kata 04: ring0-iommu",
    },
    DrillSpec {
        id: "cap",
        eyebrow: "DRILL 5 &middot; MN-0.1",
        title: "CAP: ATTENUATE",
        prompt: "A parent holds a read-only capability handle. What rights can CapGrant delegate to a child?",
        options: [
            (
                "Full read/write rights if the child runs in a microVM.",
                false,
            ),
            (
                "A strict subset only; capability attenuation never widens rights.",
                true,
            ),
            (
                "Any rights listed in an untrusted repository config.",
                false,
            ),
        ],
        explain: "mn-abi-v1 enforces monotonic capability attenuation across all 12 transport-free Ring-0 ops.",
        kata_href: "specs/abi/",
        kata_label: "Spec: Two-Ring ABI",
    },
    DrillSpec {
        id: "fork",
        eyebrow: "DRILL 6 &middot; MN-0.2",
        title: "FORK: RESEED",
        prompt: "A Firecracker VM snapshots and forks into two speculative branches. What runs before IntentEmit?",
        options: [
            (
                "ForkQuiesce followed by RngReseed so clones never share PRNG state.",
                true,
            ),
            ("Direct network egress replay from both branches.", false),
            ("Immediate ClockRead without sealing the branch.", false),
        ],
        explain: "AirgapLocal seals speculative branches and mandates RNG reseed before emitting declarative IntentPatch records.",
        kata_href: "learn/cookbook-mn0/",
        kata_label: "Cookbook: MN-0",
    },
];

struct ArcadeGameSpec {
    id: u32,
    slug: &'static str,
    title: &'static str,
    gate: &'static str,
    tagline: &'static str,
    rule: &'static str,
    drill_idx: usize,
    kata_href: &'static str,
    kata_label: &'static str,
}

const ARCADE_GAMES: &[ArcadeGameSpec] = &[
    ArcadeGameSpec {
        id: 1,
        slug: "ratchet",
        title: "PCR-11: RATCHET",
        gate: "MN-1.1",
        tagline: "Extend and lock TPM PCR 11 on every mount fault before srxd wakes.",
        rule: "Deny/Lock [1/F] mount faults, Allow [2/P] clean extends, Cap [3/E] recovery requests.",
        drill_idx: 0,
        kata_href: "learn/katas/#kata-01-pcr11-ratchet",
        kata_label: "Kata 01: pcr11-ratchet",
    },
    ArcadeGameSpec {
        id: 2,
        slug: "cuckoo",
        title: "QUOTE: CUCKOO",
        gate: "MN-2.1",
        tagline: "Block relayed attestation quotes mismatched to nonce, node ID, and TLS key.",
        rule: "Deny/Lock [1/F] Cuckoo relays, Allow [2/P] bound quotes, Cap [3/E] tier probes.",
        drill_idx: 1,
        kata_href: "learn/katas/#kata-02-quote-binding",
        kata_label: "Kata 02: quote-binding",
    },
    ArcadeGameSpec {
        id: 3,
        slug: "budget",
        title: "BUDGET: 16GIB",
        gate: "MN-0.2 / MN-0.3",
        tagline: "Defend the 16 GiB host cap: <= 4 branches and <= 256 MiB pixman RAM.",
        rule: "Deny/Lock [1/F] llvmpipe/OOM requests, Allow [2/P] in-cap forks, Cap [3/E] burst frames.",
        drill_idx: 2,
        kata_href: "learn/katas/#kata-03-branch-budget",
        kata_label: "Kata 03: branch-budget",
    },
    ArcadeGameSpec {
        id: 4,
        slug: "iommu",
        title: "IOMMU: RING0",
        gate: "MN-3.1",
        tagline: "Enforce disjoint DMA windows and quarantine faulting Ring-0 drivers.",
        rule: "Deny/Lock [1/F] overlapping DMA, Allow [2/P] disjoint ranges, Cap [3/E] restarting drivers.",
        drill_idx: 3,
        kata_href: "learn/katas/#kata-04-ring0-iommu",
        kata_label: "Kata 04: ring0-iommu",
    },
    ArcadeGameSpec {
        id: 5,
        slug: "cap",
        title: "CAP: ATTENUATE",
        gate: "MN-0.1",
        tagline: "Preserve monotonic capability attenuation across all 12 mn-abi-v1 ops.",
        rule: "Deny/Lock [1/F] widening grants, Allow [2/P] strict subsets, Cap [3/E] delegated handles.",
        drill_idx: 4,
        kata_href: "specs/abi/",
        kata_label: "Spec: Two-Ring ABI",
    },
    ArcadeGameSpec {
        id: 6,
        slug: "fork",
        title: "FORK: RESEED",
        gate: "MN-0.2",
        tagline: "Quiesce and reseed PRNG state before any speculative branch emits intents.",
        rule: "Deny/Lock [1/F] live egress, Allow [2/P] reseeded intents, Cap [3/E] unmerged branches.",
        drill_idx: 5,
        kata_href: "learn/cookbook-mn0/",
        kata_label: "Cookbook: MN-0",
    },
];

fn render_arcade_game_page(
    base: &str,
    game: &ArcadeGameSpec,
    arcade_script: Option<&str>,
) -> String {
    let drill = &OS_DRILLS[game.drill_idx];
    let mut siblings = String::new();
    for g in ARCADE_GAMES {
        if g.slug == game.slug {
            continue;
        }
        let _ = write!(
            siblings,
            "<a class=\"btn\" href=\"{base}play/{}/\">{}</a> ",
            g.slug,
            html_escape(g.title)
        );
    }
    let script_html = match arcade_script {
        Some(tag) => format!("\n{tag}\n"),
        None => format!(
            "\n<p class=\"muted\">Zero-JS mirror mode: open <a href=\"https://mandrh.dev/play/{}/\" rel=\"noopener noreferrer\">mandrh.dev/play/{}/</a> for the live WebGL2 game, or use the Classic drill below.</p>\n",
            game.slug, game.slug
        ),
    };
    let mut drill_opts = String::new();
    for (idx, (label, ok)) in drill.options.iter().enumerate() {
        let id = format!("cls-{}-{idx}", game.slug);
        let name = format!("cls-{}", game.slug);
        let ans = if *ok { "ok" } else { "bad" };
        let _ = writeln!(
            drill_opts,
            "<input class=\"sr-only\" type=\"radio\" name=\"{name}\" id=\"{id}\" data-answer=\"{ans}\"><label class=\"drill-opt\" for=\"{id}\" data-for=\"{ans}\">{}</label>",
            html_escape(label)
        );
    }
    format!(
        "<!--email_off-->\n<p class=\"breadcrumb\"><a href=\"{base}\">Home</a> / <a href=\"{base}play/\">Play</a> / {}</p>\n\
<div class=\"section-head\"><div class=\"eyebrow\">3D WEBGL2 &middot; {} &middot; SRI-PINNED WASM</div><h1>{}</h1><p class=\"lead\">{}</p></div>\n\
<section class=\"section\"><div id=\"arcade-stage\" class=\"card arcade-stage\">\n\
<div class=\"arcade-hud\">\
<div class=\"arcade-stat\"><span>Wave</span><strong id=\"arcade-wave\">1</strong></div>\
<div class=\"arcade-stat\"><span>HP</span><strong id=\"arcade-hp\">100</strong></div>\
<div class=\"arcade-stat\"><span>Score</span><strong id=\"arcade-score\">0</strong></div>\
<div class=\"arcade-stat\"><span>Focus</span><strong id=\"arcade-focus\">100</strong></div>\
<div class=\"arcade-stat\"><span>Streak</span><strong id=\"arcade-streak\">0</strong></div>\
<div class=\"arcade-stat\"><span>Mult</span><strong id=\"arcade-mult\">1x</strong></div>\
<div class=\"arcade-stat\"><span>Grade</span><strong id=\"arcade-grade\">C</strong></div>\
</div>\n\
<div class=\"arcade-canvas-wrap\"><canvas id=\"arcade-canvas\" class=\"arcade-canvas\" width=\"960\" height=\"540\" aria-label=\"{} 3D WebGL2 arena\"></canvas></div>\n\
<div id=\"arcade-status\" class=\"nx-studio-banner\" data-state=\"accent\">{}</div>\n\
<p class=\"muted\">Invariant: <code id=\"arcade-rule\">{}</code> &middot; Keys: A/D or Arrows, 1/F Deny, 2/P Allow, 3/E Cap, Space Focus, X X-Ray, M Mute, R Restart.</p>\n\
<div class=\"arcade-controls\">\
<button type=\"button\" class=\"btn\" data-act=\"1\">&larr; Left</button>\
<button type=\"button\" class=\"btn\" data-act=\"2\">Right &rarr;</button>\
<button type=\"button\" class=\"btn btn-primary\" data-act=\"4\">1 Deny/Lock</button>\
<button type=\"button\" class=\"btn\" data-act=\"8\">2 Allow/Bless</button>\
<button type=\"button\" class=\"btn\" data-act=\"16\">3 Cap/Isolate</button>\
<button type=\"button\" class=\"btn\" data-act=\"32\">Focus</button>\
<button type=\"button\" id=\"arcade-xray\" class=\"btn\">X-Ray</button>\
<button type=\"button\" id=\"arcade-mute\" class=\"btn\">Mute</button>\
<button type=\"button\" id=\"arcade-cvd\" class=\"btn\" aria-pressed=\"false\">CVD</button>\
<button type=\"button\" id=\"arcade-classic\" class=\"btn\">Classic Drill</button>\
<button type=\"button\" id=\"arcade-restart\" class=\"btn\">Restart</button>\
<button type=\"button\" id=\"arcade-copy\" class=\"btn\">Copy Summary</button>\
</div>\n\
<div class=\"arcade-classic\"><article class=\"card drill-card\"><div class=\"eyebrow\">CLASSIC ZERO-JS FALLBACK</div><h3>{}</h3><p>{}</p><div class=\"drill-opts\">{drill_opts}</div><div class=\"drill-fb drill-fb--ok\"><strong>Verified.</strong> {}</div><div class=\"drill-fb drill-fb--bad\"><strong>Fail-closed mismatch.</strong> {}</div></article></div>\n\
<p class=\"muted\">Under the hood: <a href=\"{base}{}\">{}</a> &middot; <a href=\"{base}play/studio/\">Live Compartment Studio</a></p>\n\
</div></section>\n\
<section class=\"section\"><h2>More Mandrh 3D Arcade Games</h2><p>{siblings}</p></section>{script_html}<!--/email_off-->\n",
        html_escape(game.title),
        html_escape(game.gate),
        html_escape(game.title),
        html_escape(game.tagline),
        html_escape(game.title),
        html_escape(game.rule),
        html_escape(game.rule),
        html_escape(drill.title),
        html_escape(drill.prompt),
        html_escape(drill.explain),
        html_escape(drill.explain),
        game.kata_href,
        html_escape(game.kata_label),
    )
}

fn render_tantrh_flagship_directory(base: &str) -> String {
    format!(
        "<p class=\"muted\"><strong>Runner:</strong> <a href=\"https://sharbh.dev/learn/play/metro/\" rel=\"noopener noreferrer\">Metro Rail (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/forge/\" rel=\"noopener noreferrer\">Forge Runner (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/skyrail/\" rel=\"noopener noreferrer\">Skyrail (Prangri)</a> &middot; <a href=\"{base}play/ridge/\">Summit Ridge (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Match-3:</strong> <a href=\"https://sharbh.dev/learn/play/vault/\" rel=\"noopener noreferrer\">Obsidian Vault (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/crucible/\" rel=\"noopener noreferrer\">Crucible Match (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prism/\" rel=\"noopener noreferrer\">Prism Match (Prangri)</a> &middot; <a href=\"{base}play/vault/\">Summit Vault (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Brick-Breaker:</strong> <a href=\"https://sharbh.dev/learn/play/breaker/\" rel=\"noopener noreferrer\">Vault Breaker (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/anvil/\" rel=\"noopener noreferrer\">Anvil Breaker (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/shatter/\" rel=\"noopener noreferrer\">Prism Shatter (Prangri)</a> &middot; <a href=\"{base}play/breaker/\">Summit Breaker (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Tower Defense:</strong> <a href=\"https://sharbh.dev/learn/play/bastion/\" rel=\"noopener noreferrer\">Cyber Bastion (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/citadel/\" rel=\"noopener noreferrer\">Alloy Citadel (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/beacon/\" rel=\"noopener noreferrer\">Prism Beacon (Prangri)</a> &middot; <a href=\"{base}play/summit/\">Summit Bastion (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Pinball:</strong> <a href=\"https://sharbh.dev/learn/play/pinball/\" rel=\"noopener noreferrer\">Cyber Pinball (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/piston/\" rel=\"noopener noreferrer\">Forge Piston (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/ricochet/\" rel=\"noopener noreferrer\">Prism Ricochet (Prangri)</a> &middot; <a href=\"{base}play/latch/\">Summit Latch (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Drift Racer:</strong> <a href=\"https://sharbh.dev/learn/play/drift/\" rel=\"noopener noreferrer\">Cyber Drift (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/turbo/\" rel=\"noopener noreferrer\">Forge Turbo (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/apex/\" rel=\"noopener noreferrer\">Prism Apex (Prangri)</a> &middot; <a href=\"{base}play/vector/\">Summit Vector (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Space Rail-Shooter:</strong> <a href=\"https://sharbh.dev/learn/play/vanguard/\" rel=\"noopener noreferrer\">Cyber Vanguard (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/starforge/\" rel=\"noopener noreferrer\">Forge Nova (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/pulsar/\" rel=\"noopener noreferrer\">Prism Pulsar (Prangri)</a> &middot; <a href=\"{base}play/sentinel/\">Summit Sentinel (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Mini-Golf:</strong> <a href=\"https://sharbh.dev/learn/play/green/\" rel=\"noopener noreferrer\">Cyber Green (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagputt/\" rel=\"noopener noreferrer\">Forge Putt (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismputt/\" rel=\"noopener noreferrer\">Prism Putt (Prangri)</a> &middot; <a href=\"{base}play/green/\">Summit Green (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Billiards:</strong> <a href=\"https://sharbh.dev/learn/play/billiards/\" rel=\"noopener noreferrer\">Cyber Cue (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagcue/\" rel=\"noopener noreferrer\">Forge Cue (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismcue/\" rel=\"noopener noreferrer\">Prism Cue (Prangri)</a> &middot; <a href=\"{base}play/cue/\">Summit Cue (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Bowling:</strong> <a href=\"https://sharbh.dev/learn/play/bowling/\" rel=\"noopener noreferrer\">Cyber Bowl (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagbowl/\" rel=\"noopener noreferrer\">Forge Bowl (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismbowl/\" rel=\"noopener noreferrer\">Prism Bowl (Prangri)</a> &middot; <a href=\"{base}play/bowl/\">Summit Bowl (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Air Hockey:</strong> <a href=\"https://sharbh.dev/learn/play/hockey/\" rel=\"noopener noreferrer\">Cyber Rink (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slaghockey/\" rel=\"noopener noreferrer\">Forge Rink (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismrink/\" rel=\"noopener noreferrer\">Prism Rink (Prangri)</a> &middot; <a href=\"{base}play/rink/\">Summit Rink (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Block-Stacker:</strong> <a href=\"https://sharbh.dev/learn/play/stack/\" rel=\"noopener noreferrer\">Cyber Stack (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagstack/\" rel=\"noopener noreferrer\">Forge Stack (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismstack/\" rel=\"noopener noreferrer\">Prism Stack (Prangri)</a> &middot; <a href=\"{base}play/stack/\">Summit Stack (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Neon Maze:</strong> <a href=\"https://sharbh.dev/learn/play/maze/\" rel=\"noopener noreferrer\">Cyber Maze (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagmaze/\" rel=\"noopener noreferrer\">Forge Maze (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismmaze/\" rel=\"noopener noreferrer\">Prism Maze (Prangri)</a> &middot; <a href=\"{base}play/maze/\">Summit Maze (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Light-Cycles:</strong> <a href=\"https://sharbh.dev/learn/play/cycle/\" rel=\"noopener noreferrer\">Cyber Cycle (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagcycle/\" rel=\"noopener noreferrer\">Forge Cycle (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismcycle/\" rel=\"noopener noreferrer\">Prism Cycle (Prangri)</a> &middot; <a href=\"{base}play/cycle/\">Summit Cycle (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Marble Sky-Run:</strong> <a href=\"https://sharbh.dev/learn/play/roll/\" rel=\"noopener noreferrer\">Cyber Roll (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagroll/\" rel=\"noopener noreferrer\">Forge Roll (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismroll/\" rel=\"noopener noreferrer\">Prism Roll (Prangri)</a> &middot; <a href=\"{base}play/roll/\">Summit Roll (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Neon Lane-Hopper:</strong> <a href=\"https://sharbh.dev/learn/play/cross/\" rel=\"noopener noreferrer\">Cyber Cross (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagcross/\" rel=\"noopener noreferrer\">Forge Cross (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismcross/\" rel=\"noopener noreferrer\">Prism Cross (Prangri)</a> &middot; <a href=\"{base}play/cross/\">Summit Cross (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Tank Arena:</strong> <a href=\"https://sharbh.dev/learn/play/tank/\" rel=\"noopener noreferrer\">Cyber Tank (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagtank/\" rel=\"noopener noreferrer\">Forge Tank (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismtank/\" rel=\"noopener noreferrer\">Prism Tank (Prangri)</a> &middot; <a href=\"{base}play/tank/\">Summit Tank (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Iso-Pyramid:</strong> <a href=\"https://sharbh.dev/learn/play/hop/\" rel=\"noopener noreferrer\">Cyber Hop (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slaghop/\" rel=\"noopener noreferrer\">Forge Hop (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismhop/\" rel=\"noopener noreferrer\">Prism Hop (Prangri)</a> &middot; <a href=\"{base}play/hop/\">Summit Hop (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Formation Invaders:</strong> <a href=\"https://sharbh.dev/learn/play/invade/\" rel=\"noopener noreferrer\">Cyber Invade (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slaginvade/\" rel=\"noopener noreferrer\">Forge Invade (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prisminvade/\" rel=\"noopener noreferrer\">Prism Invade (Prangri)</a> &middot; <a href=\"{base}play/invade/\">Summit Invade (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Grid Bomber:</strong> <a href=\"https://sharbh.dev/learn/play/bomber/\" rel=\"noopener noreferrer\">Cyber Bomber (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagbomber/\" rel=\"noopener noreferrer\">Forge Bomber (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismbomber/\" rel=\"noopener noreferrer\">Prism Bomber (Prangri)</a> &middot; <a href=\"{base}play/bomber/\">Summit Bomber (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Vector Meteor Field:</strong> <a href=\"https://sharbh.dev/learn/play/meteor/\" rel=\"noopener noreferrer\">Cyber Meteor (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagmeteor/\" rel=\"noopener noreferrer\">Forge Meteor (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismmeteor/\" rel=\"noopener noreferrer\">Prism Meteor (Prangri)</a> &middot; <a href=\"{base}play/meteor/\">Summit Meteor (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Missile Defense:</strong> <a href=\"https://sharbh.dev/learn/play/missile/\" rel=\"noopener noreferrer\">Cyber Missile (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagmissile/\" rel=\"noopener noreferrer\">Forge Missile (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismmissile/\" rel=\"noopener noreferrer\">Prism Missile (Prangri)</a> &middot; <a href=\"{base}play/missile/\">Summit Missile (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Lunar Lander:</strong> <a href=\"https://sharbh.dev/learn/play/lander/\" rel=\"noopener noreferrer\">Cyber Lander (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slaglander/\" rel=\"noopener noreferrer\">Forge Lander (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismlander/\" rel=\"noopener noreferrer\">Prism Lander (Prangri)</a> &middot; <a href=\"{base}play/lander/\">Summit Lander (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Fungal Viper:</strong> <a href=\"https://sharbh.dev/learn/play/viper/\" rel=\"noopener noreferrer\">Cyber Viper (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagviper/\" rel=\"noopener noreferrer\">Forge Viper (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismviper/\" rel=\"noopener noreferrer\">Prism Viper (Prangri)</a> &middot; <a href=\"{base}play/viper/\">Summit Viper (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Web Vortex:</strong> <a href=\"https://sharbh.dev/learn/play/vortex/\" rel=\"noopener noreferrer\">Cyber Vortex (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagvortex/\" rel=\"noopener noreferrer\">Forge Vortex (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismvortex/\" rel=\"noopener noreferrer\">Prism Vortex (Prangri)</a> &middot; <a href=\"{base}play/vortex/\">Summit Vortex (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Subterranean Dig:</strong> <a href=\"https://sharbh.dev/learn/play/dig/\" rel=\"noopener noreferrer\">Cyber Dig (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagdig/\" rel=\"noopener noreferrer\">Forge Dig (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismdig/\" rel=\"noopener noreferrer\">Prism Dig (Prangri)</a> &middot; <a href=\"{base}play/dig/\">Summit Dig (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Horizon Defender:</strong> <a href=\"https://sharbh.dev/learn/play/defend/\" rel=\"noopener noreferrer\">Cyber Defend (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagdefend/\" rel=\"noopener noreferrer\">Forge Defend (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismdefend/\" rel=\"noopener noreferrer\">Prism Defend (Prangri)</a> &middot; <a href=\"{base}play/defend/\">Summit Defend (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Sky Joust:</strong> <a href=\"https://sharbh.dev/learn/play/joust/\" rel=\"noopener noreferrer\">Cyber Joust (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagjoust/\" rel=\"noopener noreferrer\">Forge Joust (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismjoust/\" rel=\"noopener noreferrer\">Prism Joust (Prangri)</a> &middot; <a href=\"{base}play/joust/\">Summit Joust (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Girder Climb:</strong> <a href=\"https://sharbh.dev/learn/play/climb/\" rel=\"noopener noreferrer\">Cyber Climb (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagclimb/\" rel=\"noopener noreferrer\">Forge Climb (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismclimb/\" rel=\"noopener noreferrer\">Prism Climb (Prangri)</a> &middot; <a href=\"{base}play/climb/\">Summit Climb (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Arena Blitz:</strong> <a href=\"https://sharbh.dev/learn/play/blitz/\" rel=\"noopener noreferrer\">Cyber Blitz (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagblitz/\" rel=\"noopener noreferrer\">Forge Blitz (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismblitz/\" rel=\"noopener noreferrer\">Prism Blitz (Prangri)</a> &middot; <a href=\"{base}play/blitz/\">Summit Blitz (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Territory Slice:</strong> <a href=\"https://sharbh.dev/learn/play/slice/\" rel=\"noopener noreferrer\">Cyber Slice (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagslice/\" rel=\"noopener noreferrer\">Forge Slice (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismslice/\" rel=\"noopener noreferrer\">Prism Slice (Prangri)</a> &middot; <a href=\"{base}play/slice/\">Summit Slice (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Orb Burst:</strong> <a href=\"https://sharbh.dev/learn/play/burst/\" rel=\"noopener noreferrer\">Cyber Burst (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagburst/\" rel=\"noopener noreferrer\">Forge Burst (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismburst/\" rel=\"noopener noreferrer\">Prism Burst (Prangri)</a> &middot; <a href=\"{base}play/burst/\">Summit Burst (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Gem Dash:</strong> <a href=\"https://sharbh.dev/learn/play/dash/\" rel=\"noopener noreferrer\">Cyber Dash (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagdash/\" rel=\"noopener noreferrer\">Forge Dash (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismdash/\" rel=\"noopener noreferrer\">Prism Dash (Prangri)</a> &middot; <a href=\"{base}play/dash/\">Summit Dash (Mandrh)</a></p>\n\
<p class=\"muted\"><strong>Ice Slide:</strong> <a href=\"https://sharbh.dev/learn/play/slide/\" rel=\"noopener noreferrer\">Cyber Slide (Sharbh)</a> &middot; <a href=\"https://shulni.dev/learn/slagslide/\" rel=\"noopener noreferrer\">Forge Slide (Shulni)</a> &middot; <a href=\"https://prangri.dev/play/prismslide/\" rel=\"noopener noreferrer\">Prism Slide (Prangri)</a> &middot; <a href=\"{base}play/slide/\">Summit Slide (Mandrh)</a></p>"
    )
}

fn render_flagship_page(
    base: &str,
    game: &mn_flagship::FlagshipMeta,
    flagship_script: Option<&str>,
) -> String {
    let drill = &OS_DRILLS[game.drill_idx.min(OS_DRILLS.len() - 1)];
    let script_html = match flagship_script {
        Some(tag) => format!("\n{tag}\n"),
        None => format!(
            "\n<p class=\"muted\">Zero-JS mirror mode: open <a href=\"https://mandrh.dev/play/{}/\" rel=\"noopener noreferrer\">mandrh.dev/play/{}/</a> for the live 3D flagship game.</p>\n",
            game.slug, game.slug
        ),
    };
    let mut hud_html = String::new();
    for i in 0..7 {
        let _ = write!(
            hud_html,
            "<div class=\"arcade-stat\"><span>{}</span><strong id=\"fs-m{i}\">{}</strong></div>",
            html_escape(game.hud_labels[i]),
            html_escape(game.hud_defaults[i]),
        );
    }
    hud_html.push_str(
        "<div class=\"arcade-stat\"><span>Grade</span><strong id=\"fs-grade\">C</strong></div>",
    );
    let (kata_anchor, kata_label) = match game.id {
        1 => ("kata-01-pcr11-ratchet", "Kata 01: PCR 11 Ratchet"),
        2 => ("kata-02-quote-binding", "Kata 02: Quote Binding"),
        3 => ("kata-03-branch-budget", "Kata 03: Branch Budget"),
        4 => ("kata-04-ring0-iommu", "Kata 04: Ring-0 IOMMU"),
        5 => ("kata-05-kv-ifc-lattice", "Kata 05: KV IFC Lattice"),
        6 => ("kata-06-vfio-flr-guard", "Kata 06: VFIO FLR Guard"),
        7 => ("kata-07-rpc-cap-gate", "Kata 07: RPC Cap Gate"),
        8 => ("kata-08-breakglass-ttl", "Kata 08: Break-Glass TTL"),
        9 => ("kata-09-qoi-tile-caps", "Kata 09: QOI Tile Caps"),
        10 => ("kata-10-scene-aria-guard", "Kata 10: Scene ARIA Guard"),
        11 => ("kata-11-crl-epoch-monotone", "Kata 11: CRL Epoch Monotone"),
        12 => ("kata-12-tpm-log-replay", "Kata 12: TPM Log Replay"),
        13 => ("kata-13-vsock-cid-guard", "Kata 13: vsock CID Guard"),
        14 => ("kata-14-cap-dag-depth", "Kata 14: Cap DAG Depth"),
        15 => ("kata-15-fork-rollback-quota", "Kata 15: Fork-Undo Quota"),
        16 => ("kata-16-crossing-raft-lease", "Kata 16: Raft Lease Bounds"),
        17 => ("kata-17-turret-heat-quota", "Kata 17: Turret Heat Quota"),
        18 => (
            "kata-18-pyramid-index-guard",
            "Kata 18: Pyramid Index Guard",
        ),
        19 => (
            "kata-19-interceptor-quota-guard",
            "Kata 19: Interceptor Quota Guard",
        ),
        20 => (
            "kata-20-safe-tile-reachability",
            "Kata 20: Safe Tile Reachability",
        ),
        21 => ("kata-21-saucer-lead-cap", "Kata 21: Saucer Lead Cap"),
        22 => ("kata-22-city-dome-priority", "Kata 22: City Dome Priority"),
        23 => (
            "kata-23-crosswind-impulse-clamp",
            "Kata 23: Crosswind Impulse Clamp",
        ),
        24 => ("kata-24-spider-bonus-tier", "Kata 24: Spider Bonus Tier"),
        25 => ("kata-25-web-depth-clamp", "Kata 25: Web Depth Clamp"),
        26 => (
            "kata-26-tunnel-carve-bounds",
            "Kata 26: Tunnel Carve Bounds",
        ),
        27 => ("kata-27-smart-bomb-radius", "Kata 27: Smart Bomb Radius"),
        28 => ("kata-28-egg-hatch-timer", "Kata 28: Egg Hatch Timer"),
        29 => (
            "kata-29-hammer-charge-decay",
            "Kata 29: Hammer Charge Decay",
        ),
        30 => (
            "kata-30-electrode-safe-spawn",
            "Kata 30: Electrode Safe Spawn",
        ),
        31 => ("kata-31-flood-reach-count", "Kata 31: Flood Reach Count"),
        32 => (
            "kata-32-ceiling-anchor-drop",
            "Kata 32: Ceiling Anchor Drop",
        ),
        33 => ("kata-33-crush-zone-check", "Kata 33: Crush Zone Check"),
        _ => ("kata-34-wall-stun-mask", "Kata 34: Wall Stun Mask"),
    };
    let mut btn_html = String::new();
    for (idx, (label, bit)) in game.buttons.iter().enumerate() {
        let cls = if idx == 2 { "btn btn-primary" } else { "btn" };
        let _ = write!(
            btn_html,
            "<button type=\"button\" class=\"{cls}\" data-fs=\"{bit}\">{}</button>",
            html_escape(label),
        );
    }
    let mut drill_opts = String::new();
    for (idx, (label, ok)) in drill.options.iter().enumerate() {
        let id = format!("fs-cls-{}-{idx}", game.slug);
        let ans = if *ok { "ok" } else { "bad" };
        let _ = writeln!(
            drill_opts,
            "<input class=\"sr-only\" type=\"radio\" name=\"fs-cls-{}\" id=\"{id}\" data-answer=\"{ans}\"><label class=\"drill-opt\" for=\"{id}\" data-for=\"{ans}\">{}</label>",
            game.slug,
            html_escape(label)
        );
    }
    format!(
        "<!--email_off-->\n<p class=\"breadcrumb\"><a href=\"{base}\">Home</a> / <a href=\"{base}play/\">Play</a> / {}</p>\n\
<div class=\"section-head\"><div class=\"eyebrow\">{} &middot; SRI-PINNED WASM</div><h1>{}</h1><p class=\"lead\">{}</p></div>\n\
<section class=\"section\"><div id=\"flagship-stage\" class=\"card arcade-stage\">\n\
<div class=\"arcade-hud\">{hud_html}</div>\n\
<div class=\"arcade-canvas-wrap\"><canvas id=\"flagship-canvas\" class=\"arcade-canvas\" width=\"960\" height=\"540\" aria-label=\"{} {}\"></canvas></div>\n\
<div id=\"fs-status\" class=\"nx-studio-banner\" data-state=\"accent\">{}</div>\n\
<p class=\"muted\">{}</p>\n\
<div class=\"arcade-controls\">{btn_html}\
<button type=\"button\" id=\"fs-orbit-l\" class=\"btn\">Orbit L</button>\
<button type=\"button\" id=\"fs-orbit-r\" class=\"btn\">Orbit R</button>\
<button type=\"button\" class=\"btn\" data-fs=\"128\">X-Ray</button>\
<button type=\"button\" id=\"fs-mute\" class=\"btn\">Mute</button>\
<button type=\"button\" id=\"fs-classic\" class=\"btn\">Classic Drill</button>\
<button type=\"button\" id=\"fs-restart\" class=\"btn\">Restart</button>\
<button type=\"button\" id=\"fs-copy\" class=\"btn\">Copy Summary</button>\
</div>\n\
<div class=\"arcade-classic\"><article class=\"card drill-card\"><div class=\"eyebrow\">CLASSIC ZERO-JS FALLBACK</div><h3>{}</h3><p>{}</p><div class=\"drill-opts\">{drill_opts}</div><div class=\"drill-fb drill-fb--ok\"><strong>Verified.</strong> {}</div><div class=\"drill-fb drill-fb--bad\"><strong>Fail-closed mismatch.</strong> {}</div></article></div>\n\
<p class=\"muted\">Under the hood: <strong><a href=\"{base}learn/katas/#{kata_anchor}\">{kata_label}</a></strong> &middot; <a href=\"{base}learn/katas/#kata-01-pcr11-ratchet\">Kata 01</a> &middot; <a href=\"{base}learn/katas/#kata-02-quote-binding\">Kata 02</a> &middot; <a href=\"{base}learn/katas/#kata-03-branch-budget\">Kata 03</a> &middot; <a href=\"{base}learn/katas/#kata-04-ring0-iommu\">Kata 04</a> &middot; <a href=\"{base}learn/katas/#kata-05-kv-ifc-lattice\">Kata 05</a> &middot; <a href=\"{base}learn/katas/#kata-06-vfio-flr-guard\">Kata 06</a> &middot; <a href=\"{base}learn/katas/#kata-07-rpc-cap-gate\">Kata 07</a> &middot; <a href=\"{base}learn/katas/#kata-08-breakglass-ttl\">Kata 08</a> &middot; <a href=\"{base}learn/katas/#kata-09-qoi-tile-caps\">Kata 09</a> &middot; <a href=\"{base}learn/katas/#kata-10-scene-aria-guard\">Kata 10</a> &middot; <a href=\"{base}learn/katas/#kata-11-crl-epoch-monotone\">Kata 11</a> &middot; <a href=\"{base}learn/katas/#kata-12-tpm-log-replay\">Kata 12</a> &middot; <a href=\"{base}learn/katas/#kata-13-vsock-cid-guard\">Kata 13</a> &middot; <a href=\"{base}learn/katas/#kata-14-cap-dag-depth\">Kata 14</a> &middot; <a href=\"{base}learn/katas/#kata-15-fork-rollback-quota\">Kata 15</a> &middot; <a href=\"{base}learn/katas/#kata-16-crossing-raft-lease\">Kata 16</a> &middot; <a href=\"{base}learn/katas/#kata-17-turret-heat-quota\">Kata 17</a> &middot; <a href=\"{base}learn/katas/#kata-18-pyramid-index-guard\">Kata 18</a> &middot; <a href=\"{base}learn/katas/#kata-19-interceptor-quota-guard\">Kata 19</a> &middot; <a href=\"{base}learn/katas/#kata-20-safe-tile-reachability\">Kata 20</a> &middot; <a href=\"{base}learn/katas/#kata-21-saucer-lead-cap\">Kata 21</a> &middot; <a href=\"{base}learn/katas/#kata-22-city-dome-priority\">Kata 22</a> &middot; <a href=\"{base}learn/katas/#kata-23-crosswind-impulse-clamp\">Kata 23</a> &middot; <a href=\"{base}learn/katas/#kata-24-spider-bonus-tier\">Kata 24</a> &middot; <a href=\"{base}learn/katas/#kata-25-web-depth-clamp\">Kata 25</a> &middot; <a href=\"{base}learn/katas/#kata-26-tunnel-carve-bounds\">Kata 26</a> &middot; <a href=\"{base}learn/katas/#kata-27-smart-bomb-radius\">Kata 27</a> &middot; <a href=\"{base}learn/katas/#kata-28-egg-hatch-timer\">Kata 28</a> &middot; <a href=\"{base}learn/katas/#kata-29-hammer-charge-decay\">Kata 29</a> &middot; <a href=\"{base}learn/katas/#kata-30-electrode-safe-spawn\">Kata 30</a> &middot; <a href=\"{base}learn/katas/#kata-31-flood-reach-count\">Kata 31</a> &middot; <a href=\"{base}learn/katas/#kata-32-ceiling-anchor-drop\">Kata 32</a> &middot; <a href=\"{base}learn/katas/#kata-33-crush-zone-check\">Kata 33</a> &middot; <a href=\"{base}learn/katas/#kata-34-wall-stun-mask\">Kata 34</a> &middot; <a href=\"{base}play/studio/\">Live Compartment Studio</a></p>\n\
</div></section>\n\
<section class=\"section\"><h2>Tantrh 3D Flagship Directory (104 Games)</h2>\n{}</section>{script_html}<!--/email_off-->\n",
        html_escape(game.title),
        html_escape(game.eyebrow),
        html_escape(game.title),
        html_escape(game.lead),
        html_escape(game.title),
        html_escape(game.genre),
        html_escape(game.card_desc),
        html_escape(game.controls_hint),
        html_escape(drill.title),
        html_escape(drill.prompt),
        html_escape(drill.explain),
        html_escape(drill.explain),
        render_tantrh_flagship_directory(base),
    )
}

fn render_play_hub(base: &str) -> String {
    let mut flagship_cards = String::new();
    for g in mn_flagship::FLAGSHIP_GAMES {
        let _ = writeln!(
            flagship_cards,
            "<a class=\"card\" href=\"{base}play/{}/\"><div class=\"eyebrow\">{}</div><h3>{}</h3><p class=\"muted\">{}</p></a>",
            g.slug,
            html_escape(g.eyebrow),
            html_escape(g.title),
            html_escape(g.card_desc),
        );
    }
    let mut game_cards = String::new();
    for g in ARCADE_GAMES {
        let _ = writeln!(
            game_cards,
            "<a class=\"card\" href=\"{base}play/{}/\"><div class=\"eyebrow\">3D GAME {} &middot; {}</div><h3>{}</h3><p class=\"muted\">{}</p></a>",
            g.slug,
            g.id,
            html_escape(g.gate),
            html_escape(g.title),
            html_escape(g.tagline),
        );
    }
    let mut drills = String::new();
    for d in OS_DRILLS {
        let mut opts_html = String::new();
        for (idx, (label, ok)) in d.options.iter().enumerate() {
            let id = format!("drill-{}-{idx}", d.id);
            let name = format!("drill-{}", d.id);
            let ans = if *ok { "ok" } else { "bad" };
            let _ = writeln!(
                opts_html,
                "<input class=\"sr-only\" type=\"radio\" name=\"{name}\" id=\"{id}\" data-answer=\"{ans}\"><label class=\"drill-opt\" for=\"{id}\" data-for=\"{ans}\">{}</label>",
                html_escape(label)
            );
        }
        let _ = writeln!(
            drills,
            "<article class=\"card drill-card\"><div class=\"eyebrow\">{}</div><h3>{}</h3><p>{}</p><div class=\"drill-opts\">{opts_html}</div><div class=\"drill-fb drill-fb--ok\"><strong>Verified.</strong> {}</div><div class=\"drill-fb drill-fb--bad\"><strong>Fail-closed mismatch.</strong> {}</div><p class=\"muted\"><a href=\"{base}{}\">Under the hood: {}</a></p></article>",
            d.eyebrow,
            html_escape(d.title),
            html_escape(d.prompt),
            html_escape(d.explain),
            html_escape(d.explain),
            d.kata_href,
            html_escape(d.kata_label),
        );
    }
    format!(
        "<!--email_off-->\n<div class=\"section-head\"><div class=\"eyebrow\">ZERO-JS DRILLS &middot; 0 B WASM HUB</div><h1>Mandrh OS Labs &amp; Invariant Drills</h1><p class=\"lead\">Test capability isolation, unconditional PCR 11 locking, attestation binding, and Ring-0 IOMMU rules with zero JavaScript. Launch the airlocked WASM studio when ready.</p></div>\n\
<section class=\"section\"><h2>Twelve Flagship 3D Games (Tantrh 12-Genre Suite)</h2>\n<div class=\"grid-2\">\n{flagship_cards}</div></section>\n\
<section class=\"section\"><div class=\"card\"><div class=\"eyebrow\">TANTRH 3D FLAGSHIP SUITE &middot; 48 GAMES ACROSS 4 REPOS</div><h2>Cross-Repository Flagship Directory</h2>\n{}</div></section>\n\
<section class=\"section\"><div class=\"card\"><div class=\"eyebrow\">NATIVE COMPARTMENT CORE &rarr; WASM &middot; 0 HZ IDLE &middot; SRI-PINNED</div><h2>Mandrh Live Compartment Studio</h2><p class=\"muted\">Run real <code>mn-abi</code>, <code>mn-sim</code>, <code>mn-init</code>, <code>mn-attest</code>, and <code>mn-vmm</code> conformance checks in your browser. Zero ambient timers, zero network calls, static fallback when JS is disabled.</p><p><a class=\"btn btn-primary\" href=\"{base}play/studio/\">Open Compartment Studio</a></p></div></section>\n\
<section class=\"section\"><h2>Six Playable 3D Mandrh OS Games</h2>\n<div class=\"grid-2\">\n{game_cards}</div></section>\n\
<section class=\"section\"><h2>Six Zero-JS OS Invariant Drills</h2>\n<div class=\"grid-2\">\n{drills}</div></section>\n\
<section class=\"section\"><h2>Tantrh Arcades &amp; Studios</h2>\n<div class=\"grid-2\">\n\
<a class=\"card\" href=\"https://sharbh.dev/learn/play/\" rel=\"noopener noreferrer\"><div class=\"eyebrow\">SHARBH ADE &middot; sr / srx</div><h3>Sharbh Arcade &amp; Proof Studio</h3><p class=\"muted\">Play ADE defense games and inspect Cedar/Undo proofs at sharbh.dev/learn/studio/.</p></a>\n\
<a class=\"card\" href=\"https://shulni.dev/learn/\" rel=\"noopener noreferrer\"><div class=\"eyebrow\">SHULNI LANGUAGE &middot; sn / .sn</div><h3>Shulni Arcade &amp; Compiler Studio</h3><p class=\"muted\">Run effect-checker drills and live C11 emission at shulni.dev/learn/studio/.</p></a>\n\
<a class=\"card\" href=\"https://prangri.dev/play/\" rel=\"noopener noreferrer\"><div class=\"eyebrow\">PRANGRI TOOLKIT &middot; pn</div><h3>Prangri Arcade &amp; SBC Studio</h3><p class=\"muted\">Explore capsule occlusion games and software framebuffer studio at prangri.dev/play/studio/.</p></a>\n\
</div></section>\n<!--/email_off-->\n",
        render_tantrh_flagship_directory(base),
    )
}

fn render_play_studio(base: &str, island_script: Option<&str>) -> String {
    let mut studio = mn_island::CompartmentStudio::new();
    let (_, static_out, static_status) = studio.eval_str("", 5);
    let script_html = match island_script {
        Some(tag) => format!("\n{tag}\n"),
        None => "\n<p class=\"muted\">Static fallback mode (zero JS / zero WASM in this mirror). Open <a href=\"https://mandrh.dev/play/studio/\" rel=\"noopener noreferrer\">mandrh.dev/play/studio/</a> for live WASM execution.</p>\n".to_owned(),
    };
    format!(
        "<!--email_off-->\n<p class=\"breadcrumb\"><a href=\"{base}\">Home</a> / <a href=\"{base}play/\">Play</a> / Studio</p>\n\
<div class=\"section-head\"><div class=\"eyebrow\">NATIVE COMPARTMENT CORE &rarr; WASM &middot; 0 HZ IDLE &middot; SRI-PINNED</div><h1>Mandrh Compartment Studio</h1><p class=\"lead\">Execute real <code>mn-abi</code>, <code>mn-sim</code>, <code>mn-init</code>, <code>mn-attest</code>, and <code>mn-vmm</code> invariants directly in your browser. Runs strictly on button/key events with static pre-rendered output as fallback.</p></div>\n\
<section class=\"section\"><div id=\"studio-stage\" class=\"card studio-grid\">\n\
<div class=\"studio-controls\">\n\
<label class=\"studio-field\" for=\"mn-preset\">Preset Probe<select id=\"mn-preset\" class=\"studio-select\">\n\
<option value=\"0\" data-mode=\"5\" data-cfg=\"\" selected>Full Doctor (MN-0..MN-3)</option>\n\
<option value=\"1\" data-mode=\"1\" data-cfg=\"mount_ok=false&#10;tpm_fault=false&#10;\">MN-1: Mount Fault Locks PCR 11</option>\n\
<option value=\"2\" data-mode=\"1\" data-cfg=\"mount_ok=true&#10;tpm_fault=false&#10;\">MN-1: Clean Mount (Still Locked)</option>\n\
<option value=\"3\" data-mode=\"2\" data-cfg=\"tamper=true&#10;tier=measured&#10;min_tier=measured&#10;\">MN-2: Cuckoo Relay Rejection</option>\n\
<option value=\"4\" data-mode=\"4\" data-cfg=\"branches=9&#10;pixman_ram_mib=512&#10;use_llvmpipe=true&#10;\">Budget: Reject Oversize Fork &amp; RAM</option>\n\
<option value=\"5\" data-mode=\"3\" data-cfg=\"\">MN-3: Ring-0 IOMMU Isolation</option>\n\
</select></label>\n\
<label class=\"studio-field\" for=\"mn-mode\">Verifier Mode<select id=\"mn-mode\" class=\"studio-select\">\n\
<option value=\"0\">0 &middot; MN-0 Micro-Core (mn-abi-v1)</option>\n\
<option value=\"1\">1 &middot; MN-1 PCR 11 Ratchet (mn-init)</option>\n\
<option value=\"2\">2 &middot; MN-2 Attestation Binding (mn-attest)</option>\n\
<option value=\"3\">3 &middot; MN-3 Ring-0 IOMMU (mn-sim::ring0)</option>\n\
<option value=\"4\">4 &middot; BranchBudget + Pixman Caps</option>\n\
<option value=\"5\" selected>5 &middot; Full Doctor (MN-0..MN-3)</option>\n\
</select></label>\n\
</div>\n\
<label class=\"studio-field\" for=\"mn-src\">Probe Parameters (<code>key=value</code>, Ctrl/Cmd+Enter to run)<textarea id=\"mn-src\" class=\"studio-textarea\" rows=\"4\" spellcheck=\"false\" placeholder=\"mount_ok=false\ntpm_fault=false\"></textarea></label>\n\
<div class=\"nx-studio-actions\"><button type=\"button\" id=\"mn-run\" class=\"btn btn-primary nx-studio-btn\">Run Probe</button><button type=\"button\" id=\"studio-copy\" class=\"btn nx-studio-btn\">Copy Permalink</button><button type=\"button\" id=\"studio-reset\" class=\"btn nx-studio-btn\">Reset</button></div>\n\
<div id=\"studio-status\" class=\"nx-studio-banner\" data-state=\"ok\">{}</div>\n\
<pre id=\"studio-out\" class=\"studio-out\"><code>{}</code></pre>\n\
<p class=\"muted\">Under the hood: <a href=\"{base}learn/katas/\">16 Practice Katas</a> &middot; <a href=\"{base}gates/\">Stop-Loss Gates</a> &middot; <a href=\"{base}reference/\">Reference Catalog</a></p>\n\
</div></section>{script_html}<!--/email_off-->\n",
        html_escape(&static_status),
        html_escape(&static_out),
    )
}

fn render_reference_page(base: &str, data: &RepoData) -> String {
    let rf = &data.ref_facts;
    let mut s = format!(
        "<!--email_off-->\n<div class=\"section-head\"><div class=\"eyebrow\">SOURCE-VERIFIED &middot; .srx/reference-facts.yaml</div><h1>Mandrh Reference (v{})</h1><p class=\"lead\">Flat browser-searchable index (Ctrl+F / Cmd+F) of shipped CLI commands, workspace crates, gates, diagnostics, and environment variables.</p></div>\n\
<p class=\"muted\"><a href=\"{base}learn/cookbook-mn0/\">Cookbook: MN-0</a> &middot; <a href=\"{base}learn/cookbook-mn1/\">MN-1</a> &middot; <a href=\"{base}learn/cookbook-mn2/\">MN-2</a> &middot; <a href=\"{base}learn/cookbook-mn3/\">MN-3</a> &middot; <a href=\"{base}learn/cookbook-pr/\">First PR</a> &middot; <a href=\"{base}learn/troubleshooting/\">Troubleshooting</a> &middot; <a href=\"{base}docs/search/\">Full Search Directory</a></p>\n",
        html_escape(&data.version),
    );
    s.push_str("<h2>CLI Commands</h2><div class=\"table-scroll\"><table><thead><tr><th>Command</th><th>Flags</th><th>Summary</th></tr></thead><tbody>\n");
    for c in &rf.cmds {
        let flags = if c.flags.is_empty() {
            "—"
        } else {
            c.flags.as_str()
        };
        let _ = writeln!(
            s,
            "<tr id=\"cmd-{}\"><td><code>{} {}</code></td><td><code>{}</code></td><td>{}</td></tr>",
            html_escape(&c.id),
            html_escape(&c.bin),
            html_escape(&c.subcmd),
            html_escape(flags),
            html_escape(&c.summary),
        );
    }
    s.push_str("</tbody></table></div>\n<h2>Workspace Crates</h2><div class=\"table-scroll\"><table><thead><tr><th>Crate</th><th>Zero-Dep</th><th>Summary</th></tr></thead><tbody>\n");
    for cr in &rf.crates {
        let _ = writeln!(
            s,
            "<tr id=\"crate-{}\"><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            html_escape(&cr.name),
            html_escape(&cr.name),
            html_escape(&cr.zero_dep),
            html_escape(&cr.summary),
        );
    }
    s.push_str("</tbody></table></div>\n<h2>Gates &amp; Diagnostics</h2><div class=\"table-scroll\"><table><thead><tr><th>Code</th><th>Subsystem</th><th>Kind</th><th>Summary</th></tr></thead><tbody>\n");
    for d in &rf.diags {
        let _ = writeln!(
            s,
            "<tr id=\"diag-{}\"><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&d.code),
            html_escape(&d.code),
            html_escape(&d.subsystem),
            html_escape(&d.kind),
            html_escape(&d.summary),
        );
    }
    s.push_str("</tbody></table></div>\n<h2>Environment Variables</h2><div class=\"table-scroll\"><table><thead><tr><th>Variable</th><th>Status</th><th>Summary</th></tr></thead><tbody>\n");
    for e in &rf.envs {
        let _ = writeln!(
            s,
            "<tr id=\"env-{}\"><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            html_escape(&e.name),
            html_escape(&e.name),
            html_escape(&e.status),
            html_escape(&e.summary),
        );
    }
    s.push_str("</tbody></table></div>\n<!--/email_off-->\n");
    s.push_str(render_tantrh_cross_links());
    s
}

fn render_search_directory(base: &str, data: &RepoData) -> String {
    let mut s = String::from(
        "<!--email_off-->\n<div class=\"section-head\"><div class=\"eyebrow\">FLAT DIRECTORY &middot; CTRL+F</div><h1>Mandrh Search Directory</h1><p class=\"lead\">Use browser find (Ctrl+F or Cmd+F) across all docs, specs, ADRs, learn guides, katas, and reference symbols.</p></div>\n\
<div class=\"table-scroll\"><table><thead><tr><th>Kind</th><th>Item</th><th>Summary</th></tr></thead><tbody>\n",
    );
    for (kind, prefix, list) in [
        ("Doc", "docs", &data.design_docs),
        ("Spec", "specs", &data.specs),
        ("ADR", "adr", &data.adrs),
        ("Learn", "learn", &data.learn_docs),
    ] {
        for d in list {
            let _ = writeln!(
                s,
                "<tr><td>{kind}</td><td><a href=\"{base}{prefix}/{}/\">{}</a></td><td>{}</td></tr>",
                html_escape(&d.slug),
                html_escape(&d.title),
                html_escape(&d.summary),
            );
        }
    }
    for k in &data.katas {
        let _ = writeln!(
            s,
            "<tr><td>Kata</td><td><a href=\"{base}learn/katas/#kata-{}\"><code>{}</code></a></td><td>{}</td></tr>",
            html_escape(&k.id),
            html_escape(&k.id),
            html_escape(&k.summary),
        );
    }
    for c in &data.ref_facts.cmds {
        let _ = writeln!(
            s,
            "<tr><td>CLI</td><td><a href=\"{base}reference/#cmd-{}\"><code>{} {}</code></a></td><td>{}</td></tr>",
            html_escape(&c.id),
            html_escape(&c.bin),
            html_escape(&c.subcmd),
            html_escape(&c.summary),
        );
    }
    for cr in &data.ref_facts.crates {
        let _ = writeln!(
            s,
            "<tr><td>Crate</td><td><a href=\"{base}reference/#crate-{}\"><code>{}</code></a></td><td>{}</td></tr>",
            html_escape(&cr.name),
            html_escape(&cr.name),
            html_escape(&cr.summary),
        );
    }
    for d in &data.ref_facts.diags {
        let _ = writeln!(
            s,
            "<tr><td>Diag</td><td><a href=\"{base}reference/#diag-{}\"><code>{}</code></a></td><td>{}</td></tr>",
            html_escape(&d.code),
            html_escape(&d.code),
            html_escape(&d.summary),
        );
    }
    for e in &data.ref_facts.envs {
        let _ = writeln!(
            s,
            "<tr><td>Env</td><td><a href=\"{base}reference/#env-{}\"><code>{}</code></a></td><td>{}</td></tr>",
            html_escape(&e.name),
            html_escape(&e.name),
            html_escape(&e.summary),
        );
    }
    s.push_str("</tbody></table></div>\n<!--/email_off-->\n");
    s.push_str(render_tantrh_cross_links());
    s
}

/// Builds the deterministic `0 B` JS / `0 B` WASM static output tree.
pub fn build(opts: &BuildOptions) -> Result<(), SiteError> {
    if opts.out.exists() {
        fs::remove_dir_all(&opts.out)?;
    }
    let assets_dir = opts.out.join("assets");
    fs::create_dir_all(&assets_dir)?;

    let mut css = combined_base_site_css();
    let base_css_hash = site_css_version_hash_for(&css);
    let base_css_filename = format!("site.{base_css_hash}.css");
    let base_css_path = assets_dir.join(&base_css_filename);
    fs::write(&base_css_path, &css)?;
    let final_css_hash = if let Some(ref fdir) = opts.fonts_dir {
        let (_emitted, font_css) = webfont::stage_webfonts(fdir, &assets_dir)?;
        let font_css_min = strip_css_comments_and_blank_lines(&font_css);
        css.push_str(&font_css_min);
        let new_hash = site_css_version_hash_for(&css);
        if new_hash != base_css_hash {
            let _ = fs::remove_file(&base_css_path);
            fs::write(assets_dir.join(format!("site.{new_hash}.css")), &css)?;
        }
        new_hash
    } else {
        base_css_hash.clone()
    };
    let final_css_rel = format!("assets/site.{final_css_hash}.css");
    let themes_css = emit_community_themes_css();
    let themes_hash = site_css_version_hash_for(&themes_css);
    let themes_rel = format!("assets/themes.{themes_hash}.css");
    fs::write(
        assets_dir.join(format!("themes.{themes_hash}.css")),
        &themes_css,
    )?;
    let nx_hash = nx_css_version_hash();
    let nx_rel = format!("assets/nx.{nx_hash}.css");
    fs::write(
        assets_dir.join(format!("nx.{nx_hash}.css")),
        NX_CSS.as_bytes(),
    )?;

    for asset in [
        "mark.svg",
        "mark-light.svg",
        "mono.svg",
        "lockup-dark.svg",
        "lockup-light.svg",
    ] {
        let src = opts.repo.join("brand/assets").join(asset);
        let bytes = fs::read(&src)?;
        fs::write(assets_dir.join(asset), bytes)?;
    }

    let social_src = opts.repo.join("brand/assets/social-preview.png");
    if social_src.is_file() {
        fs::write(assets_dir.join("social-preview.png"), fs::read(social_src)?)?;
    }

    let print_dst = assets_dir.join("print");
    fs::create_dir_all(&print_dst)?;
    for pfile in ["mark-dark.svg", "mark-light.svg", "sticker-diecut.svg"] {
        let src = opts.repo.join("brand/print").join(pfile);
        let bytes = fs::read(&src)?;
        fs::write(print_dst.join(pfile), bytes)?;
    }

    let brand_dst = assets_dir.join("brand");
    fs::create_dir_all(&brand_dst)?;
    for bfile in ["foundry-hero.jpg", "icon.jpg"] {
        let src = opts.repo.join("brand/assets").join(bfile);
        if bfile != "icon.jpg" || src.is_file() {
            let bytes = fs::read(&src)?;
            fs::write(brand_dst.join(bfile), bytes)?;
        }
    }
    for sfile in ["avatar-mark-512.png", "og-foundry-1200x630.jpg"] {
        let src = opts.repo.join("brand/social").join(sfile);
        if src.is_file() {
            fs::write(brand_dst.join(sfile), fs::read(src)?)?;
        }
    }

    let data = load_repo_data(&opts.repo)?;
    if !data.wallpapers.is_empty() {
        let wp_dst = assets_dir.join("wallpapers");
        fs::create_dir_all(&wp_dst)?;
        for wp in &data.wallpapers {
            let src = opts.repo.join("brand/wallpapers").join(&wp.filename);
            let bytes = fs::read(&src)?;
            fs::write(wp_dst.join(&wp.filename), bytes)?;
        }
    }
    og::write_route_og_cards(&opts.out, &data.version)?;
    og::write_favicons_from_repo(&opts.repo, &opts.out)?;
    let base = norm_base(&opts.base_path);
    let crate_proofs_table = render_crate_proofs_table(&opts.repo)?;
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
            body_html: &render_home(&base, &data, &crate_proofs_table),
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
                "Every design document is rendered directly from Tantrh/mandrh with zero JavaScript.",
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
            desc: "Accepted Architecture Decision Records governing Mandrh ABI, branching, UKI, attestation, and Tantrh governance.",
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
            route: "/showcase/",
            section: "showcase",
            title: "Morph Fidelity Showcase — Mandrh",
            desc: "Interactive F0–F5 Optical Three-Zone Optical Graph and 60 Hz–540 Hz VRR pacing showcase for Mandrh.",
            body_html: &render_showcase(&base),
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

    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/learn/",
            section: "learn",
            title: "Learn Mandrh",
            desc: "Five-minute quickstart, local rustc_test katas, role handbooks, troubleshooting, and Tantrh portals.",
            body_html: &render_learn_hub(&base, &data),
        },
    )?;
    for doc in &data.learn_docs {
        let route = format!("/learn/{}/", doc.slug);
        let title = format!("{} — Mandrh Learn", doc.title);
        write_route(
            opts,
            &data,
            &mut routes,
            &PageSpec {
                route: &route,
                section: "learn",
                title: &title,
                desc: &doc.summary,
                body_html: &render_doc_detail(&base, "Learn", &data.learn_docs, doc),
            },
        )?;
    }
    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/learn/katas/",
            section: "learn",
            title: "Mandrh Onboarding Katas",
            desc: "Offline rustc_test katas in a gitignored local scratch workspace.",
            body_html: &render_learn_katas(&base, &data),
        },
    )?;
    let mut island_wasm_bytes: usize = 0;
    let mut island_script_tag: Option<String> = None;
    let mut island_boot_bytes: Option<Vec<u8>> = None;
    if matches!(opts.target, SiteTarget::Website)
        && let Some(dir) = &opts.island_dir
    {
        let wasm_bytes = fs::read(dir.join("mn_island.wasm"))?;
        if wasm_bytes.len() > MAX_ISLAND_WASM_BYTES || !wasm_bytes.starts_with(b"\0asm") {
            return Err(SiteError::SecurityViolation(format!(
                "Invalid or oversized mn_island.wasm ({} B).",
                wasm_bytes.len()
            )));
        }
        let boot_bytes = fs::read(dir.join("boot.js"))?;
        if boot_bytes.is_empty() || boot_bytes.len() > MAX_ISLAND_BOOT_JS_BYTES {
            return Err(SiteError::BudgetExceeded(format!(
                "Invalid or oversized island boot.js ({} B).",
                boot_bytes.len()
            )));
        }
        let island_dst = assets_dir.join("island");
        fs::create_dir_all(&island_dst)?;
        fs::write(island_dst.join("mn_island.wasm"), &wasm_bytes)?;
        fs::write(island_dst.join("boot.js"), &boot_bytes)?;
        let wasm_sri = format!("sha256-{}", base64_encode(&sha256_digest(&wasm_bytes)));
        let boot_sri = format!("sha256-{}", base64_encode(&sha256_digest(&boot_bytes)));
        island_wasm_bytes = wasm_bytes.len();
        island_boot_bytes = Some(boot_bytes);
        island_script_tag = Some(format!(
            "<script type=\"module\" src=\"{base}assets/island/boot.js\" integrity=\"{boot_sri}\" crossorigin=\"anonymous\" data-island=\"studio\" data-wasm-url=\"{base}assets/island/mn_island.wasm\" data-wasm-integrity=\"{wasm_sri}\"></script>"
        ));
    }

    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/play/",
            section: "play",
            title: "Mandrh OS Labs & Invariant Drills",
            desc: "Six zero-JS OS invariant drills and the airlocked #![no_std] WASM Compartment Studio.",
            body_html: &render_play_hub(&base),
        },
    )?;
    let mut arcade_wasm_bytes: usize = 0;
    let mut arcade_boot_bytes: Option<Vec<u8>> = None;
    let mut arcade_sris: Option<(String, String)> = None;
    if matches!(opts.target, SiteTarget::Website)
        && let Some(dir) = &opts.arcade_dir
    {
        let wasm_bytes = fs::read(dir.join("mn_arcade.wasm"))?;
        if wasm_bytes.len() > MAX_ARCADE_WASM_BYTES || !wasm_bytes.starts_with(b"\0asm") {
            return Err(SiteError::SecurityViolation(format!(
                "Invalid or oversized mn_arcade.wasm ({} B).",
                wasm_bytes.len()
            )));
        }
        let boot_bytes = fs::read(dir.join("boot.js"))?;
        if boot_bytes.is_empty() || boot_bytes.len() > MAX_ARCADE_BOOT_JS_BYTES {
            return Err(SiteError::BudgetExceeded(format!(
                "Invalid or oversized arcade boot.js ({} B).",
                boot_bytes.len()
            )));
        }
        let arcade_dst = assets_dir.join("arcade");
        fs::create_dir_all(&arcade_dst)?;
        fs::write(arcade_dst.join("mn_arcade.wasm"), &wasm_bytes)?;
        fs::write(arcade_dst.join("boot.js"), &boot_bytes)?;
        let wasm_sri = format!("sha256-{}", base64_encode(&sha256_digest(&wasm_bytes)));
        let boot_sri = format!("sha256-{}", base64_encode(&sha256_digest(&boot_bytes)));
        arcade_wasm_bytes = wasm_bytes.len();
        arcade_boot_bytes = Some(boot_bytes);
        arcade_sris = Some((boot_sri, wasm_sri));
    }

    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/play/studio/",
            section: "play",
            title: "Mandrh Compartment Studio — Live WASM",
            desc: "Execute real #![no_std] mn-abi, mn-sim, mn-init, mn-attest, and mn-vmm invariants in your browser.",
            body_html: &render_play_studio(&base, island_script_tag.as_deref()),
        },
    )?;
    let mut flagship_wasm_bytes: usize = 0;
    let mut flagship_boot_bytes: Option<Vec<u8>> = None;
    let mut flagship_sris: Option<(String, String)> = None;
    if matches!(opts.target, SiteTarget::Website)
        && let Some(dir) = &opts.flagship_dir
    {
        let wasm_bytes = fs::read(dir.join("mn_flagship.wasm"))?;
        if wasm_bytes.len() > MAX_FLAGSHIP_WASM_BYTES || !wasm_bytes.starts_with(b"\0asm") {
            return Err(SiteError::SecurityViolation(format!(
                "Invalid or oversized mn_flagship.wasm ({} B).",
                wasm_bytes.len()
            )));
        }
        let boot_bytes = fs::read(dir.join("boot.js"))?;
        if boot_bytes.is_empty() || boot_bytes.len() > MAX_FLAGSHIP_BOOT_JS_BYTES {
            return Err(SiteError::BudgetExceeded(format!(
                "Invalid or oversized flagship boot.js ({} B).",
                boot_bytes.len()
            )));
        }
        let flagship_dst = assets_dir.join("flagship");
        fs::create_dir_all(&flagship_dst)?;
        fs::write(flagship_dst.join("mn_flagship.wasm"), &wasm_bytes)?;
        fs::write(flagship_dst.join("boot.js"), &boot_bytes)?;
        let wasm_sri = format!("sha256-{}", base64_encode(&sha256_digest(&wasm_bytes)));
        let boot_sri = format!("sha256-{}", base64_encode(&sha256_digest(&boot_bytes)));
        flagship_wasm_bytes = wasm_bytes.len();
        flagship_boot_bytes = Some(boot_bytes);
        flagship_sris = Some((boot_sri, wasm_sri));
    }

    for game in &mn_flagship::FLAGSHIP_GAMES {
        let route = format!("/play/{}/", game.slug);
        let title = format!("{} — Mandrh 3D Flagship {}", game.title, game.genre);
        let script_tag = flagship_sris.as_ref().map(|(boot_sri, wasm_sri)| {
            format!(
                "<script type=\"module\" src=\"{base}assets/flagship/boot.js\" integrity=\"{boot_sri}\" crossorigin=\"anonymous\" data-flagship=\"mandrh\" data-game-id=\"{}\" data-wasm-url=\"{base}assets/flagship/mn_flagship.wasm\" data-wasm-integrity=\"{wasm_sri}\"></script>",
                game.id
            )
        });
        write_route(
            opts,
            &data,
            &mut routes,
            &PageSpec {
                route: &route,
                section: "play",
                title: &title,
                desc: game.card_desc,
                body_html: &render_flagship_page(&base, game, script_tag.as_deref()),
            },
        )?;
    }
    for game in ARCADE_GAMES {
        let route = format!("/play/{}/", game.slug);
        let title = format!("{} — Mandrh 3D Arcade", game.title);
        let script_tag = arcade_sris.as_ref().map(|(boot_sri, wasm_sri)| {
            format!(
                "<script type=\"module\" src=\"{base}assets/arcade/boot.js\" integrity=\"{boot_sri}\" crossorigin=\"anonymous\" data-arcade=\"mandrh\" data-game-id=\"{}\" data-wasm-url=\"{base}assets/arcade/mn_arcade.wasm\" data-wasm-integrity=\"{wasm_sri}\"></script>",
                game.id
            )
        });
        write_route(
            opts,
            &data,
            &mut routes,
            &PageSpec {
                route: &route,
                section: "play",
                title: &title,
                desc: game.tagline,
                body_html: &render_arcade_game_page(&base, game, script_tag.as_deref()),
            },
        )?;
    }
    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/reference/",
            section: "reference",
            title: "Mandrh Source-Verified Reference",
            desc: "CLI commands, workspace crates, gates, diagnostics, and environment variables from .srx/reference-facts.yaml.",
            body_html: &render_reference_page(&base, &data),
        },
    )?;
    write_route(
        opts,
        &data,
        &mut routes,
        &PageSpec {
            route: "/docs/search/",
            section: "docs",
            title: "Mandrh Search Directory",
            desc: "Flat Ctrl+F directory across design docs, specs, ADRs, gates, learn guides, katas, and reference symbols.",
            body_html: &render_search_directory(&base, &data),
        },
    )?;

    let origin = opts.origin.trim_end_matches('/');
    let canonical_origin = if matches!(opts.target, SiteTarget::GhPages) {
        "https://mandrh.dev"
    } else {
        origin
    };
    let robots_txt = if matches!(opts.target, SiteTarget::GhPages) {
        "User-agent: *\nAllow: /\n".to_owned()
    } else {
        format!("User-agent: *\nAllow: /\nSitemap: {canonical_origin}/sitemap.xml\n")
    };
    fs::write(opts.out.join("robots.txt"), robots_txt)?;
    let (lastmod, lastmod_source) = resolve_lastmod(&opts.repo);
    let mut sitemap = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    let mut llms = format!(
        "# Mandrh\n\n> Capability-isolated Agentic Operating System substrate built by Tantrh. Apache-2.0. v{} Pre-GA.\n\n",
        data.version
    );
    for r in &routes {
        let _ = writeln!(
            sitemap,
            "<url><loc>{canonical_origin}{r}</loc><lastmod>{lastmod}</lastmod></url>"
        );
        let _ = writeln!(llms, "- {canonical_origin}{r}");
    }
    sitemap.push_str("</urlset>\n");
    llms.push_str(
        "\n## Tantrh\n\
- [Tantrh (tantrh.com)](https://tantrh.com/) — Company hub (`https://tantrh.com/llms.txt`)\n\
- [Sharbh (sharbh.dev)](https://sharbh.dev/) — Local-first native ADE runtime (`sr`/`srx`)\n\
- [Shulni (shulni.dev)](https://shulni.dev/) — Explicit-effect systems language (`sn`/`.sn`)\n\
- [Prangri (prangri.dev)](https://prangri.dev/) — Security-hardened UI toolkit (`pn`)\n\
- [Mandrh (mandrh.dev)](https://mandrh.dev/) — Capability-isolated Agentic OS substrate (`mn`)\n\
- [ADR-0033 (Ecosystem Boundary)](https://sharbh.dev/docs/adr/0033-mandrh/)\n",
    );
    fs::write(opts.out.join("sitemap.xml"), &sitemap)?;
    let rss = render_rss(&opts.repo, canonical_origin, &data.version)?;
    fs::write(opts.out.join("rss.xml"), &rss)?;
    fs::write(opts.out.join("llms.txt"), llms)?;
    let site_css_gzip_bytes = gzip_len(css.as_bytes())?;
    let site_css_headroom_bytes = SITE_CSS_GZIP_HARD_CAP as isize - site_css_gzip_bytes as isize;
    let nx_css_sha256 = sha256_hex(NX_CSS.as_bytes());
    let tier1_js_bytes = 0u64;
    let mut css_assets = [
        (
            nx_rel,
            NX_CSS.len() as u64,
            gzip_len(NX_CSS.as_bytes())? as u64,
            nx_css_sha256.clone(),
        ),
        (
            final_css_rel,
            css.len() as u64,
            site_css_gzip_bytes as u64,
            sha256_hex(css.as_bytes()),
        ),
        (
            themes_rel,
            themes_css.len() as u64,
            gzip_len(themes_css.as_bytes())? as u64,
            sha256_hex(themes_css.as_bytes()),
        ),
    ];
    css_assets.sort_by(|a, b| a.0.cmp(&b.0));
    let mut css_assets_json = String::from("[");
    for (idx, (path, raw_bytes, gz_bytes, sha)) in css_assets.iter().enumerate() {
        if idx > 0 {
            css_assets_json.push(',');
        }
        let _ = write!(
            css_assets_json,
            "{{\"path\":\"{path}\",\"raw_bytes\":{raw_bytes},\"gzip_bytes\":{gz_bytes},\"sha256\":\"{sha}\"}}"
        );
    }
    css_assets_json.push(']');
    let (json_ld_block_count, json_ld_bytes_total) = count_json_ld_stats(&opts.out)?;
    let noindex_page_count = if matches!(opts.target, SiteTarget::GhPages) {
        routes.len()
    } else {
        0
    };
    fs::write(
        opts.out.join("build-manifest.json"),
        format!(
            "{{\"schema_version\":2,\"name\":\"mandrh\",\"version\":\"{}\",\"git_sha\":\"{}\",\"route_count\":{},\"cli_commands\":{},\"diagnostics\":{},\"js_bytes\":{},\"tier1_js_bytes\":{},\"wasm_bytes\":{},\"island_wasm_bytes\":{},\"arcade_wasm_bytes\":{},\"flagship_wasm_bytes\":{},\"site_css_gzip_bytes\":{},\"site_css_headroom_bytes\":{},\"nx_css_sha256\":\"{}\",\"css_assets\":{},\"json_ld_block_count\":{},\"json_ld_bytes_total\":{},\"sitemap_url_count\":{},\"lastmod_source\":\"{}\",\"noindex_page_count\":{}}}\n",
            data.version,
            opts.git_sha,
            routes.len(),
            data.ref_facts.cmds.len(),
            data.ref_facts.diags.len(),
            island_boot_bytes.as_ref().map_or(0, Vec::len)
                + arcade_boot_bytes.as_ref().map_or(0, Vec::len)
                + flagship_boot_bytes.as_ref().map_or(0, Vec::len),
            tier1_js_bytes,
            island_wasm_bytes + arcade_wasm_bytes + flagship_wasm_bytes,
            island_wasm_bytes,
            arcade_wasm_bytes,
            flagship_wasm_bytes,
            site_css_gzip_bytes,
            site_css_headroom_bytes,
            nx_css_sha256,
            css_assets_json,
            json_ld_block_count,
            json_ld_bytes_total,
            routes.len(),
            lastmod_source,
            noindex_page_count
        ),
    )?;

    match opts.target {
        SiteTarget::Website => {
            let mut headers = CF_HEADERS.to_owned();
            if island_wasm_bytes > 0 {
                headers.push('\n');
                headers.push_str(CF_HEADERS_ISLAND);
            }
            if flagship_wasm_bytes > 0 {
                for game in &mn_flagship::FLAGSHIP_GAMES {
                    let _ = write!(
                        headers,
                        "\n/play/{}/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; media-src 'none'; connect-src 'self'; form-action 'none'; worker-src 'none'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'\n",
                        game.slug
                    );
                }
            }
            if arcade_wasm_bytes > 0 {
                for game in ARCADE_GAMES {
                    let _ = write!(
                        headers,
                        "\n/play/{}/*\n  ! Content-Security-Policy\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; media-src 'none'; connect-src 'self'; form-action 'none'; worker-src 'none'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'\n",
                        game.slug
                    );
                }
            }
            fs::write(opts.out.join("_headers"), headers)?;
            fs::write(opts.out.join("_redirects"), CF_REDIRECTS)?;
        }
        SiteTarget::GhPages => {
            fs::write(opts.out.join(".nojekyll"), "")?;
        }
    }
    if final_css_hash != base_css_hash {
        let from = format!("assets/site.{base_css_hash}.css");
        let to = format!("assets/site.{final_css_hash}.css");
        rewrite_css_hash_in_html(&opts.out, &from, &to)?;
    }
    Ok(())
}

fn rewrite_css_hash_in_html(dir: &Path, from: &str, to: &str) -> Result<(), SiteError> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            rewrite_css_hash_in_html(&path, from, to)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("html") {
            let html = fs::read_to_string(&path)?;
            if html.contains(from) {
                fs::write(&path, html.replace(from, to))?;
            }
        }
    }
    Ok(())
}

fn unix_secs_to_iso_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn latest_changelog_date(repo: &Path) -> Option<String> {
    let text = fs::read_to_string(repo.join("CHANGELOG.md")).ok()?;
    let mut best: Option<String> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("## ") {
            for token in rest.split_whitespace() {
                let candidate = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '-');
                if is_iso_date(candidate) && best.as_deref().is_none_or(|prev| candidate > prev) {
                    best = Some(candidate.to_owned());
                }
            }
        }
    }
    best
}

fn resolve_lastmod(repo: &Path) -> (String, &'static str) {
    if let Ok(val) = std::env::var("SOURCE_DATE_EPOCH")
        && let Ok(secs) = val.trim().parse::<u64>()
    {
        return (unix_secs_to_iso_date(secs), "source_date_epoch");
    }
    if let Ok(out) = std::process::Command::new("git")
        .current_dir(repo)
        .args(["show", "-s", "--format=%cs", "HEAD"])
        .output()
        && out.status.success()
        && let Ok(s) = std::str::from_utf8(&out.stdout)
    {
        let trimmed = s.trim();
        if is_iso_date(trimmed) {
            return (trimmed.to_owned(), "git_head");
        }
    }
    if let Some(date) = latest_changelog_date(repo) {
        return (date, "changelog");
    }
    ("2026-12-26".to_owned(), "static_fallback")
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn render_rss(repo: &Path, origin: &str, version: &str) -> Result<String, SiteError> {
    let changelog = fs::read_to_string(repo.join("CHANGELOG.md")).unwrap_or_default();
    let mut items: Vec<(String, String, String)> = Vec::new();
    let mut cur_ver = String::new();
    let mut cur_date = String::new();
    let mut cur_notes: Vec<String> = Vec::new();
    for line in changelog.lines() {
        if let Some(rest) = line.strip_prefix("## ") {
            if !cur_ver.is_empty() {
                items.push((
                    std::mem::take(&mut cur_ver),
                    std::mem::take(&mut cur_date),
                    cur_notes.join(" "),
                ));
                cur_notes.clear();
            }
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if let Some(first) = parts.first() {
                cur_ver = first.trim_matches('`').to_owned();
            }
            for token in &parts[1..] {
                let candidate = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '-');
                if is_iso_date(candidate) {
                    cur_date = candidate.to_owned();
                    break;
                }
            }
        } else if !cur_ver.is_empty()
            && let Some(note) = line
                .trim()
                .strip_prefix("* ")
                .or_else(|| line.trim().strip_prefix("- "))
        {
            cur_notes.push(note.replace('`', ""));
        }
    }
    if !cur_ver.is_empty() {
        items.push((cur_ver, cur_date, cur_notes.join(" ")));
    }
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss version=\"2.0\">\n<channel>\n\
<title>Mandrh Releases</title>\n\
<link>{}/</link>\n\
<description>Release notes for Mandrh (v{}).</description>\n\
<language>en-us</language>\n",
        xml_escape(origin),
        xml_escape(version)
    );
    for (ver, date, desc) in &items {
        let link = format!("{origin}/#release-{}", xml_escape(ver));
        let date_tag = if date.is_empty() {
            String::new()
        } else {
            format!("<pubDate>{date}T00:00:00Z</pubDate>")
        };
        let _ = writeln!(
            xml,
            "<item><title>Mandrh v{}</title><link>{link}</link><guid isPermaLink=\"false\">mandrh-v{}</guid>{date_tag}<description>{}</description></item>",
            xml_escape(ver),
            xml_escape(ver),
            xml_escape(desc)
        );
    }
    xml.push_str("</channel>\n</rss>\n");
    Ok(xml)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<(), SiteError> {
        self.skip_ws();
        let &b = self
            .bytes
            .get(self.pos)
            .ok_or_else(|| SiteError::SecurityViolation("Unexpected EOF in JSON-LD.".to_owned()))?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string(),
            b't' => self.expect_lit(b"true"),
            b'f' => self.expect_lit(b"false"),
            b'n' => self.expect_lit(b"null"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(SiteError::SecurityViolation(format!(
                "Invalid JSON-LD token at byte {}.",
                self.pos
            ))),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), SiteError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(SiteError::SecurityViolation(format!(
                "Invalid JSON-LD literal at byte {}.",
                self.pos
            )))
        }
    }

    fn parse_string(&mut self) -> Result<(), SiteError> {
        self.pos += 1; // opening '"'
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(());
                }
                b'\\' => {
                    self.pos += 1;
                    let &esc = self.bytes.get(self.pos).ok_or_else(|| {
                        SiteError::SecurityViolation("Truncated JSON-LD escape.".to_owned())
                    })?;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.pos += 1,
                        b'u' => {
                            let hex =
                                self.bytes.get(self.pos + 1..self.pos + 5).ok_or_else(|| {
                                    SiteError::SecurityViolation(
                                        "Truncated JSON-LD unicode escape.".to_owned(),
                                    )
                                })?;
                            if !hex.iter().all(u8::is_ascii_hexdigit) {
                                return Err(SiteError::SecurityViolation(
                                    "Invalid JSON-LD unicode escape.".to_owned(),
                                ));
                            }
                            self.pos += 5;
                        }
                        _ => {
                            return Err(SiteError::SecurityViolation(
                                "Invalid JSON-LD escape sequence.".to_owned(),
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(SiteError::SecurityViolation(
                        "Unescaped control character in JSON-LD string.".to_owned(),
                    ));
                }
                _ => self.pos += 1,
            }
        }
        Err(SiteError::SecurityViolation(
            "Unterminated JSON-LD string.".to_owned(),
        ))
    }

    fn parse_number(&mut self) -> Result<(), SiteError> {
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(SiteError::SecurityViolation(
                    "Invalid JSON-LD number.".to_owned(),
                ));
            }
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(SiteError::SecurityViolation(
                    "Invalid JSON-LD fraction.".to_owned(),
                ));
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(SiteError::SecurityViolation(
                    "Invalid JSON-LD exponent.".to_owned(),
                ));
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    fn parse_array(&mut self) -> Result<(), SiteError> {
        self.depth += 1;
        if self.depth > 32 {
            return Err(SiteError::SecurityViolation(
                "JSON-LD nesting exceeds depth limit.".to_owned(),
            ));
        }
        self.pos += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }
        loop {
            self.parse_value()?;
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(());
                }
                _ => {
                    return Err(SiteError::SecurityViolation(
                        "Expected ',' or ']' in JSON-LD array.".to_owned(),
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<(), SiteError> {
        self.depth += 1;
        if self.depth > 32 {
            return Err(SiteError::SecurityViolation(
                "JSON-LD nesting exceeds depth limit.".to_owned(),
            ));
        }
        self.pos += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(SiteError::SecurityViolation(
                    "Expected string key in JSON-LD object.".to_owned(),
                ));
            }
            self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(SiteError::SecurityViolation(
                    "Expected ':' in JSON-LD object.".to_owned(),
                ));
            }
            self.pos += 1;
            self.parse_value()?;
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(());
                }
                _ => {
                    return Err(SiteError::SecurityViolation(
                        "Expected ',' or '}' in JSON-LD object.".to_owned(),
                    ));
                }
            }
        }
    }
}

fn validate_json_ld_payload(payload: &str) -> Result<(), SiteError> {
    if payload.contains('<')
        || payload.contains('>')
        || payload.contains('&')
        || payload.contains('\u{2028}')
        || payload.contains('\u{2029}')
    {
        return Err(SiteError::SecurityViolation(
            "JSON-LD payload contains unescaped HTML or line-separator character.".to_owned(),
        ));
    }
    if payload.contains("FAQPage") {
        return Err(SiteError::SecurityViolation(
            "Forbidden FAQPage schema inside JSON-LD payload.".to_owned(),
        ));
    }
    let mut parser = JsonParser {
        bytes: payload.as_bytes(),
        pos: 0,
        depth: 0,
    };
    parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(SiteError::SecurityViolation(
            "Trailing garbage in JSON-LD payload.".to_owned(),
        ));
    }
    Ok(())
}

/// Validates and strips inert `<script type="application/ld+json">` blocks strictly inside `<head>`.
pub fn strip_and_verify_json_ld(html: &str) -> Result<(String, usize, usize), SiteError> {
    const OPEN: &str = "<script type=\"application/ld+json\">";
    const CLOSE: &str = "</script>";
    let lower = html.to_ascii_lowercase();
    let head_end = lower.find("</head>");
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    let mut offset = 0usize;
    let mut count = 0usize;
    let mut total_bytes = 0usize;

    while let Some(rel_start) = rest.find(OPEN) {
        let abs_start = offset + rel_start;
        if let Some(end_idx) = head_end
            && abs_start >= end_idx
        {
            return Err(SiteError::SecurityViolation(
                "JSON-LD <script> block must appear strictly inside <head>.".to_owned(),
            ));
        }
        out.push_str(&rest[..rel_start]);
        let after_open = &rest[rel_start + OPEN.len()..];
        let Some(rel_end) = after_open.find(CLOSE) else {
            return Err(SiteError::SecurityViolation(
                "Unterminated JSON-LD <script> block.".to_owned(),
            ));
        };
        let payload = &after_open[..rel_end];
        validate_json_ld_payload(payload)?;
        count += 1;
        total_bytes += payload.len();
        let consumed = rel_start + OPEN.len() + rel_end + CLOSE.len();
        rest = &rest[consumed..];
        offset += consumed;
    }
    out.push_str(rest);
    Ok((out, count, total_bytes))
}

fn count_json_ld_stats(dir: &Path) -> Result<(usize, usize), SiteError> {
    let mut count = 0usize;
    let mut bytes = 0usize;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            let (c, b) = count_json_ld_stats(&path)?;
            count += c;
            bytes += b;
        } else if path.extension().and_then(|e| e.to_str()) == Some("html") {
            let html = fs::read_to_string(&path)?;
            let (_stripped, c, b) = strip_and_verify_json_ld(&html)?;
            count += c;
            bytes += b;
        }
    }
    Ok((count, bytes))
}

fn verify_no_legacy_org_refs(path: &Path, text: &str) -> Result<(), SiteError> {
    let lower = text.to_ascii_lowercase();
    for forbidden in ["sharbhdev.github.io", "github.com/sharbhdev"] {
        if lower.contains(forbidden) {
            return Err(SiteError::SecurityViolation(format!(
                "Legacy organization URL '{forbidden}' leaked into {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn verify_hero_brand_assets_and_css_urls(out: &Path, css: &str) -> Result<(), SiteError> {
    let brand_dir = out.join("assets/brand");
    for legacy in ["hero-grid-dark.svg", "hero-grid-light.svg"] {
        if css.contains(legacy) {
            return Err(SiteError::SecurityViolation(format!(
                "CSS must not reference legacy hero SVG '{legacy}'."
            )));
        }
        if brand_dir.join(legacy).exists() {
            return Err(SiteError::SecurityViolation(format!(
                "Unexpected legacy hero SVG emitted: 'assets/brand/{legacy}'."
            )));
        }
    }
    let hero_jpg = brand_dir.join("foundry-hero.jpg");
    let meta = fs::metadata(&hero_jpg).map_err(|_| {
        SiteError::SecurityViolation("Required hero image missing: foundry-hero.jpg".to_owned())
    })?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(SiteError::SecurityViolation(
            "Hero image foundry-hero.jpg is empty or invalid.".to_owned(),
        ));
    }

    let mut rest = css;
    while let Some(idx) = rest.find("url(\"brand/") {
        let after = &rest[idx + "url(\"brand/".len()..];
        let Some(end) = after.find("\")") else {
            return Err(SiteError::SecurityViolation(
                "Unterminated CSS url(\"brand/...\").".to_owned(),
            ));
        };
        let rel = &after[..end];
        if rel.is_empty() || rel.contains('/') || rel.contains('\\') || rel.contains("..") {
            return Err(SiteError::SecurityViolation(format!(
                "Unsafe CSS brand asset URL '{rel}'."
            )));
        }
        let target = brand_dir.join(rel);
        if !target.is_file() {
            return Err(SiteError::SecurityViolation(format!(
                "CSS references missing brand asset 'assets/brand/{rel}'."
            )));
        }
        rest = &after[end + 2..];
    }
    Ok(())
}

fn strip_authorized_island_script(html: &str, boot_sri: &str, wasm_sri: &str) -> String {
    let tag = format!(
        "<script type=\"module\" src=\"/assets/island/boot.js\" integrity=\"{boot_sri}\" crossorigin=\"anonymous\" data-island=\"studio\" data-wasm-url=\"/assets/island/mn_island.wasm\" data-wasm-integrity=\"{wasm_sri}\"></script>"
    );
    html.replace(&tag, "")
}

fn strip_authorized_arcade_script(
    html: &str,
    game_id: u32,
    boot_sri: &str,
    wasm_sri: &str,
) -> String {
    let tag = format!(
        "<script type=\"module\" src=\"/assets/arcade/boot.js\" integrity=\"{boot_sri}\" crossorigin=\"anonymous\" data-arcade=\"mandrh\" data-game-id=\"{game_id}\" data-wasm-url=\"/assets/arcade/mn_arcade.wasm\" data-wasm-integrity=\"{wasm_sri}\"></script>"
    );
    html.replace(&tag, "")
}

fn strip_authorized_flagship_script(
    html: &str,
    game_id: u32,
    boot_sri: &str,
    wasm_sri: &str,
) -> String {
    let tag = format!(
        "<script type=\"module\" src=\"/assets/flagship/boot.js\" integrity=\"{boot_sri}\" crossorigin=\"anonymous\" data-flagship=\"mandrh\" data-game-id=\"{game_id}\" data-wasm-url=\"/assets/flagship/mn_flagship.wasm\" data-wasm-integrity=\"{wasm_sri}\"></script>"
    );
    html.replace(&tag, "")
}

fn verify_tree(
    root: &Path,
    dir: &Path,
    island_sris: Option<(&str, &str)>,
    arcade_sris: Option<(&str, &str)>,
    flagship_sris: Option<(&str, &str)>,
) -> Result<(), SiteError> {
    let allowed_island_js = root.join("assets").join("island").join("boot.js");
    let allowed_island_wasm = root.join("assets").join("island").join("mn_island.wasm");
    let allowed_arcade_js = root.join("assets").join("arcade").join("boot.js");
    let allowed_arcade_wasm = root.join("assets").join("arcade").join("mn_arcade.wasm");
    let allowed_flagship_js = root.join("assets").join("flagship").join("boot.js");
    let allowed_flagship_wasm = root
        .join("assets")
        .join("flagship")
        .join("mn_flagship.wasm");
    let studio_html = root.join("play").join("studio").join("index.html");
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            verify_tree(root, &path, island_sris, arcade_sris, flagship_sris)?;
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext == "wasm" {
            let ok_island = island_sris.is_some()
                && path == allowed_island_wasm
                && fs::metadata(&path)?.len() <= MAX_ISLAND_WASM_BYTES as u64;
            let ok_arcade = arcade_sris.is_some()
                && path == allowed_arcade_wasm
                && fs::metadata(&path)?.len() <= MAX_ARCADE_WASM_BYTES as u64;
            let ok_flagship = flagship_sris.is_some()
                && path == allowed_flagship_wasm
                && fs::metadata(&path)?.len() <= MAX_FLAGSHIP_WASM_BYTES as u64;
            if !ok_island && !ok_arcade && !ok_flagship {
                return Err(SiteError::SecurityViolation(format!(
                    "Unexpected wasm artifact: {}",
                    path.display()
                )));
            }
        }
        if ext == "js" {
            let meta = fs::metadata(&path)?;
            let is_island_boot = island_sris.is_some()
                && path == allowed_island_js
                && meta.len() <= MAX_ISLAND_BOOT_JS_BYTES as u64;
            let is_arcade_boot = arcade_sris.is_some()
                && path == allowed_arcade_js
                && meta.len() <= MAX_ARCADE_BOOT_JS_BYTES as u64;
            let is_flagship_boot = flagship_sris.is_some()
                && path == allowed_flagship_js
                && meta.len() <= MAX_FLAGSHIP_BOOT_JS_BYTES as u64;
            if !is_island_boot && !is_arcade_boot && !is_flagship_boot {
                return Err(SiteError::SecurityViolation(format!(
                    "Unauthorized or tampered script artifact: {}",
                    path.display()
                )));
            }
        }
        if matches!(ext, "xml" | "txt" | "svg") {
            let text = fs::read_to_string(&path)?;
            verify_no_legacy_org_refs(&path, &text)?;
        }
        if ext == "html" {
            let meta = fs::metadata(&path)?;
            if meta.len() > HTML_RAW_HARD_CAP {
                return Err(SiteError::BudgetExceeded(format!(
                    "Page exceeds 128 KiB cap: {}",
                    path.display()
                )));
            }
            let html = fs::read_to_string(&path)?;
            verify_no_legacy_org_refs(&path, &html)?;
            let (mut stripped, _cnt, _bytes) = strip_and_verify_json_ld(&html)?;
            if path == studio_html
                && let Some((boot_sri, wasm_sri)) = island_sris
            {
                stripped = strip_authorized_island_script(&stripped, boot_sri, wasm_sri);
            }
            if let Some((boot_sri, wasm_sri)) = flagship_sris {
                for game in &mn_flagship::FLAGSHIP_GAMES {
                    if path == root.join("play").join(game.slug).join("index.html") {
                        stripped = strip_authorized_flagship_script(
                            &stripped, game.id, boot_sri, wasm_sri,
                        );
                    }
                }
            }
            if let Some((boot_sri, wasm_sri)) = arcade_sris {
                for game in ARCADE_GAMES {
                    if path == root.join("play").join(game.slug).join("index.html") {
                        stripped =
                            strip_authorized_arcade_script(&stripped, game.id, boot_sri, wasm_sri);
                    }
                }
            }
            if stripped.to_ascii_lowercase().contains("<script") {
                return Err(SiteError::SecurityViolation(format!(
                    "Forbidden <script> tag found in {}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Recursively verifies zero-WASM static builds (fail-closed if any `.wasm` appears).
pub fn verify_output(out: &Path) -> Result<(), SiteError> {
    verify_output_with_bundles(out, false, false, false)
}

/// Recursively verifies optional airlocked `mn-island` build with zero arcade/flagship WASM.
pub fn verify_output_with_island(out: &Path, expect_island: bool) -> Result<(), SiteError> {
    verify_output_with_bundles(out, expect_island, false, false)
}

/// Recursively verifies optional airlocked `mn-island` and `mn-arcade` builds.
pub fn verify_output_with_assets(
    out: &Path,
    expect_island: bool,
    expect_arcade: bool,
) -> Result<(), SiteError> {
    verify_output_with_bundles(out, expect_island, expect_arcade, false)
}

/// Recursively verifies zero Tier-1 JS, optional `mn-island`, `mn-arcade`, and `mn-flagship`
/// WASM bundles, no unauthorized `<script>`, page caps, `_headers`, and required routes.
pub fn verify_output_with_bundles(
    out: &Path,
    expect_island: bool,
    expect_arcade: bool,
    expect_flagship: bool,
) -> Result<(), SiteError> {
    let island_owned = if expect_island {
        let boot_bytes = fs::read(out.join("assets/island/boot.js"))?;
        let wasm_bytes = fs::read(out.join("assets/island/mn_island.wasm"))?;
        if !wasm_bytes.starts_with(b"\0asm") || wasm_bytes.len() > MAX_ISLAND_WASM_BYTES {
            return Err(SiteError::SecurityViolation(
                "Invalid or oversized assets/island/mn_island.wasm.".to_owned(),
            ));
        }
        let boot_sri = format!("sha256-{}", base64_encode(&sha256_digest(&boot_bytes)));
        let wasm_sri = format!("sha256-{}", base64_encode(&sha256_digest(&wasm_bytes)));
        if boot_bytes != mn_island::boot::STUDIO_BOOT_JS.as_bytes() {
            return Err(SiteError::SecurityViolation(
                "Tampered assets/island/boot.js.".to_owned(),
            ));
        }
        Some((boot_sri, wasm_sri))
    } else {
        None
    };
    let arcade_owned = if expect_arcade {
        let boot_bytes = fs::read(out.join("assets/arcade/boot.js"))?;
        let wasm_bytes = fs::read(out.join("assets/arcade/mn_arcade.wasm"))?;
        if !wasm_bytes.starts_with(b"\0asm") || wasm_bytes.len() > MAX_ARCADE_WASM_BYTES {
            return Err(SiteError::SecurityViolation(
                "Invalid or oversized assets/arcade/mn_arcade.wasm.".to_owned(),
            ));
        }
        let expected_boot = mn_arcade::boot::render_boot_js();
        if boot_bytes != expected_boot.as_bytes() {
            return Err(SiteError::SecurityViolation(
                "Tampered assets/arcade/boot.js.".to_owned(),
            ));
        }
        let boot_sri = format!("sha256-{}", base64_encode(&sha256_digest(&boot_bytes)));
        let wasm_sri = format!("sha256-{}", base64_encode(&sha256_digest(&wasm_bytes)));
        Some((boot_sri, wasm_sri))
    } else {
        None
    };
    let flagship_owned = if expect_flagship {
        let boot_bytes = fs::read(out.join("assets/flagship/boot.js"))?;
        let wasm_bytes = fs::read(out.join("assets/flagship/mn_flagship.wasm"))?;
        if !wasm_bytes.starts_with(b"\0asm") || wasm_bytes.len() > MAX_FLAGSHIP_WASM_BYTES {
            return Err(SiteError::SecurityViolation(
                "Invalid or oversized assets/flagship/mn_flagship.wasm.".to_owned(),
            ));
        }
        let expected_boot = mn_flagship::boot::render_boot_js();
        if boot_bytes != expected_boot.as_bytes() {
            return Err(SiteError::SecurityViolation(
                "Tampered assets/flagship/boot.js.".to_owned(),
            ));
        }
        let boot_sri = format!("sha256-{}", base64_encode(&sha256_digest(&boot_bytes)));
        let wasm_sri = format!("sha256-{}", base64_encode(&sha256_digest(&wasm_bytes)));
        Some((boot_sri, wasm_sri))
    } else {
        None
    };
    let island_sris = island_owned.as_ref().map(|(b, w)| (b.as_str(), w.as_str()));
    let arcade_sris = arcade_owned.as_ref().map(|(b, w)| (b.as_str(), w.as_str()));
    let flagship_sris = flagship_owned
        .as_ref()
        .map(|(b, w)| (b.as_str(), w.as_str()));
    verify_tree(out, out, island_sris, arcade_sris, flagship_sris)?;
    let headers_path = out.join("_headers");
    if headers_path.is_file() {
        let headers_text = fs::read_to_string(&headers_path)?;
        let global_section = headers_text.split("\n/").next().unwrap_or("");
        for req in [
            "script-src 'none'",
            "object-src 'none'",
            "Referrer-Policy: strict-origin-when-cross-origin",
            "Cache-Control: no-cache, must-revalidate",
        ] {
            if !global_section.contains(req) {
                return Err(SiteError::SecurityViolation(format!(
                    "_headers '/*' missing required directive '{req}'."
                )));
            }
        }
        if global_section.contains("script-src 'self'") {
            return Err(SiteError::SecurityViolation(
                "_headers '/*' must not contain script-src 'self'.".to_owned(),
            ));
        }
    }
    verify_redirects_no_shadowing(out)?;
    let index_html_bytes = fs::read(out.join("index.html"))?;
    verify_index_html_gzip_cap(&index_html_bytes)?;
    let assets_dir = out.join("assets");
    let mut css_files = Vec::new();
    for entry in fs::read_dir(&assets_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("css") {
            let fname = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    SiteError::SecurityViolation("Non-UTF-8 CSS filename in assets/.".to_owned())
                })?
                .to_owned();
            css_files.push((fname, path));
        }
    }
    css_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut site_css_count = 0usize;
    let mut themes_css_count = 0usize;
    let mut nx_css_count = 0usize;
    let mut combined_css = String::new();
    for (fname, path) in &css_files {
        if fname == "site.css" || fname == "themes.css" || fname == "nx.css" {
            return Err(SiteError::SecurityViolation(format!(
                "Unhashed CSS artifact forbidden: assets/{fname}"
            )));
        }
        let meta = fs::metadata(path)?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(SiteError::SecurityViolation(format!(
                "CSS artifact missing or empty: assets/{fname}"
            )));
        }
        let css_bytes = fs::read(path)?;
        let css_text = std::str::from_utf8(&css_bytes).map_err(|_| {
            SiteError::SecurityViolation(format!("assets/{fname} is not valid UTF-8."))
        })?;
        if let Some(hash) = fname
            .strip_prefix("site.")
            .and_then(|s| s.strip_suffix(".css"))
        {
            let is_sha12 = hash.len() == 12
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
            if !is_sha12 {
                return Err(SiteError::SecurityViolation(format!(
                    "Invalid hashed CSS filename: assets/{fname}"
                )));
            }
            let actual_hash = site_css_version_hash_for(css_text);
            if hash != actual_hash {
                return Err(SiteError::SecurityViolation(format!(
                    "CSS hash mismatch for assets/{fname} (actual={actual_hash})."
                )));
            }
            verify_site_css_gzip_cap(&css_bytes)?;
            site_css_count += 1;
        } else if let Some(hash) = fname
            .strip_prefix("themes.")
            .and_then(|s| s.strip_suffix(".css"))
        {
            let is_sha12 = hash.len() == 12
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
            if !is_sha12 {
                return Err(SiteError::SecurityViolation(format!(
                    "Invalid hashed CSS filename: assets/{fname}"
                )));
            }
            let actual_hash = site_css_version_hash_for(css_text);
            if hash != actual_hash {
                return Err(SiteError::SecurityViolation(format!(
                    "CSS hash mismatch for assets/{fname} (actual={actual_hash})."
                )));
            }
            themes_css_count += 1;
        } else if let Some(hash) = fname
            .strip_prefix("nx.")
            .and_then(|s| s.strip_suffix(".css"))
        {
            let is_sha12 = hash.len() == 12
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
            if !is_sha12 {
                return Err(SiteError::SecurityViolation(format!(
                    "Invalid hashed CSS filename: assets/{fname}"
                )));
            }
            let actual_hash = site_css_version_hash_for(css_text);
            if hash != actual_hash {
                return Err(SiteError::SecurityViolation(format!(
                    "CSS hash mismatch for assets/{fname} (actual={actual_hash})."
                )));
            }
            let full_sha = sha256_hex(&css_bytes);
            if full_sha != EXPECTED_NX_CSS_SHA256 {
                return Err(SiteError::SecurityViolation(format!(
                    "assets/{fname} SHA-256 mismatch: expected '{EXPECTED_NX_CSS_SHA256}', got '{full_sha}'."
                )));
            }
            let gz_len = gzip_len(&css_bytes)?;
            if gz_len > NX_CSS_GZIP_HARD_CAP {
                return Err(SiteError::BudgetExceeded(format!(
                    "assets/{fname} gzip size {gz_len} B exceeds {NX_CSS_GZIP_HARD_CAP} B cap."
                )));
            }
            nx_css_count += 1;
        }
        combined_css.push_str(css_text);
        combined_css.push('\n');
    }
    if site_css_count != 1 {
        return Err(SiteError::SecurityViolation(format!(
            "Expected exactly 1 assets/site.<sha12>.css file, found {site_css_count}."
        )));
    }
    if themes_css_count != 1 {
        return Err(SiteError::SecurityViolation(format!(
            "Expected exactly 1 assets/themes.<sha12>.css file, found {themes_css_count}."
        )));
    }
    if nx_css_count != 1 {
        return Err(SiteError::SecurityViolation(format!(
            "Expected exactly 1 assets/nx.<sha12>.css file, found {nx_css_count}."
        )));
    }
    verify_no_duplicate_keyframes(&combined_css)?;
    verify_hero_brand_assets_and_css_urls(out, &combined_css)?;
    webfont::verify_webfonts_and_css_urls(out, &combined_css)?;
    for rel in [
        "index.html",
        "docs/index.html",
        "docs/mandrh/index.html",
        "specs/index.html",
        "specs/abi/index.html",
        "adr/index.html",
        "adr/0001-two-ring-abi/index.html",
        "gates/index.html",
        "learn/index.html",
        "learn/quickstart/index.html",
        "learn/katas/index.html",
        "learn/troubleshooting/index.html",
        "learn/cookbook-mn0/index.html",
        "learn/cookbook-mn1/index.html",
        "learn/cookbook-mn2/index.html",
        "learn/cookbook-mn3/index.html",
        "learn/cookbook-pr/index.html",
        "play/index.html",
        "play/studio/index.html",
        "play/summit/index.html",
        "play/ratchet/index.html",
        "play/cuckoo/index.html",
        "play/budget/index.html",
        "play/iommu/index.html",
        "play/cap/index.html",
        "play/fork/index.html",
        "reference/index.html",
        "docs/search/index.html",
        "showcase/index.html",
        "brand/index.html",
        "assets/mark.svg",
        "assets/mark-light.svg",
        "assets/brand/foundry-hero.jpg",
        "assets/brand/icon.jpg",
        "assets/brand/avatar-mark-512.png",
        "assets/brand/og-foundry-1200x630.jpg",
        "rss.xml",
        "sitemap.xml",
        "robots.txt",
        "llms.txt",
        "favicon.ico",
        "assets/favicon-32x32.png",
        "assets/apple-touch-icon.png",
        "assets/social-preview.png",
        "assets/print/mark-dark.svg",
        "assets/print/mark-light.svg",
        "assets/print/sticker-diecut.svg",
        "assets/wallpapers/desktop-mandrh-alpenglow-2560x1440.jpg",
        "assets/wallpapers/desktop-mandrh-obsidian-ridge-2560x1440.jpg",
        "assets/wallpapers/ultrawide-mandrh-alpenglow-3440x1440.jpg",
        "assets/wallpapers/mobile-mandrh-alpenglow-1290x2796.jpg",
        "assets/wallpapers/mobile-mandrh-crescent-peak-1290x2796.jpg",
    ] {
        let path = out.join(rel);
        let meta = fs::metadata(&path).map_err(|_| {
            SiteError::SecurityViolation(format!("Required site artifact missing: {rel}"))
        })?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(SiteError::SecurityViolation(format!(
                "Required site artifact missing or empty: {rel}"
            )));
        }
    }
    for rel in [
        "favicon.ico",
        "assets/favicon-32x32.png",
        "assets/apple-touch-icon.png",
    ] {
        let bytes = fs::read(out.join(rel))?;
        if bytes.is_empty() || bytes.len() > og::FAVICON_HARD_CAP {
            return Err(SiteError::BudgetExceeded(format!(
                "Favicon '{rel}' size {} B out of range (1..={} B).",
                bytes.len(),
                og::FAVICON_HARD_CAP
            )));
        }
        if rel.ends_with(".ico") {
            if bytes.len() <= 22
                || bytes[..8] != [0, 0, 1, 0, 1, 0, 32, 32]
                || !bytes[22..].starts_with(&og_card::PNG_SIGNATURE)
            {
                return Err(SiteError::InvalidManifest(format!(
                    "Favicon '{rel}' missing valid PNG-in-ICO header."
                )));
            }
        } else if !bytes.starts_with(&og_card::PNG_SIGNATURE) {
            return Err(SiteError::InvalidManifest(format!(
                "Favicon '{rel}' missing PNG signature."
            )));
        }
    }
    for &slug in og::ROUTE_OG_SLUGS {
        let rel = format!("assets/og/{slug}.png");
        let path = out.join(&rel);
        if !path.is_file() {
            return Err(SiteError::SecurityViolation(format!(
                "Required OG card missing: {rel}"
            )));
        }
        let bytes = fs::read(&path)?;
        if bytes.is_empty() || bytes.len() > og::OG_CARD_HARD_CAP {
            return Err(SiteError::BudgetExceeded(format!(
                "OG card '{rel}' size {} B out of range (1..={} B).",
                bytes.len(),
                og::OG_CARD_HARD_CAP
            )));
        }
        if !bytes.starts_with(&og_card::PNG_SIGNATURE) {
            return Err(SiteError::InvalidManifest(format!(
                "OG card '{rel}' missing PNG signature."
            )));
        }
    }
    Ok(())
}

fn collect_html_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), SiteError> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_html_files(root, &path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("html")
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

fn verify_redirects_no_shadowing(out: &Path) -> Result<(), SiteError> {
    let redirects_path = out.join("_redirects");
    let text = match fs::read_to_string(&redirects_path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    let mut rules: Vec<(String, bool)> = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(src) = parts.next() else {
            continue;
        };
        if parts.next().is_none() {
            return Err(SiteError::InvalidManifest(format!(
                "Invalid _redirects rule on line {}: missing destination.",
                idx + 1
            )));
        }
        let status = parts.next().unwrap_or("302");
        if !matches!(status, "301" | "302") || !src.starts_with('/') {
            continue;
        }
        let (path, is_prefix) = match src.strip_suffix("/*") {
            Some(prefix) => (prefix.trim_matches('/').to_owned(), true),
            None => (src.trim_matches('/').to_owned(), false),
        };
        rules.push((path, is_prefix));
    }
    if rules.is_empty() {
        return Ok(());
    }
    let mut html_files = Vec::new();
    collect_html_files(out, out, &mut html_files)?;
    html_files.sort();
    for rel in html_files {
        for (rule_path, is_prefix) in &rules {
            let shadowed = if *is_prefix {
                rule_path.is_empty()
                    || rel == *rule_path
                    || rel.starts_with(&format!("{rule_path}/"))
                    || rel == format!("{rule_path}.html")
            } else if rule_path.is_empty() {
                rel == "index.html"
            } else {
                rel == format!("{rule_path}/index.html")
                    || rel == format!("{rule_path}.html")
                    || rel == *rule_path
            };
            if shadowed {
                let display_src = match (*is_prefix, rule_path.is_empty()) {
                    (true, true) => "/*".to_owned(),
                    (true, false) => format!("/{rule_path}/*"),
                    (false, _) => format!("/{rule_path}"),
                };
                return Err(SiteError::SecurityViolation(format!(
                    "Static HTML file '{rel}' shadows _redirects rule '{display_src}'."
                )));
            }
        }
    }
    Ok(())
}

fn gzip_bytes(bytes: &[u8]) -> Result<Vec<u8>, SiteError> {
    let mut out = Vec::new();
    {
        use std::io::Write as _;
        let mut enc = flate2::GzBuilder::new()
            .mtime(0)
            .operating_system(0)
            .write(&mut out, flate2::Compression::best());
        enc.write_all(bytes)?;
        enc.finish()?;
    }
    Ok(out)
}

fn gzip_len(bytes: &[u8]) -> Result<usize, SiteError> {
    Ok(gzip_bytes(bytes)?.len())
}

fn verify_index_html_gzip_cap(bytes: &[u8]) -> Result<(), SiteError> {
    let out_len = gzip_len(bytes)?;
    if out_len > INDEX_HTML_GZIP_HARD_CAP {
        return Err(SiteError::BudgetExceeded(format!(
            "index.html gzip size {out_len} B exceeds {INDEX_HTML_GZIP_HARD_CAP} B cap."
        )));
    }
    Ok(())
}

fn verify_site_css_gzip_cap(bytes: &[u8]) -> Result<(), SiteError> {
    let out_len = gzip_len(bytes)?;
    if out_len > SITE_CSS_GZIP_HARD_CAP {
        return Err(SiteError::BudgetExceeded(format!(
            "assets/site.*.css gzip size {out_len} B exceeds {SITE_CSS_GZIP_HARD_CAP} B cap."
        )));
    }
    Ok(())
}

fn verify_no_duplicate_keyframes(css: &str) -> Result<(), SiteError> {
    let mut seen = std::collections::BTreeSet::new();
    let mut rest = css;
    while let Some(idx) = rest.find("@keyframes") {
        let after = &rest[idx + "@keyframes".len()..];
        let trimmed = after.trim_start();
        let name: String = trimmed
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !name.is_empty() && !seen.insert(name.clone()) {
            return Err(SiteError::InvalidManifest(format!(
                "Duplicate @keyframes declaration '{name}' across emitted assets/*.css."
            )));
        }
        rest = trimmed;
    }
    Ok(())
}

/// Clean-room `Apache-2.0` inline SVG icons. Utility-bar icons use the canonical Vyuha 16x16 paths; remaining icons render from `srx-icons` packed `0.25 px` vector IR.
pub fn icon(name: &str) -> &'static str {
    use crate::ir::{IconStyle, OpticalSize, render_svg_inner};
    use crate::ui_icons::lookup_ui_icon;
    use std::collections::HashMap;
    use std::sync::OnceLock;

    match name {
        "layers" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3L14.2 9.8L21 12L14.2 14.2L12 21L9.8 14.2L3 12L9.8 9.8Z"/></svg>"#;
        }
        "rows" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6H20M4 12H20M4 18H20"/><circle cx="9" cy="6" r="2" fill="currentColor" stroke="none"/><circle cx="15" cy="12" r="2" fill="currentColor" stroke="none"/><circle cx="11" cy="18" r="2" fill="currentColor" stroke="none"/></svg>"#;
        }
        "palette" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="13.5" cy="6.5" r="0.75" fill="currentColor"/><circle cx="17.5" cy="10.5" r="0.75" fill="currentColor"/><circle cx="8.5" cy="7.5" r="0.75" fill="currentColor"/><circle cx="6.5" cy="12.5" r="0.75" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.93 0 1.65-.75 1.65-1.69 0-.44-.18-.84-.44-1.12-.29-.29-.44-.65-.44-1.13a1.64 1.64 0 0 1 1.67-1.67h2c3.05 0 5.56-2.5 5.56-5.55C21.97 6.01 17.46 2 12 2Z"/></svg>"#;
        }
        "sun" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 3V5M12 19V21M3 12H5M19 12H21M5.6 5.6L7 7M17 17L18.4 18.4M5.6 18.4L7 17M17 7L18.4 5.6"/></svg>"#;
        }
        "sun-moon" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20H16M12 16V20"/></svg>"#;
        }
        "moon" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 14.5A8 8 0 1 1 9.5 4A6.5 6.5 0 0 0 20 14.5Z"/></svg>"#;
        }
        "eye" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12C4.5 7.5 8 5.5 12 5.5C16 5.5 19.5 7.5 22 12C19.5 16.5 16 18.5 12 18.5C8 18.5 4.5 16.5 2 12Z"/><circle cx="12" cy="12" r="2.75"/></svg>"#;
        }
        "github" => {
            return r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5a12 12 0 0 0-3.79 23.4c.6.11.82-.26.82-.58v-2.03c-3.34.73-4.04-1.61-4.04-1.61-.55-1.39-1.33-1.76-1.33-1.76-1.09-.74.08-.73.08-.73 1.2.09 1.84 1.24 1.84 1.24 1.07 1.84 2.81 1.31 3.5 1 .11-.78.42-1.31.76-1.61-2.66-.3-5.47-1.33-5.47-5.93 0-1.31.47-2.38 1.24-3.22-.12-.3-.54-1.52.12-3.18 0 0 1.01-.32 3.3 1.23a11.5 11.5 0 0 1 6 0c2.29-1.55 3.3-1.23 3.3-1.23.66 1.66.24 2.88.12 3.18.77.84 1.24 1.91 1.24 3.22 0 4.61-2.81 5.63-5.48 5.92.43.37.81 1.1.81 2.22v3.29c0 .32.22.7.83.58A12 12 0 0 0 12 .5Z"/></svg>"#;
        }
        _ => {}
    }

    const FALLBACK: &str = r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true"><circle cx="12" cy="12" r="9"/></svg>"#;
    const ICON_NAMES: &[&str] = &[
        "arrow-right",
        "external-link",
        "shield",
        "terminal",
        "check",
        "download",
        "code",
        "x",
        "play",
        "book-open",
        "cpu",
    ];
    static CACHE: OnceLock<HashMap<&'static str, String>> = OnceLock::new();

    let cache = CACHE.get_or_init(|| {
        let mut map = HashMap::with_capacity(ICON_NAMES.len());
        for &site_name in ICON_NAMES {
            let ir_id = match site_name {
                "x" => "close",
                "code" => "file-code",
                other => other,
            };
            let Some(spec) = lookup_ui_icon(ir_id) else {
                continue;
            };
            let inner = render_svg_inner(spec.vector, OpticalSize::Size24, IconStyle::Outline);
            map.insert(
                site_name,
                format!(
                    r#"<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{inner}</svg>"#
                ),
            );
        }
        map
    });

    cache.get(name).map_or(FALLBACK, String::as_str)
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
            island_dir: None,
            arcade_dir: None,
            flagship_dir: None,
            fonts_dir: None,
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
        assert!(home.contains("hero-bg"));
        assert!(home.contains("assets/brand/foundry-hero.jpg"));
        assert!(home.contains("Built by Tantrh"));
        assert!(home.contains("https://tantrh.com/investors/"));
        assert!(home.contains("class=\"icon\""));
        assert!(home.contains("twitter:card"));
        assert!(out_a.join("assets/og/home.png").is_file());
        assert!(home.contains("nx-stepper"));
        assert!(home.contains("nx-bento"));
        assert!(home.contains("nx-compare"));
        assert!(home.contains("nx-flow"));
        assert!(home.contains("TANTRH ECOSYSTEM"));
        assert!(!home.to_ascii_lowercase().contains("sharbh vyuha"));
        assert!(!home.to_ascii_lowercase().contains("trika"));
        assert!(home.contains("5-Min Quickstart"));
        assert!(home.contains("Live Studio"));
        assert!(home.contains("Build-Verified") || home.contains("Workspace Crate Matrix"));
        let learn_html = fs::read_to_string(out_a.join("learn/index.html"))?;
        assert!(learn_html.contains("34 local <code>rustc_test</code> katas"));
        assert!(learn_html.contains("Complete 34 rustc_test katas"));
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
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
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
        build(&opts)?;
        verify_output(&out)?;
        assert!(out.join(".nojekyll").is_file());
        let robots = fs::read_to_string(out.join("robots.txt"))?;
        assert!(robots.contains("Allow: /"));
        assert!(!robots.contains("Sitemap:"));
        let html = fs::read_to_string(out.join("index.html"))?;
        assert!(html.contains("content=\"noindex,follow\""));
        assert!(html.contains("https://mandrh.dev/"));
        let css_hash = site_css_version_hash();
        let themes_hash = themes_css_version_hash();
        let nx_hash = nx_css_version_hash();
        assert!(html.contains(&format!("/mandrh/assets/site.{css_hash}.css")));
        assert!(html.contains(&format!("/mandrh/assets/themes.{themes_hash}.css")));
        assert!(html.contains(&format!("/mandrh/assets/nx.{nx_hash}.css")));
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
        assert!(verify_output(&out).is_err());
        let _ = fs::remove_dir_all(&out);
        Ok(())
    }

    #[test]
    fn sha256_sri_matches_nist_vectors() {
        assert_eq!(
            base64_encode(&sha256_digest(b"")),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
        assert_eq!(
            base64_encode(&sha256_digest(b"abc")),
            "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
        );
    }

    #[test]
    fn verify_output_rejects_unauthorized_js_file() -> Result<(), SiteError> {
        let out = tmp_dir("bad-js");
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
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
        assert!(verify_output(&out).is_err());
        let _ = fs::remove_dir_all(&out);
        Ok(())
    }

    #[test]
    fn base_css_and_shell_enforce_tantrh_density_concentric_radii_and_mobile_44px()
    -> Result<(), SiteError> {
        let out = tmp_dir("tantrh-parity");
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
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
        verify_output(&out)?;
        let css_hash = site_css_version_hash();
        let themes_hash = themes_css_version_hash();
        let nx_hash = nx_css_version_hash();
        assert!(!out.join("assets/site.css").exists());
        assert!(!out.join("assets/themes.css").exists());
        assert!(!out.join("assets/nx.css").exists());
        let nx_css = fs::read_to_string(out.join(format!("assets/nx.{nx_hash}.css")))?;
        assert_eq!(nx_css, NX_CSS);
        assert_eq!(sha256_hex(nx_css.as_bytes()), EXPECTED_NX_CSS_SHA256);
        assert!(nx_css.contains(".stage-panes"));
        let css = fs::read_to_string(out.join(format!("assets/site.{css_hash}.css")))?;
        assert!(
            !css.contains("nx-step-enter"),
            "site.<sha12>.css must not inline nx.css rules"
        );
        for needle in [
            "--mn-r-xs:6px;",
            "--mn-r-ctrl:10px;",
            "--mn-r-md:12px;",
            "--mn-r-lg:14px;",
            "--nx-r-ctrl:var(--mn-r-ctrl);",
            "max-width:1280px;",
            "@media (min-width:1080px)",
            ".brand-link .nav-pill-hide,.nav-pill-hide{display:none !important}",
            "(max-width:760px) and (pointer:coarse)",
            ".site-header::before",
            ".nav-primary",
            ".appearance-trigger-dot",
            ".appearance-trigger",
            ".hero-band",
            ".hero-bg",
            ".stage-shell",
            ".stage-topbar",
            ".cli-strip-label",
            "min-height:44px",
            "@media (max-width:640px)",
            ".showcase-stage",
            ".zone-0-demo",
            "#density-compact:checked",
            "#density-normal:checked",
            "#density-comfortable:checked",
            "#morph-f0:checked",
            "#morph-f1:checked",
            "#morph-f2:checked",
            "#morph-f3:checked",
            "#morph-f4:checked",
            "#morph-f5:checked",
            ".swatch-chip svg",
            "td code{white-space:nowrap}",
            ".nx-flow-wrap .nx-flow-svg{min-width:0}",
        ] {
            assert!(css.contains(needle), "missing CSS token/rule: {needle}");
        }
        assert!(css.contains("content:\"Auto\";"));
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
        assert!(css.contains("body.page-dense .page-backdrop"));
        assert!(BASE_CSS.contains("clip-path: inset(50%);"));
        assert!(!BASE_CSS.contains("clip: rect(0, 0, 0, 0);"));
        assert!(css.contains("user-select:all"));
        assert!(css.contains("grid-template-columns:repeat(2,minmax(0,1fr))"));
        assert!(css.contains(".cli-strip"));
        assert!(css.contains(".proof-receipt"));
        assert!(
            css.contains(":root:has(#mn-theme-light:checked) .forge-beam::before{opacity:0}"),
            "light mode must hide .forge-beam::before sliver"
        );
        assert!(
            css.contains("@media (prefers-color-scheme:light){:root:has(#mn-theme-auto:checked) .forge-beam::before,:root:not(:has(#mn-theme-dark:checked)):not(:has(#mn-theme-light:checked)) .forge-beam::before{opacity:0}\n}"),
            "prefers-color-scheme light auto mode must hide .forge-beam::before sliver"
        );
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
        let expected_themes_href = format!("assets/themes.{themes_hash}.css");
        let expected_nx_href = format!("assets/nx.{nx_hash}.css");
        assert!(
            html.contains(&expected_css_href),
            "index.html missing immutable stylesheet href {expected_css_href}"
        );
        assert!(
            html.contains(&expected_themes_href),
            "index.html missing immutable themes stylesheet href {expected_themes_href}"
        );
        assert!(
            html.contains(&format!(
                "<link rel=\"stylesheet\" href=\"/{expected_themes_href}\">\n<link rel=\"stylesheet\" href=\"/{expected_nx_href}\">"
            )),
            "index.html must link nx.<sha12>.css immediately after themes.<sha12>.css"
        );
        assert!(!html.contains("assets/site.css"));
        assert!(!html.contains("assets/themes.css"));
        assert!(!html.contains("assets/nx.css"));
        for needle in [
            "mobile-menu-btn",
            "mode-switch",
            "nav-primary",
            "appearance-trigger",
            "appearance-trigger-dot",
            "appearance-popover",
            "Color vision palette",
            "Vision",
            "nav-icon-btn",
            "read-progress",
            "morph-pop-link",
            "morph-slider",
            "morph-thumb",
            "morph-caption",
            "density-slider",
            "hero-band",
            "hero-bg",
            "hero-center",
            "hero-mark",
            "hero-badge",
            "stage-shell",
            "stage-topbar",
            "stage-panes",
            "stage-cli",
            "cli-strip-label",
            "telemetry-rail",
            "mobile-nav",
            "density-compact",
            "density-comfortable",
            "morph-f0",
            "morph-f5",
            "This page only.",
            "0 B JS &middot; 0 B telemetry &middot; 0 B third-party JS",
            "favicon.ico",
            "assets/brand/icon.jpg",
            "assets/favicon-32x32.png",
            "assets/apple-touch-icon.png",
            "showcase/",
            "cli-strip",
            "cargo xtask mn0",
            "Spec + Build-Verified",
            "proof-receipt",
            "id=\"content\"",
            "href=\"#content\"",
            "<meta name=\"color-scheme\" content=\"light dark\">",
            "title=\"Follow system theme\"",
            "<span class=\"sr-only\">Appearance</span>",
            "<span class=\"sr-only\">System</span>",
            "<span class=\"sr-only\">Vision</span>",
        ] {
            assert!(html.contains(needle), "missing shell marker: {needle}");
        }
        assert!(!html.contains("id=\"main\""));
        assert!(!html.contains("btn--primary"));
        assert!(!html.contains("stage-card"));
        assert!(!html.contains("stage-bar"));
        assert!(!html.contains("cli-label"));
        let ap_start = html.find("<div id=\"appearance-popover\"").unwrap_or(0);
        let ap_end = html[ap_start..]
            .find("</div>\n<nav id=\"mobile-nav\"")
            .unwrap_or(0);
        let ap_slice = &html[ap_start..ap_start + ap_end];
        for forbidden in ["F0", "F1", "F2", "F3", "F4", "F5", "SEAM-04"] {
            assert!(
                !ap_slice.contains(forbidden),
                "appearance popover leaks internal ID {forbidden}"
            );
        }
        let na_start = html.find("<div class=\"nav-actions\">").unwrap_or(0);
        let na_end = html[na_start..].find("</div>\n</div>").unwrap_or(0);
        let na_slice = &html[na_start..na_start + na_end];
        assert!(na_slice.contains("class=\"mode-switch\""));
        assert!(na_slice.contains("class=\"appearance-trigger\""));
        assert!(na_slice.contains("class=\"nav-icon-btn\""));
        assert!(!na_slice.contains("morph-trigger"));
        assert!(!na_slice.contains("density-trigger"));
        assert!(!na_slice.contains("pal-trigger"));
        assert!(!na_slice.contains("cvd-toggle"));
        let lanes_pos = html.find("class=\"hero-lanes\"").unwrap_or(0);
        let stage_pos = html.find("class=\"stage-shell\"").unwrap_or(0);
        let rail_pos = html.find("class=\"telemetry-rail\"").unwrap_or(0);
        assert!(stage_pos > 0 && lanes_pos > stage_pos && rail_pos > lanes_pos);
        let br_start = html.find("<div class=\"btn-row\">").unwrap_or(0);
        let br_end = html[br_start..].find("</div>").unwrap_or(0);
        let br_slice = &html[br_start..br_start + br_end];
        assert_eq!(
            br_slice.matches("<a ").count(),
            2,
            "hero must have at most 2 CTAs"
        );
        let docs_html = fs::read_to_string(out.join("docs/index.html"))?;
        assert!(docs_html.contains("class=\"page-dense\""));
        assert!(!docs_html.contains("class=\"page-backdrop\""));
        let gates_html = fs::read_to_string(out.join("gates/index.html"))?;
        assert!(gates_html.contains("class=\"page-dense\""));
        assert!(!gates_html.contains("class=\"page-backdrop\""));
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
    fn shared_icon_ir_renders_clean_svg() {
        let fallback = icon("__unknown_icon_name__");
        assert!(fallback.contains(r#"<circle cx="12" cy="12" r="9"/>"#));
        for name in [
            "arrow-right",
            "external-link",
            "shield",
            "terminal",
            "check",
            "download",
            "layers",
            "rows",
        ] {
            let svg = icon(name);
            assert!(svg.starts_with("<svg "), "icon {name} missing svg tag");
            assert_ne!(
                svg, fallback,
                "icon {name} fell back instead of resolving from srx-icons IR"
            );
        }
        assert!(!file_icons::FILE_ICON_SPECS.is_empty());
        assert!(!trinity_vectors::TRINITY_VECTORS.is_empty());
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
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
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
        verify_output_with_island(&out, true)?;
        assert!(verify_output(&out).is_err());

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
        assert!(verify_output_with_island(&out, true).is_err());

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
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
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
        verify_output_with_assets(&out, false, true)?;
        assert!(verify_output(&out).is_err());

        let headers = fs::read_to_string(out.join("_headers"))?;
        for game in ARCADE_GAMES {
            assert!(headers.contains(&format!(
                "/play/{}/*\n  ! Content-Security-Policy\n",
                game.slug
            )));
            assert_play_headers_no_inherited_duplicates(
                &headers,
                &format!("/play/{}/*", game.slug),
            );
            let html = fs::read_to_string(out.join("play").join(game.slug).join("index.html"))?;
            assert!(html.contains("data-arcade=\"mandrh\""));
            assert!(html.contains(&format!("data-game-id=\"{}\"", game.id)));
            assert!(html.contains("data-wasm-integrity=\"sha256-"));
        }
        let play_html = fs::read_to_string(out.join("play/index.html"))?;
        assert!(!play_html.contains("assets/arcade/boot.js"));

        fs::write(out.join("assets/arcade/boot.js"), b"console.log(1);")?;
        assert!(verify_output_with_assets(&out, false, true).is_err());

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
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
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
        verify_output_with_bundles(&out, false, false, true)?;
        assert!(verify_output(&out).is_err());

        let headers = fs::read_to_string(out.join("_headers"))?;
        let play_html = fs::read_to_string(out.join("play/index.html"))?;
        assert!(!play_html.contains("assets/flagship/boot.js"));
        for game in &mn_flagship::FLAGSHIP_GAMES {
            assert!(headers.contains(&format!(
                "/play/{}/*\n  ! Content-Security-Policy\n",
                game.slug
            )));
            assert_play_headers_no_inherited_duplicates(
                &headers,
                &format!("/play/{}/*", game.slug),
            );
            let html = fs::read_to_string(out.join("play").join(game.slug).join("index.html"))?;
            assert!(html.contains(game.title));
            assert!(html.contains("data-flagship=\"mandrh\""));
            assert!(html.contains(&format!("data-game-id=\"{}\"", game.id)));
            assert!(html.contains("data-wasm-integrity=\"sha256-"));
            assert!(play_html.contains(&format!("play/{}/", game.slug)));
        }

        fs::write(out.join("assets/flagship/boot.js"), b"console.log(1);")?;
        assert!(verify_output_with_bundles(&out, false, false, true).is_err());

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
        assert!(verify_site_css_gzip_cap(ok_css.as_bytes()).is_ok());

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
        assert!(verify_site_css_gzip_cap(&big).is_err());
        Ok(())
    }

    #[test]
    fn json_ld_validator_rejects_bad_faq_and_body_blocks() {
        let ok = "<html><head><script type=\"application/ld+json\">{\"@context\":\"https://schema.org\",\"@graph\":[{\"@type\":\"Organization\"}]}</script></head><body></body></html>";
        assert!(strip_and_verify_json_ld(ok).is_ok());

        let in_body = "<html><head></head><body><script type=\"application/ld+json\">{\"@type\":\"Organization\"}</script></body></html>";
        assert!(strip_and_verify_json_ld(in_body).is_err());

        let bad_json = "<html><head><script type=\"application/ld+json\">{bad:1,}</script></head><body></body></html>";
        assert!(strip_and_verify_json_ld(bad_json).is_err());

        let faq = "<html><head><script type=\"application/ld+json\">{\"@type\":\"FAQPage\"}</script></head><body></body></html>";
        assert!(strip_and_verify_json_ld(faq).is_err());

        let raw_lt = "<html><head><script type=\"application/ld+json\">{\"a\":\"<\"}</script></head><body></body></html>";
        assert!(strip_and_verify_json_ld(raw_lt).is_err());
    }

    #[test]
    fn verify_output_rejects_redirects_shadowing() -> Result<(), SiteError> {
        let out = tmp_dir("redirects-shadow");
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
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
        verify_output(&out)?;

        // Exact path shadowing: /investors -> investors/index.html
        let inv_dir = out.join("investors");
        fs::create_dir_all(&inv_dir)?;
        fs::write(
            inv_dir.join("index.html"),
            "<!doctype html><html><body></body></html>",
        )?;
        let Err(err) = verify_output(&out) else {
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
        let Err(err) = verify_output(&out) else {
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
        assert!(verify_output(&out).is_err());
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
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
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
        assert!(verify_output(&out).is_err());
        fs::write(
            out.join("llms.txt"),
            "legacy https://sharbhdev.github.io/\n",
        )?;
        assert!(verify_output(&out).is_err());
        let _ = fs::remove_dir_all(&out);
        Ok(())
    }

    #[test]
    fn website_canonical_respects_origin() -> Result<(), SiteError> {
        let out = tmp_dir("origin");
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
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
        assert!(verify_index_html_gzip_cap(b"<!doctype html><html></html>").is_ok());
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let big: Vec<u8> = (0..(INDEX_HTML_GZIP_HARD_CAP + 4096))
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state & 0xff) as u8
            })
            .collect();
        assert!(verify_index_html_gzip_cap(&big).is_err());
    }

    #[test]
    fn strip_css_comments_preserves_quoted_strings_and_rules() {
        let input = "/* banner comment\n   multiline */\n\n  html { color: red; }  \n/* inline */ .a { background: url(\"data:image/svg+xml,/*keep*/\");   color:   blue ;   padding: 0; }\n--mn-header-bg: #181021;\n.carousel-viewport { scroll-behavior: auto; }\n   \n";
        let out = strip_css_comments_and_blank_lines(input);
        assert!(!out.contains("banner comment"));
        assert!(!out.contains("multiline"));
        assert!(!out.contains("inline"));
        assert!(out.contains("url(\"data:image/svg+xml,/*keep*/\")"));
        assert!(out.contains("html{color:red}"));
        assert!(out.contains("--mn-header-bg:#181021;"));
        assert!(out.contains(".carousel-viewport{scroll-behavior:auto}"));
        assert!(!out.contains("\n\n"));
        assert!(out.ends_with('\n'));
    }

    #[test]
    fn gzip_bytes_is_deterministic_with_zero_mtime_and_os() -> Result<(), SiteError> {
        let payload = b"body{color:red;background:blue;}\n".repeat(16);
        let a = gzip_bytes(&payload)?;
        let b = gzip_bytes(&payload)?;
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
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        build(&BuildOptions {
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
        verify_output(&out)?;

        let css_hash = site_css_version_hash();
        let themes_hash = themes_css_version_hash();
        let nx_hash = nx_css_version_hash();
        let nx_rel = format!("assets/nx.{nx_hash}.css");
        let site_rel = format!("assets/site.{css_hash}.css");
        let themes_rel = format!("assets/themes.{themes_hash}.css");
        let nx_bytes = fs::read(out.join(&nx_rel))?;
        let site_bytes = fs::read(out.join(&site_rel))?;
        let themes_bytes = fs::read(out.join(&themes_rel))?;
        assert!(!out.join("assets/nx.css").exists());
        assert!(!out.join("assets/site.css").exists());
        assert!(!out.join("assets/themes.css").exists());
        assert_eq!(nx_bytes, NX_CSS.as_bytes());
        assert_eq!(sha256_hex(&nx_bytes), EXPECTED_NX_CSS_SHA256);

        let manifest = fs::read_to_string(out.join("build-manifest.json"))?;
        assert!(manifest.contains("\"schema_version\":2"));
        assert!(manifest.contains(&format!(
            "\"nx_css_sha256\":\"{}\"",
            sha256_hex(NX_CSS.as_bytes())
        )));
        assert!(manifest.contains("\"tier1_js_bytes\":0"));
        assert!(manifest.contains("\"js_bytes\":0"));
        assert!(manifest.contains("\"wasm_bytes\":0"));
        assert!(manifest.contains(&format!(
            "\"site_css_gzip_bytes\":{}",
            gzip_len(&site_bytes)?
        )));
        let expected_css_assets = format!(
            "\"css_assets\":[{{\"path\":\"{nx_rel}\",\"raw_bytes\":{},\"gzip_bytes\":{},\"sha256\":\"{}\"}},{{\"path\":\"{site_rel}\",\"raw_bytes\":{},\"gzip_bytes\":{},\"sha256\":\"{}\"}},{{\"path\":\"{themes_rel}\",\"raw_bytes\":{},\"gzip_bytes\":{},\"sha256\":\"{}\"}}]",
            nx_bytes.len(),
            gzip_len(&nx_bytes)?,
            sha256_hex(&nx_bytes),
            site_bytes.len(),
            gzip_len(&site_bytes)?,
            sha256_hex(&site_bytes),
            themes_bytes.len(),
            gzip_len(&themes_bytes)?,
            sha256_hex(&themes_bytes),
        );
        assert!(
            manifest.contains(&expected_css_assets),
            "manifest missing expected css_assets: {manifest}"
        );

        // Unhashed site.css or nx.css must fail verification.
        fs::write(out.join("assets/site.css"), b"body{}")?;
        assert!(verify_output(&out).is_err());
        fs::remove_file(out.join("assets/site.css"))?;
        fs::write(out.join("assets/nx.css"), NX_CSS.as_bytes())?;
        assert!(verify_output(&out).is_err());
        fs::remove_file(out.join("assets/nx.css"))?;

        // Wrong-digest nx.<sha12>.css must fail verification.
        let nx_backup = out.join(&nx_rel);
        fs::remove_file(&nx_backup)?;
        let bad_nx = b".nx-badge{color:red;}\n";
        let bad_nx_hash = site_css_version_hash_for(".nx-badge{color:red;}\n");
        let bad_nx_path = out.join(format!("assets/nx.{bad_nx_hash}.css"));
        fs::write(&bad_nx_path, bad_nx)?;
        assert!(verify_output(&out).is_err());
        fs::remove_file(&bad_nx_path)?;
        fs::write(&nx_backup, &nx_bytes)?;

        // Duplicate @keyframes across a second CSS file in assets/ must fail verification.
        fs::write(
            out.join("assets/extra.css"),
            b"@keyframes mn-progress-fill{from{opacity:0}to{opacity:1}}",
        )?;
        assert!(verify_output(&out).is_err());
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
        build(&BuildOptions {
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
        verify_output(&out_fonts)?;
        assert!(!out_fonts.join(&site_rel).exists());
        let font_html = fs::read_to_string(out_fonts.join("index.html"))?;
        assert!(!font_html.contains(&site_rel));
        let font_manifest = fs::read_to_string(out_fonts.join("build-manifest.json"))?;
        assert!(!font_manifest.contains(&site_rel));
        let mut emitted_site_css = Vec::new();
        for entry in fs::read_dir(out_fonts.join("assets"))? {
            let fname = entry?.file_name().to_string_lossy().into_owned();
            if fname.starts_with("site.") && fname.ends_with(".css") {
                emitted_site_css.push(fname);
            }
        }
        assert_eq!(emitted_site_css.len(), 1);
        assert!(font_html.contains(&format!("assets/{}", emitted_site_css[0])));
        assert!(font_manifest.contains(&format!("assets/{}", emitted_site_css[0])));

        let _ = fs::remove_dir_all(&out);
        let _ = fs::remove_dir_all(&fonts_dir);
        let _ = fs::remove_dir_all(&out_fonts);
        Ok(())
    }
}
