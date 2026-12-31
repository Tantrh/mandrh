# Mandrh Iconography Specification

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **References:** [Verbal Identity Kit](./VOICE.md) | [Design System](./DESIGN.md) | [Tokens Manifest](./tokens.toml) | [Asset Manifest](./manifest.yaml)

## Zone-2 Origin and Gemstone Mapping

Mandrh derives its name and visual anchor from **Mount Mandara** (*Mandar Parvat*), the bedrock axis beneath the Sharbh triad (`Sharbh`, `Shulni`, `Prangri`).

* **Primary stones:** **`Padmaraga`** (lotus-sunrise ruby, `345°`) paired with **`Sphatika`** (snow-clad mountain crystal).
* **Four-pillar alignment:** `Sharbh` (`Manikya`, classical ruby), `Shulni` (`Marakata`, emerald), `Prangri` (`Indranila`, sapphire + flame gold), and `Mandrh` (`Padmaraga` + `Sphatika`).
* **3D Foundry raster masters:**
  * `./assets/foundry-hero.jpg` (`1344×756`) — Mount Mandara obsidian and Sphatika peak, Padmaraga rose crystal heart, upright brushed-silver crescent moon, and coiled serpent on `#181021`. Serves as the unified desktop and mobile `mandrh.dev` backdrop.
  * `./assets/icon.jpg` (`512×512`), `./social/avatar-mark-512.png` (`512×512`), `./assets/favicon.ico` (`32×32`), `./assets/favicon-32x32.png` (`32×32`), and `./assets/apple-touch-icon.png` (`180×180`) — Icons and favicons derived from `foundry-hero.jpg` via `srx-brand`. `icon.jpg` serves as the `mandrh.dev` navbar (`30×30`) and hero (`72×72` desktop, `52×52` mobile) mark.
  * `./assets/social-preview.png` (`1280×640`) — GitHub social preview card.
  * `brand/manifest.yaml` locks all `14` Foundry assets.
* **Social banners and wallpapers:**
  * `./social/x-header-foundry.jpg` (`1500×500`), `./social/linkedin-banner-foundry.jpg` (`1584×396`), `./social/youtube-banner-foundry.jpg` (`2560×1440`), and `./social/og-foundry-1200x630.jpg` (`1200×630`).
  * `./wallpapers/desktop-mandrh-foundry-2560x1440.jpg` (`2560×1440`), `./wallpapers/ultrawide-mandrh-foundry-3440x1440.jpg` (`3440×1440`), and `./wallpapers/mobile-mandrh-foundry-1290x2796.jpg` (`1290×2796`).
* **Geometric Register A marks:**
  * `./assets/mark.svg` (`256×256`) — Obsidian peak, snow-crystal summit, Padmaraga diamond core, upright crescent moon, and coiled serpent base on `#181021`.
  * `./assets/mono.svg` (`256×256`) — Monochrome `currentColor` silhouette (`20%` clear-space margin).
  * `./assets/lockup-dark.svg` (`520×128`) and `./assets/lockup-light.svg` (`520×128`) — Horizontal `Mandrh` wordmark lockups.
* **Print masters:** `brand/print/mark-dark.svg`, `brand/print/mark-light.svg`, and `brand/print/sticker-diecut.svg`.

## Generated Assets

<!-- srx:brand:start:inventory_assets -->
| Path | Size | Bytes | SHA-256 |
| :--- | :--- | ---: | :--- |
| `brand/assets/apple-touch-icon.png` | 180x180 | 25103 | `47d33e3cf3be` |
| `brand/assets/favicon-32x32.png` | 32x32 | 1630 | `b024bb992052` |
| `brand/assets/favicon.ico` | 32x32 | 1652 | `adf57fa2351a` |
| `brand/assets/foundry-hero.jpg` | 1344x756 | 64677 | `2795f1117fee` |
| `brand/assets/icon.jpg` | 512x512 | 30767 | `c7422296e692` |
| `brand/assets/lockup-dark.svg` | vector | 21522 | `40db5e89a8d7` |
| `brand/assets/lockup-light.svg` | vector | 21523 | `cf82bc70a9b2` |
| `brand/assets/mark-light.svg` | vector | 861 | `47efef7cc827` |
| `brand/assets/mark.svg` | vector | 861 | `9f458f1d2318` |
| `brand/assets/mono.svg` | vector | 506 | `46b59db067b5` |
| `brand/assets/social-banner.jpg` | 1200x630 | 63496 | `1f09bb9912a8` |
| `brand/assets/social-preview.png` | 1280x640 | 292338 | `f82581307f22` |
<!-- srx:brand:end:inventory_assets -->
