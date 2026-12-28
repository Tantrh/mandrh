# Mandrh Visual Design System

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Mandrh uses the **Himalayan Alpenglow Rose (`345°` OKLCH)** snow-clad sunrise palette:

| Theme | Polarity | `bg_canvas` | `fg_primary` | `accent_primary` | Dawn Glow | Contrast Floor |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `mandrh-dark` | `dark` | `#181021` | `#F8FAFC` | `#F472B6` | `#FDA4AF` | `>= 4.5:1` (`> 6.4:1` accent) |
| `mandrh-light` | `light` | `#F6E5F0` | `#1E1320` | `#AE195B` | `#F9A8D4` | `>= 4.5:1` (`> 6.4:1` accent) |

* **Zone-2 gemstone symmetry (`Sharbh Vyuha`):** `Sharbh` (`Manikya`, classical ruby, `41°` Rust), `Shulni` (`Marakata`, emerald, `166°`), `Prangri` (`Indranila`, sapphire `237°` + flame gold `76°`), and `Mandrh` (`Padmaraga`, lotus-sunrise ruby `345°` + `Sphatika`, snow-crystal).
* **3D Foundry master:** `brand/assets/foundry-hero.jpg` (`1344x756`) depicts Mount Mandara with a frosted snow-crystal peak, Padmaraga rose crystal core, upright brushed-silver crescent moon, and coiled metallic serpent on `#181021`.
* **Derived icon standard:** `srx-brand` derives `brand/assets/icon.jpg`, `brand/social/avatar-mark-512.png`, and Foundry wallpapers from `brand/assets/foundry-hero.jpg`.
* **Manifest lock:** `brand/manifest.yaml` records dimensions, byte counts, and SHA-256 digests for all 11 Foundry assets.
* **Safety separation:** `345°` clears `cedar_border` (`25°`) by `40°` (`ΔE_OK >= 0.08`) and passes CVD `ΔE_OK >= 0.12`.
* **Zone-1 rule:** Public front doors use plain English (`"Alpenglow Rose"`).
* **Token sources:** `brand/tokens.toml` (`schema_version = 1`) and `brand/themes/mandrh.toml` (`schema_version = 2`, strict flat TOML 1.0).
