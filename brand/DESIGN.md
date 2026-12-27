# Mandrh Visual Design System

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-26
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Mandrh adopts the **Himalayan Alpenglow Rose (`345°` OKLCH)** snow-clad sunrise palette:

| Theme | Polarity | `bg_canvas` | `fg_primary` | `accent_primary` | Dawn Glow | Contrast Floor |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `mandrh-dark` | `dark` | `#12141E` | `#F8FAFC` | `#F472B6` | `#FDA4AF` | `>= 4.5:1` (`> 6.4:1` accent) |
| `mandrh-light` | `light` | `#FDF7FA` | `#1E1320` | `#AE195B` | `#F9A8D4` | `>= 4.5:1` (`> 6.4:1` accent) |

* **Zone-2 gemstone symmetry (`Sharbh Vyuha`):** `Sharbh` (`Manikya`, classical ruby, `41°` Rust), `Shulni` (`Marakata`, emerald, `166°`), `Prangri` (`Indranila`, sapphire `237°` + flame gold `76°`), and `Mandrh` (`Padmaraga`, lotus-sunrise ruby `345°` + `Sphatika`, snow-crystal).
* **Safety separation:** `345°` clears `cedar_border` (`25°`) by `40°` (`ΔE_OK >= 0.08`) and passes CVD `ΔE_OK >= 0.12`.
* **Zone-1 rule:** Public front doors use plain English (`"Alpenglow Rose"`).
* **Token sources:** `brand/tokens.toml` (`schema_version = 1`) and `brand/themes/mandrh.toml` (`schema_version = 2`, strict flat TOML 1.0).
