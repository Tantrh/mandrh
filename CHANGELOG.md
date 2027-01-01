# Changelog

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

## `0.0.1` — 2026-12-26

* Bootstrapped `Tantrh/mandrh` under sole `Apache-2.0` licensing inside Sharbh `ADR-0020` Act-2 stop-loss gates (`MN-0` to `MN-3`).
* Added pure-Rust zero-dependency workspace crates: `mn-abi`, `mn-sim`, `mn-vmm`, `mn-attest`, `mn-init`, and `mn-cli`.
* Added pure-Rust standalone tooling crates: `mn-xtask` (`docs`, `gates`, `plan`, `agents`, `site`, `uki-check`) and `mn-site` (`mandrh.dev` and `gh-pages` mirror).
* Added Grok CLI and Grok Build projections from `.agents/` through `cargo xtask agents render`.
* Adopted trunk-based worktrees, GitHub username `sarvex`, and commit email `sarvex@tantrh.com`.
* Added finalized Mandrh design, specs (`abi`, `uki`, `mesh`, `hypervisor`), ADRs (`0001`–`0005`), and brand system (`Alpenglow Rose` `345°`, Zone-2 `Padmaraga` + `Sphatika`).
* Started `Substrate-K` with `crates/mn-k` `K0` boot stub. `cargo xtask k0` checks the QEMU UART banner. `MN-3` stays `planned`.
* Recorded the 28 Dec 2026 industry critique in `CRITIQUE.md` against `origin/main` `22edaad`.
* Added MN-1 live host paths: `mn vacuum-check`, `mn fc-launch`, `mn tpm-live-check`, `cargo xtask uki-assemble`, and `cargo xtask mn1-live`. Primary gate `MN-1` stays `scaffold` until a Linux KVM boot measures. `VERSION` stays `0.0.1`.
* Added remaining live host paths: `mn swtpm-check`, `mn dm-live-check`, `mn prng-reseed-check`, and `mn mesh-live-check`. `swtpm` extends software `PCR 11` and leaves the host firmware TPM untouched. `dm-live-check` stays fail-closed without Linux root. Host `PRNG` reseed diverges fork branches. `MN-2` stays `scaffold` without a hardware quote.
* Booted `Substrate-K` `K7` on QEMU `virt,virtualization=on`. The `EL2` path enables Stage-2, traps `HVC`, and faults unmapped IPA `0x80000000`. Primary gate `MN-3` stays `planned`.
* Measured live `sha256` `dm-integrity` on Lima Linux root. `mn dm-live-check` writes a sector, rejects payload tamper, and stays fail-closed on Darwin. Primary gate `MN-1` stays `scaffold`.
* Booted `Substrate-K` `K8` on QEMU `virt,virtualization=on`. VMID `1` maps private IPA `0x41000000`. VMID `2` hides that IPA and faults the guest load. Primary gate `MN-3` stays `planned`.
* Measured live `aes-xts` `dm-crypt` on Lima Linux root. `mn dm-live-check` writes a sector, hides plaintext, and rejects a wrong key. `mn swtpm-check` increments a software NV counter. Primary gate `MN-1` stays `scaffold`.
* Measured stacked live `STATE` on Lima Linux root. `mn dm-live-check` opens `aes-xts` `dm-crypt` on `sha256` `dm-integrity`, hides plaintext, rejects a wrong key, and rejects ciphertext tamper. Primary gate `MN-1` stays `scaffold`.
* Bound `STATE` superblock epochs to a live `swtpm` NV counter. `mn state-nv-live-check` mounts, commits, and rejects rollback without host firmware TPM writes. `mn uki-pe-assemble` writes an unsigned `PE32+` UKI under gitignored `.mn-cache/`. `sbsign` stays pending without the tool and operator keys. Primary gate `MN-1` stays `scaffold`.
* Pointed `cargo xtask site check` at `crates/mn-site/assets/base.css` after `nx.css` moved into Prangri `pn-web`.
* Synced stale `K0`–`K8` receipts to the measured `K0`–`K31` QEMU boot. Primary gate `MN-3` stays `planned`.
* Added a pinned Firecracker hello guest boot path for the KVM lane. `mn fc-launch --execute` waits for guest serial and stays fail-closed without images. Primary gate `MN-1` stays `scaffold`.
* Recorded the KVM lane `guest_boot` receipt. The receipt reports `guest_ready=true` on the `hardware` backend. Added `guest_boot` to `.srx/mn1-live.baseline`. Primary gate `MN-1` stays `scaffold`.
* Replaced the custom `STATE` keystream in `mn-init` with `XChaCha20-Poly1305` (`v2`) behind `mn_crypto::Aead24` per `ADR-0006`, with `draft-irtf-cfrg-xchacha` test vectors and fork/snapshot nonce reseed enforcement.
* Unified branch and `pixman` compositor limits under `BranchBudget` and `PixmanWaylandCaps` constants (`1` default branch, `<= 4` hard cap, `<= 256 MiB` RAM) across specs, Kata 03, drills, and site/arcade copy, enforced by `cargo xtask docs check`.
