<p align="center">
  <img src="./brand/assets/mark.svg" alt="Mandrh geometric mark: snow-clad mountain peak with Alpenglow Rose sunrise rim and upright crescent" width="96" height="96" />
</p>

# Mandrh

**Isolate autonomous agents in hardware-verified compartments.** Apache-2.0. `v0.0.1` (`Pre-GA`).

Mandrh (`MAHN-dr`, `/ˈmɑːndr/`) is a capability-isolated Agentic Operating System substrate beneath `Sharbh`, `Shulni`, and `Prangri`. First-party code stays native under sole `Apache-2.0` licensing (`LICENSE`).

> **Status (`VERSION 0.0.1`):** Source-build experimental. `MN-0`, `MN-0.1`, and `MN-3.1` are measured native gates. `MN-0.2`, `MN-0.3`, `MN-1.1`–`MN-1.3`, and `MN-2.1` are modelled: they pass on software stand-ins only. Hardware `MN-1` Firecracker UKI boot, `MN-2` VFIO/SSI mesh, and `MN-3` Substrate-K remain scaffold or planned with no packaged `v0.1.0` installer or prebuilt Linux `UKI` release.

## Start Here

| Path | Goal | Entry Link |
| :--- | :--- | :--- |
| **1. First Run** | Run `mn doctor --json` and `mn sim --json` offline in under 5 minutes. | [learn/quickstart.md](./learn/quickstart.md) |
| **2. Practice Katas** | Run 12 `rustc_test` katas (`Kata 01..12`) in `.srx/learn-scratch/` covering stateful RPC fork/abort, QOI 2D tile codec, and zero-pixel intent scene graph (not an OS sandbox). | [learn/katas.yaml](./learn/katas.yaml) · `cargo xtask learn list` |
| **3. Interactive Labs** | Play 26 Flagship 3D games (Ridge, Vault, Breaker, Bastion, Latch, Vector, Sentinel, Green, Cue, Bowl, Rink, Stack, Maze, Cycle, Roll, Cross, Tank, Hop, Invade, Bomber, Meteor, Missile, Lander, Viper, Vortex, Dig), 6 OS arcade games, 6 drills, and WASM studio. | [mandrh.dev/play/](https://mandrh.dev/play/) |
| **4. First Change** | Create a detached worktree, install hooks, and commit as `sarvex` with DCO 1.1. | [CONTRIBUTING.md](./CONTRIBUTING.md) |
| **5. AI Tour** | Open a read-only onboarding tour in Grok CLI or Grok Build. | [.agents/doors/onboard.md](./.agents/doors/onboard.md) · [mandrh.dev/learn/](https://mandrh.dev/learn/) |

## Install (`0.0.1`)

Pre-GA `0.0.1` binaries, manifests, and multi-arch OCI images ship on every supported channel.

| Channel | Command |
| :--- | :--- |
| **Homebrew** | `brew tap Tantrh/tap && brew install Tantrh/tap/mandrh` |
| **Scoop (Windows)** | `scoop bucket add sharbh https://github.com/Tantrh/scoop-bucket && scoop install sharbh/mandrh` |
| **Verified POSIX Installer** | `curl -fsSL https://sharbh.dev/install.sh \| sh -s -- --tool mandrh` |
| **Verified PowerShell Installer** | `iwr -useb https://sharbh.dev/install.ps1 \| iex` (pass `-Tool mandrh`) |
| **Nix Flake** | `nix run github:Tantrh/mandrh -- --version` (or `github:Tantrh/packages#mandrh`) |
| **WinGet, AUR, Chocolatey** | Manifests live at [Tantrh/packages](https://github.com/Tantrh/packages) |
| **`cargo-binstall`** | `[package.metadata.binstall]` in `crates/mn-cli/Cargo.toml` |
| **OCI Container (`linux/amd64`, `arm64`)** | `docker run --rm ghcr.io/tantrh/mandrh:0.0.1 --version` |

Verify `SHA256SUMS.sig` with OpenSSH and `.srx/allowed_signers` (principal `sarvex@mandrh`), or verify SLSA v1 provenance:

```sh
ssh-keygen -Y verify -f .srx/allowed_signers -I sarvex@mandrh -n file -s SHA256SUMS.sig < SHA256SUMS
gh attestation verify <archive-file> --repo Tantrh/mandrh
gh attestation verify oci://ghcr.io/tantrh/mandrh:0.0.1 --owner Tantrh
```

## What Mandrh Delivers

* **Two-Ring Capability ABI:** Freezes a `12`-operation transport-free micro-core (`mn-abi-v1`) verified on `#![no_std]` `mn-sim`, with higher services versioned via `mandrh:abi@0.1.0-preview`.
* **Speculative World Branching:** Splits `fork_world()` into Tier A (`Linux KVM` + `Firecracker >= 1.19.0`, quiesced `userfaultfd`, `VMGenID` + `PRNG` reseed barrier) and Tier B (storage + capability `CoW`). Unmerged branches stay sealed at `AirgapLocal` and emit declarative `IntentPatch` proposals.
* **Hardened Zero-SSH Appliances:** Replaces passwordless host `sudo` and silent disk wipes with public-key/`SPAKE2+` USB seeds, unconditional `TPM PCR 11` locking, `dm-crypt` + `dm-integrity` bound to a `TPM` NV counter, and atomic A/B `VACUUM INTO` database rollback.
* **Attested Fleet & Static Web:** Binds hardware quotes to channel state (`MN-ATTEST-V1`), enforces one-way `mandrh -> sharbh` consumption with the `sharbh-binaries.lock` verifier, `Firecracker >= 1.19.0` + Cloud Hypervisor VFIO plan (`7b57d56`, `616af75`), XWayland/VFIO policy and audit hash chain (`0ae231a`), four-lane membrane and SAS pairing (`5c042d2`), native UKI planner and `MN-1..MN-3` cookbooks (`d622466`, `616af75`, `10` katas incl. `Kata 05..10`), `ADR-0033` framed Host RPC `0x0D90..=0x0D96` (`mn rpc-sim`, stateful `fork`/`abort` with full WASM doctor parity `a458ba3`), `virtio-vsock` credential-proxy airlock and `mn proxy-check` (`2fa60e1`), zero-pixel intent scene graph with ARIA guard (`090e35e`), native QOI 2D tile codec and `mn tile-check` (`363800e`), canonical G13 `mandrh` palette `#181021`/`#F6E5F0` and 48-state Vyuha parity (`055ff3f`), Phase 2 visual craft (`0acc078`), `allowed_signers` guard, flash seed validation, and `mn hw-probe` (`02d8694`, `d3a0b91`), Wave S `#![no_std]` scheduler/IRQ remap and `dm-verity` verifier (`1d63d8f`), capability IPC blob store and `STATE` AEAD vault (`e64de97`), SSI mesh placement router and Stage-2 MMIO guard (`3fece0e`), `Summit Bowl` 3D bowling for the 10-game suite (`5149511`), `/investors` 301 redirect to `tantrh.com` (`96f1083`), and icon-only header utility controls (`4943cdc`), Wave T quiesced CoW snapshot codec and 7-op `AF_UNIX` `rpc-call` (`67d61645e`), `K_comp` keywrap and `EROFS` validator (`5729e8796`), `seccomp-bpf` compiler and `#![no_std]` vCPU trap dispatcher (`01e33b955`), `#![no_std]` ABI wire codecs and monotonic CRL registry (`c5992a787`), and `TOKEN_DIFF_WASHOUT` diff tokens (`1d3f238c8`), Wave U `Summit Rink` 3D air hockey and 44-game Vyuha directory (`7b56451ef`), TPM 2.0 event-log replay and `virtio-vsock` flow control (`93f0255f7`), unified `#morph-popover` density, 44 px mobile targets, rose-light theme, and mobile tabs (`ca2f08a1f`, `2a9e7b85c`), and SEV-SNP/TDX/CCA quote parser and `#![no_std]` IOMMU page table (`0a299918f`), Wave V blueprint grid and ambient backdrop (`371596dfc`), `Summit Stack` (48 games) and katas 11–12 (`55f9a0c28`), PE32+ UKI Authenticode verifier and VirtIO 1.2 vring guard (`7a7d136e8`), and `#![no_std]` virtual timer wheel and SPAKE2+ enrollment transcript (`fec989e38`), Wave W systemd-boot A/B assessment and cgroup v2 limits (`c29ddd88f`), `#![no_std]` SPSC `cap_ring` and DER X.509 chain verifier (`947c1a176`), flagship PBR v2 shaders and `learn/cookbook-pr.md` (`79c15a8db`), standalone `#density-popover` and pill padding (`cf4703d8c`), and full-site `.page-backdrop` stacking context (`ea4d999da`), Wave X UEFI GPT A/B verifier and `#![no_std]` MSI-X `irq_router` (`0c678e3c9`), `uffd` CoW pager and BLAKE3 `ratchet_session` (`41185f3a1`), unified canonical navbar (`643cd39e5`), and `Summit Maze` (`75bb23b7f`, `52`-game, 13-genre Vyuha directory), Wave Y `#![no_std]` `cap_table` and OpenSSH `SSHSIG` verifier (`eaa967491`), `#![no_std]` `mem_arena` and Ethernet/IPv4 `net_tap` filter (`c4b856441`), `Kata 13` vsock CID guard and 1:1 Maze-to-Kata wiring (`5c022f7ea`, 52 Vyuha katas), and `mn_theme_v3` with 4-plane CSS parallax (`f83f6e005`), Wave Z `#![no_std]` `uart_console` and `virtio_blk` guard (`77b083484`), and `Summit Cycle` 3D neon light-cycles (`c8d145522`, `56`-game, `14`-genre Vyuha directory), Wave AA `initrd_cpio` verifier and `#![no_std]` `acpi_dmar` parser (`6165ba8`), `quote_cache` and `virtio_rng` reseed guard (`2e11922`), `mn --version` and native release pipeline (`d8eac2a`), and halved site padding with balanced Light/Dark backdrop (`d59999a`), Wave AB `Summit Roll` 3D marble sky-run and katas 14–15 (`89f23b289`, `60`-game suite), `#![no_std]` `cap_audit` ring and `cmdline_policy` guard (`70e225b40`), full pill CTA buttons (`e145bb463`), Windows release zip staging (`4c47e40f5`), and Mandrh 3D Foundry brand kit (`22edaade3`), Wave AC `#![no_std]` `pci_ecam` filter and `attest_token` verifier (`bfe456610`), `Summit Cross` 3D neon lane-hopper and Kata 16 (`e3546c36d`, `64`-game, `64`-kata Vyuha suite), `virtio_balloon` controller and `sysctl_policy` guard (`8ff810277`), and `#![no_std]` `msr_filter` and RFC 9052 `cose_sign1` verifier (`af4c3e840`, `91` CLI commands), Wave AD `Summit Tank` 3D tank arena and Kata 17 (`81599c352`, `68`-game suite), `#![no_std]` `quota_ledger` and UEFI `secureboot_db` verifier (`98a971461`, `93` CLI commands), and synced full-bleed backdrop with unified Sharbh navbar across Light/Dark modes (`7a3978624`), Wave AE RFC 9711 `eat_claims` and `LUKS2` header verifiers (`cf8129d27`), system light-mode foundry backdrop (`6e471da78`), and `Summit Hop` 3D iso-pyramid with Kata 18 (`55da3d645`, 72-game, 72-kata suite), Wave AF `#![no_std]` `cpuid_filter` and VirtIO 1.2 `virtio_fs` jail (`4febe0991`), and `Substrate-K` `K0` UART stub (`ae94dd0f7`), Wave AG trunk worktree landing rules (`455a50f7b`) and Ubuntu 26.04 `qemu-system-arm` CI runner fix, Wave AH MN-1 live vacuum and Firecracker launch (`280a62c`), Tier B `virtio-vsock` dirty-rect viewport server (`7610d73aa`, `ADR-0037`) and `mn viewport-serve`/`viewport-call` (`4145c36fa`), and `Substrate-K` `K1`–`K5` booted on QEMU (`27aa602`..`cd1d3448c`: EL1/SVC/`mn-abi`, Stage-1 `W^X` MMU + GICv2 IRQ, frame pool, EL0 sandbox, and ASID domains), Wave AI live `swtpm` PCR 11, `dm-integrity` Lima measurement, host PRNG reseed, and `Substrate-K` `K7`–`K8` Stage-2/VMID isolation (`b272d2068`, `74e2f72ac`), `Summit Invade` 3D formation defender and Kata 19 (`afdf05b96`, `76`-game, `76`-kata quartet parity), and real QOI dirty-rect tiles over `AF_UNIX FramePull` (`dec4c6ff4`, `ADR-0037`), Wave AJ `Substrate-K` `K10`–`K11` EL2 trapped vMMIO/vIRQ injection, Stage-2 XN and WFI traps, virtual counter, and EL2 cap check (`977b10ecf`, `fc75610f0`), Wave AK `Summit Bomber` 3D grid arena and Kata 20 (`9c21ca24a`, `80`-game, `80`-kata quartet parity), `Substrate-K` `K12`–`K13` EL2 `W^X` MMU, `CNTHP` preemption, cross-VM `CapRing` IPC, and dual-core SMP EL2 parallel VMID isolation (`bcdf8bf1a`, `23d9cd3ac`), and light-mode hero-mark emblem (`6b8080555`), Wave AL `Summit Meteor` 3D vector field and Kata 21 (`844fa7ec8`, `84`-game, `84`-kata quartet parity) and `Substrate-K` `K14` nested S1+S2 MMU, `HPFAR_EL2` trap, and hardware GICv2 `GICH`/`GICV` vIRQ (`f28b9b9f3`), Wave AM `Summit Missile` 3D sky shield and Kata 22 (`3036e71`, `88`-game, `88`-kata quartet parity) and `Substrate-K` `K15`–`K18` (`EL2 -> EL1 -> EL0` `VirtIO-MMIO v2` `virtio-rng`, `VirtIO 1.2` split-virtqueue DMA and rogue-GPA guard `e7dbbf7f5`, chained `virtio-blk` DMA `67e9cf953`, and `FDT` v17 `DTB`, `PSCI 0.2`, and trapped `PL011` `vUART` ANSI sanitization `1ab9ebd`), Wave AN `Summit Lander` 3D lunar descent and Kata 23 (`6a179eebe`, `92`-game, `92`-kata quartet parity), `Substrate-K` `K19`–`K21` (`VPIDR`/`TID3`/`vGICD` `5df0662b8`, hardware `CNTV` `PPI 27` vTimer / Stage-2 `RO` / `PSCI` reset `12c437425`, live ARM `SMMUv3` `IOMMU` `0de25ac36`), Lima `dm-crypt` and live `swtpm` NV counter (`2f856c06c`), and `MN-ASSURE-01..06` (`f6d327369`), Wave AO `Substrate-K` `K22` (`PCIe ECAM` Bus-0 scan `StreamID 8` `BME=0` and `SMMUv3` Stage-2 `STE` binding `df3f70cfd`) and `prng_reseed` OS `RandomState` entropy (`fa1d47ee5`), Wave AP `Substrate-K` `K23` (`PCIe` `virtio-rng` DMA and `SMMUv3` `F_TRANSLATION` fault `3cb32a634`), `HOST_RPC_FLAG_EXT_TLV` / `HostStatusV2` / `WorldForkV2` (`8d39bc7d0`), and `MN-ASSURE-04`/`05` M1 lockfile hardening and micro-core checks (`6a6807a76`), Wave AQ `Summit Viper` 3D centipede shooter and Kata 24 (`8734e2af4`, `96`-game, `96`-kata quartet parity), Wave AR `Summit Vortex` 3D tube shooter and Kata 25 (`100`-game, `100`-kata quartet parity, `6b45cfb19`), Wave AS `Summit Dig` 3D subterranean tunneler and Kata 26 (`104`-game, `104`-kata quartet parity, `fb351badf`), `Substrate-K` `K26`–`K27` (`4 KiB L3` `SMMUv3` DMA isolation, `F_PERMISSION` RO fault, and kernel-text guard `6c4bda05b`; `SMMUv3` `EVENTQ` `SPI 106` preemption of rogue EL1 driver VM and live quarantine `88774b333`), Wave AT `Substrate-K` `K28` (`PCIe MSI-X` via SMMUv3-remapped `GICv2M` doorbell and `CMD_SYNC` `SPI 108` `7855dd1b4`), `MN-ASSURE-01`/`06` M3 quote-TLV guard, `srx_assure_v1` chain, and liveness (`c7922a5b5`), `M1` check, minifier, deterministic gzip, immutable CSS, and manifest v2 (`869dcd742`), and `srx-brand check` (`54b2713be`), `cargo-binstall` metadata (`fafe35f83`), 3D Foundry favicons, `icon.jpg` marks, and unified `foundry-hero` backdrop (`7908ccb45`), `Substrate-K` `K24`–`K25` (`EL1` driver-VM PCIe passthrough, `SMMUv3` DMA isolation, `INTx` vIRQ `d66455a17`; driver-VM crash quarantine, `SMMUv3` `VMID` rebind, hot restart DMA, `CapRing` entropy relay `107bbb40d`), stacked Lima `dm-crypt` on `dm-integrity` `STATE` (`ab28598f0`), `MN-ASSURE-02`/`03` (`eb43f167e`), and `flake.nix` + multi-arch OCI (`616ee23af`), keeps `mandrh.dev` core routes at `0 B` JS (`script-src 'none'`, `0 B` WASM, `Sharbh Nerd Font` WOFF 1.0 webfonts `e6ab733`, `srx-icons` IR `a169c65`) with opt-in detached-CSP `/play/studio/` (`mn-island`), 6-game 3D OS arcade (`mn-arcade`), and 13-game 3D Flagship Suite (`mn-flagship`, `aa5e7c9`, `5b49339`, `75bb23b7`: Ridge, Vault, Breaker, Bastion, Latch, Vector, Sentinel, Green, Cue, Bowl, Rink, Stack, Maze), plus Wave 21 `Summit Defend` and Kata 27 (108-game, 108-kata quartet parity), Wave AU `Substrate-K` `K30` SMMUv3 Stage-1 CD IOVA translation and `GERROR` `SPI 109` recovery (`cc84dc063`, `920fc6042`), `MN1` live `STATE` NV and unsigned UKI (`03543fec3`), `pn-web` zero-JS components (`4043cbd9e`), `MN-ASSURE-06` liveness gate (`dfb5ecb58`), and legacy SVG cleanup (`a38122472`), Wave AV `Substrate-K` `K31` SMMUv3 2-level `STRTAB`, `TLBI_NH_VA` revocation, and Stage-1 ASID switch (`f831011b6`), `0x0007` 7 B TLV header and 8 pinned Sharbh binaries (`d0b545f30`), `M2` locked `nx.<sha12>.css` (`e5cde8f09`), and `M3` `0 B` JS Tier-1 `script-src 'none'` (`2abfbb33c`), and keeps `tantrh.github.io/mandrh` at `0 B` JS and `0 B` WASM. Wave 22 adds `Summit Joust` 3D aerial lance dueler and Kata 28 (112-game, 112-kata quartet parity). Wave AW tracks `Summit Joust` (`c2f914886`), `M4` hero fold, light solid bg, header consolidation, and selector normalization (`1876872d7`), and measured `Substrate-K` `K0`–`K31` receipts (`c67689181`, `da94a14eb`). Wave 23 adds `Summit Climb` 3D neon girder climber and Kata 29 (`29-hammer-charge-decay`, 116-game, 116-kata quartet parity). Wave AX tracks `Summit Climb` (`42acfecf9`) and canonical `400`/`500`/`700` CSS font weights and inline code chips (`8365b275f`). Wave 24 adds `Summit Blitz` 3D neon arena survivor and Kata 30 (`30-electrode-safe-spawn`, 120-game, 120-kata quartet parity). Wave 25 adds `Summit Slice` 3D neon territory slicer and Kata 31 (`31-flood-reach-count`, 124-game, 124-kata quartet parity). Wave AY tracks `Summit Blitz` (`65e74a909`) and light-mode forge-beam polish with Tantrh UI headings (`b01e9fc37`). Wave AZ tracks `Summit Slice` (`62c04ceef`, 124-game, 124-kata quartet parity) and `mandrh` flow manifest with `srx-flow` delegator (`d630ae3e3`). Wave 26 adds `Summit Burst` 3D neon odd-r hex orb cannon with `Aegis Pierce`, `Fork-Undo`, and Kata 32 (`32-ceiling-anchor-drop`, 128-game, 128-kata quartet parity). Wave 27 adds `Summit Dash` 3D neon subterranean cavern digger with `Aegis Brace`, `Fork-Undo`, and Kata 33 (`33-crush-zone-check`, 132-game, 132-kata quartet parity). Wave BA tracks `Summit Burst` (`d9afa858c`) and prebuilt `tools-target` hook routing (`307ab9330`). Wave BB tracks `Summit Dash` Kata 33 (`2acf9a071`, 132-game, 132-kata quartet parity).

## Verify Locally

```sh
cargo test --workspace
cargo test --manifest-path crates/mn-xtask/Cargo.toml
cargo test --manifest-path crates/mn-site/Cargo.toml
cargo xtask docs check
cargo xtask gates check
cargo xtask plan check
cargo xtask agents render
cargo xtask agents check
cargo xtask site check
cargo xtask uki-check
cargo xtask k0
```

## Documentation Map

* **Master Design:** [design/mandrh.md](./design/mandrh.md)
* **Specifications:** [specs/abi.md](./specs/abi.md) | [specs/uki.md](./specs/uki.md) | [specs/mesh.md](./specs/mesh.md) | [specs/hypervisor.md](./specs/hypervisor.md)
* **ADRs:** [adr/README.md](./adr/README.md)
* **Brand & Voice:** [brand/VOICE.md](./brand/VOICE.md) | [brand/DESIGN.md](./brand/DESIGN.md) | [brand/ICONOGRAPHY.md](./brand/ICONOGRAPHY.md)
* **Governance:** [LICENSE](./LICENSE) | [TRADEMARKS.md](./TRADEMARKS.md) | [SECURITY.md](./SECURITY.md) | [CONTRIBUTING.md](./CONTRIBUTING.md)
* **Industry Critique:** [CRITIQUE.md](./CRITIQUE.md)

<p align="center">
  <img src="./brand/assets/social-preview.png" alt="Mandrh Register A social preview card" width="720" />
</p>

## Brand, Print Pack & Wallpapers

* **Print Vector Pack (Register A):** [brand/print/README.md](./brand/print/README.md) — solid-fill dark, light, and die-cut sticker SVGs ([live gallery](https://mandrh.dev/brand/#print-pack)).
* **Wallpapers (Alpenglow Rose):** [brand/wallpapers/README.md](./brand/wallpapers/README.md) — deterministic desktop (`2560x1440`), ultrawide (`3440x1440`), and mobile (`1290x2796`) wallpapers ([live gallery](https://mandrh.dev/brand/#wallpapers)).
* **Social Kit:** [brand/social/README.md](./brand/social/README.md) — canonical Open Graph card and copy rules.

## Website & Mirror

* **Primary Site (Cloudflare Pages, SRI-pinned `prefs.js` on core routes; opt-in WASM on `/play/`):** [https://mandrh.dev/](https://mandrh.dev/) (`mandrh.com` and `www.*` redirect with `301` + HSTS)
* **Engineering Mirror (GitHub Pages, `0 B` JS/WASM):** [https://tantrh.github.io/mandrh/](https://tantrh.github.io/mandrh/)
* **Tantrh Ecosystem (four product repositories):** [Sharbh](https://sharbh.dev/) (`sr`/`srx` ADE, [GitHub](https://github.com/Tantrh/sharbh)) · [Shulni](https://shulni.dev/) (`sn`/`.sn` language, [GitHub](https://github.com/Tantrh/shulni)) · [Prangri](https://prangri.dev/) (`pn` GUI toolkit, [GitHub](https://github.com/Tantrh/prangri)) · [Mandrh](https://mandrh.dev/) (`mn` OS substrate, [ADR-0033](https://sharbh.dev/docs/adr/0033-mandrh/))
