<p align="center">
  <img src="./brand/assets/mark.svg" alt="Mandrh geometric mark: snow-clad mountain peak with Alpenglow Rose sunrise rim and upright crescent" width="96" height="96" />
</p>

# Mandrh

**Isolate autonomous agents in hardware-verified compartments.** Apache-2.0. `v0.0.1` (`Pre-GA`).

Mandrh (`MAHN-dr`, `/ˈmɑːndr/`) is a capability-isolated Agentic Operating System substrate beneath `Sharbh`, `Shulni`, and `Prangri`. First-party code stays pure Rust under sole `Apache-2.0` licensing (`LICENSE`).

> **Status (`VERSION 0.0.1`):** Source-build experimental (`MN-0`–`MN-2` scaffolds pass locally). No packaged `v0.1.0` installer or prebuilt Linux `UKI` release ships yet.

## What Mandrh Delivers

* **Two-Ring Capability ABI:** Freezes a `12`-operation transport-free micro-core (`mn-abi-v1`) verified on `#![no_std]` `mn-sim`, with higher services versioned via `mandrh:abi@0.1.0-preview`.
* **Speculative World Branching:** Splits `fork_world()` into Tier A (`Linux KVM` + `Firecracker >= 1.19.0`, quiesced `userfaultfd`, `VMGenID` + `PRNG` reseed barrier) and Tier B (storage + capability `CoW`). Unmerged branches stay sealed at `AirgapLocal` and emit declarative `IntentPatch` proposals.
* **Hardened Zero-SSH Appliances:** Replaces passwordless host `sudo` and silent disk wipes with public-key/`SPAKE2+` USB seeds, unconditional `TPM PCR 11` locking, `dm-crypt` + `dm-integrity` bound to a `TPM` NV counter, and atomic A/B `VACUUM INTO` database rollback.
* **Attested Fleet & Static Web:** Binds hardware quotes to channel state (`MN-ATTEST-V1`), keeps `mandrh.dev` at `0 B` JS and `0 B` WASM under `script-src 'none'`, and enforces one-way `mandrh -> sharbh` consumption (`sharbh-binaries.lock`).

## Verify Locally

```sh
cargo test --workspace
cargo test --manifest-path crates/mn-xtask/Cargo.toml
cargo test --manifest-path crates/mn-site/Cargo.toml
cargo xtask docs check
cargo xtask gates check
cargo xtask plan check
cargo xtask agents check
cargo xtask site check
cargo xtask uki-check
```

## Documentation Map

* **Master Design:** [design/mandrh.md](./design/mandrh.md)
* **Specifications:** [specs/abi.md](./specs/abi.md) | [specs/uki.md](./specs/uki.md) | [specs/mesh.md](./specs/mesh.md) | [specs/hypervisor.md](./specs/hypervisor.md)
* **ADRs:** [adr/README.md](./adr/README.md)
* **Brand & Voice:** [brand/VOICE.md](./brand/VOICE.md) | [brand/DESIGN.md](./brand/DESIGN.md) | [brand/ICONOGRAPHY.md](./brand/ICONOGRAPHY.md)
* **Governance:** [LICENSE](./LICENSE) | [TRADEMARKS.md](./TRADEMARKS.md) | [SECURITY.md](./SECURITY.md) | [CONTRIBUTING.md](./CONTRIBUTING.md)

## Website & Mirror

* **Primary Site (Cloudflare Pages, `0 B` JS/WASM):** `https://mandrh.dev/` (`mandrh.com` and `www.*` redirect with `301` + HSTS)
* **Engineering Mirror (GitHub Pages):** `https://sharbhdev.github.io/mandrh/`
* **Sharbh Ecosystem:** https://sharbh.dev/
