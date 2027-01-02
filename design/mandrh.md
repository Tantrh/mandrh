# Mandrh — Capability-Isolated Agentic Operating System

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-26
* **Version:** `0.0.1`
* **Status:** Active Master Design (`MN-0`–`MN-3`)
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [Architecture](./architecture.md) | [Roadmap](./roadmap.md) | [ABI Spec](../specs/abi.md) | [UKI Spec](../specs/uki.md) | [Mesh Spec](../specs/mesh.md) | [Hypervisor Spec](../specs/hypervisor.md) | [ADRs](../adr/README.md) | [Brand System](../brand/DESIGN.md) | [TRADEMARKS](../TRADEMARKS.md)

---

## Overview

**Mandrh** (`Tantrh/mandrh`, `./mandrh`, two-letter root `mn`, pronunciation `MAHN-dr` `/ˈmɑːndr/`) is a dedicated sibling repository for a capability-isolated Agentic Operating System beneath `Sharbh`, `Shulni`, and `Prangri` under sole `Apache-2.0` licensing for first-party code. It owns Cloudflare domains `mandrh.dev` and `mandrh.com` and adopts the **Himalayan Alpenglow Rose (`345°` OKLCH)** snow-clad sunrise palette: dark `#181021` canvas, `#F8FAFC` text, `#F472B6` accent, `#FDA4AF` dawn glow; light `#F6E5F0` canvas, `#1E1320` text, `#AE195B` accent, `#F9A8D4` dawn glow. In Zone-2 iconography, **`Padmaraga` (Lotus-Ruby / Padparadscha) + `Sphatika` (Snow-Crystal)** anchor the palette beside `Sharbh`'s `Manikya` (classical ruby), `Shulni`'s `Marakata` (emerald), and `Prangri`'s `Indranila` (sapphire), keeping `40°` separation from `cedar_border` (`25°`). Zone-1 front doors keep plain English (`"Alpenglow Rose"`).

Public Zone-1 front doors use plain English. Zone-2 and internal taxonomy use the collective label `Sharbh Vyuha` (`VYOO-hah`). Internal `trinity` YAML keys and legacy filenames stay unchanged.

## The Problem

Developers and fleet operators want spare mini-PCs, Apple Silicon hosts, laptops, and servers to run autonomous headless agents safely. Five verified gaps block that outcome:

1. **Ambient-authority POSIX and `pingdotgg/t3os` risk:** Mutable Ubuntu images wipe the largest SSD silently, grant passwordless host `sudo`, share one kernel across X11 sessions, limit hosts to `x86_64`, and require Tailscale.
2. **Userspace `ADE` ceilings:** Running over unmodified POSIX cannot grant untrusted agents isolated guest `root` with zero host secrets, fork OS compartments speculatively, expose zero-pixel structured UI trees, or bind secrets to measured-boot attestation.
3. **Verified `sharbh 0.0.1` substrate gaps:** `LocalSandboxProvider` rejects `Tier1MicroVm`, `KvArena` hardcodes `slots: [KvSlot; 2]`, `srx-computer` sits stubbed in `v0.4.0`, and `srx-wasm` AOT / `srx-mesh` sit in `v0.4.0`.
4. **Governance, license, and CI walls:** `sharbh` freezes its root workspace at `44` crates and `srx-audit.db` at `user_version = 1`. Prebuilt Linux `UKI` images mix `GPL-2.0-only` kernels and `LGPL-2.1+` `systemd`. `ADR-0009` Decision #1 keeps host security in stable Rust, and `ADR-0020` caps Act-2 R&D at `10%`.
5. **Headless hardening and site drift:** Zero-SSH Linux appliances face Talos December 2026 advisories (`PCR 11` races, LAN maintenance, offline `STATE` tampering, break-glass replay, A/B DB downgrade bricking), and three repositories duplicate `~20,300` lines of static site code.

## Technical Architecture

```mermaid
flowchart LR
    CLI["mn CLI (Host OS Lifecycle)"] --> MNI["mn-init (Supervisor)"]
    SCLI["srx CLI (Workspace ADE)"] --> SRXD["srxd (Stock Headless Daemon)"]
    MNI --> SRXD
    MNI --> MNV["mn-vmm (Firecracker / CoW Pool)"]
    MNI --> MNA["mn-attest (TPM2 / Quote Verify)"]
    MNV --> VMM["Tier1MicroVm (Guest Root, Zero Host Secrets)"]
    SRXD --> PRX["srx-proxy (Credential Injector)"]
    SRXD --> LLM["srx-llm (PagedKvPool + IFC)"]
    VMM -. "virtio-vsock + UDS" .-> PRX
    VMM -. "QOI/Zstd 2D Tiles" .-> MNI
    LOCK["sharbh-binaries.lock (SSHSIG)"] -. "One-Way Pin" .-> SRXD
```

### Core Subsystems

* **Two-Ring ABI ([specs/abi.md](../specs/abi.md)):** Freezes only the `12`-op transport-free `mn-abi-v1` micro-core verified on `#![no_std]` `mn-sim`; higher services use `mandrh:abi@0.1.0-preview` (`N-1` `ext_bytes` TLV).
* **Two-Tier `fork_world()` and `AirgapLocal` Membrane:** Tier A (`Linux KVM` + `Firecracker >= 1.19.0`, `virtio-mmio` default per `CVE-2026-5747`) uses quiesced `userfaultfd`, zero live sockets, `VMGenID` plus guest `PRNG` reseed barrier, and watchdog reaper. Tier B uses storage and capability `CoW`. Unmerged branches stay sealed at `AirgapLocal` and emit declarative `IntentPatch` proposals replayed once through `AgentPolicyGate`.
* **Lineage+IFC `PagedKvPool` (`sharbh/crates/srx-llm`):** Replaces `KvArena`'s `[KvSlot; 2]` with `16`-token physical blocks keyed by `BLAKE3(model_sha256 || kv_quant || backend_abi || label_root || HMAC(lineage_or_tenant_key, token_ids))` on epoch-pinned read-only parent slabs (`L_prefix <= L_branch`).
* **Hardened Zero-SSH Linux `UKI` ([specs/uki.md](../specs/uki.md)):** The seed uses public keys. The initramfs extends and locks `TPM PCR 11` on mount success or error. `STATE` uses `dm-crypt` and `dm-integrity` with a `TPM` NV counter. `systemd-boot` uses `tries-left=3`. The Slot A rollback uses atomic `VACUUM INTO`. Mandrh plans `SPAKE2+` and `ML-DSA-65` break-glass for `MN-2`.
* **Channel-Bound Attestation & Migration ([specs/mesh.md](../specs/mesh.md)):** Quotes bind `BLAKE3("MN-ATTEST-V1" || verifier_nonce || peer_iroh_node_id || tls_exporter_key)`, persist monotonic `min_hw_tier`, and append into frozen `srx-audit.db` `attestations` (`JCS`). Splits Homogeneous Warm MicroVM Migration from Heterogeneous Semantic Checkpoint Migration.
* **Pure-Rust `UKI` Builder & Site:** `crates/mn-xtask` drives pinned C `Interop` tools (`mkfs.erofs`, `veritysetup`, `sbsign`; zero Python). `crates/mn-site` shares byte-identical `nx.css` and `nx.rs` with `Tantrh/sharbh`. It deploys to `https://mandrh.dev/` (`mandrh.com` and `www.*` `301`-redirected) and `https://tantrh.github.io/mandrh/`. The site ships `0 B` JS/WASM outside the permitted script routes. The GitHub Pages mirror ships `0 B` JS/WASM on all routes.

## Six Strategic Analytical Frameworks

### SWOT Analysis

| Quadrant | Assessment |
| :--- | :--- |
| **Strengths** | Pure-Rust `Apache-2.0` core (`#![forbid(unsafe_code)]`, zero external deps at `0.0.1`), `mn-abi-v1` verified on `#![no_std]` `mn-sim`, strict one-way `sharbh` boundary, Talos-hardened `PCR 11` + `dm-integrity` + `VACUUM INTO` rollback. |
| **Weaknesses** | Pre-GA (`0.0.1`) with live `Firecracker` KVM boot and `PagedKvPool` host integration pending `MN-1`; user-side `UKI` assembly adds one build step before prebuilt lane opens. |
| **Opportunities** | Rising demand for zero-SSH air-gapped agent appliances after `pingdotgg/t3os` security trade-offs and rival Electron/cloud-agent CVEs. |
| **Threats** | Upstream kernel/`Firecracker` churn, `16 GiB` RAM pressure under parallel VMs, and three-kernel maintenance drift (mitigated by deferring FreeBSD). |

### STRIDE Threat Model

| Category | Threat Vector | Primary Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Cuckoo-relayed attestation quote or rogue LAN pairing | `MN-ATTEST-V1` channel binding + zero-TOFU `srx pair` + zero LAN maintenance. |
| **Tampering** | Offline `STATE` edits or A/B key resurrection | `dm-verity` `EROFS` + `dm-crypt` + `dm-integrity` + `TPM` NV monotonic counter. |
| **Repudiation** | Unlogged break-glass or speculative commit | Hardware-RNG challenge-response + `srx-audit.db` hash chain (`attestations`, `JCS`). |
| **Information Disclosure** | Speculative DNS/`GET` leaks or cross-`IFC` KV timing | `AirgapLocal` unmerged branches + HMAC lineage+`IFC` slab keys + hidden `prefill_ms`. |
| **Denial of Service** | Fork bomb, NVMe wear, or headless GUI RAM burn | `BranchBudget` caps + synchronous CoW GC + `pixman` `<= 256 MiB` / `0 FPS` idle. |
| **Elevation of Privilege** | Deferred `PCR 11` unsealing or silent trust downgrade | Unconditional `PCR 11` lock + orthogonal Cedar `min_hw_tier` fail-closed rules. |

### Competitive Positioning and TCO

| Platform | License | Host Privilege | Remote Access | Speculative Fork | OS Rollback |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Mandrh** | `Apache-2.0` core | Isolated guest `root` (`Tier1MicroVm`) | `iroh` E2EE QUIC (`Tailscale` optional) | Tier A/B + `AirgapLocal` `IntentPatch` | A/B `UKI` + `VACUUM INTO` DB |
| **`pingdotgg/t3os`** | `MIT` | Passwordless host `sudo` | Tailscale + `nftables` | Worktrees only | Mutable Ubuntu `apt` |
| **Talos Linux** | `MPL-2.0` | Immutable API-only (K8s) | `talosctl` mTLS gRPC | N/A | Immutable A/B |

### Jobs-to-be-Done, Personas, and Switching Costs

* **Homelab / Solo Fleet Operator:** Runs autonomous coding agents 24/7 on a spare mini-PC without risking SSH keys or daily-driver laptops. Wedge: zero-cost `Apache-2.0` `mn-xtask` recipes + `srx pair`.
* **Regulated / Air-Gapped Security Lead:** Requires `TPM`-attested zero-egress execution and immutable audit logs. Wedge: `MN-ATTEST-V1` + `.srx-depot/` offline collateral + `srx-audit.db` `JCS` receipts.
* **Kernel / Runtime Researcher:** Evaluates clean-sheet capability ABIs without breaking existing Linux tooling. Wedge: `#![no_std]` `mn-abi-v1` + `mn-sim` conformance suite.

### Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Mitigation |
| :--- | :--- | :--- |
| Twin-VM `PRNG` nonce reuse after snapshot wake | Critical | Mandatory `VMGenID` + `RngReseed` barrier before executing untrusted guest code. |
| Slot-B `UKI` update breaks `srxd` schema | High | `systemd-boot` `tries-left=3` + atomic Slot-A `VACUUM INTO` DB restore + NV counter. |
| Stalled `userfaultfd` pager freezes vCPUs | High | Host `uffd` watchdog reaper terminates branch and reclaims CoW upper drive. |
| `www.mandrh.dev` TLS failure on `.dev` preload | Medium | Orange-cloud proxied `AAAA 100::` record + Full (Strict) TLS + HSTS transform rule. |

### Go-to-Market (GTM) Strategy

* Ship `0.0.1` zero-JS documentation at `https://mandrh.dev/`, runnable `#![no_std]` conformance tests, and pure-Rust `mn-xtask` recipes.
* Hold commercial SKUs behind `MN-1` (`ADR-0020` Act-2 stop-loss) while keeping all public crates strictly zero-entitlement `Apache-2.0`.

## Alternatives Considered

* **Prove wedge inside `sharbh` (`Option B`):** Rejected by author to keep `sharbh` frozen at `44` crates, isolate `GPL-2.0` OS recipes, and publish `mandrh.dev`/`mandrh.com` at `0.0.1`.
* **Freeze full ABI in `0.1.0`:** Rejected to avoid single-substrate Linux ossification.
* **Universal `userfaultfd` + write-buffering Membrane:** Rejected due to OS physics, `PRNG` reuse, and DNS/`GET` exfiltration oracles.
* **Global Prefix `KV-Cache` + Wi-Fi transfer:** Rejected due to `~44 ms` vs `1,500 ms` timing oracles and `6–11 s` Wi-Fi latency.
* **Scalar `H0`–`H3` / `MTE == CHERI` / cross-ISA live migration:** Rejected due to `1/16` probabilistic `MTE` and physical ISA limits.
* **Mandatory FreeBSD `0.2.0` + `Shulni` Ring-0:** Deferred/rejected due to three-kernel cost, `CDDL-1.0` OpenZFS, and `ADR-0009` Decision #1.
* **4th `~7k` LOC `SSG` copy:** Rejected in favor of shared parity-checked `nx.css`/`nx.rs` and slim `crates/mn-site`.
* **Violet (`298°`) or `Kaustubha` branding:** Rejected by author in favor of snow-clad sunrise **Alpenglow Rose (`345°`)** anchored by **`Padmaraga` + `Sphatika`** beside `Sharbh`'s `Manikya`.
