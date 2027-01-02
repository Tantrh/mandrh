# Mandrh Feature Register

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Sub-gates `MN-0.1` and `MN-3.1` are measured in pure Rust. The other six sub-gates are modelled: they pass on software stand-ins only. Primary hardware gates (`MN-1`, `MN-2`, `MN-3`) stay non-measured until target hardware runs pass.

| ID | Feature | Gate | Status |
| :--- | :--- | :--- | :--- |
| `MN-F01` | `mn-abi-v1` `12`-op `#![no_std]` micro-core, `EXT_TAG_TRACE_CTX`, and `mn-sim` | `MN-0` (`measured`) | Measured |
| `MN-F02` | Tier A/B `fork_world()`, `Firecracker` JSON plan, `mn fc-launch`, watchdog, and `AirgapLocal` membrane | `MN-0.2` (`modelled`) / `MN-1` (`scaffold`) | Software modelled; KVM lane measured hello guest boot; `userfaultfd` restore pending |
| `MN-F03` | Pure-CPU `pixman` headless Wayland, 1-app-per-`XWayland`, and `VFIO` GPU FLR lane | `MN-0.3` (`modelled`) / `MN-2` (`scaffold`) | Software modelled; hardware pending |
| `MN-F04` | Unconditional `PCR 11` lock, `dm-crypt` + `dm-integrity`, live `VACUUM INTO`, `swtpm`, host `PRNG` reseed, break-glass, SAS pairing, and A/B rollback | `MN-1.1`–`MN-1.3` (`modelled`) / `MN-1` (`scaffold`) | Software modelled; Lima stacked `STATE` live; Darwin `STATE` NV bind live; unsigned UKI assembled; signed UKI boot pending |
| `MN-F05` | `MN-ATTEST-V1` quotes, `.srx-depot/`, `PagedKvPool`, migration SM, audit hash chain, and live mesh probe | `MN-2.1` (`modelled`) / `MN-2` (`scaffold`) | Software modelled; live probe fail-closed; TEE mesh pending |
| `MN-F06` | Bare-metal `#![no_std]` stable-Rust `Substrate-K` hypervisor model and `K0`–`K31` QEMU boot | `MN-3.1` (`measured`) / `K0`–`K31` (booted) / `MN-3` (`planned`) | Model measured; QEMU `K31` `SMMUv3` 2-level Stream Table live; bare-metal `IOMMU` pending |
| `MN-F07` | Cloudflare Pages site (`mandrh.dev`, `0 B` JS outside the permitted script routes) and GitHub Pages mirror | `MN-0` (`measured`) | Live |
