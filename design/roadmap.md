# Mandrh Release Roadmap

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

`Tantrh/mandrh` holds `VERSION = 0.0.1` until Sharbh checkpoint `0C` passes its exit gate and `MN-0` and `MN-1` pass measured gates.

Checkpoint `0C` is cumulative and holds `18` crates, as the [Sharbh roadmap](https://github.com/Tantrh/sharbh/blob/main/design/roadmap.md) defines. It supplies the `8` binaries that `sharbh-binaries.lock` pins: `srx`, `srxd`, `srx-proxy`, `srx-jail`, `srx-pty`, `srx-llm`, `srx-agent`, and `srx-lint`. Checkpoint `0C` ships no packaged installer, so Sharbh must publish signed SHA-256 digests for these binaries. `srx-llm` also needs a local inference soak.

[ADR-0034](https://github.com/Tantrh/sharbh/blob/main/adr/0034-rings.md) defines the layers. [ADR-0040](https://github.com/Tantrh/sharbh/blob/main/adr/0040-convergence.md) widens Sharbh `v0.1.0` to `44` crates. Mandrh does not wait for that release.

| Gate | Target | Exit Criteria |
| :--- | :--- | :--- |
| **`MN-0`** | `0.0.1` | `#![no_std]` `mn-abi-v1` (`12` ops) passes `mn-sim`; `mn-vmm`, `mn-attest`, `mn-init`, `mn-cli`, `mn-xtask`, `mn-site` tests pass. |
| **`MN-1`** | `0.1.0` | Live `Firecracker >= 1.19.0` `userfaultfd` + `VMGenID`/`PRNG` reseed, `PCR 11` error-path lock, `dm-integrity` + `TPM` NV counter, Slot-B `VACUUM INTO` rollback. |
| **`MN-2`** | `0.2.0` | Channel-bound `MN-ATTEST-V1` over `iroh`, Homogeneous Warm vs Heterogeneous Semantic migration, pinned `VFIO` GPU lane. |
| **`MN-3`** | Track B | `#![no_std]` stable-Rust `Substrate-K` hypervisor running Linux/FreeBSD as unprivileged IOMMU-isolated `VFIO` driver VMs. |
| **`K0`–`K31`** | Track B | `crates/mn-k` boots on QEMU `virt` through `K31`, including `SMMUv3` 2-level Stream Table, `TLBI_NH_VA` revocation, and Stage-1 `ASID` switch. `MN-3` stays `planned`. |

FreeBSD `amd64` `ZFS clone` + `Capsicum` + `bhyve` stays deferred behind a measured gate.
