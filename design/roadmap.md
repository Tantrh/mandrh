# Mandrh Release Roadmap

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

`Tantrh/mandrh` holds `VERSION = 0.0.1` until the `Sharbh` `v0.1.0` `18`-crate `L0`–`L1` core ([ADR-0034](https://github.com/Tantrh/sharbh/blob/main/adr/0034-rings.md)) ships and `MN-0`/`MN-1` pass measured gates.

| Gate | Target | Exit Criteria |
| :--- | :--- | :--- |
| **`MN-0`** | `0.0.1` | `#![no_std]` `mn-abi-v1` (`12` ops) passes `mn-sim`; `mn-vmm`, `mn-attest`, `mn-init`, `mn-cli`, `mn-xtask`, `mn-site` tests pass. |
| **`MN-1`** | `0.1.0` | Live `Firecracker >= 1.19.0` `userfaultfd` + `VMGenID`/`PRNG` reseed, `PCR 11` error-path lock, `dm-integrity` + `TPM` NV counter, Slot-B `VACUUM INTO` rollback. |
| **`MN-2`** | `0.2.0` | Channel-bound `MN-ATTEST-V1` over `iroh`, Homogeneous Warm vs Heterogeneous Semantic migration, pinned `VFIO` GPU lane. |
| **`MN-3`** | Track B | `#![no_std]` stable-Rust `Substrate-K` hypervisor running Linux/FreeBSD as unprivileged IOMMU-isolated `VFIO` driver VMs. |
| **`K0`–`K31`** | Track B | `crates/mn-k` boots on QEMU `virt` through `K31`, including `SMMUv3` 2-level Stream Table, `TLBI_NH_VA` revocation, and Stage-1 `ASID` switch. `MN-3` stays `planned`. |

FreeBSD `amd64` `ZFS clone` + `Capsicum` + `bhyve` stays deferred behind a measured gate.
