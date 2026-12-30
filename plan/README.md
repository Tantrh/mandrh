# Mandrh Execution Plan

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Sub-gates `MN-0.1` and `MN-3.1` are `measured`. The other six sub-gates are `modelled`: they pass on software stand-ins only. Primary hardware gates `MN-1`, `MN-2`, and `MN-3` stay `scaffold` or `planned` until target hardware runs pass.

| Milestone | SemVer | Primary Gate | Sub-Gates | Status | Receipt |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Bootstrap & Pure-Rust Core | `0.0.1` | `MN-0` (`measured`) | `MN-0.1` (`measured`); `MN-0.2`, `MN-0.3` (`modelled`) | Complete | [MN0_RESULTS.md](./MN0_RESULTS.md) |
| Hardened Linux `UKI` Appliance | `0.1.0` | `MN-1` (`scaffold`) | `MN-1.1`, `MN-1.2`, `MN-1.3` (`modelled`) | Pending Linux `KVM` boot | [MN1_SUBGATES_RESULTS.md](./MN1_SUBGATES_RESULTS.md) |
| Attested Mesh & `VFIO` Lane | `0.2.0` | `MN-2` (`scaffold`) | `MN-2.1` (`modelled`) | Pending `iroh` + TEE + `VFIO` | [MN2_SUBGATE_RESULTS.md](./MN2_SUBGATE_RESULTS.md) |
| Bare-Metal Type-1 Hypervisor | `0.3.0+` | `MN-3` (`planned`) | `MN-3.1` (`measured`) | Pending bare-metal `IOMMU` | [MN3_SUBGATE_RESULTS.md](./MN3_SUBGATE_RESULTS.md) |
| `Substrate-K` `K0`–`K31` QEMU boot | `0.0.1` | `MN-3` (`planned`) | `K0`–`K31` boot receipts | QEMU `virt`, `EL2`, and `SMMUv3` | [K0_RESULTS.md](./K0_RESULTS.md) |
