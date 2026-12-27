# Mandrh Architecture

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Mandrh uses four orthogonal axes so terms never collide with `Sharbh` Sandbox Tiers (`Tier 1–3`), Web `CSP` Tiers, or revenue horizons (`H1–H5`):

1. **Portfolio Track:** `Track A` (`Sharbh` `ADE`, `90%`) vs `Track B` (Act-2 Labs: `Shulni`, `Prangri`, `Mandrh`, `10%`).
2. **Execution Substrate:** `Substrate-U` (userspace host), `Substrate-A` (immutable A/B Linux `UKI`), `Substrate-M` (`SSI` mesh + `VFIO`), `Substrate-K` (`#![no_std]` stable-Rust Type-1 hypervisor).
3. **Stop-Loss Gates:** `MN-0` (`mn-abi-v1` + `mn-sim`), `MN-1` (A/B `UKI` + `PCR 11` + rollback), `MN-2` (attestation + mesh + `VFIO`), `MN-3` (bare-metal hypervisor).
4. **Hardware Trust Attributes (Cedar):** `Attest::None`, `Attest::MeasuredBoot`, `Attest::ConfidentialRam`, `MemSafety::ProbabilisticTag` (`MTE`), `MemSafety::HardwareCap` (`CHERI`).

```mermaid
flowchart LR
    MN["mn CLI"] --> INIT["mn-init Supervisor"]
    INIT --> SRXD["srxd (Stock Sharbh Daemon)"]
    INIT --> VMM["mn-vmm (Tier1MicroVm + fork_world)"]
    INIT --> ATT["mn-attest (MN-ATTEST-V1)"]
    VMM --> VM["Quarantined Guest MicroVM"]
    SRXD --> PRX["srx-proxy (Credential Injector)"]
    SRXD --> LLM["srx-llm (PagedKvPool + IFC)"]
```

See [mandrh.md](./mandrh.md) for wire opcodes (`0x0D80..=0x0D8F`), `CapFlags::MANDRH_HOST_V1 = 1 << 35`, and `EXT_TAG_MANDRH_ATTEST = 0x0007`.
