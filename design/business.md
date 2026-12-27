# Mandrh Business and Legal Boundary

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

* **Zero-entitlement `Apache-2.0` core:** All `SharbhDev/mandrh` crates stay free of license checks, expiry timers, account gates, and usage metering. `crates/mn-xtask/src/gates.rs` enforces this continuously.
* **Act-2 stop-loss:** Under Sharbh `ADR-0020` and `ADR-0033`, `Mandrh` sits inside the `10%` Act-2 Labs budget. No paid `Mandrh` SKU ships before `MN-1` records a `Measured` pass.
* **Two-stage `UKI` legal posture:** Day 1 distributes pure-Rust `Apache-2.0` `mn-xtask` builder recipes (`ADR-0008` posture) with zero `GPL-2.0` kernel sources or proprietary firmware in core repos. An optional legally segregated prebuilt OS-image release lane with automated `GPL-2.0` `CCS` mirrors and `SPDX` `SBOM` manifests waits behind `MN-1`.
