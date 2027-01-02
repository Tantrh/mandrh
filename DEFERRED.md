# Deferred Work Register

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

| ID | Item | Gate Trigger | Reason |
| :--- | :--- | :--- | :--- |
| `DEF-MN-01` | Live `Firecracker >= 1.19.0` boot measurement | `MN-1` | The KVM lane measured `guest_boot` on the `hardware` backend. `userfaultfd` snapshot restore, guest `PRNG` reseed, appliance `PCR 11` lock, and Slot-B boot rollback stay deferred. `cargo xtask guest build` now makes a pinned Mandrh guest. The `mn1-live` lane still boots the Firecracker hello guest. |
| `DEF-MN-02` | Guest userspace `PRNG` reseed barrier (`glibc`, `musl`, `ThreadRng`, OpenSSL) | `MN-1` (`OQ-MN-2`) | `mn prng-reseed-check` covers the host `virtio-rng` barrier. Multi-libc guest snapshot tests stay deferred. |
| `DEF-MN-03` | `TPM 2.0` NV counter QEMU firmware suite | `MN-1` | `mn swtpm-check` extends software `PCR 11` and increments a software NV counter. `mn state-nv-live-check` binds `STATE` epochs to that software NV counter. Lima measured live `dm-integrity`, `dm-crypt`, and stacked `STATE`. The QEMU firmware + hardware `TPM` NV suite stays deferred. |
| `DEF-MN-04` | Segregated prebuilt Linux `UKI` release lane + GPLv2 `CCS` mirrors | Post-`MN-1` | Avoids GPLv2 §3 archival liability during `0.0.1`. |
| `DEF-MN-05` | FreeBSD `amd64` `ZFS clone` + `Capsicum` + `bhyve` host profile | Post-gate | `bhyve` lacks `userfaultfd`, mainline `virtio-vsock`, and `virtiofs`; OpenZFS is `CDDL-1.0`. |
| `DEF-MN-06` | Bare-metal `#![no_std]` stable-Rust `Substrate-K` hypervisor with driver VMs | `MN-3` | `K0`–`K31` boot on QEMU, including `SMMUv3` 2-level Stream Table, `CMD_TLBI_NH_VA` revocation, and Stage-1 `ASID` switch. Bare-metal hardware `IOMMU` boot stays deferred per `ADR-0009` Decision #1. |
