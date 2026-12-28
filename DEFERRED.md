# Deferred Work Register

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

| ID | Item | Gate Trigger | Reason |
| :--- | :--- | :--- | :--- |
| `DEF-MN-01` | Live `Firecracker >= 1.19.0` boot measurement | `MN-1` | `mn fc-launch` ships. Measurement still needs Linux KVM, `userfaultfd`, and guest images. |
| `DEF-MN-02` | Guest userspace `PRNG` reseed barrier (`glibc`, `musl`, `ThreadRng`, OpenSSL) | `MN-1` (`OQ-MN-2`) | Requires multi-libc guest snapshot tests. |
| `DEF-MN-03` | Live `dm-crypt` + `dm-integrity` + `TPM 2.0` NV counter QEMU suite | `MN-1` | `mn tpm-live-check` probes host tools. QEMU suite still needs `swtpm` + OVMF. |
| `DEF-MN-04` | Segregated prebuilt Linux `UKI` release lane + GPLv2 `CCS` mirrors | Post-`MN-1` | Avoids GPLv2 §3 archival liability during `0.0.1`. |
| `DEF-MN-05` | FreeBSD `amd64` `ZFS clone` + `Capsicum` + `bhyve` host profile | Post-gate | `bhyve` lacks `userfaultfd`, mainline `virtio-vsock`, and `virtiofs`; OpenZFS is `CDDL-1.0`. |
| `DEF-MN-06` | Bare-metal `#![no_std]` stable-Rust `Substrate-K` hypervisor with driver VMs | `MN-3` | `K0` UART boot started. Driver-VM and `IOMMU` boot stay deferred per `ADR-0009` Decision #1. |
