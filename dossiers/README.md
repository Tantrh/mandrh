# Mandrh Clean-Room Dossier Index

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

| Target | License | Verdict | Key Lesson for Mandrh |
| :--- | :--- | :--- | :--- |
| `pingdotgg/t3os` | `MIT` | `Supersede` | Validates headless mini-PC agent demand; rejects passwordless host `sudo`, silent disk wipe, X11, and mandatory Tailscale. |
| `siderolabs/talos` | `MPL-2.0` | `Interop` | Validates immutable SSH-free OS; Dec 2026 advisories drive `PCR 11` error-path lock, `dm-integrity`, and zero LAN maintenance. |
| `firecracker-microvm/firecracker` | `Apache-2.0` | `Interop` | Default Tier A Linux KVM microVM (`>= 1.19.0`, `virtio-mmio` default per `CVE-2026-5747`). |
| `cloud-hypervisor/cloud-hypervisor` | `Apache-2.0` | `Interop` | Opt-in pinned `VFIO` secondary-GPU lane (`MN-2`, non-forkable, non-migratable). |
