# Mandrh `Substrate-A` Zero-SSH Linux `UKI` Specification

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active (`MN-1.1`..`MN-1.3` Modelled; `MN-1` Hardware Scaffold)
* **Standard:** ASD-STE100 Issue 9

## Hardened Boot and Recovery Contract

1. **Enrollment:** Offline USB `mandrh-seed.yaml` carries public keys or `SPAKE2+` verifiers only (zero plaintext secrets). Pairing completes via console QR/SAS or opt-in BLE. Zero LAN or IPv6 maintenance listeners exist.
2. **Unconditional `PCR 11` Lock:** Initramfs extends and locks `TPM PCR 11` on both mount success and mount error before launching `srxd`, microVMs, or recovery consoles (mitigates Talos `GHSA-89j5-9q59-6756` and `GHSA-2mxh-c9mh-w786`).
3. **`STATE` Protection:** `dm-crypt` plus `dm-integrity` (AEAD) binds `STATE` (`srx-kernel.db`, `paired_devices`, `CRLs`, `min_breakglass_key_epoch`) to a `TPM` NV monotonic counter.
4. **Interactive Break-Glass:** Recovery requires hardware-RNG challenge-response (`device_id || hwrng_nonce || tpm_counter || scope || monotonic_ttl`) signed offline with `id-MLDSA65-Ed25519-SHA512`.
5. **A/B Rollback:** `CMD_MN_UKI_STAGE` captures an atomic `VACUUM INTO` backup of `srx-kernel.db` tagged to Slot A before switching with `systemd-boot` `tries-left=3`. Failed Slot-B boots roll back and restore Slot A's DB snapshot.
6. **Zero-Python Builder:** `crates/mn-xtask` drives pinned C `Interop` tools (`mkfs.erofs`, `veritysetup`, `sbsign`). No `ukify`, `mkosi`, or Python scripts enter this repository.
7. **Live host paths:** `mn swtpm-check` extends software `PCR 11` and increments a software NV counter without host firmware TPM writes. `mn state-nv-live-check` binds `STATE` superblock epochs to that live NV counter and rejects rollback. `mn dm-live-check` runs `sha256` `dm-integrity`, `aes-xts` `dm-crypt`, and stacked `STATE` on Linux root and stays fail-closed elsewhere. Lima measured live integrity, tamper rejection, crypt round-trip, wrong-key rejection, and stacked tamper rejection. `mn uki-pe-assemble` writes an unsigned `PE32+` UKI under gitignored `.mn-cache/`. `sbsign` stays pending without the tool and operator keys. `mn prng-reseed-check` enforces the host `VMGenID` reseed barrier.
