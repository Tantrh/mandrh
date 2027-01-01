# Mandrh Gate MN-1 Sub-Gate Verification Receipt

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Modelled (Sub-Gates `MN-1.1`..`MN-1.3`)
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-31`

This receipt records the software-model verification results for Mandrh sub-gates `MN-1.1`, `MN-1.2`, and `MN-1.3` with zero external runtime dependencies.

## Gate Results

| Gate | Scope | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `MN-1` | Immutable A/B Linux `UKI`, `PCR 11` lock, `dm-integrity`, and `VACUUM INTO` rollback | **Scaffold** | KVM lane measured `guest_boot`. Remaining live conditions stay pending |
| `MN-1.1` | Unconditional `TPM PCR 11` extend and lock on success, error, and fault paths | **Modelled** | `crates/mn-init/src/lib.rs` (`TpmPcrBackend`, `SoftwareTpmPcr11`, `PCR11_LOCK_SEPARATOR`) |
| `MN-1.2` | `dm-crypt` + `dm-integrity` `STATE`, `TPM` NV monotonic counter, and `VACUUM INTO` rollback | **Modelled** | `crates/mn-init/src/lib.rs` (`StateSuperblock`, `StateMountGuard`, `AbBootManager`) |
| `MN-1.3` | Zero-Python pure-Rust `UKI` assembly recipe check and dry-run planner | **Modelled** | `crates/mn-xtask/src/uki.rs` and `crates/mn-init/src/uki.rs` |

## Recorded Checks

* `crates/mn-init/src/sha256.rs` passes NIST FIPS 180-4 `SHA-256` vectors and RFC 4231 `HMAC-SHA256` Test Cases `1` and `2`.
* `mn init-sim --json` passes `pcr11_locked_on_error=true`, `pcr11_locked_on_tpm_fault=true`, `rollback_detected=true`, `ab_rollback_verified=true`, `seed_rejects_secrets=true`, `breakglass_ttl_enforced=true`, and `all_passed=true`.
* `mn breakglass-check --json` validates offline `id-MLDSA65-Ed25519-SHA512` transcript rules, replay rejection, revoked epoch rejection, and TTL guards.
* `mn pair-check --json` enforces zero-TOFU SAS pairing, 3-strike lockout, and zero LAN maintenance listeners.
* `mn lock-check --json` validates `sharbh-binaries.lock`, fail-closed pending execution, and SSHSIG `.srx/allowed_signers`.
* `mn watchdog-check --json` verifies `VMGenID` `PRNG` reseed barriers and `userfaultfd` stall reaping with budget reclamation.
* `mn membrane-check --json` verifies four-lane `AirgapLocal` egress sealing, hidden-ARIA prompt-injection blocking, and single-replay intents.
* `mn proxy-check --json` verifies zero ambient env secrets, `AirgapLocal` blocking, SSRF host allowlists, header smuggling rejection, and response secret redaction.
* `mn uki-plan --json` emits `zero_python=true`, `slot=SlotB`, `tries_left=3`, and steps `mkfs.erofs`, `veritysetup`, and `sbsign` from `.srx/uki-recipe.yaml`.
* `mn verity-check --json` verifies deterministic salted `SHA-256` `dm-verity` Merkle proofs, odd block counts, and single-bit tamper rejection.
* `mn erofs-check --json` verifies Linux `EROFS` superblock `CRC32C`, `4 KiB` layout, zero build timestamps, and `dm-verity` pairing.
* `mn state-check --json` verifies `HKDF-SHA256` epoch key separation, `XChaCha20-Poly1305` `v2` `STATE` AEAD checks, fork reseed nonces, `v1` rejection, replay rejection, and `TPM` NV epoch rollback rejection.
* `mn tpm-log-check --json`: `round_trip_and_replay_ok=true`, `pcr_mismatch_rejected=true`, `core_separators_enforced=true`, `pcr11_lock_before_srxd_enforced=true`, `malformed_and_missing_sha256_rejected=true`, `all_passed=true`.
* `mn pe-uki-check --json`: `assemble_and_verify_round_trip_ok=true`, `authenticode_ignores_checksum_and_detects_tamper=true`, `wx_section_rejected=true`, `forbidden_debug_cmdline_rejected=true`, `missing_mandatory_section_rejected=true`, `all_passed=true`.
* `mn boot-check --json`: `filename_codec_round_trip_ok=true`, `trial_exhaustion_falls_back_to_blessed_slot=true`, `bless_strips_trial_counter_ok=true`, `hardened_loader_conf_enforced=true`, `traversal_and_editor_yes_rejected=true`, `all_passed=true`.
* `mn gpt-check --json`: `protective_mbr_and_gpt_round_trip_ok=true`, `header_and_array_crc32_tamper_rejected=true`, `overlap_and_unaligned_partition_rejected=true`, `swap_and_writable_rootfs_rejected=true`, `mandatory_ab_partitions_enforced=true`, `all_passed=true`.
* `mn sshsig-check --json`: `armor_and_sshsig_v1_round_trip_ok=true`, `signing_preimage_sha256_deterministic_ok=true`, `weak_key_and_bad_namespace_rejected=true`, `unknown_signer_and_tamper_rejected=true`, `non_empty_reserved_and_bad_base64_rejected=true`, `all_passed=true`.
* `mn nv-check --json`: `nv_record_codec_and_increment_ok=true`, `write_lock_blocks_post_boot_increment=true`, `handle_range_and_overflow_guarded=true`, `dual_slot_torn_write_recovery_ok=true`, `disk_behind_tpm_rollback_rejected=true`, `all_passed=true`.
* `mn cpio-check --json`: `encode_decode_reproducible_ok=true`, `traversal_and_unsorted_rejected=true`, `suid_symlink_and_nonzero_uid_rejected=true`, `padding_tamper_and_trailing_garbage_rejected=true`, `missing_init_executable_rejected=true`, `all_passed=true`.
* `mn cmdline-check --json`: `hardened_cmdline_validates_and_canonicalizes_ok=true`, `shell_and_debug_escapes_rejected=true`, `last_wins_override_and_rw_rejected=true`, `missing_mandatory_hardening_rejected=true`, `bidi_ctrl_and_unclosed_quote_rejected=true`, `all_passed=true`.
* `mn sysctl-check --json`: `hardened_profile_validates_and_hashes_ok=true`, `duplicate_last_wins_override_rejected=true`, `missing_and_weakened_hardening_rejected=true`, `core_pattern_pipe_and_modprobe_helper_rejected=true`, `traversal_key_and_bidi_char_rejected=true`, `all_passed=true`.
* `mn sb-check --json`: `esl_codec_round_trip_ok=true`, `weak_sha1_and_malformed_esl_rejected=true`, `setup_mode_and_missing_pk_rejected=true`, `dbx_overrides_db_for_image_and_signer=true`, `dbx_monotonic_revocation_enforced=true`, `all_passed=true`.
* `mn luks-check --json`: `encode_decode_and_sha256_csum_ok=true`, `single_bit_tamper_and_reserved_bytes_rejected=true`, `weak_cipher_sector_and_kdf_rejected=true`, `dual_header_torn_write_recovery_ok=true`, `seqid_rollback_and_uuid_mismatch_rejected=true`, `all_passed=true`.
* `mn hw-probe --json` reports host `KVM`, `TPM`, and `UKI` tool readiness honestly with `mn3_hw_ready=false`.
* `mn vacuum-check --json` runs live SQLite `VACUUM INTO` when `sqlite3` is present and rejects path injection plus snapshot tamper.
* `mn fc-launch --json` probes Linux KVM, `userfaultfd`, and `Firecracker >= 1.19.0`. Execute stays fail-closed without images. The KVM lane downloads pinned hello guest images into gitignored `.mn-cache/fc-guest/` and records `guest_ready` from serial output.
* The KVM lane receipt reports `guest_boot` `ok=true` on the `hardware` backend. `.srx/mn1-live.baseline` lists `guest_boot`. `mn1_measured` stays `false`.
* `mn tpm-live-check --json` locks software `PCR 11` on success, error, and fault paths. Host firmware TPM stays untouched.
* `mn swtpm-check --json` starts userspace `swtpm`, extends software `PCR 11`, increments a software NV counter, and keeps `host_tpm_untouched=true`.
* `mn state-nv-live-check --json` binds `STATE` superblock epochs to a live `swtpm` NV counter. Darwin measured `live_nv_ok=true`, `mount_ok=true`, `commit_ok=true`, `rollback_rejected=true`, `desync_ahead_rejected=true`, `wrong_key_rejected=true`, and `host_tpm_untouched=true`. Hosts without `swtpm` record `fail_closed=true` and `all_passed=true`.
* `mn dm-live-check --json` runs `sha256` `dm-integrity`, `aes-xts` `dm-crypt`, and stacked `STATE` on Linux root. Lima measured `live_integrity_ok=true`, `tamper_rejected=true`, `live_crypt_ok=true`, `wrong_key_rejected=true`, `live_stack_ok=true`, `stack_tamper_rejected=true`, and `stack_wrong_key_rejected=true`. Other hosts record `fail_closed=true` and `all_passed=true`.
* `mn prng-reseed-check --json` reads host entropy, blocks fork reads until reseed, and diverges branch output.
* `mn uki-pe-assemble --json` writes an unsigned `PE32+` UKI under gitignored `.mn-cache/uki/`. Darwin measured `unsigned_uki_ok=true` and `sbsign_pending=true`.
* `cargo xtask uki-assemble --json` prints the zero-Python assembly plan. `--execute` writes the unsigned UKI under gitignored `.mn-cache/` and runs `mkfs.erofs` plus `veritysetup` when those tools and `.mn-cache/rootfs` exist.
* `cargo xtask mn1-live --json` runs the live harness. It reports one result and one backend for each primary gate condition.
* `cargo xtask uki-check` confirms zero `.py`, `.uki`, `.erofs`, `.iso`, `.img`, `.qcow2`, or `.vmlinuz` files and zero `ukify` or `mkosi` workflow commands.

## Primary Gate Status

Primary gate `MN-1` stays `scaffold`. `cargo xtask mn1-live` sets `mn1_measured=true` only when each condition below passes on a `firmware` or `hardware` backend. A probe that declares no backend counts as `model`.

| Condition | Required observation | Probe output field |
| :--- | :--- | :--- |
| `guest_boot` | A `Firecracker >= 1.19.0` guest reports ready | `guest_ready` (`fc-launch`) |
| `userfaultfd_restore` | A snapshot restore with the `userfaultfd` backend | `uffd_restore_ok` (`fc-launch`) |
| `vmgenid_prng_reseed` | A guest reseeds after the `VMGenID` change | `guest_reseed_ok` (`prng-reseed-check`) |
| `pcr11_error_lock` | The appliance locks `PCR 11` on a mount error | `appliance_error_path_locked` (`tpm-live-check`) |
| `dm_integrity_nv_counter` | `dm-crypt` on `dm-integrity` with the `TPM` NV counter; the weaker backend counts | `dm-live-check`, `state-nv-live-check` |
| `slot_b_rollback` | A failed Slot-B boot restores the `VACUUM INTO` database | `slot_b_boot_rollback_ok` (`vacuum-check`) |

A probe declares its backend as `"backend":"firmware"` or `"backend":"hardware"`.

## Reproduce Locally

```sh
cargo xtask mn1
cargo xtask mn1-live
cargo xtask docs check
cargo xtask gates check
cargo xtask uki-check
```
