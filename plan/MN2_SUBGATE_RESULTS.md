# Mandrh Gate MN-2 Sub-Gate Verification Receipt

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Modelled (Sub-Gate `MN-2.1`)
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-28`

This receipt records the software-model verification results for Mandrh sub-gate `MN-2.1` with zero external runtime dependencies.

## Gate Results

| Gate | Scope | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `MN-2` | Channel-bound attestation, `SSI` mesh, and pinned `VFIO` GPU lane | **Scaffold** | Pending live `iroh` mesh, hardware quotes, and pinned `VFIO` GPU lane |
| `MN-2.1` | Channel-bound `MN-ATTEST-V1` quotes and monotonic `min_hw_tier` | **Modelled** | `crates/mn-attest/src/lib.rs` (`BLAKE3`, `PairedPeerLedger`, `AttestWirePayload`) |

## Measured Checks

* `crates/mn-attest/src/blake3.rs` matches official `BLAKE3` test vectors (`""`, `"abc"`, and the `2048`-byte multi-chunk vector).
* `compute_binding_digest` binds `BLAKE3("MN-ATTEST-V1" || verifier_nonce || peer_iroh_node_id || tls_exporter_key)` and compares digests in constant time.
* `PairedPeerLedger` rejects unregistered peers and enforces monotonic `min_hw_tier` ratchets with zero silent downgrade.
* `AttestWirePayload` encodes and decodes the `47`-byte non-critical `EXT_TAG_MANDRH_ATTEST` (`0x0007`) TLV frame with zero reserved bytes.
* `AttestationAuditRecord` formats canonical RFC 8785 `JCS` JSON with sorted keys and computes its `BLAKE3` digest.
* Offline `.srx-depot/` collateral parsing (`amd_kds`, `intel_pcs`, `arm_cca`) checks freshness, monotonic `crl_epoch`, and `BLAKE3` digests.
* `mn migration-check --json` enforces destination quote before `K_comp` re-wrap, origin key zeroize, and `< 10 KiB` semantic checkpoints.
* `mn kv-check --json` enforces Lineage+IFC `PagedKvPool` slab isolation, epoch pinning, and hidden prefill timing.
* `mn audit-check --json` verifies frozen `user_version = 1` `JCS` audit hash chains, monotonic timestamps, and tamper detection.
* `mn policy-check --json` verifies default-deny, `forbid`-overrides-`permit`, `ARM MTE` vs `CHERI` orthogonality, and monotonic `min_hw_tier` rules.
* `mn mesh-check --json` verifies SSI mesh mutual handshakes, audit chaining, `VFIO` non-forkable placement, and cross-node migration class routing.
* `mn keywrap-check --json` verifies destination-bound `BLAKE3` `K_comp` key-wrap envelopes, tamper rejection, and origin key zeroization.
* `mn gui-check --json` enforces 1-app-per-`XWayland` `pixman` caps, host driver unbind, and mandatory FLR reset.
* `mn vfio-plan --json` emits Cloud Hypervisor pinned `VFIO` JSON with `iommu=true`, `shared=false`, `readonly=true`, `forkable=false`, and `migratable=false`.
* `mn attest-sim --json` and `mn doctor --json` both report `all_passed=true` and `attest_sim_ok=true`.
* `mn crl-check --json`: `round_trip_ok=true`, `rollback_rejected=true`, `revoked_key_rejected=true`, `stale_epoch_rejected=true`, `monotonic_union_ok=true`, `tamper_and_order_rejected=true`, `monotonic_epoch_enforced=true`, `all_passed=true`.
* `mn quote-check --json`: `sev_snp_v2_verified=true`, `tdx_v4_verified=true`, `cca_realm_verified=true`, `debug_and_padding_tamper_rejected=true`, `tcb_rollback_and_crl_revocation_rejected=true`, `all_passed=true`.
* `mn enroll-check --json`: `transcript_and_key_schedule_ok=true`, `mutual_confirmation_establishes_shared_key=true`, `reflection_attack_rejected=true`, `identity_swap_changes_transcript_and_sas=true`, `zero_share_and_bad_context_rejected=true`, `all_passed=true`.
* `mn cert-check --json`: `der_codec_and_ber_malleability_rejected_ok=true`, `three_level_chain_verified_ok=true`, `non_ca_issuer_and_path_len_enforced=true`, `expired_and_untrusted_root_rejected=true`, `intermediate_crl_revocation_cascades_ok=true`, `all_passed=true`.
* `mn ratchet-check --json`: `bidirectional_encrypt_decrypt_round_trip_ok=true`, `forward_secrecy_advances_chain_key_ok=true`, `out_of_order_and_replay_window_enforced=true`, `tamper_reflection_and_wrong_aad_rejected=true`, `epoch_rekey_and_close_zeroize_ok=true`, `all_passed=true`.
* `mn tcb-check --json`: `all_three_vendors_pass_at_floor_ok=true`, `single_component_ucode_downgrade_rejected=true`, `debug_and_smt_policy_enforced=true`, `monotonic_floor_ratchet_blocks_relaxation=true`, `wire_codec_round_trip_and_tamper_rejected=true`, `all_passed=true`.
* `mn qcache-check --json`: `insert_hit_and_ttl_expiry_ok=true`, `clock_rollback_and_ttl_cap_rejected=true`, `crl_epoch_advance_evicts_stale_entries=true`, `peer_revocation_and_tier_ratchet_enforced=true`, `deterministic_eviction_and_header_codec_ok=true`, `all_passed=true`.
* `mn token-check --json`: `mint_encode_decode_and_verify_ok=true`, `tamper_channel_swap_and_audience_mismatch_rejected=true`, `attenuation_narrows_and_blocks_escalation_ok=true`, `expiry_crl_epoch_and_revocation_enforced=true`, `key_rotation_and_mte_hw_cap_orthogonality_ok=true`, `all_passed=true`.
* `mn cose-check --json`: `encode_decode_and_blake3_verify_ok=true`, `payload_header_and_aad_tamper_rejected=true`, `non_canonical_and_indefinite_cbor_rejected=true`, `unprotected_alg_and_weak_alg_rejected=true`, `sig_structure_deterministic_ok=true`, `all_passed=true`.
* `mn eat-check --json`: `sign_verify_and_cbor_round_trip_ok=true`, `secboot_false_and_debug_enabled_rejected=true`, `nonce_aud_profile_and_aad_mismatch_rejected=true`, `ttl_expiry_and_not_yet_valid_rejected=true`, `unsorted_keys_bad_ueid_and_trailing_bytes_rejected=true`, `all_passed=true`.
* `mn mesh-live-check --json` probes `iroh`, `/dev/vfio/vfio`, and `swtpm`. It keeps `hardware_quote_verified=false` and `mn2_hw_ready=false`.

## Primary Gate Status

Primary gate `MN-2` stays `scaffold`. It moves to `measured` only after live `iroh` peer transport verifies hardware `SEV-SNP`, `TDX`, or `CCA` quotes and pinned `VFIO` GPU lanes pass isolation checks.

## Reproduce Locally

```sh
cargo xtask mn2
cargo xtask docs check
cargo xtask gates check
```
