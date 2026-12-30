# Mandrh Gate MN-0 Verification Receipt

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Measured (`MN-0`, `MN-0.1`); Modelled (`MN-0.2`, `MN-0.3`)
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-27`

This receipt records the `MN-0` measured gate results for `Tantrh/mandrh` with zero external runtime dependencies.

## Gate Results

| Gate | Scope | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `MN-0` | Capability micro-core (`mn-abi-v1`) and `#![no_std]` simulator (`mn-sim`) | **Measured** | `cargo xtask mn0` (`12/12` opcodes, `32`-slot reuse, `4`-level cascade revoke) |
| `MN-0.1` | `mn-abi-v1` `<= 12`-op transport-free TLV contract and `EXT_TAG_TRACE_CTX` | **Measured** | `crates/mn-abi/src/lib.rs` (`TLV_HEADER_BYTES = 7`), `crates/mn-abi/src/trace.rs` |
| `MN-0.2` | Tier A/B `fork_world()`, `BranchBudget`, and `AirgapLocal` membrane | **Modelled** | `crates/mn-vmm/src/lib.rs` (`ForkWorldSession`, `7`-dimension budget) |
| `MN-0.3` | Pure-CPU `pixman` Wayland caps and `1`-app-per-`XWayland` isolation | **Modelled** | `crates/mn-vmm/src/lib.rs` (`PixmanWaylandCaps::validate`) |

## Measured CLI Output

* `mn sim --json`: `ops_verified=12`, `slots_tested=32`, `generation_reuse_ok=true`, `cascade_revocations=3`, `reseed_barrier_enforced=true`, `tlv_entries_walked=2`, `all_passed=true`.
* `mn abi-check --json`: `cap_handle_round_trip_ok=true`, `branch_budget_round_trip_ok=true`, `intent_patch_round_trip_ok=true`, `hw_trust_round_trip_ok=true`, `fail_closed_rejections_ok=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn ring-check --json`: `header_codec_and_corrupt_index_rejected_ok=true`, `fifo_and_u32_wrap_around_ok=true`, `capability_rights_enforced=true`, `backpressure_preserves_unread_slots_ok=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn cap-check --json`: `mint_derive_and_attenuation_enforced=true`, `escalation_and_depth_limit_rejected=true`, `iterative_cascade_revocation_complete=true`, `slot_reuse_blocks_stale_generation_handle=true`, `snapshot_header_codec_ok=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn cap-audit-check --json`: `append_and_sha256_chain_verify_ok=true`, `single_bit_record_tamper_rejected=true`, `clock_rollback_and_post_seal_append_rejected=true`, `ring_wrap_preserves_anchor_chain_ok=true`, `wire_record_and_header_codec_ok=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn quota-check --json`: `register_charge_and_release_ok=true`, `epoch_reset_preserves_resident_frames_ok=true`, `ceiling_tighten_and_widen_rejected_ok=true`, `repeated_overage_quarantines_without_sibling_impact=true`, `reclaim_and_header_codec_ok=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn ipc-check --json`: `blob_seal_and_ro_map_ok=true`, `cap_send_recv_fifo_ok=true`, `cap_transfer_attenuated_and_revoked_ok=true`, `backpressure_and_poll_deadline_ok=true`, `endpoint_revoke_purges_queue_ok=true`, `no_std_zero_alloc_verified=true`, `all_passed=true`.
* `mn rpc-sim --json`: `ops_dispatched=7`, `cap_negotiation_enforced=true`, `attest_tlv_roundtrip_ok=true`, `uki_bless_guard_ok=true`, `stream_frame_roundtrip_ok=true`, `all_passed=true`.
* `mn rpc-serve` and `mn rpc-call`: serve and call all seven framed `ADR-0033` Host RPC opcodes (`0x0D90..=0x0D96`) over an owner-only (`0o600`) local `AF_UNIX` socket.
* `mn vmm-check --json`: `firecracker_min_enforced=true`, `virtio_mmio_enforced=true`, `tier_a_reseed_enforced=true`, `tier_b_honest_fallback=true`, `all_passed=true`.
* `mn seccomp-check --json`: `arch_confusion_killed=true`, `forbidden_syscalls_rejected_at_compile=true`, `allowlist_and_default_kill_verified=true`, `bpf_bytecode_encoding_verified=true`, `all_passed=true`.
* `mn vmm-plan --json`: emits hardened `Firecracker >= 1.19.0` `virtio-mmio` JSON with `is_read_only=true`, `pci=off`, and zero network interfaces.
* `mn vsock-check --json`: `hdr_codec_round_trip_ok=true`, `mux_handshake_and_smuggling_rejected_ok=true`, `port_allowlist_and_cid_enforced=true`, `credit_flow_control_and_overrun_blocked=true`, `conn_limit_and_reset_reclaim_ok=true`, `all_passed=true`.
* `mn vring-check --json`: `desc_codec_and_valid_chain_ok=true`, `cyclic_descriptor_loop_blocked=true`, `read_after_write_order_blocked=true`, `oob_dma_and_indirect_blocked=true`, `avail_spoof_and_used_overreport_blocked=true`, `all_passed=true`.
* `mn cgroup-check --json`: `budget_derivation_and_round_trip_ok=true`, `swap_and_unbounded_max_rejected=true`, `traversal_compartment_id_rejected=true`, `memory_high_and_pids_bounds_enforced=true`, `all_passed=true`.
* `mn uffd-check --json`: `lazy_ro_and_cow_materialization_ok=true`, `base_snapshot_immutability_verified=true`, `dirty_ram_budget_and_oob_rejected=true`, `reseed_barrier_and_stall_deadline_enforced=true`, `sealed_branch_blocks_new_faults_ok=true`, `all_passed=true`.
* `mn net-check --json`: `eth_ipv4_codec_and_allowlisted_egress_ok=true`, `airgap_mode_blocks_all_egress=true`, `imds_rfc1918_and_loopback_blocked=true`, `mac_ip_spoof_and_vlan_tag_rejected=true`, `rate_limit_and_unlisted_port_blocked=true`, `all_passed=true`.
* `mn blk-check --json`: `req_header_codec_and_reserved_check_ok=true`, `read_only_device_blocks_write_and_discard=true`, `cow_overlay_writes_preserve_base_sectors=true`, `dirty_sector_budget_and_oob_rejected=true`, `flush_and_alignment_rules_enforced=true`, `all_passed=true`.
* `mn rng-check --json`: `header_codec_and_normal_read_ok=true`, `fork_epoch_blocks_read_until_reseed=true`, `fork_branches_diverge_after_reseed=true`, `token_bucket_throttles_flood_and_refills=true`, `oversize_zero_and_clock_rollback_rejected=true`, `all_passed=true`.
* `mn balloon-check --json`: `inflate_deflate_and_header_codec_ok=true`, `target_above_safe_floor_rejected=true`, `rogue_deflate_below_host_target_blocked=true`, `duplicate_oob_and_uninflated_pfn_rejected=true`, `fork_epoch_fences_stale_free_page_hints=true`, `all_passed=true`.
* `mn console-check --json`: `control_codec_and_port_lifecycle_ok=true`, `ansi_bidi_and_ctrl_sanitized_ok=true`, `invalid_utf8_and_oversize_rejected=true`, `per_port_flood_throttled_without_sibling_impact=true`, `vmgenid_fences_stale_epoch_and_header_codec_ok=true`, `all_passed=true`.
* `mn fs-check --json`: `fuse_header_codec_and_lookup_read_ok=true`, `traversal_symlink_and_mknod_blocked=true`, `read_only_mount_blocks_all_mutations=true`, `writable_cow_enforces_dirty_budget_and_unlink_ok=true`, `vmgenid_replay_and_header_codec_ok=true`, `all_passed=true`.
* `mn scene-check --json`: `zero_pixel_snapshot_ok=true`, `hidden_aria_blocked=true`, `bidi_injection_blocked=true`, `depth_and_bounds_enforced=true`, `untrusted_action_gated=true`, `all_passed=true`.
* `mn snap-check --json`: `quiesce_and_reseed_barriers_ok=true`, `sparse_cow_delta_roundtrip_ok=true`, `single_bit_frame_tamper_rejected=true`, `dirty_budget_and_base_immutability_ok=true`, `all_passed=true`.
* `mn tile-check --json`: `qoi_roundtrip_verified=true`, `caps_bounds_enforced=true`, `idle_zero_fps_enforced=true`, `malformed_header_rejected=true`, `all_passed=true`.
* `mn doctor --json`: reports `ok=true` across all simulator, policy, and codec checks.
* Learning portal: ships four Diataxis cookbooks (`cookbook-mn0` through `cookbook-mn3`) and ten offline `rustc_test` katas.

## Reproduce Locally

```sh
cargo xtask mn0
cargo xtask learn check --all
cargo xtask docs check
cargo xtask gates check
```
