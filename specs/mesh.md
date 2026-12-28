# Mandrh `Substrate-M` Attestation and Migration Specification

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active (`MN-2.1` Measured; `MN-2` Hardware Scaffold)
* **Standard:** ASD-STE100 Issue 9

## Channel-Bound Quote (`MN-ATTEST-V1`)

Every hardware attestation quote binds:

`report_data = BLAKE3("MN-ATTEST-V1" || verifier_nonce || peer_iroh_node_id || tls_exporter_key)`

Peers persist monotonic `min_hw_tier` per `paired_devices` record and append verified records to frozen `srx-audit.db` (`user_version = 1`, `attestations` table, RFC 8785 `JCS`). Offline airgap sites read signed `AMD KDS`, `Intel PCS`, and `ARM CCA` collateral from `.srx-depot/`.

## Orthogonal Cedar Trust Attributes

* `Attest::None`, `Attest::MeasuredBoot` (`TPM 2.0` / Secure Enclave), `Attest::ConfidentialRam` (`SEV-SNP` / `TDX` / `CCA`).
* `MemSafety::ProbabilisticTag` (`ARM MTE`, `1/16` probabilistic), `MemSafety::HardwareCap` (`CHERI`, deterministic).

## Two Migration Classes

* **Homogeneous Warm MicroVM Migration:** Same ISA plus pinned CPU template; `BLAKE3` base prefetch, dirty delta stream, destination quote check, `HPKE`/`ML-KEM` `K_comp` re-wrap, and origin zeroize.
* **Heterogeneous Semantic Checkpoint Migration:** Cross-ISA (`x86_64` <-> `ARM64`); quiesced turn state, content-addressed diff, and `< 10 KiB` token-frontier rehydration.

## Live Host Probe

`mn mesh-live-check` probes `iroh`, `/dev/vfio/vfio`, and `swtpm`. The check keeps `hardware_quote_verified=false` until a hardware quote verifies. Primary gate `MN-2` stays `scaffold`.
