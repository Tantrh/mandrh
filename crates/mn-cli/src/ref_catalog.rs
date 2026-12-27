//! Canonical shipped-only reference catalog for `Tantrh/mandrh`.

/// Shipped CLI subcommands (`mn` and `cargo xtask`).
pub const CMD_ROWS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "cargo",
        "xtask agents check",
        "cargo-xtask-agents-check",
        "",
        "Verify AGENTS.md matches GEMINI.md and required doors exist.",
    ),
    (
        "cargo",
        "xtask docs check",
        "cargo-xtask-docs-check",
        "",
        "Run ASD-STE100 header, version, hype-term, and refcheck checks.",
    ),
    (
        "cargo",
        "xtask gates check",
        "cargo-xtask-gates-check",
        "",
        "Validate .srx/gates.yaml primary gates and sub-gates.",
    ),
    (
        "cargo",
        "xtask install-hooks",
        "cargo-xtask-install-hooks",
        "",
        "Configure Git core.hooksPath to use .githooks.",
    ),
    (
        "cargo",
        "xtask learn",
        "cargo-xtask-learn",
        "--all,--json",
        "Run local onboarding katas in gitignored .srx/learn-scratch/.",
    ),
    (
        "cargo",
        "xtask mn0",
        "cargo-xtask-mn0",
        "",
        "Run workspace tests, mn sim --json, and mn doctor --json.",
    ),
    (
        "cargo",
        "xtask mn1",
        "cargo-xtask-mn1",
        "",
        "Run MN-1 boot ratchet, dm-integrity, and UKI assembly gate checks.",
    ),
    (
        "cargo",
        "xtask mn2",
        "cargo-xtask-mn2",
        "",
        "Run MN-2.1 pure-Rust BLAKE3 quote binding and peer ratchet checks.",
    ),
    (
        "cargo",
        "xtask mn3",
        "cargo-xtask-mn3",
        "",
        "Run MN-3.1 #![no_std] Ring-0 IOMMU model and Track-B boundary checks.",
    ),
    (
        "cargo",
        "xtask plan check",
        "cargo-xtask-plan-check",
        "",
        "Verify plan/README.md ASD-STE100 header.",
    ),
    (
        "cargo",
        "xtask site check",
        "cargo-xtask-site-check",
        "",
        "Verify mn-site required assets and static portal invariants.",
    ),
    (
        "cargo",
        "xtask site sync",
        "cargo-xtask-site-sync",
        "--check",
        "Validate docs and gates, then build website and gh-pages outputs.",
    ),
    (
        "cargo",
        "xtask uki-check",
        "cargo-xtask-uki-check",
        "",
        "Validate .srx/uki-recipe.yaml zero-Python assembly rules.",
    ),
    (
        "cargo",
        "xtask uki-plan",
        "cargo-xtask-uki-plan",
        "--json",
        "Print pure-Rust user-side UKI assembly plan.",
    ),
    (
        "mn",
        "abi-check",
        "mn-abi-check",
        "--json",
        "Verify #![no_std] zero-alloc canonical wire codecs for CapHandle, BranchBudget, IntentPatch, and HardwareTrustAttrs.",
    ),
    (
        "mn",
        "attest-sim",
        "mn-attest-sim",
        "--json",
        "Simulate BLAKE3 MN-ATTEST-V1 quotes, peer ratchet, and EXT_TAG_MANDRH_ATTEST.",
    ),
    (
        "mn",
        "audit-check",
        "mn-audit-check",
        "--json",
        "Verify frozen user_version=1 JCS audit hash chain and tamper detection.",
    ),
    (
        "mn",
        "boot-check",
        "mn-boot-check",
        "--json",
        "Verify systemd-boot A/B assessment filenames, fallback selection, and hardened loader.conf.",
    ),
    (
        "mn",
        "breakglass-check",
        "mn-breakglass-check",
        "--json",
        "Verify offline id-MLDSA65-Ed25519-SHA512 break-glass transcript and TTL guards.",
    ),
    (
        "mn",
        "cgroup-check",
        "mn-cgroup-check",
        "--json",
        "Verify Linux cgroup v2 BranchBudget derivation, zero-swap, and bounded controller limits.",
    ),
    (
        "mn",
        "crl-check",
        "mn-crl-check",
        "--json",
        "Verify offline BLAKE3-authenticated MNCR revocation list and monotonic key-epoch ratchets.",
    ),
    (
        "mn",
        "doctor",
        "mn-doctor",
        "--json",
        "Verify PCR 11, BranchBudget, pixman, cuckoo, sim, init-sim, attest-sim, and ring0-sim.",
    ),
    (
        "mn",
        "enroll-check",
        "mn-enroll-check",
        "--json",
        "Verify RFC 9383 SPAKE2+ enrollment transcript, BLAKE3 key schedule, and anti-reflection guards.",
    ),
    (
        "mn",
        "erofs-check",
        "mn-erofs-check",
        "--json",
        "Verify Linux EROFS superblock CRC32C, 4 KiB layout, and dm-verity pairing.",
    ),
    (
        "mn",
        "flash",
        "mn-flash",
        "--confirm-disk,--dry-run,--seed",
        "Validate explicit disk confirmation and seed policy (zero silent wipe).",
    ),
    (
        "mn",
        "gui-check",
        "mn-gui-check",
        "--json",
        "Verify 1-app-per-XWayland pixman caps and pinned VFIO GPU FLR isolation.",
    ),
    (
        "mn",
        "hw-probe",
        "mn-hw-probe",
        "--json",
        "Probe host KVM, TPM, and UKI tooling readiness for MN-1/MN-2/MN-3.",
    ),
    (
        "mn",
        "init-sim",
        "mn-init-sim",
        "--json",
        "Simulate PCR 11 lock, rollback detection, A/B switch, and breakglass TTL.",
    ),
    (
        "mn",
        "iommu-check",
        "mn-iommu-check",
        "--json",
        "Verify #![no_std] Substrate-K IOMMU DMA translation, PASID isolation, and IOTLB flush guards.",
    ),
    (
        "mn",
        "ipc-check",
        "mn-ipc-check",
        "--json",
        "Verify #![no_std] capability IPC queues, attenuation, and BLAKE3 sealed blobs.",
    ),
    (
        "mn",
        "keywrap-check",
        "mn-keywrap-check",
        "--json",
        "Verify destination-bound BLAKE3 K_comp key-wrap and origin zeroization.",
    ),
    (
        "mn",
        "kv-check",
        "mn-kv-check",
        "--json",
        "Verify Lineage+IFC PagedKvPool isolation, lattice rules, and epoch pinning.",
    ),
    (
        "mn",
        "lock-check",
        "mn-lock-check",
        "--json,--path",
        "Validate sharbh-binaries.lock schema and fail-closed pending execution guard.",
    ),
    (
        "mn",
        "membrane-check",
        "mn-membrane-check",
        "--json",
        "Verify four-lane AirgapLocal egress blocking, ARIA guard, and single-replay intents.",
    ),
    (
        "mn",
        "mesh-check",
        "mn-mesh-check",
        "--json",
        "Verify SSI mesh handshakes, policy gating, VFIO placement, and migration routing.",
    ),
    (
        "mn",
        "migration-check",
        "mn-migration-check",
        "--json",
        "Verify warm microVM key zeroize and cross-ISA semantic checkpoint migration.",
    ),
    (
        "mn",
        "mmio-check",
        "mn-mmio-check",
        "--json",
        "Verify #![no_std] Substrate-K Stage-2 W^X tables and virtio-mmio isolation.",
    ),
    (
        "mn",
        "pair-check",
        "mn-pair-check",
        "--json",
        "Verify zero-TOFU SAS pairing, 3-strike lockout, and zero-LAN maintenance guards.",
    ),
    (
        "mn",
        "pe-uki-check",
        "mn-pe-uki-check",
        "--json",
        "Verify pure-Rust PE32+ UKI assembly, W^X sections, cmdline policy, and Authenticode SHA-256.",
    ),
    (
        "mn",
        "policy-check",
        "mn-policy-check",
        "--json",
        "Verify fail-closed Cedar forbid-overrides-permit hardware trust policy engine.",
    ),
    (
        "mn",
        "proxy-check",
        "mn-proxy-check",
        "--json",
        "Verify virtio-vsock credential proxy airlock, SSRF guard, and secret redaction.",
    ),
    (
        "mn",
        "quote-check",
        "mn-quote-check",
        "--json",
        "Verify SEV-SNP v2, TDX v4, and ARM CCA quote codecs, policy bits, and CRL integration.",
    ),
    (
        "mn",
        "ring0-sim",
        "mn-ring0-sim",
        "--json",
        "Simulate #![no_std] Substrate-K IOMMU isolation and fault quarantine.",
    ),
    (
        "mn",
        "rpc-call",
        "mn-rpc-call",
        "--depth,--dirty-disk,--dirty-ram,--healthy,--json,--op,--promote,--schema-ok,--seq,--socket,--tier",
        "Send a framed ADR-0033 Host RPC request over a local AF_UNIX socket.",
    ),
    (
        "mn",
        "rpc-serve",
        "mn-rpc-serve",
        "--json,--max-requests,--socket",
        "Serve framed ADR-0033 Host RPC (0x0D90..=0x0D96) on an owner-only AF_UNIX socket.",
    ),
    (
        "mn",
        "rpc-sim",
        "mn-rpc-sim",
        "--json",
        "Simulate ADR-0033 Host RPC opcodes 0x0D90..=0x0D96 and 1<<37 capability gating.",
    ),
    (
        "mn",
        "scene-check",
        "mn-scene-check",
        "--json",
        "Verify zero-pixel intent scene graph bounds, bidi filter, and ARIA guards.",
    ),
    (
        "mn",
        "sched-check",
        "mn-sched-check",
        "--json",
        "Verify #![no_std] Substrate-K IRQ remapping and quantum scheduler fairness.",
    ),
    (
        "mn",
        "seccomp-check",
        "mn-seccomp-check",
        "--json",
        "Verify classic seccomp-bpf allowlist compilation, arch checks, and kill defaults.",
    ),
    (
        "mn",
        "sim",
        "mn-sim",
        "--json",
        "Run the 12-operation #![no_std] mn-abi-v1 conformance suite.",
    ),
    (
        "mn",
        "snap-check",
        "mn-snap-check",
        "--json",
        "Verify quiesced microVM snapshot frames, VMGenID reseed barriers, and CoW deltas.",
    ),
    (
        "mn",
        "state-check",
        "mn-state-check",
        "--json",
        "Verify HKDF-SHA256 STATE AEAD envelopes, AAD binding, and epoch rollback guards.",
    ),
    (
        "mn",
        "status",
        "mn-status",
        "--json",
        "Print Mandrh version, substrate, ABI op count, and GUI RAM cap.",
    ),
    (
        "mn",
        "tile-check",
        "mn-tile-check",
        "--json",
        "Verify pure-Rust QOI 2D headless tile codec and pixman frame bounds.",
    ),
    (
        "mn",
        "timer-check",
        "mn-timer-check",
        "--json",
        "Verify #![no_std] Substrate-K virtual clock coarsening, deadline ordering, and quarantine purge.",
    ),
    (
        "mn",
        "tpm-log-check",
        "mn-tpm-log-check",
        "--json",
        "Verify TCG TPM 2.0 event-log SHA-256 replay, separators, and PCR 11 lock ordering.",
    ),
    (
        "mn",
        "uki-plan",
        "mn-uki-plan",
        "--json,--path,--slot",
        "Parse .srx/uki-recipe.yaml and print zero-Python UKI assembly plan.",
    ),
    (
        "mn",
        "vcpu-check",
        "mn-vcpu-check",
        "--json",
        "Verify #![no_std] Substrate-K vCPU VM-exit dispatch and fault quarantine.",
    ),
    (
        "mn",
        "verity-check",
        "mn-verity-check",
        "--json",
        "Verify pure-Rust dm-verity SHA-256 Merkle proofs and tamper rejection.",
    ),
    (
        "mn",
        "vfio-plan",
        "mn-vfio-plan",
        "--bdf,--cid,--iommu-group,--json",
        "Emit Cloud Hypervisor pinned VFIO GPU JSON launch config (non-forkable).",
    ),
    (
        "mn",
        "vmm-check",
        "mn-vmm-check",
        "--json",
        "Verify Firecracker >= 1.19.0, virtio-mmio default, and Tier A/B launch guards.",
    ),
    (
        "mn",
        "vmm-plan",
        "mn-vmm-plan",
        "--cid,--json,--kernel,--rootfs,--vsock",
        "Emit Firecracker >= 1.19.0 virtio-mmio microVM JSON launch config.",
    ),
    (
        "mn",
        "vring-check",
        "mn-vring-check",
        "--json",
        "Verify VirtIO 1.2 split virtqueue descriptors, loop guards, ordering, and bounds.",
    ),
    (
        "mn",
        "vsock-check",
        "mn-vsock-check",
        "--json",
        "Verify virtio-vsock header codec, UDS mux handshake, and credit flow control.",
    ),
    (
        "mn",
        "watchdog-check",
        "mn-watchdog-check",
        "--json",
        "Verify VMGenID PRNG reseed barriers and userfaultfd watchdog CoW reclamation.",
    ),
];

/// Shipped Mandrh crates (`name`, `zero_dep`, `summary`).
pub const CRATE_ROWS: &[(&str, bool, &str)] = &[
    (
        "mn-abi",
        true,
        "12-op transport-free capability micro-core (mn-abi-v1).",
    ),
    (
        "mn-arcade",
        true,
        "Pure-Rust procedural 3D WebGL2 arcade engine for Mandrh.",
    ),
    (
        "mn-arcade-sys",
        true,
        "Minimal cdylib C-ABI leaf exporting 6 mn-arcade WASM functions.",
    ),
    (
        "mn-attest",
        true,
        "Channel-bound BLAKE3 MN-ATTEST-V1 quotes, peer ratchet, and JCS records.",
    ),
    (
        "mn-cli",
        true,
        "Host-OS lifecycle CLI binary (mn) and reference catalog.",
    ),
    (
        "mn-flagship",
        true,
        "Pure-Rust 3D WebGL2 Summit Bastion tower defense engine.",
    ),
    (
        "mn-flagship-sys",
        true,
        "Minimal cdylib C-ABI leaf exporting 6 mn-flagship WASM functions.",
    ),
    (
        "mn-init",
        true,
        "Unconditional TPM PCR 11 ratchet and A/B rollback logic.",
    ),
    (
        "mn-island",
        true,
        "Pure-Rust event-driven WASM Mandrh OS Compartment Studio engine.",
    ),
    (
        "mn-island-sys",
        true,
        "Minimal cdylib C-ABI leaf exporting 8 mn-island WASM functions.",
    ),
    (
        "mn-sim",
        true,
        "Deterministic #![no_std] mn-abi-v1 and Substrate-K Ring-0 simulator.",
    ),
    (
        "mn-site",
        false,
        "Static site generator for mandrh.dev and gh-pages.",
    ),
    (
        "mn-vmm",
        true,
        "Tier A/B fork_world() BranchBudget and PixmanWaylandCaps.",
    ),
    (
        "mn-xtask",
        true,
        "Zero-dependency docs, gates, refcheck, and kata automation.",
    ),
];

/// Canonical Mandrh gate and diagnostic codes (`code`, `subsystem`, `kind`, `auto_fix`, `summary`).
pub const DIAG_ROWS: &[(&str, &str, &str, bool, &str)] = &[
    (
        "MN-0",
        "gates",
        "measured",
        false,
        "Capability micro-core (mn-abi-v1) and mn-sim conformance.",
    ),
    (
        "MN-0.1",
        "gates",
        "measured",
        false,
        "mn-abi-v1 <= 12-op transport-free TLV contract.",
    ),
    (
        "MN-0.2",
        "gates",
        "measured",
        false,
        "Tier A/B fork_world(), BranchBudget, and IntentPatch membrane.",
    ),
    (
        "MN-0.3",
        "gates",
        "measured",
        false,
        "Pure-CPU pixman Wayland caps and 1-app-per-XWayland isolation.",
    ),
    (
        "MN-1",
        "gates",
        "scaffold",
        false,
        "Immutable A/B Linux UKI, PCR 11 lock, and dm-integrity rollback.",
    ),
    (
        "MN-1.1",
        "gates",
        "measured",
        false,
        "Unconditional TPM PCR 11 extend and lock on all paths.",
    ),
    (
        "MN-1.2",
        "gates",
        "measured",
        false,
        "dm-crypt + dm-integrity STATE chained to TPM NV counter.",
    ),
    (
        "MN-1.3",
        "gates",
        "measured",
        false,
        "Zero-Python pure-Rust UKI assembly recipe check.",
    ),
    (
        "MN-2",
        "gates",
        "scaffold",
        false,
        "Channel-bound attestation, SSI mesh, and pinned VFIO GPU lane.",
    ),
    (
        "MN-2.1",
        "gates",
        "measured",
        false,
        "Channel-bound MN-ATTEST-V1 quotes and monotonic min_hw_tier.",
    ),
    (
        "MN-3",
        "gates",
        "planned",
        false,
        "Bare-metal #![no_std] stable-Rust Type-1 hypervisor (Substrate-K).",
    ),
    (
        "MN-3.1",
        "gates",
        "measured",
        false,
        "Zero Track A dependency and Ring-0 #![no_std] boundary.",
    ),
    (
        "MN_ATTEST_BINDING",
        "attest",
        "error",
        false,
        "Quote digest does not match verifier nonce, node ID, and TLS key.",
    ),
    (
        "MN_FLASH_DRYRUN",
        "cli",
        "error",
        false,
        "Flash requires --dry-run or --confirm-disk with mandrh-seed.yaml.",
    ),
    (
        "MN_PCR11_LOCKED",
        "init",
        "error",
        false,
        "Mount failure locked PCR 11 and entered RecoveryLocked.",
    ),
];

/// Supported Mandrh environment variables (`name`, `summary`).
pub const ENV_ROWS: &[(&str, &str)] = &[
    (
        "SRX_UPDATE_FACTS",
        "Rewrite .srx/reference-facts.yaml during reference_facts golden test.",
    ),
    (
        "SRX_WORKTREE_ROOT",
        "Override root directory for portable contributor worktrees.",
    ),
];

/// Render deterministic flat `.srx/reference-facts.yaml`.
pub fn render_reference_facts_yaml() -> String {
    let mut out = String::from("schema: 1\nrepo: mandrh\nversion: \"0.0.1\"\n");
    for (bin, subcmd, id, flags, summary) in CMD_ROWS {
        out.push_str(&format!(
            "cmd: {bin}|{subcmd}|{id}|shipped|{flags}|{summary}\n"
        ));
    }
    for (name, zero_dep, summary) in CRATE_ROWS {
        out.push_str(&format!("crate: {name}|{zero_dep}|shipped|{summary}\n"));
    }
    for (code, subsystem, kind, auto_fix, summary) in DIAG_ROWS {
        out.push_str(&format!(
            "diag: {code}|{subsystem}|{kind}|{auto_fix}|shipped|{summary}\n"
        ));
    }
    for (name, summary) in ENV_ROWS {
        out.push_str(&format!("env: {name}|shipped|{summary}\n"));
    }
    out
}
