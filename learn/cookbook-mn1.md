---
diataxis: howto
scope: shipped_001
paths:
  - "Cargo.toml"
  - "crates/mn-init/src/uki.rs"
  - "crates/mn-init/src/vacuum.rs"
  - "crates/mn-init/src/tpm_live.rs"
  - "crates/mn-init/src/swtpm_live.rs"
  - "crates/mn-init/src/state_nv_live.rs"
  - "crates/mn-init/src/uki_pe_assemble.rs"
  - "crates/mn-init/src/dm_live.rs"
  - "crates/mn-vmm/src/fc_launch.rs"
  - "crates/mn-vmm/src/prng_reseed.rs"
  - ".srx/uki-recipe.yaml"
  - ".srx/gates.yaml"
symbols:
  - "mn"
  - "cargo xtask mn1"
  - "cargo xtask mn1-live"
  - "cargo xtask uki-check"
  - "cargo xtask uki-assemble"
diagnostics:
  - "MN-1"
  - "MN-1.1"
  - "MN-1.2"
  - "MN-1.3"
  - "MN_PCR11_LOCKED"
---
# Cookbook: Run MN-1 Boot Ratchet, UKI Plan, and VMM Checks

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this cookbook to verify boot hardening, offline recovery, zero-Python UKI planning, and `Firecracker` launch rules locally.
All steps run with stable Rust `1.92.0+` and zero root privileges.

## Step 1: Verify Boot Ratchet, Break-Glass, and SAS Pairing

Run the three `mn-init` conformance checks:

```sh verify=cmd
cargo run --bin mn -- init-sim --json
```

```sh verify=output
"all_passed":true
```

```sh verify=cmd
cargo run --bin mn -- breakglass-check --json
```

```sh verify=output
"all_passed":true
```

```sh verify=cmd
cargo run --bin mn -- pair-check --json
```

```sh verify=output
"all_passed":true
```

## Step 2: Check Binary Lock and `allowed_signers`

Verify the SSHSIG signature of `sharbh-binaries.lock` and the `ssh-ed25519` keys:

```sh verify=cmd
cargo run --bin mn -- lock-check --json
```

```sh verify=output
"allowed_signers_ok":true
```

## Step 3: Print the Zero-Python UKI Assembly Plan

Parse `.srx/uki-recipe.yaml` and emit the deterministic `SlotB` plan:

```sh verify=cmd
cargo run --bin mn -- uki-plan --json
```

```sh verify=output
"zero_python":true
```

## Step 4: Verify `Firecracker` Plan, Watchdog, Membrane, and Host Probe

Inspect launch rules, stall reaping, egress sealing, and local hardware readiness:

```sh verify=cmd
cargo run --bin mn -- vmm-plan --json
```

```sh verify=output
"is_read_only":true
```

```sh verify=cmd
cargo run --bin mn -- watchdog-check --json
```

```sh verify=output
"all_passed":true
```

```sh verify=cmd
cargo run --bin mn -- membrane-check --json
```

```sh verify=output
"all_passed":true
```

```sh verify=cmd
cargo run --bin mn -- hw-probe --json
```

```sh verify=output
"mn3_hw_ready":false
```

## Step 5: Run Live Vacuum, Firecracker Probe, and TPM Lock Checks

Run the live MN-1 host checks. These commands stay fail-closed without KVM:

```sh verify=cmd
cargo run --bin mn -- vacuum-check --json
```

```sh verify=output
"all_passed":true
```

```sh verify=cmd
cargo run --bin mn -- fc-launch --json
```

```sh verify=output
"launched":false
```

The KVM lane downloads pinned hello guest images into gitignored `.mn-cache/fc-guest/`.
Then `mn fc-launch --execute --kernel <path> --rootfs <path>` waits for guest serial.
The KVM lane measured `guest_ready=true` and `guest_boot` on the `hardware` backend.
Hosts without KVM keep `guest_ready=false`.

```sh verify=cmd
cargo run --bin mn -- tpm-live-check --json
```

```sh verify=output
"host_tpm_untouched":true
```

```sh verify=cmd
cargo run --bin mn -- swtpm-check --json
```

```sh verify=output
"host_tpm_untouched":true
```

```sh verify=cmd
cargo run --bin mn -- state-nv-live-check --json
```

```sh verify=output
"host_tpm_untouched":true
```

```sh verify=cmd
cargo run --bin mn -- uki-pe-assemble --json
```

```sh verify=output
"unsigned_uki_ok":true
```

```sh verify=cmd
cargo run --bin mn -- dm-live-check --json
```

```sh verify=output
"all_passed":true
```

```sh verify=cmd
cargo run --bin mn -- prng-reseed-check --json
```

```sh verify=output
"branches_diverge_after_reseed":true
```

## Step 6: Run the Full `MN-1` Gate

Execute workspace tests, all `MN-1` CLI checks, and recipe verification:

```sh verify=cmd
cargo xtask mn1
```

```sh verify=output
OK: MN-1.1..MN-1.3 modelled sub-gates passed.
```
