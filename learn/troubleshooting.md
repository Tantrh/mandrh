---
diataxis: troubleshooting
scope: shipped_001
paths:
  - "crates/mn-cli/src/main.rs"
  - "crates/mn-xtask/src/main.rs"
  - "crates/mn-xtask/src/refcheck.rs"
  - ".srx/gates.yaml"
symbols:
  - "mn"
  - "cargo xtask docs check"
  - "cargo xtask gates check"
diagnostics:
  - "MN_PCR11_LOCKED"
  - "MN_FLASH_DRYRUN"
  - "MN_ATTEST_BINDING"
---
# Mandrh Troubleshooting Guide

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this guide to fix common DCO hook, `PCR 11`, flash dry-run, and attestation binding errors.
Each card lists the exact error, the cause, the fix steps, and one verify command.

## Missing DCO Trailer

<a id="DCO_MISSING"></a>

### 1. Exact Error

```sh verify=output
commit-msg failed: missing Signed-off-by: trailer.
# Exit code: 1
```

### 2. Cause

The commit message lacks a DCO 1.1 `Signed-off-by:` trailer.
The local `.githooks/commit-msg` hook rejects commits without that trailer.

### 3. Fix

1. Run `git commit -s` to add your DCO trailer.
2. Check that `user.name` and `user.email` match your identity.
3. Push only after local hooks pass.

### 4. Verify

```sh verify=external
git log -n 1 --format=%B
```

```sh verify=output
Signed-off-by: Your Name <you@example.com>
```

## `PCR 11` Recovery Lock (`MN_PCR11_LOCKED`)

<a id="MN_PCR11_LOCKED"></a>

### 1. Exact Error

```sh verify=output
MN_PCR11_LOCKED: mount failed; phase entered RecoveryLocked and srxd startup is blocked.
# Exit code: 1
```

### 2. Cause

The unconditional `PCR 11` ratchet extends and locks on mount error or `TPM` fault.
It blocks `srxd` startup so an unverified root cannot execute agent workloads.

### 3. Fix

1. Inspect boot simulation output with `cargo run --bin mn -- init-sim --json`.
2. Verify `pcr11_locked_on_error` and `pcr11_locked_on_tpm_fault` stay `true`.
3. Practice the ratchet rule with `cargo xtask learn start 01-pcr11-ratchet`.

### 4. Verify

```sh verify=cmd
cargo run --bin mn -- doctor --json
```

```sh verify=output
"pcr11_unconditional":true
```

## Flash Safety Gate (`MN_FLASH_DRYRUN`)

<a id="MN_FLASH_DRYRUN"></a>

### 1. Exact Error

```sh verify=output
ERR: pass --dry-run or --confirm-disk <path> with --seed mandrh-seed.yaml.
# Exit code: 2
```

### 2. Cause

`mn flash` refuses silent SSD wipes when confirmation flags are absent.

### 3. Fix

1. Pass `--dry-run` to preview the disk safety contract without writes.
2. Use explicit `--confirm-disk <path>` with `--seed mandrh-seed.yaml` only on target media.

### 4. Verify

```sh verify=cmd
cargo run --bin mn -- flash --dry-run
```

```sh verify=output
DRY-RUN: requires explicit disk confirmation
```

## Attestation Channel Binding Mismatch (`MN_ATTEST_BINDING`)

<a id="MN_ATTEST_BINDING"></a>

### 1. Exact Error

```sh verify=output
MN_ATTEST_BINDING: quote digest does not match verifier nonce, node ID, and TLS exporter key.
# Exit code: 1
```

### 2. Cause

A quote from a different verifier nonce or TLS session cannot bind to the current channel.

### 3. Fix

1. Recompute the binding digest from the active session nonce, node ID, and TLS exporter key.
2. Practice the check with `cargo xtask learn start 02-quote-binding`.

### 4. Verify

```sh verify=cmd
cargo run --bin mn -- doctor --json
```

```sh verify=output
"cuckoo_rejected":true
```
