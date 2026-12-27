---
diataxis: howto
scope: shipped_001
paths:
  - "Cargo.toml"
  - ".srx/gates.yaml"
symbols:
  - "mn"
  - "cargo xtask mn0"
  - "cargo xtask learn"
diagnostics:
  - "MN-0"
  - "MN-3"
---
# Cookbook: Ship Your First Signed PR in 15 Minutes

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this cookbook to prepare a clean branch, run offline substrate checks, and submit a signed DCO pull request.
All commands run locally with stable Rust `1.92.0+` and zero root privileges.

## Step 1: Install Hooks and Run MN-0

Install repository Git hooks and run the `MN-0` baseline gate:

```sh verify=cmd
cargo xtask install-hooks
```

```sh verify=cmd
cargo xtask mn0
```

## Step 2: Verify Documentation and List Twelve Katas

Check ASD-STE100 headers and list all twelve local katas:

```sh verify=cmd
cargo xtask docs check
```

```sh verify=cmd
cargo xtask learn list
```

## Step 3: Check Excluded Flagship and Site Crates

Test excluded crates directly with `--manifest-path`:

```sh verify=external
cargo test --manifest-path crates/mn-flagship/Cargo.toml
```

## Step 4: Commit with DCO Sign-Off

Stage only your owned files and commit with `-s`:

```sh verify=external
git add <owned-paths>
git commit -s -m "docs(learn): describe your change"
```

Push your branch to your fork and open a pull request on GitHub.

## Next Steps

* Practice [Onboarding Katas](./katas.yaml) in `.srx/learn-scratch/`.
* Return to the [Mandrh Learning Hub](./README.md) or [Cookbook: MN-3](./cookbook-mn3.md).
