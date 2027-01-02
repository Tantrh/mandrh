# Mandrh Five-Minute Quickstart

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Run your first local Mandrh checks in under five minutes.
All commands run offline with stable Rust `1.92.0+` and zero Docker or SSH setup.
Start with `mn help` for the operator verbs.

## 1. Run the operator commands

```sh
cargo run -p mn-cli -- help
cargo run -p mn-cli -- doctor --json
cargo run -p mn-cli -- status --json
cargo run -p mn-cli -- run --json
cargo run -p mn-cli -- fork --json
cargo run -p mn-cli -- attest --json
```

Expected output reports `"ok":true`, `"all_passed":true`, and `"abi_ops":12`.
`mn help` lists the daily verbs. `mn help --all` lists compatibility verbs.
`mn run` stays fail-closed without Linux KVM. `mn fork` reports `live_guest_fork=false` until a guest fork lands.

## 2. Run the `MN-0` Gate and Repository Checks

```sh
cargo xtask mn0
cargo xtask docs check
cargo xtask gates check
cargo xtask site check
```

## 3. Practice Local Katas

Run ten offline `rustc_test` exercises inside gitignored `.srx/learn-scratch/` (not an OS sandbox):

```sh
cargo xtask learn list
cargo xtask learn next
```

See [katas.yaml](./katas.yaml), [cookbook-mn0.md](./cookbook-mn0.md), [cookbook-pr.md](./cookbook-pr.md), and [troubleshooting.md](./troubleshooting.md).

## 4. AI-Assisted Contributors {#ai-assisted-contributors}

Open this repository in any supported agent runtime and use the canonical front-doors:

* `/onboard` ([.agents/doors/onboard.md](../.agents/doors/onboard.md)) — read-only repository and kata tour.
* `/start <slug>` ([.agents/doors/start.md](../.agents/doors/start.md)) — detached worktree setup from `origin/main`.
* `/land` ([.agents/doors/land.md](../.agents/doors/land.md)) — checks, DCO 1.1 commit as `sarvex`, fast-forward `main`, and push.

See [.agents/README.md](../.agents/README.md) for all sixteen front-doors and supported runtimes.
Trust the repository folder so Grok loads project rules, skills, and commands.
Edit `.agents/` and run `cargo xtask agents render` after each agent-instruction change.
