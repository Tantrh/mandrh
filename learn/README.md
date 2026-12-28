# Mandrh Learning Hub

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Start with **Mandrh (`mn`)** in five minutes.
Every command below runs locally with stable Rust `1.92.0+` and zero external tool downloads.

## Three Entry Doors

| Door | Purpose | Action |
| :--- | :--- | :--- |
| **1. First Run** | Run `mn doctor --json` and `mn sim --json` locally. | Follow [quickstart.md](./quickstart.md) or run `/onboard` ([.agents/doors/onboard.md](../.agents/doors/onboard.md)). |
| **2. Practice** | Run offline `rustc_test` katas in `.srx/learn-scratch/` (not an OS sandbox). | Run `cargo xtask learn list` ([katas.yaml](./katas.yaml)). |
| **3. Start Work** | Open a detached worktree from `origin/main` and check hooks. | Run `/start` ([.agents/doors/start.md](../.agents/doors/start.md)). |
| **4. Land Work** | Verify checks, commit as `sarvex`, fast-forward `main`, and push. | Run `/land` ([.agents/doors/land.md](../.agents/doors/land.md)). |

## Key Terms

* **Vyuha:** Four sibling repositories under `Tantrh`: `sharbh` (ADE), `shulni` (language), `prangri` (UI toolkit), and `mandrh` (OS substrate).
* **`mn-abi-v1`:** Frozen `12`-operation transport-free capability micro-core verified on `mn-sim`.
* **`PCR 11`:** Unconditional `TPM` extend-and-lock ratchet that blocks `srxd` startup after failed mounts.
* **`MN-ATTEST-V1`:** Channel-bound attestation quote tying verifier nonce, node ID, and TLS exporter key.
* **`BranchBudget`:** Default 16 GiB laptop limit capping concurrent speculative branches and compositor RAM.
* **DCO 1.1:** Developer Certificate of Origin trailer (`Signed-off-by: Name <email>`) added by `git commit -s`.

## Role-Based Guides

| Guide | Audience | Focus |
| :--- | :--- | :--- |
| [quickstart.md](./quickstart.md) | First-time contributors | Five-minute `mn doctor`, `mn sim`, `cargo xtask mn0`, hooks, and AI rules. |
| [cookbook-mn0.md](./cookbook-mn0.md) | First-time contributors | Step-by-step `MN-0` status, doctor, sim, and doc verification recipe. |
| [cookbook-mn1.md](./cookbook-mn1.md) | First-time contributors | Step-by-step `MN-1` boot ratchet, break-glass, UKI plan, and VMM recipe. |
| [cookbook-mn2.md](./cookbook-mn2.md) | Runtime engineers | Step-by-step `MN-2` attestation, migration, KV pool, audit, and GPU recipe. |
| [cookbook-mn3.md](./cookbook-mn3.md) | Systems architects | Step-by-step `MN-3` Ring-0 `IOMMU` and Track-B boundary recipe. |
| [cookbook-k0.md](./cookbook-k0.md) | Systems architects | Build the `Substrate-K` `K0` stub and read the QEMU UART banner. |
| [cookbook-pr.md](./cookbook-pr.md) | First-time contributors | Install hooks, verify `MN-0` and katas, and open a DCO PR in 15 minutes. |
| [troubleshooting.md](./troubleshooting.md) | All contributors | Four-part cards for DCO hooks, `PCR 11`, flash dry-run, and attestation binding. |
| [intern.md](./intern.md) | New contributors | Repository layout, fork or worktree setup, first checks, and DCO commits. |
| [developer.md](./developer.md) | Runtime engineers | `mn-abi`, `mn-sim`, `mn-vmm`, `mn-init`, `mn-attest`, and `mn-site`. |
| [architect.md](./architect.md) | Systems architects | Two-ring ABI, `fork_world()` membrane, UKI hardening, and Vyuha boundaries. |
| [manager.md](./manager.md) | Engineering and product leads | `MN-0`–`MN-3` stop-loss gates, `Apache-2.0` licensing, and static web rules. |

## Vyuha Learning Portals

* **Sharbh ADE (`sr` / `srx`):** [sharbh.dev/learn/](https://sharbh.dev/learn/) · [Tantrh/sharbh](https://github.com/Tantrh/sharbh)
* **Shulni Language (`sn` / `.sn`):** [shulni.dev/learn/](https://shulni.dev/learn/) · [Tantrh/shulni](https://github.com/Tantrh/shulni)
* **Prangri Toolkit (`pn`):** [prangri.dev/learn/](https://prangri.dev/learn/) · [Tantrh/prangri](https://github.com/Tantrh/prangri)
* **Contributing Policy:** [CONTRIBUTING.md](../CONTRIBUTING.md)
