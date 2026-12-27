# Mandrh Principles

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Mandrh inherits Sharbh `P-01`, `P-02`, `P-05`, `P-07`, and `P-08` and enforces six OS principles:

| ID | Principle | Rule |
| :--- | :--- | :--- |
| `MN-P01` | Zero Ambient Authority | Never grant host `UID 0`, ambient `/`, or env-var secrets to agent compartments. |
| `MN-P02` | Sealed Speculation | Run unmerged `fork_world()` branches at `AirgapLocal` and replay only winning `IntentPatch` writes. |
| `MN-P03` | Orthogonal Hardware Trust | Never equate probabilistic tagging (`ARM MTE`) with deterministic capabilities (`CHERI`) or downgrade silently. |
| `MN-P04` | Label-Bound Caching | Key Prefix `KV-Cache` slabs by `(model, quant, backend, label_root, HMAC(lineage, tokens))`. |
| `MN-P05` | Unconditional Boot Lock | Extend and lock `TPM PCR 11` on both success and error paths before starting workloads. |
| `MN-P06` | One-Way License Airlock | Keep first-party crates `Apache-2.0` pure Rust with zero vendored `GPL` sources or Python scripts. |
