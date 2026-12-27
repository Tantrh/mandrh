# ADR-0002: Two-Tier `fork_world()` and `AirgapLocal` `IntentPatch` Membrane

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9

## Context

`userfaultfd` works only on Linux KVM, twin-VM snapshots reuse userspace `PRNG` nonces, and speculative outbound network reads leak secrets through DNS/`GET` oracles.

## Decision

Split `fork_world()` into Tier A (`Linux KVM` + `Firecracker >= 1.19.0` quiesced `userfaultfd`, `VMGenID` + `PRNG` reseed barrier, `uffd` watchdog) and Tier B (storage + capability `CoW`). Seal unmerged speculative branches at `AirgapLocal` and emit declarative `IntentPatch` proposals replayed once through `AgentPolicyGate`.
