# Mandrh Two-Ring ABI Specification (`mn-abi-v1`)

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active (`MN-0` Measured)
* **Standard:** ASD-STE100 Issue 9

## Ring 0: `mn-abi-v1` (`12` Transport-Free Operations)

No POSIX file descriptors, `ioctl` calls, or `errno` values appear in `mn-abi-v1`.

| Opcode | Operation | Purpose |
| :--- | :--- | :--- |
| `0x01` | `CapInvoke` | Invoke a capability-gated typed method on a target object handle. |
| `0x02` | `CapGrant` | Attenuate and delegate an existing capability handle with tighter bounds. |
| `0x03` | `CapRevoke` | Revoke a capability handle and all derived child handles. |
| `0x04` | `BlobSeal` | Seal immutable bytes under a `BLAKE3` digest handle. |
| `0x05` | `BlobMap` | Map a sealed blob read-only into the caller compartment. |
| `0x06` | `EventPoll` | Wait on bounded completion events with explicit deadline. |
| `0x07` | `ClockRead` | Read deterministic simulation clock or attested transport clock. |
| `0x08` | `RngReseed` | Execute mandatory `PRNG` reseed barrier after `fork_world()` wake. |
| `0x09` | `ForkQuiesce` | Quiesce local compartment state before Tier A or Tier B fork. |
| `0x0A` | `IntentEmit` | Emit a declarative `IntentPatch` proposal inside an `AirgapLocal` branch. |
| `0x0B` | `TraceBind` | Attach `24 B` `EXT_TAG_TRACE_CTX` correlation state. |
| `0x0C` | `Yield` | Yield execution back to the capability scheduler. |

## Ring 1: `mandrh:abi@0.1.0-preview`

Higher services (intent scene graphs, storage snapshots, attestation, and inference requests) negotiate over additive `N-1` `ext_bytes` TLV envelopes. Full `1.0.0` freeze waits until at least two non-Linux substrates pass `mn-sim` conformance.

## Speculative Branch and Compositor Limits

`mn-abi` (`BranchBudget`) and `mn-vmm` (`PixmanWaylandCaps`) define one canonical set of limits. Defaults stay conservative for a `16 GiB` host running local LLM inference, while hard ceilings cap operator overrides.

| Limit | Default (`16 GiB` Host) | Hard Maximum | Source Constant |
| :--- | :--- | :--- | :--- |
| Concurrent branches (`max_branches`) | `1` | `<= 4` | `BranchBudget::DEFAULT_16GIB_MAX_BRANCHES` / `HARD_MAX_BRANCHES` |
| Headless `pixman` compositor RAM | `256 MiB` | `<= 256 MiB` | `PixmanWaylandCaps::MAX_COMPOSITOR_RAM_MIB` |
| Headless `pixman` resolution | `1280x720` | `<= 1280x720` | `PixmanWaylandCaps::MAX_WIDTH` / `MAX_HEIGHT` |
| Headless `pixman` frame rate | `15 FPS` active, `0 FPS` idle | `<= 15 FPS` active, `0 FPS` idle | `PixmanWaylandCaps::MAX_ACTIVE_FPS` / `IDLE_FPS` |
