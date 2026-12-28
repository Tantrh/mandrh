# Mandrh Industry Critique

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-28`
* **Baseline:** `origin/main` `22edaad`

This file records the 28 Dec 2026 industry critique of Mandrh. The review baseline is `origin/main` `22edaad`. The body keeps the original critique text.

**Verdict:** Mandrh is a well-written threat model wrapped around a conformance simulator. It does not yet isolate an agent, boot an appliance, or verify a hardware quote. The repository has spent two days manufacturing the appearance of an OS.

I reviewed current `origin/main` (`22edaad`, 28 Dec 2026), the live site, and the local checkout. The local tree is 122 commits behind and is only the 27 Dec bootstrap. The critique is of the current project.

## The product does not exist yet

The public line is “Isolate autonomous agents in hardware-verified compartments.” The code never starts a guest.

`crates/mn-vmm/src/firecracker.rs` builds JSON and parses a version string. There is no `Command`, no `/dev/kvm` ioctl, no vsock session, no snapshot restore. `mn hw-probe` checks whether `/dev/kvm` and a few binaries exist on `PATH`. That is a host inventory script.

`mn-init` models PCR 11 with `SoftwareTpmPcr11`. `MN-1.1` is “measured” because a mock TPM flipped a boolean. No UKI booted. No `dm-crypt` volume opened. No TPM NV counter moved.

`sharbh-binaries.lock` still pins `srxd`, `srx-proxy`, and `srx-llm` to sixty-four zero hex digits and `pending_sharbh_0b`. The one-way Sharbh boundary is a YAML stub.

A skeptical buyer asks one question: show me an untrusted agent compile a repo inside a compartment, with host secrets absent, and a losing speculative branch discarded. Mandrh cannot run that demo.

## “Measured” means the homework graded itself

`.srx/gates.yaml` marks `MN-0` and every software sub-gate `measured`. `cargo xtask gates check` counts four primary gates and eight sub-gates, then checks that evidence paths exist. It does not boot hardware.

So `MN-1.1` measured means a software PCR ratchet. `MN-2.1` measured means a BLAKE3 binding over caller-supplied 32-byte arrays. `MN-3.1` measured means a `#![no_std]` IOMMU model. The primary gates that would make the product real — live Firecracker UKI, TEE mesh, Substrate-K — remain scaffold or planned. The site still leads with “Spec + Build-Verified.”

That vocabulary is how research projects launder unit tests into shipping language.

## The security core is homemade crypto wearing protocol names

Zero external crates is a branding constraint. For an isolation OS it is a liability.

Evidence from current `main`:

- `SPAKE2+` enrollment hashes a transcript. It does not run SPAKE2+ group operations. Points arrive as `[u8; 32]` inputs.
- The “X.509 chain verifier” signs with `BLAKE3("MN-X509-SIG-V1" || …)`. AMD/Intel/ARM attestation chains use vendor RSA/ECDSA/DSA signatures. This verifier cannot accept a real VCEK/PCK chain.
- SEV-SNP / TDX / CCA parsers check report layout, debug bits, and `report_data`. They do not verify the hardware signature that makes a quote a quote.
- `SSHSIG` verification takes an injected `verify_fn`. Tests use `mock_sig`.
- `STATE` “AEAD” is HKDF-SHA256 plus a SHA256 XOR keystream plus HMAC. That is a custom construction, unaudited, sitting on the disk that is supposed to survive offline tampering.
- `K_comp` keywrap is “invertible BLAKE3 Encrypt-then-MAC.”

The homepage then claims `ML-DSA-65 + Ed25519 hybrid signature`. I did not find a post-quantum verifier in the attest path. A veteran treats that as a false security advertisement until proven otherwise.

Channel binding with BLAKE3 is a reasonable idea. Binding is worthless if the quote signature, cert chain, and enrollment PAKE are props.

## The 12-op ABI is frozen theater

`mn-abi-v1` freezes `CapInvoke` … `Yield` and `mn-sim` executes them in a 32-slot mock kernel. That is a clean teaching model.

Linux agent guests still speak POSIX, git, compilers, language servers, and package managers. Mandrh has not shown how those guests reach `CapInvoke`. Ring-1 `mandrh:abi@0.1.0-preview` is a TLV header with a skip bit.

Meanwhile `mandrh.dev` publishes a different ABI:

```text
op 0x01  attest_host(challenge_nonce)   -> AttestQuote
op 0x04  fork_world(base_oid, cap_mask) -> BranchHandle
op 0x07  seal_cap(handle, scope_digest) -> SealedCap
op 0x0C  apply_intent_patch(winner_oid) -> CommitReceipt
```

Those opcodes are fiction relative to `specs/abi.md`. The same page invents CLI commands `mn-cli attest` and `mn-cli commit`. Current `mn` has neither. It has about 78 subcommands, almost all `*-check` conformance printers.

A frozen ABI with a public site that cannot quote it is already broken as a contract.

## Speculative isolation is still a policy object

The `fork_world()` design is the most interesting idea in the repo: seal losing branches, emit `IntentPatch`, reseed after snapshot wake. Firecracker’s own docs already warn that snapshot clones duplicate PRNG state, IDs, and tokens. VMGenID reseeds the guest kernel CSPRNG on modern Linux. Userspace pools remain the hard part, and Mandrh itself lists that as `DEF-MN-02`.

What shipped is `BranchBudgetTracker`, `validate_intent_commit`, a software uffd pager, and a Firecracker JSON planner. No clone has resumed. No guest `ThreadRng` has been proven unique. No DNS oracle has been tested.

The numbers already disagree with themselves:

| Surface | 16 GiB branch cap | Pixman RAM cap |
| :--- | :--- | :--- |
| `BranchBudget::laptop_16gib_default()` | `1` | n/a |
| Play-page drill `BUDGET: 16GIB` | `<= 4` | `256 MiB` |
| Kata 03 | `<= 4` | `64 MiB` |
| `PixmanWaylandCaps` | n/a | `256 MiB` |

If the teaching katas, the public drills, and the ABI default cannot agree on the laptop budget, the “hard cap” is copy.

## The repo optimized for wave velocity

`origin/main` has 125 commits. 90 landed on 27 Dec, 35 on 28 Dec. One human identity. `CHANGELOG.md` still describes the 26 Dec bootstrap.

In that window the tree grew Firecracker planners, SNP parsers, GPT verifiers, QOI tiles, a 3,953-line CLI, a 24k-line site generator, 15 flagship 3D games, 6 OS arcade games, WASM studios, and a Vyuha directory of 60 games across four repos.

The README “What Mandrh Delivers” section is a single bullet of commit hashes, wave letters, navbar tweaks, and game counts. It currently claims 15 flagship games, then later 13. The homepage still says “4 Games.” `/play/` lists 15. This is changelog paste, not a product page.

Games are not a crime. Shipping Summit Bowl before a microVM is a priority failure. `mn-flagship` is ~9k lines. The actual isolation path still cannot launch Firecracker.

## The public invariants have already drifted

`AGENTS.md` and `design/portal.md` still require `0 B` JS, `0 B` WASM, and `script-src 'none'` on `https://mandrh.dev/`.

The live portal has F0–F5 theme controls. `website.yml` requires `prefs.js` and `script-src 'self'`. The homepage still says “Zero-JS” and “0 B WASM Default Portal” while advertising a WASM studio and WebGL games.

A project whose permanent invariant is site parity cannot keep three documents, CI, and the live origin in three different states and still ask to be trusted with TPM policy.

## Competitive position is weaker than the matrix admits

The design compares Mandrh to `pingdotgg/t3os` and Talos. The real market already isolates agent workloads with Firecracker, Cloud Hypervisor, Kata, gVisor, and hosted microVM sandboxes. Immutable Linux appliances already exist. Channel-bound attestation is a known pattern.

Mandrh’s claimed wedge is sealed speculative worlds plus a capability ABI plus label-bound KV cache. The KV pool design lives conceptually in Sharbh `srx-llm`, while Mandrh ships its own `kv_pool.rs` model. The GTM names Apple Silicon hosts. Tier A requires Linux KVM. On a Mac you get Tier B storage CoW, which is a stricter worktree story.

Until one Linux box boots one guest, the competitive table is a design wish.

## What is actually solid

The problem is real. Ambient-authority agent hosts are a bad default. PCR 11 lock-on-error is a real Talos lesson. Sealing speculative branches against DNS/`GET` oracles is a real insight. Keeping GPL kernels out of the Apache-2.0 tree is disciplined. Some parsers have honest structure: SNP report size, TDX header constants, Firecracker `virtio-mmio` defaults after `CVE-2026-5747`. The status paragraph in the README does admit that hardware gates are still open.

Those merits make the rest worse. The project knows the difference between a model and a boot, then spends its scarce Act-2 budget on measured labels, games, and site chrome.

## What would change my mind

1. Boot one Firecracker guest on Linux KVM. Show vsock, no host secrets, and a discarded speculative branch.
2. Verify one real TPM or SNP quote, including vendor signature and cert chain.
3. Replace homemade AEAD, SPAKE2+, X.509, and SSHSIG verify with audited primitives, or stop calling them those names.
4. Make README, ABI spec, homepage, katas, and `BranchBudget` agree on one set of numbers and opcodes.
5. Move the arcade out of the OS substrate repo, or stop listing it as a delivery of agent isolation.
6. Demote every mock-backed sub-gate from `measured` until the corresponding hardware path runs.

Until then I would file Mandrh as a design dossier with a large unit-test harness. I would not run an untrusted agent on it, and I would not cite `MN-1.1 measured` in a security review.
