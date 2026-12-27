# ADR-0001: Two-Ring Capability and Semantic ABI

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9

## Context

Freezing a full OS ABI over Linux primitives before non-Linux substrates exist causes premature ossification.

## Decision

Freeze only the `12`-op transport-free `mn-abi-v1` capability micro-core (`crates/mn-abi`) verified on `#![no_std]` `mn-sim`. Keep higher OS services behind `mandrh:abi@0.1.0-preview` (`N-1` `ext_bytes` TLV) until at least two non-Linux substrates pass conformance.
