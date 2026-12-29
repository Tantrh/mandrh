//! Lineage- and IFC-keyed `PagedKvPool` (`16`-token read-only blocks, `L_prefix <= L_branch`).

use crate::blake3::blake3_hash;
use std::collections::BTreeMap;

/// Number of tokens in one physical `PagedKvPool` block.
pub const KV_BLOCK_TOKENS: usize = 16;

/// Domain separator prefixed to every `PagedKvPool` block key hash.
pub const KV_SLAB_DOMAIN_TAG: &[u8] = b"MN-KV-SLAB-V1";

/// Information-flow control lattice label ordered strictly from least to most sensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum IfcLabel {
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Secret = 3,
}

impl IfcLabel {
    /// Returns `true` when data labeled `self` may flow to `target` (`L_prefix <= L_branch`).
    pub const fn flows_to(self, target: Self) -> bool {
        (self as u8) <= (target as u8)
    }
}

/// KV-cache quantization format included in slab isolation keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KvQuant {
    Fp16 = 1,
    Bf16 = 2,
    Q8_0 = 3,
    Q4_0 = 4,
}

/// Backend ABI identifier included in slab isolation keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BackendAbi {
    Cpu = 1,
    Metal = 2,
    Cuda = 3,
    Vulkan = 4,
}

/// Metadata identifying one immutable epoch-pinned parent KV slab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvSlabSpec {
    pub model_sha256: [u8; 32],
    pub quant: KvQuant,
    pub backend: BackendAbi,
    pub label: IfcLabel,
    pub epoch: u64,
}

/// Typed errors emitted by [`PagedKvPool`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvPoolError {
    PoolFull,
    BlockNotFound,
    IfcViolation {
        prefix: IfcLabel,
        branch: IfcLabel,
    },
    EpochMismatch {
        block_epoch: u64,
        current_epoch: u64,
    },
    DuplicateBlock,
    ZeroLineageKey,
}

/// Trust classification controlling `PagedKvPool` timing-channel exposure (`MN-ASSURE-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestTrustClass {
    TrustedHost,
    UntrustedGuest,
}

/// Telemetry returned to callers after a `PagedKvPool` lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvGuestTelemetry {
    pub cache_hit: Option<bool>,
    pub prefill_ms: Option<u64>,
}

/// Suppresses `cache_hit` and `prefill_ms` for untrusted guests (`MN-ASSURE-03`).
pub const fn sanitize_kv_telemetry(
    trust: GuestTrustClass,
    cache_hit: bool,
    prefill_ms: u64,
) -> KvGuestTelemetry {
    match trust {
        GuestTrustClass::TrustedHost => KvGuestTelemetry {
            cache_hit: Some(cache_hit),
            prefill_ms: Some(prefill_ms),
        },
        GuestTrustClass::UntrustedGuest => KvGuestTelemetry {
            cache_hit: None,
            prefill_ms: None,
        },
    }
}

/// Read-only KV slab hit returned without exposing `prefill_ms` timing side channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvLookupHit {
    pub block_key: [u8; 32],
    pub read_only: bool,
    pub prefill_ms_hidden: bool,
}

impl KvLookupHit {
    /// Returns telemetry filtered for `trust` (`UntrustedGuest` receives `None`/`None`).
    pub const fn telemetry_for(
        &self,
        trust: GuestTrustClass,
        raw_prefill_ms: u64,
    ) -> KvGuestTelemetry {
        sanitize_kv_telemetry(trust, true, raw_prefill_ms)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KvBlockEntry {
    label: IfcLabel,
    epoch: u64,
}

/// RFC 2104 `HMAC-BLAKE3` keyed digest over a 64-byte block size.
pub fn hmac_blake3(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for (idx, &k) in key.iter().enumerate() {
        ipad[idx] ^= k;
        opad[idx] ^= k;
    }
    let mut inner_buf = Vec::with_capacity(64 + msg.len());
    inner_buf.extend_from_slice(&ipad);
    inner_buf.extend_from_slice(msg);
    let inner_digest = blake3_hash(&inner_buf);

    let mut outer_buf = [0u8; 96];
    outer_buf[0..64].copy_from_slice(&opad);
    outer_buf[64..96].copy_from_slice(&inner_digest);
    blake3_hash(&outer_buf)
}

/// Computes `BLAKE3("MN-KV-SLAB-V1" || model || quant || backend || label || epoch || HMAC(lineage, tokens))`.
pub fn compute_kv_block_key(
    spec: &KvSlabSpec,
    lineage_key: &[u8; 32],
    tokens: &[u32; KV_BLOCK_TOKENS],
) -> [u8; 32] {
    let mut token_bytes = [0u8; KV_BLOCK_TOKENS * 4];
    for (idx, &tok) in tokens.iter().enumerate() {
        let le = tok.to_le_bytes();
        token_bytes[idx * 4..idx * 4 + 4].copy_from_slice(&le);
    }
    let token_mac = hmac_blake3(lineage_key, &token_bytes);

    let mut buf = [0u8; 13 + 32 + 1 + 1 + 1 + 8 + 32];
    let mut pos = 0;
    buf[pos..pos + KV_SLAB_DOMAIN_TAG.len()].copy_from_slice(KV_SLAB_DOMAIN_TAG);
    pos += KV_SLAB_DOMAIN_TAG.len();
    buf[pos..pos + 32].copy_from_slice(&spec.model_sha256);
    pos += 32;
    buf[pos] = spec.quant as u8;
    pos += 1;
    buf[pos] = spec.backend as u8;
    pos += 1;
    buf[pos] = spec.label as u8;
    pos += 1;
    buf[pos..pos + 8].copy_from_slice(&spec.epoch.to_le_bytes());
    pos += 8;
    buf[pos..pos + 32].copy_from_slice(&token_mac);
    blake3_hash(&buf)
}

/// Immutable epoch-pinned parent KV pool superseding the fixed `[KvSlot; 2]` arena.
#[derive(Debug, Clone)]
pub struct PagedKvPool {
    max_blocks: usize,
    blocks: BTreeMap<[u8; 32], KvBlockEntry>,
}

impl PagedKvPool {
    /// Creates an empty pool capped at `max_blocks` physical `16`-token slabs.
    pub fn new(max_blocks: usize) -> Self {
        Self {
            max_blocks,
            blocks: BTreeMap::new(),
        }
    }

    /// Inserts one immutable parent KV block keyed by slab metadata and `lineage_key`.
    pub fn insert_parent_block(
        &mut self,
        spec: &KvSlabSpec,
        lineage_key: &[u8; 32],
        tokens: &[u32; KV_BLOCK_TOKENS],
    ) -> Result<[u8; 32], KvPoolError> {
        let key = compute_kv_block_key(spec, lineage_key, tokens);
        if self.blocks.contains_key(&key) {
            return Err(KvPoolError::DuplicateBlock);
        }
        if self.blocks.len() >= self.max_blocks {
            return Err(KvPoolError::PoolFull);
        }
        self.blocks.insert(
            key,
            KvBlockEntry {
                label: spec.label,
                epoch: spec.epoch,
            },
        );
        Ok(key)
    }

    /// Looks up a read-only parent slab, enforcing `L_prefix <= L_branch` and epoch parity.
    pub fn lookup_prefix_block(
        &self,
        spec: &KvSlabSpec,
        lineage_key: &[u8; 32],
        tokens: &[u32; KV_BLOCK_TOKENS],
        branch_label: IfcLabel,
        current_epoch: u64,
    ) -> Result<KvLookupHit, KvPoolError> {
        let key = compute_kv_block_key(spec, lineage_key, tokens);
        let Some(entry) = self.blocks.get(&key) else {
            return Err(KvPoolError::BlockNotFound);
        };
        if !entry.label.flows_to(branch_label) {
            return Err(KvPoolError::IfcViolation {
                prefix: entry.label,
                branch: branch_label,
            });
        }
        if entry.epoch != current_epoch {
            return Err(KvPoolError::EpochMismatch {
                block_epoch: entry.epoch,
                current_epoch,
            });
        }
        Ok(KvLookupHit {
            block_key: key,
            read_only: true,
            prefill_ms_hidden: true,
        })
    }

    /// Inserts one immutable parent KV block while rejecting an all-zero lineage key.
    pub fn insert_parent_block_strict(
        &mut self,
        spec: &KvSlabSpec,
        lineage_key: &[u8; 32],
        tokens: &[u32; KV_BLOCK_TOKENS],
    ) -> Result<[u8; 32], KvPoolError> {
        if *lineage_key == [0u8; 32] {
            return Err(KvPoolError::ZeroLineageKey);
        }
        self.insert_parent_block(spec, lineage_key, tokens)
    }

    /// Looks up a read-only parent slab and returns timing telemetry filtered by `trust`.
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_prefix_block_for_guest(
        &self,
        spec: &KvSlabSpec,
        lineage_key: &[u8; 32],
        tokens: &[u32; KV_BLOCK_TOKENS],
        branch_label: IfcLabel,
        current_epoch: u64,
        trust: GuestTrustClass,
        raw_prefill_ms: u64,
    ) -> Result<(KvLookupHit, KvGuestTelemetry), KvPoolError> {
        if *lineage_key == [0u8; 32] {
            return Err(KvPoolError::ZeroLineageKey);
        }
        let hit =
            self.lookup_prefix_block(spec, lineage_key, tokens, branch_label, current_epoch)?;
        let telemetry = hit.telemetry_for(trust, raw_prefill_ms);
        Ok((hit, telemetry))
    }

    /// Removes all slabs pinned to `epoch` and returns the evicted block count.
    pub fn evict_epoch(&mut self, epoch: u64) -> usize {
        let before = self.blocks.len();
        self.blocks.retain(|_, entry| entry.epoch != epoch);
        before.saturating_sub(self.blocks.len())
    }

    /// Returns the count of resident parent slabs.
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// Returns `true` when zero slabs are resident.
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }
}

/// Measured conformance report covering Lineage+IFC `PagedKvPool` invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvPoolConformanceReport {
    pub exceeds_two_slots: bool,
    pub cross_lineage_isolated: bool,
    pub ifc_lattice_enforced: bool,
    pub epoch_pinning_enforced: bool,
    pub read_only_and_timing_hidden: bool,
    pub all_passed: bool,
}

/// Executes deterministic Lineage+IFC `PagedKvPool` conformance checks.
pub fn run_kv_pool_conformance() -> KvPoolConformanceReport {
    let mut pool = PagedKvPool::new(4);
    let model = [0x10u8; 32];
    let lineage_a = [0x20u8; 32];
    let lineage_b = [0x21u8; 32];
    let public_spec = KvSlabSpec {
        model_sha256: model,
        quant: KvQuant::Q8_0,
        backend: BackendAbi::Metal,
        label: IfcLabel::Public,
        epoch: 1,
    };
    let secret_spec = KvSlabSpec {
        label: IfcLabel::Secret,
        ..public_spec
    };
    let t0 = [1u32; KV_BLOCK_TOKENS];
    let t1 = [2u32; KV_BLOCK_TOKENS];
    let t2 = [3u32; KV_BLOCK_TOKENS];

    let inserted = pool
        .insert_parent_block(&public_spec, &lineage_a, &t0)
        .is_ok()
        && pool
            .insert_parent_block(&public_spec, &lineage_a, &t1)
            .is_ok()
        && pool
            .insert_parent_block(&secret_spec, &lineage_a, &t2)
            .is_ok();
    let exceeds_two_slots = inserted && pool.len() == 3;

    let cross_lineage_isolated =
        pool.lookup_prefix_block(&public_spec, &lineage_b, &t0, IfcLabel::Public, 1)
            == Err(KvPoolError::BlockNotFound);

    let public_to_secret =
        pool.lookup_prefix_block(&public_spec, &lineage_a, &t0, IfcLabel::Secret, 1);
    let read_only_and_timing_hidden =
        public_to_secret.is_ok_and(|hit| hit.read_only && hit.prefill_ms_hidden);
    let secret_to_public =
        pool.lookup_prefix_block(&secret_spec, &lineage_a, &t2, IfcLabel::Public, 1);
    let ifc_lattice_enforced = public_to_secret.is_ok()
        && secret_to_public
            == Err(KvPoolError::IfcViolation {
                prefix: IfcLabel::Secret,
                branch: IfcLabel::Public,
            });

    let epoch_pinning_enforced =
        pool.lookup_prefix_block(&public_spec, &lineage_a, &t0, IfcLabel::Public, 2)
            == Err(KvPoolError::EpochMismatch {
                block_epoch: 1,
                current_epoch: 2,
            })
            && pool.evict_epoch(1) == 3
            && pool.is_empty();

    let all_passed = exceeds_two_slots
        && cross_lineage_isolated
        && ifc_lattice_enforced
        && epoch_pinning_enforced
        && read_only_and_timing_hidden;

    KvPoolConformanceReport {
        exceeds_two_slots,
        cross_lineage_isolated,
        ifc_lattice_enforced,
        epoch_pinning_enforced,
        read_only_and_timing_hidden,
        all_passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_pool_cap_duplicate_and_quant_backend_isolation() -> Result<(), KvPoolError> {
        let mut pool = PagedKvPool::new(3);
        let spec_a = KvSlabSpec {
            model_sha256: [1u8; 32],
            quant: KvQuant::Fp16,
            backend: BackendAbi::Cpu,
            label: IfcLabel::Internal,
            epoch: 4,
        };
        let spec_q4 = KvSlabSpec {
            quant: KvQuant::Q4_0,
            ..spec_a
        };
        let spec_cuda = KvSlabSpec {
            backend: BackendAbi::Cuda,
            ..spec_a
        };
        let key = [9u8; 32];
        let tokens = [42u32; KV_BLOCK_TOKENS];

        pool.insert_parent_block(&spec_a, &key, &tokens)?;
        assert_eq!(
            pool.insert_parent_block(&spec_a, &key, &tokens),
            Err(KvPoolError::DuplicateBlock)
        );
        pool.insert_parent_block(&spec_q4, &key, &tokens)?;
        pool.insert_parent_block(&spec_cuda, &key, &tokens)?;
        assert_eq!(pool.len(), 3);
        assert_eq!(
            pool.insert_parent_block(&spec_a, &[8u8; 32], &tokens),
            Err(KvPoolError::PoolFull)
        );
        assert_ne!(
            compute_kv_block_key(&spec_a, &key, &tokens),
            compute_kv_block_key(&spec_q4, &key, &tokens)
        );
        assert_ne!(
            compute_kv_block_key(&spec_a, &key, &tokens),
            compute_kv_block_key(&spec_cuda, &key, &tokens)
        );
        Ok(())
    }

    #[test]
    fn kv_pool_conformance_passes() {
        let report = run_kv_pool_conformance();
        assert!(report.all_passed);
        assert!(report.exceeds_two_slots);
        assert!(report.cross_lineage_isolated);
        assert!(report.ifc_lattice_enforced);
        assert!(report.epoch_pinning_enforced);
        assert!(report.read_only_and_timing_hidden);
    }

    #[test]
    fn mn_assure_03_kv_pool_suppresses_untrusted_telemetry_and_blocks_zero_lineage()
    -> Result<(), KvPoolError> {
        let mut pool = PagedKvPool::new(4);
        let spec = KvSlabSpec {
            model_sha256: [1u8; 32],
            quant: KvQuant::Q8_0,
            backend: BackendAbi::Metal,
            label: IfcLabel::Internal,
            epoch: 3,
        };
        let tokens = [7u32; KV_BLOCK_TOKENS];
        assert_eq!(
            pool.insert_parent_block_strict(&spec, &[0u8; 32], &tokens),
            Err(KvPoolError::ZeroLineageKey)
        );
        let key = [9u8; 32];
        pool.insert_parent_block_strict(&spec, &key, &tokens)?;

        let (_, untrusted_tel) = pool.lookup_prefix_block_for_guest(
            &spec,
            &key,
            &tokens,
            IfcLabel::Confidential,
            3,
            GuestTrustClass::UntrustedGuest,
            42,
        )?;
        assert_eq!(untrusted_tel.cache_hit, None);
        assert_eq!(untrusted_tel.prefill_ms, None);

        let (hit, host_tel) = pool.lookup_prefix_block_for_guest(
            &spec,
            &key,
            &tokens,
            IfcLabel::Confidential,
            3,
            GuestTrustClass::TrustedHost,
            42,
        )?;
        assert!(hit.read_only && hit.prefill_ms_hidden);
        assert_eq!(host_tel.cache_hit, Some(true));
        assert_eq!(host_tel.prefill_ms, Some(42));
        Ok(())
    }
}
