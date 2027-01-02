//! Pure-Rust quiesced microVM snapshot and `userfaultfd` sparse CoW delta codec (`MN-0.2`).

use mn_abi::BranchBudget;

/// Magic bytes identifying a Mandrh sparse CoW snapshot frame.
pub const SNAPSHOT_MAGIC: [u8; 4] = *b"MNSN";

/// Frozen binary format version for [`SnapshotManifest`] frames.
pub const SNAPSHOT_VERSION: u8 = 1;

/// Architectural CoW memory page width (`4 KiB`).
pub const SNAPSHOT_PAGE_BYTES: usize = 4096;

/// Maximum total pages accepted inside one deterministic snapshot frame.
pub const MAX_SNAPSHOT_PAGES: usize = 64;

/// Fixed header length: `magic(4)+ver(1)+flags(1)+page_size(4)+total_pages(4)+vmgenid_before(8)+vmgenid_after(8)+base_digest(32)+dirty_count(4)`.
pub const SNAPSHOT_HEADER_BYTES: usize = 66;

/// Fixed `SHA-256` integrity trailer length in bytes.
pub const SNAPSHOT_TAG_BYTES: usize = 32;

const FLAG_QUIESCED: u8 = 1 << 0;
const FLAG_RNG_RESEEDED: u8 = 1 << 1;

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (idx, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[idx] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub(crate) fn sha256(mut data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_IV;
    let mut block = [0u8; 64];
    let mut block_len = 0usize;
    let total_len = data.len() as u64;
    while !data.is_empty() {
        let take = (64 - block_len).min(data.len());
        block[block_len..block_len + take].copy_from_slice(&data[..take]);
        block_len += take;
        data = &data[take..];
        if block_len == 64 {
            sha256_compress(&mut state, &block);
            block_len = 0;
        }
    }
    let bit_len = total_len.wrapping_mul(8);
    block[block_len] = 0x80;
    block_len += 1;
    if block_len > 56 {
        block[block_len..64].fill(0);
        sha256_compress(&mut state, &block);
        block_len = 0;
    }
    block[block_len..56].fill(0);
    block[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &block);

    let mut out = [0u8; 32];
    for (idx, word) in state.iter().enumerate() {
        out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, SnapshotError> {
    let end = offset.checked_add(4).ok_or(SnapshotError::MalformedFrame)?;
    let slice = bytes
        .get(offset..end)
        .ok_or(SnapshotError::MalformedFrame)?;
    let mut buf = [0u8; 4];
    buf.copy_from_slice(slice);
    Ok(u32::from_le_bytes(buf))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, SnapshotError> {
    let end = offset.checked_add(8).ok_or(SnapshotError::MalformedFrame)?;
    let slice = bytes
        .get(offset..end)
        .ok_or(SnapshotError::MalformedFrame)?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(slice);
    Ok(u64::from_le_bytes(buf))
}

/// Typed errors emitted by snapshot capture, frame codec, and CoW restore guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotError {
    NotQuiesced,
    VmGenIdNotAdvanced,
    RngReseedRequired,
    DirtyBudgetExceeded,
    InvalidMemoryLayout,
    PageOutOfRange,
    InvalidPageLen,
    DuplicateOrUnsortedDirtyPage,
    MalformedFrame,
    InvalidMagicOrVersion,
    IntegrityMismatch,
}

/// Single sparse dirty memory page recorded inside a [`SnapshotManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirtyPage {
    pub page_index: u32,
    pub bytes: Vec<u8>,
}

/// Quiesced microVM snapshot manifest with sparse CoW dirty pages and wake barriers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotManifest {
    pub page_size: u32,
    pub total_pages: u32,
    pub vmgenid_before: u64,
    pub vmgenid_after: u64,
    pub quiesced: bool,
    pub rng_reseeded: bool,
    pub base_digest: [u8; 32],
    pub dirty_pages: Vec<DirtyPage>,
}

impl SnapshotManifest {
    /// Captures sparse dirty pages between `base_mem` and `child_mem` under quiesce and page caps.
    pub fn capture(
        base_mem: &[u8],
        child_mem: &[u8],
        vmgenid_before: u64,
        quiesced: bool,
        max_dirty_pages: usize,
    ) -> Result<Self, SnapshotError> {
        if !quiesced {
            return Err(SnapshotError::NotQuiesced);
        }
        if base_mem.is_empty()
            || base_mem.len() != child_mem.len()
            || !base_mem.len().is_multiple_of(SNAPSHOT_PAGE_BYTES)
        {
            return Err(SnapshotError::InvalidMemoryLayout);
        }
        let total_pages = base_mem.len() / SNAPSHOT_PAGE_BYTES;
        if total_pages > MAX_SNAPSHOT_PAGES {
            return Err(SnapshotError::InvalidMemoryLayout);
        }

        let mut dirty_pages = Vec::new();
        for page_idx in 0..total_pages {
            let start = page_idx * SNAPSHOT_PAGE_BYTES;
            let end = start + SNAPSHOT_PAGE_BYTES;
            if base_mem[start..end] != child_mem[start..end] {
                if dirty_pages.len() >= max_dirty_pages {
                    return Err(SnapshotError::DirtyBudgetExceeded);
                }
                dirty_pages.push(DirtyPage {
                    page_index: page_idx as u32,
                    bytes: child_mem[start..end].to_vec(),
                });
            }
        }

        Ok(Self {
            page_size: SNAPSHOT_PAGE_BYTES as u32,
            total_pages: total_pages as u32,
            vmgenid_before,
            vmgenid_after: vmgenid_before,
            quiesced,
            rng_reseeded: false,
            base_digest: sha256(base_mem),
            dirty_pages,
        })
    }

    /// Advances `VMGenID` monotonically and records child `PRNG` reseed state before wake.
    /// The current generation can only complete a pending reseed.
    pub fn prepare_child_wake(
        &mut self,
        next_vmgenid: u64,
        reseed_rng: bool,
    ) -> Result<(), SnapshotError> {
        let completes_reseed =
            next_vmgenid == self.vmgenid_after && !self.rng_reseeded && reseed_rng;
        if next_vmgenid <= self.vmgenid_before
            || (next_vmgenid <= self.vmgenid_after && !completes_reseed)
        {
            return Err(SnapshotError::VmGenIdNotAdvanced);
        }
        self.vmgenid_after = next_vmgenid;
        self.rng_reseeded = reseed_rng;
        Ok(())
    }

    /// Checks that recorded dirty pages stay within `budget.max_dirty_ram_mib`.
    pub fn enforce_branch_budget(&self, budget: BranchBudget) -> Result<(), SnapshotError> {
        let dirty_bytes =
            (self.dirty_pages.len() as u64).saturating_mul(SNAPSHOT_PAGE_BYTES as u64);
        let max_bytes = u64::from(budget.max_dirty_ram_mib).saturating_mul(1024 * 1024);
        if dirty_bytes > max_bytes {
            return Err(SnapshotError::DirtyBudgetExceeded);
        }
        Ok(())
    }

    /// Encodes the snapshot manifest and sparse dirty pages into a `SHA-256`-verified binary frame.
    pub fn encode_frame(&self) -> Result<Vec<u8>, SnapshotError> {
        if usize::try_from(self.page_size).ok() != Some(SNAPSHOT_PAGE_BYTES)
            || (self.total_pages as usize) > MAX_SNAPSHOT_PAGES
            || self.total_pages == 0
        {
            return Err(SnapshotError::InvalidMemoryLayout);
        }
        let mut prev_index: Option<u32> = None;
        for page in &self.dirty_pages {
            if page.page_index >= self.total_pages {
                return Err(SnapshotError::PageOutOfRange);
            }
            if page.bytes.len() != SNAPSHOT_PAGE_BYTES {
                return Err(SnapshotError::InvalidPageLen);
            }
            if let Some(prev) = prev_index
                && page.page_index <= prev
            {
                return Err(SnapshotError::DuplicateOrUnsortedDirtyPage);
            }
            prev_index = Some(page.page_index);
        }

        let flags = (if self.quiesced { FLAG_QUIESCED } else { 0 })
            | (if self.rng_reseeded {
                FLAG_RNG_RESEEDED
            } else {
                0
            });
        let entry_bytes = 4 + SNAPSHOT_PAGE_BYTES;
        let body_len = SNAPSHOT_HEADER_BYTES + self.dirty_pages.len() * entry_bytes;
        let mut out = Vec::with_capacity(body_len + SNAPSHOT_TAG_BYTES);
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        out.push(SNAPSHOT_VERSION);
        out.push(flags);
        out.extend_from_slice(&self.page_size.to_le_bytes());
        out.extend_from_slice(&self.total_pages.to_le_bytes());
        out.extend_from_slice(&self.vmgenid_before.to_le_bytes());
        out.extend_from_slice(&self.vmgenid_after.to_le_bytes());
        out.extend_from_slice(&self.base_digest);
        out.extend_from_slice(&(self.dirty_pages.len() as u32).to_le_bytes());
        for page in &self.dirty_pages {
            out.extend_from_slice(&page.page_index.to_le_bytes());
            out.extend_from_slice(&page.bytes);
        }
        let tag = sha256(&out);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Decodes and authenticates a binary snapshot frame in constant time.
    pub fn decode_frame(bytes: &[u8]) -> Result<Self, SnapshotError> {
        if bytes.len() < SNAPSHOT_HEADER_BYTES + SNAPSHOT_TAG_BYTES {
            return Err(SnapshotError::MalformedFrame);
        }
        if bytes[0..4] != SNAPSHOT_MAGIC || bytes[4] != SNAPSHOT_VERSION {
            return Err(SnapshotError::InvalidMagicOrVersion);
        }
        let flags = bytes[5];
        if (flags & !(FLAG_QUIESCED | FLAG_RNG_RESEEDED)) != 0 {
            return Err(SnapshotError::InvalidMagicOrVersion);
        }

        let body_len = bytes.len() - SNAPSHOT_TAG_BYTES;
        let mut provided_tag = [0u8; 32];
        provided_tag.copy_from_slice(&bytes[body_len..]);
        let expected_tag = sha256(&bytes[..body_len]);
        if !ct_eq_32(&expected_tag, &provided_tag) {
            return Err(SnapshotError::IntegrityMismatch);
        }

        let page_size = read_u32_le(bytes, 6)?;
        let total_pages = read_u32_le(bytes, 10)?;
        if usize::try_from(page_size).ok() != Some(SNAPSHOT_PAGE_BYTES)
            || total_pages == 0
            || (total_pages as usize) > MAX_SNAPSHOT_PAGES
        {
            return Err(SnapshotError::InvalidMemoryLayout);
        }
        let vmgenid_before = read_u64_le(bytes, 14)?;
        let vmgenid_after = read_u64_le(bytes, 22)?;
        let mut base_digest = [0u8; 32];
        base_digest.copy_from_slice(&bytes[30..62]);
        let dirty_count = read_u32_le(bytes, 62)? as usize;

        let entry_bytes = 4usize
            .checked_add(SNAPSHOT_PAGE_BYTES)
            .ok_or(SnapshotError::MalformedFrame)?;
        let expected_body = dirty_count
            .checked_mul(entry_bytes)
            .and_then(|n| n.checked_add(SNAPSHOT_HEADER_BYTES))
            .ok_or(SnapshotError::MalformedFrame)?;
        if body_len != expected_body {
            return Err(SnapshotError::MalformedFrame);
        }

        let mut offset = SNAPSHOT_HEADER_BYTES;
        let mut prev_index: Option<u32> = None;
        let mut dirty_pages = Vec::with_capacity(dirty_count);
        for _ in 0..dirty_count {
            let page_index = read_u32_le(bytes, offset)?;
            offset += 4;
            if page_index >= total_pages {
                return Err(SnapshotError::PageOutOfRange);
            }
            if let Some(prev) = prev_index
                && page_index <= prev
            {
                return Err(SnapshotError::DuplicateOrUnsortedDirtyPage);
            }
            prev_index = Some(page_index);
            let page_slice = bytes
                .get(offset..offset + SNAPSHOT_PAGE_BYTES)
                .ok_or(SnapshotError::MalformedFrame)?;
            offset += SNAPSHOT_PAGE_BYTES;
            dirty_pages.push(DirtyPage {
                page_index,
                bytes: page_slice.to_vec(),
            });
        }

        Ok(Self {
            page_size,
            total_pages,
            vmgenid_before,
            vmgenid_after,
            quiesced: (flags & FLAG_QUIESCED) != 0,
            rng_reseeded: (flags & FLAG_RNG_RESEEDED) != 0,
            base_digest,
            dirty_pages,
        })
    }

    /// Applies sparse dirty pages onto a cloned copy of `base_mem`, leaving `base_mem` immutable.
    pub fn restore_child(&self, base_mem: &[u8]) -> Result<Vec<u8>, SnapshotError> {
        if !self.quiesced {
            return Err(SnapshotError::NotQuiesced);
        }
        if self.vmgenid_after <= self.vmgenid_before {
            return Err(SnapshotError::VmGenIdNotAdvanced);
        }
        if !self.rng_reseeded {
            return Err(SnapshotError::RngReseedRequired);
        }
        let expected_len = (self.total_pages as usize)
            .checked_mul(SNAPSHOT_PAGE_BYTES)
            .ok_or(SnapshotError::InvalidMemoryLayout)?;
        if base_mem.len() != expected_len {
            return Err(SnapshotError::InvalidMemoryLayout);
        }
        if !ct_eq_32(&sha256(base_mem), &self.base_digest) {
            return Err(SnapshotError::IntegrityMismatch);
        }

        let mut child = base_mem.to_vec();
        for page in &self.dirty_pages {
            if page.page_index >= self.total_pages {
                return Err(SnapshotError::PageOutOfRange);
            }
            if page.bytes.len() != SNAPSHOT_PAGE_BYTES {
                return Err(SnapshotError::InvalidPageLen);
            }
            let start = (page.page_index as usize) * SNAPSHOT_PAGE_BYTES;
            child[start..start + SNAPSHOT_PAGE_BYTES].copy_from_slice(&page.bytes);
        }
        Ok(child)
    }
}

/// Modelled conformance report covering quiesced CoW snapshot invariants (`MN-0.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotConformanceReport {
    pub quiesce_and_reseed_barriers_ok: bool,
    pub sparse_cow_delta_roundtrip_ok: bool,
    pub single_bit_frame_tamper_rejected: bool,
    pub dirty_budget_and_base_immutability_ok: bool,
    pub all_passed: bool,
}

/// Executes deterministic quiesced CoW snapshot and `VMGenID` wake conformance checks.
pub fn run_snapshot_conformance() -> Result<SnapshotConformanceReport, SnapshotError> {
    let base = vec![0x11u8; SNAPSHOT_PAGE_BYTES * 4];
    let base_copy = base.clone();
    let mut child = base.clone();
    child[SNAPSHOT_PAGE_BYTES] = 0xAA;
    child[SNAPSHOT_PAGE_BYTES * 3 + 7] = 0xBB;

    let unquiesced_rejected =
        SnapshotManifest::capture(&base, &child, 10, false, 4) == Err(SnapshotError::NotQuiesced);
    let budget_rejected = SnapshotManifest::capture(&base, &child, 10, true, 1)
        == Err(SnapshotError::DirtyBudgetExceeded);

    let mut snap = SnapshotManifest::capture(&base, &child, 10, true, 4)?;
    let no_vmgenid_blocked = snap.restore_child(&base) == Err(SnapshotError::VmGenIdNotAdvanced);
    let same_vmgenid_rejected =
        snap.prepare_child_wake(10, true) == Err(SnapshotError::VmGenIdNotAdvanced);
    snap.prepare_child_wake(11, false)?;
    let no_reseed_blocked = snap.restore_child(&base) == Err(SnapshotError::RngReseedRequired);
    snap.prepare_child_wake(11, true)?;
    let quiesce_and_reseed_barriers_ok =
        unquiesced_rejected && no_vmgenid_blocked && same_vmgenid_rejected && no_reseed_blocked;

    let frame = snap.encode_frame()?;
    let decoded = SnapshotManifest::decode_frame(&frame)?;
    let restored = decoded.restore_child(&base)?;
    let sparse_cow_delta_roundtrip_ok = decoded.dirty_pages.len() == 2 && restored == child;

    let mut tampered = frame.clone();
    tampered[SNAPSHOT_HEADER_BYTES + 4] ^= 0x01;
    let single_bit_frame_tamper_rejected =
        SnapshotManifest::decode_frame(&tampered) == Err(SnapshotError::IntegrityMismatch);

    let budget_ok = snap
        .enforce_branch_budget(BranchBudget::laptop_16gib_default())
        .is_ok();
    let dirty_budget_and_base_immutability_ok = budget_rejected && budget_ok && base == base_copy;

    let all_passed = quiesce_and_reseed_barriers_ok
        && sparse_cow_delta_roundtrip_ok
        && single_bit_frame_tamper_rejected
        && dirty_budget_and_base_immutability_ok;

    Ok(SnapshotConformanceReport {
        quiesce_and_reseed_barriers_ok,
        sparse_cow_delta_roundtrip_ok,
        single_bit_frame_tamper_rejected,
        dirty_budget_and_base_immutability_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex_32(bytes: &[u8; 32]) -> String {
        let mut out = String::with_capacity(64);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            to_hex_32(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex_32(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn rejects_invalid_layouts_unsorted_pages_and_tampered_frames() -> Result<(), SnapshotError> {
        let base = vec![0u8; SNAPSHOT_PAGE_BYTES * 2];
        assert_eq!(
            SnapshotManifest::capture(&base[..100], &base[..100], 1, true, 2),
            Err(SnapshotError::InvalidMemoryLayout)
        );
        let mut child = base.clone();
        child[0] = 0x5A;
        let mut snap = SnapshotManifest::capture(&base, &child, 1, true, 2)?;
        snap.prepare_child_wake(2, true)?;

        let mut unsorted = snap.clone();
        unsorted.dirty_pages.push(DirtyPage {
            page_index: 0,
            bytes: vec![0x5A; SNAPSHOT_PAGE_BYTES],
        });
        assert_eq!(
            unsorted.encode_frame(),
            Err(SnapshotError::DuplicateOrUnsortedDirtyPage)
        );

        let mut oob = snap.clone();
        oob.dirty_pages[0].page_index = 2;
        assert_eq!(oob.encode_frame(), Err(SnapshotError::PageOutOfRange));

        let frame = snap.encode_frame()?;
        let mut bad_magic = frame.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            SnapshotManifest::decode_frame(&bad_magic),
            Err(SnapshotError::InvalidMagicOrVersion)
        );
        let mut bad_tag = frame.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x80;
        assert_eq!(
            SnapshotManifest::decode_frame(&bad_tag),
            Err(SnapshotError::IntegrityMismatch)
        );
        let mut wrong_base = base.clone();
        wrong_base[10] = 0xFF;
        assert_eq!(
            snap.restore_child(&wrong_base),
            Err(SnapshotError::IntegrityMismatch)
        );
        Ok(())
    }

    #[test]
    fn wake_rejects_rollback_before_and_after_reseed() -> Result<(), SnapshotError> {
        let base = [0; SNAPSHOT_PAGE_BYTES];
        for reseeded in [false, true] {
            let mut snap = SnapshotManifest::capture(&base, &base, 10, true, 0)?;
            snap.prepare_child_wake(15, reseeded)?;
            let mut decoded = SnapshotManifest::decode_frame(&snap.encode_frame()?)?;
            for stale in [0, 10, 11, 14] {
                assert_eq!(
                    decoded.prepare_child_wake(stale, !reseeded),
                    Err(SnapshotError::VmGenIdNotAdvanced)
                );
                assert_eq!(decoded, snap);
            }
        }
        Ok(())
    }

    #[test]
    fn only_pending_reseed_can_complete_the_same_generation() -> Result<(), SnapshotError> {
        let base = [0; SNAPSHOT_PAGE_BYTES];
        let mut snap = SnapshotManifest::capture(&base, &base, 10, true, 0)?;
        snap.prepare_child_wake(11, true)?;
        snap.prepare_child_wake(u64::MAX, false)?;
        let mut decoded = SnapshotManifest::decode_frame(&snap.encode_frame()?)?;
        assert_eq!(
            decoded.restore_child(&base),
            Err(SnapshotError::RngReseedRequired)
        );
        decoded.prepare_child_wake(u64::MAX, true)?;
        let ready = decoded.clone();
        for (id, reseed) in [(u64::MAX, true), (u64::MAX, false), (0, true)] {
            assert_eq!(
                decoded.prepare_child_wake(id, reseed),
                Err(SnapshotError::VmGenIdNotAdvanced)
            );
            assert_eq!(decoded, ready);
        }
        assert_eq!(decoded.restore_child(&base)?, base);
        Ok(())
    }

    #[test]
    fn snapshot_conformance_passes() -> Result<(), SnapshotError> {
        let report = run_snapshot_conformance()?;
        assert!(report.all_passed);
        assert!(report.quiesce_and_reseed_barriers_ok);
        assert!(report.sparse_cow_delta_roundtrip_ok);
        assert!(report.single_bit_frame_tamper_rejected);
        assert!(report.dirty_budget_and_base_immutability_ok);
        Ok(())
    }
}
