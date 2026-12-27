//! Pure-Rust `dm-verity` `SHA-256` Merkle tree builder and single-block inclusion verifier.

use crate::sha256::{ct_eq_32, sha256};

/// Standard Linux `dm-verity` data block size (`4096 B`).
pub const VERITY_BLOCK_BYTES: usize = 4096;

/// Minimum supported power-of-two test block size (`64 B`).
pub const MIN_VERITY_BLOCK_BYTES: usize = 64;

/// Maximum sibling depth permitted in a [`VerityProof`].
pub const MAX_PROOF_DEPTH: usize = 32;

/// Typed errors emitted when building or verifying `dm-verity` Merkle trees and proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerityError {
    InvalidBlockSize,
    EmptyData,
    DataNotBlockAligned,
    BlockOutOfRange,
    RootDigestMismatch,
    InvalidProofLength,
}

/// Inclusion proof binding one data block to a `dm-verity` Merkle root digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerityProof {
    pub block_index: usize,
    pub block_size: usize,
    /// `(sibling_digest, sibling_is_right)` ordered from leaf level to root level.
    pub siblings: Vec<([u8; 32], bool)>,
}

/// In-memory `SHA-256` salted Merkle tree over aligned read-only filesystem blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerityTree {
    pub block_size: usize,
    pub block_count: usize,
    pub salt: [u8; 32],
    pub root_digest: [u8; 32],
    levels: Vec<Vec<[u8; 32]>>,
}

/// Measured conformance report covering `dm-verity` Merkle proofs and tamper detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerityConformanceReport {
    pub merkle_root_deterministic: bool,
    pub all_blocks_verified: bool,
    pub single_bit_tamper_rejected: bool,
    pub salt_mismatch_rejected: bool,
    pub odd_block_count_verified: bool,
    pub all_passed: bool,
}

fn hash_leaf(salt: &[u8; 32], block: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + block.len());
    buf.extend_from_slice(salt);
    buf.extend_from_slice(block);
    sha256(&buf)
}

fn hash_parent(salt: &[u8; 32], left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 96];
    buf[0..32].copy_from_slice(salt);
    buf[32..64].copy_from_slice(left);
    buf[64..96].copy_from_slice(right);
    sha256(&buf)
}

impl VerityTree {
    /// Builds a salted `SHA-256` Merkle tree over `data` aligned to `block_size`.
    pub fn build(data: &[u8], salt: [u8; 32], block_size: usize) -> Result<Self, VerityError> {
        if !(MIN_VERITY_BLOCK_BYTES..=VERITY_BLOCK_BYTES).contains(&block_size)
            || !block_size.is_power_of_two()
        {
            return Err(VerityError::InvalidBlockSize);
        }
        if data.is_empty() {
            return Err(VerityError::EmptyData);
        }
        if !data.len().is_multiple_of(block_size) {
            return Err(VerityError::DataNotBlockAligned);
        }

        let leaves: Vec<[u8; 32]> = data
            .chunks_exact(block_size)
            .map(|block| hash_leaf(&salt, block))
            .collect();
        let block_count = leaves.len();

        let mut levels = Vec::new();
        levels.push(leaves);

        while let Some(current) = levels.last() {
            if current.len() <= 1 {
                break;
            }
            let next_len = current.len().div_ceil(2);
            let mut next = Vec::with_capacity(next_len);
            let mut i = 0usize;
            while i < current.len() {
                let left = &current[i];
                let right = current.get(i + 1).unwrap_or(left);
                next.push(hash_parent(&salt, left, right));
                i += 2;
            }
            levels.push(next);
        }

        let root_digest = levels
            .last()
            .and_then(|top| top.first())
            .copied()
            .ok_or(VerityError::EmptyData)?;

        Ok(Self {
            block_size,
            block_count,
            salt,
            root_digest,
            levels,
        })
    }

    /// Generates an inclusion proof binding `block_index` to [`Self::root_digest`].
    pub fn proof_for_block(&self, block_index: usize) -> Result<VerityProof, VerityError> {
        if block_index >= self.block_count {
            return Err(VerityError::BlockOutOfRange);
        }
        let mut idx = block_index;
        let mut siblings = Vec::with_capacity(self.levels.len().saturating_sub(1));
        for level in self.levels.iter().take(self.levels.len().saturating_sub(1)) {
            if idx.is_multiple_of(2) {
                let sib = level.get(idx + 1).copied().unwrap_or(level[idx]);
                siblings.push((sib, true));
            } else {
                siblings.push((level[idx - 1], false));
            }
            idx /= 2;
        }
        Ok(VerityProof {
            block_index,
            block_size: self.block_size,
            siblings,
        })
    }
}

/// Verifies `block_bytes` against `root_digest` and `salt` in constant time.
pub fn verify_block_with_proof(
    root_digest: &[u8; 32],
    salt: &[u8; 32],
    block_bytes: &[u8],
    proof: &VerityProof,
) -> Result<(), VerityError> {
    if block_bytes.len() != proof.block_size {
        return Err(VerityError::DataNotBlockAligned);
    }
    if proof.siblings.len() > MAX_PROOF_DEPTH {
        return Err(VerityError::InvalidProofLength);
    }
    let mut current = hash_leaf(salt, block_bytes);
    for (sibling, sibling_is_right) in &proof.siblings {
        current = if *sibling_is_right {
            hash_parent(salt, &current, sibling)
        } else {
            hash_parent(salt, sibling, &current)
        };
    }
    if !ct_eq_32(&current, root_digest) {
        return Err(VerityError::RootDigestMismatch);
    }
    Ok(())
}

/// Runs deterministic `dm-verity` Merkle proof and tamper-detection checks.
pub fn run_verity_conformance() -> Result<VerityConformanceReport, VerityError> {
    let salt = [0xA5u8; 32];
    let mut data = Vec::with_capacity(4 * MIN_VERITY_BLOCK_BYTES);
    for blk in 0u8..4 {
        for off in 0..MIN_VERITY_BLOCK_BYTES {
            data.push(blk.wrapping_mul(37).wrapping_add(off as u8));
        }
    }
    let t1 = VerityTree::build(&data, salt, MIN_VERITY_BLOCK_BYTES)?;
    let t2 = VerityTree::build(&data, salt, MIN_VERITY_BLOCK_BYTES)?;
    let merkle_root_deterministic = t1.root_digest == t2.root_digest;

    let mut all_blocks_verified = true;
    for blk in 0..t1.block_count {
        let start = blk * MIN_VERITY_BLOCK_BYTES;
        let end = start + MIN_VERITY_BLOCK_BYTES;
        let proof = t1.proof_for_block(blk)?;
        if verify_block_with_proof(&t1.root_digest, &salt, &data[start..end], &proof).is_err() {
            all_blocks_verified = false;
        }
    }

    let proof_b2 = t1.proof_for_block(2)?;
    let mut tampered = data[2 * MIN_VERITY_BLOCK_BYTES..3 * MIN_VERITY_BLOCK_BYTES].to_vec();
    tampered[7] ^= 0x01;
    let single_bit_tamper_rejected =
        verify_block_with_proof(&t1.root_digest, &salt, &tampered, &proof_b2)
            == Err(VerityError::RootDigestMismatch);

    let wrong_salt = [0x5Au8; 32];
    let salt_mismatch_rejected = verify_block_with_proof(
        &t1.root_digest,
        &wrong_salt,
        &data[2 * MIN_VERITY_BLOCK_BYTES..3 * MIN_VERITY_BLOCK_BYTES],
        &proof_b2,
    ) == Err(VerityError::RootDigestMismatch);

    let odd_data = vec![0x3Cu8; 5 * MIN_VERITY_BLOCK_BYTES];
    let odd_tree = VerityTree::build(&odd_data, salt, MIN_VERITY_BLOCK_BYTES)?;
    let odd_last_proof = odd_tree.proof_for_block(4)?;
    let odd_ok = verify_block_with_proof(
        &odd_tree.root_digest,
        &salt,
        &odd_data[4 * MIN_VERITY_BLOCK_BYTES..],
        &odd_last_proof,
    )
    .is_ok();

    let std_block = vec![0x11u8; VERITY_BLOCK_BYTES];
    let std_tree = VerityTree::build(&std_block, salt, VERITY_BLOCK_BYTES)?;
    let std_proof = std_tree.proof_for_block(0)?;
    let std_ok =
        verify_block_with_proof(&std_tree.root_digest, &salt, &std_block, &std_proof).is_ok();
    let odd_block_count_verified = odd_ok && std_ok;

    let all_passed = merkle_root_deterministic
        && all_blocks_verified
        && single_bit_tamper_rejected
        && salt_mismatch_rejected
        && odd_block_count_verified;

    Ok(VerityConformanceReport {
        merkle_root_deterministic,
        all_blocks_verified,
        single_bit_tamper_rejected,
        salt_mismatch_rejected,
        odd_block_count_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_every_verity_error_and_passes_conformance() -> Result<(), VerityError> {
        let salt = [0x22u8; 32];
        assert_eq!(
            VerityTree::build(&[], salt, 64),
            Err(VerityError::EmptyData)
        );
        assert_eq!(
            VerityTree::build(&[0u8; 64], salt, 63),
            Err(VerityError::InvalidBlockSize)
        );
        assert_eq!(
            VerityTree::build(&[0u8; 64], salt, 96),
            Err(VerityError::InvalidBlockSize)
        );
        assert_eq!(
            VerityTree::build(&[0u8; 65], salt, 64),
            Err(VerityError::DataNotBlockAligned)
        );

        let block = [0x77u8; 64];
        let tree = VerityTree::build(&block, salt, 64)?;
        assert_eq!(tree.proof_for_block(1), Err(VerityError::BlockOutOfRange));
        let proof = tree.proof_for_block(0)?;
        assert_eq!(
            verify_block_with_proof(&tree.root_digest, &salt, &[0u8; 32], &proof),
            Err(VerityError::DataNotBlockAligned)
        );
        let deep_proof = VerityProof {
            block_index: 0,
            block_size: 64,
            siblings: vec![([0u8; 32], true); MAX_PROOF_DEPTH + 1],
        };
        assert_eq!(
            verify_block_with_proof(&tree.root_digest, &salt, &block, &deep_proof),
            Err(VerityError::InvalidProofLength)
        );

        let report = run_verity_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
