//! Pure-Rust Linux `EROFS` superblock and `CRC32C` validator paired with `dm-verity` (`MN-1.3`).

use crate::verity::{VERITY_BLOCK_BYTES, VerityTree, verify_block_with_proof};

/// Standard byte offset of the Linux `EROFS` superblock inside an image.
pub const EROFS_SUPER_OFFSET: usize = 1024;

/// Standard byte width of the Linux `EROFS` on-disk superblock.
pub const EROFS_SUPER_BYTES: usize = 128;

/// Linux `EROFS` superblock magic (`EROFS_SUPER_MAGIC_V1`).
pub const EROFS_MAGIC: u32 = 0xE0F5_E1E2;

/// Compatible feature flag enabling superblock `CRC32C` checksum verification.
pub const EROFS_FEATURE_COMPAT_SB_CHKSUM: u32 = 0x0000_0001;

/// Allowlist mask of supported `EROFS` incompatible feature bits.
pub const EROFS_ALLOWED_INCOMPAT_MASK: u32 = 0x0000_000F;

/// Required `blkszbits` for `4 KiB` (`1 << 12`) `dm-verity`-aligned `EROFS` images.
pub const EROFS_REQUIRED_BLKSZBITS: u8 = 12;

const MAX_MINIMAL_IMAGE_BLOCKS: u32 = 64;

/// Reflected Castagnoli `CRC-32C` polynomial (`0x82F6_3B78`).
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(buf)
}

/// Typed errors emitted when building or validating read-only `EROFS` images.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErofsError {
    ImageTooSmall,
    UnalignedImageSize,
    InvalidMagic,
    MissingChecksumFeature,
    ChecksumMismatch,
    InvalidBlockSizeBits(u8),
    EmptyFilesystem,
    BlockCountMismatch,
    InvalidRootNid,
    NonReproducibleTimestamp,
    UnsupportedIncompatFeatures(u32),
    VerityFailed,
}

/// Parsed Linux `EROFS` superblock fields verified for reproducible `MN-1.3` builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErofsSuperblock {
    pub feature_compat: u32,
    pub blkszbits: u8,
    pub root_nid: u16,
    pub inos: u64,
    pub build_time: u64,
    pub build_time_nsec: u32,
    pub blocks: u32,
    pub meta_blkaddr: u32,
    pub uuid: [u8; 16],
    pub volume_name: [u8; 16],
    pub feature_incompat: u32,
    pub checksum: u32,
}

impl ErofsSuperblock {
    /// Returns a reproducible zero-timestamp `4 KiB` `EROFS` superblock for `blocks`.
    pub const fn reproducible_default(blocks: u32) -> Self {
        Self {
            feature_compat: EROFS_FEATURE_COMPAT_SB_CHKSUM,
            blkszbits: EROFS_REQUIRED_BLKSZBITS,
            root_nid: 36,
            inos: 1,
            build_time: 0,
            build_time_nsec: 0,
            blocks,
            meta_blkaddr: 0,
            uuid: [0x4Du8; 16],
            volume_name: *b"mandrh-rootfs\0\0\0",
            feature_incompat: 0,
            checksum: 0,
        }
    }

    /// Serializes the 128-byte superblock with a computed `CRC32C` checksum at offset `4..8`.
    pub fn encode_superblock(&self) -> [u8; EROFS_SUPER_BYTES] {
        let mut sb = [0u8; EROFS_SUPER_BYTES];
        sb[0..4].copy_from_slice(&EROFS_MAGIC.to_le_bytes());
        // Bytes 4..8 stay zero while computing the superblock CRC32C checksum.
        sb[8..12].copy_from_slice(&self.feature_compat.to_le_bytes());
        sb[12] = self.blkszbits;
        sb[14..16].copy_from_slice(&self.root_nid.to_le_bytes());
        sb[16..24].copy_from_slice(&self.inos.to_le_bytes());
        sb[24..32].copy_from_slice(&self.build_time.to_le_bytes());
        sb[32..36].copy_from_slice(&self.build_time_nsec.to_le_bytes());
        sb[36..40].copy_from_slice(&self.blocks.to_le_bytes());
        sb[40..44].copy_from_slice(&self.meta_blkaddr.to_le_bytes());
        sb[48..64].copy_from_slice(&self.uuid);
        sb[64..80].copy_from_slice(&self.volume_name);
        sb[80..84].copy_from_slice(&self.feature_incompat.to_le_bytes());
        let sum = crc32c(&sb);
        sb[4..8].copy_from_slice(&sum.to_le_bytes());
        sb
    }

    /// Builds a minimal `4 KiB`-aligned `EROFS` image embedding [`Self::encode_superblock`].
    pub fn build_minimal_image(&self) -> Result<Vec<u8>, ErofsError> {
        if self.blocks == 0 {
            return Err(ErofsError::EmptyFilesystem);
        }
        if self.blocks > MAX_MINIMAL_IMAGE_BLOCKS {
            return Err(ErofsError::BlockCountMismatch);
        }
        let mut image = vec![0u8; (self.blocks as usize) * VERITY_BLOCK_BYTES];
        let encoded = self.encode_superblock();
        image[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + EROFS_SUPER_BYTES].copy_from_slice(&encoded);
        Ok(image)
    }

    /// Parses and validates an `EROFS` image header, `CRC32C`, block size, timestamps, and features.
    pub fn parse_and_validate_image(image: &[u8]) -> Result<Self, ErofsError> {
        if image.len() < VERITY_BLOCK_BYTES {
            return Err(ErofsError::ImageTooSmall);
        }
        if !image.len().is_multiple_of(VERITY_BLOCK_BYTES) {
            return Err(ErofsError::UnalignedImageSize);
        }
        let raw = &image[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + EROFS_SUPER_BYTES];
        if read_u32_le(raw, 0) != EROFS_MAGIC {
            return Err(ErofsError::InvalidMagic);
        }
        let checksum = read_u32_le(raw, 4);
        let feature_compat = read_u32_le(raw, 8);
        if (feature_compat & EROFS_FEATURE_COMPAT_SB_CHKSUM) == 0 {
            return Err(ErofsError::MissingChecksumFeature);
        }
        let mut check_buf = [0u8; EROFS_SUPER_BYTES];
        check_buf.copy_from_slice(raw);
        check_buf[4..8].fill(0);
        if crc32c(&check_buf) != checksum {
            return Err(ErofsError::ChecksumMismatch);
        }

        let blkszbits = raw[12];
        if blkszbits != EROFS_REQUIRED_BLKSZBITS {
            return Err(ErofsError::InvalidBlockSizeBits(blkszbits));
        }
        let root_nid = read_u16_le(raw, 14);
        if root_nid == 0 {
            return Err(ErofsError::InvalidRootNid);
        }
        let inos = read_u64_le(raw, 16);
        let build_time = read_u64_le(raw, 24);
        let build_time_nsec = read_u32_le(raw, 32);
        if build_time != 0 || build_time_nsec != 0 {
            return Err(ErofsError::NonReproducibleTimestamp);
        }
        let blocks = read_u32_le(raw, 36);
        if blocks == 0 {
            return Err(ErofsError::EmptyFilesystem);
        }
        let expected_len = (blocks as usize)
            .checked_mul(VERITY_BLOCK_BYTES)
            .ok_or(ErofsError::BlockCountMismatch)?;
        if expected_len != image.len() {
            return Err(ErofsError::BlockCountMismatch);
        }
        let meta_blkaddr = read_u32_le(raw, 40);
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&raw[48..64]);
        let mut volume_name = [0u8; 16];
        volume_name.copy_from_slice(&raw[64..80]);
        let feature_incompat = read_u32_le(raw, 80);
        let unknown = feature_incompat & !EROFS_ALLOWED_INCOMPAT_MASK;
        if unknown != 0 {
            return Err(ErofsError::UnsupportedIncompatFeatures(unknown));
        }

        Ok(Self {
            feature_compat,
            blkszbits,
            root_nid,
            inos,
            build_time,
            build_time_nsec,
            blocks,
            meta_blkaddr,
            uuid,
            volume_name,
            feature_incompat,
            checksum,
        })
    }
}

/// Modelled conformance report covering `EROFS` superblock and `dm-verity` pairing (`MN-1.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErofsConformanceReport {
    pub magic_and_crc32c_verified: bool,
    pub block_size_4k_enforced: bool,
    pub reproducible_zero_timestamp_enforced: bool,
    pub tampered_superblock_rejected: bool,
    pub verity_pairing_verified: bool,
    pub all_passed: bool,
}

/// Executes deterministic `EROFS` superblock and `dm-verity` pairing checks.
pub fn run_erofs_conformance() -> Result<ErofsConformanceReport, ErofsError> {
    let sb = ErofsSuperblock::reproducible_default(4);
    let image = sb.build_minimal_image()?;
    let parsed = ErofsSuperblock::parse_and_validate_image(&image)?;
    let magic_and_crc32c_verified = parsed.blocks == 4 && parsed.checksum != 0;

    let bad_blk = ErofsSuperblock {
        blkszbits: 13,
        ..sb
    }
    .build_minimal_image()?;
    let block_size_4k_enforced = matches!(
        ErofsSuperblock::parse_and_validate_image(&bad_blk),
        Err(ErofsError::InvalidBlockSizeBits(13))
    );

    let bad_time = ErofsSuperblock {
        build_time: 1_700_000_000,
        ..sb
    }
    .build_minimal_image()?;
    let reproducible_zero_timestamp_enforced = ErofsSuperblock::parse_and_validate_image(&bad_time)
        == Err(ErofsError::NonReproducibleTimestamp);

    let mut tampered = image.clone();
    tampered[EROFS_SUPER_OFFSET + 64] ^= 0x01;
    let tampered_superblock_rejected =
        ErofsSuperblock::parse_and_validate_image(&tampered) == Err(ErofsError::ChecksumMismatch);

    let salt = [0xA5u8; 32];
    let tree = VerityTree::build(&image, salt, VERITY_BLOCK_BYTES)
        .map_err(|_| ErofsError::VerityFailed)?;
    let proof = tree
        .proof_for_block(0)
        .map_err(|_| ErofsError::VerityFailed)?;
    let verity_pairing_verified = verify_block_with_proof(
        &tree.root_digest,
        &salt,
        &image[..VERITY_BLOCK_BYTES],
        &proof,
    )
    .is_ok();

    let all_passed = magic_and_crc32c_verified
        && block_size_4k_enforced
        && reproducible_zero_timestamp_enforced
        && tampered_superblock_rejected
        && verity_pairing_verified;

    Ok(ErofsConformanceReport {
        magic_and_crc32c_verified,
        block_size_4k_enforced,
        reproducible_zero_timestamp_enforced,
        tampered_superblock_rejected,
        verity_pairing_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_rfc3720_test_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn validates_and_rejects_every_erofs_error_path() -> Result<(), ErofsError> {
        assert_eq!(
            ErofsSuperblock::parse_and_validate_image(&[0u8; 512]),
            Err(ErofsError::ImageTooSmall)
        );
        assert_eq!(
            ErofsSuperblock::parse_and_validate_image(&[0u8; VERITY_BLOCK_BYTES + 1]),
            Err(ErofsError::UnalignedImageSize)
        );
        assert_eq!(
            ErofsSuperblock::parse_and_validate_image(&[0u8; VERITY_BLOCK_BYTES]),
            Err(ErofsError::InvalidMagic)
        );

        let sb = ErofsSuperblock::reproducible_default(2);
        let no_cksum = ErofsSuperblock {
            feature_compat: 0,
            ..sb
        }
        .build_minimal_image()?;
        assert_eq!(
            ErofsSuperblock::parse_and_validate_image(&no_cksum),
            Err(ErofsError::MissingChecksumFeature)
        );

        let bad_incompat = ErofsSuperblock {
            feature_incompat: 0x0010,
            ..sb
        }
        .build_minimal_image()?;
        assert_eq!(
            ErofsSuperblock::parse_and_validate_image(&bad_incompat),
            Err(ErofsError::UnsupportedIncompatFeatures(0x0010))
        );

        let mut wrong_len = sb.build_minimal_image()?;
        wrong_len.extend_from_slice(&[0u8; VERITY_BLOCK_BYTES]);
        assert_eq!(
            ErofsSuperblock::parse_and_validate_image(&wrong_len),
            Err(ErofsError::BlockCountMismatch)
        );

        let bad_nid = ErofsSuperblock { root_nid: 0, ..sb }.build_minimal_image()?;
        assert_eq!(
            ErofsSuperblock::parse_and_validate_image(&bad_nid),
            Err(ErofsError::InvalidRootNid)
        );

        let mut tampered = sb.build_minimal_image()?;
        tampered[EROFS_SUPER_OFFSET + 65] ^= 0x02;
        assert_eq!(
            ErofsSuperblock::parse_and_validate_image(&tampered),
            Err(ErofsError::ChecksumMismatch)
        );
        Ok(())
    }

    #[test]
    fn erofs_conformance_passes() -> Result<(), ErofsError> {
        let report = run_erofs_conformance()?;
        assert!(report.all_passed);
        assert!(report.magic_and_crc32c_verified);
        assert!(report.block_size_4k_enforced);
        assert!(report.reproducible_zero_timestamp_enforced);
        assert!(report.tampered_superblock_rejected);
        assert!(report.verity_pairing_verified);
        Ok(())
    }
}
