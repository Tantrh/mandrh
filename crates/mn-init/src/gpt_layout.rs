//! Pure-Rust UEFI protective MBR and GPT partition table codec and verifier (`MN-1.1`..`MN-1.3`).
//!
//! Validates IEEE 802.3 CRC32 checksums, protective MBR geometry, `1 MiB` partition alignment,
//! zero-swap policy, immutable read-only A/B slots, and `STATE` partition flags.

/// Fixed byte width of one logical sector (`LBA`).
pub const SECTOR_BYTES: usize = 512;

/// MBR partition type byte marking a protective GPT disk.
pub const MBR_PROTECTIVE_TYPE: u8 = 0xEE;

/// Canonical 8-byte UEFI GPT header signature (`"EFI PART"`).
pub const GPT_SIGNATURE: [u8; 8] = *b"EFI PART";

/// Canonical UEFI GPT revision `1.0`.
pub const GPT_REVISION_V1: u32 = 0x0001_0000;

/// Fixed canonical size of a UEFI GPT v1 header.
pub const GPT_HEADER_BYTES: usize = 92;

/// Fixed canonical size of one UEFI GPT partition entry.
pub const GPT_ENTRY_BYTES: usize = 128;

/// Maximum number of entries in one GPT partition entry array.
pub const MAX_GPT_ENTRIES: usize = 128;

/// Required partition start alignment (`2048` LBAs = `1 MiB` on `512 B` sectors).
pub const ALIGNMENT_LBAS: u64 = 2048;

/// UEFI partition attribute bit for read-only storage.
pub const GPT_ATTR_READ_ONLY: u64 = 1u64 << 60;

/// UEFI partition attribute bit that disables automatic mounting.
pub const GPT_ATTR_NO_AUTO: u64 = 1u64 << 63;

/// Mixed-endian UEFI GUID for an EFI System Partition (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
pub const GUID_EFI_SYSTEM: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Mixed-endian UEFI GUID for a Linux filesystem (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`).
pub const GUID_LINUX_FS: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

/// Mixed-endian UEFI GUID for a Linux swap partition (`0657FD6D-A4AB-43C4-84E5-0933C84B4F4F`).
pub const GUID_LINUX_SWAP: [u8; 16] = [
    0x6D, 0xFD, 0x57, 0x06, 0xAB, 0xA4, 0xC4, 0x43, 0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F,
];

/// Deterministic Mandrh partition type GUID for `dm-verity` hash partitions.
pub const GUID_MANDRH_VERITY: [u8; 16] = [
    0x4D, 0x4E, 0x56, 0x52, 0x01, 0x00, 0x00, 0x40, 0x80, 0x01, 0x4D, 0x41, 0x4E, 0x44, 0x52, 0x48,
];

/// Deterministic Mandrh partition type GUID for the encrypted `STATE` partition.
pub const GUID_MANDRH_STATE: [u8; 16] = [
    0x4D, 0x4E, 0x53, 0x54, 0x01, 0x00, 0x00, 0x40, 0x80, 0x02, 0x4D, 0x41, 0x4E, 0x44, 0x52, 0x48,
];

const MAX_NAME_CHARS: usize = 36;
const MBR_ENTRY_OFFSET: usize = 446;
const MBR_ENTRY_LEN: usize = 16;
const MBR_BOOT_SIG: [u8; 2] = [0x55, 0xAA];

const MANDATORY_IMMUTABLE_NAMES: &[&str] = &["ROOT_A", "ROOT_B", "VERITY_A", "VERITY_B"];
const MANDATORY_ALL_NAMES: &[&str] = &["ESP", "ROOT_A", "ROOT_B", "VERITY_A", "VERITY_B", "STATE"];

/// Typed errors returned by protective MBR, GPT codec, and Mandrh layout checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GptError {
    InvalidMbr,
    InvalidHeaderLength,
    InvalidSignatureOrRevision,
    HeaderCrcMismatch,
    EntryArrayCrcMismatch,
    InvalidGeometry,
    InvalidEntryLayout,
    EntryOutOfUsableBounds,
    UnalignedPartition,
    OverlappingPartitions,
    DuplicateUniqueGuid,
    DuplicatePartitionName,
    SwapPartitionForbidden,
    WritableImmutablePartition,
    ReadOnlyStatePartition,
    MissingStateNoAutoAttr,
    MissingMandatoryPartition,
}

/// Computes standard reflected IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`).
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Protective MBR encoder and verifier for GPT disks.
pub struct ProtectiveMbr;

impl ProtectiveMbr {
    /// Encodes a canonical `512`-byte protective MBR for a disk of `disk_lbas` sectors.
    pub fn encode(disk_lbas: u64) -> Result<[u8; SECTOR_BYTES], GptError> {
        if disk_lbas < 3 {
            return Err(GptError::InvalidGeometry);
        }
        let span = disk_lbas.saturating_sub(1).min(u64::from(u32::MAX)) as u32;
        let mut mbr = [0u8; SECTOR_BYTES];
        // Partition entry 0 starts at offset 446.
        let p0 = &mut mbr[MBR_ENTRY_OFFSET..MBR_ENTRY_OFFSET + MBR_ENTRY_LEN];
        p0[0] = 0x00; // non-bootable
        p0[1] = 0x00;
        p0[2] = 0x02;
        p0[3] = 0x00;
        p0[4] = MBR_PROTECTIVE_TYPE;
        p0[5] = 0xFF;
        p0[6] = 0xFF;
        p0[7] = 0xFF;
        p0[8..12].copy_from_slice(&1u32.to_le_bytes());
        p0[12..16].copy_from_slice(&span.to_le_bytes());
        mbr[510..512].copy_from_slice(&MBR_BOOT_SIG);
        Ok(mbr)
    }

    /// Verifies that `bytes` forms a strict protective MBR with zero extra entries.
    pub fn verify(bytes: &[u8]) -> Result<(), GptError> {
        if bytes.len() != SECTOR_BYTES {
            return Err(GptError::InvalidMbr);
        }
        if bytes[510..512] != MBR_BOOT_SIG {
            return Err(GptError::InvalidMbr);
        }
        let p0 = &bytes[MBR_ENTRY_OFFSET..MBR_ENTRY_OFFSET + MBR_ENTRY_LEN];
        let start_lba = u32::from_le_bytes([p0[8], p0[9], p0[10], p0[11]]);
        let size_lbas = u32::from_le_bytes([p0[12], p0[13], p0[14], p0[15]]);
        if p0[4] != MBR_PROTECTIVE_TYPE || start_lba != 1 || size_lbas == 0 {
            return Err(GptError::InvalidMbr);
        }
        // Entries 1..4 must be all zeros.
        let extra = &bytes[MBR_ENTRY_OFFSET + MBR_ENTRY_LEN..510];
        if extra.iter().any(|&b| b != 0) {
            return Err(GptError::InvalidMbr);
        }
        Ok(())
    }
}

/// One decoded UEFI GPT partition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptPartitionEntry {
    pub type_guid: [u8; 16],
    pub unique_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub name: String,
}

impl GptPartitionEntry {
    /// Returns true if this entry is an unused zero-GUID slot.
    pub fn is_empty(&self) -> bool {
        self.type_guid == [0u8; 16]
    }

    /// Encodes one partition entry into the canonical `128`-byte GPT wire layout.
    pub fn encode(&self) -> Result<[u8; GPT_ENTRY_BYTES], GptError> {
        if self.name.len() > MAX_NAME_CHARS || !self.name.is_ascii() {
            return Err(GptError::InvalidEntryLayout);
        }
        let mut out = [0u8; GPT_ENTRY_BYTES];
        out[0..16].copy_from_slice(&self.type_guid);
        out[16..32].copy_from_slice(&self.unique_guid);
        out[32..40].copy_from_slice(&self.first_lba.to_le_bytes());
        out[40..48].copy_from_slice(&self.last_lba.to_le_bytes());
        out[48..56].copy_from_slice(&self.attributes.to_le_bytes());
        for (idx, b) in self.name.bytes().enumerate() {
            let offset = 56 + idx * 2;
            out[offset] = b;
            out[offset + 1] = 0;
        }
        Ok(out)
    }

    /// Decodes one `128`-byte GPT partition entry, requiring strict ASCII UTF-16LE names.
    pub fn decode(bytes: &[u8]) -> Result<Self, GptError> {
        if bytes.len() != GPT_ENTRY_BYTES {
            return Err(GptError::InvalidEntryLayout);
        }
        let mut type_guid = [0u8; 16];
        let mut unique_guid = [0u8; 16];
        type_guid.copy_from_slice(&bytes[0..16]);
        unique_guid.copy_from_slice(&bytes[16..32]);
        let first_lba = read_u64_le(&bytes[32..40])?;
        let last_lba = read_u64_le(&bytes[40..48])?;
        let attributes = read_u64_le(&bytes[48..56])?;

        let (name_units, _) = bytes[56..128].as_chunks::<2>();
        let mut name = String::new();
        let mut saw_nul = false;
        for &[lo, hi] in name_units {
            if lo == 0 && hi == 0 {
                saw_nul = true;
                continue;
            }
            if saw_nul || hi != 0 || lo >= 0x80 {
                return Err(GptError::InvalidEntryLayout);
            }
            name.push(char::from(lo));
        }

        Ok(Self {
            type_guid,
            unique_guid,
            first_lba,
            last_lba,
            attributes,
            name,
        })
    }
}

/// Canonical `92`-byte UEFI GPT v1 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptHeader {
    pub revision: u32,
    pub header_size: u32,
    pub header_crc32: u32,
    pub my_lba: u64,
    pub alternate_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_guid: [u8; 16],
    pub partition_entry_lba: u64,
    pub num_partition_entries: u32,
    pub size_of_partition_entry: u32,
    pub partition_entry_array_crc32: u32,
}

impl GptHeader {
    /// Encodes the header into canonical `92`-byte little-endian layout with computed header CRC32.
    pub fn encode(&self) -> [u8; GPT_HEADER_BYTES] {
        let mut out = [0u8; GPT_HEADER_BYTES];
        out[0..8].copy_from_slice(&GPT_SIGNATURE);
        out[8..12].copy_from_slice(&self.revision.to_le_bytes());
        out[12..16].copy_from_slice(&self.header_size.to_le_bytes());
        // Bytes 16..20 stay zero during CRC32 computation.
        out[24..32].copy_from_slice(&self.my_lba.to_le_bytes());
        out[32..40].copy_from_slice(&self.alternate_lba.to_le_bytes());
        out[40..48].copy_from_slice(&self.first_usable_lba.to_le_bytes());
        out[48..56].copy_from_slice(&self.last_usable_lba.to_le_bytes());
        out[56..72].copy_from_slice(&self.disk_guid);
        out[72..80].copy_from_slice(&self.partition_entry_lba.to_le_bytes());
        out[80..84].copy_from_slice(&self.num_partition_entries.to_le_bytes());
        out[84..88].copy_from_slice(&self.size_of_partition_entry.to_le_bytes());
        out[88..92].copy_from_slice(&self.partition_entry_array_crc32.to_le_bytes());
        let crc = crc32_ieee(&out);
        out[16..20].copy_from_slice(&crc.to_le_bytes());
        out
    }

    /// Decodes and verifies signature, revision, header size, geometry, and header CRC32.
    pub fn decode_and_verify(bytes: &[u8]) -> Result<Self, GptError> {
        if bytes.len() != GPT_HEADER_BYTES {
            return Err(GptError::InvalidHeaderLength);
        }
        if bytes[0..8] != GPT_SIGNATURE {
            return Err(GptError::InvalidSignatureOrRevision);
        }
        let revision = read_u32_le(&bytes[8..12])?;
        let header_size = read_u32_le(&bytes[12..16])?;
        if revision != GPT_REVISION_V1 || header_size as usize != GPT_HEADER_BYTES {
            return Err(GptError::InvalidSignatureOrRevision);
        }
        if bytes[20..24] != [0, 0, 0, 0] {
            return Err(GptError::InvalidHeaderLength);
        }
        let stored_crc = read_u32_le(&bytes[16..20])?;
        let mut zeroed = [0u8; GPT_HEADER_BYTES];
        zeroed.copy_from_slice(bytes);
        zeroed[16..20].copy_from_slice(&[0, 0, 0, 0]);
        if crc32_ieee(&zeroed) != stored_crc {
            return Err(GptError::HeaderCrcMismatch);
        }

        let my_lba = read_u64_le(&bytes[24..32])?;
        let alternate_lba = read_u64_le(&bytes[32..40])?;
        let first_usable_lba = read_u64_le(&bytes[40..48])?;
        let last_usable_lba = read_u64_le(&bytes[48..56])?;
        let mut disk_guid = [0u8; 16];
        disk_guid.copy_from_slice(&bytes[56..72]);
        let partition_entry_lba = read_u64_le(&bytes[72..80])?;
        let num_partition_entries = read_u32_le(&bytes[80..84])?;
        let size_of_partition_entry = read_u32_le(&bytes[84..88])?;
        let partition_entry_array_crc32 = read_u32_le(&bytes[88..92])?;

        if my_lba != 1
            || alternate_lba <= last_usable_lba
            || first_usable_lba > last_usable_lba
            || partition_entry_lba != 2
            || num_partition_entries == 0
            || num_partition_entries as usize > MAX_GPT_ENTRIES
            || size_of_partition_entry as usize != GPT_ENTRY_BYTES
        {
            return Err(GptError::InvalidGeometry);
        }

        Ok(Self {
            revision,
            header_size,
            header_crc32: stored_crc,
            my_lba,
            alternate_lba,
            first_usable_lba,
            last_usable_lba,
            disk_guid,
            partition_entry_lba,
            num_partition_entries,
            size_of_partition_entry,
            partition_entry_array_crc32,
        })
    }
}

/// Encoded protective MBR, primary GPT header, and partition entry array bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptDiskImage {
    pub mbr: [u8; SECTOR_BYTES],
    pub header_bytes: [u8; GPT_HEADER_BYTES],
    pub entries_bytes: Vec<u8>,
}

impl GptDiskImage {
    /// Builds a canonical protective MBR, GPT header, and entry array image.
    pub fn build_image(
        disk_lbas: u64,
        disk_guid: [u8; 16],
        entries: &[GptPartitionEntry],
    ) -> Result<Self, GptError> {
        if entries.is_empty() || entries.len() > MAX_GPT_ENTRIES {
            return Err(GptError::InvalidEntryLayout);
        }
        let array_sectors = (entries.len() * GPT_ENTRY_BYTES).div_ceil(SECTOR_BYTES) as u64;
        let first_usable_lba = 2u64.saturating_add(array_sectors);
        let backup_array_sectors = array_sectors.saturating_add(1);
        if disk_lbas <= first_usable_lba.saturating_add(backup_array_sectors) {
            return Err(GptError::InvalidGeometry);
        }
        let last_usable_lba = disk_lbas - backup_array_sectors - 1;
        let mbr = ProtectiveMbr::encode(disk_lbas)?;

        let mut entries_bytes = Vec::with_capacity(entries.len() * GPT_ENTRY_BYTES);
        for entry in entries {
            entries_bytes.extend_from_slice(&entry.encode()?);
        }
        let array_crc = crc32_ieee(&entries_bytes);
        let header = GptHeader {
            revision: GPT_REVISION_V1,
            header_size: GPT_HEADER_BYTES as u32,
            header_crc32: 0,
            my_lba: 1,
            alternate_lba: disk_lbas - 1,
            first_usable_lba,
            last_usable_lba,
            disk_guid,
            partition_entry_lba: 2,
            num_partition_entries: entries.len() as u32,
            size_of_partition_entry: GPT_ENTRY_BYTES as u32,
            partition_entry_array_crc32: array_crc,
        };
        let header_bytes = header.encode();

        Ok(Self {
            mbr,
            header_bytes,
            entries_bytes,
        })
    }

    /// Verifies MBR, GPT header, entry array CRC32, and Mandrh A/B zero-swap policy.
    pub fn verify_image_and_mandrh_policy(
        mbr: &[u8],
        header_bytes: &[u8],
        entries_bytes: &[u8],
    ) -> Result<Vec<GptPartitionEntry>, GptError> {
        ProtectiveMbr::verify(mbr)?;
        let header = GptHeader::decode_and_verify(header_bytes)?;
        let expected_len = header.num_partition_entries as usize * GPT_ENTRY_BYTES;
        if entries_bytes.len() != expected_len {
            return Err(GptError::InvalidEntryLayout);
        }
        if crc32_ieee(entries_bytes) != header.partition_entry_array_crc32 {
            return Err(GptError::EntryArrayCrcMismatch);
        }
        let (chunks, _) = entries_bytes.as_chunks::<GPT_ENTRY_BYTES>();
        let mut decoded = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            decoded.push(GptPartitionEntry::decode(chunk)?);
        }
        verify_mandrh_ab_layout(&header, &decoded)?;
        Ok(decoded)
    }
}

/// Validates partition geometry, uniqueness, alignment, zero-swap, and Mandrh A/B rules.
pub fn verify_mandrh_ab_layout(
    header: &GptHeader,
    entries: &[GptPartitionEntry],
) -> Result<(), GptError> {
    let mut active: Vec<&GptPartitionEntry> = Vec::new();
    for entry in entries {
        if entry.is_empty() {
            continue;
        }
        if entry.type_guid == GUID_LINUX_SWAP {
            return Err(GptError::SwapPartitionForbidden);
        }
        if entry.first_lba > entry.last_lba
            || entry.first_lba < header.first_usable_lba
            || entry.last_lba > header.last_usable_lba
        {
            return Err(GptError::EntryOutOfUsableBounds);
        }
        if !entry.first_lba.is_multiple_of(ALIGNMENT_LBAS) {
            return Err(GptError::UnalignedPartition);
        }
        if MANDATORY_IMMUTABLE_NAMES.contains(&entry.name.as_str())
            && (entry.attributes & GPT_ATTR_READ_ONLY) == 0
        {
            return Err(GptError::WritableImmutablePartition);
        }
        if entry.name == "STATE" {
            if (entry.attributes & GPT_ATTR_READ_ONLY) != 0 {
                return Err(GptError::ReadOnlyStatePartition);
            }
            if (entry.attributes & GPT_ATTR_NO_AUTO) == 0 {
                return Err(GptError::MissingStateNoAutoAttr);
            }
        }
        active.push(entry);
    }

    for i in 0..active.len() {
        for j in (i + 1)..active.len() {
            let a = active[i];
            let b = active[j];
            if a.unique_guid != [0u8; 16] && a.unique_guid == b.unique_guid {
                return Err(GptError::DuplicateUniqueGuid);
            }
            if a.name == b.name {
                return Err(GptError::DuplicatePartitionName);
            }
            let overlaps = a.first_lba <= b.last_lba && b.first_lba <= a.last_lba;
            if overlaps {
                return Err(GptError::OverlappingPartitions);
            }
        }
    }

    for &required in MANDATORY_ALL_NAMES {
        if !active.iter().any(|e| e.name == required) {
            return Err(GptError::MissingMandatoryPartition);
        }
    }
    Ok(())
}

/// Machine-readable report produced by [`run_gpt_layout_conformance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptLayoutConformanceReport {
    pub protective_mbr_and_gpt_round_trip_ok: bool,
    pub header_and_array_crc32_tamper_rejected: bool,
    pub overlap_and_unaligned_partition_rejected: bool,
    pub swap_and_writable_rootfs_rejected: bool,
    pub mandatory_ab_partitions_enforced: bool,
    pub all_passed: bool,
}

fn read_u32_le(slice: &[u8]) -> Result<u32, GptError> {
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| GptError::InvalidHeaderLength)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(slice: &[u8]) -> Result<u64, GptError> {
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| GptError::InvalidHeaderLength)?;
    Ok(u64::from_le_bytes(arr))
}

fn sample_mandrh_entries() -> Vec<GptPartitionEntry> {
    vec![
        GptPartitionEntry {
            type_guid: GUID_EFI_SYSTEM,
            unique_guid: [0x11u8; 16],
            first_lba: 2048,
            last_lba: 133_119,
            attributes: 0,
            name: "ESP".to_owned(),
        },
        GptPartitionEntry {
            type_guid: GUID_LINUX_FS,
            unique_guid: [0x22u8; 16],
            first_lba: 133_120,
            last_lba: 264_191,
            attributes: GPT_ATTR_READ_ONLY,
            name: "ROOT_A".to_owned(),
        },
        GptPartitionEntry {
            type_guid: GUID_LINUX_FS,
            unique_guid: [0x33u8; 16],
            first_lba: 264_192,
            last_lba: 395_263,
            attributes: GPT_ATTR_READ_ONLY,
            name: "ROOT_B".to_owned(),
        },
        GptPartitionEntry {
            type_guid: GUID_MANDRH_VERITY,
            unique_guid: [0x44u8; 16],
            first_lba: 395_264,
            last_lba: 428_031,
            attributes: GPT_ATTR_READ_ONLY,
            name: "VERITY_A".to_owned(),
        },
        GptPartitionEntry {
            type_guid: GUID_MANDRH_VERITY,
            unique_guid: [0x55u8; 16],
            first_lba: 428_032,
            last_lba: 460_799,
            attributes: GPT_ATTR_READ_ONLY,
            name: "VERITY_B".to_owned(),
        },
        GptPartitionEntry {
            type_guid: GUID_MANDRH_STATE,
            unique_guid: [0x66u8; 16],
            first_lba: 460_800,
            last_lba: 999_999,
            attributes: GPT_ATTR_NO_AUTO,
            name: "STATE".to_owned(),
        },
    ]
}

/// Executes the deterministic protective MBR, GPT CRC32, and Mandrh A/B policy suite.
pub fn run_gpt_layout_conformance() -> Result<GptLayoutConformanceReport, GptError> {
    const DISK_LBAS: u64 = 1_048_576;
    let entries = sample_mandrh_entries();
    let img = GptDiskImage::build_image(DISK_LBAS, [0xAAu8; 16], &entries)?;
    let decoded = GptDiskImage::verify_image_and_mandrh_policy(
        &img.mbr,
        &img.header_bytes,
        &img.entries_bytes,
    )?;
    let protective_mbr_and_gpt_round_trip_ok = decoded == entries;

    let mut bad_hdr = img.header_bytes;
    bad_hdr[56] ^= 0x01;
    let mut bad_arr = img.entries_bytes.clone();
    bad_arr[0] ^= 0x01;
    let header_and_array_crc32_tamper_rejected =
        GptDiskImage::verify_image_and_mandrh_policy(&img.mbr, &bad_hdr, &img.entries_bytes)
            == Err(GptError::HeaderCrcMismatch)
            && GptDiskImage::verify_image_and_mandrh_policy(&img.mbr, &img.header_bytes, &bad_arr)
                == Err(GptError::EntryArrayCrcMismatch);

    let mut overlap_entries = entries.clone();
    overlap_entries[2].first_lba = 262_144; // aligned on 2048, overlaps ROOT_A (..264_191)
    let overlap_img = GptDiskImage::build_image(DISK_LBAS, [0xAAu8; 16], &overlap_entries)?;
    let mut unaligned_entries = entries.clone();
    unaligned_entries[5].first_lba = 460_801;
    let unaligned_img = GptDiskImage::build_image(DISK_LBAS, [0xAAu8; 16], &unaligned_entries)?;
    let overlap_and_unaligned_partition_rejected = GptDiskImage::verify_image_and_mandrh_policy(
        &overlap_img.mbr,
        &overlap_img.header_bytes,
        &overlap_img.entries_bytes,
    ) == Err(GptError::OverlappingPartitions)
        && GptDiskImage::verify_image_and_mandrh_policy(
            &unaligned_img.mbr,
            &unaligned_img.header_bytes,
            &unaligned_img.entries_bytes,
        ) == Err(GptError::UnalignedPartition);

    let mut swap_entries = entries.clone();
    swap_entries.push(GptPartitionEntry {
        type_guid: GUID_LINUX_SWAP,
        unique_guid: [0x77u8; 16],
        first_lba: 1_001_472,
        last_lba: 1_010_000,
        attributes: 0,
        name: "SWAP".to_owned(),
    });
    let swap_img = GptDiskImage::build_image(DISK_LBAS, [0xAAu8; 16], &swap_entries)?;
    let mut rw_root_entries = entries.clone();
    rw_root_entries[1].attributes = 0;
    let rw_root_img = GptDiskImage::build_image(DISK_LBAS, [0xAAu8; 16], &rw_root_entries)?;
    let swap_and_writable_rootfs_rejected = GptDiskImage::verify_image_and_mandrh_policy(
        &swap_img.mbr,
        &swap_img.header_bytes,
        &swap_img.entries_bytes,
    ) == Err(GptError::SwapPartitionForbidden)
        && GptDiskImage::verify_image_and_mandrh_policy(
            &rw_root_img.mbr,
            &rw_root_img.header_bytes,
            &rw_root_img.entries_bytes,
        ) == Err(GptError::WritableImmutablePartition);

    let mut missing_entries = entries;
    missing_entries.pop();
    let missing_img = GptDiskImage::build_image(DISK_LBAS, [0xAAu8; 16], &missing_entries)?;
    let mandatory_ab_partitions_enforced = GptDiskImage::verify_image_and_mandrh_policy(
        &missing_img.mbr,
        &missing_img.header_bytes,
        &missing_img.entries_bytes,
    ) == Err(GptError::MissingMandatoryPartition);

    let all_passed = protective_mbr_and_gpt_round_trip_ok
        && header_and_array_crc32_tamper_rejected
        && overlap_and_unaligned_partition_rejected
        && swap_and_writable_rootfs_rejected
        && mandatory_ab_partitions_enforced;

    Ok(GptLayoutConformanceReport {
        protective_mbr_and_gpt_round_trip_ok,
        header_and_array_crc32_tamper_rejected,
        overlap_and_unaligned_partition_rejected,
        swap_and_writable_rootfs_rejected,
        mandatory_ab_partitions_enforced,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_ieee_matches_standard_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn rejects_corrupt_mbr_and_duplicate_guid() -> Result<(), GptError> {
        let mut mbr = ProtectiveMbr::encode(1_048_576)?;
        mbr[446 + 16] = 0x01;
        assert_eq!(ProtectiveMbr::verify(&mbr), Err(GptError::InvalidMbr));

        let mut dup = sample_mandrh_entries();
        dup[2].unique_guid = dup[1].unique_guid;
        let img = GptDiskImage::build_image(1_048_576, [0xAAu8; 16], &dup)?;
        assert_eq!(
            GptDiskImage::verify_image_and_mandrh_policy(
                &img.mbr,
                &img.header_bytes,
                &img.entries_bytes
            ),
            Err(GptError::DuplicateUniqueGuid)
        );
        Ok(())
    }

    #[test]
    fn rejects_state_read_only_and_missing_no_auto() -> Result<(), GptError> {
        let mut ro_state = sample_mandrh_entries();
        ro_state[5].attributes = GPT_ATTR_READ_ONLY | GPT_ATTR_NO_AUTO;
        let ro_img = GptDiskImage::build_image(1_048_576, [0xAAu8; 16], &ro_state)?;
        assert_eq!(
            GptDiskImage::verify_image_and_mandrh_policy(
                &ro_img.mbr,
                &ro_img.header_bytes,
                &ro_img.entries_bytes
            ),
            Err(GptError::ReadOnlyStatePartition)
        );

        let mut auto_state = sample_mandrh_entries();
        auto_state[5].attributes = 0;
        let auto_img = GptDiskImage::build_image(1_048_576, [0xAAu8; 16], &auto_state)?;
        assert_eq!(
            GptDiskImage::verify_image_and_mandrh_policy(
                &auto_img.mbr,
                &auto_img.header_bytes,
                &auto_img.entries_bytes
            ),
            Err(GptError::MissingStateNoAutoAttr)
        );
        Ok(())
    }

    #[test]
    fn gpt_layout_conformance_passes() -> Result<(), GptError> {
        let report = run_gpt_layout_conformance()?;
        assert!(report.all_passed);
        assert!(report.protective_mbr_and_gpt_round_trip_ok);
        assert!(report.header_and_array_crc32_tamper_rejected);
        assert!(report.overlap_and_unaligned_partition_rejected);
        assert!(report.swap_and_writable_rootfs_rejected);
        assert!(report.mandatory_ab_partitions_enforced);
        Ok(())
    }
}
