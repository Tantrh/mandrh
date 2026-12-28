//! Pure-Rust SVR4 `newc` CPIO initramfs encoder, verifier, and security policy (`MN-1`).

use crate::sha256::sha256;

/// ASCII magic bytes identifying the SVR4 portable `newc` CPIO format without CRC.
pub const CPIO_NEWC_MAGIC: &[u8; 6] = b"070701";

/// Fixed ASCII header width for an SVR4 `newc` CPIO entry.
pub const CPIO_HEADER_BYTES: usize = 110;

/// Mandatory final sentinel pathname terminating a `newc` CPIO archive.
pub const CPIO_TRAILER_NAME: &str = "TRAILER!!!";

/// POSIX file-type bitmask in `c_mode`.
pub const MODE_TYPE_MASK: u32 = 0o170_000;

/// Regular file type bit.
pub const MODE_REG: u32 = 0o100_000;

/// Directory file type bit.
pub const MODE_DIR: u32 = 0o040_000;

/// Symbolic link file type bit (forbidden in Mandrh initramfs).
pub const MODE_SYMLINK: u32 = 0o120_000;

/// Set-user-ID mode bit (forbidden in Mandrh initramfs).
pub const MODE_SETUID: u32 = 0o004_000;

/// Set-group-ID mode bit (forbidden in Mandrh initramfs).
pub const MODE_SETGID: u32 = 0o002_000;

/// World-writable mode bit (forbidden in Mandrh initramfs).
pub const MODE_WORLD_WRITE: u32 = 0o000_002;

/// Owner-execute mode bit (required for `/init`).
pub const MODE_OWNER_EXEC: u32 = 0o000_100;

/// Maximum number of non-trailer entries permitted in one archive.
pub const MAX_CPIO_ENTRIES: usize = 64;

/// Maximum pathname length in bytes (excluding trailing NUL).
pub const MAX_CPIO_PATH_BYTES: usize = 256;

/// Maximum payload length per regular file in bytes.
pub const MAX_CPIO_FILE_BYTES: usize = 65_536;

/// Maximum total encoded archive length in bytes.
pub const MAX_CPIO_ARCHIVE_BYTES: usize = 262_144;

const ALLOWED_MODE_MASK: u32 = 0o177_777;
const FORBIDDEN_MODE_BITS: u32 = MODE_SETUID | MODE_SETGID | MODE_WORLD_WRITE;
const HEADER_HEX_FIELDS: usize = 13;

/// One deterministic initramfs entry for SVR4 `newc` CPIO encoding and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry {
    pub path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
    pub data: Vec<u8>,
}

/// Verified summary of a decoded Mandrh initramfs archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitrdSummary {
    pub entry_count: usize,
    pub file_count: usize,
    pub dir_count: usize,
    pub total_payload_bytes: usize,
    pub archive_sha256: [u8; 32],
}

/// Typed errors returned by the `newc` CPIO codec and policy validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpioError {
    InvalidMagic,
    TruncatedArchive,
    InvalidHexField,
    NonZeroCheckField,
    InvalidPath,
    DuplicateOrUnsortedPath,
    ForbiddenFileType,
    ForbiddenModeBits,
    NonRootOwnership,
    NonZeroMtime,
    DirectoryWithPayload,
    NonZeroAlignmentPadding,
    MissingTrailer,
    TrailingGarbageAfterTrailer,
    MissingExecutableInit,
    LimitExceeded,
}

/// Deterministic conformance report for `mn cpio-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitrdCpioReport {
    pub encode_decode_reproducible_ok: bool,
    pub traversal_and_unsorted_rejected: bool,
    pub suid_symlink_and_nonzero_uid_rejected: bool,
    pub padding_tamper_and_trailing_garbage_rejected: bool,
    pub missing_init_executable_rejected: bool,
    pub all_passed: bool,
}

fn pad4_len(len: usize) -> usize {
    (4 - (len % 4)) % 4
}

fn write_hex8(dst: &mut Vec<u8>, value: u32) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for shift in (0..8).rev() {
        let nibble = ((value >> (shift * 4)) & 0x0F) as usize;
        dst.push(HEX[nibble]);
    }
}

fn parse_hex8(bytes: &[u8]) -> Result<u32, CpioError> {
    if bytes.len() != 8 {
        return Err(CpioError::InvalidHexField);
    }
    let mut val = 0u32;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'A'..=b'F' => u32::from(b - b'A' + 10),
            b'a'..=b'f' => u32::from(b - b'a' + 10),
            _ => return Err(CpioError::InvalidHexField),
        };
        val = (val << 4) | digit;
    }
    Ok(val)
}

#[derive(Debug, Clone, Copy)]
struct ParsedHeader {
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u32,
    filesize: u32,
    namesize: u32,
}

#[derive(Debug, Clone, Copy)]
struct NewcHeader {
    ino: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    mtime: u32,
    filesize: u32,
    namesize: u32,
}

fn write_header(out: &mut Vec<u8>, hdr: NewcHeader) {
    out.extend_from_slice(CPIO_NEWC_MAGIC);
    let fields: [u32; HEADER_HEX_FIELDS] = [
        hdr.ino,
        hdr.mode,
        hdr.uid,
        hdr.gid,
        hdr.nlink,
        hdr.mtime,
        hdr.filesize,
        0, // devmajor
        0, // devminor
        0, // rdevmajor
        0, // rdevminor
        hdr.namesize,
        0, // check
    ];
    for field in fields {
        write_hex8(out, field);
    }
}

fn parse_header(slice: &[u8]) -> Result<ParsedHeader, CpioError> {
    if slice.len() < CPIO_HEADER_BYTES {
        return Err(CpioError::TruncatedArchive);
    }
    if &slice[0..6] != CPIO_NEWC_MAGIC {
        return Err(CpioError::InvalidMagic);
    }
    let mut fields = [0u32; HEADER_HEX_FIELDS];
    for (idx, field) in fields.iter_mut().enumerate() {
        let start = 6 + idx * 8;
        let end = start + 8;
        *field = parse_hex8(&slice[start..end])?;
    }
    if fields[12] != 0 {
        return Err(CpioError::NonZeroCheckField);
    }
    if fields[11] < 2 {
        return Err(CpioError::InvalidPath);
    }
    Ok(ParsedHeader {
        mode: fields[1],
        uid: fields[2],
        gid: fields[3],
        mtime: fields[5],
        filesize: fields[6],
        namesize: fields[11],
    })
}

/// Validates a normalized relative initramfs pathname.
pub fn validate_cpio_path(path: &str) -> Result<(), CpioError> {
    if path.is_empty() || path.len() > MAX_CPIO_PATH_BYTES || path == CPIO_TRAILER_NAME {
        return Err(CpioError::InvalidPath);
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(CpioError::InvalidPath);
    }
    if !path
        .bytes()
        .all(|b| (0x20..=0x7E).contains(&b) && b != b'\\')
    {
        return Err(CpioError::InvalidPath);
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(CpioError::InvalidPath);
        }
    }
    Ok(())
}

/// Validates one entry against Mandrh initramfs security invariants.
pub fn validate_cpio_entry(entry: &CpioEntry) -> Result<(), CpioError> {
    validate_cpio_path(&entry.path)?;
    if entry.mode & !ALLOWED_MODE_MASK != 0 {
        return Err(CpioError::ForbiddenModeBits);
    }
    let file_type = entry.mode & MODE_TYPE_MASK;
    if file_type != MODE_REG && file_type != MODE_DIR {
        return Err(CpioError::ForbiddenFileType);
    }
    if entry.mode & FORBIDDEN_MODE_BITS != 0 {
        return Err(CpioError::ForbiddenModeBits);
    }
    if entry.uid != 0 || entry.gid != 0 {
        return Err(CpioError::NonRootOwnership);
    }
    if entry.mtime != 0 {
        return Err(CpioError::NonZeroMtime);
    }
    if file_type == MODE_DIR && !entry.data.is_empty() {
        return Err(CpioError::DirectoryWithPayload);
    }
    if entry.data.len() > MAX_CPIO_FILE_BYTES {
        return Err(CpioError::LimitExceeded);
    }
    Ok(())
}

/// Encodes validated, strictly sorted entries into a deterministic SVR4 `newc` CPIO archive.
pub fn encode_initrd_newc(entries: &[CpioEntry]) -> Result<Vec<u8>, CpioError> {
    if entries.len() > MAX_CPIO_ENTRIES {
        return Err(CpioError::LimitExceeded);
    }
    let mut out = Vec::new();
    let mut prev_path: Option<&str> = None;

    for (idx, entry) in entries.iter().enumerate() {
        validate_cpio_entry(entry)?;
        if let Some(prev) = prev_path
            && entry.path.as_str() <= prev
        {
            return Err(CpioError::DuplicateOrUnsortedPath);
        }
        prev_path = Some(entry.path.as_str());

        let namesize = u32::try_from(entry.path.len().saturating_add(1))
            .map_err(|_| CpioError::LimitExceeded)?;
        let filesize = u32::try_from(entry.data.len()).map_err(|_| CpioError::LimitExceeded)?;
        let ino = u32::try_from(idx.saturating_add(1)).map_err(|_| CpioError::LimitExceeded)?;
        let nlink = if entry.mode & MODE_TYPE_MASK == MODE_DIR {
            2
        } else {
            1
        };

        write_header(
            &mut out,
            NewcHeader {
                ino,
                mode: entry.mode,
                uid: entry.uid,
                gid: entry.gid,
                nlink,
                mtime: entry.mtime,
                filesize,
                namesize,
            },
        );
        out.extend_from_slice(entry.path.as_bytes());
        out.push(0);
        let name_pad = pad4_len(CPIO_HEADER_BYTES + entry.path.len() + 1);
        out.resize(out.len() + name_pad, 0);

        out.extend_from_slice(&entry.data);
        let data_pad = pad4_len(entry.data.len());
        out.resize(out.len() + data_pad, 0);

        if out.len() > MAX_CPIO_ARCHIVE_BYTES {
            return Err(CpioError::LimitExceeded);
        }
    }

    let trailer_namesize =
        u32::try_from(CPIO_TRAILER_NAME.len() + 1).map_err(|_| CpioError::LimitExceeded)?;
    write_header(
        &mut out,
        NewcHeader {
            ino: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            filesize: 0,
            namesize: trailer_namesize,
        },
    );
    out.extend_from_slice(CPIO_TRAILER_NAME.as_bytes());
    out.push(0);
    let trailer_pad = pad4_len(CPIO_HEADER_BYTES + CPIO_TRAILER_NAME.len() + 1);
    out.resize(out.len() + trailer_pad, 0);

    if out.len() > MAX_CPIO_ARCHIVE_BYTES {
        return Err(CpioError::LimitExceeded);
    }
    Ok(out)
}

/// Decodes and strictly verifies an SVR4 `newc` CPIO archive against Mandrh security policy.
pub fn decode_and_verify_newc(archive: &[u8]) -> Result<Vec<CpioEntry>, CpioError> {
    if archive.len() > MAX_CPIO_ARCHIVE_BYTES {
        return Err(CpioError::LimitExceeded);
    }
    let mut offset = 0usize;
    let mut entries = Vec::new();
    let mut prev_path: Option<String> = None;

    while offset < archive.len() {
        let hdr_end = offset
            .checked_add(CPIO_HEADER_BYTES)
            .ok_or(CpioError::TruncatedArchive)?;
        let hdr_bytes = archive
            .get(offset..hdr_end)
            .ok_or(CpioError::TruncatedArchive)?;
        let hdr = parse_header(hdr_bytes)?;
        let namesize = hdr.namesize as usize;
        let name_end = hdr_end
            .checked_add(namesize)
            .ok_or(CpioError::TruncatedArchive)?;
        let name_raw = archive
            .get(hdr_end..name_end)
            .ok_or(CpioError::TruncatedArchive)?;
        if name_raw.last() != Some(&0) {
            return Err(CpioError::InvalidPath);
        }
        let name_str =
            core::str::from_utf8(&name_raw[..namesize - 1]).map_err(|_| CpioError::InvalidPath)?;

        let name_pad_len = pad4_len(CPIO_HEADER_BYTES + namesize);
        let name_pad_end = name_end
            .checked_add(name_pad_len)
            .ok_or(CpioError::TruncatedArchive)?;
        let name_pad = archive
            .get(name_end..name_pad_end)
            .ok_or(CpioError::TruncatedArchive)?;
        if name_pad.iter().any(|&b| b != 0) {
            return Err(CpioError::NonZeroAlignmentPadding);
        }

        let filesize = hdr.filesize as usize;
        if filesize > MAX_CPIO_FILE_BYTES {
            return Err(CpioError::LimitExceeded);
        }
        let data_end = name_pad_end
            .checked_add(filesize)
            .ok_or(CpioError::TruncatedArchive)?;
        let data_slice = archive
            .get(name_pad_end..data_end)
            .ok_or(CpioError::TruncatedArchive)?;

        let data_pad_len = pad4_len(filesize);
        let data_pad_end = data_end
            .checked_add(data_pad_len)
            .ok_or(CpioError::TruncatedArchive)?;
        let data_pad = archive
            .get(data_end..data_pad_end)
            .ok_or(CpioError::TruncatedArchive)?;
        if data_pad.iter().any(|&b| b != 0) {
            return Err(CpioError::NonZeroAlignmentPadding);
        }

        if name_str == CPIO_TRAILER_NAME {
            if filesize != 0 {
                return Err(CpioError::InvalidPath);
            }
            if data_pad_end != archive.len() {
                return Err(CpioError::TrailingGarbageAfterTrailer);
            }
            return Ok(entries);
        }

        if entries.len() >= MAX_CPIO_ENTRIES {
            return Err(CpioError::LimitExceeded);
        }
        let entry = CpioEntry {
            path: name_str.to_owned(),
            mode: hdr.mode,
            uid: hdr.uid,
            gid: hdr.gid,
            mtime: hdr.mtime,
            data: data_slice.to_vec(),
        };
        validate_cpio_entry(&entry)?;
        if let Some(ref prev) = prev_path
            && entry.path.as_str() <= prev.as_str()
        {
            return Err(CpioError::DuplicateOrUnsortedPath);
        }
        prev_path = Some(entry.path.clone());
        entries.push(entry);
        offset = data_pad_end;
    }

    Err(CpioError::MissingTrailer)
}

/// Verifies a Mandrh initramfs archive and requires an executable regular `/init` binary.
pub fn verify_mandrh_initrd(archive: &[u8]) -> Result<InitrdSummary, CpioError> {
    let entries = decode_and_verify_newc(archive)?;
    let mut file_count = 0usize;
    let mut dir_count = 0usize;
    let mut total_payload_bytes = 0usize;
    let mut has_exec_init = false;

    for entry in &entries {
        if entry.mode & MODE_TYPE_MASK == MODE_DIR {
            dir_count = dir_count.saturating_add(1);
        } else {
            file_count = file_count.saturating_add(1);
            total_payload_bytes = total_payload_bytes.saturating_add(entry.data.len());
            if entry.path == "init" && entry.mode & MODE_OWNER_EXEC != 0 {
                has_exec_init = true;
            }
        }
    }
    if !has_exec_init {
        return Err(CpioError::MissingExecutableInit);
    }

    Ok(InitrdSummary {
        entry_count: entries.len(),
        file_count,
        dir_count,
        total_payload_bytes,
        archive_sha256: sha256(archive),
    })
}

fn sample_entries() -> Vec<CpioEntry> {
    vec![
        CpioEntry {
            path: "etc".to_owned(),
            mode: MODE_DIR | 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            data: Vec::new(),
        },
        CpioEntry {
            path: "etc/mandrh-release".to_owned(),
            mode: MODE_REG | 0o444,
            uid: 0,
            gid: 0,
            mtime: 0,
            data: b"ID=mandrh\nVERSION=0.0.1\n".to_vec(),
        },
        CpioEntry {
            path: "init".to_owned(),
            mode: MODE_REG | 0o555,
            uid: 0,
            gid: 0,
            mtime: 0,
            data: b"MANDRH-INIT-STUB".to_vec(),
        },
    ]
}

/// Runs the deterministic `MN-1` SVR4 `newc` CPIO initramfs conformance suite.
pub fn run_initrd_cpio_conformance() -> Result<InitrdCpioReport, CpioError> {
    let entries = sample_entries();
    let archive_a = encode_initrd_newc(&entries)?;
    let archive_b = encode_initrd_newc(&entries)?;
    let decoded = decode_and_verify_newc(&archive_a)?;
    let summary = verify_mandrh_initrd(&archive_a)?;
    let encode_decode_reproducible_ok = archive_a == archive_b
        && decoded == entries
        && summary.entry_count == 3
        && summary.file_count == 2
        && summary.dir_count == 1
        && summary.total_payload_bytes == 40
        && summary.archive_sha256 == sha256(&archive_a);

    let traversal_entry = CpioEntry {
        path: "etc/../init".to_owned(),
        mode: MODE_REG | 0o444,
        uid: 0,
        gid: 0,
        mtime: 0,
        data: b"bad".to_vec(),
    };
    let mut unsorted = entries.clone();
    unsorted.swap(0, 1);
    let traversal_and_unsorted_rejected = encode_initrd_newc(&[traversal_entry])
        == Err(CpioError::InvalidPath)
        && encode_initrd_newc(&unsorted) == Err(CpioError::DuplicateOrUnsortedPath);

    let suid_entry = CpioEntry {
        path: "init".to_owned(),
        mode: MODE_REG | MODE_SETUID | 0o755,
        uid: 0,
        gid: 0,
        mtime: 0,
        data: b"suid".to_vec(),
    };
    let symlink_entry = CpioEntry {
        path: "link".to_owned(),
        mode: MODE_SYMLINK | 0o777,
        uid: 0,
        gid: 0,
        mtime: 0,
        data: b"init".to_vec(),
    };
    let uid_entry = CpioEntry {
        path: "init".to_owned(),
        mode: MODE_REG | 0o555,
        uid: 1000,
        gid: 0,
        mtime: 0,
        data: b"uid".to_vec(),
    };
    let suid_symlink_and_nonzero_uid_rejected = encode_initrd_newc(&[suid_entry])
        == Err(CpioError::ForbiddenModeBits)
        && encode_initrd_newc(&[symlink_entry]) == Err(CpioError::ForbiddenFileType)
        && encode_initrd_newc(&[uid_entry]) == Err(CpioError::NonRootOwnership);

    let mut bad_pad = archive_a.clone();
    let first_name_pad_offset = CPIO_HEADER_BYTES + "etc".len() + 1;
    bad_pad[first_name_pad_offset] = 0xAA;
    let mut trailing = archive_a.clone();
    trailing.extend_from_slice(b"EXTRA");
    let padding_tamper_and_trailing_garbage_rejected = decode_and_verify_newc(&bad_pad)
        == Err(CpioError::NonZeroAlignmentPadding)
        && decode_and_verify_newc(&trailing) == Err(CpioError::TrailingGarbageAfterTrailer);

    let non_exec_init = vec![CpioEntry {
        path: "init".to_owned(),
        mode: MODE_REG | 0o444,
        uid: 0,
        gid: 0,
        mtime: 0,
        data: b"noexec".to_vec(),
    }];
    let non_exec_archive = encode_initrd_newc(&non_exec_init)?;
    let missing_init_executable_rejected =
        verify_mandrh_initrd(&non_exec_archive) == Err(CpioError::MissingExecutableInit);

    let all_passed = encode_decode_reproducible_ok
        && traversal_and_unsorted_rejected
        && suid_symlink_and_nonzero_uid_rejected
        && padding_tamper_and_trailing_garbage_rejected
        && missing_init_executable_rejected;

    Ok(InitrdCpioReport {
        encode_decode_reproducible_ok,
        traversal_and_unsorted_rejected,
        suid_symlink_and_nonzero_uid_rejected,
        padding_tamper_and_trailing_garbage_rejected,
        missing_init_executable_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_paths_and_entries_strictly() {
        for bad in [
            "",
            "/init",
            "etc/",
            "etc//conf",
            "etc/./conf",
            "etc/../init",
            "etc\\init",
            "TRAILER!!!",
            "bad\0name",
        ] {
            assert_eq!(validate_cpio_path(bad), Err(CpioError::InvalidPath));
        }

        let dir_with_data = CpioEntry {
            path: "etc".to_owned(),
            mode: MODE_DIR | 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            data: b"nope".to_vec(),
        };
        assert_eq!(
            validate_cpio_entry(&dir_with_data),
            Err(CpioError::DirectoryWithPayload)
        );

        let nonzero_mtime = CpioEntry {
            path: "init".to_owned(),
            mode: MODE_REG | 0o555,
            uid: 0,
            gid: 0,
            mtime: 1,
            data: b"x".to_vec(),
        };
        assert_eq!(
            validate_cpio_entry(&nonzero_mtime),
            Err(CpioError::NonZeroMtime)
        );

        let sgid = CpioEntry {
            path: "init".to_owned(),
            mode: MODE_REG | MODE_SETGID | 0o555,
            uid: 0,
            gid: 0,
            mtime: 0,
            data: b"x".to_vec(),
        };
        assert_eq!(
            validate_cpio_entry(&sgid),
            Err(CpioError::ForbiddenModeBits)
        );

        let world_write = CpioEntry {
            path: "init".to_owned(),
            mode: MODE_REG | 0o557,
            uid: 0,
            gid: 0,
            mtime: 0,
            data: b"x".to_vec(),
        };
        assert_eq!(
            validate_cpio_entry(&world_write),
            Err(CpioError::ForbiddenModeBits)
        );
    }

    #[test]
    fn rejects_corrupt_magic_hex_check_and_missing_trailer() -> Result<(), CpioError> {
        let entries = sample_entries();
        let archive = encode_initrd_newc(&entries)?;

        let mut bad_magic = archive.clone();
        bad_magic[5] = b'2';
        assert_eq!(
            decode_and_verify_newc(&bad_magic),
            Err(CpioError::InvalidMagic)
        );

        let mut bad_hex = archive.clone();
        bad_hex[10] = b'Z';
        assert_eq!(
            decode_and_verify_newc(&bad_hex),
            Err(CpioError::InvalidHexField)
        );

        let mut nonzero_check = archive.clone();
        nonzero_check[109] = b'1';
        assert_eq!(
            decode_and_verify_newc(&nonzero_check),
            Err(CpioError::NonZeroCheckField)
        );

        let truncated = &archive[..archive.len() - 124];
        assert_eq!(
            decode_and_verify_newc(truncated),
            Err(CpioError::MissingTrailer)
        );

        let mut duplicate = entries.clone();
        duplicate.insert(0, entries[0].clone());
        assert_eq!(
            encode_initrd_newc(&duplicate),
            Err(CpioError::DuplicateOrUnsortedPath)
        );
        Ok(())
    }

    #[test]
    fn conformance_suite_passes() -> Result<(), CpioError> {
        let report = run_initrd_cpio_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
