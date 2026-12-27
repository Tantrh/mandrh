//! Pure-Rust UEFI `PE32+` Unified Kernel Image (`.efi` UKI) assembler, security verifier,
//! and Microsoft PE/COFF Authenticode `SHA-256` digest calculator (`MN-1.3`).

use crate::sha256::Sha256;

/// DOS header magic bytes (`MZ`).
pub const DOS_MAGIC: u16 = 0x5A4D;

/// PE/COFF signature bytes (`PE\0\0`).
pub const PE_SIGNATURE: [u8; 4] = *b"PE\0\0";

/// `PE32+` (64-bit) optional header magic.
pub const PE32_PLUS_MAGIC: u16 = 0x020B;

/// UEFI application subsystem identifier (`IMAGE_SUBSYSTEM_EFI_APPLICATION`).
pub const IMAGE_SUBSYSTEM_EFI_APPLICATION: u16 = 10;

/// COFF machine type for `x86_64` (`AMD64`).
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

/// COFF machine type for `AArch64` (`ARM64`).
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

/// Standard virtual section alignment (`4 KiB`).
pub const PE_SECTION_ALIGNMENT: u32 = 4_096;

/// Standard raw file section alignment (`512 B`).
pub const PE_FILE_ALIGNMENT: u32 = 512;

/// Fixed byte width of a COFF section header.
pub const PE_SECTION_HEADER_BYTES: usize = 40;

/// Upper bound on section headers accepted by the UKI parser.
pub const MAX_PE_SECTIONS: usize = 16;

/// Section characteristic: executable memory.
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// Section characteristic: readable memory.
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;

/// Section characteristic: writable memory.
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const DOS_HEADER_BYTES: usize = 64;
const COFF_HEADER_BYTES: usize = 20;
const PE32_PLUS_OPT_HEADER_BYTES: usize = 240;
const CHECKSUM_OFFSET_IN_OPT: usize = 64;
const CERT_DIR_OFFSET_IN_OPT: usize = 144;
const NUM_RVA_OFFSET_IN_OPT: usize = 108;
const SUBSYSTEM_OFFSET_IN_OPT: usize = 68;
const SIZE_OF_HEADERS_OFFSET_IN_OPT: usize = 60;
const FILE_ALIGNMENT_OFFSET_IN_OPT: usize = 36;

const FORBIDDEN_CMDLINE_TOKENS: &[&str] = &[
    "init=/bin/sh",
    "init=/bin/bash",
    "rd.break",
    "systemd.debug_shell",
    "emergency",
    "single",
];

const MANDATORY_SECTIONS: &[&str] = &[".osrel", ".cmdline", ".uname", ".linux", ".initrd"];

/// Target UEFI CPU architecture for assembled UKI images.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeArch {
    X86_64,
    Arm64,
}

impl PeArch {
    const fn machine_id(self) -> u16 {
        match self {
            Self::X86_64 => IMAGE_FILE_MACHINE_AMD64,
            Self::Arm64 => IMAGE_FILE_MACHINE_ARM64,
        }
    }

    fn from_machine_id(id: u16) -> Result<Self, PeUkiError> {
        match id {
            IMAGE_FILE_MACHINE_AMD64 => Ok(Self::X86_64),
            IMAGE_FILE_MACHINE_ARM64 => Ok(Self::Arm64),
            _ => Err(PeUkiError::UnsupportedMachine),
        }
    }
}

/// Inputs used to assemble a hardened UEFI `PE32+` UKI image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UkiAssemblyInput {
    pub arch: PeArch,
    pub osrel: Vec<u8>,
    pub cmdline: Vec<u8>,
    pub uname: Vec<u8>,
    pub linux: Vec<u8>,
    pub initrd: Vec<u8>,
    pub pcrpkey: Option<Vec<u8>>,
}

/// Parsed metadata for one validated PE/COFF section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPeSection {
    pub name: String,
    pub raw_offset: usize,
    pub raw_size: usize,
    pub characteristics: u32,
}

/// Verified summary of a parsed UEFI `PE32+` UKI binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUkiPe {
    pub arch: PeArch,
    pub section_count: usize,
    pub sections: Vec<ParsedPeSection>,
    pub authenticode_sha256: [u8; 32],
}

/// Typed errors returned by PE32+ UKI assembly, parsing, verification, and Authenticode hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeUkiError {
    InvalidDosOrPeHeader,
    UnsupportedMachine,
    UnsupportedPeMagic,
    NotEfiApplication,
    InvalidSectionTable,
    SectionOverlapOrOutOfBounds,
    WritableExecutableSection,
    DuplicateSectionName,
    MissingMandatorySection(&'static str),
    InvalidOsRelease,
    ForbiddenCmdlineToken(&'static str),
    MissingReadOnlyRootFlag,
    InvalidCertificateTable,
}

fn align_up(value: usize, alignment: usize) -> Result<usize, PeUkiError> {
    if alignment == 0 {
        return Err(PeUkiError::InvalidSectionTable);
    }
    let rem = value % alignment;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(alignment - rem)
            .ok_or(PeUkiError::InvalidSectionTable)
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, PeUkiError> {
    let slice = bytes
        .get(off..off.saturating_add(2))
        .ok_or(PeUkiError::InvalidDosOrPeHeader)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, PeUkiError> {
    let slice = bytes
        .get(off..off.saturating_add(4))
        .ok_or(PeUkiError::InvalidDosOrPeHeader)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn validate_osrel(raw: &[u8]) -> Result<(), PeUkiError> {
    let text = std::str::from_utf8(raw).map_err(|_| PeUkiError::InvalidOsRelease)?;
    if !text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "ID=mandrh" || trimmed == "ID=\"mandrh\""
    }) {
        return Err(PeUkiError::InvalidOsRelease);
    }
    Ok(())
}

fn validate_cmdline(raw: &[u8]) -> Result<(), PeUkiError> {
    let text = std::str::from_utf8(raw).map_err(|_| PeUkiError::MissingReadOnlyRootFlag)?;
    for token in FORBIDDEN_CMDLINE_TOKENS {
        if text.split_whitespace().any(|word| word == *token) {
            return Err(PeUkiError::ForbiddenCmdlineToken(token));
        }
    }
    let has_ro = text.split_whitespace().any(|word| word == "ro");
    let has_verity = text.contains("verity") || text.contains("dm-mod.create=");
    if !has_ro || !has_verity {
        return Err(PeUkiError::MissingReadOnlyRootFlag);
    }
    Ok(())
}

fn decode_section_name(raw: &[u8]) -> Result<String, PeUkiError> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let name = std::str::from_utf8(&raw[..end]).map_err(|_| PeUkiError::InvalidSectionTable)?;
    if name.is_empty() {
        return Err(PeUkiError::InvalidSectionTable);
    }
    Ok(name.to_owned())
}

struct HeaderLayout {
    arch: PeArch,
    opt_off: usize,
    size_of_headers: usize,
    file_alignment: usize,
    sections: Vec<ParsedPeSection>,
    cert_offset: usize,
    cert_size: usize,
}

fn parse_headers(image: &[u8]) -> Result<HeaderLayout, PeUkiError> {
    if image.len() < DOS_HEADER_BYTES {
        return Err(PeUkiError::InvalidDosOrPeHeader);
    }
    if read_u16_le(image, 0)? != DOS_MAGIC {
        return Err(PeUkiError::InvalidDosOrPeHeader);
    }
    let pe_off =
        usize::try_from(read_u32_le(image, 60)?).map_err(|_| PeUkiError::InvalidDosOrPeHeader)?;
    let sig_end = pe_off
        .checked_add(4)
        .ok_or(PeUkiError::InvalidDosOrPeHeader)?;
    let sig = image
        .get(pe_off..sig_end)
        .ok_or(PeUkiError::InvalidDosOrPeHeader)?;
    if sig != PE_SIGNATURE {
        return Err(PeUkiError::InvalidDosOrPeHeader);
    }

    let coff_off = sig_end;
    let machine = read_u16_le(image, coff_off)?;
    let arch = PeArch::from_machine_id(machine)?;
    let num_sections = usize::from(read_u16_le(image, coff_off + 2)?);
    let size_of_opt = usize::from(read_u16_le(image, coff_off + 16)?);
    if num_sections == 0 || num_sections > MAX_PE_SECTIONS {
        return Err(PeUkiError::InvalidSectionTable);
    }

    let opt_off = coff_off
        .checked_add(COFF_HEADER_BYTES)
        .ok_or(PeUkiError::InvalidDosOrPeHeader)?;
    if size_of_opt < CERT_DIR_OFFSET_IN_OPT + 8 {
        return Err(PeUkiError::UnsupportedPeMagic);
    }
    let opt_end = opt_off
        .checked_add(size_of_opt)
        .ok_or(PeUkiError::InvalidDosOrPeHeader)?;
    if opt_end > image.len() {
        return Err(PeUkiError::InvalidDosOrPeHeader);
    }

    if read_u16_le(image, opt_off)? != PE32_PLUS_MAGIC {
        return Err(PeUkiError::UnsupportedPeMagic);
    }
    let file_alignment =
        usize::try_from(read_u32_le(image, opt_off + FILE_ALIGNMENT_OFFSET_IN_OPT)?)
            .map_err(|_| PeUkiError::InvalidSectionTable)?;
    if file_alignment == 0 || !file_alignment.is_power_of_two() {
        return Err(PeUkiError::InvalidSectionTable);
    }
    let size_of_headers =
        usize::try_from(read_u32_le(image, opt_off + SIZE_OF_HEADERS_OFFSET_IN_OPT)?)
            .map_err(|_| PeUkiError::InvalidDosOrPeHeader)?;
    let subsystem = read_u16_le(image, opt_off + SUBSYSTEM_OFFSET_IN_OPT)?;
    if subsystem != IMAGE_SUBSYSTEM_EFI_APPLICATION {
        return Err(PeUkiError::NotEfiApplication);
    }
    let num_rva = read_u32_le(image, opt_off + NUM_RVA_OFFSET_IN_OPT)?;
    if num_rva < 5 {
        return Err(PeUkiError::InvalidCertificateTable);
    }
    let cert_offset = usize::try_from(read_u32_le(image, opt_off + CERT_DIR_OFFSET_IN_OPT)?)
        .map_err(|_| PeUkiError::InvalidCertificateTable)?;
    let cert_size = usize::try_from(read_u32_le(image, opt_off + CERT_DIR_OFFSET_IN_OPT + 4)?)
        .map_err(|_| PeUkiError::InvalidCertificateTable)?;

    let sec_table_bytes = num_sections
        .checked_mul(PE_SECTION_HEADER_BYTES)
        .ok_or(PeUkiError::InvalidSectionTable)?;
    let sec_table_end = opt_end
        .checked_add(sec_table_bytes)
        .ok_or(PeUkiError::InvalidSectionTable)?;
    if sec_table_end > size_of_headers || size_of_headers > image.len() {
        return Err(PeUkiError::InvalidSectionTable);
    }

    if cert_size > 0 {
        let cert_end = cert_offset
            .checked_add(cert_size)
            .ok_or(PeUkiError::InvalidCertificateTable)?;
        if cert_offset < size_of_headers || cert_end != image.len() {
            return Err(PeUkiError::InvalidCertificateTable);
        }
    } else if cert_offset != 0 {
        return Err(PeUkiError::InvalidCertificateTable);
    }

    let signed_limit = image.len().saturating_sub(cert_size);
    let mut sections = Vec::with_capacity(num_sections);
    for idx in 0..num_sections {
        let off = opt_end + idx * PE_SECTION_HEADER_BYTES;
        let name = decode_section_name(&image[off..off + 8])?;
        if sections.iter().any(|s: &ParsedPeSection| s.name == name) {
            return Err(PeUkiError::DuplicateSectionName);
        }
        let raw_size = usize::try_from(read_u32_le(image, off + 16)?)
            .map_err(|_| PeUkiError::InvalidSectionTable)?;
        let raw_offset = usize::try_from(read_u32_le(image, off + 20)?)
            .map_err(|_| PeUkiError::InvalidSectionTable)?;
        let characteristics = read_u32_le(image, off + 36)?;
        if (characteristics & IMAGE_SCN_MEM_WRITE) != 0
            && (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0
        {
            return Err(PeUkiError::WritableExecutableSection);
        }
        if raw_size > 0 {
            if raw_offset < size_of_headers || raw_offset % file_alignment != 0 {
                return Err(PeUkiError::SectionOverlapOrOutOfBounds);
            }
            let end = raw_offset
                .checked_add(raw_size)
                .ok_or(PeUkiError::SectionOverlapOrOutOfBounds)?;
            if end > signed_limit {
                return Err(PeUkiError::SectionOverlapOrOutOfBounds);
            }
        }
        sections.push(ParsedPeSection {
            name,
            raw_offset,
            raw_size,
            characteristics,
        });
    }

    let mut ordered: Vec<(usize, usize)> = sections
        .iter()
        .filter(|s| s.raw_size > 0)
        .map(|s| (s.raw_offset, s.raw_offset + s.raw_size))
        .collect();
    ordered.sort_by_key(|pair| pair.0);
    for pair in ordered.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(PeUkiError::SectionOverlapOrOutOfBounds);
        }
    }

    Ok(HeaderLayout {
        arch,
        opt_off,
        size_of_headers,
        file_alignment,
        sections,
        cert_offset,
        cert_size,
    })
}

/// Computes the Microsoft PE/COFF Authenticode `SHA-256` digest, skipping `CheckSum`,
/// `DataDirectory[4]`, and any trailing signature table.
pub fn compute_authenticode_sha256(image: &[u8]) -> Result<[u8; 32], PeUkiError> {
    let layout = parse_headers(image)?;
    let _ = layout.file_alignment;
    let _ = layout.cert_offset;

    let mut hasher = Sha256::new();
    let checksum_off = layout.opt_off + CHECKSUM_OFFSET_IN_OPT;
    let cert_dir_off = layout.opt_off + CERT_DIR_OFFSET_IN_OPT;

    hasher.update(&image[0..checksum_off]);
    hasher.update(&image[checksum_off + 4..cert_dir_off]);
    hasher.update(&image[cert_dir_off + 8..layout.size_of_headers]);

    let mut ordered: Vec<(usize, usize)> = layout
        .sections
        .iter()
        .filter(|s| s.raw_size > 0)
        .map(|s| (s.raw_offset, s.raw_size))
        .collect();
    ordered.sort_by_key(|pair| pair.0);

    let mut sum_hashed = layout.size_of_headers;
    for (raw_off, raw_size) in ordered {
        hasher.update(&image[raw_off..raw_off + raw_size]);
        sum_hashed = sum_hashed
            .checked_add(raw_size)
            .ok_or(PeUkiError::SectionOverlapOrOutOfBounds)?;
    }

    let signed_end = image.len().saturating_sub(layout.cert_size);
    if sum_hashed < signed_end {
        hasher.update(&image[sum_hashed..signed_end]);
    }

    Ok(hasher.finalize())
}

/// Assembles a minimal, deterministic, W^X-clean UEFI `PE32+` UKI binary in pure Rust.
pub fn assemble_uki_pe(input: &UkiAssemblyInput) -> Result<Vec<u8>, PeUkiError> {
    validate_osrel(&input.osrel)?;
    validate_cmdline(&input.cmdline)?;
    if input.uname.is_empty() {
        return Err(PeUkiError::MissingMandatorySection(".uname"));
    }
    if input.linux.is_empty() {
        return Err(PeUkiError::MissingMandatorySection(".linux"));
    }
    if input.initrd.is_empty() {
        return Err(PeUkiError::MissingMandatorySection(".initrd"));
    }

    let mut specs: Vec<(&str, &[u8], u32)> = vec![
        (".osrel", &input.osrel, IMAGE_SCN_MEM_READ),
        (".cmdline", &input.cmdline, IMAGE_SCN_MEM_READ),
        (".uname", &input.uname, IMAGE_SCN_MEM_READ),
        (
            ".linux",
            &input.linux,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        (".initrd", &input.initrd, IMAGE_SCN_MEM_READ),
    ];
    if let Some(ref pcrpkey) = input.pcrpkey
        && !pcrpkey.is_empty()
    {
        specs.push((".pcrpkey", pcrpkey, IMAGE_SCN_MEM_READ));
    }

    let raw_hdr_end = DOS_HEADER_BYTES
        + 4
        + COFF_HEADER_BYTES
        + PE32_PLUS_OPT_HEADER_BYTES
        + specs.len() * PE_SECTION_HEADER_BYTES;
    let size_of_headers = align_up(raw_hdr_end, PE_FILE_ALIGNMENT as usize)?;

    struct SectionMeta<'a> {
        name: &'a str,
        data: &'a [u8],
        chars: u32,
        rva: usize,
        raw_off: usize,
        raw_size: usize,
    }

    let mut next_rva = align_up(size_of_headers, PE_SECTION_ALIGNMENT as usize)?;
    let mut next_raw = size_of_headers;
    let mut section_meta: Vec<SectionMeta<'_>> = Vec::with_capacity(specs.len());

    for (name, data, chars) in specs {
        let raw_size = align_up(data.len(), PE_FILE_ALIGNMENT as usize)?;
        let virt_size = data.len();
        section_meta.push(SectionMeta {
            name,
            data,
            chars,
            rva: next_rva,
            raw_off: next_raw,
            raw_size,
        });
        next_raw = next_raw
            .checked_add(raw_size)
            .ok_or(PeUkiError::InvalidSectionTable)?;
        next_rva = align_up(
            next_rva
                .checked_add(virt_size.max(1))
                .ok_or(PeUkiError::InvalidSectionTable)?,
            PE_SECTION_ALIGNMENT as usize,
        )?;
    }

    let mut image = vec![0u8; next_raw];
    image[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
    image[60..64].copy_from_slice(&(DOS_HEADER_BYTES as u32).to_le_bytes());

    let pe_off = DOS_HEADER_BYTES;
    image[pe_off..pe_off + 4].copy_from_slice(&PE_SIGNATURE);

    let coff_off = pe_off + 4;
    image[coff_off..coff_off + 2].copy_from_slice(&input.arch.machine_id().to_le_bytes());
    image[coff_off + 2..coff_off + 4].copy_from_slice(&(section_meta.len() as u16).to_le_bytes());
    image[coff_off + 16..coff_off + 18]
        .copy_from_slice(&(PE32_PLUS_OPT_HEADER_BYTES as u16).to_le_bytes());
    image[coff_off + 18..coff_off + 20].copy_from_slice(&0x0206u16.to_le_bytes());

    let opt_off = coff_off + COFF_HEADER_BYTES;
    image[opt_off..opt_off + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
    image[opt_off + 32..opt_off + 36].copy_from_slice(&PE_SECTION_ALIGNMENT.to_le_bytes());
    image[opt_off + 36..opt_off + 40].copy_from_slice(&PE_FILE_ALIGNMENT.to_le_bytes());
    image[opt_off + 56..opt_off + 60].copy_from_slice(&(next_rva as u32).to_le_bytes());
    image[opt_off + 60..opt_off + 64].copy_from_slice(&(size_of_headers as u32).to_le_bytes());
    image[opt_off + 68..opt_off + 70]
        .copy_from_slice(&IMAGE_SUBSYSTEM_EFI_APPLICATION.to_le_bytes());
    image[opt_off + 108..opt_off + 112].copy_from_slice(&16u32.to_le_bytes());

    let sec_hdr_base = opt_off + PE32_PLUS_OPT_HEADER_BYTES;
    for (idx, meta) in section_meta.iter().enumerate() {
        let off = sec_hdr_base + idx * PE_SECTION_HEADER_BYTES;
        let name_bytes = meta.name.as_bytes();
        let copy_len = name_bytes.len().min(8);
        image[off..off + copy_len].copy_from_slice(&name_bytes[..copy_len]);
        image[off + 8..off + 12].copy_from_slice(&(meta.data.len() as u32).to_le_bytes());
        image[off + 12..off + 16].copy_from_slice(&(meta.rva as u32).to_le_bytes());
        image[off + 16..off + 20].copy_from_slice(&(meta.raw_size as u32).to_le_bytes());
        image[off + 20..off + 24].copy_from_slice(&(meta.raw_off as u32).to_le_bytes());
        image[off + 36..off + 40].copy_from_slice(&meta.chars.to_le_bytes());
        image[meta.raw_off..meta.raw_off + meta.data.len()].copy_from_slice(meta.data);
    }

    Ok(image)
}

/// Parses and enforces W^X, section hygiene, mandatory UKI sections, `.osrel`, and `.cmdline`.
pub fn parse_and_verify_uki_pe(image: &[u8]) -> Result<ParsedUkiPe, PeUkiError> {
    let layout = parse_headers(image)?;
    for &required in MANDATORY_SECTIONS {
        let Some(sec) = layout.sections.iter().find(|s| s.name == required) else {
            return Err(PeUkiError::MissingMandatorySection(required));
        };
        if sec.raw_size == 0 {
            return Err(PeUkiError::MissingMandatorySection(required));
        }
    }

    let osrel_sec = layout
        .sections
        .iter()
        .find(|s| s.name == ".osrel")
        .ok_or(PeUkiError::MissingMandatorySection(".osrel"))?;
    let osrel_raw = &image[osrel_sec.raw_offset..osrel_sec.raw_offset + osrel_sec.raw_size];
    let osrel_end = osrel_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(osrel_raw.len());
    validate_osrel(&osrel_raw[..osrel_end])?;

    let cmdline_sec = layout
        .sections
        .iter()
        .find(|s| s.name == ".cmdline")
        .ok_or(PeUkiError::MissingMandatorySection(".cmdline"))?;
    let cmdline_raw = &image[cmdline_sec.raw_offset..cmdline_sec.raw_offset + cmdline_sec.raw_size];
    let cmdline_end = cmdline_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(cmdline_raw.len());
    validate_cmdline(&cmdline_raw[..cmdline_end])?;

    let authenticode_sha256 = compute_authenticode_sha256(image)?;
    Ok(ParsedUkiPe {
        arch: layout.arch,
        section_count: layout.sections.len(),
        sections: layout.sections,
        authenticode_sha256,
    })
}

/// Deterministic conformance report for pure-Rust UEFI `PE32+` UKI verification (`MN-1.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeUkiConformanceReport {
    pub assemble_and_verify_round_trip_ok: bool,
    pub authenticode_ignores_checksum_and_detects_tamper: bool,
    pub wx_section_rejected: bool,
    pub forbidden_debug_cmdline_rejected: bool,
    pub missing_mandatory_section_rejected: bool,
    pub all_passed: bool,
}

fn sample_uki_input(arch: PeArch) -> UkiAssemblyInput {
    UkiAssemblyInput {
        arch,
        osrel: b"NAME=Mandrh\nID=mandrh\nVERSION_ID=0.0.1\n".to_vec(),
        cmdline: b"ro console=ttyS0 dm-mod.create=verity,root,0,ro".to_vec(),
        uname: b"6.12.0-mandrh".to_vec(),
        linux: b"mandrh-stub-kernel-payload".to_vec(),
        initrd: b"mandrh-initramfs-pcr11-lock".to_vec(),
        pcrpkey: Some(b"mandrh-pcr-pubkey".to_vec()),
    }
}

/// Executes the deterministic pure-Rust `PE32+` UKI assembly and Authenticode conformance suite.
pub fn run_pe_uki_conformance() -> Result<PeUkiConformanceReport, PeUkiError> {
    let input = sample_uki_input(PeArch::Arm64);
    let image = assemble_uki_pe(&input)?;
    let parsed = parse_and_verify_uki_pe(&image)?;
    let assemble_and_verify_round_trip_ok =
        parsed.arch == PeArch::Arm64 && parsed.section_count == 6;

    let mut cksum_edited = image.clone();
    let checksum_off = DOS_HEADER_BYTES + 4 + COFF_HEADER_BYTES + CHECKSUM_OFFSET_IN_OPT;
    cksum_edited[checksum_off..checksum_off + 4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    let mut tampered = image.clone();
    let linux_sec = parsed
        .sections
        .iter()
        .find(|s| s.name == ".linux")
        .ok_or(PeUkiError::MissingMandatorySection(".linux"))?;
    tampered[linux_sec.raw_offset] ^= 0x01;
    let authenticode_ignores_checksum_and_detects_tamper =
        compute_authenticode_sha256(&cksum_edited)? == parsed.authenticode_sha256
            && compute_authenticode_sha256(&tampered)? != parsed.authenticode_sha256;

    let mut wx_img = image.clone();
    let sec_hdr_base = DOS_HEADER_BYTES + 4 + COFF_HEADER_BYTES + PE32_PLUS_OPT_HEADER_BYTES;
    let linux_idx = parsed
        .sections
        .iter()
        .position(|s| s.name == ".linux")
        .ok_or(PeUkiError::MissingMandatorySection(".linux"))?;
    let char_off = sec_hdr_base + linux_idx * PE_SECTION_HEADER_BYTES + 36;
    let wx_chars = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE;
    wx_img[char_off..char_off + 4].copy_from_slice(&wx_chars.to_le_bytes());
    let wx_section_rejected =
        parse_and_verify_uki_pe(&wx_img) == Err(PeUkiError::WritableExecutableSection);

    let mut bad_cmd = sample_uki_input(PeArch::X86_64);
    bad_cmd.cmdline = b"ro init=/bin/sh dm-mod.create=verity".to_vec();
    let forbidden_debug_cmdline_rejected = matches!(
        assemble_uki_pe(&bad_cmd),
        Err(PeUkiError::ForbiddenCmdlineToken("init=/bin/sh"))
    );

    let mut missing_initrd = image;
    let initrd_idx = parsed
        .sections
        .iter()
        .position(|s| s.name == ".initrd")
        .ok_or(PeUkiError::MissingMandatorySection(".initrd"))?;
    let name_off = sec_hdr_base + initrd_idx * PE_SECTION_HEADER_BYTES;
    missing_initrd[name_off..name_off + 8].copy_from_slice(b".other\0\0");
    let missing_mandatory_section_rejected = parse_and_verify_uki_pe(&missing_initrd)
        == Err(PeUkiError::MissingMandatorySection(".initrd"));

    let all_passed = assemble_and_verify_round_trip_ok
        && authenticode_ignores_checksum_and_detects_tamper
        && wx_section_rejected
        && forbidden_debug_cmdline_rejected
        && missing_mandatory_section_rejected;

    Ok(PeUkiConformanceReport {
        assemble_and_verify_round_trip_ok,
        authenticode_ignores_checksum_and_detects_tamper,
        wx_section_rejected,
        forbidden_debug_cmdline_rejected,
        missing_mandatory_section_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_x86_64_and_ignores_trailing_cert_table_in_authenticode() -> Result<(), PeUkiError>
    {
        let image = assemble_uki_pe(&sample_uki_input(PeArch::X86_64))?;
        let base_digest = compute_authenticode_sha256(&image)?;

        let mut signed = image.clone();
        let fake_sig = vec![0xA5u8; 64];
        let cert_off = signed.len() as u32;
        let cert_size = fake_sig.len() as u32;
        let cert_dir = DOS_HEADER_BYTES + 4 + COFF_HEADER_BYTES + CERT_DIR_OFFSET_IN_OPT;
        signed[cert_dir..cert_dir + 4].copy_from_slice(&cert_off.to_le_bytes());
        signed[cert_dir + 4..cert_dir + 8].copy_from_slice(&cert_size.to_le_bytes());
        signed.extend_from_slice(&fake_sig);

        assert_eq!(compute_authenticode_sha256(&signed)?, base_digest);
        let parsed = parse_and_verify_uki_pe(&signed)?;
        assert_eq!(parsed.arch, PeArch::X86_64);
        assert_eq!(parsed.authenticode_sha256, base_digest);
        Ok(())
    }

    #[test]
    fn rejects_overlapping_sections_bad_osrel_and_rd_break() -> Result<(), PeUkiError> {
        let mut bad_os = sample_uki_input(PeArch::X86_64);
        bad_os.osrel = b"ID=ubuntu\n".to_vec();
        assert_eq!(assemble_uki_pe(&bad_os), Err(PeUkiError::InvalidOsRelease));

        let mut bad_break = sample_uki_input(PeArch::X86_64);
        bad_break.cmdline = b"ro rd.break verity=1".to_vec();
        assert_eq!(
            assemble_uki_pe(&bad_break),
            Err(PeUkiError::ForbiddenCmdlineToken("rd.break"))
        );

        let mut overlap = assemble_uki_pe(&sample_uki_input(PeArch::X86_64))?;
        let sec_hdr_base = DOS_HEADER_BYTES + 4 + COFF_HEADER_BYTES + PE32_PLUS_OPT_HEADER_BYTES;
        let s0_raw = read_u32_le(&overlap, sec_hdr_base + 20)?;
        overlap[sec_hdr_base + PE_SECTION_HEADER_BYTES + 20
            ..sec_hdr_base + PE_SECTION_HEADER_BYTES + 24]
            .copy_from_slice(&s0_raw.to_le_bytes());
        assert_eq!(
            parse_and_verify_uki_pe(&overlap),
            Err(PeUkiError::SectionOverlapOrOutOfBounds)
        );
        Ok(())
    }

    #[test]
    fn pe_uki_conformance_passes() -> Result<(), PeUkiError> {
        let report = run_pe_uki_conformance()?;
        assert!(report.all_passed);
        assert!(report.assemble_and_verify_round_trip_ok);
        assert!(report.authenticode_ignores_checksum_and_detects_tamper);
        assert!(report.wx_section_rejected);
        assert!(report.forbidden_debug_cmdline_rejected);
        assert!(report.missing_mandatory_section_rejected);
        Ok(())
    }
}
