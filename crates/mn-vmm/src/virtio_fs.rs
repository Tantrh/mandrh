//! VirtIO 1.2 `virtio-fs` (`FUSE`) capability-gated host share jail (`MN-0`).

use std::collections::BTreeMap;

/// VirtIO 1.2 device ID for `virtio-fs`.
pub const VIRTIO_FS_DEVICE_ID: u16 = 26;

/// Fixed byte width of `struct fuse_in_header`.
pub const FUSE_IN_HEADER_BYTES: usize = 40;

/// Wire magic bytes identifying a serialized `FsHeader`.
pub const FS_WIRE_MAGIC: [u8; 4] = *b"MNFS";

/// Wire format version for `FsHeader`.
pub const FS_WIRE_VERSION: u16 = 1;

/// Fixed byte width of an encoded `FsHeader`.
pub const FS_HEADER_BYTES: usize = 24;

/// Canonical FUSE root directory inode number.
pub const FUSE_ROOT_INODE: u64 = 1;

/// Maximum inodes tracked inside a single jailed share.
pub const MAX_FS_INODES: usize = 64;

/// Maximum UTF-8 byte length for a single filename component.
pub const MAX_FS_NAME_BYTES: usize = 255;

/// Maximum byte width permitted for one `FUSE_READ` or `FUSE_WRITE` request.
pub const MAX_FS_IO_BYTES: usize = 4_096;

/// FUSE opcodes supported or explicitly blocked by [`VirtioFsDevice`].
pub const FUSE_LOOKUP: u32 = 1;
pub const FUSE_GETATTR: u32 = 3;
pub const FUSE_SYMLINK: u32 = 6;
pub const FUSE_MKNOD: u32 = 8;
pub const FUSE_UNLINK: u32 = 10;
pub const FUSE_RENAME: u32 = 12;
pub const FUSE_OPEN: u32 = 14;
pub const FUSE_READ: u32 = 15;
pub const FUSE_WRITE: u32 = 16;
pub const FUSE_INIT: u32 = 26;
pub const FUSE_CREATE: u32 = 35;

/// Canonical `40`-byte `struct fuse_in_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseInHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
}

impl FuseInHeader {
    /// Encodes the FUSE input header into little-endian wire bytes with zero padding.
    pub const fn encode(&self) -> [u8; FUSE_IN_HEADER_BYTES] {
        let len = self.len.to_le_bytes();
        let op = self.opcode.to_le_bytes();
        let uniq = self.unique.to_le_bytes();
        let node = self.nodeid.to_le_bytes();
        let uid = self.uid.to_le_bytes();
        let gid = self.gid.to_le_bytes();
        let pid = self.pid.to_le_bytes();
        [
            len[0], len[1], len[2], len[3], op[0], op[1], op[2], op[3], uniq[0], uniq[1], uniq[2],
            uniq[3], uniq[4], uniq[5], uniq[6], uniq[7], node[0], node[1], node[2], node[3],
            node[4], node[5], node[6], node[7], uid[0], uid[1], uid[2], uid[3], gid[0], gid[1],
            gid[2], gid[3], pid[0], pid[1], pid[2], pid[3], 0, 0, 0, 0,
        ]
    }

    /// Decodes a canonical `40`-byte `fuse_in_header`, rejecting non-zero padding.
    pub fn decode(bytes: &[u8]) -> Result<Self, VirtioFsError> {
        if bytes.len() != FUSE_IN_HEADER_BYTES {
            return Err(VirtioFsError::InvalidFuseHeader);
        }
        if bytes[36..40] != [0, 0, 0, 0] {
            return Err(VirtioFsError::InvalidFuseHeader);
        }
        let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let opcode = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let unique = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let nodeid = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let uid = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let gid = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let pid = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if (len as usize) < FUSE_IN_HEADER_BYTES || unique == 0 {
            return Err(VirtioFsError::InvalidFuseHeader);
        }
        Ok(Self {
            len,
            opcode,
            unique,
            nodeid,
            uid,
            gid,
            pid,
        })
    }
}

/// Canonical `24`-byte `MNFS` snapshot header summarizing share state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsHeader {
    pub active_inodes: u16,
    pub read_only: bool,
    pub total_ops: u32,
    pub vmgenid_epoch: u64,
}

impl FsHeader {
    /// Encodes the header into canonical little-endian wire bytes.
    pub const fn encode(&self) -> [u8; FS_HEADER_BYTES] {
        let ver = FS_WIRE_VERSION.to_le_bytes();
        let ro = if self.read_only { 1u8 } else { 0u8 };
        let inodes = self.active_inodes.to_le_bytes();
        let ops = self.total_ops.to_le_bytes();
        let epoch = self.vmgenid_epoch.to_le_bytes();
        [
            FS_WIRE_MAGIC[0],
            FS_WIRE_MAGIC[1],
            FS_WIRE_MAGIC[2],
            FS_WIRE_MAGIC[3],
            ver[0],
            ver[1],
            ro,
            0,
            inodes[0],
            inodes[1],
            0,
            0,
            ops[0],
            ops[1],
            ops[2],
            ops[3],
            epoch[0],
            epoch[1],
            epoch[2],
            epoch[3],
            epoch[4],
            epoch[5],
            epoch[6],
            epoch[7],
        ]
    }

    /// Decodes a canonical `24`-byte `MNFS` header with strict field validation.
    pub fn decode(bytes: &[u8]) -> Result<Self, VirtioFsError> {
        if bytes.len() != FS_HEADER_BYTES || bytes[0..4] != FS_WIRE_MAGIC {
            return Err(VirtioFsError::InvalidHeader);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != FS_WIRE_VERSION
            || bytes[6] > 1
            || bytes[7] != 0
            || bytes[10] != 0
            || bytes[11] != 0
        {
            return Err(VirtioFsError::InvalidHeader);
        }
        let active_inodes = u16::from_le_bytes([bytes[8], bytes[9]]);
        if active_inodes == 0 || usize::from(active_inodes) > MAX_FS_INODES {
            return Err(VirtioFsError::InvalidHeader);
        }
        let total_ops = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let vmgenid_epoch = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        Ok(Self {
            active_inodes,
            read_only: bytes[6] == 1,
            total_ops,
            vmgenid_epoch,
        })
    }
}

/// Typed errors emitted by [`VirtioFsDevice`] and its wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioFsError {
    InvalidConfig,
    InvalidHeader,
    InvalidFuseHeader,
    NotInitialized,
    StaleEpoch,
    VmGenIdNotAdvanced,
    DuplicateRequestId,
    PathTraversalBlocked,
    ForbiddenOpcode,
    ReadOnlyMount,
    UnknownInode,
    DuplicateEntry,
    InodeTableFull,
    DirtyBudgetExceeded,
    FrameTooLarge,
    OffsetOutOfBounds,
}

#[derive(Debug, Clone)]
struct FsNode {
    is_dir: bool,
    data: Vec<u8>,
}

/// Jailed VirtIO 1.2 `virtio-fs` share controller enforcing traversal, CoW, and epoch guards.
#[derive(Debug, Clone)]
pub struct VirtioFsDevice {
    tag: String,
    read_only: bool,
    initialized: bool,
    max_dirty_bytes: u64,
    dirty_bytes: u64,
    vmgenid_epoch: u64,
    last_unique: u64,
    next_inode: u64,
    total_ops: u32,
    inodes: BTreeMap<u64, FsNode>,
    root_entries: BTreeMap<String, u64>,
}

fn is_valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_FS_NAME_BYTES || name == "." || name == ".." {
        return false;
    }
    for ch in name.chars() {
        let is_bidi = matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        );
        if ch == '/' || ch == '\\' || ch == '\0' || ch.is_control() || is_bidi {
            return false;
        }
    }
    true
}

impl VirtioFsDevice {
    /// Creates a new jailed share pinned to `initial_epoch`.
    pub fn new(
        tag: &str,
        read_only: bool,
        max_dirty_bytes: u64,
        initial_epoch: u64,
    ) -> Result<Self, VirtioFsError> {
        if tag.is_empty() || tag.len() > 36 || !tag.is_ascii() || tag.chars().any(char::is_control)
        {
            return Err(VirtioFsError::InvalidConfig);
        }
        if !read_only && max_dirty_bytes == 0 {
            return Err(VirtioFsError::InvalidConfig);
        }
        let mut inodes = BTreeMap::new();
        inodes.insert(
            FUSE_ROOT_INODE,
            FsNode {
                is_dir: true,
                data: Vec::new(),
            },
        );
        Ok(Self {
            tag: tag.to_owned(),
            read_only,
            initialized: false,
            max_dirty_bytes,
            dirty_bytes: 0,
            vmgenid_epoch: initial_epoch,
            last_unique: 0,
            next_inode: FUSE_ROOT_INODE + 1,
            total_ops: 0,
            inodes,
            root_entries: BTreeMap::new(),
        })
    }

    /// Returns the configured VirtIO 1.2 share mount tag.
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Seeds a base file on the host side before guest operations execute.
    pub fn seed_file(&mut self, name: &str, data: &[u8]) -> Result<u64, VirtioFsError> {
        if !is_valid_name(name) {
            return Err(VirtioFsError::PathTraversalBlocked);
        }
        if self.root_entries.contains_key(name) {
            return Err(VirtioFsError::DuplicateEntry);
        }
        if self.inodes.len() >= MAX_FS_INODES {
            return Err(VirtioFsError::InodeTableFull);
        }
        let ino = self.next_inode;
        self.next_inode = self.next_inode.saturating_add(1);
        self.inodes.insert(
            ino,
            FsNode {
                is_dir: false,
                data: data.to_vec(),
            },
        );
        self.root_entries.insert(name.to_owned(), ino);
        Ok(ino)
    }

    /// Performs the mandatory `FUSE_INIT` handshake for the current `VMGenID` epoch.
    pub fn init(&mut self, hdr: &FuseInHeader, epoch: u64) -> Result<(), VirtioFsError> {
        if epoch != self.vmgenid_epoch {
            return Err(VirtioFsError::StaleEpoch);
        }
        if hdr.opcode != FUSE_INIT {
            return Err(VirtioFsError::ForbiddenOpcode);
        }
        if hdr.unique == 0 || hdr.unique <= self.last_unique {
            return Err(VirtioFsError::DuplicateRequestId);
        }
        self.last_unique = hdr.unique;
        self.initialized = true;
        self.total_ops = self.total_ops.saturating_add(1);
        Ok(())
    }

    /// Validates initialization, epoch freshness, request uniqueness, opcode policy, and RO mode.
    pub fn dispatch_opcode_guard(
        &mut self,
        hdr: &FuseInHeader,
        epoch: u64,
    ) -> Result<(), VirtioFsError> {
        if epoch != self.vmgenid_epoch {
            return Err(VirtioFsError::StaleEpoch);
        }
        if !self.initialized {
            return Err(VirtioFsError::NotInitialized);
        }
        if hdr.unique == 0 || hdr.unique <= self.last_unique {
            return Err(VirtioFsError::DuplicateRequestId);
        }
        if matches!(hdr.opcode, FUSE_SYMLINK | FUSE_MKNOD) {
            return Err(VirtioFsError::ForbiddenOpcode);
        }
        if self.read_only
            && matches!(
                hdr.opcode,
                FUSE_WRITE | FUSE_CREATE | FUSE_UNLINK | FUSE_RENAME
            )
        {
            return Err(VirtioFsError::ReadOnlyMount);
        }
        self.last_unique = hdr.unique;
        self.total_ops = self.total_ops.saturating_add(1);
        Ok(())
    }

    /// Resolves a single-segment filename directly under the root directory.
    pub fn lookup(
        &mut self,
        hdr: &FuseInHeader,
        epoch: u64,
        name: &str,
    ) -> Result<u64, VirtioFsError> {
        if hdr.opcode != FUSE_LOOKUP {
            return Err(VirtioFsError::ForbiddenOpcode);
        }
        self.dispatch_opcode_guard(hdr, epoch)?;
        if hdr.nodeid != FUSE_ROOT_INODE {
            return Err(VirtioFsError::UnknownInode);
        }
        if !is_valid_name(name) {
            return Err(VirtioFsError::PathTraversalBlocked);
        }
        self.root_entries
            .get(name)
            .copied()
            .ok_or(VirtioFsError::UnknownInode)
    }

    /// Reads up to `MAX_FS_IO_BYTES` from a regular file inode.
    pub fn read(
        &mut self,
        hdr: &FuseInHeader,
        epoch: u64,
        offset: usize,
        size: usize,
    ) -> Result<Vec<u8>, VirtioFsError> {
        if hdr.opcode != FUSE_READ {
            return Err(VirtioFsError::ForbiddenOpcode);
        }
        if size > MAX_FS_IO_BYTES {
            return Err(VirtioFsError::FrameTooLarge);
        }
        self.dispatch_opcode_guard(hdr, epoch)?;
        let Some(node) = self.inodes.get(&hdr.nodeid) else {
            return Err(VirtioFsError::UnknownInode);
        };
        if node.is_dir || offset > node.data.len() {
            return Err(VirtioFsError::OffsetOutOfBounds);
        }
        let end = offset.saturating_add(size).min(node.data.len());
        Ok(node.data[offset..end].to_vec())
    }

    /// Creates a new regular file in a writable jailed share.
    pub fn create_file(
        &mut self,
        hdr: &FuseInHeader,
        epoch: u64,
        name: &str,
    ) -> Result<u64, VirtioFsError> {
        if hdr.opcode != FUSE_CREATE {
            return Err(VirtioFsError::ForbiddenOpcode);
        }
        self.dispatch_opcode_guard(hdr, epoch)?;
        if hdr.nodeid != FUSE_ROOT_INODE {
            return Err(VirtioFsError::UnknownInode);
        }
        if !is_valid_name(name) {
            return Err(VirtioFsError::PathTraversalBlocked);
        }
        if self.root_entries.contains_key(name) {
            return Err(VirtioFsError::DuplicateEntry);
        }
        if self.inodes.len() >= MAX_FS_INODES {
            return Err(VirtioFsError::InodeTableFull);
        }
        let ino = self.next_inode;
        self.next_inode = self.next_inode.saturating_add(1);
        self.inodes.insert(
            ino,
            FsNode {
                is_dir: false,
                data: Vec::new(),
            },
        );
        self.root_entries.insert(name.to_owned(), ino);
        Ok(ino)
    }

    /// Writes bytes to a regular file in a writable share under the CoW dirty budget.
    pub fn write(
        &mut self,
        hdr: &FuseInHeader,
        epoch: u64,
        offset: usize,
        data: &[u8],
    ) -> Result<usize, VirtioFsError> {
        if hdr.opcode != FUSE_WRITE {
            return Err(VirtioFsError::ForbiddenOpcode);
        }
        if data.len() > MAX_FS_IO_BYTES {
            return Err(VirtioFsError::FrameTooLarge);
        }
        self.dispatch_opcode_guard(hdr, epoch)?;
        let Some(node) = self.inodes.get_mut(&hdr.nodeid) else {
            return Err(VirtioFsError::UnknownInode);
        };
        if node.is_dir {
            return Err(VirtioFsError::OffsetOutOfBounds);
        }
        let end = offset
            .checked_add(data.len())
            .ok_or(VirtioFsError::OffsetOutOfBounds)?;
        if end > MAX_FS_IO_BYTES {
            return Err(VirtioFsError::FrameTooLarge);
        }
        if data.is_empty() {
            return Ok(0);
        }
        // Charge the payload and any gap that resize fills before the payload.
        let gap = offset.saturating_sub(node.data.len());
        let next_dirty = self
            .dirty_bytes
            .checked_add(gap as u64)
            .and_then(|total| total.checked_add(data.len() as u64))
            .ok_or(VirtioFsError::DirtyBudgetExceeded)?;
        if next_dirty > self.max_dirty_bytes {
            return Err(VirtioFsError::DirtyBudgetExceeded);
        }
        if end > node.data.len() {
            node.data.resize(end, 0);
        }
        node.data[offset..end].copy_from_slice(data);
        self.dirty_bytes = next_dirty;
        Ok(data.len())
    }

    /// Removes a regular file entry from the root directory on a writable share.
    pub fn unlink(
        &mut self,
        hdr: &FuseInHeader,
        epoch: u64,
        name: &str,
    ) -> Result<(), VirtioFsError> {
        if hdr.opcode != FUSE_UNLINK {
            return Err(VirtioFsError::ForbiddenOpcode);
        }
        self.dispatch_opcode_guard(hdr, epoch)?;
        if hdr.nodeid != FUSE_ROOT_INODE {
            return Err(VirtioFsError::UnknownInode);
        }
        if !is_valid_name(name) {
            return Err(VirtioFsError::PathTraversalBlocked);
        }
        let Some(ino) = self.root_entries.remove(name) else {
            return Err(VirtioFsError::UnknownInode);
        };
        if ino != FUSE_ROOT_INODE {
            let _ = self.inodes.remove(&ino);
        }
        Ok(())
    }

    /// Advances the `VMGenID` epoch monotonically.
    pub fn advance_vmgenid(&mut self, next_epoch: u64) -> Result<(), VirtioFsError> {
        if next_epoch <= self.vmgenid_epoch {
            return Err(VirtioFsError::VmGenIdNotAdvanced);
        }
        self.vmgenid_epoch = next_epoch;
        Ok(())
    }

    /// Returns a summary wire header representing the current share state.
    pub fn header(&self) -> FsHeader {
        FsHeader {
            active_inodes: self.inodes.len() as u16,
            read_only: self.read_only,
            total_ops: self.total_ops,
            vmgenid_epoch: self.vmgenid_epoch,
        }
    }

    /// Encodes the current share summary header into canonical wire bytes.
    pub fn encode_header(&self) -> [u8; FS_HEADER_BYTES] {
        self.header().encode()
    }
}

/// Conformance report emitted by `mn fs-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioFsReport {
    pub fuse_header_codec_and_lookup_read_ok: bool,
    pub traversal_symlink_and_mknod_blocked: bool,
    pub read_only_mount_blocks_all_mutations: bool,
    pub writable_cow_enforces_dirty_budget_and_unlink_ok: bool,
    pub vmgenid_replay_and_header_codec_ok: bool,
    pub all_passed: bool,
}

const fn fuse_hdr(opcode: u32, unique: u64, nodeid: u64) -> FuseInHeader {
    FuseInHeader {
        len: FUSE_IN_HEADER_BYTES as u32,
        opcode,
        unique,
        nodeid,
        uid: 0,
        gid: 0,
        pid: 100,
    }
}

/// Executes the deterministic VirtIO 1.2 `virtio-fs` conformance suite.
pub fn run_virtio_fs_conformance() -> Result<VirtioFsReport, VirtioFsError> {
    let init_h = fuse_hdr(FUSE_INIT, 1, FUSE_ROOT_INODE);
    let init_wire = init_h.encode();
    let init_dec = FuseInHeader::decode(&init_wire)?;

    let mut ro = VirtioFsDevice::new("mandrh-ro", true, 0, 1)?;
    let _ = ro.seed_file("policy.yaml", b"mode: sealed\n")?;
    ro.init(&init_dec, 1)?;
    let ino = ro.lookup(&fuse_hdr(FUSE_LOOKUP, 2, FUSE_ROOT_INODE), 1, "policy.yaml")?;
    let body = ro.read(&fuse_hdr(FUSE_READ, 3, ino), 1, 0, 64)?;
    let fuse_header_codec_and_lookup_read_ok = init_dec == init_h && body == b"mode: sealed\n";

    let trav = ro.lookup(&fuse_hdr(FUSE_LOOKUP, 4, FUSE_ROOT_INODE), 1, "../etc");
    let sym = ro.dispatch_opcode_guard(&fuse_hdr(FUSE_SYMLINK, 5, FUSE_ROOT_INODE), 1);
    let mkn = ro.dispatch_opcode_guard(&fuse_hdr(FUSE_MKNOD, 6, FUSE_ROOT_INODE), 1);
    let traversal_symlink_and_mknod_blocked = trav == Err(VirtioFsError::PathTraversalBlocked)
        && sym == Err(VirtioFsError::ForbiddenOpcode)
        && mkn == Err(VirtioFsError::ForbiddenOpcode);

    let ro_write = ro.write(&fuse_hdr(FUSE_WRITE, 7, ino), 1, 0, b"nope");
    let ro_create = ro.create_file(&fuse_hdr(FUSE_CREATE, 8, FUSE_ROOT_INODE), 1, "x");
    let ro_unlink = ro.unlink(&fuse_hdr(FUSE_UNLINK, 9, FUSE_ROOT_INODE), 1, "policy.yaml");
    let read_only_mount_blocks_all_mutations = ro_write == Err(VirtioFsError::ReadOnlyMount)
        && ro_create == Err(VirtioFsError::ReadOnlyMount)
        && ro_unlink == Err(VirtioFsError::ReadOnlyMount);

    let mut rw = VirtioFsDevice::new("mandrh-cow", false, 8, 1)?;
    rw.init(&fuse_hdr(FUSE_INIT, 1, FUSE_ROOT_INODE), 1)?;
    let c_ino = rw.create_file(&fuse_hdr(FUSE_CREATE, 2, FUSE_ROOT_INODE), 1, "tmp.txt")?;
    let w1 = rw.write(&fuse_hdr(FUSE_WRITE, 3, c_ino), 1, 0, b"12345")?;
    let w_over = rw.write(&fuse_hdr(FUSE_WRITE, 4, c_ino), 1, 5, b"6789");
    rw.unlink(&fuse_hdr(FUSE_UNLINK, 5, FUSE_ROOT_INODE), 1, "tmp.txt")?;
    let writable_cow_enforces_dirty_budget_and_unlink_ok = w1 == 5
        && w_over == Err(VirtioFsError::DirtyBudgetExceeded)
        && rw.lookup(&fuse_hdr(FUSE_LOOKUP, 6, FUSE_ROOT_INODE), 1, "tmp.txt")
            == Err(VirtioFsError::UnknownInode);

    let replay = rw.lookup(&fuse_hdr(FUSE_LOOKUP, 5, FUSE_ROOT_INODE), 1, "tmp.txt");
    rw.advance_vmgenid(2)?;
    let stale = rw.lookup(&fuse_hdr(FUSE_LOOKUP, 7, FUSE_ROOT_INODE), 1, "tmp.txt");
    let hdr_wire = rw.encode_header();
    let hdr_dec = FsHeader::decode(&hdr_wire)?;
    let vmgenid_replay_and_header_codec_ok = replay == Err(VirtioFsError::DuplicateRequestId)
        && stale == Err(VirtioFsError::StaleEpoch)
        && rw.advance_vmgenid(2) == Err(VirtioFsError::VmGenIdNotAdvanced)
        && hdr_dec.vmgenid_epoch == 2
        && !hdr_dec.read_only
        && hdr_dec.active_inodes == 1;

    let all_passed = fuse_header_codec_and_lookup_read_ok
        && traversal_symlink_and_mknod_blocked
        && read_only_mount_blocks_all_mutations
        && writable_cow_enforces_dirty_budget_and_unlink_ok
        && vmgenid_replay_and_header_codec_ok;

    Ok(VirtioFsReport {
        fuse_header_codec_and_lookup_read_ok,
        traversal_symlink_and_mknod_blocked,
        read_only_mount_blocks_all_mutations,
        writable_cow_enforces_dirty_budget_and_unlink_ok,
        vmgenid_replay_and_header_codec_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuse_header_codec_rejects_padding_bad_len_and_zero_unique() {
        let h = fuse_hdr(FUSE_LOOKUP, 9, FUSE_ROOT_INODE);
        let wire = h.encode();
        assert_eq!(FuseInHeader::decode(&wire), Ok(h));
        assert_eq!(
            FuseInHeader::decode(&wire[..39]),
            Err(VirtioFsError::InvalidFuseHeader)
        );
        let mut bad_pad = wire;
        bad_pad[39] = 1;
        assert_eq!(
            FuseInHeader::decode(&bad_pad),
            Err(VirtioFsError::InvalidFuseHeader)
        );
        let bad_u = fuse_hdr(FUSE_LOOKUP, 0, FUSE_ROOT_INODE).encode();
        assert_eq!(
            FuseInHeader::decode(&bad_u),
            Err(VirtioFsError::InvalidFuseHeader)
        );
    }

    #[test]
    fn traversal_bidi_symlink_and_mknod_are_blocked() -> Result<(), VirtioFsError> {
        let mut dev = VirtioFsDevice::new("ro-share", true, 0, 1)?;
        dev.init(&fuse_hdr(FUSE_INIT, 1, FUSE_ROOT_INODE), 1)?;
        for (idx, bad_name) in ["..", ".", "a/b", "a\\b", "x\u{202E}y", "a\0b"]
            .iter()
            .enumerate()
        {
            assert_eq!(
                dev.lookup(
                    &fuse_hdr(FUSE_LOOKUP, 10 + idx as u64, FUSE_ROOT_INODE),
                    1,
                    bad_name
                ),
                Err(VirtioFsError::PathTraversalBlocked)
            );
        }
        assert_eq!(
            dev.dispatch_opcode_guard(&fuse_hdr(FUSE_SYMLINK, 30, FUSE_ROOT_INODE), 1),
            Err(VirtioFsError::ForbiddenOpcode)
        );
        assert_eq!(
            dev.dispatch_opcode_guard(&fuse_hdr(FUSE_MKNOD, 31, FUSE_ROOT_INODE), 1),
            Err(VirtioFsError::ForbiddenOpcode)
        );
        Ok(())
    }

    #[test]
    fn read_only_mount_blocks_all_mutations() -> Result<(), VirtioFsError> {
        let mut dev = VirtioFsDevice::new("ro-share", true, 0, 1)?;
        let ino = dev.seed_file("readme.md", b"hello")?;
        dev.init(&fuse_hdr(FUSE_INIT, 1, FUSE_ROOT_INODE), 1)?;
        assert_eq!(
            dev.write(&fuse_hdr(FUSE_WRITE, 2, ino), 1, 0, b"x"),
            Err(VirtioFsError::ReadOnlyMount)
        );
        assert_eq!(
            dev.create_file(&fuse_hdr(FUSE_CREATE, 3, FUSE_ROOT_INODE), 1, "new"),
            Err(VirtioFsError::ReadOnlyMount)
        );
        assert_eq!(
            dev.unlink(&fuse_hdr(FUSE_UNLINK, 4, FUSE_ROOT_INODE), 1, "readme.md"),
            Err(VirtioFsError::ReadOnlyMount)
        );
        Ok(())
    }

    #[test]
    fn writable_share_enforces_dirty_budget_and_unlink() -> Result<(), VirtioFsError> {
        let mut dev = VirtioFsDevice::new("rw-share", false, 6, 1)?;
        dev.init(&fuse_hdr(FUSE_INIT, 1, FUSE_ROOT_INODE), 1)?;
        let ino = dev.create_file(&fuse_hdr(FUSE_CREATE, 2, FUSE_ROOT_INODE), 1, "log.txt")?;
        assert_eq!(dev.write(&fuse_hdr(FUSE_WRITE, 3, ino), 1, 0, b"abcd")?, 4);
        assert_eq!(
            dev.write(&fuse_hdr(FUSE_WRITE, 4, ino), 1, 4, b"efg"),
            Err(VirtioFsError::DirtyBudgetExceeded)
        );
        assert_eq!(dev.read(&fuse_hdr(FUSE_READ, 5, ino), 1, 0, 10)?, b"abcd");
        dev.unlink(&fuse_hdr(FUSE_UNLINK, 6, FUSE_ROOT_INODE), 1, "log.txt")?;
        assert_eq!(
            dev.read(&fuse_hdr(FUSE_READ, 7, ino), 1, 0, 10),
            Err(VirtioFsError::UnknownInode)
        );
        Ok(())
    }

    #[test]
    fn empty_write_validates_request_without_extending_file() -> Result<(), VirtioFsError> {
        let mut dev = VirtioFsDevice::new("rw-share", false, 4, 1)?;
        let ino = dev.seed_file("log", b"")?;
        dev.init(&fuse_hdr(FUSE_INIT, 1, FUSE_ROOT_INODE), 1)?;
        let write = fuse_hdr(FUSE_WRITE, 2, ino);
        assert_eq!(dev.write(&write, 1, 32, b"")?, 0);
        assert_eq!(
            dev.write(&write, 1, 32, b""),
            Err(VirtioFsError::DuplicateRequestId)
        );
        assert!(dev.read(&fuse_hdr(FUSE_READ, 3, ino), 1, 0, 64)?.is_empty());
        assert_eq!(dev.dirty_bytes, 0);
        assert_eq!(
            dev.write(&fuse_hdr(FUSE_WRITE, 4, FUSE_ROOT_INODE), 1, 0, b""),
            Err(VirtioFsError::OffsetOutOfBounds)
        );
        Ok(())
    }

    #[test]
    fn sparse_write_charges_gap_and_preserves_budget_on_failure() -> Result<(), VirtioFsError> {
        let mut dev = VirtioFsDevice::new("rw-share", false, 4, 1)?;
        let ino = dev.seed_file("log", b"")?;
        dev.init(&fuse_hdr(FUSE_INIT, 1, FUSE_ROOT_INODE), 1)?;
        assert_eq!(
            dev.write(&fuse_hdr(FUSE_WRITE, 2, ino), 1, 4, b"A"),
            Err(VirtioFsError::DirtyBudgetExceeded)
        );
        assert!(dev.read(&fuse_hdr(FUSE_READ, 3, ino), 1, 0, 64)?.is_empty());
        assert_eq!(dev.write(&fuse_hdr(FUSE_WRITE, 4, ino), 1, 3, b"A")?, 1);
        assert_eq!(
            dev.write(&fuse_hdr(FUSE_WRITE, 5, ino), 1, 0, b"B"),
            Err(VirtioFsError::DirtyBudgetExceeded)
        );
        assert_eq!(
            dev.read(&fuse_hdr(FUSE_READ, 6, ino), 1, 0, 64)?,
            b"\0\0\0A"
        );
        Ok(())
    }

    #[test]
    fn overwrites_charge_payload_and_sparse_writes_charge_only_new_gap() -> Result<(), VirtioFsError>
    {
        let mut dev = VirtioFsDevice::new("rw-share", false, 3, 1)?;
        let ino = dev.seed_file("log", b"old")?;
        dev.init(&fuse_hdr(FUSE_INIT, 1, FUSE_ROOT_INODE), 1)?;
        assert_eq!(dev.write(&fuse_hdr(FUSE_WRITE, 2, ino), 1, 1, b"d")?, 1);
        assert_eq!(dev.write(&fuse_hdr(FUSE_WRITE, 3, ino), 1, 4, b"!")?, 1);
        assert_eq!(dev.dirty_bytes, 3);
        assert_eq!(dev.read(&fuse_hdr(FUSE_READ, 4, ino), 1, 0, 64)?, b"odd\0!");
        Ok(())
    }

    #[test]
    fn vmgenid_epoch_and_request_replay_guards_work() -> Result<(), VirtioFsError> {
        let mut dev = VirtioFsDevice::new("share", true, 0, 1)?;
        assert_eq!(
            dev.lookup(&fuse_hdr(FUSE_LOOKUP, 1, FUSE_ROOT_INODE), 1, "a"),
            Err(VirtioFsError::NotInitialized)
        );
        dev.init(&fuse_hdr(FUSE_INIT, 5, FUSE_ROOT_INODE), 1)?;
        assert_eq!(
            dev.lookup(&fuse_hdr(FUSE_LOOKUP, 5, FUSE_ROOT_INODE), 1, "a"),
            Err(VirtioFsError::DuplicateRequestId)
        );
        assert_eq!(
            dev.advance_vmgenid(1),
            Err(VirtioFsError::VmGenIdNotAdvanced)
        );
        dev.advance_vmgenid(2)?;
        assert_eq!(
            dev.lookup(&fuse_hdr(FUSE_LOOKUP, 6, FUSE_ROOT_INODE), 1, "a"),
            Err(VirtioFsError::StaleEpoch)
        );
        Ok(())
    }

    #[test]
    fn mnfs_header_codec_round_trips_and_rejects_bad_bytes() {
        let hdr = FsHeader {
            active_inodes: 3,
            read_only: true,
            total_ops: 12,
            vmgenid_epoch: 4,
        };
        let wire = hdr.encode();
        assert_eq!(FsHeader::decode(&wire), Ok(hdr));
        assert_eq!(
            FsHeader::decode(&wire[..23]),
            Err(VirtioFsError::InvalidHeader)
        );
        let mut bad_ro = wire;
        bad_ro[6] = 2;
        assert_eq!(FsHeader::decode(&bad_ro), Err(VirtioFsError::InvalidHeader));
        let mut zero_inodes = wire;
        zero_inodes[8] = 0;
        assert_eq!(
            FsHeader::decode(&zero_inodes),
            Err(VirtioFsError::InvalidHeader)
        );
    }

    #[test]
    fn conformance_suite_passes_end_to_end() -> Result<(), VirtioFsError> {
        let report = run_virtio_fs_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
