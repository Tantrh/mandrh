//! Pure-Rust VirtIO 1.2 block device (`virtio-blk`) request codec and CoW guard (`MN-0.2` / `MN-1`).
//!
//! Enforces strict `16`-byte request header validation, read-only rootfs protection, sector
//! alignment and bounds checks, CoW dirty-sector budgets, and `FLUSH` semantics.

use std::collections::BTreeMap;

/// Fixed architectural block sector width (`512 B`).
pub const BLK_SECTOR_BYTES: usize = 512;

/// Fixed canonical byte width of a VirtIO block request header.
pub const BLK_REQ_HEADER_BYTES: usize = 16;

/// VirtIO 1.2 block read request type.
pub const VIRTIO_BLK_T_IN: u32 = 0;

/// VirtIO 1.2 block write request type.
pub const VIRTIO_BLK_T_OUT: u32 = 1;

/// VirtIO 1.2 block flush request type.
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;

/// VirtIO 1.2 block device ID request type.
pub const VIRTIO_BLK_T_GET_ID: u32 = 8;

/// VirtIO 1.2 block discard request type.
pub const VIRTIO_BLK_T_DISCARD: u32 = 11;

/// VirtIO 1.2 block write-zeroes request type.
pub const VIRTIO_BLK_T_WRITE_ZEROES: u32 = 13;

/// Fixed byte length of a VirtIO block device identifier string.
pub const VIRTIO_BLK_ID_BYTES: usize = 20;

/// Typed errors returned by VirtIO block request decoding and device execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioBlkError {
    InvalidConfig,
    InvalidHeaderLength,
    NonZeroReserved,
    UnsupportedRequestType,
    ReadOnlyDeviceViolation,
    UnalignedSectorLength,
    SectorOutOfBounds,
    InvalidFlushRequest,
    DirtySectorBudgetExceeded,
}

const fn is_supported_req_type(req_type: u32) -> bool {
    matches!(
        req_type,
        VIRTIO_BLK_T_IN
            | VIRTIO_BLK_T_OUT
            | VIRTIO_BLK_T_FLUSH
            | VIRTIO_BLK_T_GET_ID
            | VIRTIO_BLK_T_DISCARD
            | VIRTIO_BLK_T_WRITE_ZEROES
    )
}

/// Canonical `16`-byte little-endian `virtio_blk_req` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioBlkReqHeader {
    pub req_type: u32,
    pub reserved: u32,
    pub sector: u64,
}

impl VirtioBlkReqHeader {
    /// Encodes the header into canonical `16`-byte little-endian layout.
    pub fn encode(&self) -> Result<[u8; BLK_REQ_HEADER_BYTES], VirtioBlkError> {
        if self.reserved != 0 {
            return Err(VirtioBlkError::NonZeroReserved);
        }
        if !is_supported_req_type(self.req_type) {
            return Err(VirtioBlkError::UnsupportedRequestType);
        }
        let mut out = [0u8; BLK_REQ_HEADER_BYTES];
        out[0..4].copy_from_slice(&self.req_type.to_le_bytes());
        out[4..8].copy_from_slice(&self.reserved.to_le_bytes());
        out[8..16].copy_from_slice(&self.sector.to_le_bytes());
        Ok(out)
    }

    /// Decodes and validates a `16`-byte `virtio_blk_req` header.
    pub fn decode(bytes: &[u8]) -> Result<Self, VirtioBlkError> {
        if bytes.len() != BLK_REQ_HEADER_BYTES {
            return Err(VirtioBlkError::InvalidHeaderLength);
        }
        let req_type = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let reserved = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let sector = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        if reserved != 0 {
            return Err(VirtioBlkError::NonZeroReserved);
        }
        if !is_supported_req_type(req_type) {
            return Err(VirtioBlkError::UnsupportedRequestType);
        }
        Ok(Self {
            req_type,
            reserved,
            sector,
        })
    }
}

/// Deterministic VirtIO 1.2 block device model with immutable base sectors and CoW overlay.
pub struct VirtioBlkDevice {
    read_only: bool,
    device_id: [u8; VIRTIO_BLK_ID_BYTES],
    base_sectors: Vec<[u8; BLK_SECTOR_BYTES]>,
    overlay: BTreeMap<u64, [u8; BLK_SECTOR_BYTES]>,
    max_dirty_sectors: usize,
    flushes: u64,
}

impl VirtioBlkDevice {
    /// Creates a new VirtIO block device backed by immutable `base_sectors`.
    pub fn new(
        read_only: bool,
        device_id: [u8; VIRTIO_BLK_ID_BYTES],
        base_sectors: Vec<[u8; BLK_SECTOR_BYTES]>,
        max_dirty_sectors: usize,
    ) -> Result<Self, VirtioBlkError> {
        if base_sectors.is_empty() || (!read_only && max_dirty_sectors == 0) {
            return Err(VirtioBlkError::InvalidConfig);
        }
        Ok(Self {
            read_only,
            device_id,
            base_sectors,
            overlay: BTreeMap::new(),
            max_dirty_sectors,
            flushes: 0,
        })
    }

    fn check_sector_range(&self, start: u64, count: u64) -> Result<(), VirtioBlkError> {
        let total = self.base_sectors.len() as u64;
        let end = start
            .checked_add(count)
            .ok_or(VirtioBlkError::SectorOutOfBounds)?;
        if end > total {
            return Err(VirtioBlkError::SectorOutOfBounds);
        }
        Ok(())
    }

    /// Executes a `VIRTIO_BLK_T_IN` read against overlay or immutable base sectors.
    pub fn handle_read(
        &self,
        header: &VirtioBlkReqHeader,
        sector_count: usize,
    ) -> Result<Vec<u8>, VirtioBlkError> {
        if header.req_type != VIRTIO_BLK_T_IN {
            return Err(VirtioBlkError::UnsupportedRequestType);
        }
        if sector_count == 0 {
            return Err(VirtioBlkError::UnalignedSectorLength);
        }
        self.check_sector_range(header.sector, sector_count as u64)?;
        let mut out = Vec::with_capacity(sector_count * BLK_SECTOR_BYTES);
        for offset in 0..sector_count {
            let sec = header.sector + offset as u64;
            if let Some(dirty) = self.overlay.get(&sec) {
                out.extend_from_slice(dirty);
            } else {
                out.extend_from_slice(&self.base_sectors[sec as usize]);
            }
        }
        Ok(out)
    }

    /// Executes a `VIRTIO_BLK_T_OUT` CoW overlay write without modifying base sectors.
    pub fn handle_write(
        &mut self,
        header: &VirtioBlkReqHeader,
        data: &[u8],
    ) -> Result<usize, VirtioBlkError> {
        if header.req_type != VIRTIO_BLK_T_OUT {
            return Err(VirtioBlkError::UnsupportedRequestType);
        }
        if self.read_only {
            return Err(VirtioBlkError::ReadOnlyDeviceViolation);
        }
        if data.is_empty() || !data.len().is_multiple_of(BLK_SECTOR_BYTES) {
            return Err(VirtioBlkError::UnalignedSectorLength);
        }
        let sector_count = data.len() / BLK_SECTOR_BYTES;
        self.check_sector_range(header.sector, sector_count as u64)?;

        let mut new_dirty = 0usize;
        for offset in 0..sector_count {
            let sec = header.sector + offset as u64;
            if !self.overlay.contains_key(&sec) {
                new_dirty += 1;
            }
        }
        if self.overlay.len().saturating_add(new_dirty) > self.max_dirty_sectors {
            return Err(VirtioBlkError::DirtySectorBudgetExceeded);
        }

        let (chunks, _) = data.as_chunks::<BLK_SECTOR_BYTES>();
        for (offset, chunk) in chunks.iter().enumerate() {
            let sec = header.sector + offset as u64;
            self.overlay.insert(sec, *chunk);
        }
        Ok(sector_count)
    }

    /// Executes a `VIRTIO_BLK_T_DISCARD` or `VIRTIO_BLK_T_WRITE_ZEROES` request.
    pub fn handle_discard(
        &mut self,
        header: &VirtioBlkReqHeader,
        sector_count: u64,
    ) -> Result<(), VirtioBlkError> {
        if header.req_type != VIRTIO_BLK_T_DISCARD && header.req_type != VIRTIO_BLK_T_WRITE_ZEROES {
            return Err(VirtioBlkError::UnsupportedRequestType);
        }
        if self.read_only {
            return Err(VirtioBlkError::ReadOnlyDeviceViolation);
        }
        if sector_count == 0 {
            return Err(VirtioBlkError::UnalignedSectorLength);
        }
        self.check_sector_range(header.sector, sector_count)?;
        if header.req_type == VIRTIO_BLK_T_DISCARD {
            for offset in 0..sector_count {
                self.overlay.remove(&(header.sector + offset));
            }
        } else {
            let mut new_dirty = 0usize;
            for offset in 0..sector_count {
                if !self.overlay.contains_key(&(header.sector + offset)) {
                    new_dirty += 1;
                }
            }
            if self.overlay.len().saturating_add(new_dirty) > self.max_dirty_sectors {
                return Err(VirtioBlkError::DirtySectorBudgetExceeded);
            }
            for offset in 0..sector_count {
                self.overlay
                    .insert(header.sector + offset, [0u8; BLK_SECTOR_BYTES]);
            }
        }
        Ok(())
    }

    /// Executes a `VIRTIO_BLK_T_FLUSH` request, requiring `sector == 0` and zero payload bytes.
    pub fn handle_flush(
        &mut self,
        header: &VirtioBlkReqHeader,
        data_len: usize,
    ) -> Result<(), VirtioBlkError> {
        if header.req_type != VIRTIO_BLK_T_FLUSH {
            return Err(VirtioBlkError::UnsupportedRequestType);
        }
        if header.sector != 0 || data_len != 0 {
            return Err(VirtioBlkError::InvalidFlushRequest);
        }
        self.flushes = self.flushes.saturating_add(1);
        Ok(())
    }

    /// Returns the fixed `20`-byte device ID for `VIRTIO_BLK_T_GET_ID`.
    pub fn handle_get_id(
        &self,
        header: &VirtioBlkReqHeader,
    ) -> Result<[u8; VIRTIO_BLK_ID_BYTES], VirtioBlkError> {
        if header.req_type != VIRTIO_BLK_T_GET_ID {
            return Err(VirtioBlkError::UnsupportedRequestType);
        }
        Ok(self.device_id)
    }

    /// Returns the immutable base sector bytes for `sector`.
    pub fn base_sector(&self, sector: u64) -> Option<&[u8; BLK_SECTOR_BYTES]> {
        self.base_sectors.get(sector as usize)
    }

    /// Returns the number of materialized CoW dirty sectors.
    pub fn dirty_sector_count(&self) -> usize {
        self.overlay.len()
    }
}

/// Machine-readable report produced by [`run_virtio_blk_conformance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioBlkConformanceReport {
    pub req_header_codec_and_reserved_check_ok: bool,
    pub read_only_device_blocks_write_and_discard: bool,
    pub cow_overlay_writes_preserve_base_sectors: bool,
    pub dirty_sector_budget_and_oob_rejected: bool,
    pub flush_and_alignment_rules_enforced: bool,
    pub all_passed: bool,
}

/// Executes the deterministic VirtIO 1.2 block device conformance suite.
pub fn run_virtio_blk_conformance() -> Result<VirtioBlkConformanceReport, VirtioBlkError> {
    let hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_IN,
        reserved: 0,
        sector: 2,
    };
    let enc = hdr.encode()?;
    let dec = VirtioBlkReqHeader::decode(&enc)?;
    let mut bad_res = enc;
    bad_res[4] = 1;
    let mut bad_type = enc;
    bad_type[0] = 99;
    let req_header_codec_and_reserved_check_ok = dec == hdr
        && VirtioBlkReqHeader::decode(&bad_res) == Err(VirtioBlkError::NonZeroReserved)
        && VirtioBlkReqHeader::decode(&bad_type) == Err(VirtioBlkError::UnsupportedRequestType);

    let dev_id = *b"mandrh-rootfs-v00001";
    let base = vec![
        [0x11u8; BLK_SECTOR_BYTES],
        [0x22u8; BLK_SECTOR_BYTES],
        [0x33u8; BLK_SECTOR_BYTES],
        [0x44u8; BLK_SECTOR_BYTES],
    ];
    let mut ro = VirtioBlkDevice::new(true, dev_id, base.clone(), 0)?;
    let wr_hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_OUT,
        reserved: 0,
        sector: 0,
    };
    let disc_hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_DISCARD,
        reserved: 0,
        sector: 0,
    };
    let sector_buf = [0xAAu8; BLK_SECTOR_BYTES];
    let read_only_device_blocks_write_and_discard = ro.handle_write(&wr_hdr, &sector_buf)
        == Err(VirtioBlkError::ReadOnlyDeviceViolation)
        && ro.handle_discard(&disc_hdr, 1) == Err(VirtioBlkError::ReadOnlyDeviceViolation);

    let mut rw = VirtioBlkDevice::new(false, dev_id, base, 2)?;
    let written = rw.handle_write(&wr_hdr, &sector_buf)?;
    let read_back = rw.handle_read(
        &VirtioBlkReqHeader {
            req_type: VIRTIO_BLK_T_IN,
            reserved: 0,
            sector: 0,
        },
        1,
    )?;
    let base_intact = rw.base_sector(0) == Some(&[0x11u8; BLK_SECTOR_BYTES]);
    let cow_overlay_writes_preserve_base_sectors =
        written == 1 && read_back == sector_buf && base_intact && rw.dirty_sector_count() == 1;

    let _ = rw.handle_write(
        &VirtioBlkReqHeader {
            req_type: VIRTIO_BLK_T_OUT,
            reserved: 0,
            sector: 1,
        },
        &[0xBBu8; BLK_SECTOR_BYTES],
    )?;
    let budget_err = rw.handle_write(
        &VirtioBlkReqHeader {
            req_type: VIRTIO_BLK_T_OUT,
            reserved: 0,
            sector: 2,
        },
        &[0xCCu8; BLK_SECTOR_BYTES],
    );
    let oob_err = rw.handle_read(
        &VirtioBlkReqHeader {
            req_type: VIRTIO_BLK_T_IN,
            reserved: 0,
            sector: 4,
        },
        1,
    );
    let dirty_sector_budget_and_oob_rejected = budget_err
        == Err(VirtioBlkError::DirtySectorBudgetExceeded)
        && oob_err == Err(VirtioBlkError::SectorOutOfBounds);

    let flush_hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_FLUSH,
        reserved: 0,
        sector: 0,
    };
    let bad_flush_hdr = VirtioBlkReqHeader {
        req_type: VIRTIO_BLK_T_FLUSH,
        reserved: 0,
        sector: 1,
    };
    rw.handle_flush(&flush_hdr, 0)?;
    let flush_and_alignment_rules_enforced = rw.handle_flush(&bad_flush_hdr, 0)
        == Err(VirtioBlkError::InvalidFlushRequest)
        && rw.handle_flush(&flush_hdr, 8) == Err(VirtioBlkError::InvalidFlushRequest)
        && rw.handle_write(&wr_hdr, &[0u8; 511]) == Err(VirtioBlkError::UnalignedSectorLength);

    let all_passed = req_header_codec_and_reserved_check_ok
        && read_only_device_blocks_write_and_discard
        && cow_overlay_writes_preserve_base_sectors
        && dirty_sector_budget_and_oob_rejected
        && flush_and_alignment_rules_enforced;

    Ok(VirtioBlkConformanceReport {
        req_header_codec_and_reserved_check_ok,
        read_only_device_blocks_write_and_discard,
        cow_overlay_writes_preserve_base_sectors,
        dirty_sector_budget_and_oob_rejected,
        flush_and_alignment_rules_enforced,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_get_id_write_zeroes_and_overflow_oob() -> Result<(), VirtioBlkError> {
        let dev_id = *b"mandrh-state-v000001";
        assert!(VirtioBlkDevice::new(true, dev_id, Vec::new(), 0).is_err());
        assert!(VirtioBlkDevice::new(false, dev_id, vec![[0u8; BLK_SECTOR_BYTES]], 0).is_err());

        let mut dev = VirtioBlkDevice::new(false, dev_id, vec![[0x5Au8; BLK_SECTOR_BYTES]], 1)?;
        let id = dev.handle_get_id(&VirtioBlkReqHeader {
            req_type: VIRTIO_BLK_T_GET_ID,
            reserved: 0,
            sector: 0,
        })?;
        assert_eq!(id, dev_id);
        dev.handle_discard(
            &VirtioBlkReqHeader {
                req_type: VIRTIO_BLK_T_WRITE_ZEROES,
                reserved: 0,
                sector: 0,
            },
            1,
        )?;
        let read = dev.handle_read(
            &VirtioBlkReqHeader {
                req_type: VIRTIO_BLK_T_IN,
                reserved: 0,
                sector: 0,
            },
            1,
        )?;
        assert_eq!(read, vec![0u8; BLK_SECTOR_BYTES]);
        assert_eq!(
            dev.handle_read(
                &VirtioBlkReqHeader {
                    req_type: VIRTIO_BLK_T_IN,
                    reserved: 0,
                    sector: u64::MAX,
                },
                1,
            ),
            Err(VirtioBlkError::SectorOutOfBounds)
        );
        Ok(())
    }

    #[test]
    fn virtio_blk_conformance_passes() -> Result<(), VirtioBlkError> {
        let report = run_virtio_blk_conformance()?;
        assert!(report.all_passed);
        assert!(report.req_header_codec_and_reserved_check_ok);
        assert!(report.read_only_device_blocks_write_and_discard);
        assert!(report.cow_overlay_writes_preserve_base_sectors);
        assert!(report.dirty_sector_budget_and_oob_rejected);
        assert!(report.flush_and_alignment_rules_enforced);
        Ok(())
    }
}
