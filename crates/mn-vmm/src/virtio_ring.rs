//! Pure-Rust VirtIO 1.2 Split Virtqueue (`vring`) descriptor validator and host-used-ring
//! accounting engine (`MN-0.2` / `MN-0.3`).

/// Fixed byte width of one VirtIO 1.2 `vring_desc` descriptor entry.
pub const VRING_DESC_BYTES: usize = 16;

/// Descriptor continues via the `next` field.
pub const VRING_DESC_F_NEXT: u16 = 1 << 0;

/// Descriptor buffer is device-writable (guest receives data).
pub const VRING_DESC_F_WRITE: u16 = 1 << 1;

/// Descriptor references an indirect descriptor table (disabled by default).
pub const VRING_DESC_F_INDIRECT: u16 = 1 << 2;

/// Bitmask of all defined VirtIO 1.2 descriptor flags.
pub const VRING_KNOWN_FLAGS: u16 = VRING_DESC_F_NEXT | VRING_DESC_F_WRITE | VRING_DESC_F_INDIRECT;

/// Maximum Split Virtqueue ring size supported by this validator.
pub const MAX_QUEUE_SIZE: u16 = 256;

/// Hard upper bound on total bytes carried by one descriptor chain (`1 MiB`).
pub const MAX_CHAIN_BYTES: u64 = 1024 * 1024;

/// Typed errors returned by `vring` descriptor decoding, chain validation, and ring accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VringError {
    InvalidQueueSize,
    InvalidGuestRam,
    InvalidDescLength,
    UnknownDescFlags,
    IndirectDescriptorsDisabled,
    IndexOutOfBounds,
    AvailIndexOutOfBounds,
    DescriptorLoop,
    DescriptorInFlight,
    ZeroLengthDescriptor,
    GuestAddressOutOfBounds,
    ReadAfterWriteOrder,
    ChainTooLarge,
    WrittenExceedsWritable,
}

/// Canonical `16`-byte little-endian VirtIO 1.2 Split Virtqueue descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VringDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

impl VringDesc {
    /// Empty zeroed descriptor slot.
    pub const EMPTY: Self = Self {
        addr: 0,
        len: 0,
        flags: 0,
        next: 0,
    };

    /// Encodes the descriptor into canonical `16`-byte little-endian format.
    pub const fn encode(&self) -> [u8; VRING_DESC_BYTES] {
        let addr = self.addr.to_le_bytes();
        let len = self.len.to_le_bytes();
        let flags = self.flags.to_le_bytes();
        let next = self.next.to_le_bytes();
        [
            addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7], len[0], len[1],
            len[2], len[3], flags[0], flags[1], next[0], next[1],
        ]
    }

    /// Decodes a `16`-byte descriptor, rejecting truncated input or unknown flag bits.
    pub fn decode(bytes: &[u8]) -> Result<Self, VringError> {
        if bytes.len() != VRING_DESC_BYTES {
            return Err(VringError::InvalidDescLength);
        }
        let addr = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let flags = u16::from_le_bytes([bytes[12], bytes[13]]);
        let next = u16::from_le_bytes([bytes[14], bytes[15]]);
        if (flags & !VRING_KNOWN_FLAGS) != 0 {
            return Err(VringError::UnknownDescFlags);
        }
        Ok(Self {
            addr,
            len,
            flags,
            next,
        })
    }
}

/// One validated guest memory buffer segment extracted from a descriptor chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedSegment {
    pub addr: u64,
    pub len: u32,
    pub writable: bool,
}

/// Validated VirtIO 1.2 descriptor chain popped from the available ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedChain {
    pub head_id: u16,
    pub segments: Vec<ValidatedSegment>,
    pub readable_bytes: u64,
    pub writable_bytes: u64,
}

/// Host snapshot of descriptor ownership, independent of later guest table updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DescriptorState {
    Free,
    Head { writable_bytes: u64 },
    Tail { head_id: u16 },
}

/// Host-side VirtIO 1.2 Split Virtqueue validator with cycle, bounds, and ordering enforcement.
#[derive(Debug, Clone)]
pub struct SplitVirtqueue {
    queue_size: u16,
    guest_ram_bytes: u64,
    allow_indirect: bool,
    descs: Vec<VringDesc>,
    avail_ring: Vec<u16>,
    avail_idx: u16,
    last_avail_idx: u16,
    used_ring: Vec<(u16, u32)>,
    used_idx: u16,
    ownership: Vec<DescriptorState>,
}

impl SplitVirtqueue {
    /// Creates a new Split Virtqueue with power-of-two `queue_size` in `2..=256`.
    pub fn new(
        queue_size: u16,
        guest_ram_bytes: u64,
        allow_indirect: bool,
    ) -> Result<Self, VringError> {
        if !(2..=MAX_QUEUE_SIZE).contains(&queue_size) || !queue_size.is_power_of_two() {
            return Err(VringError::InvalidQueueSize);
        }
        if guest_ram_bytes == 0 {
            return Err(VringError::InvalidGuestRam);
        }
        let n = usize::from(queue_size);
        Ok(Self {
            queue_size,
            guest_ram_bytes,
            allow_indirect,
            descs: vec![VringDesc::EMPTY; n],
            avail_ring: vec![0u16; n],
            avail_idx: 0,
            last_avail_idx: 0,
            used_ring: vec![(0u16, 0u32); n],
            used_idx: 0,
            ownership: vec![DescriptorState::Free; n],
        })
    }

    /// Writes a guest descriptor entry at `index`.
    pub fn set_desc(&mut self, index: u16, desc: VringDesc) -> Result<(), VringError> {
        if index >= self.queue_size {
            return Err(VringError::IndexOutOfBounds);
        }
        self.descs[usize::from(index)] = desc;
        Ok(())
    }

    /// Publishes `head_id` to the available ring and advances `avail_idx` wrapping.
    pub fn publish_avail(&mut self, head_id: u16) -> Result<u16, VringError> {
        if head_id >= self.queue_size {
            return Err(VringError::IndexOutOfBounds);
        }
        let slot = usize::from(self.avail_idx % self.queue_size);
        self.avail_ring[slot] = head_id;
        self.avail_idx = self.avail_idx.wrapping_add(1);
        Ok(self.avail_idx)
    }

    /// Overrides the raw guest-controlled `avail.idx` to test spoofed index attacks.
    pub fn set_raw_avail_idx(&mut self, raw_idx: u16) {
        self.avail_idx = raw_idx;
    }

    /// Pops and validates the next descriptor chain from `avail_ring`, failing closed on attacks.
    pub fn pop_next_chain(&mut self) -> Result<Option<ValidatedChain>, VringError> {
        let pending = self.avail_idx.wrapping_sub(self.last_avail_idx);
        if pending == 0 {
            return Ok(None);
        }
        if pending > self.queue_size {
            return Err(VringError::AvailIndexOutOfBounds);
        }

        let slot = usize::from(self.last_avail_idx % self.queue_size);
        let head_id = self.avail_ring[slot];
        if head_id >= self.queue_size {
            return Err(VringError::IndexOutOfBounds);
        }

        let mut visited = [false; MAX_QUEUE_SIZE as usize];
        let mut segments = Vec::new();
        let mut readable_bytes = 0u64;
        let mut writable_bytes = 0u64;
        let mut seen_write = false;
        let mut cur = head_id;

        loop {
            if cur >= self.queue_size {
                return Err(VringError::IndexOutOfBounds);
            }
            let cur_idx = usize::from(cur);
            if visited[cur_idx] {
                return Err(VringError::DescriptorLoop);
            }
            if self.ownership[cur_idx] != DescriptorState::Free {
                return Err(VringError::DescriptorInFlight);
            }
            visited[cur_idx] = true;

            let desc = self.descs[cur_idx];
            if (desc.flags & !VRING_KNOWN_FLAGS) != 0 {
                return Err(VringError::UnknownDescFlags);
            }
            if (desc.flags & VRING_DESC_F_INDIRECT) != 0 && !self.allow_indirect {
                return Err(VringError::IndirectDescriptorsDisabled);
            }
            if desc.len == 0 {
                return Err(VringError::ZeroLengthDescriptor);
            }
            let len_u64 = u64::from(desc.len);
            let end = desc
                .addr
                .checked_add(len_u64)
                .ok_or(VringError::GuestAddressOutOfBounds)?;
            if end > self.guest_ram_bytes {
                return Err(VringError::GuestAddressOutOfBounds);
            }

            let writable = (desc.flags & VRING_DESC_F_WRITE) != 0;
            if writable {
                seen_write = true;
                writable_bytes = writable_bytes
                    .checked_add(len_u64)
                    .ok_or(VringError::ChainTooLarge)?;
            } else {
                if seen_write {
                    return Err(VringError::ReadAfterWriteOrder);
                }
                readable_bytes = readable_bytes
                    .checked_add(len_u64)
                    .ok_or(VringError::ChainTooLarge)?;
            }

            let total = readable_bytes
                .checked_add(writable_bytes)
                .ok_or(VringError::ChainTooLarge)?;
            if total > MAX_CHAIN_BYTES {
                return Err(VringError::ChainTooLarge);
            }

            segments.push(ValidatedSegment {
                addr: desc.addr,
                len: desc.len,
                writable,
            });

            if (desc.flags & VRING_DESC_F_NEXT) == 0 {
                break;
            }
            cur = desc.next;
        }

        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
        // Commit the reservation only after the complete chain passes validation.
        for (state, member) in self.ownership.iter_mut().zip(visited) {
            if member {
                *state = DescriptorState::Tail { head_id };
            }
        }
        self.ownership[usize::from(head_id)] = DescriptorState::Head { writable_bytes };
        Ok(Some(ValidatedChain {
            head_id,
            segments,
            readable_bytes,
            writable_bytes,
        }))
    }

    /// Completes an in-flight chain, verifying `bytes_written <= writable_bytes`.
    pub fn push_used(&mut self, head_id: u16, bytes_written: u32) -> Result<u16, VringError> {
        let head = usize::from(head_id);
        let Some(&DescriptorState::Head { writable_bytes }) = self.ownership.get(head) else {
            return Err(VringError::IndexOutOfBounds);
        };
        if u64::from(bytes_written) > writable_bytes {
            return Err(VringError::WrittenExceedsWritable);
        }
        self.ownership[head] = DescriptorState::Free;
        for state in &mut self.ownership {
            if *state == (DescriptorState::Tail { head_id }) {
                *state = DescriptorState::Free;
            }
        }
        let slot = usize::from(self.used_idx % self.queue_size);
        self.used_ring[slot] = (head_id, bytes_written);
        self.used_idx = self.used_idx.wrapping_add(1);
        Ok(self.used_idx)
    }
}

/// Deterministic conformance report for VirtIO 1.2 Split Virtqueue validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioRingConformanceReport {
    pub desc_codec_and_valid_chain_ok: bool,
    pub cyclic_descriptor_loop_blocked: bool,
    pub read_after_write_order_blocked: bool,
    pub oob_dma_and_indirect_blocked: bool,
    pub avail_spoof_and_used_overreport_blocked: bool,
    pub all_passed: bool,
}

/// Executes the deterministic VirtIO 1.2 Split Virtqueue security conformance suite.
pub fn run_virtio_ring_conformance() -> Result<VirtioRingConformanceReport, VringError> {
    let d0 = VringDesc {
        addr: 0x1000,
        len: 256,
        flags: VRING_DESC_F_NEXT,
        next: 1,
    };
    let d1 = VringDesc {
        addr: 0x2000,
        len: 512,
        flags: VRING_DESC_F_WRITE,
        next: 0,
    };
    let decoded = VringDesc::decode(&d0.encode())?;
    let mut vq = SplitVirtqueue::new(8, 0x10_000, false)?;
    vq.set_desc(0, d0)?;
    vq.set_desc(1, d1)?;
    vq.publish_avail(0)?;
    let chain = vq.pop_next_chain()?;
    let desc_codec_and_valid_chain_ok = decoded == d0
        && matches!(
            chain,
            Some(ref c) if c.head_id == 0 && c.readable_bytes == 256 && c.writable_bytes == 512
        );

    let mut cyc = SplitVirtqueue::new(4, 0x10_000, false)?;
    cyc.set_desc(
        0,
        VringDesc {
            addr: 0x1000,
            len: 64,
            flags: VRING_DESC_F_NEXT,
            next: 1,
        },
    )?;
    cyc.set_desc(
        1,
        VringDesc {
            addr: 0x2000,
            len: 64,
            flags: VRING_DESC_F_NEXT,
            next: 0,
        },
    )?;
    cyc.publish_avail(0)?;
    let cyclic_descriptor_loop_blocked = cyc.pop_next_chain() == Err(VringError::DescriptorLoop);

    let mut raw_ord = SplitVirtqueue::new(4, 0x10_000, false)?;
    raw_ord.set_desc(
        0,
        VringDesc {
            addr: 0x1000,
            len: 64,
            flags: VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            next: 1,
        },
    )?;
    raw_ord.set_desc(
        1,
        VringDesc {
            addr: 0x2000,
            len: 64,
            flags: 0,
            next: 0,
        },
    )?;
    raw_ord.publish_avail(0)?;
    let read_after_write_order_blocked =
        raw_ord.pop_next_chain() == Err(VringError::ReadAfterWriteOrder);

    let mut oob = SplitVirtqueue::new(4, 0x4000, false)?;
    oob.set_desc(
        0,
        VringDesc {
            addr: 0x3F00,
            len: 512,
            flags: 0,
            next: 0,
        },
    )?;
    oob.set_desc(
        1,
        VringDesc {
            addr: 0x1000,
            len: 64,
            flags: VRING_DESC_F_INDIRECT,
            next: 0,
        },
    )?;
    oob.publish_avail(0)?;
    let oob_err = oob.pop_next_chain();
    let mut ind = SplitVirtqueue::new(4, 0x4000, false)?;
    ind.set_desc(
        0,
        VringDesc {
            addr: 0x1000,
            len: 64,
            flags: VRING_DESC_F_INDIRECT,
            next: 0,
        },
    )?;
    ind.publish_avail(0)?;
    let oob_dma_and_indirect_blocked = oob_err == Err(VringError::GuestAddressOutOfBounds)
        && ind.pop_next_chain() == Err(VringError::IndirectDescriptorsDisabled);

    let overreport_blocked = vq.push_used(0, 513) == Err(VringError::WrittenExceedsWritable);
    let used_idx = vq.push_used(0, 128)?;
    vq.set_raw_avail_idx(100);
    let spoof_blocked = vq.pop_next_chain() == Err(VringError::AvailIndexOutOfBounds);
    let avail_spoof_and_used_overreport_blocked =
        overreport_blocked && used_idx == 1 && spoof_blocked;

    let all_passed = desc_codec_and_valid_chain_ok
        && cyclic_descriptor_loop_blocked
        && read_after_write_order_blocked
        && oob_dma_and_indirect_blocked
        && avail_spoof_and_used_overreport_blocked;

    Ok(VirtioRingConformanceReport {
        desc_codec_and_valid_chain_ok,
        cyclic_descriptor_loop_blocked,
        read_after_write_order_blocked,
        oob_dma_and_indirect_blocked,
        avail_spoof_and_used_overreport_blocked,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_live_head_keeps_its_original_write_limit_across_wrap() -> Result<(), VringError> {
        let mut q = SplitVirtqueue::new(4, 4096, false)?;
        q.avail_idx = u16::MAX - 1;
        q.last_avail_idx = q.avail_idx;
        q.used_idx = u16::MAX;
        let mut desc = VringDesc {
            addr: 0,
            len: 8,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        };
        q.set_desc(0, desc)?;
        q.publish_avail(0)?;
        assert!(q.pop_next_chain()?.is_some());

        desc.len = 16;
        q.set_desc(0, desc)?;
        assert_eq!(q.publish_avail(0)?, 0);
        assert_eq!(q.pop_next_chain(), Err(VringError::DescriptorInFlight));
        assert_eq!(q.push_used(0, 16), Err(VringError::WrittenExceedsWritable));
        assert_eq!(q.push_used(0, 8)?, 0);
        assert_eq!(q.push_used(0, 8), Err(VringError::IndexOutOfBounds));
        assert!(matches!(q.pop_next_chain()?, Some(chain) if chain.writable_bytes == 16));
        assert_eq!(q.push_used(0, 16)?, 1);
        Ok(())
    }

    #[test]
    fn only_successful_completion_releases_the_original_chain() -> Result<(), VringError> {
        let mut q = SplitVirtqueue::new(4, 4096, false)?;
        let link = VringDesc {
            addr: 0,
            len: 4,
            flags: VRING_DESC_F_NEXT,
            next: 1,
        };
        let output = VringDesc {
            addr: 32,
            len: 8,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        };
        q.set_desc(0, link)?;
        q.set_desc(1, output)?;
        q.set_desc(2, link)?;
        q.set_desc(3, VringDesc { addr: 64, ..output })?;
        q.publish_avail(0)?;
        q.publish_avail(3)?;
        assert!(q.pop_next_chain()?.is_some());
        assert!(q.pop_next_chain()?.is_some());

        // Changing the guest table cannot change which descriptors the host owns.
        q.set_desc(0, output)?;
        assert_eq!(q.push_used(3, 8)?, 1);
        assert_eq!(q.push_used(1, 8), Err(VringError::IndexOutOfBounds));
        assert_eq!(q.push_used(0, 9), Err(VringError::WrittenExceedsWritable));
        q.publish_avail(2)?;
        assert_eq!(q.pop_next_chain(), Err(VringError::DescriptorInFlight));
        assert_eq!(q.push_used(0, 8)?, 2);
        assert!(matches!(q.pop_next_chain()?, Some(chain) if chain.head_id == 2));
        assert_eq!(q.push_used(2, 8)?, 3);
        q.publish_avail(1)?;
        assert!(q.pop_next_chain()?.is_some());
        assert_eq!(q.push_used(1, 8)?, 4);
        Ok(())
    }

    #[test]
    fn validates_queue_size_ram_and_desc_flags() {
        assert_eq!(
            SplitVirtqueue::new(3, 4096, false).err(),
            Some(VringError::InvalidQueueSize)
        );
        assert_eq!(
            SplitVirtqueue::new(4, 0, false).err(),
            Some(VringError::InvalidGuestRam)
        );
        let mut raw = VringDesc::EMPTY.encode();
        raw[12] = 0x80;
        assert_eq!(VringDesc::decode(&raw), Err(VringError::UnknownDescFlags));
        assert_eq!(
            VringDesc::decode(&raw[..15]),
            Err(VringError::InvalidDescLength)
        );
    }

    #[test]
    fn wrapping_avail_and_used_indices_work_across_u16_max() -> Result<(), VringError> {
        let mut vq = SplitVirtqueue::new(4, 0x10_000, false)?;
        vq.avail_idx = u16::MAX;
        vq.last_avail_idx = u16::MAX;
        vq.used_idx = u16::MAX;
        vq.set_desc(
            0,
            VringDesc {
                addr: 0x1000,
                len: 128,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        )?;
        assert_eq!(vq.publish_avail(0)?, 0);
        let popped = vq.pop_next_chain()?;
        assert!(matches!(popped, Some(ref c) if c.head_id == 0 && c.writable_bytes == 128));
        assert_eq!(vq.push_used(0, 64)?, 0);
        assert_eq!(vq.pop_next_chain()?, None);
        Ok(())
    }

    #[test]
    fn rejects_zero_len_and_chain_too_large() -> Result<(), VringError> {
        let mut vq = SplitVirtqueue::new(4, 4 * 1024 * 1024, false)?;
        vq.set_desc(
            0,
            VringDesc {
                addr: 0x1000,
                len: 0,
                flags: 0,
                next: 0,
            },
        )?;
        vq.publish_avail(0)?;
        assert_eq!(vq.pop_next_chain(), Err(VringError::ZeroLengthDescriptor));

        let mut big = SplitVirtqueue::new(4, 4 * 1024 * 1024, false)?;
        big.set_desc(
            0,
            VringDesc {
                addr: 0x1000,
                len: (MAX_CHAIN_BYTES + 1) as u32,
                flags: 0,
                next: 0,
            },
        )?;
        big.publish_avail(0)?;
        assert_eq!(big.pop_next_chain(), Err(VringError::ChainTooLarge));
        Ok(())
    }

    #[test]
    fn virtio_ring_conformance_passes() -> Result<(), VringError> {
        let report = run_virtio_ring_conformance()?;
        assert!(report.all_passed);
        assert!(report.desc_codec_and_valid_chain_ok);
        assert!(report.cyclic_descriptor_loop_blocked);
        assert!(report.read_after_write_order_blocked);
        assert!(report.oob_dma_and_indirect_blocked);
        assert!(report.avail_spoof_and_used_overreport_blocked);
        Ok(())
    }
}
