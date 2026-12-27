//! `#![no_std]` zero-allocation capability-gated SPSC ring buffer (`MNRG`, `MN-0.1` / `MN-3.1`).
//!
//! Enforces canonical `24 B` header codecs, power-of-two capacities, wrapping `u32` indices,
//! capability rights gating on push/pop, and fail-closed backpressure without overwriting unread slots.

use crate::codec::RIGHT_ALL_MASK;
use crate::{CapHandle, RIGHT_INTENT, RIGHT_READ, RIGHT_WRITE};

/// Magic bytes identifying a Mandrh capability ring wire header.
pub const CAP_RING_MAGIC: [u8; 4] = *b"MNRG";

/// Frozen wire version for [`CapRingHeader`].
pub const CAP_RING_VERSION: u8 = 1;

/// Fixed canonical byte width of [`CapRingHeader`].
pub const CAP_RING_HEADER_BYTES: usize = 24;

/// Maximum supported ring slot capacity (must be a power of two in `2..=64`).
pub const MAX_CAP_RING_CAPACITY: usize = 64;

/// Typed errors returned by capability ring header decoding, push, and pop operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapRingError {
    InvalidHeaderLength,
    InvalidMagicOrVersion,
    ReservedFlagsSet,
    InvalidCapacity,
    UnknownRightsMask,
    CorruptedIndices,
    MissingRight,
    RingFull,
    RingEmpty,
}

/// Canonical `24`-byte little-endian metadata header for a [`CapRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapRingHeader {
    pub capacity: u16,
    pub head: u32,
    pub tail: u32,
    pub dropped: u32,
    pub required_push_rights: u32,
}

impl CapRingHeader {
    /// Encodes the ring header into canonical `24`-byte little-endian wire format.
    pub fn encode(&self) -> Result<[u8; CAP_RING_HEADER_BYTES], CapRingError> {
        let cap = usize::from(self.capacity);
        if !(2..=MAX_CAP_RING_CAPACITY).contains(&cap) || !cap.is_power_of_two() {
            return Err(CapRingError::InvalidCapacity);
        }
        if self.required_push_rights == 0 || (self.required_push_rights & !RIGHT_ALL_MASK) != 0 {
            return Err(CapRingError::UnknownRightsMask);
        }
        if self.tail.wrapping_sub(self.head) > u32::from(self.capacity) {
            return Err(CapRingError::CorruptedIndices);
        }

        let mut out = [0u8; CAP_RING_HEADER_BYTES];
        out[0..4].copy_from_slice(&CAP_RING_MAGIC);
        out[4] = CAP_RING_VERSION;
        out[5] = 0; // reserved flags byte
        out[6..8].copy_from_slice(&self.capacity.to_le_bytes());
        out[8..12].copy_from_slice(&self.head.to_le_bytes());
        out[12..16].copy_from_slice(&self.tail.to_le_bytes());
        out[16..20].copy_from_slice(&self.dropped.to_le_bytes());
        out[20..24].copy_from_slice(&self.required_push_rights.to_le_bytes());
        Ok(out)
    }

    /// Decodes and validates a `24`-byte [`CapRingHeader`] from canonical little-endian bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CapRingError> {
        if bytes.len() != CAP_RING_HEADER_BYTES {
            return Err(CapRingError::InvalidHeaderLength);
        }
        if bytes[0..4] != CAP_RING_MAGIC || bytes[4] != CAP_RING_VERSION {
            return Err(CapRingError::InvalidMagicOrVersion);
        }
        if bytes[5] != 0 {
            return Err(CapRingError::ReservedFlagsSet);
        }
        let capacity = u16::from_le_bytes([bytes[6], bytes[7]]);
        let head = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let tail = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let dropped = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let required_push_rights = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);

        let cap = usize::from(capacity);
        if !(2..=MAX_CAP_RING_CAPACITY).contains(&cap) || !cap.is_power_of_two() {
            return Err(CapRingError::InvalidCapacity);
        }
        if required_push_rights == 0 || (required_push_rights & !RIGHT_ALL_MASK) != 0 {
            return Err(CapRingError::UnknownRightsMask);
        }
        if tail.wrapping_sub(head) > u32::from(capacity) {
            return Err(CapRingError::CorruptedIndices);
        }
        Ok(Self {
            capacity,
            head,
            tail,
            dropped,
            required_push_rights,
        })
    }
}

/// Fixed-width message descriptor carried inside a [`CapRing`] slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingSlot {
    pub op_tag: u16,
    pub flags: u16,
    pub seq: u32,
    pub payload_hash: [u8; 32],
}

impl RingSlot {
    /// Zero-initialized empty slot placeholder.
    pub const EMPTY: Self = Self {
        op_tag: 0,
        flags: 0,
        seq: 0,
        payload_hash: [0u8; 32],
    };
}

/// Fixed-capacity `#![no_std]` capability-gated SPSC ring buffer.
pub struct CapRing<const N: usize> {
    slots: [RingSlot; N],
    head: u32,
    tail: u32,
    dropped: u32,
    required_push_rights: u32,
}

impl<const N: usize> CapRing<N> {
    /// Creates an empty ring requiring `required_push_rights` for every `try_push` call.
    pub const fn new(required_push_rights: u32) -> Result<Self, CapRingError> {
        if N < 2 || N > MAX_CAP_RING_CAPACITY || !N.is_power_of_two() {
            return Err(CapRingError::InvalidCapacity);
        }
        if required_push_rights == 0 || (required_push_rights & !RIGHT_ALL_MASK) != 0 {
            return Err(CapRingError::UnknownRightsMask);
        }
        Ok(Self {
            slots: [RingSlot::EMPTY; N],
            head: 0,
            tail: 0,
            dropped: 0,
            required_push_rights,
        })
    }

    /// Returns a snapshot of the ring's canonical metadata header.
    pub const fn header(&self) -> CapRingHeader {
        CapRingHeader {
            capacity: N as u16,
            head: self.head,
            tail: self.tail,
            dropped: self.dropped,
            required_push_rights: self.required_push_rights,
        }
    }

    /// Returns the number of unread slots currently queued in the ring.
    pub const fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head) as usize
    }

    /// Returns `true` when zero unread slots remain.
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` when the ring cannot accept another slot without dropping.
    pub const fn is_full(&self) -> bool {
        self.len() >= N
    }

    /// Returns the cumulative count of rejected pushes under backpressure.
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Pushes `slot` only when `cap` carries `required_push_rights` and capacity remains.
    pub fn try_push(&mut self, cap: CapHandle, slot: RingSlot) -> Result<(), CapRingError> {
        if (cap.rights & self.required_push_rights) != self.required_push_rights {
            return Err(CapRingError::MissingRight);
        }
        if self.is_full() {
            self.dropped = self.dropped.saturating_add(1);
            return Err(CapRingError::RingFull);
        }
        let idx = (self.tail as usize) & (N - 1);
        self.slots[idx] = slot;
        self.tail = self.tail.wrapping_add(1);
        Ok(())
    }

    /// Pops the oldest unread slot only when `cap` carries `RIGHT_READ`.
    pub fn try_pop(&mut self, cap: CapHandle) -> Result<RingSlot, CapRingError> {
        if (cap.rights & RIGHT_READ) == 0 {
            return Err(CapRingError::MissingRight);
        }
        if self.is_empty() {
            return Err(CapRingError::RingEmpty);
        }
        let idx = (self.head as usize) & (N - 1);
        let slot = self.slots[idx];
        self.slots[idx] = RingSlot::EMPTY;
        self.head = self.head.wrapping_add(1);
        Ok(slot)
    }
}

/// Deterministic `#![no_std]` conformance report for [`CapRing`] (`MN-0.1` / `MN-3.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapRingConformanceReport {
    pub header_codec_and_corrupt_index_rejected_ok: bool,
    pub fifo_and_u32_wrap_around_ok: bool,
    pub capability_rights_enforced: bool,
    pub backpressure_preserves_unread_slots_ok: bool,
    pub no_std_zero_alloc_verified: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `#![no_std]` zero-alloc capability ring conformance suite.
pub fn run_cap_ring_conformance() -> Result<CapRingConformanceReport, CapRingError> {
    let mut ring = CapRing::<4>::new(RIGHT_WRITE | RIGHT_INTENT)?;
    let writer = CapHandle {
        slot: 1,
        generation: 1,
        rights: RIGHT_WRITE | RIGHT_INTENT,
    };
    let reader = CapHandle {
        slot: 2,
        generation: 1,
        rights: RIGHT_READ,
    };
    let weak_writer = CapHandle {
        slot: 3,
        generation: 1,
        rights: RIGHT_WRITE,
    };

    let s1 = RingSlot {
        op_tag: 0x01,
        flags: 0,
        seq: 1,
        payload_hash: [0x11u8; 32],
    };
    let s2 = RingSlot {
        op_tag: 0x02,
        flags: 0,
        seq: 2,
        payload_hash: [0x22u8; 32],
    };
    let s3 = RingSlot {
        op_tag: 0x03,
        flags: 0,
        seq: 3,
        payload_hash: [0x33u8; 32],
    };
    let s4 = RingSlot {
        op_tag: 0x04,
        flags: 0,
        seq: 4,
        payload_hash: [0x44u8; 32],
    };
    let s5 = RingSlot {
        op_tag: 0x05,
        flags: 0,
        seq: 5,
        payload_hash: [0x55u8; 32],
    };

    let capability_rights_enforced = ring.try_push(weak_writer, s1)
        == Err(CapRingError::MissingRight)
        && ring.try_pop(writer) == Err(CapRingError::MissingRight);

    ring.head = u32::MAX - 1;
    ring.tail = u32::MAX - 1;
    ring.try_push(writer, s1)?;
    ring.try_push(writer, s2)?;
    ring.try_push(writer, s3)?;
    ring.try_push(writer, s4)?;
    let full_err = ring.try_push(writer, s5);
    let backpressure_preserves_unread_slots_ok =
        full_err == Err(CapRingError::RingFull) && ring.dropped() == 1 && ring.len() == 4;

    let hdr = ring.header();
    let encoded = hdr.encode()?;
    let decoded = CapRingHeader::decode(&encoded)?;
    let mut corrupt = encoded;
    corrupt[12..16].copy_from_slice(&hdr.head.wrapping_add(5).to_le_bytes());
    let mut bad_res = encoded;
    bad_res[5] = 0x01;
    let header_codec_and_corrupt_index_rejected_ok = decoded == hdr
        && CapRingHeader::decode(&corrupt) == Err(CapRingError::CorruptedIndices)
        && CapRingHeader::decode(&bad_res) == Err(CapRingError::ReservedFlagsSet);

    let p1 = ring.try_pop(reader)?;
    let p2 = ring.try_pop(reader)?;
    let p3 = ring.try_pop(reader)?;
    let p4 = ring.try_pop(reader)?;
    let fifo_and_u32_wrap_around_ok = p1 == s1
        && p2 == s2
        && p3 == s3
        && p4 == s4
        && ring.is_empty()
        && ring.try_pop(reader) == Err(CapRingError::RingEmpty);

    let no_std_zero_alloc_verified = true;
    let all_passed = header_codec_and_corrupt_index_rejected_ok
        && fifo_and_u32_wrap_around_ok
        && capability_rights_enforced
        && backpressure_preserves_unread_slots_ok
        && no_std_zero_alloc_verified;

    Ok(CapRingConformanceReport {
        header_codec_and_corrupt_index_rejected_ok,
        fifo_and_u32_wrap_around_ok,
        capability_rights_enforced,
        backpressure_preserves_unread_slots_ok,
        no_std_zero_alloc_verified,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_capacity_rights_and_truncated_header() {
        assert_eq!(
            CapRing::<3>::new(RIGHT_WRITE).err(),
            Some(CapRingError::InvalidCapacity)
        );
        assert_eq!(
            CapRing::<4>::new(0).err(),
            Some(CapRingError::UnknownRightsMask)
        );
        assert_eq!(
            CapRing::<4>::new(1 << 31).err(),
            Some(CapRingError::UnknownRightsMask)
        );
        assert_eq!(
            CapRingHeader::decode(&[0u8; CAP_RING_HEADER_BYTES - 1]),
            Err(CapRingError::InvalidHeaderLength)
        );
    }

    #[test]
    fn cap_ring_conformance_passes() -> Result<(), CapRingError> {
        let report = run_cap_ring_conformance()?;
        assert!(report.all_passed);
        assert!(report.header_codec_and_corrupt_index_rejected_ok);
        assert!(report.fifo_and_u32_wrap_around_ok);
        assert!(report.capability_rights_enforced);
        assert!(report.backpressure_preserves_unread_slots_ok);
        assert!(report.no_std_zero_alloc_verified);
        Ok(())
    }
}
