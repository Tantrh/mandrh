//! `#![no_std]` `ADR-0033` Mandrh Host RPC wire constants and frame header codec.

/// Negotiated capability flag mirroring `Tantrh/sharbh` `CapFlags::MANDRH_HOST_V1`.
pub const CAP_FLAG_MANDRH_HOST_V1: u64 = 1 << 37;

/// Negotiated capability flag mirroring `Tantrh/sharbh` `CapFlags::BROWSER_VIEWPORT_V1`.
pub const CAP_FLAG_BROWSER_VIEWPORT_V1: u64 = 1 << 47;

/// Additive non-critical Ring-1 TLV tag mirroring `EXT_TAG_MANDRH_ATTEST`.
pub const EXT_TAG_MANDRH_ATTEST: u16 = 0x0007;

/// Inclusive start of reserved `ADR-0033` Mandrh Host RPC opcode range.
pub const MANDRH_RPC_RANGE_START: u16 = 0x0D90;

/// Inclusive end of reserved `ADR-0033` Mandrh Host RPC opcode range.
pub const MANDRH_RPC_RANGE_END: u16 = 0x0D9F;

/// Inclusive start of reserved `ADR-0037` browser viewport RPC opcode range.
pub const VIEWPORT_RPC_RANGE_START: u16 = 0x0DA0;

/// Inclusive end of reserved `ADR-0037` browser viewport RPC opcode range.
pub const VIEWPORT_RPC_RANGE_END: u16 = 0x0DAF;

/// Fixed byte width of an encoded [`HostRpcFrameHeader`].
pub const RPC_HEADER_BYTES: usize = 12;

/// Negotiated header flag signaling an extension TLV trailer after the payload.
pub const HOST_RPC_FLAG_EXT_TLV: u16 = 0x0001;

/// Additive TLV tag mirroring `Tantrh/sharbh` `EXT_TAG_TRACE_CTX`.
pub const EXT_TAG_TRACE_CTX: u16 = 0x0001;

/// Exact byte length of `EXT_TAG_TRACE_CTX` raw payload (`TraceId(16)` + `SpanId(8)`).
pub const TRACE_CTX_BYTES: usize = 24;

/// Maximum `stderr_tail` length carried inside `HostStatusV2` (`4 KiB`).
pub const MAX_HOST_STATUS_STDERR_TAIL_BYTES: usize = 4 * 1024;

/// Reserved `ADR-0033` / `ADR-0040` Host RPC opcodes shared with `Tantrh/sharbh`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum HostRpcOp {
    HostStatus = 0x0D90,
    WorldFork = 0x0D91,
    WorldCommit = 0x0D92,
    WorldAbort = 0x0D93,
    AttestQuote = 0x0D94,
    UkiStatus = 0x0D95,
    UkiBless = 0x0D96,
    HostStatusV2 = 0x0D97,
    WorldForkV2 = 0x0D98,
}

impl HostRpcOp {
    /// Complete ordered table of defined `ADR-0033` / `ADR-0040` Host RPC opcodes.
    pub const ALL: [Self; 9] = [
        Self::HostStatus,
        Self::WorldFork,
        Self::WorldCommit,
        Self::WorldAbort,
        Self::AttestQuote,
        Self::UkiStatus,
        Self::UkiBless,
        Self::HostStatusV2,
        Self::WorldForkV2,
    ];

    /// Parses a 16-bit opcode into a [`HostRpcOp`].
    pub const fn from_u16(code: u16) -> Option<Self> {
        match code {
            0x0D90 => Some(Self::HostStatus),
            0x0D91 => Some(Self::WorldFork),
            0x0D92 => Some(Self::WorldCommit),
            0x0D93 => Some(Self::WorldAbort),
            0x0D94 => Some(Self::AttestQuote),
            0x0D95 => Some(Self::UkiStatus),
            0x0D96 => Some(Self::UkiBless),
            0x0D97 => Some(Self::HostStatusV2),
            0x0D98 => Some(Self::WorldForkV2),
            _ => None,
        }
    }

    /// Returns the numeric wire opcode value.
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

/// Typed wire-level errors for `ADR-0033` Host RPC negotiation and header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcWireError {
    CapabilityNotNegotiated,
    TruncatedHeader,
    UnknownOpcode(u16),
    ReservedFlagsSet(u16),
}

/// Fixed 12-byte little-endian frame header for Mandrh Host RPC calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRpcFrameHeader {
    pub op: HostRpcOp,
    pub flags: u16,
    pub seq: u32,
    pub payload_len: u32,
}

impl HostRpcFrameHeader {
    /// Encodes the frame header into 12 canonical little-endian bytes.
    pub const fn encode(&self) -> [u8; RPC_HEADER_BYTES] {
        let op = self.op.as_u16().to_le_bytes();
        let flags = self.flags.to_le_bytes();
        let seq = self.seq.to_le_bytes();
        let len = self.payload_len.to_le_bytes();
        [
            op[0], op[1], flags[0], flags[1], seq[0], seq[1], seq[2], seq[3], len[0], len[1],
            len[2], len[3],
        ]
    }

    /// Returns `true` when the header signals a post-payload `EXT_TLV` trailer.
    pub const fn has_ext_tlv(&self) -> bool {
        (self.flags & HOST_RPC_FLAG_EXT_TLV) != 0
    }

    /// Decodes a frame header, failing closed on truncation, unknown opcode, or reserved flags.
    pub fn decode(bytes: &[u8]) -> Result<Self, RpcWireError> {
        if bytes.len() < RPC_HEADER_BYTES {
            return Err(RpcWireError::TruncatedHeader);
        }
        let op_raw = u16::from_le_bytes([bytes[0], bytes[1]]);
        let Some(op) = HostRpcOp::from_u16(op_raw) else {
            return Err(RpcWireError::UnknownOpcode(op_raw));
        };
        let flags = u16::from_le_bytes([bytes[2], bytes[3]]);
        if flags & !HOST_RPC_FLAG_EXT_TLV != 0 {
            return Err(RpcWireError::ReservedFlagsSet(flags));
        }
        let seq = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let payload_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        Ok(Self {
            op,
            flags,
            seq,
            payload_len,
        })
    }
}

/// Requires `CAP_FLAG_MANDRH_HOST_V1` (`1 << 37`) to be negotiated by the peer.
pub const fn negotiate_host_capability(peer_cap_flags: u64) -> Result<(), RpcWireError> {
    if (peer_cap_flags & CAP_FLAG_MANDRH_HOST_V1) == 0 {
        return Err(RpcWireError::CapabilityNotNegotiated);
    }
    Ok(())
}

/// Reserved `ADR-0037` interactive browser viewport RPC opcodes (`0x0DA0..=0x0DA5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ViewportRpcOp {
    SessionOpen = 0x0DA0,
    FramePull = 0x0DA1,
    InputSend = 0x0DA2,
    TakeoverRequest = 0x0DA3,
    TakeoverResume = 0x0DA4,
    SessionClose = 0x0DA5,
}

impl ViewportRpcOp {
    /// Complete ordered table of defined `ADR-0037` viewport RPC opcodes.
    pub const ALL: [Self; 6] = [
        Self::SessionOpen,
        Self::FramePull,
        Self::InputSend,
        Self::TakeoverRequest,
        Self::TakeoverResume,
        Self::SessionClose,
    ];

    /// Parses a 16-bit opcode into a [`ViewportRpcOp`].
    pub const fn from_u16(code: u16) -> Option<Self> {
        match code {
            0x0DA0 => Some(Self::SessionOpen),
            0x0DA1 => Some(Self::FramePull),
            0x0DA2 => Some(Self::InputSend),
            0x0DA3 => Some(Self::TakeoverRequest),
            0x0DA4 => Some(Self::TakeoverResume),
            0x0DA5 => Some(Self::SessionClose),
            _ => None,
        }
    }

    /// Returns the numeric wire opcode value.
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

/// Fixed 12-byte little-endian frame header for `ADR-0037` viewport RPC calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportRpcFrameHeader {
    pub op: ViewportRpcOp,
    pub flags: u16,
    pub seq: u32,
    pub payload_len: u32,
}

impl ViewportRpcFrameHeader {
    /// Encodes the frame header into 12 canonical little-endian bytes.
    pub const fn encode(&self) -> [u8; RPC_HEADER_BYTES] {
        let op = self.op.as_u16().to_le_bytes();
        let flags = self.flags.to_le_bytes();
        let seq = self.seq.to_le_bytes();
        let len = self.payload_len.to_le_bytes();
        [
            op[0], op[1], flags[0], flags[1], seq[0], seq[1], seq[2], seq[3], len[0], len[1],
            len[2], len[3],
        ]
    }

    /// Decodes a frame header, failing closed on truncation, unknown opcode, or reserved flags.
    pub fn decode(bytes: &[u8]) -> Result<Self, RpcWireError> {
        if bytes.len() < RPC_HEADER_BYTES {
            return Err(RpcWireError::TruncatedHeader);
        }
        let op_raw = u16::from_le_bytes([bytes[0], bytes[1]]);
        let Some(op) = ViewportRpcOp::from_u16(op_raw) else {
            return Err(RpcWireError::UnknownOpcode(op_raw));
        };
        let flags = u16::from_le_bytes([bytes[2], bytes[3]]);
        if flags != 0 {
            return Err(RpcWireError::ReservedFlagsSet(flags));
        }
        let seq = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let payload_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        Ok(Self {
            op,
            flags,
            seq,
            payload_len,
        })
    }
}

/// Requires both `CAP_FLAG_MANDRH_HOST_V1` (`1 << 37`) and `CAP_FLAG_BROWSER_VIEWPORT_V1` (`1 << 47`).
pub const fn negotiate_viewport_capability(peer_cap_flags: u64) -> Result<(), RpcWireError> {
    let required = CAP_FLAG_MANDRH_HOST_V1 | CAP_FLAG_BROWSER_VIEWPORT_V1;
    if (peer_cap_flags & required) != required {
        return Err(RpcWireError::CapabilityNotNegotiated);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcodes_are_unique_and_inside_adr0033_range() {
        assert_eq!(CAP_FLAG_MANDRH_HOST_V1, 1 << 37);
        assert_eq!(EXT_TAG_MANDRH_ATTEST, 0x0007);
        assert_eq!(HostRpcOp::ALL.len(), 9);
        for (idx, op) in HostRpcOp::ALL.iter().enumerate() {
            let code = op.as_u16();
            assert!((MANDRH_RPC_RANGE_START..=MANDRH_RPC_RANGE_END).contains(&code));
            assert_eq!(HostRpcOp::from_u16(code), Some(*op));
            for other in &HostRpcOp::ALL[idx + 1..] {
                assert_ne!(code, other.as_u16());
            }
        }
        assert_eq!(HostRpcOp::from_u16(0x0D8F), None);
        assert_eq!(HostRpcOp::from_u16(0x0D97), Some(HostRpcOp::HostStatusV2));
        assert_eq!(HostRpcOp::from_u16(0x0D98), Some(HostRpcOp::WorldForkV2));
        assert_eq!(HostRpcOp::from_u16(0x0D99), None);
    }

    #[test]
    fn frame_header_round_trips_and_rejects_bad_inputs() {
        let hdr = HostRpcFrameHeader {
            op: HostRpcOp::AttestQuote,
            flags: 0,
            seq: 42,
            payload_len: 45,
        };
        let encoded = hdr.encode();
        assert_eq!(HostRpcFrameHeader::decode(&encoded), Ok(hdr));
        assert!(!hdr.has_ext_tlv());

        let ext_hdr = HostRpcFrameHeader {
            op: HostRpcOp::HostStatusV2,
            flags: HOST_RPC_FLAG_EXT_TLV,
            seq: 43,
            payload_len: 29,
        };
        let ext_encoded = ext_hdr.encode();
        assert_eq!(HostRpcFrameHeader::decode(&ext_encoded), Ok(ext_hdr));
        assert!(ext_hdr.has_ext_tlv());

        assert_eq!(
            HostRpcFrameHeader::decode(&encoded[..11]),
            Err(RpcWireError::TruncatedHeader)
        );
        let mut bad_flags = encoded;
        bad_flags[2] = 0x02;
        assert_eq!(
            HostRpcFrameHeader::decode(&bad_flags),
            Err(RpcWireError::ReservedFlagsSet(2))
        );
        let mut bad_op = encoded;
        bad_op[0] = 0x9F;
        bad_op[1] = 0x0D;
        assert_eq!(
            HostRpcFrameHeader::decode(&bad_op),
            Err(RpcWireError::UnknownOpcode(0x0D9F))
        );
    }

    #[test]
    fn capability_negotiation_fails_closed() {
        assert_eq!(
            negotiate_host_capability(0),
            Err(RpcWireError::CapabilityNotNegotiated)
        );
        assert_eq!(
            negotiate_host_capability(1 << 36),
            Err(RpcWireError::CapabilityNotNegotiated)
        );
        assert_eq!(negotiate_host_capability(CAP_FLAG_MANDRH_HOST_V1), Ok(()));
    }

    #[test]
    fn viewport_opcodes_are_unique_and_inside_adr0037_range() {
        assert_eq!(CAP_FLAG_BROWSER_VIEWPORT_V1, 1 << 47);
        assert_eq!(ViewportRpcOp::ALL.len(), 6);
        for (idx, op) in ViewportRpcOp::ALL.iter().enumerate() {
            let code = op.as_u16();
            assert!((VIEWPORT_RPC_RANGE_START..=VIEWPORT_RPC_RANGE_END).contains(&code));
            assert_eq!(ViewportRpcOp::from_u16(code), Some(*op));
            for other in &ViewportRpcOp::ALL[idx + 1..] {
                assert_ne!(code, other.as_u16());
            }
        }
        assert_eq!(ViewportRpcOp::from_u16(0x0D9F), None);
        assert_eq!(ViewportRpcOp::from_u16(0x0DA6), None);
    }

    #[test]
    fn viewport_frame_header_round_trips_and_fails_closed() {
        let hdr = ViewportRpcFrameHeader {
            op: ViewportRpcOp::FramePull,
            flags: 0,
            seq: 99,
            payload_len: 128,
        };
        let encoded = hdr.encode();
        assert_eq!(ViewportRpcFrameHeader::decode(&encoded), Ok(hdr));
        assert_eq!(
            ViewportRpcFrameHeader::decode(&encoded[..11]),
            Err(RpcWireError::TruncatedHeader)
        );
        let mut bad_flags = encoded;
        bad_flags[3] = 0x02;
        assert_eq!(
            ViewportRpcFrameHeader::decode(&bad_flags),
            Err(RpcWireError::ReservedFlagsSet(0x0200))
        );
        let mut bad_op = encoded;
        bad_op[0] = 0xAF;
        bad_op[1] = 0x0D;
        assert_eq!(
            ViewportRpcFrameHeader::decode(&bad_op),
            Err(RpcWireError::UnknownOpcode(0x0DAF))
        );
    }

    #[test]
    fn viewport_capability_negotiation_requires_both_flags() {
        assert_eq!(
            negotiate_viewport_capability(0),
            Err(RpcWireError::CapabilityNotNegotiated)
        );
        assert_eq!(
            negotiate_viewport_capability(CAP_FLAG_MANDRH_HOST_V1),
            Err(RpcWireError::CapabilityNotNegotiated)
        );
        assert_eq!(
            negotiate_viewport_capability(CAP_FLAG_BROWSER_VIEWPORT_V1),
            Err(RpcWireError::CapabilityNotNegotiated)
        );
        assert_eq!(
            negotiate_viewport_capability(CAP_FLAG_MANDRH_HOST_V1 | CAP_FLAG_BROWSER_VIEWPORT_V1),
            Ok(())
        );
    }
}
