//! `#![no_std]` `EXT_TAG_TRACE_CTX` (`24 B`) Ring-1 TLV codec.

use crate::{ExtTlvHeader, TLV_HEADER_BYTES, TlvError};

/// Additive non-critical Ring-1 TLV tag for correlation trace context.
pub const EXT_TAG_TRACE_CTX: u16 = 0x0001;

/// Fixed byte width of an encoded [`TraceContext`] payload (`16 B trace_id + 8 B span_id`).
pub const TRACE_CTX_BYTES: usize = 24;

/// Fixed byte width of an encoded `EXT_TAG_TRACE_CTX` TLV frame (`5 + 24`).
pub const TRACE_TLV_FRAME_BYTES: usize = TLV_HEADER_BYTES + TRACE_CTX_BYTES;

/// Fixed `24 B` trace and span correlation context carried across `AbiOp::TraceBind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
}

const fn all_zero(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

impl TraceContext {
    /// Returns `true` when both `trace_id` and `span_id` are non-zero.
    pub const fn is_valid(self) -> bool {
        !all_zero(&self.trace_id) && !all_zero(&self.span_id)
    }

    /// Serializes `trace_id || span_id` into `24` canonical bytes.
    pub const fn to_bytes(self) -> [u8; TRACE_CTX_BYTES] {
        let mut out = [0u8; TRACE_CTX_BYTES];
        let mut i = 0;
        while i < 16 {
            out[i] = self.trace_id[i];
            i += 1;
        }
        let mut j = 0;
        while j < 8 {
            out[16 + j] = self.span_id[j];
            j += 1;
        }
        out
    }

    /// Deserializes `24` canonical bytes into a [`TraceContext`].
    pub const fn from_bytes(bytes: &[u8; TRACE_CTX_BYTES]) -> Self {
        let mut trace_id = [0u8; 16];
        let mut span_id = [0u8; 8];
        let mut i = 0;
        while i < 16 {
            trace_id[i] = bytes[i];
            i += 1;
        }
        let mut j = 0;
        while j < 8 {
            span_id[j] = bytes[16 + j];
            j += 1;
        }
        Self { trace_id, span_id }
    }

    /// Encodes a non-critical `EXT_TAG_TRACE_CTX` TLV frame (`29` bytes).
    pub const fn encode_ext_tlv(self) -> [u8; TRACE_TLV_FRAME_BYTES] {
        let hdr = ExtTlvHeader {
            tag: EXT_TAG_TRACE_CTX,
            critical: false,
            len: TRACE_CTX_BYTES as u16,
        }
        .encode();
        let payload = self.to_bytes();
        let mut out = [0u8; TRACE_TLV_FRAME_BYTES];
        let mut i = 0;
        while i < TLV_HEADER_BYTES {
            out[i] = hdr[i];
            i += 1;
        }
        let mut j = 0;
        while j < TRACE_CTX_BYTES {
            out[TLV_HEADER_BYTES + j] = payload[j];
            j += 1;
        }
        out
    }

    /// Decodes and validates a non-critical `EXT_TAG_TRACE_CTX` TLV frame.
    pub fn decode_ext_tlv(frame: &[u8]) -> Result<Self, TlvError> {
        if frame.len() < TLV_HEADER_BYTES {
            return Err(TlvError::TruncatedHeader);
        }
        if frame.len() < TRACE_TLV_FRAME_BYTES {
            return Err(TlvError::TruncatedPayload);
        }
        if frame.len() > TRACE_TLV_FRAME_BYTES {
            return Err(TlvError::InvalidPayload);
        }
        let hdr = ExtTlvHeader::decode(frame)?;
        if hdr.tag != EXT_TAG_TRACE_CTX || hdr.critical || hdr.len != TRACE_CTX_BYTES as u16 {
            return Err(TlvError::InvalidPayload);
        }
        let mut payload = [0u8; TRACE_CTX_BYTES];
        payload.copy_from_slice(&frame[TLV_HEADER_BYTES..TRACE_TLV_FRAME_BYTES]);
        let ctx = Self::from_bytes(&payload);
        if !ctx.is_valid() {
            return Err(TlvError::InvalidPayload);
        }
        Ok(ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_ctx_tlv_round_trips_and_rejects_bad_frames() {
        let ctx = TraceContext {
            trace_id: [0x11; 16],
            span_id: [0x22; 8],
        };
        assert!(ctx.is_valid());
        let frame = ctx.encode_ext_tlv();
        assert_eq!(frame.len(), TRACE_TLV_FRAME_BYTES);
        assert_eq!(TraceContext::decode_ext_tlv(&frame), Ok(ctx));
        assert_eq!(TraceContext::from_bytes(&ctx.to_bytes()), ctx);

        assert_eq!(
            TraceContext::decode_ext_tlv(&frame[..TLV_HEADER_BYTES - 1]),
            Err(TlvError::TruncatedHeader)
        );
        assert_eq!(
            TraceContext::decode_ext_tlv(&frame[..TRACE_TLV_FRAME_BYTES - 1]),
            Err(TlvError::TruncatedPayload)
        );
        let mut extra = [0u8; TRACE_TLV_FRAME_BYTES + 1];
        extra[..TRACE_TLV_FRAME_BYTES].copy_from_slice(&frame);
        assert_eq!(
            TraceContext::decode_ext_tlv(&extra),
            Err(TlvError::InvalidPayload)
        );

        let mut bad_tag = frame;
        bad_tag[0] = 0x09;
        assert_eq!(
            TraceContext::decode_ext_tlv(&bad_tag),
            Err(TlvError::InvalidPayload)
        );

        let mut critical = frame;
        critical[2] = crate::TLV_FLAG_CRITICAL;
        assert_eq!(
            TraceContext::decode_ext_tlv(&critical),
            Err(TlvError::InvalidPayload)
        );

        let zero_trace = TraceContext {
            trace_id: [0; 16],
            span_id: [1; 8],
        }
        .encode_ext_tlv();
        assert_eq!(
            TraceContext::decode_ext_tlv(&zero_trace),
            Err(TlvError::InvalidPayload)
        );

        let zero_span = TraceContext {
            trace_id: [1; 16],
            span_id: [0; 8],
        }
        .encode_ext_tlv();
        assert_eq!(
            TraceContext::decode_ext_tlv(&zero_span),
            Err(TlvError::InvalidPayload)
        );
    }
}
