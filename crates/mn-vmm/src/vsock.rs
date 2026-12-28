//! Pure-Rust `virtio-vsock` header codec, Firecracker UDS mux handshake parser, and
//! credit-based flow-control stream router (`MN-0.2` / `MN-0.3`).

use std::collections::BTreeMap;

/// Fixed byte width of the standard `virtio_vsock_hdr` frame header.
pub const VIRTIO_VSOCK_HDR_BYTES: usize = 44;

/// Reserved `virtio-vsock` CID for the hypervisor.
pub const VSOCK_CID_HYPERVISOR: u64 = 0;

/// Reserved `virtio-vsock` CID for local loopback.
pub const VSOCK_CID_LOCAL: u64 = 1;

/// Reserved `virtio-vsock` CID for the host daemon.
pub const VSOCK_CID_HOST: u64 = 2;

/// Lowest valid guest microVM CID.
pub const VSOCK_MIN_GUEST_CID: u64 = 3;

/// Default host port serving `ADR-0033` Host RPC over `virtio-vsock`.
pub const VSOCK_PORT_HOST_RPC: u32 = 9400;

/// Default host port serving the credential proxy airlock over `virtio-vsock`.
pub const VSOCK_PORT_PROXY_AIRLOCK: u32 = 9401;

/// Default host port streaming headless QOI tiles over `virtio-vsock`.
pub const VSOCK_PORT_TILE_STREAM: u32 = 9402;

/// Default host port serving `ADR-0037` Tier B interactive browser viewports over `virtio-vsock`.
pub const VSOCK_PORT_VIEWPORT: u32 = 9403;

/// Hard maximum payload bytes accepted in one `Rw` frame.
pub const VSOCK_MAX_PAYLOAD_BYTES: u32 = 65_536;

/// Default host receive buffer credit window advertised per connection.
pub const DEFAULT_RX_BUF_ALLOC: u32 = 65_536;

/// Hard upper bound on concurrent `virtio-vsock` connections per guest router.
pub const MAX_VSOCK_CONNS: usize = 32;

/// `virtio-vsock` socket type (`VIRTIO_VSOCK_TYPE_STREAM = 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum VsockType {
    Stream = 1,
}

impl VsockType {
    fn from_u16(val: u16) -> Result<Self, VsockError> {
        match val {
            1 => Ok(Self::Stream),
            _ => Err(VsockError::InvalidType),
        }
    }
}

/// `virtio-vsock` control and data opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum VsockOp {
    Request = 1,
    Response = 2,
    Rst = 3,
    Shutdown = 4,
    Rw = 5,
    CreditUpdate = 6,
    CreditRequest = 7,
}

impl VsockOp {
    fn from_u16(val: u16) -> Result<Self, VsockError> {
        match val {
            1 => Ok(Self::Request),
            2 => Ok(Self::Response),
            3 => Ok(Self::Rst),
            4 => Ok(Self::Shutdown),
            5 => Ok(Self::Rw),
            6 => Ok(Self::CreditUpdate),
            7 => Ok(Self::CreditRequest),
            _ => Err(VsockError::InvalidOp),
        }
    }
}

/// Typed errors emitted by `virtio-vsock` framing, mux handshakes, and credit routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VsockError {
    InvalidHeaderLength,
    InvalidType,
    InvalidOp,
    ReservedCid,
    PayloadTooLarge,
    UnexpectedControlPayload,
    InvalidMuxHandshake,
    PortNotAllowed,
    ConnectionLimitReached,
    UnknownConnection,
    InvalidStateTransition,
    CreditExhausted,
    PeerCreditMismatch,
}

/// Canonical 44-byte little-endian `virtio_vsock_hdr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VsockHdr {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub sock_type: VsockType,
    pub op: VsockOp,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VsockHdr {
    /// Encodes the header into canonical 44-byte little-endian wire format.
    pub fn encode(&self) -> Result<[u8; VIRTIO_VSOCK_HDR_BYTES], VsockError> {
        if self.len > VSOCK_MAX_PAYLOAD_BYTES {
            return Err(VsockError::PayloadTooLarge);
        }
        if self.op != VsockOp::Rw && self.len != 0 {
            return Err(VsockError::UnexpectedControlPayload);
        }
        let mut out = [0u8; VIRTIO_VSOCK_HDR_BYTES];
        out[0..8].copy_from_slice(&self.src_cid.to_le_bytes());
        out[8..16].copy_from_slice(&self.dst_cid.to_le_bytes());
        out[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        out[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        out[24..28].copy_from_slice(&self.len.to_le_bytes());
        out[28..30].copy_from_slice(&(self.sock_type as u16).to_le_bytes());
        out[30..32].copy_from_slice(&(self.op as u16).to_le_bytes());
        out[32..36].copy_from_slice(&self.flags.to_le_bytes());
        out[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        out[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
        Ok(out)
    }

    /// Decodes and validates a 44-byte little-endian `virtio_vsock_hdr`.
    pub fn decode(bytes: &[u8]) -> Result<Self, VsockError> {
        if bytes.len() != VIRTIO_VSOCK_HDR_BYTES {
            return Err(VsockError::InvalidHeaderLength);
        }
        let src_cid = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let dst_cid = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let src_port = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let dst_port = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let len = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let sock_type = VsockType::from_u16(u16::from_le_bytes([bytes[28], bytes[29]]))?;
        let op = VsockOp::from_u16(u16::from_le_bytes([bytes[30], bytes[31]]))?;
        let flags = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let buf_alloc = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let fwd_cnt = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);

        if len > VSOCK_MAX_PAYLOAD_BYTES {
            return Err(VsockError::PayloadTooLarge);
        }
        if op != VsockOp::Rw && len != 0 {
            return Err(VsockError::UnexpectedControlPayload);
        }
        Ok(Self {
            src_cid,
            dst_cid,
            src_port,
            dst_port,
            len,
            sock_type,
            op,
            flags,
            buf_alloc,
            fwd_cnt,
        })
    }
}

fn parse_strict_port_line(line: &str, prefix: &str) -> Result<u32, VsockError> {
    if line.contains('\r') || line.contains('\0') {
        return Err(VsockError::InvalidMuxHandshake);
    }
    let body = line
        .strip_suffix('\n')
        .ok_or(VsockError::InvalidMuxHandshake)?;
    let num_str = body
        .strip_prefix(prefix)
        .ok_or(VsockError::InvalidMuxHandshake)?;
    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VsockError::InvalidMuxHandshake);
    }
    let port = num_str
        .parse::<u32>()
        .map_err(|_| VsockError::InvalidMuxHandshake)?;
    if port == 0 {
        return Err(VsockError::InvalidMuxHandshake);
    }
    Ok(port)
}

/// Formats a Firecracker host-to-guest UDS mux connect command (`CONNECT <port>\n`).
pub fn format_mux_connect(port: u32) -> Result<String, VsockError> {
    if port == 0 {
        return Err(VsockError::InvalidMuxHandshake);
    }
    Ok(format!("CONNECT {port}\n"))
}

/// Strictly parses a Firecracker UDS mux connect command, blocking CR/NUL/trailing smuggling.
pub fn parse_mux_connect(line: &str) -> Result<u32, VsockError> {
    parse_strict_port_line(line, "CONNECT ")
}

/// Formats a Firecracker UDS mux acknowledgment (`OK <local_port>\n`).
pub fn format_mux_ok(local_port: u32) -> Result<String, VsockError> {
    if local_port == 0 {
        return Err(VsockError::InvalidMuxHandshake);
    }
    Ok(format!("OK {local_port}\n"))
}

/// Strictly parses a Firecracker UDS mux acknowledgment, blocking CR/NUL/trailing smuggling.
pub fn parse_mux_ok(line: &str) -> Result<u32, VsockError> {
    parse_strict_port_line(line, "OK ")
}

/// Lifecycle state of one multiplexed `virtio-vsock` stream connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VsockConnState {
    Connecting,
    Established,
    Shutdown,
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VsockConn {
    state: VsockConnState,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    host_rx_cnt: u32,
    host_fwd_cnt: u32,
    host_tx_cnt: u32,
}

/// Credit-based `virtio-vsock` stream router bound to a single guest CID and port allowlist.
#[derive(Debug, Clone)]
pub struct VsockRouter {
    guest_cid: u64,
    allowed_host_ports: Vec<u32>,
    host_buf_alloc: u32,
    conns: BTreeMap<(u32, u32), VsockConn>,
}

impl VsockRouter {
    /// Creates a new router for `guest_cid >= 3` with an explicit host port allowlist.
    pub fn new(
        guest_cid: u64,
        allowed_host_ports: Vec<u32>,
        host_buf_alloc: u32,
    ) -> Result<Self, VsockError> {
        if guest_cid < VSOCK_MIN_GUEST_CID {
            return Err(VsockError::ReservedCid);
        }
        if host_buf_alloc == 0 {
            return Err(VsockError::CreditExhausted);
        }
        Ok(Self {
            guest_cid,
            allowed_host_ports,
            host_buf_alloc,
            conns: BTreeMap::new(),
        })
    }

    /// Returns the number of currently active connections.
    pub fn active_connections(&self) -> usize {
        self.conns.len()
    }

    fn make_host_hdr(
        &self,
        guest_port: u32,
        host_port: u32,
        op: VsockOp,
        len: u32,
        fwd_cnt: u32,
    ) -> VsockHdr {
        VsockHdr {
            src_cid: VSOCK_CID_HOST,
            dst_cid: self.guest_cid,
            src_port: host_port,
            dst_port: guest_port,
            len,
            sock_type: VsockType::Stream,
            op,
            flags: 0,
            buf_alloc: self.host_buf_alloc,
            fwd_cnt,
        }
    }

    /// Accepts a guest `Request` targeting an allowlisted host port and returns `Response`.
    pub fn accept_guest_request(&mut self, hdr: &VsockHdr) -> Result<VsockHdr, VsockError> {
        if hdr.src_cid != self.guest_cid || hdr.dst_cid != VSOCK_CID_HOST {
            return Err(VsockError::ReservedCid);
        }
        if hdr.op != VsockOp::Request || hdr.len != 0 {
            return Err(VsockError::InvalidStateTransition);
        }
        if hdr.src_port == 0 || !self.allowed_host_ports.contains(&hdr.dst_port) {
            return Err(VsockError::PortNotAllowed);
        }
        let key = (hdr.src_port, hdr.dst_port);
        if self.conns.contains_key(&key) {
            return Err(VsockError::InvalidStateTransition);
        }
        if self.conns.len() >= MAX_VSOCK_CONNS {
            return Err(VsockError::ConnectionLimitReached);
        }
        self.conns.insert(
            key,
            VsockConn {
                state: VsockConnState::Established,
                peer_buf_alloc: hdr.buf_alloc,
                peer_fwd_cnt: hdr.fwd_cnt,
                host_rx_cnt: 0,
                host_fwd_cnt: 0,
                host_tx_cnt: 0,
            },
        );
        Ok(self.make_host_hdr(hdr.src_port, hdr.dst_port, VsockOp::Response, 0, 0))
    }

    /// Validates an incoming guest `Rw` frame against host receive credit and returns remaining credit.
    pub fn receive_guest_rw(
        &mut self,
        hdr: &VsockHdr,
        payload_len: u32,
    ) -> Result<u32, VsockError> {
        if hdr.src_cid != self.guest_cid || hdr.dst_cid != VSOCK_CID_HOST {
            return Err(VsockError::ReservedCid);
        }
        if hdr.op != VsockOp::Rw {
            return Err(VsockError::InvalidStateTransition);
        }
        if payload_len == 0 || payload_len != hdr.len || payload_len > VSOCK_MAX_PAYLOAD_BYTES {
            return Err(VsockError::PayloadTooLarge);
        }
        let conn = self
            .conns
            .get_mut(&(hdr.src_port, hdr.dst_port))
            .ok_or(VsockError::UnknownConnection)?;
        if conn.state != VsockConnState::Established {
            return Err(VsockError::InvalidStateTransition);
        }
        let buffered = conn.host_rx_cnt.wrapping_sub(conn.host_fwd_cnt);
        let available = self.host_buf_alloc.saturating_sub(buffered);
        if payload_len > available {
            return Err(VsockError::CreditExhausted);
        }
        conn.host_rx_cnt = conn.host_rx_cnt.wrapping_add(payload_len);
        Ok(available - payload_len)
    }

    /// Advances host receive consumption (capped at `host_rx_cnt`) and emits `CreditUpdate`.
    pub fn host_consume_rx(
        &mut self,
        guest_port: u32,
        host_port: u32,
        consumed: u32,
    ) -> Result<VsockHdr, VsockError> {
        let conn = self
            .conns
            .get_mut(&(guest_port, host_port))
            .ok_or(VsockError::UnknownConnection)?;
        if conn.state != VsockConnState::Established {
            return Err(VsockError::InvalidStateTransition);
        }
        let pending = conn.host_rx_cnt.wrapping_sub(conn.host_fwd_cnt);
        let delta = consumed.min(pending);
        conn.host_fwd_cnt = conn.host_fwd_cnt.wrapping_add(delta);
        let fwd_cnt = conn.host_fwd_cnt;
        Ok(self.make_host_hdr(guest_port, host_port, VsockOp::CreditUpdate, 0, fwd_cnt))
    }

    /// Emits a host-to-guest `Rw` frame only when sufficient peer credit is available.
    pub fn send_host_rw(
        &mut self,
        guest_port: u32,
        host_port: u32,
        payload_len: u32,
    ) -> Result<VsockHdr, VsockError> {
        if payload_len == 0 || payload_len > VSOCK_MAX_PAYLOAD_BYTES {
            return Err(VsockError::PayloadTooLarge);
        }
        let conn = self
            .conns
            .get_mut(&(guest_port, host_port))
            .ok_or(VsockError::UnknownConnection)?;
        if conn.state != VsockConnState::Established {
            return Err(VsockError::InvalidStateTransition);
        }
        let in_flight = conn.host_tx_cnt.wrapping_sub(conn.peer_fwd_cnt);
        let available = conn.peer_buf_alloc.saturating_sub(in_flight);
        if payload_len > available {
            return Err(VsockError::CreditExhausted);
        }
        conn.host_tx_cnt = conn.host_tx_cnt.wrapping_add(payload_len);
        let fwd_cnt = conn.host_fwd_cnt;
        Ok(self.make_host_hdr(guest_port, host_port, VsockOp::Rw, payload_len, fwd_cnt))
    }

    /// Applies a guest `CreditUpdate` while rejecting forged `fwd_cnt` ahead of `host_tx_cnt`.
    pub fn apply_guest_credit_update(&mut self, hdr: &VsockHdr) -> Result<(), VsockError> {
        if hdr.src_cid != self.guest_cid || hdr.dst_cid != VSOCK_CID_HOST {
            return Err(VsockError::ReservedCid);
        }
        if hdr.op != VsockOp::CreditUpdate || hdr.len != 0 {
            return Err(VsockError::InvalidStateTransition);
        }
        let conn = self
            .conns
            .get_mut(&(hdr.src_port, hdr.dst_port))
            .ok_or(VsockError::UnknownConnection)?;
        let advance = hdr.fwd_cnt.wrapping_sub(conn.peer_fwd_cnt);
        let in_flight = conn.host_tx_cnt.wrapping_sub(conn.peer_fwd_cnt);
        if advance > in_flight {
            return Err(VsockError::PeerCreditMismatch);
        }
        conn.peer_fwd_cnt = hdr.fwd_cnt;
        conn.peer_buf_alloc = hdr.buf_alloc;
        Ok(())
    }

    /// Resets and removes a connection, reclaiming its slot immediately.
    pub fn close_connection(
        &mut self,
        guest_port: u32,
        host_port: u32,
    ) -> Result<VsockHdr, VsockError> {
        let conn = self
            .conns
            .remove(&(guest_port, host_port))
            .ok_or(VsockError::UnknownConnection)?;
        Ok(self.make_host_hdr(guest_port, host_port, VsockOp::Rst, 0, conn.host_fwd_cnt))
    }
}

/// Deterministic conformance report for `virtio-vsock` framing, mux, and credit control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VsockConformanceReport {
    pub hdr_codec_round_trip_ok: bool,
    pub mux_handshake_and_smuggling_rejected_ok: bool,
    pub port_allowlist_and_cid_enforced: bool,
    pub credit_flow_control_and_overrun_blocked: bool,
    pub conn_limit_and_reset_reclaim_ok: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `virtio-vsock` framing, mux, and credit-control conformance suite.
pub fn run_vsock_conformance() -> Result<VsockConformanceReport, VsockError> {
    let sample_hdr = VsockHdr {
        src_cid: 3,
        dst_cid: VSOCK_CID_HOST,
        src_port: 50_001,
        dst_port: VSOCK_PORT_HOST_RPC,
        len: 128,
        sock_type: VsockType::Stream,
        op: VsockOp::Rw,
        flags: 0,
        buf_alloc: DEFAULT_RX_BUF_ALLOC,
        fwd_cnt: 64,
    };
    let wire = sample_hdr.encode()?;
    let decoded = VsockHdr::decode(&wire)?;
    let hdr_codec_round_trip_ok = decoded == sample_hdr
        && VsockHdr::decode(&wire[..43]) == Err(VsockError::InvalidHeaderLength);

    let connect_line = format_mux_connect(VSOCK_PORT_HOST_RPC)?;
    let ok_line = format_mux_ok(50_001)?;
    let mux_handshake_and_smuggling_rejected_ok = parse_mux_connect(&connect_line)?
        == VSOCK_PORT_HOST_RPC
        && parse_mux_ok(&ok_line)? == 50_001
        && parse_mux_connect("CONNECT 9400\r\n") == Err(VsockError::InvalidMuxHandshake)
        && parse_mux_connect("CONNECT 9400 \n") == Err(VsockError::InvalidMuxHandshake)
        && parse_mux_ok("OK 0\n") == Err(VsockError::InvalidMuxHandshake)
        && parse_mux_ok("OK 9400\0\n") == Err(VsockError::InvalidMuxHandshake);

    let mut router = VsockRouter::new(
        3,
        vec![VSOCK_PORT_HOST_RPC, VSOCK_PORT_PROXY_AIRLOCK],
        1_024,
    )?;
    let bad_cid_req = VsockHdr {
        src_cid: VSOCK_CID_LOCAL,
        dst_cid: VSOCK_CID_HOST,
        src_port: 40_000,
        dst_port: VSOCK_PORT_HOST_RPC,
        len: 0,
        sock_type: VsockType::Stream,
        op: VsockOp::Request,
        flags: 0,
        buf_alloc: 512,
        fwd_cnt: 0,
    };
    let bad_port_req = VsockHdr {
        src_cid: 3,
        dst_port: 22,
        ..bad_cid_req
    };
    let good_req = VsockHdr {
        src_cid: 3,
        dst_port: VSOCK_PORT_HOST_RPC,
        ..bad_cid_req
    };
    let port_allowlist_and_cid_enforced =
        VsockRouter::new(VSOCK_CID_HOST, vec![VSOCK_PORT_HOST_RPC], 1_024).is_err()
            && router.accept_guest_request(&bad_cid_req) == Err(VsockError::ReservedCid)
            && router.accept_guest_request(&bad_port_req) == Err(VsockError::PortNotAllowed)
            && router.accept_guest_request(&good_req)?.op == VsockOp::Response;

    let rx_ok = VsockHdr {
        src_cid: 3,
        dst_cid: VSOCK_CID_HOST,
        src_port: 40_000,
        dst_port: VSOCK_PORT_HOST_RPC,
        len: 768,
        sock_type: VsockType::Stream,
        op: VsockOp::Rw,
        flags: 0,
        buf_alloc: 512,
        fwd_cnt: 0,
    };
    let rx_over = VsockHdr { len: 512, ..rx_ok };
    let rem_before = router.receive_guest_rw(&rx_ok, 768)?;
    let over_blocked = router.receive_guest_rw(&rx_over, 512) == Err(VsockError::CreditExhausted);
    let cu = router.host_consume_rx(40_000, VSOCK_PORT_HOST_RPC, 512)?;
    let rem_after = router.receive_guest_rw(&rx_over, 512)?;
    let tx_ok = router.send_host_rw(40_000, VSOCK_PORT_HOST_RPC, 512)?;
    let tx_over = router.send_host_rw(40_000, VSOCK_PORT_HOST_RPC, 1);
    let forged_cu = VsockHdr {
        op: VsockOp::CreditUpdate,
        len: 0,
        fwd_cnt: 999,
        ..rx_ok
    };
    let real_cu = VsockHdr {
        op: VsockOp::CreditUpdate,
        len: 0,
        fwd_cnt: 512,
        buf_alloc: 512,
        ..rx_ok
    };
    let credit_forged_rejected =
        router.apply_guest_credit_update(&forged_cu) == Err(VsockError::PeerCreditMismatch);
    router.apply_guest_credit_update(&real_cu)?;
    let tx_reopened = router.send_host_rw(40_000, VSOCK_PORT_HOST_RPC, 256)?;
    let credit_flow_control_and_overrun_blocked = rem_before == 256
        && over_blocked
        && cu.fwd_cnt == 512
        && rem_after == 256
        && tx_ok.len == 512
        && tx_over == Err(VsockError::CreditExhausted)
        && credit_forged_rejected
        && tx_reopened.len == 256;

    for port in 40_001u32..40_032 {
        let req = VsockHdr {
            src_port: port,
            ..good_req
        };
        router.accept_guest_request(&req)?;
    }
    let cap_req = VsockHdr {
        src_port: 49_999,
        ..good_req
    };
    let cap_hit = router.accept_guest_request(&cap_req) == Err(VsockError::ConnectionLimitReached);
    let rst = router.close_connection(40_000, VSOCK_PORT_HOST_RPC)?;
    let reopened = router.accept_guest_request(&cap_req)?;
    let conn_limit_and_reset_reclaim_ok =
        cap_hit && rst.op == VsockOp::Rst && reopened.op == VsockOp::Response;

    let all_passed = hdr_codec_round_trip_ok
        && mux_handshake_and_smuggling_rejected_ok
        && port_allowlist_and_cid_enforced
        && credit_flow_control_and_overrun_blocked
        && conn_limit_and_reset_reclaim_ok;

    Ok(VsockConformanceReport {
        hdr_codec_round_trip_ok,
        mux_handshake_and_smuggling_rejected_ok,
        port_allowlist_and_cid_enforced,
        credit_flow_control_and_overrun_blocked,
        conn_limit_and_reset_reclaim_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_rejects_control_payload_bad_type_op_and_oversize() {
        let bad_ctrl = VsockHdr {
            src_cid: 3,
            dst_cid: VSOCK_CID_HOST,
            src_port: 1000,
            dst_port: VSOCK_PORT_HOST_RPC,
            len: 1,
            sock_type: VsockType::Stream,
            op: VsockOp::Request,
            flags: 0,
            buf_alloc: 1024,
            fwd_cnt: 0,
        };
        assert_eq!(bad_ctrl.encode(), Err(VsockError::UnexpectedControlPayload));

        let oversize = VsockHdr {
            op: VsockOp::Rw,
            len: VSOCK_MAX_PAYLOAD_BYTES + 1,
            ..bad_ctrl
        };
        assert_eq!(oversize.encode(), Err(VsockError::PayloadTooLarge));

        let Ok(mut raw) = (VsockHdr { len: 0, ..bad_ctrl }).encode() else {
            panic!("valid header must encode");
        };
        raw[28] = 9;
        assert_eq!(VsockHdr::decode(&raw), Err(VsockError::InvalidType));
        raw[28] = 1;
        raw[30] = 99;
        assert_eq!(VsockHdr::decode(&raw), Err(VsockError::InvalidOp));
    }

    #[test]
    fn wrapping_u32_credit_accounting_survives_counter_wrap() -> Result<(), VsockError> {
        let mut router = VsockRouter::new(3, vec![VSOCK_PORT_TILE_STREAM], 1_024)?;
        let req = VsockHdr {
            src_cid: 3,
            dst_cid: VSOCK_CID_HOST,
            src_port: 55_000,
            dst_port: VSOCK_PORT_TILE_STREAM,
            len: 0,
            sock_type: VsockType::Stream,
            op: VsockOp::Request,
            flags: 0,
            buf_alloc: 1_024,
            fwd_cnt: u32::MAX - 100,
        };
        router.accept_guest_request(&req)?;
        if let Some(conn) = router.conns.get_mut(&(55_000, VSOCK_PORT_TILE_STREAM)) {
            conn.host_tx_cnt = u32::MAX - 100;
            conn.peer_fwd_cnt = u32::MAX - 100;
        }
        let sent = router.send_host_rw(55_000, VSOCK_PORT_TILE_STREAM, 256)?;
        assert_eq!(sent.len, 256);
        let wrapped_cu = VsockHdr {
            op: VsockOp::CreditUpdate,
            fwd_cnt: 155,
            buf_alloc: 1_024,
            ..req
        };
        router.apply_guest_credit_update(&wrapped_cu)?;
        assert_eq!(
            router
                .send_host_rw(55_000, VSOCK_PORT_TILE_STREAM, 1_024)?
                .len,
            1_024
        );
        Ok(())
    }

    #[test]
    fn vsock_conformance_passes() -> Result<(), VsockError> {
        let report = run_vsock_conformance()?;
        assert!(report.all_passed);
        assert!(report.hdr_codec_round_trip_ok);
        assert!(report.mux_handshake_and_smuggling_rejected_ok);
        assert!(report.port_allowlist_and_cid_enforced);
        assert!(report.credit_flow_control_and_overrun_blocked);
        assert!(report.conn_limit_and_reset_reclaim_ok);
        Ok(())
    }
}
