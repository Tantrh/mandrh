//! Pure-Rust Tier B `virtio-vsock` dirty-rect viewport server (`ADR-0037`).
//!
//! Enforces `CAP_FLAG_MANDRH_HOST_V1 | CAP_FLAG_BROWSER_VIEWPORT_V1`, verified
//! `EXT_TAG_MANDRH_ATTEST` TLV admission, SSRF and vault-domain egress denial,
//! bounded QOI dirty-rect frames, `32 MiB/s` bandwidth caps, interactive takeover
//! state transitions, shortcut lockdown, idle reaping, and zeroized teardown.

use crate::proxy_airlock::is_ssrf_host;
use crate::tiles::{
    DirtyTileRect, MAX_TILE_HEIGHT, MAX_TILE_WIDTH, TileError, decode_qoi_rgba, encode_qoi_rgba,
};
use crate::vsock::{
    DEFAULT_RX_BUF_ALLOC, VSOCK_CID_HOST, VSOCK_MAX_PAYLOAD_BYTES, VSOCK_PORT_VIEWPORT, VsockError,
    VsockHdr, VsockOp, VsockRouter, VsockType,
};
use mn_abi::rpc::{
    CAP_FLAG_BROWSER_VIEWPORT_V1, CAP_FLAG_MANDRH_HOST_V1, EXT_TAG_MANDRH_ATTEST, RpcWireError,
    ViewportRpcFrameHeader, ViewportRpcOp, negotiate_viewport_capability,
};
use mn_abi::{AttestTier, ExtTlvHeader, MemSafety, TLV_HEADER_BYTES};
use std::collections::BTreeMap;

/// Maximum concurrent Tier B interactive browser viewport sessions per host.
pub const MAX_TIER_B_SESSIONS: usize = 2;

/// Minimum allowed viewport dimension in pixels.
pub const MIN_VIEWPORT_DIM: u16 = 1;

/// Maximum allowed viewport dimension in pixels.
pub const MAX_VIEWPORT_DIM: u16 = 4_096;

/// Default viewport width in pixels.
pub const DEFAULT_VIEWPORT_WIDTH: u16 = 1_280;

/// Default viewport height in pixels.
pub const DEFAULT_VIEWPORT_HEIGHT: u16 = 720;

/// Maximum dirty rectangles permitted in one viewport frame.
pub const MAX_DIRTY_RECTS_PER_FRAME: usize = 64;

/// Maximum viewport frame rate in frames per second.
pub const MAX_VIEWPORT_FPS: u8 = 30;

/// Default viewport frame rate in frames per second.
pub const DEFAULT_VIEWPORT_FPS: u8 = 15;

/// Maximum sustained `virtio-vsock` throughput (`32 MiB/s`).
pub const MAX_VSOCK_BPS: u64 = 33_554_432;

/// One-second bandwidth accounting window in nanoseconds.
pub const BANDWIDTH_WINDOW_NS: u64 = 1_000_000_000;

/// Maximum UTF-8 bytes allowed in a viewport input payload.
pub const MAX_VIEWPORT_INPUT_PAYLOAD_BYTES: usize = 4_096;

/// Takeover request time-to-live (`300 s`).
pub const TAKEOVER_TTL_NS: u64 = 300_000_000_000;

/// Idle session reap threshold (`120 s`).
pub const IDLE_REAP_NS: u64 = 120_000_000_000;

/// Fixed byte width of an `EXT_TAG_MANDRH_ATTEST` TLV payload.
pub const ATTEST_TLV_PAYLOAD_BYTES: usize = 40;

/// Fixed byte width of an `EXT_TAG_MANDRH_ATTEST` TLV frame (`7 + 40`).
pub const ATTEST_TLV_FRAME_BYTES: usize = TLV_HEADER_BYTES + ATTEST_TLV_PAYLOAD_BYTES;

/// Default scratch disposable rootfs bytes tracked per session for zeroized teardown.
pub const DEFAULT_SCRATCH_ROOTFS_BYTES: usize = 1_024;

const BLOCKED_VAULT_DOMAINS: &[&str] = &[
    "vault.bitwarden.com",
    "bitwarden.com",
    "1password.com",
    "dashlane.com",
    "lastpass.com",
    "keepassxc.org",
    "pass.proton.me",
    "vault.hashicorp.com",
    "passwords.google.com",
    "icloud.com",
];

const BLOCKED_SHORTCUTS: &[&str] = &[
    "f12",
    "ctrl+shift+i",
    "ctrl+shift+j",
    "ctrl+shift+c",
    "cmd+opt+i",
    "meta+alt+i",
    "ctrl+c",
    "ctrl+v",
    "ctrl+x",
    "cmd+c",
    "cmd+v",
    "cmd+x",
    "meta+c",
    "meta+v",
    "meta+x",
];

/// Typed fail-closed errors emitted by [`ViewportVsockServer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewportVsockError {
    CapabilityNotNegotiated,
    AttestationRequired,
    InvalidAttestationTlv,
    AttestationTierTooLow,
    SessionLimitReached,
    DuplicateSessionId,
    UnknownSession,
    InvalidSessionId,
    InvalidDimensions,
    InvalidFps,
    UnsupportedUrlScheme,
    VaultDomainBlocked,
    SsrfTargetBlocked,
    EgressHostNotAllowed,
    TooManyDirtyRects,
    DirtyRectOutOfBounds,
    BandwidthLimitExceeded,
    InputPayloadTooLarge,
    UnsupportedInputKind,
    ShortcutBlocked,
    AgentInputBlockedDuringTakeover,
    InvalidTakeoverTransition,
    TakeoverExpired,
    Vsock(VsockError),
    Tile(TileError),
    Wire(RpcWireError),
}

impl From<VsockError> for ViewportVsockError {
    fn from(err: VsockError) -> Self {
        Self::Vsock(err)
    }
}

impl From<TileError> for ViewportVsockError {
    fn from(err: TileError) -> Self {
        Self::Tile(err)
    }
}

impl From<RpcWireError> for ViewportVsockError {
    fn from(err: RpcWireError) -> Self {
        Self::Wire(err)
    }
}

/// Interactive human takeover state tracked per Tier B viewport session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewportTakeoverState {
    AgentActive,
    HumanTakeoverRequested { requested_ns: u64, expires_ns: u64 },
    HumanTakeoverActive,
    Closed,
}

/// Supported interactive viewport input kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewportInputKind {
    Click,
    Move,
    Scroll,
    Key,
    Text,
    Navigate,
}

impl ViewportInputKind {
    /// Parses a wire input-kind string into a [`ViewportInputKind`].
    pub fn parse(raw: &str) -> Result<Self, ViewportVsockError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "click" => Ok(Self::Click),
            "move" => Ok(Self::Move),
            "scroll" => Ok(Self::Scroll),
            "key" => Ok(Self::Key),
            "text" => Ok(Self::Text),
            "navigate" => Ok(Self::Navigate),
            _ => Err(ViewportVsockError::UnsupportedInputKind),
        }
    }

    /// Returns the canonical wire label for this input kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Click => "click",
            Self::Move => "move",
            Self::Scroll => "scroll",
            Self::Key => "key",
            Self::Text => "text",
            Self::Navigate => "navigate",
        }
    }
}

/// Actor submitting an input event to a Tier B viewport session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewportActor {
    Agent,
    Human,
}

/// One QOI-encoded dirty rectangle staged inside a viewport frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirtyTileFrame {
    pub rect: DirtyTileRect,
    pub qoi_bytes: Vec<u8>,
}

/// Summary describing the latest staged frame for a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewportFrameSummary {
    pub session_id: String,
    pub frame_seq: u64,
    pub dirty_rect_count: usize,
    pub total_bytes: u64,
    pub vsock_chunks: usize,
}

/// Validated specification used to open one Tier B viewport session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewportSessionOpenSpec {
    pub session_id: String,
    pub guest_port: u32,
    pub url: String,
    pub width: u16,
    pub height: u16,
    pub target_fps: u8,
    pub now_ns: u64,
    pub attest_tlv_frame: [u8; ATTEST_TLV_FRAME_BYTES],
}

/// Public summary snapshot of one Tier B viewport session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewportSessionSummary {
    pub session_id: String,
    pub origin: String,
    pub width: u16,
    pub height: u16,
    pub target_fps: u8,
    pub frame_seq: u64,
    pub state: ViewportTakeoverState,
    pub attest_tier: AttestTier,
}

/// Receipt proving disposable rootfs and buffer zeroization on session close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewportCloseReceipt {
    pub session_id: String,
    pub disposable_rootfs_wiped: bool,
    pub zeroed_buffer_bytes: usize,
    pub vsock_rst_sent: bool,
}

/// Measured conformance report for the Tier B `virtio-vsock` viewport server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportVsockConformanceReport {
    pub attest_and_cap_enforced: bool,
    pub ssrf_and_vault_blocked: bool,
    pub qoi_dirty_rects_and_vsock_ok: bool,
    pub bandwidth_and_session_caps_enforced: bool,
    pub takeover_shortcuts_and_idle_reap_ok: bool,
    pub disposable_teardown_zeroed_ok: bool,
    pub all_passed: bool,
}

#[derive(Debug, Clone)]
struct ViewportSessionState {
    guest_port: u32,
    origin: String,
    width: u16,
    height: u16,
    target_fps: u8,
    attest_tier: AttestTier,
    state: ViewportTakeoverState,
    frame_seq: u64,
    last_activity_ns: u64,
    bw_window_start_ns: u64,
    bw_window_bytes: u64,
    latest_tiles: Vec<DirtyTileFrame>,
    last_frame_chunks: usize,
    host_tx_total: u32,
    last_input_buf: Vec<u8>,
    scratch_rootfs_buf: Vec<u8>,
}

impl ViewportSessionState {
    fn summary(&self, session_id: &str) -> ViewportSessionSummary {
        ViewportSessionSummary {
            session_id: session_id.to_owned(),
            origin: self.origin.clone(),
            width: self.width,
            height: self.height,
            target_fps: self.target_fps,
            frame_seq: self.frame_seq,
            state: self.state,
            attest_tier: self.attest_tier,
        }
    }

    fn frame_summary(&self, session_id: &str) -> ViewportFrameSummary {
        let total_bytes = self.latest_tiles.iter().fold(0u64, |acc, tile| {
            acc.saturating_add(tile.qoi_bytes.len() as u64)
        });
        ViewportFrameSummary {
            session_id: session_id.to_owned(),
            frame_seq: self.frame_seq,
            dirty_rect_count: self.latest_tiles.len(),
            total_bytes,
            vsock_chunks: self.last_frame_chunks,
        }
    }

    fn expire_takeover_if_needed(&mut self, now_ns: u64) {
        if let ViewportTakeoverState::HumanTakeoverRequested { expires_ns, .. } = self.state
            && now_ns >= expires_ns
        {
            self.state = ViewportTakeoverState::AgentActive;
        }
    }

    fn zeroize_buffers(&mut self) -> usize {
        let mut zeroed = 0usize;
        for tile in &mut self.latest_tiles {
            zeroed = zeroed.saturating_add(tile.qoi_bytes.len());
            tile.qoi_bytes.fill(0);
        }
        self.latest_tiles.clear();
        zeroed = zeroed.saturating_add(self.last_input_buf.len());
        self.last_input_buf.fill(0);
        self.last_input_buf.clear();
        zeroed = zeroed.saturating_add(self.scratch_rootfs_buf.len());
        self.scratch_rootfs_buf.fill(0);
        self.scratch_rootfs_buf.clear();
        self.state = ViewportTakeoverState::Closed;
        zeroed
    }
}

/// Validates a session identifier (`1..=64` ASCII `[a-zA-Z0-9_-]`).
pub fn validate_session_id(session_id: &str) -> Result<(), ViewportVsockError> {
    if session_id.is_empty() || session_id.len() > 64 {
        return Err(ViewportVsockError::InvalidSessionId);
    }
    if !session_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ViewportVsockError::InvalidSessionId);
    }
    Ok(())
}

/// Validates a 47-byte `EXT_TAG_MANDRH_ATTEST` TLV frame against `min_tier`.
pub fn validate_attest_tlv(
    frame: &[u8; ATTEST_TLV_FRAME_BYTES],
    min_tier: AttestTier,
) -> Result<(AttestTier, MemSafety), ViewportVsockError> {
    if min_tier == AttestTier::None {
        return Err(ViewportVsockError::AttestationRequired);
    }
    let p = TLV_HEADER_BYTES;
    let hdr =
        ExtTlvHeader::decode(&frame[..p]).map_err(|_| ViewportVsockError::InvalidAttestationTlv)?;
    if hdr.tag != EXT_TAG_MANDRH_ATTEST
        || hdr.critical
        || usize::try_from(hdr.len) != Ok(ATTEST_TLV_PAYLOAD_BYTES)
    {
        return Err(ViewportVsockError::InvalidAttestationTlv);
    }
    if frame[p + 35..ATTEST_TLV_FRAME_BYTES]
        .iter()
        .any(|&b| b != 0)
    {
        return Err(ViewportVsockError::InvalidAttestationTlv);
    }
    if frame[p..p + 32].iter().all(|&b| b == 0) {
        return Err(ViewportVsockError::InvalidAttestationTlv);
    }
    let tier = match frame[p + 32] {
        0 => AttestTier::None,
        1 => AttestTier::MeasuredBoot,
        2 => AttestTier::ConfidentialRam,
        _ => return Err(ViewportVsockError::InvalidAttestationTlv),
    };
    let mem_safety = match frame[p + 33] {
        0 => MemSafety::None,
        1 => MemSafety::ProbabilisticTag,
        2 => MemSafety::HardwareCap,
        _ => return Err(ViewportVsockError::InvalidAttestationTlv),
    };
    if frame[p + 34] != 1 {
        return Err(ViewportVsockError::InvalidAttestationTlv);
    }
    if (tier as u8) < (min_tier as u8) {
        return Err(ViewportVsockError::AttestationTierTooLow);
    }
    Ok((tier, mem_safety))
}

fn normalize_host(authority: &str) -> Result<String, ViewportVsockError> {
    if authority.is_empty() || authority.contains('@') {
        return Err(ViewportVsockError::UnsupportedUrlScheme);
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            return Err(ViewportVsockError::UnsupportedUrlScheme);
        };
        if !tail.is_empty() {
            let Some(port) = tail.strip_prefix(':') else {
                return Err(ViewportVsockError::UnsupportedUrlScheme);
            };
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ViewportVsockError::UnsupportedUrlScheme);
            }
        }
        return Ok(ipv6.to_ascii_lowercase());
    }
    let host_part = match authority.split_once(':') {
        Some((host, port)) => {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ViewportVsockError::UnsupportedUrlScheme);
            }
            host
        }
        None => authority,
    };
    if host_part.is_empty() {
        return Err(ViewportVsockError::UnsupportedUrlScheme);
    }
    Ok(host_part.to_ascii_lowercase())
}

fn is_vault_domain(host: &str) -> bool {
    BLOCKED_VAULT_DOMAINS
        .iter()
        .any(|blocked| host == *blocked || host.ends_with(&format!(".{blocked}")))
}

/// Validates a viewport URL against scheme, userinfo, SSRF, vault-domain, and allowlist rules.
pub fn validate_viewport_url(
    url: &str,
    egress_allowlist: &[String],
) -> Result<(String, String), ViewportVsockError> {
    if url.is_empty()
        || url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ViewportVsockError::UnsupportedUrlScheme);
    }
    let lower = url.to_ascii_lowercase();
    let (scheme, rest) = if let Some(after) = url.strip_prefix("https://") {
        ("https", after)
    } else if let Some(after) = url.strip_prefix("http://") {
        ("http", after)
    } else if lower.starts_with("https://") {
        ("https", &url[8..])
    } else if lower.starts_with("http://") {
        ("http", &url[7..])
    } else {
        return Err(ViewportVsockError::UnsupportedUrlScheme);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = normalize_host(authority)?;
    if is_ssrf_host(&host) {
        return Err(ViewportVsockError::SsrfTargetBlocked);
    }
    if is_vault_domain(&host) {
        return Err(ViewportVsockError::VaultDomainBlocked);
    }
    if !egress_allowlist.is_empty() {
        let allowed = egress_allowlist
            .iter()
            .any(|entry| entry.trim().eq_ignore_ascii_case(&host));
        if !allowed {
            return Err(ViewportVsockError::EgressHostNotAllowed);
        }
    }
    let origin = format!("{scheme}://{authority}");
    Ok((origin, host))
}

/// Returns `true` if a normalized key shortcut matches a blocked DevTools or clipboard chord.
pub fn is_blocked_shortcut(raw: &str) -> bool {
    let mut parts: Vec<String> = raw
        .trim()
        .to_ascii_lowercase()
        .split('+')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return false;
    }
    let normalized = parts.join("+");
    if BLOCKED_SHORTCUTS.contains(&normalized.as_str()) {
        return true;
    }
    // Canonicalize modifier alias "option" -> "opt" and "control" -> "ctrl".
    for p in &mut parts {
        if p == "option" {
            *p = "opt".to_owned();
        } else if p == "control" {
            *p = "ctrl".to_owned();
        }
    }
    let aliased = parts.join("+");
    BLOCKED_SHORTCUTS.contains(&aliased.as_str())
}

/// Builds a canonical 12-byte `ADR-0037` viewport RPC frame header for `op`.
pub fn make_viewport_header(op: ViewportRpcOp, seq: u32, payload_len: u32) -> [u8; 12] {
    ViewportRpcFrameHeader {
        op,
        flags: 0,
        seq,
        payload_len,
    }
    .encode()
}

/// Stateful Tier B `virtio-vsock` dirty-rect viewport server bound to one guest CID.
#[derive(Debug)]
pub struct ViewportVsockServer {
    guest_cid: u64,
    peer_cap_flags: u64,
    min_attest_tier: AttestTier,
    egress_allowlist: Vec<String>,
    router: VsockRouter,
    sessions: BTreeMap<String, ViewportSessionState>,
}

impl ViewportVsockServer {
    /// Creates a new server after validating both capability flags and non-`None` attestation floor.
    pub fn new(
        guest_cid: u64,
        peer_cap_flags: u64,
        egress_allowlist: Vec<String>,
        min_attest_tier: AttestTier,
    ) -> Result<Self, ViewportVsockError> {
        negotiate_viewport_capability(peer_cap_flags)
            .map_err(|_| ViewportVsockError::CapabilityNotNegotiated)?;
        if min_attest_tier == AttestTier::None {
            return Err(ViewportVsockError::AttestationRequired);
        }
        let normalized_allowlist = egress_allowlist
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let router = VsockRouter::new(guest_cid, vec![VSOCK_PORT_VIEWPORT], DEFAULT_RX_BUF_ALLOC)?;
        Ok(Self {
            guest_cid,
            peer_cap_flags,
            min_attest_tier,
            egress_allowlist: normalized_allowlist,
            router,
            sessions: BTreeMap::new(),
        })
    }

    /// Returns the number of currently active Tier B viewport sessions.
    pub fn active_sessions(&self) -> usize {
        self.sessions.len()
    }

    /// Returns the negotiated peer capability bitmask.
    pub const fn peer_cap_flags(&self) -> u64 {
        self.peer_cap_flags
    }

    /// Opens a new Tier B viewport session after verifying attestation, URL egress, and vsock handshake.
    pub fn open_session(
        &mut self,
        spec: ViewportSessionOpenSpec,
    ) -> Result<ViewportSessionSummary, ViewportVsockError> {
        validate_session_id(&spec.session_id)?;
        if self.sessions.contains_key(&spec.session_id) {
            return Err(ViewportVsockError::DuplicateSessionId);
        }
        if self.sessions.len() >= MAX_TIER_B_SESSIONS {
            return Err(ViewportVsockError::SessionLimitReached);
        }
        if !(MIN_VIEWPORT_DIM..=MAX_VIEWPORT_DIM).contains(&spec.width)
            || !(MIN_VIEWPORT_DIM..=MAX_VIEWPORT_DIM).contains(&spec.height)
        {
            return Err(ViewportVsockError::InvalidDimensions);
        }
        if spec.target_fps == 0 || spec.target_fps > MAX_VIEWPORT_FPS {
            return Err(ViewportVsockError::InvalidFps);
        }
        let (origin, _host) = validate_viewport_url(&spec.url, &self.egress_allowlist)?;
        let (attest_tier, _mem_safety) =
            validate_attest_tlv(&spec.attest_tlv_frame, self.min_attest_tier)?;

        let req_hdr = VsockHdr {
            src_cid: self.guest_cid,
            dst_cid: VSOCK_CID_HOST,
            src_port: spec.guest_port,
            dst_port: VSOCK_PORT_VIEWPORT,
            len: 0,
            sock_type: VsockType::Stream,
            op: VsockOp::Request,
            flags: 0,
            buf_alloc: DEFAULT_RX_BUF_ALLOC,
            fwd_cnt: 0,
        };
        let _resp_hdr = self.router.accept_guest_request(&req_hdr)?;

        let session = ViewportSessionState {
            guest_port: spec.guest_port,
            origin,
            width: spec.width,
            height: spec.height,
            target_fps: spec.target_fps,
            attest_tier,
            state: ViewportTakeoverState::AgentActive,
            frame_seq: 0,
            last_activity_ns: spec.now_ns,
            bw_window_start_ns: spec.now_ns,
            bw_window_bytes: 0,
            latest_tiles: Vec::new(),
            last_frame_chunks: 0,
            host_tx_total: 0,
            last_input_buf: Vec::new(),
            scratch_rootfs_buf: vec![0xA5u8; DEFAULT_SCRATCH_ROOTFS_BYTES],
        };
        let summary = {
            let sid = spec.session_id.clone();
            self.sessions.insert(sid.clone(), session);
            let tile_w = spec.width.min(16);
            let tile_h = spec.height.min(16);
            let rgba = render_surface_tile_rgba(spec.guest_port as u8, tile_w, tile_h);
            let rect = DirtyTileRect {
                x: 0,
                y: 0,
                width: tile_w,
                height: tile_h,
            };
            let _ = self.push_dirty_frame(&sid, &[(rect, &rgba)], spec.now_ns)?;
            match self.sessions.get(&sid) {
                Some(s) => s.summary(&sid),
                None => return Err(ViewportVsockError::UnknownSession),
            }
        };
        Ok(summary)
    }

    /// Encodes a batch of dirty RGBA8 rectangles into QOI tiles and accounts vsock flow/bandwidth.
    pub fn push_dirty_frame(
        &mut self,
        session_id: &str,
        tiles: &[(DirtyTileRect, &[u8])],
        now_ns: u64,
    ) -> Result<ViewportFrameSummary, ViewportVsockError> {
        if tiles.is_empty() || tiles.len() > MAX_DIRTY_RECTS_PER_FRAME {
            return Err(ViewportVsockError::TooManyDirtyRects);
        }
        let Some(session) = self.sessions.get_mut(session_id) else {
            return Err(ViewportVsockError::UnknownSession);
        };
        session.expire_takeover_if_needed(now_ns);

        let mut encoded_tiles = Vec::with_capacity(tiles.len());
        let mut total_bytes: u64 = 0;
        for (rect, rgba) in tiles {
            if rect.width == 0
                || rect.height == 0
                || rect.width > MAX_TILE_WIDTH
                || rect.height > MAX_TILE_HEIGHT
            {
                return Err(ViewportVsockError::DirtyRectOutOfBounds);
            }
            let end_x = u32::from(rect.x).saturating_add(u32::from(rect.width));
            let end_y = u32::from(rect.y).saturating_add(u32::from(rect.height));
            if end_x > u32::from(session.width) || end_y > u32::from(session.height) {
                return Err(ViewportVsockError::DirtyRectOutOfBounds);
            }
            let qoi_bytes = encode_qoi_rgba(rect.width, rect.height, rgba)?;
            let _decoded = decode_qoi_rgba(&qoi_bytes)?;
            total_bytes = total_bytes.saturating_add(qoi_bytes.len() as u64);
            encoded_tiles.push(DirtyTileFrame {
                rect: *rect,
                qoi_bytes,
            });
        }

        if now_ns.saturating_sub(session.bw_window_start_ns) >= BANDWIDTH_WINDOW_NS {
            session.bw_window_start_ns = now_ns;
            session.bw_window_bytes = 0;
        }
        let next_window_bytes = session.bw_window_bytes.saturating_add(total_bytes);
        if next_window_bytes > MAX_VSOCK_BPS {
            return Err(ViewportVsockError::BandwidthLimitExceeded);
        }

        let max_chunk = u64::from(VSOCK_MAX_PAYLOAD_BYTES);
        let mut remaining = total_bytes;
        let mut chunks = 0usize;
        while remaining > 0 {
            let chunk_len = remaining.min(max_chunk) as u32;
            let rx_hdr = VsockHdr {
                src_cid: self.guest_cid,
                dst_cid: VSOCK_CID_HOST,
                src_port: session.guest_port,
                dst_port: VSOCK_PORT_VIEWPORT,
                len: chunk_len,
                sock_type: VsockType::Stream,
                op: VsockOp::Rw,
                flags: 0,
                buf_alloc: DEFAULT_RX_BUF_ALLOC,
                fwd_cnt: 0,
            };
            let _rem_credit = self.router.receive_guest_rw(&rx_hdr, chunk_len)?;
            let _cu =
                self.router
                    .host_consume_rx(session.guest_port, VSOCK_PORT_VIEWPORT, chunk_len)?;
            remaining = remaining.saturating_sub(u64::from(chunk_len));
            chunks = chunks.saturating_add(1);
        }

        session.bw_window_bytes = next_window_bytes;
        session.frame_seq = session.frame_seq.saturating_add(1);
        session.last_activity_ns = now_ns;
        session.latest_tiles = encoded_tiles;
        session.last_frame_chunks = chunks;
        Ok(session.frame_summary(session_id))
    }

    /// Charges raw encoded bytes against a session's `32 MiB/s` window (for rate-limit verification).
    pub fn record_bandwidth_bytes(
        &mut self,
        session_id: &str,
        bytes: u64,
        now_ns: u64,
    ) -> Result<u64, ViewportVsockError> {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return Err(ViewportVsockError::UnknownSession);
        };
        if now_ns.saturating_sub(session.bw_window_start_ns) >= BANDWIDTH_WINDOW_NS {
            session.bw_window_start_ns = now_ns;
            session.bw_window_bytes = 0;
        }
        let next = session.bw_window_bytes.saturating_add(bytes);
        if next > MAX_VSOCK_BPS {
            return Err(ViewportVsockError::BandwidthLimitExceeded);
        }
        session.bw_window_bytes = next;
        session.last_activity_ns = now_ns;
        Ok(next)
    }

    /// Pulls the latest frame summary and updates takeover expiry and idle timestamp.
    pub fn pull_frame(
        &mut self,
        session_id: &str,
        now_ns: u64,
    ) -> Result<(ViewportSessionSummary, ViewportFrameSummary), ViewportVsockError> {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return Err(ViewportVsockError::UnknownSession);
        };
        session.expire_takeover_if_needed(now_ns);
        session.last_activity_ns = now_ns;
        Ok((
            session.summary(session_id),
            session.frame_summary(session_id),
        ))
    }

    /// Pulls the latest frame summary alongside its staged QOI dirty-rect tiles.
    pub fn pull_frame_with_tiles(
        &mut self,
        session_id: &str,
        now_ns: u64,
    ) -> Result<
        (
            ViewportSessionSummary,
            ViewportFrameSummary,
            Vec<DirtyTileFrame>,
        ),
        ViewportVsockError,
    > {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return Err(ViewportVsockError::UnknownSession);
        };
        session.expire_takeover_if_needed(now_ns);
        session.last_activity_ns = now_ns;
        Ok((
            session.summary(session_id),
            session.frame_summary(session_id),
            session.latest_tiles.clone(),
        ))
    }

    /// Validates and forwards one input event across `virtio-vsock` host-to-guest credit control.
    pub fn send_input(
        &mut self,
        session_id: &str,
        actor: ViewportActor,
        kind: ViewportInputKind,
        payload: &str,
        now_ns: u64,
    ) -> Result<ViewportSessionSummary, ViewportVsockError> {
        if payload.len() > MAX_VIEWPORT_INPUT_PAYLOAD_BYTES {
            return Err(ViewportVsockError::InputPayloadTooLarge);
        }
        if kind == ViewportInputKind::Key && is_blocked_shortcut(payload) {
            return Err(ViewportVsockError::ShortcutBlocked);
        }
        if kind == ViewportInputKind::Navigate {
            let _ = validate_viewport_url(payload, &self.egress_allowlist)?;
        }
        let Some(session) = self.sessions.get_mut(session_id) else {
            return Err(ViewportVsockError::UnknownSession);
        };
        session.expire_takeover_if_needed(now_ns);
        if session.state == ViewportTakeoverState::HumanTakeoverActive
            && actor == ViewportActor::Agent
        {
            return Err(ViewportVsockError::AgentInputBlockedDuringTakeover);
        }
        if kind == ViewportInputKind::Navigate {
            let (origin, _host) = validate_viewport_url(payload, &self.egress_allowlist)?;
            session.origin = origin;
        }
        let tx_len = (payload.len() as u32).max(1);
        let _tx_hdr = self
            .router
            .send_host_rw(session.guest_port, VSOCK_PORT_VIEWPORT, tx_len)?;
        session.host_tx_total = session.host_tx_total.wrapping_add(tx_len);
        let ack_hdr = VsockHdr {
            src_cid: self.guest_cid,
            dst_cid: VSOCK_CID_HOST,
            src_port: session.guest_port,
            dst_port: VSOCK_PORT_VIEWPORT,
            len: 0,
            sock_type: VsockType::Stream,
            op: VsockOp::CreditUpdate,
            flags: 0,
            buf_alloc: DEFAULT_RX_BUF_ALLOC,
            fwd_cnt: session.host_tx_total,
        };
        self.router.apply_guest_credit_update(&ack_hdr)?;
        session.last_input_buf = payload.as_bytes().to_vec();
        session.last_activity_ns = now_ns;
        let (tile_w, tile_h, seed) = (
            session.width.min(16),
            session.height.min(16),
            session
                .frame_seq
                .wrapping_add(payload.bytes().next().unwrap_or(1) as u64) as u8,
        );
        let rgba = render_surface_tile_rgba(seed, tile_w, tile_h);
        let rect = DirtyTileRect {
            x: 0,
            y: 0,
            width: tile_w,
            height: tile_h,
        };
        let _ = self.push_dirty_frame(session_id, &[(rect, &rgba)], now_ns)?;
        match self.sessions.get(session_id) {
            Some(s) => Ok(s.summary(session_id)),
            None => Err(ViewportVsockError::UnknownSession),
        }
    }

    /// Requests (`accept == false`) or accepts (`accept == true`) human takeover.
    pub fn request_takeover(
        &mut self,
        session_id: &str,
        accept: bool,
        now_ns: u64,
    ) -> Result<ViewportSessionSummary, ViewportVsockError> {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return Err(ViewportVsockError::UnknownSession);
        };
        if !accept {
            session.expire_takeover_if_needed(now_ns);
            match session.state {
                ViewportTakeoverState::AgentActive => {
                    session.state = ViewportTakeoverState::HumanTakeoverRequested {
                        requested_ns: now_ns,
                        expires_ns: now_ns.saturating_add(TAKEOVER_TTL_NS),
                    };
                }
                _ => return Err(ViewportVsockError::InvalidTakeoverTransition),
            }
        } else {
            match session.state {
                ViewportTakeoverState::HumanTakeoverRequested { expires_ns, .. } => {
                    if now_ns >= expires_ns {
                        session.state = ViewportTakeoverState::AgentActive;
                        return Err(ViewportVsockError::TakeoverExpired);
                    }
                    session.state = ViewportTakeoverState::HumanTakeoverActive;
                }
                _ => return Err(ViewportVsockError::InvalidTakeoverTransition),
            }
        }
        session.last_activity_ns = now_ns;
        Ok(session.summary(session_id))
    }

    /// Resumes agent control from a requested or active human takeover state.
    pub fn resume_agent(
        &mut self,
        session_id: &str,
        now_ns: u64,
    ) -> Result<ViewportSessionSummary, ViewportVsockError> {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return Err(ViewportVsockError::UnknownSession);
        };
        match session.state {
            ViewportTakeoverState::HumanTakeoverRequested { .. }
            | ViewportTakeoverState::HumanTakeoverActive => {
                session.state = ViewportTakeoverState::AgentActive;
                session.last_activity_ns = now_ns;
                Ok(session.summary(session_id))
            }
            _ => Err(ViewportVsockError::InvalidTakeoverTransition),
        }
    }

    /// Closes and zeroizes all sessions idle for at least `IDLE_REAP_NS` (`120 s`).
    pub fn reap_idle_sessions(&mut self, now_ns: u64) -> Vec<ViewportCloseReceipt> {
        let stale_ids: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| now_ns.saturating_sub(s.last_activity_ns) >= IDLE_REAP_NS)
            .map(|(id, _)| id.clone())
            .collect();
        let mut receipts = Vec::with_capacity(stale_ids.len());
        for id in stale_ids {
            if let Ok(receipt) = self.close_session(&id) {
                receipts.push(receipt);
            }
        }
        receipts
    }

    /// Closes a session, explicitly zeroing staged tile/input/rootfs buffers and resetting vsock.
    pub fn close_session(
        &mut self,
        session_id: &str,
    ) -> Result<ViewportCloseReceipt, ViewportVsockError> {
        let Some(mut session) = self.sessions.remove(session_id) else {
            return Err(ViewportVsockError::UnknownSession);
        };
        let zeroed_buffer_bytes = session.zeroize_buffers();
        let rst = self
            .router
            .close_connection(session.guest_port, VSOCK_PORT_VIEWPORT)?;
        Ok(ViewportCloseReceipt {
            session_id: session_id.to_owned(),
            disposable_rootfs_wiped: true,
            zeroed_buffer_bytes,
            vsock_rst_sent: rst.op == VsockOp::Rst,
        })
    }
}

fn build_test_attest_tlv(tier: AttestTier, digest_byte: u8) -> [u8; ATTEST_TLV_FRAME_BYTES] {
    let mut frame = [0u8; ATTEST_TLV_FRAME_BYTES];
    let hdr = ExtTlvHeader {
        tag: EXT_TAG_MANDRH_ATTEST,
        critical: false,
        len: ATTEST_TLV_PAYLOAD_BYTES as u32,
    }
    .encode();
    let p = TLV_HEADER_BYTES;
    frame[..p].copy_from_slice(&hdr);
    frame[p..p + 32].fill(digest_byte);
    frame[p + 32] = tier as u8;
    frame[p + 33] = MemSafety::HardwareCap as u8;
    frame[p + 34] = 1;
    frame
}

fn render_surface_tile_rgba(seed: u8, width: u16, height: u16) -> Vec<u8> {
    let total = usize::from(width) * usize::from(height);
    let mut px = Vec::with_capacity(total * 4);
    for idx in 0..total {
        let base = seed.wrapping_add((idx % 16) as u8).wrapping_mul(7);
        px.extend_from_slice(&[base, base.wrapping_add(64), base.wrapping_add(128), 255]);
    }
    px
}

fn synthetic_tile_rgba() -> Vec<u8> {
    let mut px = Vec::with_capacity(4 * 4 * 4);
    for i in 0u8..16 {
        px.extend_from_slice(&[i.wrapping_mul(12), 80, 200, 255]);
    }
    px
}

/// Runs the deterministic Tier B `virtio-vsock` viewport server conformance suite (`ADR-0037`).
pub fn run_viewport_vsock_conformance() -> Result<ViewportVsockConformanceReport, ViewportVsockError>
{
    let caps = CAP_FLAG_MANDRH_HOST_V1 | CAP_FLAG_BROWSER_VIEWPORT_V1;
    let missing_cap_blocked = ViewportVsockServer::new(
        3,
        CAP_FLAG_MANDRH_HOST_V1,
        vec!["portal.example.invalid".to_owned()],
        AttestTier::MeasuredBoot,
    ) == Err(ViewportVsockError::CapabilityNotNegotiated)
        && ViewportVsockServer::new(
            3,
            CAP_FLAG_BROWSER_VIEWPORT_V1,
            vec!["portal.example.invalid".to_owned()],
            AttestTier::MeasuredBoot,
        ) == Err(ViewportVsockError::CapabilityNotNegotiated);
    let none_tier_blocked = ViewportVsockServer::new(
        3,
        caps,
        vec!["portal.example.invalid".to_owned()],
        AttestTier::None,
    ) == Err(ViewportVsockError::AttestationRequired);

    let mut srv = ViewportVsockServer::new(
        3,
        caps,
        vec!["portal.example.invalid".to_owned()],
        AttestTier::MeasuredBoot,
    )?;

    let bad_tlv = build_test_attest_tlv(AttestTier::MeasuredBoot, 0);
    let low_tlv = build_test_attest_tlv(AttestTier::None, 0x42);
    let good_tlv = build_test_attest_tlv(AttestTier::MeasuredBoot, 0x7E);
    let bad_attest_rejected = srv.open_session(ViewportSessionOpenSpec {
        session_id: "vp-bad-tlv".to_owned(),
        guest_port: 51_000,
        url: "https://portal.example.invalid/app".to_owned(),
        width: DEFAULT_VIEWPORT_WIDTH,
        height: DEFAULT_VIEWPORT_HEIGHT,
        target_fps: DEFAULT_VIEWPORT_FPS,
        now_ns: 1_000,
        attest_tlv_frame: bad_tlv,
    }) == Err(ViewportVsockError::InvalidAttestationTlv)
        && srv.open_session(ViewportSessionOpenSpec {
            session_id: "vp-low-tlv".to_owned(),
            guest_port: 51_001,
            url: "https://portal.example.invalid/app".to_owned(),
            width: DEFAULT_VIEWPORT_WIDTH,
            height: DEFAULT_VIEWPORT_HEIGHT,
            target_fps: DEFAULT_VIEWPORT_FPS,
            now_ns: 1_000,
            attest_tlv_frame: low_tlv,
        }) == Err(ViewportVsockError::AttestationTierTooLow);
    let attest_and_cap_enforced = missing_cap_blocked && none_tier_blocked && bad_attest_rejected;

    let allowlist = vec!["portal.example.invalid".to_owned()];
    let ssrf_and_vault_blocked = validate_viewport_url("http://169.254.169.254/latest", &allowlist)
        == Err(ViewportVsockError::SsrfTargetBlocked)
        && validate_viewport_url("http://127.0.0.1:8080/", &allowlist)
            == Err(ViewportVsockError::SsrfTargetBlocked)
        && validate_viewport_url("http://[::1]/", &allowlist)
            == Err(ViewportVsockError::SsrfTargetBlocked)
        && validate_viewport_url("https://vault.bitwarden.com/", &allowlist)
            == Err(ViewportVsockError::VaultDomainBlocked)
        && validate_viewport_url("https://my.1password.com/", &allowlist)
            == Err(ViewportVsockError::VaultDomainBlocked)
        && validate_viewport_url("file:///etc/passwd", &allowlist)
            == Err(ViewportVsockError::UnsupportedUrlScheme)
        && validate_viewport_url("https://evil.example.invalid/", &allowlist)
            == Err(ViewportVsockError::EgressHostNotAllowed)
        && validate_viewport_url("https://portal.example.invalid/ok", &allowlist).is_ok();

    let _ = srv.open_session(ViewportSessionOpenSpec {
        session_id: "vp-1".to_owned(),
        guest_port: 51_010,
        url: "https://portal.example.invalid/home".to_owned(),
        width: DEFAULT_VIEWPORT_WIDTH,
        height: DEFAULT_VIEWPORT_HEIGHT,
        target_fps: DEFAULT_VIEWPORT_FPS,
        now_ns: 10_000,
        attest_tlv_frame: good_tlv,
    })?;
    let rgba = synthetic_tile_rgba();
    let rect = DirtyTileRect {
        x: 0,
        y: 0,
        width: 4,
        height: 4,
    };
    let frame = srv.push_dirty_frame("vp-1", &[(rect, &rgba)], 10_001)?;
    let (pulled_session, pulled_frame) = srv.pull_frame("vp-1", 10_002)?;
    let qoi_dirty_rects_and_vsock_ok = frame.frame_seq == 2
        && frame.dirty_rect_count == 1
        && frame.vsock_chunks == 1
        && pulled_session.frame_seq == 2
        && pulled_frame.total_bytes == frame.total_bytes;

    let _ = srv.open_session(ViewportSessionOpenSpec {
        session_id: "vp-2".to_owned(),
        guest_port: 51_011,
        url: "https://portal.example.invalid/dash".to_owned(),
        width: 1_920,
        height: 1_080,
        target_fps: MAX_VIEWPORT_FPS,
        now_ns: 10_005,
        attest_tlv_frame: good_tlv,
    })?;
    let third_blocked = srv.open_session(ViewportSessionOpenSpec {
        session_id: "vp-3".to_owned(),
        guest_port: 51_012,
        url: "https://portal.example.invalid/third".to_owned(),
        width: 640,
        height: 480,
        target_fps: 10,
        now_ns: 10_006,
        attest_tlv_frame: good_tlv,
    }) == Err(ViewportVsockError::SessionLimitReached);
    let bw_blocked = srv.record_bandwidth_bytes("vp-1", MAX_VSOCK_BPS + 1, 10_007)
        == Err(ViewportVsockError::BandwidthLimitExceeded);
    let bandwidth_and_session_caps_enforced = third_blocked && bw_blocked;

    let shortcut_blocked = srv.send_input(
        "vp-1",
        ViewportActor::Human,
        ViewportInputKind::Key,
        "F12",
        10_008,
    ) == Err(ViewportVsockError::ShortcutBlocked)
        && srv.send_input(
            "vp-1",
            ViewportActor::Human,
            ViewportInputKind::Key,
            "Ctrl+V",
            10_008,
        ) == Err(ViewportVsockError::ShortcutBlocked);
    let req = srv.request_takeover("vp-1", false, 10_010)?;
    let requested_ok = matches!(
        req.state,
        ViewportTakeoverState::HumanTakeoverRequested {
            requested_ns: 10_010,
            expires_ns
        } if expires_ns == 10_010 + TAKEOVER_TTL_NS
    );
    let active = srv.request_takeover("vp-1", true, 10_020)?;
    let agent_blocked = active.state == ViewportTakeoverState::HumanTakeoverActive
        && srv.send_input(
            "vp-1",
            ViewportActor::Agent,
            ViewportInputKind::Click,
            "{}",
            10_025,
        ) == Err(ViewportVsockError::AgentInputBlockedDuringTakeover);
    let human_ok = srv
        .send_input(
            "vp-1",
            ViewportActor::Human,
            ViewportInputKind::Click,
            "{\"x\":10,\"y\":20}",
            10_026,
        )
        .is_ok();
    let resumed = srv.resume_agent("vp-1", 10_030)?;
    let reaped = srv.reap_idle_sessions(10_030 + IDLE_REAP_NS);
    let takeover_shortcuts_and_idle_reap_ok = shortcut_blocked
        && requested_ok
        && agent_blocked
        && human_ok
        && resumed.state == ViewportTakeoverState::AgentActive
        && reaped.len() == 2
        && srv.active_sessions() == 0;

    let disposable_teardown_zeroed_ok = reaped
        .iter()
        .all(|r| r.disposable_rootfs_wiped && r.zeroed_buffer_bytes > 0 && r.vsock_rst_sent);

    let all_passed = attest_and_cap_enforced
        && ssrf_and_vault_blocked
        && qoi_dirty_rects_and_vsock_ok
        && bandwidth_and_session_caps_enforced
        && takeover_shortcuts_and_idle_reap_ok
        && disposable_teardown_zeroed_ok;

    Ok(ViewportVsockConformanceReport {
        attest_and_cap_enforced,
        ssrf_and_vault_blocked,
        qoi_dirty_rects_and_vsock_ok,
        bandwidth_and_session_caps_enforced,
        takeover_shortcuts_and_idle_reap_ok,
        disposable_teardown_zeroed_ok,
        all_passed,
    })
}

impl PartialEq for ViewportVsockServer {
    fn eq(&self, other: &Self) -> bool {
        self.guest_cid == other.guest_cid
            && self.peer_cap_flags == other.peer_cap_flags
            && self.min_attest_tier == other.min_attest_tier
            && self.egress_allowlist == other.egress_allowlist
            && self.sessions.len() == other.sessions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps() -> u64 {
        CAP_FLAG_MANDRH_HOST_V1 | CAP_FLAG_BROWSER_VIEWPORT_V1
    }

    fn tlv(tier: AttestTier, byte: u8) -> [u8; ATTEST_TLV_FRAME_BYTES] {
        build_test_attest_tlv(tier, byte)
    }

    #[test]
    fn rejects_invalid_session_dims_fps_rects_and_urls() -> Result<(), ViewportVsockError> {
        let mut srv = ViewportVsockServer::new(3, caps(), Vec::new(), AttestTier::MeasuredBoot)?;
        assert_eq!(
            srv.open_session(ViewportSessionOpenSpec {
                session_id: "bad id!".to_owned(),
                guest_port: 50_001,
                url: "https://example.invalid".to_owned(),
                width: 640,
                height: 480,
                target_fps: 15,
                now_ns: 0,
                attest_tlv_frame: tlv(AttestTier::MeasuredBoot, 1),
            }),
            Err(ViewportVsockError::InvalidSessionId)
        );
        assert_eq!(
            srv.open_session(ViewportSessionOpenSpec {
                session_id: "s-dim".to_owned(),
                guest_port: 50_001,
                url: "https://example.invalid".to_owned(),
                width: MAX_VIEWPORT_DIM + 1,
                height: 480,
                target_fps: 15,
                now_ns: 0,
                attest_tlv_frame: tlv(AttestTier::MeasuredBoot, 1),
            }),
            Err(ViewportVsockError::InvalidDimensions)
        );
        assert_eq!(
            srv.open_session(ViewportSessionOpenSpec {
                session_id: "s-fps".to_owned(),
                guest_port: 50_001,
                url: "https://example.invalid".to_owned(),
                width: 640,
                height: 480,
                target_fps: MAX_VIEWPORT_FPS + 1,
                now_ns: 0,
                attest_tlv_frame: tlv(AttestTier::MeasuredBoot, 1),
            }),
            Err(ViewportVsockError::InvalidFps)
        );
        assert_eq!(
            validate_viewport_url("https://user:pass@example.invalid/", &[]),
            Err(ViewportVsockError::UnsupportedUrlScheme)
        );
        assert_eq!(
            validate_viewport_url("javascript:alert(1)", &[]),
            Err(ViewportVsockError::UnsupportedUrlScheme)
        );
        assert_eq!(
            validate_viewport_url("http://10.0.0.1/", &[]),
            Err(ViewportVsockError::SsrfTargetBlocked)
        );
        assert_eq!(
            validate_viewport_url("http://localhost:3000/", &[]),
            Err(ViewportVsockError::SsrfTargetBlocked)
        );

        let _ = srv.open_session(ViewportSessionOpenSpec {
            session_id: "s-ok".to_owned(),
            guest_port: 50_010,
            url: "https://example.invalid".to_owned(),
            width: 64,
            height: 64,
            target_fps: 15,
            now_ns: 0,
            attest_tlv_frame: tlv(AttestTier::ConfidentialRam, 9),
        })?;
        let rgba = synthetic_tile_rgba();
        let rect = DirtyTileRect {
            x: 0,
            y: 0,
            width: 4,
            height: 4,
        };
        let too_many: Vec<(DirtyTileRect, &[u8])> = (0..=MAX_DIRTY_RECTS_PER_FRAME)
            .map(|_| (rect, rgba.as_slice()))
            .collect();
        assert_eq!(
            srv.push_dirty_frame("s-ok", &too_many, 100),
            Err(ViewportVsockError::TooManyDirtyRects)
        );
        let oob = DirtyTileRect {
            x: 62,
            y: 0,
            width: 4,
            height: 4,
        };
        assert_eq!(
            srv.push_dirty_frame("s-ok", &[(oob, &rgba)], 100),
            Err(ViewportVsockError::DirtyRectOutOfBounds)
        );
        Ok(())
    }

    #[test]
    fn takeover_ttl_expiry_and_navigate_ssrf_recheck() -> Result<(), ViewportVsockError> {
        let mut srv = ViewportVsockServer::new(3, caps(), Vec::new(), AttestTier::MeasuredBoot)?;
        let _ = srv.open_session(ViewportSessionOpenSpec {
            session_id: "ttl".to_owned(),
            guest_port: 52_000,
            url: "https://example.invalid".to_owned(),
            width: 640,
            height: 480,
            target_fps: 15,
            now_ns: 1_000,
            attest_tlv_frame: tlv(AttestTier::MeasuredBoot, 7),
        })?;
        let _ = srv.request_takeover("ttl", false, 1_000)?;
        assert_eq!(
            srv.request_takeover("ttl", true, 1_000 + TAKEOVER_TTL_NS),
            Err(ViewportVsockError::TakeoverExpired)
        );
        assert_eq!(
            srv.send_input(
                "ttl",
                ViewportActor::Human,
                ViewportInputKind::Navigate,
                "http://169.254.169.254/latest/meta-data",
                2_000,
            ),
            Err(ViewportVsockError::SsrfTargetBlocked)
        );
        assert_eq!(
            srv.send_input(
                "ttl",
                ViewportActor::Human,
                ViewportInputKind::Navigate,
                "https://vault.hashicorp.com/ui/",
                2_000,
            ),
            Err(ViewportVsockError::VaultDomainBlocked)
        );
        let receipt = srv.close_session("ttl")?;
        assert!(receipt.disposable_rootfs_wiped);
        assert!(receipt.zeroed_buffer_bytes >= DEFAULT_SCRATCH_ROOTFS_BYTES);
        assert!(receipt.vsock_rst_sent);
        assert_eq!(srv.active_sessions(), 0);
        Ok(())
    }

    #[test]
    fn conformance_suite_passes() -> Result<(), ViewportVsockError> {
        let report = run_viewport_vsock_conformance()?;
        assert!(report.all_passed);
        assert!(report.attest_and_cap_enforced);
        assert!(report.ssrf_and_vault_blocked);
        assert!(report.qoi_dirty_rects_and_vsock_ok);
        assert!(report.bandwidth_and_session_caps_enforced);
        assert!(report.takeover_shortcuts_and_idle_reap_ok);
        assert!(report.disposable_teardown_zeroed_ok);
        Ok(())
    }
}
