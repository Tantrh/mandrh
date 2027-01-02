//! Unified `ADR-0033` / `ADR-0040` Mandrh Host RPC router (`0x0D90..=0x0D98`).

use mn_abi::rpc::{
    CAP_FLAG_BROWSER_VIEWPORT_V1, CAP_FLAG_MANDRH_HOST_V1, EXT_TAG_TRACE_CTX,
    HOST_RPC_FLAG_EXT_TLV, HostRpcFrameHeader, HostRpcOp, MAX_HOST_STATUS_STDERR_TAIL_BYTES,
    RPC_HEADER_BYTES, RpcWireError, TRACE_CTX_BYTES, ViewportRpcFrameHeader, ViewportRpcOp,
    negotiate_host_capability, negotiate_viewport_capability,
};
use mn_abi::{AbiOp, AttestTier, BranchBudget, HardwareTrustAttrs, IntentPatch, MemSafety};
use mn_attest::{
    ATTEST_TLV_FRAME_BYTES, AttestError, AttestWirePayload, PairedPeerLedger, QuoteBinding,
    compute_binding_digest,
};
use mn_init::{AbBootManager, InitError, Pcr11Ratchet, RollbackOutcome, UkSlot};
use mn_vmm::tiles::DirtyTileRect;
use mn_vmm::viewport_vsock::{
    DEFAULT_VIEWPORT_FPS, DEFAULT_VIEWPORT_HEIGHT, DEFAULT_VIEWPORT_WIDTH, DirtyTileFrame,
    MAX_DIRTY_RECTS_PER_FRAME, ViewportActor, ViewportCloseReceipt, ViewportFrameSummary,
    ViewportInputKind, ViewportSessionOpenSpec, ViewportSessionSummary, ViewportTakeoverState,
    ViewportVsockError, ViewportVsockServer,
};
use mn_vmm::watchdog::{RESEED_ALL_REQUIRED, VmGenIdGuard};
use mn_vmm::{ForkTier, ForkWorldSession, PixmanWaylandCaps, VmmError};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path};

/// Maximum permitted binary payload size for one `ADR-0033` Host RPC frame.
pub const MAX_RPC_PAYLOAD_BYTES: usize = 64 * 1024;

const HOST_STATUS_REPLY_BYTES: usize = 5;
const WORLD_FORK_REQ_BYTES: usize = 9;
const WORLD_FORK_REPLY_BYTES: usize = 1;
const WORLD_COMMIT_REQ_BYTES: usize = 207;
const WORLD_ABORT_REQ_BYTES: usize = 8;
const WORLD_ABORT_REPLY_BYTES: usize = 1;
const ATTEST_QUOTE_REQ_BYTES: usize = 131;
const ATTEST_QUOTE_REPLY_BYTES: usize = 1 + ATTEST_TLV_FRAME_BYTES;
const UKI_STATUS_REPLY_BYTES: usize = 5;
const UKI_BLESS_FIXED_REQ_BYTES: usize = 6;
const UKI_BLESS_REPLY_BYTES: usize = 2;

/// Typed errors emitted while dispatching `ADR-0033` Host RPC calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRpcError {
    Wire(RpcWireError),
    Vmm(VmmError),
    Attest(AttestError),
    Init(InitError),
    Viewport(ViewportVsockError),
    Pcr11UnlockedForBless,
    PrngReseedRequired,
    InvalidRequest,
    PayloadTooLarge(u32),
    TruncatedPayload,
    InvalidPayload,
    IoError,
}

impl From<RpcWireError> for HostRpcError {
    fn from(err: RpcWireError) -> Self {
        Self::Wire(err)
    }
}

impl From<VmmError> for HostRpcError {
    fn from(err: VmmError) -> Self {
        Self::Vmm(err)
    }
}

impl From<AttestError> for HostRpcError {
    fn from(err: AttestError) -> Self {
        Self::Attest(err)
    }
}

impl From<InitError> for HostRpcError {
    fn from(err: InitError) -> Self {
        Self::Init(err)
    }
}

impl From<ViewportVsockError> for HostRpcError {
    fn from(err: ViewportVsockError) -> Self {
        Self::Viewport(err)
    }
}

/// Request variants mapped 1:1 to `ADR-0033` opcodes `0x0D90..=0x0D96`.
#[derive(Debug, Clone)]
pub enum HostRpcRequest {
    HostStatus,
    WorldFork {
        depth: u8,
        dirty_ram_mib: u32,
        dirty_disk_mib: u32,
    },
    WorldCommit {
        promote_winner: bool,
        patch: IntentPatch,
        current_tree_oid: Option<[u8; 32]>,
        current_etag: Option<[u8; 32]>,
    },
    WorldAbort {
        dirty_ram_mib: u32,
        dirty_disk_mib: u32,
    },
    AttestQuote {
        binding: QuoteBinding,
        reported_digest: [u8; 32],
        attrs: HardwareTrustAttrs,
        require_hw_cap: bool,
    },
    UkiStatus,
    UkiBless {
        srxd_healthy: bool,
        db_schema_ok: bool,
        slot_a_backup: Vec<u8>,
    },
    HostStatusV2,
    WorldForkV2 {
        fork_tier: u8,
        depth: u8,
        dirty_ram_mib: u32,
        dirty_disk_mib: u32,
    },
}

impl HostRpcRequest {
    /// Returns the reserved `ADR-0033` / `ADR-0040` opcode matching this request variant.
    pub const fn op(&self) -> HostRpcOp {
        match self {
            Self::HostStatus => HostRpcOp::HostStatus,
            Self::WorldFork { .. } => HostRpcOp::WorldFork,
            Self::WorldCommit { .. } => HostRpcOp::WorldCommit,
            Self::WorldAbort { .. } => HostRpcOp::WorldAbort,
            Self::AttestQuote { .. } => HostRpcOp::AttestQuote,
            Self::UkiStatus => HostRpcOp::UkiStatus,
            Self::UkiBless { .. } => HostRpcOp::UkiBless,
            Self::HostStatusV2 => HostRpcOp::HostStatusV2,
            Self::WorldForkV2 { .. } => HostRpcOp::WorldForkV2,
        }
    }
}

/// Structured reply variants returned by [`HostRpcRouter::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRpcReply {
    HostStatus {
        abi_ops: u8,
        pcr11_locked: bool,
        gui_max_ram_mib: u16,
        active_branches: u8,
    },
    WorldForked {
        active_branches: u8,
    },
    WorldCommitted,
    WorldAborted {
        active_branches: u8,
    },
    AttestQuoted {
        next_tier: AttestTier,
        ext_tlv_frame: [u8; ATTEST_TLV_FRAME_BYTES],
    },
    UkiStatus {
        active_slot: UkSlot,
        pending_slot: Option<UkSlot>,
        tries_left: u8,
        pcr11_locked: bool,
    },
    UkiBlessed {
        outcome: RollbackOutcome,
    },
    HostStatusV2 {
        vm_boot_ms: u64,
        vm_uffd_fault_p99_us: u64,
        vm_oom_kills_total: u64,
        prng_reseed_verified: bool,
        stderr_tail: Vec<u8>,
    },
    WorldForkedV2 {
        active_branches: u8,
        fork_tier: u8,
    },
}

/// Stateful host RPC dispatcher enforcing capability gating and fail-closed invariants.
pub struct HostRpcRouter {
    pub peer_cap_flags: u64,
    session: ForkWorldSession,
    pub ledger: PairedPeerLedger,
    pub pcr11: Pcr11Ratchet,
    pub ab_boot: AbBootManager,
    pub vm_boot_ms: u64,
    pub vm_uffd_fault_p99_us: u64,
    pub vm_oom_kills_total: u64,
    wake_pending: bool,
    vmgenid_guard: VmGenIdGuard,
    stderr_tail: Vec<u8>,
}

impl HostRpcRouter {
    /// Creates a new router bound to `peer_cap_flags`, `tier`, and `budget`.
    pub fn new(peer_cap_flags: u64, tier: ForkTier, budget: BranchBudget) -> Self {
        Self {
            peer_cap_flags,
            session: ForkWorldSession::new(tier, budget),
            ledger: PairedPeerLedger::new(),
            pcr11: Pcr11Ratchet::new(),
            ab_boot: AbBootManager::new(UkSlot::SlotA),
            vm_boot_ms: 0,
            vm_uffd_fault_p99_us: 0,
            vm_oom_kills_total: 0,
            wake_pending: false,
            vmgenid_guard: VmGenIdGuard::new(1, RESEED_ALL_REQUIRED),
            stderr_tail: Vec::new(),
        }
    }

    /// Returns the current session without exposing its tier for mutation.
    pub fn session(&self) -> &ForkWorldSession {
        &self.session
    }

    /// Reports whether a complete reseed is available for the next Tier A fork.
    pub fn prng_reseed_verified(&self) -> bool {
        self.wake_pending && self.vmgenid_guard.require_reseeded().is_ok()
    }

    /// Re-arms the `VMGenID` multi-libc `PRNG` reseed barrier on a `TierA` fork wake.
    pub fn on_tier_a_fork_wake(&mut self, next_generation: u64) -> Result<(), HostRpcError> {
        if self.session.tier != ForkTier::TierAQuiescedUffd {
            return Err(HostRpcError::InvalidRequest);
        }
        self.vmgenid_guard.on_fork_wake(next_generation)?;
        self.wake_pending = true;
        Ok(())
    }

    /// Acknowledges guest `PRNG` reseed barrier bits bound to `generation`.
    pub fn ack_prng_reseed_barrier(
        &mut self,
        generation: u64,
        mask: u8,
    ) -> Result<bool, HostRpcError> {
        if !self.wake_pending {
            return Err(HostRpcError::Vmm(VmmError::VmGenIdNotAdvanced));
        }
        self.vmgenid_guard
            .ack_barrier_for_generation(generation, mask)?;
        Ok(self.prng_reseed_verified())
    }

    fn admit_fork(
        &mut self,
        depth: u8,
        dirty_ram_mib: u32,
        dirty_disk_mib: u32,
    ) -> Result<u8, HostRpcError> {
        if self.session.tier == ForkTier::TierAQuiescedUffd && !self.prng_reseed_verified() {
            return Err(HostRpcError::PrngReseedRequired);
        }
        self.session
            .fork_branch(depth, dirty_ram_mib, dirty_disk_mib)?;
        // A successful fork consumes its wake, even if the branch later aborts.
        self.wake_pending = false;
        self.session.emit_sealed_intent();
        Ok(self.session.tracker.active_branches)
    }

    /// Stores the latest host `stderr` tail, capped to `4 KiB` (keeping trailing bytes).
    pub fn set_stderr_tail(&mut self, tail: &[u8]) {
        if tail.len() <= MAX_HOST_STATUS_STDERR_TAIL_BYTES {
            self.stderr_tail = tail.to_vec();
        } else {
            let start = tail.len() - MAX_HOST_STATUS_STDERR_TAIL_BYTES;
            self.stderr_tail = tail[start..].to_vec();
        }
    }

    /// Dispatches one `ADR-0033` Host RPC call after verifying `CAP_FLAG_MANDRH_HOST_V1`.
    pub fn dispatch(&mut self, req: HostRpcRequest) -> Result<HostRpcReply, HostRpcError> {
        negotiate_host_capability(self.peer_cap_flags)?;
        match req {
            HostRpcRequest::HostStatus => Ok(HostRpcReply::HostStatus {
                abi_ops: AbiOp::ALL.len() as u8,
                pcr11_locked: self.pcr11.is_locked(),
                gui_max_ram_mib: PixmanWaylandCaps::quarantined_default().max_compositor_ram_mib,
                active_branches: self.session.tracker.active_branches,
            }),
            HostRpcRequest::WorldFork {
                depth,
                dirty_ram_mib,
                dirty_disk_mib,
            } => Ok(HostRpcReply::WorldForked {
                active_branches: self.admit_fork(depth, dirty_ram_mib, dirty_disk_mib)?,
            }),
            HostRpcRequest::WorldCommit {
                promote_winner,
                patch,
                current_tree_oid,
                current_etag,
            } => {
                if promote_winner {
                    self.session.promote_winner();
                }
                self.session
                    .commit_intent(&patch, current_tree_oid, current_etag)?;
                Ok(HostRpcReply::WorldCommitted)
            }
            HostRpcRequest::WorldAbort {
                dirty_ram_mib,
                dirty_disk_mib,
            } => {
                if !self.session.abort_branch(dirty_ram_mib, dirty_disk_mib) {
                    return Err(VmmError::UnknownBranchAllocation.into());
                }
                Ok(HostRpcReply::WorldAborted {
                    active_branches: self.session.tracker.active_branches,
                })
            }
            HostRpcRequest::AttestQuote {
                binding,
                reported_digest,
                attrs,
                require_hw_cap,
            } => {
                let next_tier = self.ledger.verify_and_ratchet(
                    &binding,
                    &reported_digest,
                    attrs,
                    require_hw_cap,
                )?;
                let wire = AttestWirePayload {
                    report_data_blake3: reported_digest,
                    attest_tier: next_tier,
                    mem_safety: attrs.mem_safety,
                    schema_version: 1,
                };
                Ok(HostRpcReply::AttestQuoted {
                    next_tier,
                    ext_tlv_frame: wire.encode_ext_tlv(),
                })
            }
            HostRpcRequest::UkiStatus => Ok(HostRpcReply::UkiStatus {
                active_slot: self.ab_boot.active_slot,
                pending_slot: self.ab_boot.pending_slot,
                tries_left: self.ab_boot.tries_left,
                pcr11_locked: self.pcr11.is_locked(),
            }),
            HostRpcRequest::UkiBless {
                srxd_healthy,
                db_schema_ok,
                slot_a_backup,
            } => {
                if !self.pcr11.is_locked() {
                    return Err(HostRpcError::Pcr11UnlockedForBless);
                }
                let outcome =
                    self.ab_boot
                        .evaluate_slot_boot(srxd_healthy, db_schema_ok, &slot_a_backup)?;
                Ok(HostRpcReply::UkiBlessed { outcome })
            }
            HostRpcRequest::HostStatusV2 => Ok(HostRpcReply::HostStatusV2 {
                vm_boot_ms: self.vm_boot_ms,
                vm_uffd_fault_p99_us: self.vm_uffd_fault_p99_us,
                vm_oom_kills_total: self.vm_oom_kills_total,
                prng_reseed_verified: self.prng_reseed_verified(),
                stderr_tail: self.stderr_tail.clone(),
            }),
            HostRpcRequest::WorldForkV2 {
                fork_tier,
                depth,
                dirty_ram_mib,
                dirty_disk_mib,
            } => {
                let session_tier = match self.session.tier {
                    ForkTier::TierAQuiescedUffd => 0,
                    ForkTier::TierBStorageCow => 1,
                };
                if fork_tier != session_tier {
                    return Err(HostRpcError::InvalidRequest);
                }
                Ok(HostRpcReply::WorldForkedV2 {
                    active_branches: self.admit_fork(depth, dirty_ram_mib, dirty_disk_mib)?,
                    fork_tier,
                })
            }
        }
    }

    /// Decodes one framed request, dispatches it, and returns the encoded reply frame.
    pub fn dispatch_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, HostRpcError> {
        let (header, _payload, trace_ctx) = unwrap_frame_with_trace(frame)?;
        let (seq, req) = decode_request_frame(frame)?;
        let op = req.op();
        let reply = self.dispatch(req)?;
        let mut payload = Vec::new();
        encode_reply_payload(op, &reply, &mut payload)?;
        wrap_frame_with_ext_tlv(seq, op, &payload, trace_ctx, header.has_ext_tlv())
    }

    /// Reads one length-bounded request frame from `reader`, dispatches it, and writes the reply.
    pub fn serve_one_stream<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<HostRpcOp, HostRpcError> {
        let mut header_bytes = [0u8; RPC_HEADER_BYTES];
        reader
            .read_exact(&mut header_bytes)
            .map_err(|_| HostRpcError::Wire(RpcWireError::TruncatedHeader))?;
        let header = HostRpcFrameHeader::decode(&header_bytes)?;
        if header.payload_len as usize > MAX_RPC_PAYLOAD_BYTES {
            return Err(HostRpcError::PayloadTooLarge(header.payload_len));
        }
        let payload_len = header.payload_len as usize;
        let mut frame = Vec::with_capacity(RPC_HEADER_BYTES + payload_len);
        frame.extend_from_slice(&header_bytes);
        if payload_len > 0 {
            let mut payload = vec![0u8; payload_len];
            reader
                .read_exact(&mut payload)
                .map_err(|_| HostRpcError::TruncatedPayload)?;
            frame.extend_from_slice(&payload);
        }
        if header.has_ext_tlv() {
            let mut tlen_bytes = [0u8; 2];
            reader
                .read_exact(&mut tlen_bytes)
                .map_err(|_| HostRpcError::TruncatedPayload)?;
            let trailer_len = usize::from(u16::from_le_bytes(tlen_bytes));
            if trailer_len > MAX_RPC_PAYLOAD_BYTES {
                return Err(HostRpcError::PayloadTooLarge(trailer_len as u32));
            }
            frame.extend_from_slice(&tlen_bytes);
            if trailer_len > 0 {
                let mut trailer = vec![0u8; trailer_len];
                reader
                    .read_exact(&mut trailer)
                    .map_err(|_| HostRpcError::TruncatedPayload)?;
                frame.extend_from_slice(&trailer);
            }
        }
        let reply_frame = self.dispatch_frame(&frame)?;
        writer
            .write_all(&reply_frame)
            .map_err(|_| HostRpcError::IoError)?;
        writer.flush().map_err(|_| HostRpcError::IoError)?;
        Ok(header.op)
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], HostRpcError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(HostRpcError::TruncatedPayload)?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(HostRpcError::TruncatedPayload)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, HostRpcError> {
        Ok(self.take(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool, HostRpcError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(HostRpcError::InvalidPayload),
        }
    }

    fn read_u16(&mut self) -> Result<u16, HostRpcError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, HostRpcError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, HostRpcError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], HostRpcError> {
        let b = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn read_opt_hash(&mut self) -> Result<Option<[u8; 32]>, HostRpcError> {
        let present = self.read_bool()?;
        let bytes = self.read_array::<32>()?;
        if present {
            Ok(Some(bytes))
        } else if bytes == [0u8; 32] {
            Ok(None)
        } else {
            Err(HostRpcError::InvalidPayload)
        }
    }

    fn finish(&self) -> Result<(), HostRpcError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(HostRpcError::InvalidPayload)
        }
    }
}

fn push_opt_hash(out: &mut Vec<u8>, value: Option<[u8; 32]>) {
    match value {
        Some(bytes) => {
            out.push(1);
            out.extend_from_slice(&bytes);
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 32]);
        }
    }
}

fn decode_attest_tier(byte: u8) -> Result<AttestTier, HostRpcError> {
    match byte {
        0 => Ok(AttestTier::None),
        1 => Ok(AttestTier::MeasuredBoot),
        2 => Ok(AttestTier::ConfidentialRam),
        _ => Err(HostRpcError::InvalidPayload),
    }
}

fn decode_mem_safety(byte: u8) -> Result<MemSafety, HostRpcError> {
    match byte {
        0 => Ok(MemSafety::None),
        1 => Ok(MemSafety::ProbabilisticTag),
        2 => Ok(MemSafety::HardwareCap),
        _ => Err(HostRpcError::InvalidPayload),
    }
}

const fn encode_uk_slot(slot: UkSlot) -> u8 {
    match slot {
        UkSlot::SlotA => 0,
        UkSlot::SlotB => 1,
    }
}

fn decode_uk_slot(byte: u8) -> Result<UkSlot, HostRpcError> {
    match byte {
        0 => Ok(UkSlot::SlotA),
        1 => Ok(UkSlot::SlotB),
        _ => Err(HostRpcError::InvalidPayload),
    }
}

/// Wraps a payload with the 12-byte header and optional post-payload `EXT_TAG_TRACE_CTX` trailer.
///
/// Older `N-1` peers (`peer_supports_ext_tlv == false`) always receive `flags = 0` and no trailer.
pub fn wrap_frame_with_ext_tlv(
    seq: u32,
    op: HostRpcOp,
    payload: &[u8],
    trace_ctx: Option<[u8; TRACE_CTX_BYTES]>,
    peer_supports_ext_tlv: bool,
) -> Result<Vec<u8>, HostRpcError> {
    if payload.len() > MAX_RPC_PAYLOAD_BYTES {
        let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        return Err(HostRpcError::PayloadTooLarge(len_u32));
    }
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| HostRpcError::PayloadTooLarge(u32::MAX))?;
    let include_trailer = peer_supports_ext_tlv && trace_ctx.is_some();
    let flags = if include_trailer {
        HOST_RPC_FLAG_EXT_TLV
    } else {
        0
    };
    let header = HostRpcFrameHeader {
        op,
        flags,
        seq,
        payload_len,
    };
    let trailer_total = if include_trailer {
        2 + 2 + 2 + TRACE_CTX_BYTES
    } else {
        0
    };
    let mut frame = Vec::with_capacity(RPC_HEADER_BYTES + payload.len() + trailer_total);
    frame.extend_from_slice(&header.encode());
    frame.extend_from_slice(payload);
    if include_trailer && let Some(ctx) = trace_ctx {
        let trailer_len: u16 = (2 + 2 + TRACE_CTX_BYTES) as u16;
        frame.extend_from_slice(&trailer_len.to_le_bytes());
        frame.extend_from_slice(&EXT_TAG_TRACE_CTX.to_le_bytes());
        frame.extend_from_slice(&(TRACE_CTX_BYTES as u16).to_le_bytes());
        frame.extend_from_slice(&ctx);
    }
    Ok(frame)
}

fn wrap_frame(seq: u32, op: HostRpcOp, payload: &[u8]) -> Result<Vec<u8>, HostRpcError> {
    wrap_frame_with_ext_tlv(seq, op, payload, None, false)
}

/// Borrowed frame parts returned by [`unwrap_frame_with_trace`].
pub type DecodedFrameParts<'a> = (HostRpcFrameHeader, &'a [u8], Option<[u8; TRACE_CTX_BYTES]>);

/// Decodes the 12-byte header, payload slice, and optional negotiated `EXT_TAG_TRACE_CTX` trailer.
pub fn unwrap_frame_with_trace(frame: &[u8]) -> Result<DecodedFrameParts<'_>, HostRpcError> {
    let header = HostRpcFrameHeader::decode(frame)?;
    if header.payload_len as usize > MAX_RPC_PAYLOAD_BYTES {
        return Err(HostRpcError::PayloadTooLarge(header.payload_len));
    }
    let payload_end = RPC_HEADER_BYTES
        .checked_add(header.payload_len as usize)
        .ok_or(HostRpcError::TruncatedPayload)?;
    if frame.len() < payload_end {
        return Err(HostRpcError::TruncatedPayload);
    }
    let payload = &frame[RPC_HEADER_BYTES..payload_end];
    let mut trace_ctx = None;
    if header.has_ext_tlv() {
        if frame.len().saturating_sub(payload_end) < 2 {
            return Err(HostRpcError::TruncatedPayload);
        }
        let trailer_len = usize::from(u16::from_le_bytes([
            frame[payload_end],
            frame[payload_end + 1],
        ]));
        let trailer_start = payload_end + 2;
        let trailer_end = trailer_start
            .checked_add(trailer_len)
            .ok_or(HostRpcError::InvalidPayload)?;
        if frame.len() != trailer_end {
            return Err(HostRpcError::InvalidPayload);
        }
        let mut pos = trailer_start;
        while pos < trailer_end {
            if trailer_end - pos < 4 {
                return Err(HostRpcError::TruncatedPayload);
            }
            let tag = u16::from_le_bytes([frame[pos], frame[pos + 1]]);
            let len = usize::from(u16::from_le_bytes([frame[pos + 2], frame[pos + 3]]));
            pos += 4;
            if trailer_end - pos < len {
                return Err(HostRpcError::TruncatedPayload);
            }
            let val = &frame[pos..pos + len];
            pos += len;
            if tag == EXT_TAG_TRACE_CTX {
                if len != TRACE_CTX_BYTES {
                    return Err(HostRpcError::InvalidPayload);
                }
                let mut ctx = [0u8; TRACE_CTX_BYTES];
                ctx.copy_from_slice(val);
                trace_ctx = Some(ctx);
            }
        }
    } else if frame.len() != payload_end {
        return Err(HostRpcError::InvalidPayload);
    }
    Ok((header, payload, trace_ctx))
}

fn unwrap_frame(frame: &[u8]) -> Result<(HostRpcFrameHeader, &[u8]), HostRpcError> {
    let (header, payload, _) = unwrap_frame_with_trace(frame)?;
    Ok((header, payload))
}

/// Encodes one [`HostRpcRequest`] into a framed canonical little-endian byte buffer.
pub fn encode_request_frame(seq: u32, req: &HostRpcRequest) -> Result<Vec<u8>, HostRpcError> {
    let op = req.op();
    let mut payload = Vec::new();
    match req {
        HostRpcRequest::HostStatus | HostRpcRequest::UkiStatus => {}
        HostRpcRequest::WorldFork {
            depth,
            dirty_ram_mib,
            dirty_disk_mib,
        } => {
            payload.reserve(WORLD_FORK_REQ_BYTES);
            payload.push(*depth);
            payload.extend_from_slice(&dirty_ram_mib.to_le_bytes());
            payload.extend_from_slice(&dirty_disk_mib.to_le_bytes());
        }
        HostRpcRequest::WorldCommit {
            promote_winner,
            patch,
            current_tree_oid,
            current_etag,
        } => {
            payload.reserve(WORLD_COMMIT_REQ_BYTES);
            payload.push(u8::from(*promote_winner));
            payload.extend_from_slice(&patch.branch_id);
            payload.extend_from_slice(&patch.action_kind.to_le_bytes());
            push_opt_hash(&mut payload, patch.expected_tree_oid);
            push_opt_hash(&mut payload, patch.etag_digest);
            payload.extend_from_slice(&patch.payload_cas);
            payload.extend_from_slice(&patch.trace_ctx);
            push_opt_hash(&mut payload, *current_tree_oid);
            push_opt_hash(&mut payload, *current_etag);
        }
        HostRpcRequest::WorldAbort {
            dirty_ram_mib,
            dirty_disk_mib,
        } => {
            payload.reserve(WORLD_ABORT_REQ_BYTES);
            payload.extend_from_slice(&dirty_ram_mib.to_le_bytes());
            payload.extend_from_slice(&dirty_disk_mib.to_le_bytes());
        }
        HostRpcRequest::AttestQuote {
            binding,
            reported_digest,
            attrs,
            require_hw_cap,
        } => {
            payload.reserve(ATTEST_QUOTE_REQ_BYTES);
            payload.extend_from_slice(&binding.verifier_nonce);
            payload.extend_from_slice(&binding.peer_iroh_node_id);
            payload.extend_from_slice(&binding.tls_exporter_key);
            payload.extend_from_slice(reported_digest);
            payload.push(attrs.attest as u8);
            payload.push(attrs.mem_safety as u8);
            payload.push(u8::from(*require_hw_cap));
        }
        HostRpcRequest::UkiBless {
            srxd_healthy,
            db_schema_ok,
            slot_a_backup,
        } => {
            let backup_len = u32::try_from(slot_a_backup.len())
                .map_err(|_| HostRpcError::PayloadTooLarge(u32::MAX))?;
            if slot_a_backup.len() > MAX_RPC_PAYLOAD_BYTES.saturating_sub(UKI_BLESS_FIXED_REQ_BYTES)
            {
                return Err(HostRpcError::PayloadTooLarge(
                    backup_len.saturating_add(UKI_BLESS_FIXED_REQ_BYTES as u32),
                ));
            }
            payload.reserve(UKI_BLESS_FIXED_REQ_BYTES + slot_a_backup.len());
            payload.push(u8::from(*srxd_healthy));
            payload.push(u8::from(*db_schema_ok));
            payload.extend_from_slice(&backup_len.to_le_bytes());
            payload.extend_from_slice(slot_a_backup);
        }
        HostRpcRequest::HostStatusV2 => {}
        HostRpcRequest::WorldForkV2 {
            fork_tier,
            depth,
            dirty_ram_mib,
            dirty_disk_mib,
        } => {
            payload.reserve(10);
            payload.push(*fork_tier);
            payload.push(*depth);
            payload.extend_from_slice(&dirty_ram_mib.to_le_bytes());
            payload.extend_from_slice(&dirty_disk_mib.to_le_bytes());
        }
    }
    wrap_frame(seq, op, &payload)
}

/// Decodes one framed canonical little-endian buffer into `(seq, HostRpcRequest)`.
pub fn decode_request_frame(frame: &[u8]) -> Result<(u32, HostRpcRequest), HostRpcError> {
    let (header, payload) = unwrap_frame(frame)?;
    let mut r = Reader::new(payload);
    let req = match header.op {
        HostRpcOp::HostStatus => HostRpcRequest::HostStatus,
        HostRpcOp::WorldFork => {
            let depth = r.read_u8()?;
            let dirty_ram_mib = r.read_u32()?;
            let dirty_disk_mib = r.read_u32()?;
            HostRpcRequest::WorldFork {
                depth,
                dirty_ram_mib,
                dirty_disk_mib,
            }
        }
        HostRpcOp::WorldCommit => {
            let promote_winner = r.read_bool()?;
            let branch_id = r.read_array::<16>()?;
            let action_kind = r.read_u16()?;
            let expected_tree_oid = r.read_opt_hash()?;
            let etag_digest = r.read_opt_hash()?;
            let payload_cas = r.read_array::<32>()?;
            let trace_ctx = r.read_array::<24>()?;
            let current_tree_oid = r.read_opt_hash()?;
            let current_etag = r.read_opt_hash()?;
            HostRpcRequest::WorldCommit {
                promote_winner,
                patch: IntentPatch {
                    branch_id,
                    action_kind,
                    expected_tree_oid,
                    etag_digest,
                    payload_cas,
                    trace_ctx,
                },
                current_tree_oid,
                current_etag,
            }
        }
        HostRpcOp::WorldAbort => {
            let dirty_ram_mib = r.read_u32()?;
            let dirty_disk_mib = r.read_u32()?;
            HostRpcRequest::WorldAbort {
                dirty_ram_mib,
                dirty_disk_mib,
            }
        }
        HostRpcOp::AttestQuote => {
            let verifier_nonce = r.read_array::<32>()?;
            let peer_iroh_node_id = r.read_array::<32>()?;
            let tls_exporter_key = r.read_array::<32>()?;
            let reported_digest = r.read_array::<32>()?;
            let attest = decode_attest_tier(r.read_u8()?)?;
            let mem_safety = decode_mem_safety(r.read_u8()?)?;
            let require_hw_cap = r.read_bool()?;
            HostRpcRequest::AttestQuote {
                binding: QuoteBinding {
                    verifier_nonce,
                    peer_iroh_node_id,
                    tls_exporter_key,
                },
                reported_digest,
                attrs: HardwareTrustAttrs { attest, mem_safety },
                require_hw_cap,
            }
        }
        HostRpcOp::UkiStatus => HostRpcRequest::UkiStatus,
        HostRpcOp::UkiBless => {
            let srxd_healthy = r.read_bool()?;
            let db_schema_ok = r.read_bool()?;
            let backup_len = r.read_u32()?;
            if backup_len as usize > MAX_RPC_PAYLOAD_BYTES {
                return Err(HostRpcError::PayloadTooLarge(backup_len));
            }
            let backup_bytes = r.take(backup_len as usize)?;
            HostRpcRequest::UkiBless {
                srxd_healthy,
                db_schema_ok,
                slot_a_backup: backup_bytes.to_vec(),
            }
        }
        HostRpcOp::HostStatusV2 => HostRpcRequest::HostStatusV2,
        HostRpcOp::WorldForkV2 => {
            let fork_tier = r.read_u8()?;
            let depth = r.read_u8()?;
            let dirty_ram_mib = r.read_u32()?;
            let dirty_disk_mib = r.read_u32()?;
            HostRpcRequest::WorldForkV2 {
                fork_tier,
                depth,
                dirty_ram_mib,
                dirty_disk_mib,
            }
        }
    };
    r.finish()?;
    Ok((header.seq, req))
}

fn encode_reply_payload(
    op: HostRpcOp,
    reply: &HostRpcReply,
    payload: &mut Vec<u8>,
) -> Result<(), HostRpcError> {
    match (op, reply) {
        (
            HostRpcOp::HostStatus,
            HostRpcReply::HostStatus {
                abi_ops,
                pcr11_locked,
                gui_max_ram_mib,
                active_branches,
            },
        ) => {
            payload.reserve(HOST_STATUS_REPLY_BYTES);
            payload.push(*abi_ops);
            payload.push(u8::from(*pcr11_locked));
            payload.extend_from_slice(&gui_max_ram_mib.to_le_bytes());
            payload.push(*active_branches);
        }
        (HostRpcOp::WorldFork, HostRpcReply::WorldForked { active_branches }) => {
            payload.reserve(WORLD_FORK_REPLY_BYTES);
            payload.push(*active_branches);
        }
        (HostRpcOp::WorldCommit, HostRpcReply::WorldCommitted) => {}
        (HostRpcOp::WorldAbort, HostRpcReply::WorldAborted { active_branches }) => {
            payload.reserve(WORLD_ABORT_REPLY_BYTES);
            payload.push(*active_branches);
        }
        (
            HostRpcOp::AttestQuote,
            HostRpcReply::AttestQuoted {
                next_tier,
                ext_tlv_frame,
            },
        ) => {
            payload.reserve(ATTEST_QUOTE_REPLY_BYTES);
            payload.push(*next_tier as u8);
            payload.extend_from_slice(ext_tlv_frame);
        }
        (
            HostRpcOp::UkiStatus,
            HostRpcReply::UkiStatus {
                active_slot,
                pending_slot,
                tries_left,
                pcr11_locked,
            },
        ) => {
            payload.reserve(UKI_STATUS_REPLY_BYTES);
            payload.push(encode_uk_slot(*active_slot));
            match pending_slot {
                Some(slot) => {
                    payload.push(1);
                    payload.push(encode_uk_slot(*slot));
                }
                None => {
                    payload.push(0);
                    payload.push(0);
                }
            }
            payload.push(*tries_left);
            payload.push(u8::from(*pcr11_locked));
        }
        (HostRpcOp::UkiBless, HostRpcReply::UkiBlessed { outcome }) => {
            payload.reserve(UKI_BLESS_REPLY_BYTES);
            match outcome {
                RollbackOutcome::BlessedActiveSlot => {
                    payload.push(0);
                    payload.push(0);
                }
                RollbackOutcome::RetryNextBoot { tries_left } => {
                    payload.push(1);
                    payload.push(*tries_left);
                }
                RollbackOutcome::RollbackRestoreSlotADb => {
                    payload.push(2);
                    payload.push(0);
                }
            }
        }
        (
            HostRpcOp::HostStatusV2,
            HostRpcReply::HostStatusV2 {
                vm_boot_ms,
                vm_uffd_fault_p99_us,
                vm_oom_kills_total,
                prng_reseed_verified,
                stderr_tail,
            },
        ) => {
            if stderr_tail.len() > MAX_HOST_STATUS_STDERR_TAIL_BYTES {
                return Err(HostRpcError::PayloadTooLarge(stderr_tail.len() as u32));
            }
            payload.reserve(29 + stderr_tail.len());
            payload.extend_from_slice(&vm_boot_ms.to_le_bytes());
            payload.extend_from_slice(&vm_uffd_fault_p99_us.to_le_bytes());
            payload.extend_from_slice(&vm_oom_kills_total.to_le_bytes());
            payload.push(u8::from(*prng_reseed_verified));
            payload.extend_from_slice(&(stderr_tail.len() as u32).to_le_bytes());
            payload.extend_from_slice(stderr_tail);
        }
        (
            HostRpcOp::WorldForkV2,
            HostRpcReply::WorldForkedV2 {
                active_branches,
                fork_tier,
            },
        ) => {
            payload.reserve(2);
            payload.push(*active_branches);
            payload.push(*fork_tier);
        }
        _ => return Err(HostRpcError::InvalidRequest),
    }
    Ok(())
}

/// Encodes one [`HostRpcReply`] into a framed canonical little-endian byte buffer.
pub fn encode_reply_frame(
    seq: u32,
    op: HostRpcOp,
    reply: &HostRpcReply,
) -> Result<Vec<u8>, HostRpcError> {
    let mut payload = Vec::new();
    encode_reply_payload(op, reply, &mut payload)?;
    wrap_frame(seq, op, &payload)
}

/// Decodes one framed canonical little-endian buffer into `(seq, op, HostRpcReply)`.
pub fn decode_reply_frame(frame: &[u8]) -> Result<(u32, HostRpcOp, HostRpcReply), HostRpcError> {
    let (header, payload) = unwrap_frame(frame)?;
    let mut r = Reader::new(payload);
    let reply = match header.op {
        HostRpcOp::HostStatus => HostRpcReply::HostStatus {
            abi_ops: r.read_u8()?,
            pcr11_locked: r.read_bool()?,
            gui_max_ram_mib: r.read_u16()?,
            active_branches: r.read_u8()?,
        },
        HostRpcOp::WorldFork => HostRpcReply::WorldForked {
            active_branches: r.read_u8()?,
        },
        HostRpcOp::WorldCommit => HostRpcReply::WorldCommitted,
        HostRpcOp::WorldAbort => HostRpcReply::WorldAborted {
            active_branches: r.read_u8()?,
        },
        HostRpcOp::AttestQuote => HostRpcReply::AttestQuoted {
            next_tier: decode_attest_tier(r.read_u8()?)?,
            ext_tlv_frame: r.read_array::<ATTEST_TLV_FRAME_BYTES>()?,
        },
        HostRpcOp::UkiStatus => {
            let active_slot = decode_uk_slot(r.read_u8()?)?;
            let has_pending = r.read_bool()?;
            let pending_raw = r.read_u8()?;
            let pending_slot = if has_pending {
                Some(decode_uk_slot(pending_raw)?)
            } else if pending_raw == 0 {
                None
            } else {
                return Err(HostRpcError::InvalidPayload);
            };
            let tries_left = r.read_u8()?;
            let pcr11_locked = r.read_bool()?;
            HostRpcReply::UkiStatus {
                active_slot,
                pending_slot,
                tries_left,
                pcr11_locked,
            }
        }
        HostRpcOp::UkiBless => {
            let tag = r.read_u8()?;
            let tries_left = r.read_u8()?;
            let outcome = match tag {
                0 if tries_left == 0 => RollbackOutcome::BlessedActiveSlot,
                1 => RollbackOutcome::RetryNextBoot { tries_left },
                2 if tries_left == 0 => RollbackOutcome::RollbackRestoreSlotADb,
                _ => return Err(HostRpcError::InvalidPayload),
            };
            HostRpcReply::UkiBlessed { outcome }
        }
        HostRpcOp::HostStatusV2 => {
            let vm_boot_ms = r.read_u64()?;
            let vm_uffd_fault_p99_us = r.read_u64()?;
            let vm_oom_kills_total = r.read_u64()?;
            let prng_reseed_verified = r.read_bool()?;
            let stderr_len = r.read_u32()? as usize;
            if stderr_len > MAX_HOST_STATUS_STDERR_TAIL_BYTES {
                return Err(HostRpcError::PayloadTooLarge(stderr_len as u32));
            }
            let stderr_tail = r.take(stderr_len)?.to_vec();
            HostRpcReply::HostStatusV2 {
                vm_boot_ms,
                vm_uffd_fault_p99_us,
                vm_oom_kills_total,
                prng_reseed_verified,
                stderr_tail,
            }
        }
        HostRpcOp::WorldForkV2 => {
            let active_branches = r.read_u8()?;
            let fork_tier = r.read_u8()?;
            if fork_tier > 1 {
                return Err(HostRpcError::InvalidPayload);
            }
            HostRpcReply::WorldForkedV2 {
                active_branches,
                fork_tier,
            }
        }
    };
    r.finish()?;
    Ok((header.seq, header.op, reply))
}

/// Measured conformance report covering all 7 `ADR-0033` Host RPC opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcConformanceReport {
    pub cap_negotiation_enforced: bool,
    pub ops_dispatched: u8,
    pub fork_commit_abort_ok: bool,
    pub attest_tlv_roundtrip_ok: bool,
    pub uki_bless_guard_ok: bool,
    pub stream_frame_roundtrip_ok: bool,
    pub all_passed: bool,
}

fn roundtrip_stream(
    router: &mut HostRpcRouter,
    seq: u32,
    req: &HostRpcRequest,
) -> Result<(HostRpcOp, HostRpcReply), HostRpcError> {
    let encoded = encode_request_frame(seq, req)?;
    let mut reader = Cursor::new(encoded);
    let mut writer = Vec::new();
    let served_op = router.serve_one_stream(&mut reader, &mut writer)?;
    let (reply_seq, reply_op, reply) = decode_reply_frame(&writer)?;
    if reply_seq != seq || reply_op != served_op || reply_op != req.op() {
        return Err(HostRpcError::InvalidPayload);
    }
    Ok((reply_op, reply))
}

fn verify_stream_frame_roundtrip() -> Result<bool, HostRpcError> {
    let mut router = HostRpcRouter::new(
        CAP_FLAG_MANDRH_HOST_V1,
        ForkTier::TierBStorageCow,
        BranchBudget::laptop_16gib_default(),
    );
    let peer_id = [0x11u8; 32];
    router
        .ledger
        .register_peer(peer_id, AttestTier::MeasuredBoot);
    let slot_a_db = b"stream-slot-a-db";
    router.ab_boot.stage_slot_b(slot_a_db);
    let _ = router.pcr11.finish_mount_attempt(true);

    let (_, r0) = roundtrip_stream(&mut router, 1, &HostRpcRequest::HostStatus)?;
    let (_, r1) = roundtrip_stream(
        &mut router,
        2,
        &HostRpcRequest::WorldFork {
            depth: 1,
            dirty_ram_mib: 128,
            dirty_disk_mib: 64,
        },
    )?;
    let patch = IntentPatch {
        branch_id: [2u8; 16],
        action_kind: 0x0027,
        expected_tree_oid: Some([3u8; 32]),
        etag_digest: Some([4u8; 32]),
        payload_cas: [5u8; 32],
        trace_ctx: [6u8; 24],
    };
    let (_, r2) = roundtrip_stream(
        &mut router,
        3,
        &HostRpcRequest::WorldCommit {
            promote_winner: true,
            patch,
            current_tree_oid: Some([3u8; 32]),
            current_etag: Some([4u8; 32]),
        },
    )?;
    let (_, r3) = roundtrip_stream(
        &mut router,
        4,
        &HostRpcRequest::WorldAbort {
            dirty_ram_mib: 128,
            dirty_disk_mib: 64,
        },
    )?;
    let binding = QuoteBinding {
        verifier_nonce: [0x22u8; 32],
        peer_iroh_node_id: peer_id,
        tls_exporter_key: [0x33u8; 32],
    };
    let digest = compute_binding_digest(&binding);
    let (_, r4) = roundtrip_stream(
        &mut router,
        5,
        &HostRpcRequest::AttestQuote {
            binding,
            reported_digest: digest,
            attrs: HardwareTrustAttrs {
                attest: AttestTier::ConfidentialRam,
                mem_safety: MemSafety::HardwareCap,
            },
            require_hw_cap: true,
        },
    )?;
    let (_, r5) = roundtrip_stream(&mut router, 6, &HostRpcRequest::UkiStatus)?;
    let (_, r6) = roundtrip_stream(
        &mut router,
        7,
        &HostRpcRequest::UkiBless {
            srxd_healthy: true,
            db_schema_ok: true,
            slot_a_backup: slot_a_db.to_vec(),
        },
    )?;

    Ok(matches!(
        r0,
        HostRpcReply::HostStatus {
            abi_ops: 12,
            pcr11_locked: true,
            ..
        }
    ) && matches!(r1, HostRpcReply::WorldForked { active_branches: 1 })
        && matches!(r2, HostRpcReply::WorldCommitted)
        && matches!(r3, HostRpcReply::WorldAborted { active_branches: 0 })
        && matches!(r4, HostRpcReply::AttestQuoted { next_tier: AttestTier::ConfidentialRam, ext_tlv_frame } if AttestWirePayload::decode_ext_tlv(&ext_tlv_frame).is_ok_and(|p| p.report_data_blake3 == digest))
        && matches!(
            r5,
            HostRpcReply::UkiStatus {
                pending_slot: Some(UkSlot::SlotB),
                tries_left: 3,
                pcr11_locked: true,
                ..
            }
        )
        && matches!(
            r6,
            HostRpcReply::UkiBlessed {
                outcome: RollbackOutcome::BlessedActiveSlot
            }
        ))
}

/// Executes the end-to-end `ADR-0033` Host RPC conformance suite (`0x0D90..=0x0D96`).
pub fn run_rpc_conformance() -> Result<RpcConformanceReport, HostRpcError> {
    let mut unnegotiated = HostRpcRouter::new(
        0,
        ForkTier::TierAQuiescedUffd,
        BranchBudget::laptop_16gib_default(),
    );
    let cap_negotiation_enforced = unnegotiated.dispatch(HostRpcRequest::HostStatus)
        == Err(HostRpcError::Wire(RpcWireError::CapabilityNotNegotiated));

    let mut router = HostRpcRouter::new(
        CAP_FLAG_MANDRH_HOST_V1,
        ForkTier::TierAQuiescedUffd,
        BranchBudget::laptop_16gib_default(),
    );

    let mut ops_dispatched = 0u8;
    if !matches!(
        router.dispatch(HostRpcRequest::HostStatus)?,
        HostRpcReply::HostStatus { abi_ops: 12, .. }
    ) {
        return Err(HostRpcError::InvalidRequest);
    }
    ops_dispatched = ops_dispatched.saturating_add(1);

    let legacy_fork = HostRpcRequest::WorldFork {
        depth: 1,
        dirty_ram_mib: 512,
        dirty_disk_mib: 256,
    };
    let legacy_blocked =
        router.dispatch(legacy_fork.clone()) == Err(HostRpcError::PrngReseedRequired);
    router.on_tier_a_fork_wake(2)?;
    router.ack_prng_reseed_barrier(2, RESEED_ALL_REQUIRED)?;
    let fork_ok = legacy_blocked
        && matches!(
            router.dispatch(legacy_fork)?,
            HostRpcReply::WorldForked { active_branches: 1 }
        );
    ops_dispatched = ops_dispatched.saturating_add(1);

    let patch = IntentPatch {
        branch_id: [1u8; 16],
        action_kind: 0x0027,
        expected_tree_oid: Some([7u8; 32]),
        etag_digest: Some([8u8; 32]),
        payload_cas: [9u8; 32],
        trace_ctx: [0u8; 24],
    };
    let sealed_blocked = router.dispatch(HostRpcRequest::WorldCommit {
        promote_winner: false,
        patch,
        current_tree_oid: Some([7u8; 32]),
        current_etag: Some([8u8; 32]),
    }) == Err(HostRpcError::Vmm(VmmError::LiveEgressBlocked));
    let commit_ok = matches!(
        router.dispatch(HostRpcRequest::WorldCommit {
            promote_winner: true,
            patch,
            current_tree_oid: Some([7u8; 32]),
            current_etag: Some([8u8; 32]),
        })?,
        HostRpcReply::WorldCommitted
    );
    ops_dispatched = ops_dispatched.saturating_add(1);

    let abort_ok = matches!(
        router.dispatch(HostRpcRequest::WorldAbort {
            dirty_ram_mib: 512,
            dirty_disk_mib: 256,
        })?,
        HostRpcReply::WorldAborted { active_branches: 0 }
    );
    ops_dispatched = ops_dispatched.saturating_add(1);
    let fork_commit_abort_ok = fork_ok && sealed_blocked && commit_ok && abort_ok;

    let peer_id = [0xAAu8; 32];
    let binding = QuoteBinding {
        verifier_nonce: [0xBBu8; 32],
        peer_iroh_node_id: peer_id,
        tls_exporter_key: [0xCCu8; 32],
    };
    let digest = compute_binding_digest(&binding);
    router
        .ledger
        .register_peer(peer_id, AttestTier::MeasuredBoot);
    let attest_tlv_roundtrip_ok = match router.dispatch(HostRpcRequest::AttestQuote {
        binding,
        reported_digest: digest,
        attrs: HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::HardwareCap,
        },
        require_hw_cap: true,
    })? {
        HostRpcReply::AttestQuoted {
            next_tier,
            ext_tlv_frame,
        } => {
            next_tier == AttestTier::ConfidentialRam
                && AttestWirePayload::decode_ext_tlv(&ext_tlv_frame)
                    .is_ok_and(|p| p.report_data_blake3 == digest)
        }
        _ => false,
    };
    ops_dispatched = ops_dispatched.saturating_add(1);

    let slot_a_db = b"slot-a-vacuum-db";
    router.ab_boot.stage_slot_b(slot_a_db);
    let uki_status_ok = matches!(
        router.dispatch(HostRpcRequest::UkiStatus)?,
        HostRpcReply::UkiStatus {
            pending_slot: Some(UkSlot::SlotB),
            tries_left: 3,
            pcr11_locked: false,
            ..
        }
    );
    ops_dispatched = ops_dispatched.saturating_add(1);

    let unlocked_blocked = router.dispatch(HostRpcRequest::UkiBless {
        srxd_healthy: true,
        db_schema_ok: true,
        slot_a_backup: slot_a_db.to_vec(),
    }) == Err(HostRpcError::Pcr11UnlockedForBless);
    let _ = router.pcr11.finish_mount_attempt(true);
    let bless_ok = matches!(
        router.dispatch(HostRpcRequest::UkiBless {
            srxd_healthy: true,
            db_schema_ok: true,
            slot_a_backup: slot_a_db.to_vec(),
        })?,
        HostRpcReply::UkiBlessed {
            outcome: RollbackOutcome::BlessedActiveSlot
        }
    );
    ops_dispatched = ops_dispatched.saturating_add(1);
    let uki_bless_guard_ok = uki_status_ok && unlocked_blocked && bless_ok;

    // HostStatusV2 (0x0D97) stderr tail cap (4 KiB).
    let huge_tail = vec![b'x'; MAX_HOST_STATUS_STDERR_TAIL_BYTES + 100];
    router.set_stderr_tail(&huge_tail);
    let status_v2_ok = matches!(
        router.dispatch(HostRpcRequest::HostStatusV2)?,
        HostRpcReply::HostStatusV2 {
            prng_reseed_verified: false,
            stderr_tail,
            ..
        } if stderr_tail.len() == MAX_HOST_STATUS_STDERR_TAIL_BYTES
    );
    ops_dispatched = ops_dispatched.saturating_add(1);

    // WorldForkV2 (0x0D98): DEF-MN-02 blocks TierA until prng_reseed_verified == true.
    let tier_a_blocked = router.dispatch(HostRpcRequest::WorldForkV2 {
        fork_tier: 0,
        depth: 1,
        dirty_ram_mib: 64,
        dirty_disk_mib: 32,
    }) == Err(HostRpcError::PrngReseedRequired);
    let mut tier_b = HostRpcRouter::new(
        CAP_FLAG_MANDRH_HOST_V1,
        ForkTier::TierBStorageCow,
        BranchBudget::laptop_16gib_default(),
    );
    let tier_b_ok = matches!(
        tier_b.dispatch(HostRpcRequest::WorldForkV2 {
            fork_tier: 1,
            depth: 1,
            dirty_ram_mib: 64,
            dirty_disk_mib: 32,
        })?,
        HostRpcReply::WorldForkedV2 {
            active_branches: 1,
            fork_tier: 1,
        }
    );
    let _ = tier_b.dispatch(HostRpcRequest::WorldAbort {
        dirty_ram_mib: 64,
        dirty_disk_mib: 32,
    })?;
    router.on_tier_a_fork_wake(3)?;
    router.ack_prng_reseed_barrier(3, RESEED_ALL_REQUIRED)?;
    let tier_a_ok = matches!(
        router.dispatch(HostRpcRequest::WorldForkV2 {
            fork_tier: 0,
            depth: 1,
            dirty_ram_mib: 64,
            dirty_disk_mib: 32,
        })?,
        HostRpcReply::WorldForkedV2 {
            active_branches: 1,
            fork_tier: 0,
        }
    );
    let _ = router.dispatch(HostRpcRequest::WorldAbort {
        dirty_ram_mib: 64,
        dirty_disk_mib: 32,
    })?;
    ops_dispatched = ops_dispatched.saturating_add(1);

    let stream_frame_roundtrip_ok = verify_stream_frame_roundtrip()?;

    let all_passed = cap_negotiation_enforced
        && ops_dispatched == HostRpcOp::ALL.len() as u8
        && fork_commit_abort_ok
        && attest_tlv_roundtrip_ok
        && uki_bless_guard_ok
        && status_v2_ok
        && tier_a_blocked
        && tier_b_ok
        && tier_a_ok
        && stream_frame_roundtrip_ok;

    Ok(RpcConformanceReport {
        cap_negotiation_enforced,
        ops_dispatched,
        fork_commit_abort_ok,
        attest_tlv_roundtrip_ok,
        uki_bless_guard_ok,
        stream_frame_roundtrip_ok,
        all_passed,
    })
}

/// Validates a local `AF_UNIX` socket path before bind or connect.
pub fn validate_socket_path(path: &Path) -> Result<(), HostRpcError> {
    if path.as_os_str().is_empty() {
        return Err(HostRpcError::InvalidRequest);
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(HostRpcError::InvalidRequest);
    }
    let Some(s) = path.to_str() else {
        return Err(HostRpcError::InvalidRequest);
    };
    if s.chars()
        .any(|c| c.is_control() || c.is_whitespace() || crate::terminal::is_invisible_or_bidi(c))
    {
        return Err(HostRpcError::InvalidRequest);
    }
    Ok(())
}

#[cfg(unix)]
fn reject_symlink_socket_ancestors(socket_path: &Path) -> Result<(), HostRpcError> {
    if let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        crate::fsio::reject_symlink_ancestors(parent).map_err(|_| HostRpcError::InvalidRequest)?;
    }
    Ok(())
}

#[cfg(unix)]
fn remove_socket_if_socket(socket_path: &Path) {
    use std::os::unix::fs::FileTypeExt;
    if let Ok(meta) = std::fs::symlink_metadata(socket_path)
        && !crate::fsio::is_symlink_or_reparse(&meta)
        && meta.file_type().is_socket()
    {
        let _ = std::fs::remove_file(socket_path);
    }
}

#[cfg(unix)]
fn verify_existing_real_socket(socket_path: &Path) -> Result<(), HostRpcError> {
    use std::os::unix::fs::FileTypeExt;
    let meta = std::fs::symlink_metadata(socket_path).map_err(|_| HostRpcError::InvalidRequest)?;
    if crate::fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_socket() {
        return Err(HostRpcError::InvalidRequest);
    }
    Ok(())
}

/// Binds an owner-only (`0o600`) `AF_UNIX` listener without replacing non-socket files.
#[cfg(unix)]
pub fn bind_unix_socket(
    socket_path: &Path,
) -> Result<std::os::unix::net::UnixListener, HostRpcError> {
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixListener;

    validate_socket_path(socket_path)?;
    reject_symlink_socket_ancestors(socket_path)?;
    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if crate::fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_socket() {
                return Err(HostRpcError::InvalidRequest);
            }
            fs::remove_file(socket_path).map_err(|_| HostRpcError::IoError)?;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(HostRpcError::IoError),
    }

    let listener = UnixListener::bind(socket_path).map_err(|_| HostRpcError::IoError)?;
    verify_existing_real_socket(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))
        .map_err(|_| HostRpcError::IoError)?;
    Ok(listener)
}

/// Serves framed `ADR-0033` / `ADR-0040` Host RPC calls with an optional pre-registered peer ID.
#[cfg(unix)]
pub fn serve_unix_listener_with_peer(
    listener: std::os::unix::net::UnixListener,
    max_requests: usize,
    registered_peer_id: Option<[u8; 32]>,
) -> Result<usize, HostRpcError> {
    use std::time::Duration;

    // This standalone listener has no guest wake source. Offer only storage snapshots.
    let mut router = HostRpcRouter::new(
        CAP_FLAG_MANDRH_HOST_V1,
        ForkTier::TierBStorageCow,
        BranchBudget::laptop_16gib_default(),
    );
    if let Some(peer_id) = registered_peer_id {
        router
            .ledger
            .register_peer(peer_id, AttestTier::MeasuredBoot);
    }
    let _ = router.pcr11.finish_mount_attempt(true);

    let timeout = Some(Duration::from_secs(5));
    let mut handled = 0usize;
    let mut served = 0usize;
    for incoming in listener.incoming() {
        if max_requests > 0 && handled >= max_requests {
            break;
        }
        handled = handled.saturating_add(1);
        let mut stream = incoming.map_err(|_| HostRpcError::IoError)?;
        stream
            .set_read_timeout(timeout)
            .map_err(|_| HostRpcError::IoError)?;
        stream
            .set_write_timeout(timeout)
            .map_err(|_| HostRpcError::IoError)?;
        let mut writer = stream.try_clone().map_err(|_| HostRpcError::IoError)?;
        if router.serve_one_stream(&mut stream, &mut writer).is_ok() {
            served = served.saturating_add(1);
        }
        if max_requests > 0 && handled >= max_requests {
            break;
        }
    }
    Ok(served)
}

/// Serves framed `ADR-0033` / `ADR-0040` Host RPC calls with zero hardcoded default peer ID.
#[cfg(unix)]
pub fn serve_unix_listener(
    listener: std::os::unix::net::UnixListener,
    max_requests: usize,
) -> Result<usize, HostRpcError> {
    serve_unix_listener_with_peer(listener, max_requests, None)
}

/// Binds an owner-only `AF_UNIX` socket and serves up to `max_requests` (`0` = unbounded).
#[cfg(unix)]
pub fn serve_unix_socket(socket_path: &Path, max_requests: usize) -> Result<usize, HostRpcError> {
    let listener = bind_unix_socket(socket_path)?;
    let result = serve_unix_listener(listener, max_requests);
    if max_requests > 0 {
        remove_socket_if_socket(socket_path);
    }
    result
}

/// Binds and serves `socket_path` with an optional peer identity, unlinking on bounded runs.
#[cfg(unix)]
pub fn serve_unix_socket_with_peer(
    socket_path: &Path,
    max_requests: usize,
    peer_id: Option<[u8; 32]>,
) -> Result<usize, HostRpcError> {
    let listener = bind_unix_socket(socket_path)?;
    let res = serve_unix_listener_with_peer(listener, max_requests, peer_id);
    if max_requests > 0 {
        remove_socket_if_socket(socket_path);
    }
    res
}

/// Sends one framed `ADR-0033` Host RPC request over a local `AF_UNIX` socket.
#[cfg(unix)]
pub fn call_unix_socket(
    socket_path: &Path,
    seq: u32,
    req: &HostRpcRequest,
) -> Result<HostRpcReply, HostRpcError> {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    validate_socket_path(socket_path)?;
    reject_symlink_socket_ancestors(socket_path)?;
    verify_existing_real_socket(socket_path)?;
    let mut stream = UnixStream::connect(socket_path).map_err(|_| HostRpcError::IoError)?;
    let timeout = Some(Duration::from_secs(5));
    stream
        .set_read_timeout(timeout)
        .map_err(|_| HostRpcError::IoError)?;
    stream
        .set_write_timeout(timeout)
        .map_err(|_| HostRpcError::IoError)?;

    let frame = encode_request_frame(seq, req)?;
    stream
        .write_all(&frame)
        .map_err(|_| HostRpcError::IoError)?;
    stream.flush().map_err(|_| HostRpcError::IoError)?;

    let mut hdr = [0u8; RPC_HEADER_BYTES];
    stream
        .read_exact(&mut hdr)
        .map_err(|_| HostRpcError::IoError)?;
    let header = HostRpcFrameHeader::decode(&hdr)?;
    if header.payload_len as usize > MAX_RPC_PAYLOAD_BYTES {
        return Err(HostRpcError::PayloadTooLarge(header.payload_len));
    }
    let mut reply_frame = Vec::with_capacity(RPC_HEADER_BYTES + header.payload_len as usize);
    reply_frame.extend_from_slice(&hdr);
    let mut payload = vec![0u8; header.payload_len as usize];
    stream
        .read_exact(&mut payload)
        .map_err(|_| HostRpcError::IoError)?;
    reply_frame.extend_from_slice(&payload);

    let (reply_seq, reply_op, reply) = decode_reply_frame(&reply_frame)?;
    if reply_seq != seq || reply_op != req.op() {
        return Err(HostRpcError::InvalidPayload);
    }
    Ok(reply)
}

/// Non-Unix stub returning `HostRpcError::IoError`.
#[cfg(not(unix))]
pub fn serve_unix_socket(_socket_path: &Path, _max_requests: usize) -> Result<usize, HostRpcError> {
    Err(HostRpcError::IoError)
}

/// Non-Unix stub returning `HostRpcError::IoError`.
#[cfg(not(unix))]
pub fn serve_unix_socket_with_peer(
    _socket_path: &Path,
    _max_requests: usize,
    _peer_id: Option<[u8; 32]>,
) -> Result<usize, HostRpcError> {
    Err(HostRpcError::IoError)
}

/// Non-Unix stub returning `HostRpcError::IoError`.
#[cfg(not(unix))]
pub fn call_unix_socket(
    _socket_path: &Path,
    _seq: u32,
    _req: &HostRpcRequest,
) -> Result<HostRpcReply, HostRpcError> {
    Err(HostRpcError::IoError)
}

/// Request variants mapped 1:1 to `ADR-0037` opcodes `0x0DA0..=0x0DA5`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewportRpcRequest {
    SessionOpen {
        session_id: String,
        guest_port: u32,
        url: String,
        width: u16,
        height: u16,
        target_fps: u8,
        now_ns: u64,
        attest_tlv_frame: [u8; ATTEST_TLV_FRAME_BYTES],
    },
    FramePull {
        session_id: String,
        now_ns: u64,
    },
    InputSend {
        session_id: String,
        actor: ViewportActor,
        kind: ViewportInputKind,
        payload: String,
        now_ns: u64,
    },
    TakeoverRequest {
        session_id: String,
        accept: bool,
        now_ns: u64,
    },
    TakeoverResume {
        session_id: String,
        now_ns: u64,
    },
    SessionClose {
        session_id: String,
    },
}

impl ViewportRpcRequest {
    /// Returns the reserved `ADR-0037` opcode matching this request variant.
    pub const fn op(&self) -> ViewportRpcOp {
        match self {
            Self::SessionOpen { .. } => ViewportRpcOp::SessionOpen,
            Self::FramePull { .. } => ViewportRpcOp::FramePull,
            Self::InputSend { .. } => ViewportRpcOp::InputSend,
            Self::TakeoverRequest { .. } => ViewportRpcOp::TakeoverRequest,
            Self::TakeoverResume { .. } => ViewportRpcOp::TakeoverResume,
            Self::SessionClose { .. } => ViewportRpcOp::SessionClose,
        }
    }
}

/// Structured reply variants returned by [`ViewportRpcRouter::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewportRpcReply {
    SessionOpened(ViewportSessionSummary),
    FramePulled {
        session: ViewportSessionSummary,
        frame: ViewportFrameSummary,
        tiles: Vec<DirtyTileFrame>,
    },
    InputAccepted(ViewportSessionSummary),
    TakeoverUpdated(ViewportSessionSummary),
    TakeoverResumed(ViewportSessionSummary),
    SessionClosed(ViewportCloseReceipt),
}

fn push_len_str(out: &mut Vec<u8>, s: &str) -> Result<(), HostRpcError> {
    let len = u16::try_from(s.len()).map_err(|_| HostRpcError::InvalidPayload)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_len_str(r: &mut Reader<'_>) -> Result<String, HostRpcError> {
    let len = usize::from(r.read_u16()?);
    let bytes = r.take(len)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| HostRpcError::InvalidPayload)
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn read_u64(r: &mut Reader<'_>) -> Result<u64, HostRpcError> {
    let b = r.read_array::<8>()?;
    Ok(u64::from_le_bytes(b))
}

fn encode_takeover_state(out: &mut Vec<u8>, state: ViewportTakeoverState) {
    match state {
        ViewportTakeoverState::AgentActive => out.push(0),
        ViewportTakeoverState::HumanTakeoverRequested {
            requested_ns,
            expires_ns,
        } => {
            out.push(1);
            push_u64(out, requested_ns);
            push_u64(out, expires_ns);
        }
        ViewportTakeoverState::HumanTakeoverActive => out.push(2),
        ViewportTakeoverState::Closed => out.push(3),
    }
}

fn decode_takeover_state(r: &mut Reader<'_>) -> Result<ViewportTakeoverState, HostRpcError> {
    match r.read_u8()? {
        0 => Ok(ViewportTakeoverState::AgentActive),
        1 => Ok(ViewportTakeoverState::HumanTakeoverRequested {
            requested_ns: read_u64(r)?,
            expires_ns: read_u64(r)?,
        }),
        2 => Ok(ViewportTakeoverState::HumanTakeoverActive),
        3 => Ok(ViewportTakeoverState::Closed),
        _ => Err(HostRpcError::InvalidPayload),
    }
}

fn encode_session_summary(
    out: &mut Vec<u8>,
    s: &ViewportSessionSummary,
) -> Result<(), HostRpcError> {
    push_len_str(out, &s.session_id)?;
    push_len_str(out, &s.origin)?;
    out.extend_from_slice(&s.width.to_le_bytes());
    out.extend_from_slice(&s.height.to_le_bytes());
    out.push(s.target_fps);
    push_u64(out, s.frame_seq);
    encode_takeover_state(out, s.state);
    out.push(s.attest_tier as u8);
    Ok(())
}

fn decode_session_summary(r: &mut Reader<'_>) -> Result<ViewportSessionSummary, HostRpcError> {
    Ok(ViewportSessionSummary {
        session_id: read_len_str(r)?,
        origin: read_len_str(r)?,
        width: r.read_u16()?,
        height: r.read_u16()?,
        target_fps: r.read_u8()?,
        frame_seq: read_u64(r)?,
        state: decode_takeover_state(r)?,
        attest_tier: decode_attest_tier(r.read_u8()?)?,
    })
}

fn wrap_viewport_frame(
    seq: u32,
    op: ViewportRpcOp,
    payload: &[u8],
) -> Result<Vec<u8>, HostRpcError> {
    if payload.len() > MAX_RPC_PAYLOAD_BYTES {
        let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        return Err(HostRpcError::PayloadTooLarge(len_u32));
    }
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| HostRpcError::PayloadTooLarge(u32::MAX))?;
    let header = ViewportRpcFrameHeader {
        op,
        flags: 0,
        seq,
        payload_len,
    };
    let mut frame = Vec::with_capacity(RPC_HEADER_BYTES + payload.len());
    frame.extend_from_slice(&header.encode());
    frame.extend_from_slice(payload);
    Ok(frame)
}

fn unwrap_viewport_frame(frame: &[u8]) -> Result<(ViewportRpcFrameHeader, &[u8]), HostRpcError> {
    let header = ViewportRpcFrameHeader::decode(frame)?;
    if header.payload_len as usize > MAX_RPC_PAYLOAD_BYTES {
        return Err(HostRpcError::PayloadTooLarge(header.payload_len));
    }
    let payload = frame
        .get(RPC_HEADER_BYTES..)
        .ok_or(HostRpcError::TruncatedPayload)?;
    if payload.len() != header.payload_len as usize {
        return Err(if payload.len() < header.payload_len as usize {
            HostRpcError::TruncatedPayload
        } else {
            HostRpcError::InvalidPayload
        });
    }
    Ok((header, payload))
}

/// Encodes one [`ViewportRpcRequest`] into a canonical little-endian frame.
pub fn encode_viewport_request_frame(
    seq: u32,
    req: &ViewportRpcRequest,
) -> Result<Vec<u8>, HostRpcError> {
    let op = req.op();
    let mut payload = Vec::new();
    match req {
        ViewportRpcRequest::SessionOpen {
            session_id,
            guest_port,
            url,
            width,
            height,
            target_fps,
            now_ns,
            attest_tlv_frame,
        } => {
            push_len_str(&mut payload, session_id)?;
            payload.extend_from_slice(&guest_port.to_le_bytes());
            push_len_str(&mut payload, url)?;
            payload.extend_from_slice(&width.to_le_bytes());
            payload.extend_from_slice(&height.to_le_bytes());
            payload.push(*target_fps);
            push_u64(&mut payload, *now_ns);
            payload.extend_from_slice(attest_tlv_frame);
        }
        ViewportRpcRequest::FramePull { session_id, now_ns } => {
            push_len_str(&mut payload, session_id)?;
            push_u64(&mut payload, *now_ns);
        }
        ViewportRpcRequest::InputSend {
            session_id,
            actor,
            kind,
            payload: input_payload,
            now_ns,
        } => {
            push_len_str(&mut payload, session_id)?;
            payload.push(match actor {
                ViewportActor::Agent => 0,
                ViewportActor::Human => 1,
            });
            push_len_str(&mut payload, kind.as_str())?;
            push_len_str(&mut payload, input_payload)?;
            push_u64(&mut payload, *now_ns);
        }
        ViewportRpcRequest::TakeoverRequest {
            session_id,
            accept,
            now_ns,
        } => {
            push_len_str(&mut payload, session_id)?;
            payload.push(u8::from(*accept));
            push_u64(&mut payload, *now_ns);
        }
        ViewportRpcRequest::TakeoverResume { session_id, now_ns } => {
            push_len_str(&mut payload, session_id)?;
            push_u64(&mut payload, *now_ns);
        }
        ViewportRpcRequest::SessionClose { session_id } => {
            push_len_str(&mut payload, session_id)?;
        }
    }
    wrap_viewport_frame(seq, op, &payload)
}

/// Decodes one canonical little-endian buffer into `(seq, ViewportRpcRequest)`.
pub fn decode_viewport_request_frame(
    frame: &[u8],
) -> Result<(u32, ViewportRpcRequest), HostRpcError> {
    let (header, payload) = unwrap_viewport_frame(frame)?;
    let mut r = Reader::new(payload);
    let req = match header.op {
        ViewportRpcOp::SessionOpen => ViewportRpcRequest::SessionOpen {
            session_id: read_len_str(&mut r)?,
            guest_port: r.read_u32()?,
            url: read_len_str(&mut r)?,
            width: r.read_u16()?,
            height: r.read_u16()?,
            target_fps: r.read_u8()?,
            now_ns: read_u64(&mut r)?,
            attest_tlv_frame: r.read_array::<ATTEST_TLV_FRAME_BYTES>()?,
        },
        ViewportRpcOp::FramePull => ViewportRpcRequest::FramePull {
            session_id: read_len_str(&mut r)?,
            now_ns: read_u64(&mut r)?,
        },
        ViewportRpcOp::InputSend => {
            let session_id = read_len_str(&mut r)?;
            let actor = match r.read_u8()? {
                0 => ViewportActor::Agent,
                1 => ViewportActor::Human,
                _ => return Err(HostRpcError::InvalidPayload),
            };
            let kind_raw = read_len_str(&mut r)?;
            let kind = ViewportInputKind::parse(&kind_raw)?;
            let input_payload = read_len_str(&mut r)?;
            let now_ns = read_u64(&mut r)?;
            ViewportRpcRequest::InputSend {
                session_id,
                actor,
                kind,
                payload: input_payload,
                now_ns,
            }
        }
        ViewportRpcOp::TakeoverRequest => ViewportRpcRequest::TakeoverRequest {
            session_id: read_len_str(&mut r)?,
            accept: r.read_bool()?,
            now_ns: read_u64(&mut r)?,
        },
        ViewportRpcOp::TakeoverResume => ViewportRpcRequest::TakeoverResume {
            session_id: read_len_str(&mut r)?,
            now_ns: read_u64(&mut r)?,
        },
        ViewportRpcOp::SessionClose => ViewportRpcRequest::SessionClose {
            session_id: read_len_str(&mut r)?,
        },
    };
    r.finish()?;
    Ok((header.seq, req))
}

/// Encodes one [`ViewportRpcReply`] into a canonical little-endian frame.
pub fn encode_viewport_reply_frame(
    seq: u32,
    op: ViewportRpcOp,
    reply: &ViewportRpcReply,
) -> Result<Vec<u8>, HostRpcError> {
    let mut payload = Vec::new();
    match (op, reply) {
        (ViewportRpcOp::SessionOpen, ViewportRpcReply::SessionOpened(s))
        | (ViewportRpcOp::InputSend, ViewportRpcReply::InputAccepted(s))
        | (ViewportRpcOp::TakeoverRequest, ViewportRpcReply::TakeoverUpdated(s))
        | (ViewportRpcOp::TakeoverResume, ViewportRpcReply::TakeoverResumed(s)) => {
            encode_session_summary(&mut payload, s)?;
        }
        (
            ViewportRpcOp::FramePull,
            ViewportRpcReply::FramePulled {
                session,
                frame,
                tiles,
            },
        ) => {
            if tiles.len() > MAX_DIRTY_RECTS_PER_FRAME || tiles.len() != frame.dirty_rect_count {
                return Err(HostRpcError::InvalidPayload);
            }
            let sum_bytes = tiles
                .iter()
                .fold(0u64, |acc, t| acc.saturating_add(t.qoi_bytes.len() as u64));
            if sum_bytes != frame.total_bytes {
                return Err(HostRpcError::InvalidPayload);
            }
            encode_session_summary(&mut payload, session)?;
            push_len_str(&mut payload, &frame.session_id)?;
            push_u64(&mut payload, frame.frame_seq);
            payload.extend_from_slice(&(frame.dirty_rect_count as u32).to_le_bytes());
            push_u64(&mut payload, frame.total_bytes);
            payload.extend_from_slice(&(frame.vsock_chunks as u32).to_le_bytes());
            let tile_count =
                u16::try_from(tiles.len()).map_err(|_| HostRpcError::InvalidPayload)?;
            payload.extend_from_slice(&tile_count.to_le_bytes());
            for tile in tiles {
                payload.extend_from_slice(&tile.rect.x.to_le_bytes());
                payload.extend_from_slice(&tile.rect.y.to_le_bytes());
                payload.extend_from_slice(&tile.rect.width.to_le_bytes());
                payload.extend_from_slice(&tile.rect.height.to_le_bytes());
                let qoi_len = u32::try_from(tile.qoi_bytes.len())
                    .map_err(|_| HostRpcError::InvalidPayload)?;
                payload.extend_from_slice(&qoi_len.to_le_bytes());
                payload.extend_from_slice(&tile.qoi_bytes);
            }
        }
        (ViewportRpcOp::SessionClose, ViewportRpcReply::SessionClosed(receipt)) => {
            push_len_str(&mut payload, &receipt.session_id)?;
            payload.push(u8::from(receipt.disposable_rootfs_wiped));
            push_u64(&mut payload, receipt.zeroed_buffer_bytes as u64);
            payload.push(u8::from(receipt.vsock_rst_sent));
        }
        _ => return Err(HostRpcError::InvalidRequest),
    }
    wrap_viewport_frame(seq, op, &payload)
}

/// Decodes one canonical little-endian buffer into `(seq, op, ViewportRpcReply)`.
pub fn decode_viewport_reply_frame(
    frame: &[u8],
) -> Result<(u32, ViewportRpcOp, ViewportRpcReply), HostRpcError> {
    let (header, payload) = unwrap_viewport_frame(frame)?;
    let mut r = Reader::new(payload);
    let reply = match header.op {
        ViewportRpcOp::SessionOpen => {
            ViewportRpcReply::SessionOpened(decode_session_summary(&mut r)?)
        }
        ViewportRpcOp::FramePull => {
            let session = decode_session_summary(&mut r)?;
            let frame = ViewportFrameSummary {
                session_id: read_len_str(&mut r)?,
                frame_seq: read_u64(&mut r)?,
                dirty_rect_count: r.read_u32()? as usize,
                total_bytes: read_u64(&mut r)?,
                vsock_chunks: r.read_u32()? as usize,
            };
            let tile_count = usize::from(r.read_u16()?);
            if tile_count > MAX_DIRTY_RECTS_PER_FRAME || tile_count != frame.dirty_rect_count {
                return Err(HostRpcError::InvalidPayload);
            }
            let mut tiles = Vec::with_capacity(tile_count);
            let mut sum_bytes = 0u64;
            for _ in 0..tile_count {
                let x = r.read_u16()?;
                let y = r.read_u16()?;
                let width = r.read_u16()?;
                let height = r.read_u16()?;
                let qoi_len = r.read_u32()? as usize;
                if qoi_len > MAX_RPC_PAYLOAD_BYTES {
                    return Err(HostRpcError::PayloadTooLarge(qoi_len as u32));
                }
                let qoi_bytes = r.take(qoi_len)?.to_vec();
                sum_bytes = sum_bytes.saturating_add(qoi_bytes.len() as u64);
                tiles.push(DirtyTileFrame {
                    rect: DirtyTileRect {
                        x,
                        y,
                        width,
                        height,
                    },
                    qoi_bytes,
                });
            }
            if sum_bytes != frame.total_bytes {
                return Err(HostRpcError::InvalidPayload);
            }
            ViewportRpcReply::FramePulled {
                session,
                frame,
                tiles,
            }
        }
        ViewportRpcOp::InputSend => {
            ViewportRpcReply::InputAccepted(decode_session_summary(&mut r)?)
        }
        ViewportRpcOp::TakeoverRequest => {
            ViewportRpcReply::TakeoverUpdated(decode_session_summary(&mut r)?)
        }
        ViewportRpcOp::TakeoverResume => {
            ViewportRpcReply::TakeoverResumed(decode_session_summary(&mut r)?)
        }
        ViewportRpcOp::SessionClose => ViewportRpcReply::SessionClosed(ViewportCloseReceipt {
            session_id: read_len_str(&mut r)?,
            disposable_rootfs_wiped: r.read_bool()?,
            zeroed_buffer_bytes: read_u64(&mut r)? as usize,
            vsock_rst_sent: r.read_bool()?,
        }),
    };
    r.finish()?;
    Ok((header.seq, header.op, reply))
}

/// Stateful `ADR-0037` viewport RPC dispatcher wrapping [`ViewportVsockServer`].
pub struct ViewportRpcRouter {
    pub peer_cap_flags: u64,
    pub server: ViewportVsockServer,
}

impl ViewportRpcRouter {
    /// Creates a new viewport RPC router requiring both Mandrh host and viewport capability bits.
    pub fn new(
        guest_cid: u64,
        peer_cap_flags: u64,
        egress_allowlist: Vec<String>,
        min_attest_tier: AttestTier,
    ) -> Result<Self, HostRpcError> {
        negotiate_viewport_capability(peer_cap_flags)?;
        let server =
            ViewportVsockServer::new(guest_cid, peer_cap_flags, egress_allowlist, min_attest_tier)?;
        Ok(Self {
            peer_cap_flags,
            server,
        })
    }

    /// Dispatches one `ADR-0037` viewport RPC request.
    pub fn dispatch(&mut self, req: ViewportRpcRequest) -> Result<ViewportRpcReply, HostRpcError> {
        negotiate_viewport_capability(self.peer_cap_flags)?;
        match req {
            ViewportRpcRequest::SessionOpen {
                session_id,
                guest_port,
                url,
                width,
                height,
                target_fps,
                now_ns,
                attest_tlv_frame,
            } => {
                let summary = self.server.open_session(ViewportSessionOpenSpec {
                    session_id,
                    guest_port,
                    url,
                    width,
                    height,
                    target_fps,
                    now_ns,
                    attest_tlv_frame,
                })?;
                Ok(ViewportRpcReply::SessionOpened(summary))
            }
            ViewportRpcRequest::FramePull { session_id, now_ns } => {
                let (session, frame, tiles) =
                    self.server.pull_frame_with_tiles(&session_id, now_ns)?;
                Ok(ViewportRpcReply::FramePulled {
                    session,
                    frame,
                    tiles,
                })
            }
            ViewportRpcRequest::InputSend {
                session_id,
                actor,
                kind,
                payload,
                now_ns,
            } => {
                let summary = self
                    .server
                    .send_input(&session_id, actor, kind, &payload, now_ns)?;
                Ok(ViewportRpcReply::InputAccepted(summary))
            }
            ViewportRpcRequest::TakeoverRequest {
                session_id,
                accept,
                now_ns,
            } => {
                let summary = self.server.request_takeover(&session_id, accept, now_ns)?;
                Ok(ViewportRpcReply::TakeoverUpdated(summary))
            }
            ViewportRpcRequest::TakeoverResume { session_id, now_ns } => {
                let summary = self.server.resume_agent(&session_id, now_ns)?;
                Ok(ViewportRpcReply::TakeoverResumed(summary))
            }
            ViewportRpcRequest::SessionClose { session_id } => {
                let receipt = self.server.close_session(&session_id)?;
                Ok(ViewportRpcReply::SessionClosed(receipt))
            }
        }
    }

    /// Decodes one framed request, dispatches it, and returns the encoded reply frame.
    pub fn dispatch_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, HostRpcError> {
        let (seq, req) = decode_viewport_request_frame(frame)?;
        let op = req.op();
        let reply = self.dispatch(req)?;
        encode_viewport_reply_frame(seq, op, &reply)
    }

    /// Reads one length-bounded viewport RPC frame from `reader`, dispatches it, and writes the reply.
    pub fn serve_one_stream<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<ViewportRpcOp, HostRpcError> {
        let mut header_bytes = [0u8; RPC_HEADER_BYTES];
        reader
            .read_exact(&mut header_bytes)
            .map_err(|_| HostRpcError::Wire(RpcWireError::TruncatedHeader))?;
        let header = ViewportRpcFrameHeader::decode(&header_bytes)?;
        if header.payload_len as usize > MAX_RPC_PAYLOAD_BYTES {
            return Err(HostRpcError::PayloadTooLarge(header.payload_len));
        }
        let payload_len = header.payload_len as usize;
        let mut frame = Vec::with_capacity(RPC_HEADER_BYTES + payload_len);
        frame.extend_from_slice(&header_bytes);
        if payload_len > 0 {
            let mut payload = vec![0u8; payload_len];
            reader
                .read_exact(&mut payload)
                .map_err(|_| HostRpcError::TruncatedPayload)?;
            frame.extend_from_slice(&payload);
        }
        let reply_frame = self.dispatch_frame(&frame)?;
        writer
            .write_all(&reply_frame)
            .map_err(|_| HostRpcError::IoError)?;
        writer.flush().map_err(|_| HostRpcError::IoError)?;
        Ok(header.op)
    }
}

/// Serves framed `ADR-0037` viewport RPC calls on an already-bound `UnixListener`.
#[cfg(unix)]
pub fn serve_viewport_unix_listener(
    listener: std::os::unix::net::UnixListener,
    egress_allowlist: Vec<String>,
    min_attest_tier: AttestTier,
    max_requests: usize,
) -> Result<usize, HostRpcError> {
    use std::time::Duration;

    let caps = CAP_FLAG_MANDRH_HOST_V1 | CAP_FLAG_BROWSER_VIEWPORT_V1;
    let mut router = ViewportRpcRouter::new(3, caps, egress_allowlist, min_attest_tier)?;
    let timeout = Some(Duration::from_secs(5));
    let mut handled = 0usize;
    let mut served = 0usize;
    for incoming in listener.incoming() {
        if max_requests > 0 && handled >= max_requests {
            break;
        }
        handled = handled.saturating_add(1);
        let mut stream = incoming.map_err(|_| HostRpcError::IoError)?;
        stream
            .set_read_timeout(timeout)
            .map_err(|_| HostRpcError::IoError)?;
        stream
            .set_write_timeout(timeout)
            .map_err(|_| HostRpcError::IoError)?;
        let mut writer = stream.try_clone().map_err(|_| HostRpcError::IoError)?;
        if router.serve_one_stream(&mut stream, &mut writer).is_ok() {
            served = served.saturating_add(1);
        }
        if max_requests > 0 && handled >= max_requests {
            break;
        }
    }
    Ok(served)
}

/// Binds an owner-only `AF_UNIX` socket and serves up to `max_requests` viewport RPC calls.
#[cfg(unix)]
pub fn serve_viewport_unix_socket(
    socket_path: &Path,
    egress_allowlist: Vec<String>,
    min_attest_tier: AttestTier,
    max_requests: usize,
) -> Result<usize, HostRpcError> {
    let listener = bind_unix_socket(socket_path)?;
    let result =
        serve_viewport_unix_listener(listener, egress_allowlist, min_attest_tier, max_requests);
    if max_requests > 0 {
        remove_socket_if_socket(socket_path);
    }
    result
}

/// Sends one framed `ADR-0037` viewport RPC request over a local `AF_UNIX` socket.
#[cfg(unix)]
pub fn call_viewport_unix_socket(
    socket_path: &Path,
    seq: u32,
    req: &ViewportRpcRequest,
) -> Result<ViewportRpcReply, HostRpcError> {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    validate_socket_path(socket_path)?;
    reject_symlink_socket_ancestors(socket_path)?;
    verify_existing_real_socket(socket_path)?;
    let mut stream = UnixStream::connect(socket_path).map_err(|_| HostRpcError::IoError)?;
    let timeout = Some(Duration::from_secs(5));
    stream
        .set_read_timeout(timeout)
        .map_err(|_| HostRpcError::IoError)?;
    stream
        .set_write_timeout(timeout)
        .map_err(|_| HostRpcError::IoError)?;

    let frame = encode_viewport_request_frame(seq, req)?;
    stream
        .write_all(&frame)
        .map_err(|_| HostRpcError::IoError)?;
    stream.flush().map_err(|_| HostRpcError::IoError)?;

    let mut hdr = [0u8; RPC_HEADER_BYTES];
    stream
        .read_exact(&mut hdr)
        .map_err(|_| HostRpcError::IoError)?;
    let header = ViewportRpcFrameHeader::decode(&hdr)?;
    if header.payload_len as usize > MAX_RPC_PAYLOAD_BYTES {
        return Err(HostRpcError::PayloadTooLarge(header.payload_len));
    }
    let mut reply_frame = Vec::with_capacity(RPC_HEADER_BYTES + header.payload_len as usize);
    reply_frame.extend_from_slice(&hdr);
    let mut payload = vec![0u8; header.payload_len as usize];
    stream
        .read_exact(&mut payload)
        .map_err(|_| HostRpcError::IoError)?;
    reply_frame.extend_from_slice(&payload);

    let (reply_seq, reply_op, reply) = decode_viewport_reply_frame(&reply_frame)?;
    if reply_seq != seq || reply_op != req.op() {
        return Err(HostRpcError::InvalidPayload);
    }
    Ok(reply)
}

/// Non-Unix stub returning `HostRpcError::IoError`.
#[cfg(not(unix))]
pub fn serve_viewport_unix_socket(
    _socket_path: &Path,
    _egress_allowlist: Vec<String>,
    _min_attest_tier: AttestTier,
    _max_requests: usize,
) -> Result<usize, HostRpcError> {
    Err(HostRpcError::IoError)
}

/// Non-Unix stub returning `HostRpcError::IoError`.
#[cfg(not(unix))]
pub fn call_viewport_unix_socket(
    _socket_path: &Path,
    _seq: u32,
    _req: &ViewportRpcRequest,
) -> Result<ViewportRpcReply, HostRpcError> {
    Err(HostRpcError::IoError)
}

fn roundtrip_viewport_stream(
    router: &mut ViewportRpcRouter,
    seq: u32,
    req: &ViewportRpcRequest,
) -> Result<(ViewportRpcOp, ViewportRpcReply), HostRpcError> {
    let encoded = encode_viewport_request_frame(seq, req)?;
    let mut reader = Cursor::new(encoded);
    let mut writer = Vec::new();
    let served_op = router.serve_one_stream(&mut reader, &mut writer)?;
    let (reply_seq, reply_op, reply) = decode_viewport_reply_frame(&writer)?;
    if reply_seq != seq || reply_op != served_op || reply_op != req.op() {
        return Err(HostRpcError::InvalidPayload);
    }
    Ok((reply_op, reply))
}

/// Runs an end-to-end `PairedPeerLedger` -> `EXT_TAG_MANDRH_ATTEST` -> `VIEWPORT_RANGE` conformance check.
pub fn run_viewport_rpc_conformance() -> Result<bool, HostRpcError> {
    let mut ledger = PairedPeerLedger::new();
    let peer_id = [0x42u8; 32];
    ledger.register_peer(peer_id, AttestTier::MeasuredBoot);
    let binding = QuoteBinding {
        verifier_nonce: [0x12u8; 32],
        peer_iroh_node_id: peer_id,
        tls_exporter_key: [0x34u8; 32],
    };
    let digest = compute_binding_digest(&binding);
    let next_tier = ledger.verify_and_ratchet(
        &binding,
        &digest,
        HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::HardwareCap,
        },
        true,
    )?;
    let ext_tlv_frame = AttestWirePayload {
        report_data_blake3: digest,
        attest_tier: next_tier,
        mem_safety: MemSafety::HardwareCap,
        schema_version: 1,
    }
    .encode_ext_tlv();

    let caps = CAP_FLAG_MANDRH_HOST_V1 | CAP_FLAG_BROWSER_VIEWPORT_V1;
    let mut router = ViewportRpcRouter::new(
        3,
        caps,
        vec!["portal.example.invalid".to_owned()],
        AttestTier::MeasuredBoot,
    )?;

    let (_, r0) = roundtrip_viewport_stream(
        &mut router,
        1,
        &ViewportRpcRequest::SessionOpen {
            session_id: "vp-rpc-1".to_owned(),
            guest_port: 53_000,
            url: "https://portal.example.invalid/app".to_owned(),
            width: DEFAULT_VIEWPORT_WIDTH,
            height: DEFAULT_VIEWPORT_HEIGHT,
            target_fps: DEFAULT_VIEWPORT_FPS,
            now_ns: 1_000,
            attest_tlv_frame: ext_tlv_frame,
        },
    )?;
    let (_, r1) = roundtrip_viewport_stream(
        &mut router,
        2,
        &ViewportRpcRequest::FramePull {
            session_id: "vp-rpc-1".to_owned(),
            now_ns: 1_001,
        },
    )?;
    let (_, r2) = roundtrip_viewport_stream(
        &mut router,
        3,
        &ViewportRpcRequest::InputSend {
            session_id: "vp-rpc-1".to_owned(),
            actor: ViewportActor::Agent,
            kind: ViewportInputKind::Click,
            payload: "{\"x\":1,\"y\":2}".to_owned(),
            now_ns: 1_002,
        },
    )?;
    let (_, r3) = roundtrip_viewport_stream(
        &mut router,
        4,
        &ViewportRpcRequest::TakeoverRequest {
            session_id: "vp-rpc-1".to_owned(),
            accept: false,
            now_ns: 1_003,
        },
    )?;
    let (_, r4) = roundtrip_viewport_stream(
        &mut router,
        5,
        &ViewportRpcRequest::TakeoverResume {
            session_id: "vp-rpc-1".to_owned(),
            now_ns: 1_004,
        },
    )?;
    let (_, r5) = roundtrip_viewport_stream(
        &mut router,
        6,
        &ViewportRpcRequest::SessionClose {
            session_id: "vp-rpc-1".to_owned(),
        },
    )?;

    Ok(
        matches!(r0, ViewportRpcReply::SessionOpened(s) if s.attest_tier == AttestTier::ConfidentialRam)
            && matches!(
                r1,
                ViewportRpcReply::FramePulled { tiles, .. }
                    if !tiles.is_empty()
                        && mn_vmm::tiles::decode_qoi_rgba(&tiles[0].qoi_bytes).is_ok()
            )
            && matches!(r2, ViewportRpcReply::InputAccepted(_))
            && matches!(r3, ViewportRpcReply::TakeoverUpdated(s) if matches!(s.state, ViewportTakeoverState::HumanTakeoverRequested { .. }))
            && matches!(r4, ViewportRpcReply::TakeoverResumed(s) if s.state == ViewportTakeoverState::AgentActive)
            && matches!(r5, ViewportRpcReply::SessionClosed(c) if c.disposable_rootfs_wiped && c.vsock_rst_sent),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_conformance_exercises_all_seven_adr0033_ops() -> Result<(), HostRpcError> {
        let report = run_rpc_conformance()?;
        assert!(report.all_passed);
        assert!(report.cap_negotiation_enforced);
        assert_eq!(report.ops_dispatched, 9);
        assert!(report.fork_commit_abort_ok);
        assert!(report.attest_tlv_roundtrip_ok);
        assert!(report.uki_bless_guard_ok);
        assert!(report.stream_frame_roundtrip_ok);
        Ok(())
    }

    #[test]
    fn budget_abort_rejects_mismatched_sizes_and_preserves_the_branch() -> Result<(), HostRpcError>
    {
        let mut router = HostRpcRouter::new(
            CAP_FLAG_MANDRH_HOST_V1,
            ForkTier::TierBStorageCow,
            BranchBudget::laptop_16gib_default(),
        );
        router.dispatch(HostRpcRequest::WorldFork {
            depth: 1,
            dirty_ram_mib: 128,
            dirty_disk_mib: 64,
        })?;
        assert_eq!(
            router.dispatch(HostRpcRequest::WorldAbort {
                dirty_ram_mib: 128,
                dirty_disk_mib: 65,
            }),
            Err(HostRpcError::Vmm(VmmError::UnknownBranchAllocation))
        );
        assert_eq!(
            router.dispatch(HostRpcRequest::WorldAbort {
                dirty_ram_mib: 128,
                dirty_disk_mib: 64,
            })?,
            HostRpcReply::WorldAborted { active_branches: 0 }
        );
        Ok(())
    }

    #[test]
    fn request_op_mappings_match_adr0033_opcodes() {
        assert_eq!(HostRpcRequest::HostStatus.op(), HostRpcOp::HostStatus);
        assert_eq!(
            HostRpcRequest::WorldFork {
                depth: 1,
                dirty_ram_mib: 1,
                dirty_disk_mib: 1
            }
            .op(),
            HostRpcOp::WorldFork
        );
        assert_eq!(
            HostRpcRequest::WorldAbort {
                dirty_ram_mib: 1,
                dirty_disk_mib: 1
            }
            .op(),
            HostRpcOp::WorldAbort
        );
        assert_eq!(HostRpcRequest::UkiStatus.op(), HostRpcOp::UkiStatus);
    }

    #[test]
    fn frame_codec_rejects_truncation_oversized_and_bad_bytes() -> Result<(), HostRpcError> {
        assert_eq!(
            decode_request_frame(&[0u8; RPC_HEADER_BYTES - 1]).err(),
            Some(HostRpcError::Wire(RpcWireError::TruncatedHeader))
        );

        let oversized_hdr = HostRpcFrameHeader {
            op: HostRpcOp::UkiBless,
            flags: 0,
            seq: 9,
            payload_len: (MAX_RPC_PAYLOAD_BYTES + 1) as u32,
        };
        let mut router = HostRpcRouter::new(
            CAP_FLAG_MANDRH_HOST_V1,
            ForkTier::TierAQuiescedUffd,
            BranchBudget::laptop_16gib_default(),
        );
        let mut reader = Cursor::new(oversized_hdr.encode());
        let mut writer = Vec::new();
        assert_eq!(
            router.serve_one_stream(&mut reader, &mut writer),
            Err(HostRpcError::PayloadTooLarge(
                (MAX_RPC_PAYLOAD_BYTES + 1) as u32
            ))
        );
        assert!(writer.is_empty());

        let mut fork_frame = encode_request_frame(
            10,
            &HostRpcRequest::WorldFork {
                depth: 1,
                dirty_ram_mib: 64,
                dirty_disk_mib: 32,
            },
        )?;
        assert_eq!(
            decode_request_frame(&fork_frame[..fork_frame.len() - 1]).err(),
            Some(HostRpcError::TruncatedPayload)
        );
        fork_frame.push(0xAA);
        assert_eq!(
            decode_request_frame(&fork_frame).err(),
            Some(HostRpcError::InvalidPayload)
        );

        let mut attest_frame = encode_request_frame(
            11,
            &HostRpcRequest::AttestQuote {
                binding: QuoteBinding {
                    verifier_nonce: [1u8; 32],
                    peer_iroh_node_id: [2u8; 32],
                    tls_exporter_key: [3u8; 32],
                },
                reported_digest: [4u8; 32],
                attrs: HardwareTrustAttrs {
                    attest: AttestTier::MeasuredBoot,
                    mem_safety: MemSafety::HardwareCap,
                },
                require_hw_cap: true,
            },
        )?;
        let len = attest_frame.len();
        attest_frame[len - 1] = 2;
        assert_eq!(
            decode_request_frame(&attest_frame).err(),
            Some(HostRpcError::InvalidPayload)
        );
        attest_frame[len - 1] = 1;
        attest_frame[len - 3] = 9;
        assert_eq!(
            decode_request_frame(&attest_frame).err(),
            Some(HostRpcError::InvalidPayload)
        );
        attest_frame[len - 3] = 1;
        attest_frame[len - 2] = 9;
        assert_eq!(
            decode_request_frame(&attest_frame).err(),
            Some(HostRpcError::InvalidPayload)
        );

        let bad_reply_hdr = HostRpcFrameHeader {
            op: HostRpcOp::UkiBless,
            flags: 0,
            seq: 12,
            payload_len: 2,
        };
        let mut bad_reply = bad_reply_hdr.encode().to_vec();
        bad_reply.extend_from_slice(&[0, 5]);
        assert_eq!(
            decode_reply_frame(&bad_reply),
            Err(HostRpcError::InvalidPayload)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_stream_pair_roundtrips_framed_status_and_attest_quote() -> Result<(), HostRpcError> {
        use std::os::unix::net::UnixStream;

        let (mut client, mut server) = UnixStream::pair().map_err(|_| HostRpcError::IoError)?;
        let peer_id = [0x55u8; 32];
        let mut router = HostRpcRouter::new(
            CAP_FLAG_MANDRH_HOST_V1,
            ForkTier::TierAQuiescedUffd,
            BranchBudget::laptop_16gib_default(),
        );
        router
            .ledger
            .register_peer(peer_id, AttestTier::MeasuredBoot);

        let status_req = encode_request_frame(101, &HostRpcRequest::HostStatus)?;
        client
            .write_all(&status_req)
            .map_err(|_| HostRpcError::IoError)?;
        client.flush().map_err(|_| HostRpcError::IoError)?;

        let mut server_out = Vec::new();
        let served = router.serve_one_stream(&mut server, &mut server_out)?;
        assert_eq!(served, HostRpcOp::HostStatus);
        let (seq, op, reply) = decode_reply_frame(&server_out)?;
        assert_eq!(seq, 101);
        assert_eq!(op, HostRpcOp::HostStatus);
        assert!(matches!(
            reply,
            HostRpcReply::HostStatus { abi_ops: 12, .. }
        ));

        let binding = QuoteBinding {
            verifier_nonce: [0x66u8; 32],
            peer_iroh_node_id: peer_id,
            tls_exporter_key: [0x77u8; 32],
        };
        let digest = compute_binding_digest(&binding);
        let attest_req = encode_request_frame(
            102,
            &HostRpcRequest::AttestQuote {
                binding,
                reported_digest: digest,
                attrs: HardwareTrustAttrs {
                    attest: AttestTier::ConfidentialRam,
                    mem_safety: MemSafety::HardwareCap,
                },
                require_hw_cap: true,
            },
        )?;
        client
            .write_all(&attest_req)
            .map_err(|_| HostRpcError::IoError)?;
        client.flush().map_err(|_| HostRpcError::IoError)?;

        server_out.clear();
        let served_attest = router.serve_one_stream(&mut server, &mut server_out)?;
        assert_eq!(served_attest, HostRpcOp::AttestQuote);
        let (aseq, aop, areply) = decode_reply_frame(&server_out)?;
        assert_eq!(aseq, 102);
        assert_eq!(aop, HostRpcOp::AttestQuote);
        assert!(matches!(
            areply,
            HostRpcReply::AttestQuoted {
                next_tier: AttestTier::ConfidentialRam,
                ext_tlv_frame,
            } if AttestWirePayload::decode_ext_tlv(&ext_tlv_frame)
                .is_ok_and(|p| p.report_data_blake3 == digest)
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn bind_unix_socket_rejects_regular_file_and_bad_paths() -> Result<(), HostRpcError> {
        let dir = std::env::temp_dir().join(format!("mn-rpc-err-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let regular = dir.join("not-a-sock");
        std::fs::write(&regular, b"keep-me").map_err(|_| HostRpcError::IoError)?;

        assert_eq!(
            bind_unix_socket(&regular).err(),
            Some(HostRpcError::InvalidRequest)
        );
        assert_eq!(
            bind_unix_socket(Path::new("")).err(),
            Some(HostRpcError::InvalidRequest)
        );
        assert_eq!(
            bind_unix_socket(Path::new("/tmp/../bad.sock")).err(),
            Some(HostRpcError::InvalidRequest)
        );
        assert_eq!(
            bind_unix_socket(Path::new("/tmp/bad path.sock")).err(),
            Some(HostRpcError::InvalidRequest)
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_listener_serves_status_and_uki_status_with_0600_mode() -> Result<(), HostRpcError>
    {
        use std::os::unix::fs::PermissionsExt;

        let sock = std::env::temp_dir().join(format!("mn-rpc-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = bind_unix_socket(&sock)?;
        let mode = std::fs::symlink_metadata(&sock)
            .map_err(|_| HostRpcError::IoError)?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let server = std::thread::spawn(move || serve_unix_listener(listener, 2));

        let status = call_unix_socket(&sock, 7, &HostRpcRequest::HostStatus)?;
        assert_eq!(
            status,
            HostRpcReply::HostStatus {
                abi_ops: 12,
                pcr11_locked: true,
                gui_max_ram_mib: 256,
                active_branches: 0,
            }
        );

        let uki = call_unix_socket(&sock, 8, &HostRpcRequest::UkiStatus)?;
        assert_eq!(
            uki,
            HostRpcReply::UkiStatus {
                active_slot: UkSlot::SlotA,
                pending_slot: None,
                tries_left: 0,
                pcr11_locked: true,
            }
        );

        let served = server.join().map_err(|_| HostRpcError::IoError)??;
        assert_eq!(served, 2);
        let _ = std::fs::remove_file(&sock);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_listener_roundtrips_all_seven_adr0033_opcodes() -> Result<(), HostRpcError> {
        let sock = std::env::temp_dir().join(format!("mn-rpc-7op-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = bind_unix_socket(&sock)?;
        let test_peer_id = [0x44u8; 32];
        let test_backup = b"test-slot-a-vacuum-snapshot";
        let server = std::thread::spawn(move || {
            serve_unix_listener_with_peer(listener, 7, Some(test_peer_id))
        });

        assert!(matches!(
            call_unix_socket(&sock, 1, &HostRpcRequest::HostStatus)?,
            HostRpcReply::HostStatus {
                abi_ops: 12,
                pcr11_locked: true,
                active_branches: 0,
                ..
            }
        ));
        assert!(matches!(
            call_unix_socket(
                &sock,
                2,
                &HostRpcRequest::WorldFork {
                    depth: 1,
                    dirty_ram_mib: 256,
                    dirty_disk_mib: 128,
                }
            )?,
            HostRpcReply::WorldForked { active_branches: 1 }
        ));
        let patch = IntentPatch {
            branch_id: [1u8; 16],
            action_kind: 0x0027,
            expected_tree_oid: Some([7u8; 32]),
            etag_digest: Some([8u8; 32]),
            payload_cas: [9u8; 32],
            trace_ctx: [0u8; 24],
        };
        assert_eq!(
            call_unix_socket(
                &sock,
                3,
                &HostRpcRequest::WorldCommit {
                    promote_winner: true,
                    patch,
                    current_tree_oid: Some([7u8; 32]),
                    current_etag: Some([8u8; 32]),
                }
            )?,
            HostRpcReply::WorldCommitted
        );
        assert!(matches!(
            call_unix_socket(
                &sock,
                4,
                &HostRpcRequest::WorldAbort {
                    dirty_ram_mib: 256,
                    dirty_disk_mib: 128,
                }
            )?,
            HostRpcReply::WorldAborted { active_branches: 0 }
        ));
        let binding = QuoteBinding {
            verifier_nonce: [0x22u8; 32],
            peer_iroh_node_id: test_peer_id,
            tls_exporter_key: [0x33u8; 32],
        };
        let digest = compute_binding_digest(&binding);
        assert!(matches!(
            call_unix_socket(
                &sock,
                5,
                &HostRpcRequest::AttestQuote {
                    binding,
                    reported_digest: digest,
                    attrs: HardwareTrustAttrs {
                        attest: AttestTier::ConfidentialRam,
                        mem_safety: MemSafety::HardwareCap,
                    },
                    require_hw_cap: true,
                }
            )?,
            HostRpcReply::AttestQuoted {
                next_tier: AttestTier::ConfidentialRam,
                ..
            }
        ));
        assert_eq!(
            call_unix_socket(&sock, 6, &HostRpcRequest::UkiStatus)?,
            HostRpcReply::UkiStatus {
                active_slot: UkSlot::SlotA,
                pending_slot: None,
                tries_left: 0,
                pcr11_locked: true,
            }
        );
        assert_eq!(
            call_unix_socket(
                &sock,
                7,
                &HostRpcRequest::UkiBless {
                    srxd_healthy: true,
                    db_schema_ok: true,
                    slot_a_backup: test_backup.to_vec(),
                }
            )?,
            HostRpcReply::UkiBlessed {
                outcome: RollbackOutcome::BlessedActiveSlot,
            }
        );

        let served = server.join().map_err(|_| HostRpcError::IoError)??;
        assert_eq!(served, 7);
        let _ = std::fs::remove_file(&sock);
        Ok(())
    }

    #[test]
    fn ext_tlv_trace_ctx_and_v2_ops_roundtrip() -> Result<(), HostRpcError> {
        let mut router = HostRpcRouter::new(
            CAP_FLAG_MANDRH_HOST_V1,
            ForkTier::TierAQuiescedUffd,
            BranchBudget::laptop_16gib_default(),
        );
        router.vm_boot_ms = 123;
        router.vm_uffd_fault_p99_us = 456;
        router.vm_oom_kills_total = 1;
        router.set_stderr_tail(b"boot ok");

        let trace = [0xABu8; TRACE_CTX_BYTES];
        let req_frame =
            wrap_frame_with_ext_tlv(9, HostRpcOp::HostStatusV2, &[], Some(trace), true)?;
        let (hdr, payload, parsed_trace) = unwrap_frame_with_trace(&req_frame)?;
        assert!(hdr.has_ext_tlv());
        assert!(payload.is_empty());
        assert_eq!(parsed_trace, Some(trace));

        let mut reader = Cursor::new(req_frame);
        let mut writer = Vec::new();
        let served_op = router.serve_one_stream(&mut reader, &mut writer)?;
        assert_eq!(served_op, HostRpcOp::HostStatusV2);
        let (r_hdr, _, r_trace) = unwrap_frame_with_trace(&writer)?;
        assert!(r_hdr.has_ext_tlv());
        assert_eq!(r_trace, Some(trace));
        let (r_seq, r_op, reply) = decode_reply_frame(&writer)?;
        assert_eq!(r_seq, 9);
        assert_eq!(r_op, HostRpcOp::HostStatusV2);
        assert_eq!(
            reply,
            HostRpcReply::HostStatusV2 {
                vm_boot_ms: 123,
                vm_uffd_fault_p99_us: 456,
                vm_oom_kills_total: 1,
                prng_reseed_verified: false,
                stderr_tail: b"boot ok".to_vec(),
            }
        );

        // N-1 peer frame sends flags = 0 and no trailer.
        let n1_frame =
            wrap_frame_with_ext_tlv(10, HostRpcOp::HostStatusV2, &[], Some(trace), false)?;
        let (n1_hdr, _, n1_trace) = unwrap_frame_with_trace(&n1_frame)?;
        assert_eq!(n1_hdr.flags, 0);
        assert_eq!(n1_trace, None);
        Ok(())
    }

    #[test]
    fn viewport_rpc_conformance_exercises_all_six_adr0037_ops() -> Result<(), HostRpcError> {
        assert!(run_viewport_rpc_conformance()?);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn viewport_unix_socket_listener_roundtrips_all_six_opcodes() -> Result<(), HostRpcError> {
        let sock = std::env::temp_dir().join(format!("mn-vp-rpc-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = bind_unix_socket(&sock)?;
        let server = std::thread::spawn(move || {
            serve_viewport_unix_listener(
                listener,
                vec!["portal.example.invalid".to_owned()],
                AttestTier::MeasuredBoot,
                6,
            )
        });

        let ext_tlv_frame = AttestWirePayload {
            report_data_blake3: [0x5Au8; 32],
            attest_tier: AttestTier::MeasuredBoot,
            mem_safety: MemSafety::None,
            schema_version: 1,
        }
        .encode_ext_tlv();

        assert!(matches!(
            call_viewport_unix_socket(
                &sock,
                1,
                &ViewportRpcRequest::SessionOpen {
                    session_id: "unix-vp-1".to_owned(),
                    guest_port: 54_000,
                    url: "https://portal.example.invalid/".to_owned(),
                    width: DEFAULT_VIEWPORT_WIDTH,
                    height: DEFAULT_VIEWPORT_HEIGHT,
                    target_fps: DEFAULT_VIEWPORT_FPS,
                    now_ns: 100,
                    attest_tlv_frame: ext_tlv_frame,
                }
            )?,
            ViewportRpcReply::SessionOpened(_)
        ));
        assert!(matches!(
            call_viewport_unix_socket(
                &sock,
                2,
                &ViewportRpcRequest::FramePull {
                    session_id: "unix-vp-1".to_owned(),
                    now_ns: 101,
                }
            )?,
            ViewportRpcReply::FramePulled { tiles, .. }
                if !tiles.is_empty()
                    && mn_vmm::tiles::decode_qoi_rgba(&tiles[0].qoi_bytes).is_ok()
        ));
        assert!(matches!(
            call_viewport_unix_socket(
                &sock,
                3,
                &ViewportRpcRequest::InputSend {
                    session_id: "unix-vp-1".to_owned(),
                    actor: ViewportActor::Agent,
                    kind: ViewportInputKind::Text,
                    payload: "hello".to_owned(),
                    now_ns: 102,
                }
            )?,
            ViewportRpcReply::InputAccepted(_)
        ));
        assert!(matches!(
            call_viewport_unix_socket(
                &sock,
                4,
                &ViewportRpcRequest::TakeoverRequest {
                    session_id: "unix-vp-1".to_owned(),
                    accept: false,
                    now_ns: 103,
                }
            )?,
            ViewportRpcReply::TakeoverUpdated(_)
        ));
        assert!(matches!(
            call_viewport_unix_socket(
                &sock,
                5,
                &ViewportRpcRequest::TakeoverResume {
                    session_id: "unix-vp-1".to_owned(),
                    now_ns: 104,
                }
            )?,
            ViewportRpcReply::TakeoverResumed(_)
        ));
        assert!(matches!(
            call_viewport_unix_socket(
                &sock,
                6,
                &ViewportRpcRequest::SessionClose {
                    session_id: "unix-vp-1".to_owned(),
                }
            )?,
            ViewportRpcReply::SessionClosed(c) if c.disposable_rootfs_wiped && c.vsock_rst_sent
        ));

        let served = server.join().map_err(|_| HostRpcError::IoError)??;
        assert_eq!(served, 6);
        let _ = std::fs::remove_file(&sock);
        Ok(())
    }

    #[test]
    fn fork_versions_share_one_wake_per_tier_a_branch() -> Result<(), HostRpcError> {
        let legacy = HostRpcRequest::WorldFork {
            depth: 1,
            dirty_ram_mib: 64,
            dirty_disk_mib: 32,
        };
        let v2 = HostRpcRequest::WorldForkV2 {
            fork_tier: 0,
            depth: 1,
            dirty_ram_mib: 64,
            dirty_disk_mib: 32,
        };
        for (first, second) in [(&legacy, &v2), (&v2, &legacy)] {
            let mut router = HostRpcRouter::new(
                CAP_FLAG_MANDRH_HOST_V1,
                ForkTier::TierAQuiescedUffd,
                BranchBudget::laptop_16gib_default(),
            );
            assert_eq!(
                roundtrip_stream(&mut router, 1, first),
                Err(HostRpcError::PrngReseedRequired)
            );
            assert!(
                router
                    .ack_prng_reseed_barrier(1, RESEED_ALL_REQUIRED)
                    .is_err()
            );
            router.on_tier_a_fork_wake(2)?;
            assert!(!router.ack_prng_reseed_barrier(2, mn_vmm::watchdog::RESEED_GLIBC)?);
            assert_eq!(
                roundtrip_stream(&mut router, 2, first),
                Err(HostRpcError::PrngReseedRequired)
            );
            assert_eq!(router.session.tracker.active_branches, 0);
            assert!(router.ack_prng_reseed_barrier(2, RESEED_ALL_REQUIRED)?);
            roundtrip_stream(&mut router, 3, first)?;
            router.dispatch(HostRpcRequest::WorldAbort {
                dirty_ram_mib: 64,
                dirty_disk_mib: 32,
            })?;
            assert!(
                router
                    .ack_prng_reseed_barrier(2, RESEED_ALL_REQUIRED)
                    .is_err()
            );
            assert_eq!(
                roundtrip_stream(&mut router, 4, second),
                Err(HostRpcError::PrngReseedRequired)
            );
            router.on_tier_a_fork_wake(3)?;
            assert!(router.ack_prng_reseed_barrier(3, RESEED_ALL_REQUIRED)?);
            roundtrip_stream(&mut router, 5, second)?;
        }
        Ok(())
    }

    #[test]
    fn fork_v2_cannot_override_the_session_tier() {
        for (tier, fork_tier) in [
            (ForkTier::TierAQuiescedUffd, 1),
            (ForkTier::TierBStorageCow, 0),
        ] {
            let mut router = HostRpcRouter::new(
                CAP_FLAG_MANDRH_HOST_V1,
                tier,
                BranchBudget::laptop_16gib_default(),
            );
            assert_eq!(
                router.dispatch(HostRpcRequest::WorldForkV2 {
                    fork_tier,
                    depth: 1,
                    dirty_ram_mib: 64,
                    dirty_disk_mib: 32,
                }),
                Err(HostRpcError::InvalidRequest)
            );
            assert_eq!(router.session.tracker.active_branches, 0);
        }
    }

    #[test]
    fn tier_a_fork_enforces_epoch_bound_multi_libc_prng_reseed_barrier() -> Result<(), HostRpcError>
    {
        use mn_vmm::watchdog::{RESEED_GLIBC, RESEED_MUSL, RESEED_OPENSSL_DRBG, RESEED_THREAD_RNG};
        let mut router = HostRpcRouter::new(
            CAP_FLAG_MANDRH_HOST_V1,
            ForkTier::TierAQuiescedUffd,
            BranchBudget::laptop_16gib_default(),
        );
        // Initial unverified state blocks TierA.
        assert_eq!(
            router.dispatch(HostRpcRequest::WorldForkV2 {
                fork_tier: 0,
                depth: 1,
                dirty_ram_mib: 64,
                dirty_disk_mib: 32,
            }),
            Err(HostRpcError::PrngReseedRequired)
        );
        // Fork wake to generation 2 re-arms the barrier.
        router.on_tier_a_fork_wake(2)?;
        assert_eq!(
            router.ack_prng_reseed_barrier(1, RESEED_ALL_REQUIRED),
            Err(HostRpcError::Vmm(VmmError::VmGenIdNotAdvanced))
        );
        // Partial 3/4 barrier keeps TierA blocked.
        assert!(
            !router.ack_prng_reseed_barrier(2, RESEED_GLIBC | RESEED_MUSL | RESEED_THREAD_RNG)?
        );
        assert_eq!(
            router.dispatch(HostRpcRequest::WorldForkV2 {
                fork_tier: 0,
                depth: 1,
                dirty_ram_mib: 64,
                dirty_disk_mib: 32,
            }),
            Err(HostRpcError::PrngReseedRequired)
        );
        // Completing the 4/4 barrier unlocks TierA.
        assert!(router.ack_prng_reseed_barrier(2, RESEED_OPENSSL_DRBG)?);
        assert!(matches!(
            router.dispatch(HostRpcRequest::WorldForkV2 {
                fork_tier: 0,
                depth: 1,
                dirty_ram_mib: 64,
                dirty_disk_mib: 32,
            })?,
            HostRpcReply::WorldForkedV2 {
                active_branches: 1,
                fork_tier: 0,
            }
        ));
        // Second wake to generation 3 re-arms and blocks TierA again.
        router.on_tier_a_fork_wake(3)?;
        assert!(!router.prng_reseed_verified());
        assert_eq!(
            router.dispatch(HostRpcRequest::WorldForkV2 {
                fork_tier: 0,
                depth: 1,
                dirty_ram_mib: 64,
                dirty_disk_mib: 32,
            }),
            Err(HostRpcError::PrngReseedRequired)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn socket_helpers_reject_bidi_and_symlinks() -> Result<(), HostRpcError> {
        use std::os::unix::fs::symlink;

        assert!(validate_socket_path(Path::new("/tmp/a\u{202E}b.s")).is_err());
        assert!(validate_socket_path(Path::new("/tmp/a\u{200B}b.s")).is_err());
        assert!(validate_socket_path(Path::new("/tmp/a\u{0085}b.s")).is_err());

        let base = std::env::temp_dir().join(format!("mn-r{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real = base.join("r");
        let link_dir = base.join("l");
        std::fs::create_dir_all(&real).map_err(|_| HostRpcError::IoError)?;
        symlink(&real, &link_dir).map_err(|_| HostRpcError::IoError)?;
        assert_eq!(
            bind_unix_socket(&link_dir.join("a.s")).err(),
            Some(HostRpcError::InvalidRequest)
        );

        let sock = real.join("a.s");
        let link_sock = real.join("l.s");
        let _listener = bind_unix_socket(&sock)?;
        symlink(&sock, &link_sock).map_err(|_| HostRpcError::IoError)?;
        assert_eq!(
            call_unix_socket(&link_sock, 1, &HostRpcRequest::HostStatus).err(),
            Some(HostRpcError::InvalidRequest)
        );
        assert_eq!(
            call_viewport_unix_socket(
                &link_sock,
                1,
                &ViewportRpcRequest::SessionClose {
                    session_id: "s".to_owned(),
                },
            )
            .err(),
            Some(HostRpcError::InvalidRequest)
        );

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }
}

#[cfg(test)]
mod replay_tests {
    use super::*;

    #[test]
    fn world_commit_requires_a_fresh_promotion_and_pending_proposal() -> Result<(), HostRpcError> {
        let mut router = HostRpcRouter::new(
            CAP_FLAG_MANDRH_HOST_V1,
            ForkTier::TierBStorageCow,
            BranchBudget::laptop_16gib_default(),
        );
        let fork = HostRpcRequest::WorldForkV2 {
            fork_tier: 1,
            depth: 1,
            dirty_ram_mib: 64,
            dirty_disk_mib: 32,
        };
        let commit = |promote_winner, branch, payload, tree| HostRpcRequest::WorldCommit {
            promote_winner,
            patch: IntentPatch {
                branch_id: [branch; 16],
                action_kind: 1,
                expected_tree_oid: Some([7; 32]),
                etag_digest: None,
                payload_cas: [payload; 32],
                trace_ctx: [0; 24],
            },
            current_tree_oid: Some([tree; 32]),
            current_etag: None,
        };
        assert!(router.dispatch(commit(true, 1, 2, 7)).is_err());
        router.dispatch(fork.clone())?;
        assert_eq!(
            router.dispatch(commit(true, 1, 2, 0)),
            Err(HostRpcError::Vmm(VmmError::PreconditionMismatch))
        );
        assert!(router.dispatch(commit(false, 1, 2, 7)).is_err());
        assert!(router.dispatch(commit(true, 3, 2, 7)).is_err());
        assert!(router.dispatch(commit(true, 1, 4, 7)).is_err());
        assert_eq!(
            router.dispatch(commit(true, 1, 2, 7))?,
            HostRpcReply::WorldCommitted
        );
        assert!(router.dispatch(commit(true, 1, 2, 7)).is_err());
        assert!(router.dispatch(commit(true, 1, 4, 7)).is_err());
        router.dispatch(HostRpcRequest::WorldAbort {
            dirty_ram_mib: 64,
            dirty_disk_mib: 32,
        })?;
        router.dispatch(fork)?;
        assert!(router.dispatch(commit(true, 1, 2, 7)).is_err());
        assert_eq!(
            router.dispatch(commit(true, 3, 2, 7))?,
            HostRpcReply::WorldCommitted
        );
        Ok(())
    }
}
