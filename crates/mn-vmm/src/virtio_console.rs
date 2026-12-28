//! VirtIO 1.2 `virtio-console` multiport host bridge, sanitizer, and epoch fencing (`MN-0`).

use std::collections::VecDeque;

/// VirtIO 1.2 device ID for `virtio-console`.
pub const VIRTIO_CONSOLE_DEVICE_ID: u16 = 3;

/// Fixed byte width of `struct virtio_console_control` (`id u32`, `event u16`, `value u16`).
pub const CONSOLE_CONTROL_BYTES: usize = 8;

/// Wire magic bytes identifying a serialized `ConsoleHeader`.
pub const CONSOLE_WIRE_MAGIC: [u8; 4] = *b"MNCN";

/// Wire format version for `ConsoleHeader`.
pub const CONSOLE_WIRE_VERSION: u16 = 1;

/// Fixed byte width of an encoded `ConsoleHeader`.
pub const CONSOLE_HEADER_BYTES: usize = 24;

/// Maximum concurrent console ports tracked by [`VirtioConsoleDevice`].
pub const MAX_CONSOLE_PORTS: usize = 8;

/// Maximum byte width permitted for a single sanitized line.
pub const MAX_LINE_BYTES: usize = 256;

/// Maximum buffered sanitized lines retained per port.
pub const MAX_BUFFERED_LINES: usize = 32;

/// Maximum byte width permitted for a single guest TX frame.
pub const MAX_TX_FRAME_BYTES: usize = 1_024;

/// VirtIO 1.2 `virtio_console_control` event codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ConsoleEvent {
    DeviceReady = 0,
    DeviceAdd = 1,
    DeviceRemove = 2,
    PortReady = 3,
    ConsolePort = 4,
    Resize = 5,
    PortOpen = 6,
    PortName = 7,
}

impl ConsoleEvent {
    /// Parses a raw VirtIO 1.2 control event code.
    pub const fn from_u16(code: u16) -> Option<Self> {
        match code {
            0 => Some(Self::DeviceReady),
            1 => Some(Self::DeviceAdd),
            2 => Some(Self::DeviceRemove),
            3 => Some(Self::PortReady),
            4 => Some(Self::ConsolePort),
            5 => Some(Self::Resize),
            6 => Some(Self::PortOpen),
            7 => Some(Self::PortName),
            _ => None,
        }
    }
}

/// Canonical `8`-byte VirtIO 1.2 `virtio_console_control` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleControlMsg {
    pub port_id: u32,
    pub event: ConsoleEvent,
    pub value: u16,
}

impl ConsoleControlMsg {
    /// Encodes the control message into little-endian wire bytes.
    pub const fn encode(&self) -> [u8; CONSOLE_CONTROL_BYTES] {
        let id = self.port_id.to_le_bytes();
        let ev = (self.event as u16).to_le_bytes();
        let val = self.value.to_le_bytes();
        [id[0], id[1], id[2], id[3], ev[0], ev[1], val[0], val[1]]
    }

    /// Decodes a canonical `8`-byte `virtio_console_control` frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, ConsoleError> {
        if bytes.len() != CONSOLE_CONTROL_BYTES {
            return Err(ConsoleError::InvalidControlMsg);
        }
        let port_id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let raw_event = u16::from_le_bytes([bytes[4], bytes[5]]);
        let Some(event) = ConsoleEvent::from_u16(raw_event) else {
            return Err(ConsoleError::InvalidControlMsg);
        };
        let value = u16::from_le_bytes([bytes[6], bytes[7]]);
        Ok(Self {
            port_id,
            event,
            value,
        })
    }
}

/// Canonical `24`-byte `MNCN` snapshot header summarizing console bridge state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleHeader {
    pub open_ports: u16,
    pub total_ports: u16,
    pub dropped_frames: u32,
    pub vmgenid_epoch: u64,
}

impl ConsoleHeader {
    /// Encodes the header into canonical little-endian wire bytes.
    pub const fn encode(&self) -> [u8; CONSOLE_HEADER_BYTES] {
        let ver = CONSOLE_WIRE_VERSION.to_le_bytes();
        let open = self.open_ports.to_le_bytes();
        let total = self.total_ports.to_le_bytes();
        let dropped = self.dropped_frames.to_le_bytes();
        let epoch = self.vmgenid_epoch.to_le_bytes();
        [
            CONSOLE_WIRE_MAGIC[0],
            CONSOLE_WIRE_MAGIC[1],
            CONSOLE_WIRE_MAGIC[2],
            CONSOLE_WIRE_MAGIC[3],
            ver[0],
            ver[1],
            0,
            0,
            open[0],
            open[1],
            total[0],
            total[1],
            dropped[0],
            dropped[1],
            dropped[2],
            dropped[3],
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

    /// Decodes a canonical `24`-byte `MNCN` header with strict field validation.
    pub fn decode(bytes: &[u8]) -> Result<Self, ConsoleError> {
        if bytes.len() != CONSOLE_HEADER_BYTES {
            return Err(ConsoleError::InvalidHeader);
        }
        if bytes[0..4] != CONSOLE_WIRE_MAGIC {
            return Err(ConsoleError::InvalidHeader);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != CONSOLE_WIRE_VERSION || bytes[6] != 0 || bytes[7] != 0 {
            return Err(ConsoleError::InvalidHeader);
        }
        let open_ports = u16::from_le_bytes([bytes[8], bytes[9]]);
        let total_ports = u16::from_le_bytes([bytes[10], bytes[11]]);
        if usize::from(total_ports) > MAX_CONSOLE_PORTS || open_ports > total_ports {
            return Err(ConsoleError::InvalidHeader);
        }
        let dropped_frames = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let vmgenid_epoch = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        Ok(Self {
            open_ports,
            total_ports,
            dropped_frames,
            vmgenid_epoch,
        })
    }
}

/// Typed errors emitted by [`VirtioConsoleDevice`] and its wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleError {
    InvalidConfig,
    DeviceNotReady,
    PortTableFull,
    DuplicatePort,
    UnknownPort,
    PortClosed,
    FrameTooLarge,
    InvalidUtf8,
    RateLimitExceeded,
    StaleEpoch,
    VmGenIdNotAdvanced,
    InvalidControlMsg,
    InvalidHeader,
}

#[derive(Debug, Clone)]
struct ConsolePortState {
    port_id: u32,
    open: bool,
    bytes_this_epoch: u32,
    partial: String,
    lines: VecDeque<String>,
}

impl ConsolePortState {
    fn new(port_id: u32) -> Self {
        Self {
            port_id,
            open: false,
            bytes_this_epoch: 0,
            partial: String::new(),
            lines: VecDeque::new(),
        }
    }

    fn push_line(&mut self, line: String, dropped_frames: &mut u32) {
        if self.lines.len() >= MAX_BUFFERED_LINES {
            let _ = self.lines.pop_front();
            *dropped_frames = dropped_frames.saturating_add(1);
        }
        self.lines.push_back(line);
    }

    fn append_sanitized(&mut self, text: &str, dropped_frames: &mut u32) {
        for ch in text.chars() {
            if ch == '\n' {
                let completed = core::mem::take(&mut self.partial);
                self.push_line(completed, dropped_frames);
                continue;
            }
            let ch_len = ch.len_utf8();
            if self.partial.len().saturating_add(ch_len) > MAX_LINE_BYTES {
                let flushed = core::mem::take(&mut self.partial);
                self.push_line(flushed, dropped_frames);
            }
            self.partial.push(ch);
        }
    }
}

/// VirtIO 1.2 multiport console host bridge with sanitization and `VMGenID` fencing.
#[derive(Debug, Clone)]
pub struct VirtioConsoleDevice {
    device_ready: bool,
    max_bytes_per_epoch: u32,
    vmgenid_epoch: u64,
    dropped_frames: u32,
    ports: Vec<ConsolePortState>,
}

impl VirtioConsoleDevice {
    /// Creates a new multiport console bridge pinned to `initial_epoch`.
    pub fn new(max_bytes_per_epoch: u32, initial_epoch: u64) -> Result<Self, ConsoleError> {
        if max_bytes_per_epoch == 0 {
            return Err(ConsoleError::InvalidConfig);
        }
        Ok(Self {
            device_ready: false,
            max_bytes_per_epoch,
            vmgenid_epoch: initial_epoch,
            dropped_frames: 0,
            ports: Vec::new(),
        })
    }

    fn port_index(&self, port_id: u32) -> Option<usize> {
        self.ports.iter().position(|p| p.port_id == port_id)
    }

    /// Processes a VirtIO 1.2 control message under the current `VMGenID` epoch.
    pub fn handle_control(
        &mut self,
        msg: ConsoleControlMsg,
        epoch: u64,
    ) -> Result<(), ConsoleError> {
        if epoch != self.vmgenid_epoch {
            return Err(ConsoleError::StaleEpoch);
        }
        match msg.event {
            ConsoleEvent::DeviceReady => {
                self.device_ready = msg.value == 1;
                Ok(())
            }
            ConsoleEvent::DeviceAdd => {
                if !self.device_ready {
                    return Err(ConsoleError::DeviceNotReady);
                }
                if self.port_index(msg.port_id).is_some() {
                    return Err(ConsoleError::DuplicatePort);
                }
                if self.ports.len() >= MAX_CONSOLE_PORTS {
                    return Err(ConsoleError::PortTableFull);
                }
                self.ports.push(ConsolePortState::new(msg.port_id));
                Ok(())
            }
            ConsoleEvent::DeviceRemove => {
                let Some(idx) = self.port_index(msg.port_id) else {
                    return Err(ConsoleError::UnknownPort);
                };
                let _ = self.ports.remove(idx);
                Ok(())
            }
            ConsoleEvent::PortOpen => {
                if !self.device_ready {
                    return Err(ConsoleError::DeviceNotReady);
                }
                let Some(idx) = self.port_index(msg.port_id) else {
                    return Err(ConsoleError::UnknownPort);
                };
                self.ports[idx].open = msg.value == 1;
                Ok(())
            }
            ConsoleEvent::PortReady
            | ConsoleEvent::ConsolePort
            | ConsoleEvent::Resize
            | ConsoleEvent::PortName => {
                if !self.device_ready {
                    return Err(ConsoleError::DeviceNotReady);
                }
                if self.port_index(msg.port_id).is_none() {
                    return Err(ConsoleError::UnknownPort);
                }
                Ok(())
            }
        }
    }

    /// Accepts, sanitizes, and buffers guest console TX bytes for an open port.
    pub fn guest_tx(
        &mut self,
        port_id: u32,
        epoch: u64,
        raw: &[u8],
    ) -> Result<usize, ConsoleError> {
        if epoch != self.vmgenid_epoch {
            return Err(ConsoleError::StaleEpoch);
        }
        if !self.device_ready {
            return Err(ConsoleError::DeviceNotReady);
        }
        if raw.len() > MAX_TX_FRAME_BYTES {
            self.dropped_frames = self.dropped_frames.saturating_add(1);
            return Err(ConsoleError::FrameTooLarge);
        }
        let Ok(text) = core::str::from_utf8(raw) else {
            self.dropped_frames = self.dropped_frames.saturating_add(1);
            return Err(ConsoleError::InvalidUtf8);
        };
        let Some(idx) = self.port_index(port_id) else {
            return Err(ConsoleError::UnknownPort);
        };
        if !self.ports[idx].open {
            return Err(ConsoleError::PortClosed);
        }
        let Ok(frame_len) = u32::try_from(raw.len()) else {
            return Err(ConsoleError::FrameTooLarge);
        };
        let Some(next_bytes) = self.ports[idx].bytes_this_epoch.checked_add(frame_len) else {
            self.dropped_frames = self.dropped_frames.saturating_add(1);
            return Err(ConsoleError::RateLimitExceeded);
        };
        if next_bytes > self.max_bytes_per_epoch {
            self.dropped_frames = self.dropped_frames.saturating_add(1);
            return Err(ConsoleError::RateLimitExceeded);
        }
        let sanitized = sanitize_console_text(text);
        self.ports[idx].bytes_this_epoch = next_bytes;
        self.ports[idx].append_sanitized(&sanitized, &mut self.dropped_frames);
        Ok(sanitized.len())
    }

    /// Drains all buffered lines (plus any pending partial line) from `port_id`.
    pub fn drain_lines(&mut self, port_id: u32) -> Result<Vec<String>, ConsoleError> {
        let Some(idx) = self.port_index(port_id) else {
            return Err(ConsoleError::UnknownPort);
        };
        let port = &mut self.ports[idx];
        let mut out: Vec<String> = port.lines.drain(..).collect();
        if !port.partial.is_empty() {
            out.push(core::mem::take(&mut port.partial));
        }
        Ok(out)
    }

    /// Advances the `VMGenID` epoch monotonically and resets per-port flood counters.
    pub fn advance_vmgenid(&mut self, next_epoch: u64) -> Result<(), ConsoleError> {
        if next_epoch <= self.vmgenid_epoch {
            return Err(ConsoleError::VmGenIdNotAdvanced);
        }
        self.vmgenid_epoch = next_epoch;
        for port in &mut self.ports {
            port.bytes_this_epoch = 0;
        }
        Ok(())
    }

    /// Returns a summary wire header representing the current console bridge state.
    pub fn header(&self) -> ConsoleHeader {
        let open_ports = self.ports.iter().filter(|p| p.open).count() as u16;
        let total_ports = self.ports.len() as u16;
        ConsoleHeader {
            open_ports,
            total_ports,
            dropped_frames: self.dropped_frames,
            vmgenid_epoch: self.vmgenid_epoch,
        }
    }

    /// Encodes the current console summary header into canonical wire bytes.
    pub fn encode_header(&self) -> [u8; CONSOLE_HEADER_BYTES] {
        self.header().encode()
    }
}

const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn sanitize_console_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
            continue;
        }
        if ch == '\n' || ch == '\t' {
            out.push(ch);
            continue;
        }
        if ch.is_control() || is_bidi_control(ch) {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Conformance report emitted by `mn console-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioConsoleReport {
    pub control_codec_and_port_lifecycle_ok: bool,
    pub ansi_bidi_and_ctrl_sanitized_ok: bool,
    pub invalid_utf8_and_oversize_rejected: bool,
    pub per_port_flood_throttled_without_sibling_impact: bool,
    pub vmgenid_fences_stale_epoch_and_header_codec_ok: bool,
    pub all_passed: bool,
}

/// Executes the deterministic VirtIO 1.2 `virtio-console` conformance suite.
pub fn run_virtio_console_conformance() -> Result<VirtioConsoleReport, ConsoleError> {
    let mut dev = VirtioConsoleDevice::new(128, 1)?;
    let ready = ConsoleControlMsg {
        port_id: 0,
        event: ConsoleEvent::DeviceReady,
        value: 1,
    };
    let wire_ctrl = ready.encode();
    let decoded_ctrl = ConsoleControlMsg::decode(&wire_ctrl)?;
    dev.handle_control(decoded_ctrl, 1)?;
    dev.handle_control(
        ConsoleControlMsg {
            port_id: 0,
            event: ConsoleEvent::DeviceAdd,
            value: 0,
        },
        1,
    )?;
    dev.handle_control(
        ConsoleControlMsg {
            port_id: 1,
            event: ConsoleEvent::DeviceAdd,
            value: 0,
        },
        1,
    )?;
    dev.handle_control(
        ConsoleControlMsg {
            port_id: 0,
            event: ConsoleEvent::PortOpen,
            value: 1,
        },
        1,
    )?;
    dev.handle_control(
        ConsoleControlMsg {
            port_id: 1,
            event: ConsoleEvent::PortOpen,
            value: 1,
        },
        1,
    )?;
    let control_codec_and_port_lifecycle_ok =
        decoded_ctrl == ready && dev.header().open_ports == 2 && dev.header().total_ports == 2;

    let dirty = "\x1b[31mOK\x1b[0m\x1b]0;title\x07 \u{202E}boot\x00\r\nready";
    let _ = dev.guest_tx(0, 1, dirty.as_bytes())?;
    let lines = dev.drain_lines(0)?;
    let ansi_bidi_and_ctrl_sanitized_ok =
        lines.len() == 2 && lines[0] == "OK boot" && lines[1] == "ready";

    let bad_utf8 = dev.guest_tx(0, 1, &[0xFF, 0xFE]);
    let big = [b'A'; MAX_TX_FRAME_BYTES + 1];
    let too_big = dev.guest_tx(0, 1, &big);
    let invalid_utf8_and_oversize_rejected =
        bad_utf8 == Err(ConsoleError::InvalidUtf8) && too_big == Err(ConsoleError::FrameTooLarge);

    let _ = dev.guest_tx(0, 1, &[b'x'; 80])?;
    let flood = dev.guest_tx(0, 1, &[b'y'; 40]);
    let sibling_len = dev.guest_tx(1, 1, b"sibling-ok")?;
    let per_port_flood_throttled_without_sibling_impact =
        flood == Err(ConsoleError::RateLimitExceeded) && sibling_len == 10;

    dev.advance_vmgenid(2)?;
    let stale = dev.guest_tx(1, 1, b"stale");
    let hdr_wire = dev.encode_header();
    let hdr_dec = ConsoleHeader::decode(&hdr_wire)?;
    let vmgenid_fences_stale_epoch_and_header_codec_ok = stale == Err(ConsoleError::StaleEpoch)
        && dev.advance_vmgenid(2) == Err(ConsoleError::VmGenIdNotAdvanced)
        && hdr_dec.vmgenid_epoch == 2
        && hdr_dec.open_ports == 2
        && hdr_dec.total_ports == 2;

    let all_passed = control_codec_and_port_lifecycle_ok
        && ansi_bidi_and_ctrl_sanitized_ok
        && invalid_utf8_and_oversize_rejected
        && per_port_flood_throttled_without_sibling_impact
        && vmgenid_fences_stale_epoch_and_header_codec_ok;

    Ok(VirtioConsoleReport {
        control_codec_and_port_lifecycle_ok,
        ansi_bidi_and_ctrl_sanitized_ok,
        invalid_utf8_and_oversize_rejected,
        per_port_flood_throttled_without_sibling_impact,
        vmgenid_fences_stale_epoch_and_header_codec_ok,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_device(max_bytes: u32) -> Result<VirtioConsoleDevice, ConsoleError> {
        let mut dev = VirtioConsoleDevice::new(max_bytes, 1)?;
        dev.handle_control(
            ConsoleControlMsg {
                port_id: 0,
                event: ConsoleEvent::DeviceReady,
                value: 1,
            },
            1,
        )?;
        dev.handle_control(
            ConsoleControlMsg {
                port_id: 0,
                event: ConsoleEvent::DeviceAdd,
                value: 0,
            },
            1,
        )?;
        dev.handle_control(
            ConsoleControlMsg {
                port_id: 0,
                event: ConsoleEvent::PortOpen,
                value: 1,
            },
            1,
        )?;
        Ok(dev)
    }

    #[test]
    fn control_codec_and_port_lifecycle_work() -> Result<(), ConsoleError> {
        let msg = ConsoleControlMsg {
            port_id: 3,
            event: ConsoleEvent::PortOpen,
            value: 1,
        };
        let wire = msg.encode();
        assert_eq!(ConsoleControlMsg::decode(&wire)?, msg);
        assert_eq!(
            ConsoleControlMsg::decode(&wire[..7]),
            Err(ConsoleError::InvalidControlMsg)
        );
        let mut bad_ev = wire;
        bad_ev[4] = 99;
        assert_eq!(
            ConsoleControlMsg::decode(&bad_ev),
            Err(ConsoleError::InvalidControlMsg)
        );

        let mut dev = VirtioConsoleDevice::new(64, 1)?;
        assert_eq!(
            dev.handle_control(
                ConsoleControlMsg {
                    port_id: 0,
                    event: ConsoleEvent::DeviceAdd,
                    value: 0,
                },
                1
            ),
            Err(ConsoleError::DeviceNotReady)
        );
        dev = setup_device(64)?;
        assert_eq!(
            dev.handle_control(
                ConsoleControlMsg {
                    port_id: 0,
                    event: ConsoleEvent::DeviceAdd,
                    value: 0,
                },
                1
            ),
            Err(ConsoleError::DuplicatePort)
        );
        dev.handle_control(
            ConsoleControlMsg {
                port_id: 0,
                event: ConsoleEvent::DeviceRemove,
                value: 0,
            },
            1,
        )?;
        assert_eq!(dev.drain_lines(0), Err(ConsoleError::UnknownPort));
        Ok(())
    }

    #[test]
    fn sanitizer_strips_ansi_csi_osc_bidi_and_c0_controls() -> Result<(), ConsoleError> {
        let mut dev = setup_device(512)?;
        let raw = "\x1b[1;32mhi\x1b[0m\x1b]2;evil\x1b\\!\u{2067}ok\u{2069}\x07\t\x1bX\r\nline2";
        let _ = dev.guest_tx(0, 1, raw.as_bytes())?;
        let lines = dev.drain_lines(0)?;
        assert_eq!(lines, vec!["hi!ok\tX", "line2"]);
        Ok(())
    }

    #[test]
    fn rejects_invalid_utf8_oversize_and_closed_port() -> Result<(), ConsoleError> {
        let mut dev = setup_device(512)?;
        assert_eq!(
            dev.guest_tx(0, 1, &[0xC3, 0x28]),
            Err(ConsoleError::InvalidUtf8)
        );
        let huge = [b'z'; MAX_TX_FRAME_BYTES + 1];
        assert_eq!(dev.guest_tx(0, 1, &huge), Err(ConsoleError::FrameTooLarge));
        dev.handle_control(
            ConsoleControlMsg {
                port_id: 0,
                event: ConsoleEvent::PortOpen,
                value: 0,
            },
            1,
        )?;
        assert_eq!(dev.guest_tx(0, 1, b"nope"), Err(ConsoleError::PortClosed));
        Ok(())
    }

    #[test]
    fn per_port_flood_does_not_starve_sibling_port() -> Result<(), ConsoleError> {
        let mut dev = setup_device(32)?;
        dev.handle_control(
            ConsoleControlMsg {
                port_id: 1,
                event: ConsoleEvent::DeviceAdd,
                value: 0,
            },
            1,
        )?;
        dev.handle_control(
            ConsoleControlMsg {
                port_id: 1,
                event: ConsoleEvent::PortOpen,
                value: 1,
            },
            1,
        )?;
        assert_eq!(dev.guest_tx(0, 1, &[b'a'; 30])?, 30);
        assert_eq!(
            dev.guest_tx(0, 1, &[b'b'; 4]),
            Err(ConsoleError::RateLimitExceeded)
        );
        assert_eq!(dev.guest_tx(1, 1, b"alive")?, 5);
        assert_eq!(dev.drain_lines(1)?, vec!["alive"]);
        Ok(())
    }

    #[test]
    fn vmgenid_fences_stale_epoch_and_blocks_rollback() -> Result<(), ConsoleError> {
        let mut dev = setup_device(16)?;
        let _ = dev.guest_tx(0, 1, &[b'a'; 16])?;
        assert_eq!(
            dev.guest_tx(0, 1, b"x"),
            Err(ConsoleError::RateLimitExceeded)
        );
        assert_eq!(
            dev.advance_vmgenid(1),
            Err(ConsoleError::VmGenIdNotAdvanced)
        );
        dev.advance_vmgenid(2)?;
        assert_eq!(dev.guest_tx(0, 1, b"old"), Err(ConsoleError::StaleEpoch));
        assert_eq!(dev.guest_tx(0, 2, b"fresh")?, 5);
        Ok(())
    }

    #[test]
    fn header_codec_round_trips_and_rejects_bad_bytes() {
        let hdr = ConsoleHeader {
            open_ports: 2,
            total_ports: 3,
            dropped_frames: 7,
            vmgenid_epoch: 11,
        };
        let wire = hdr.encode();
        assert_eq!(ConsoleHeader::decode(&wire), Ok(hdr));
        assert_eq!(
            ConsoleHeader::decode(&wire[..23]),
            Err(ConsoleError::InvalidHeader)
        );
        let mut bad_res = wire;
        bad_res[7] = 1;
        assert_eq!(
            ConsoleHeader::decode(&bad_res),
            Err(ConsoleError::InvalidHeader)
        );
        let mut bad_counts = wire;
        bad_counts[8] = 5;
        assert_eq!(
            ConsoleHeader::decode(&bad_counts),
            Err(ConsoleError::InvalidHeader)
        );
    }

    #[test]
    fn conformance_suite_passes_end_to_end() -> Result<(), ConsoleError> {
        let report = run_virtio_console_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
