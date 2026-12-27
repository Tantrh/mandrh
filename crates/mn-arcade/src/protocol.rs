//! Shared binary protocol and layout constants for `mn-arcade`.

/// Magic constant (`"MNAR"`) at the start of every command buffer.
pub const ARCADE_MAGIC: u32 = 0x4D4E_4152;
/// Command-buffer ABI version.
pub const ARCADE_ABI_VERSION: u32 = 1;

/// ABI return code: success.
pub const RC_OK: u32 = 0;
/// ABI return code: unsupported `game_id`.
pub const RC_INVALID_GAME: u32 = 1;
/// ABI return code: engine not initialized.
pub const RC_UNINIT: u32 = 2;
/// ABI return code: output buffer overflow.
pub const RC_OVERFLOW: u32 = 3;

/// Game ID 1: `PCR-11: RATCHET` (`MN-1.1`).
pub const GAME_ID_RATCHET: u32 = 1;
/// Game ID 2: `QUOTE: CUCKOO` (`MN-2.1`).
pub const GAME_ID_CUCKOO: u32 = 2;
/// Game ID 3: `BUDGET: 16GIB` (`MN-0.2/MN-0.3`).
pub const GAME_ID_BUDGET: u32 = 3;
/// Game ID 4: `IOMMU: RING0` (`MN-3.1`).
pub const GAME_ID_IOMMU: u32 = 4;
/// Game ID 5: `CAP: ATTENUATE` (`MN-0.1`).
pub const GAME_ID_CAP: u32 = 5;
/// Game ID 6: `FORK: RESEED` (`MN-0.2`).
pub const GAME_ID_FORK: u32 = 6;

/// Size of the fixed input buffer exposed by `arcade_input_ptr`.
pub const INPUT_BUF_LEN: usize = 64;
/// Maximum capacity of the command buffer exposed by `arcade_cmd_ptr`.
pub const CMD_BUF_CAP: usize = 256 * 1024;
/// Maximum number of 1-byte audio cue events emitted per frame.
pub const MAX_AUDIO_EVENTS: usize = 16;

/// Header flag: X-Ray wireframe mode is active.
pub const HDR_FLAG_XRAY: u32 = 1 << 0;
/// Header flag: Focus slow-motion is active.
pub const HDR_FLAG_FOCUS: u32 = 1 << 1;
/// Header flag: Run finished (victory or breach).
pub const HDR_FLAG_GAME_OVER: u32 = 1 << 2;
/// Header flag: Reduced motion mode active.
pub const HDR_FLAG_REDUCED_MOTION: u32 = 1 << 3;
/// Header flag: Victory (all 4 waves cleared with HP > 0).
pub const HDR_FLAG_VICTORY: u32 = 1 << 4;

/// Input bitmask flags written to byte 0 of the input buffer.
pub const IN_LEFT: u8 = 1 << 0;
pub const IN_RIGHT: u8 = 1 << 1;
pub const IN_DENY: u8 = 1 << 2;
pub const IN_ALLOW: u8 = 1 << 3;
pub const IN_CAP: u8 = 1 << 4;
pub const IN_FOCUS: u8 = 1 << 5;
pub const IN_XRAY: u8 = 1 << 6;
pub const IN_DISMISS: u8 = 1 << 7;

/// Input option flags written to byte 3 of the input buffer.
pub const OPT_REDUCED_MOTION: u8 = 1 << 0;
pub const OPT_CVD_SAFE: u8 = 1 << 1;
pub const OPT_HIGH_CONTRAST: u8 = 1 << 2;
pub const OPT_RESTART: u8 = 1 << 3;

/// One-byte WebAudio synth cue IDs emitted after [`ArcadeHeader`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCue {
    DenySlam = 1,
    AllowLock = 2,
    CapStasis = 3,
    BreachWarn = 4,
    FocusEnter = 5,
    WaveClear = 6,
    PenaltyBuzz = 7,
    Victory = 8,
}

/// Draw command opcodes written into the command stream after audio cues.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdOp {
    Clear = 1,
    SetCamera = 2,
    DrawMesh = 3,
    UploadShaders = 4,
    UploadMesh = 5,
}

/// Mesh identifiers shared between Rust geometry builder and WebGL2 VBO uploader.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshId {
    Cube = 0,
    Octa = 1,
    Spike = 2,
    Ring = 3,
    Runway = 4,
    Monolith = 5,
}

/// Fixed 64-byte header at offset `0` of the command buffer.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ArcadeHeader {
    pub magic: u32,
    pub abi_version: u32,
    pub width: u32,
    pub height: u32,
    pub flags: u32,
    pub audio_event_count: u32,
    pub cmd_bytes: u32,
    pub hud_offset: u32,
    pub hud_bytes: u32,
    pub _reserved: [u32; 7],
}

/// Byte size of [`ArcadeHeader`].
pub const HEADER_SIZE: usize = core::mem::size_of::<ArcadeHeader>();

const _: () = assert!(HEADER_SIZE == 64);

impl ArcadeHeader {
    /// Serializes header fields into little-endian bytes.
    pub fn to_le_bytes(self) -> [u8; HEADER_SIZE] {
        let mut out = [0u8; HEADER_SIZE];
        let words = [
            self.magic,
            self.abi_version,
            self.width,
            self.height,
            self.flags,
            self.audio_event_count,
            self.cmd_bytes,
            self.hud_offset,
            self.hud_bytes,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        for (i, w) in words.into_iter().enumerate() {
            let start = i * 4;
            out[start..start + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}
