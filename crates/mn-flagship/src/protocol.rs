//! Shared binary protocol and layout constants for `mn-flagship` (26-game 3D Flagship Suite).

/// Magic constant (`"MNFL"`) at the start of every command buffer.
pub const FLAGSHIP_MAGIC: u32 = 0x4D4E_464C;
/// Command-buffer ABI version.
pub const FLAGSHIP_ABI_VERSION: u32 = 1;

/// ABI return code: success.
pub const RC_OK: u32 = 0;
/// ABI return code: unsupported `game_id`.
pub const RC_INVALID_GAME: u32 = 1;
/// ABI return code: engine not initialized.
pub const RC_UNINIT: u32 = 2;
/// ABI return code: output buffer overflow.
pub const RC_OVERFLOW: u32 = 3;

/// Supported game ID for `Summit Bastion` (3D Tower Defense).
pub const GAME_ID_SUMMIT: u32 = 1;
/// Supported game ID for `Summit Latch` (3D Tactical Pinball).
pub const GAME_ID_LATCH: u32 = 2;
/// Supported game ID for `Summit Vector` (3D Isometric Drift Racer).
pub const GAME_ID_VECTOR: u32 = 3;
/// Supported game ID for `Summit Sentinel` (3D Space Rail-Shooter).
pub const GAME_ID_SENTINEL: u32 = 4;
/// Supported game ID for `Summit Ridge` (3D Alpine Runner).
pub const GAME_ID_RIDGE: u32 = 5;
/// Supported game ID for `Summit Vault` (3D Match-3 Containment Puzzle).
pub const GAME_ID_VAULT: u32 = 6;
/// Supported game ID for `Summit Breaker` (3D Physics Brick-Breaker).
pub const GAME_ID_BREAKER: u32 = 7;
/// Supported game ID for `Summit Green` (3D Isometric Mini-Golf).
pub const GAME_ID_GREEN: u32 = 8;
/// Supported game ID for `Summit Cue` (3D Isometric Billiards).
pub const GAME_ID_CUE: u32 = 9;
/// Supported game ID for `Summit Bowl` (3D Ten-Pin Bowling).
pub const GAME_ID_BOWL: u32 = 10;
/// Supported game ID for `Summit Rink` (3D Air Hockey).
pub const GAME_ID_RINK: u32 = 11;
/// Supported game ID for `Summit Stack` (3D Tetromino Stacker).
pub const GAME_ID_STACK: u32 = 12;
/// Supported game ID for `Summit Maze` (3D Neon Maze).
pub const GAME_ID_MAZE: u32 = 13;
/// Supported game ID for `Summit Cycle` (3D Neon Light-Cycles).
pub const GAME_ID_CYCLE: u32 = 14;
/// Supported game ID for `Summit Roll` (3D Neon Marble Sky-Run).
pub const GAME_ID_ROLL: u32 = 15;
/// Supported game ID for `Summit Cross` (3D Neon Lane-Hopper).
pub const GAME_ID_CROSS: u32 = 16;
/// Supported game ID for `Summit Tank` (3D Neon Tank Arena).
pub const GAME_ID_TANK: u32 = 17;
/// Supported game ID for `Summit Hop` (3D Neon Iso-Pyramid).
pub const GAME_ID_HOP: u32 = 18;
/// Supported game ID for `Summit Invade` (3D Neon Formation Invaders).
pub const GAME_ID_INVADE: u32 = 19;
/// Supported game ID for `Summit Bomber` (3D Neon Grid Bomber).
pub const GAME_ID_BOMBER: u32 = 20;
/// Supported game ID for `Summit Meteor` (3D Neon Vector Meteor Field).
pub const GAME_ID_METEOR: u32 = 21;
/// Supported game ID for `Summit Missile` (3D Neon Sky Shield / Missile Defense).
pub const GAME_ID_MISSILE: u32 = 22;
/// Supported game ID for `Summit Lander` (3D Neon Lunar Lander).
pub const GAME_ID_LANDER: u32 = 23;
/// Supported game ID for `Summit Viper` (3D Neon Fungal Viper / Centipede Shooter).
pub const GAME_ID_VIPER: u32 = 24;
/// Supported game ID for `Summit Vortex` (3D Neon Web Vortex / Tube Shooter).
pub const GAME_ID_VORTEX: u32 = 25;
/// Supported game ID for `Summit Dig` (3D Neon Subterranean Dig / Tunneler).
pub const GAME_ID_DIG: u32 = 26;
/// Supported game ID for `Summit Defend` (3D Neon Horizon Defender).
pub const GAME_ID_DEFEND: u32 = 27;
/// Supported game ID for `Summit Joust` (3D Neon Sky Joust).
pub const GAME_ID_JOUST: u32 = 28;
/// Supported game ID for `Summit Climb` (3D Neon Girder Climb).
pub const GAME_ID_CLIMB: u32 = 29;
/// Supported game ID for `Summit Blitz` (3D Neon Arena Blitz).
pub const GAME_ID_BLITZ: u32 = 30;
/// Supported game ID for `Summit Slice` (3D Neon Territory Slice).
pub const GAME_ID_SLICE: u32 = 31;
/// Game ID for `Summit Burst` (3D neon odd-r hex orb cannon).
pub const GAME_ID_BURST: u32 = 32;
/// Game ID for `Summit Dash` (3D neon subterranean cavern digger).
pub const GAME_ID_DASH: u32 = 33;
/// Game ID for `Summit Slide` (3D neon ice-block slider arena).
pub const GAME_ID_SLIDE: u32 = 34;
/// Game ID for `Summit Vial` (3D neon vial purge chamber).
pub const GAME_ID_VIAL: u32 = 35;
/// Game ID for `Summit Raid` (3D vertical-scrolling canyon jet raid).
pub const GAME_ID_RAID: u32 = 36;
/// Game ID for `Summit Lode` (3D neon dig-and-escape vault platformer).
pub const GAME_ID_LODE: u32 = 37;
/// Game ID for `Summit Rover` (3D side-scrolling lunar patrol buggy).
pub const GAME_ID_ROVER: u32 = 38;
/// Game ID for `Summit Heli` (3D side-view rescue helicopter).
pub const GAME_ID_HELI: u32 = 39;
/// Game ID for `Summit Lift` (3D multi-floor skyscraper spy heist).
pub const GAME_ID_LIFT: u32 = 40;
/// Game ID for `Summit Dive` (3D deep-sea submarine rescue).
pub const GAME_ID_DIVE: u32 = 41;
/// Game ID for `Summit Dome` (3D orbital ring siege).
pub const GAME_ID_DOME: u32 = 42;
/// Game ID for `Summit Fort` (3D isometric fortress trench assault).
pub const GAME_ID_FORT: u32 = 43;
/// Game ID for `Summit Disc` (3D dual-court light-disc duel).
pub const GAME_ID_DISC: u32 = 44;
/// Game ID for `Summit Chef` (3D multi-floor girder kitchen slab-cascade platformer).
pub const GAME_ID_CHEF: u32 = 45;
/// Game ID for `Summit Serve` (3D parallel-counter synth-bar arcade).
pub const GAME_ID_SERVE: u32 = 46;
/// Game ID for `Summit Rally` (3D maze-chase flag-rally arcade).
pub const GAME_ID_RALLY: u32 = 47;
/// Game ID for `Summit Pipe` (3D conduit routing grid).
pub const GAME_ID_PIPE: u32 = 48;
/// Game ID for `Summit Sweep` (3D hazard-grid minesweeper).
pub const GAME_ID_SWEEP: u32 = 49;
/// Game ID for `Summit Push` (3D Sokoban crate-docking puzzle).
pub const GAME_ID_PUSH: u32 = 50;
/// `Summit Flip` (3D Neon Flip 5x5 relay-matrix toggle puzzle).
pub const GAME_ID_FLIP: u32 = 51;
/// `Summit Lock` (3D Neon Lock 4-ring coupled tumbler dial puzzle).
pub const GAME_ID_LOCK: u32 = 52;
/// `Summit Beam` (3D Neon Beam 6x6 laser-mirror routing puzzle).
pub const GAME_ID_BEAM: u32 = 53;
pub const GAME_ID_SORT: u32 = 54;
pub const GAME_ID_PEG: u32 = 55;
pub const GAME_ID_PAIR: u32 = 56;

/// Size of the fixed input buffer exposed by `flagship_input_ptr`.
pub const INPUT_BUF_LEN: usize = 64;
/// Maximum capacity of the command buffer exposed by `flagship_cmd_ptr`.
pub const CMD_BUF_CAP: usize = 256 * 1024;
/// Maximum number of 1-byte audio cue events emitted per frame.
pub const MAX_AUDIO_EVENTS: usize = 16;

/// Header flags.
pub const HDR_FLAG_XRAY: u32 = 1 << 0;
pub const HDR_FLAG_OVERDRIVE: u32 = 1 << 1;
pub const HDR_FLAG_GAME_OVER: u32 = 1 << 2;
pub const HDR_FLAG_REDUCED_MOTION: u32 = 1 << 3;
pub const HDR_FLAG_VICTORY: u32 = 1 << 4;

/// Input action bitmask written to `input[0]`.
pub const IN_PREV_PAD: u8 = 1 << 0;
pub const IN_NEXT_PAD: u8 = 1 << 1;
pub const IN_BUILD_PCR: u8 = 1 << 2;
pub const IN_BUILD_SPIRE: u8 = 1 << 3;
pub const IN_BUILD_RAIL: u8 = 1 << 4;
pub const IN_UPGRADE: u8 = 1 << 5;
pub const IN_OVERDRIVE: u8 = 1 << 6;
pub const IN_XRAY: u8 = 1 << 7;

/// Generic action aliases shared across all 4 flagship games (`input[0]`).
pub const IN_ACT_LEFT: u8 = IN_PREV_PAD;
pub const IN_ACT_RIGHT: u8 = IN_NEXT_PAD;
pub const IN_ACT_1: u8 = IN_BUILD_PCR;
pub const IN_ACT_2: u8 = IN_BUILD_SPIRE;
pub const IN_ACT_3: u8 = IN_BUILD_RAIL;
pub const IN_ACT_U: u8 = IN_UPGRADE;
pub const IN_ACT_SPACE: u8 = IN_OVERDRIVE;
pub const IN_ACT_XRAY: u8 = IN_XRAY;

/// Continuous held-key bitmask written to `input[4]`.
pub const HELD_LEFT: u8 = 1 << 0;
pub const HELD_RIGHT: u8 = 1 << 1;
pub const HELD_SPACE: u8 = 1 << 2;
pub const HELD_UP: u8 = 1 << 3;
pub const HELD_DOWN: u8 = 1 << 4;

/// Input options written to `input[3]`.
pub const OPT_REDUCED_MOTION: u8 = 1 << 0;
pub const OPT_CVD_SAFE: u8 = 1 << 1;
pub const OPT_RESTART: u8 = 1 << 2;

/// Turret build costs.
pub const COST_PCR: u32 = 40;
pub const COST_SPIRE: u32 = 60;
pub const COST_RAIL: u32 = 90;

/// One-byte WebAudio synth cue IDs emitted after [`FlagshipHeader`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCue {
    Build = 1,
    Upgrade = 2,
    FirePcr = 3,
    FireSpire = 4,
    FireRail = 5,
    WaveClear = 6,
    CoreHit = 7,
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
    Tile = 0,
    Core = 1,
    TurretPcr = 2,
    TurretSpire = 3,
    TurretRail = 4,
    Enemy = 5,
    Beam = 6,
    Boss = 7,
    Ball = 8,
    Flipper = 9,
    Craft = 10,
    Ring = 11,
}

/// Fixed 64-byte header at offset `0` of the command buffer.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FlagshipHeader {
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

/// Byte size of [`FlagshipHeader`].
pub const HEADER_SIZE: usize = core::mem::size_of::<FlagshipHeader>();

const _: () = assert!(HEADER_SIZE == 64);

impl FlagshipHeader {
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
